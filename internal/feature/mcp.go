package feature

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"unicode/utf8"

	"github.com/avhn/secret/internal/store"
)

const (
	MaxMCPInputBytes  = 64 << 10
	MaxMCPOutputBytes = 4 << 20
	mcpVersion        = "2025-11-25"
)

// Every client loads these texts into the model's context: keep them short. They
// are fixed, so no response can repeat an argument, a store error or stderr.
const (
	mcpInstructions = "Secret lists the key names and labels in stores the user approved. " +
		"Values are never available here; never ask for one in chat. " +
		"To use a key, run `secret run -f STORE --key KEY -- CMD`; CMD finds it in its environment. " +
		"STORE is a reference exactly as a tool returned it, such as `file:/abs/path/team.secret`, quoted for the shell. " +
		"For a labeled record add `--label NAME=VALUE`. " +
		"When a key is missing, ask the user to run `secret stash STORE KEY` in their own terminal."

	mcpNotAllowed = "This server may not read that reference. Call list and copy a reference from its result exactly; only the user can add a store."
	mcpSelectors  = `Selectors must map label names to values, for example {"env":"prod"}. Call show without selectors to see the labels in use.`
	mcpAmbiguous  = "The selectors match several records of one key equally well. Call show without selectors to see their labels, then add one that tells them apart."
	mcpTooLarge   = "The result is too large. Call show for one store, with selectors to narrow it."
	mcpNoneRead   = "No approved store can be read. Ask the user to run `secret doctor REFERENCE` in their own terminal for each store this server was given."
	mcpUnreadable = " cannot be read. Ask the user to run `secret doctor REFERENCE` in their own terminal, with the reference you passed."
)

var (
	ErrMCPDisabled = errors.New("metadata MCP is not configured")
	ErrMCPConfig   = errors.New("invalid metadata MCP configuration")
	ErrMCPProtocol = errors.New("invalid or oversized metadata MCP input")
	ErrMCPIO       = errors.New("metadata MCP transport failed")
)

// MCPConfig explicitly enables stdio metadata access to exact store references.
// File stores require absolute file: paths. Provider records come exclusively from
// manifests in Directory, never provider Get or ambient discovery. No default
// allowlist, wildcard, resource, prompt, mutation or value capability is exposed.
type MCPConfig struct {
	Enabled   bool
	Stores    []string
	Directory string
	// Version is the release reported in serverInfo; empty means a dev build.
	Version string
}

// MCPServer holds an owned, immutable allowlist. Each Serve invocation has its own
// protocol session. There are no network listeners or subprocess transports.
type MCPServer struct {
	references []string
	allowed    map[string]bool
	directory  string
	version    string
	read       func(string, string) (store.Metadata, error)
}

// MCPHealth describes this configured names-only service, not host protection or
// provider availability. Health never opens stores or contacts value providers.
type MCPHealth struct {
	Version int    `json:"version"`
	Status  string `json:"status"`
	Stores  int    `json:"stores"`
}

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations struct {
		ReadOnlyHint    bool `json:"readOnlyHint"`
		DestructiveHint bool `json:"destructiveHint"`
		OpenWorldHint   bool `json:"openWorldHint"`
	} `json:"annotations"`
}

// mcpContent is a tools/call result. IsError marks a failure the model can correct.
type mcpContent struct {
	Content []mcpText `json:"content"`
	IsError bool      `json:"isError,omitempty"`
}

type mcpText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// mcpInventory adds the unreadable references for MCP only. The CLI's list and
// show JSON is Inventory and stays unchanged.
type mcpInventory struct {
	Inventory
	Unavailable []string `json:"unavailable"`
}

type mcpArguments struct {
	Reference      string          `json:"reference,omitempty"`
	Selectors      store.Selectors `json:"selectors,omitempty"`
	Left           string          `json:"left,omitempty"`
	Right          string          `json:"right,omitempty"`
	LeftSelectors  store.Selectors `json:"left_selectors,omitempty"`
	RightSelectors store.Selectors `json:"right_selectors,omitempty"`
}

// NewMCPServer validates configuration without opening stores. Exact request
// reference matching is performed before metadata reads, including diff's two
// sides. Aliases and alternate spellings do not expand the configured scope.
func NewMCPServer(config MCPConfig) (*MCPServer, error) {
	if !config.Enabled {
		return nil, ErrMCPDisabled
	}
	if len(config.Stores) == 0 || len(config.Stores) > 64 {
		return nil, ErrMCPConfig
	}
	server := &MCPServer{references: make([]string, 0, len(config.Stores)), allowed: make(map[string]bool), directory: config.Directory, version: config.Version, read: ReadMetadata}
	if server.version == "" {
		server.version = "dev"
	}
	for _, reference := range config.Stores {
		if !explicitMetadataReference(reference) || server.allowed[reference] {
			return nil, ErrMCPConfig
		}
		if reference[:5] != "file:" && (!absoluteMetadataPath(config.Directory) || !safeMetadataText(config.Directory, 4096, false)) {
			return nil, ErrMCPConfig
		}
		server.references = append(server.references, reference)
		server.allowed[reference] = true
	}
	return server, nil
}

// Serve implements newline-delimited MCP JSON-RPC over caller-owned stdio. Frames
// are bounded to 64 KiB (excluding LF); responses to 4 MiB. Batches and duplicate
// JSON keys are rejected. IDs are nonnegative safe JSON integers or short ASCII
// opaque strings, never arbitrary request text. Failures a model can correct are
// tool results with isError; the rest are protocol errors. Neither ever echoes
// input, parser diagnostics, store errors, argv or stderr. EOF ends the session;
// the caller owns transport cancellation and must close a blocked input to stop it.
func (server *MCPServer) Serve(input io.Reader, output io.Writer) error {
	if server == nil || len(server.allowed) == 0 {
		return ErrMCPDisabled
	}
	reader := bufio.NewReaderSize(input, MaxMCPInputBytes+2)
	initialized, ready := false, false
	for {
		frame, err := reader.ReadSlice('\n')
		if err == io.EOF && len(frame) == 0 {
			return nil
		}
		if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
			return ErrMCPIO
		}
		frame = bytes.TrimSuffix(frame, []byte{'\n'})
		if err == bufio.ErrBufferFull || len(frame) > MaxMCPInputBytes {
			if server.writeResponse(output, mcpFailure(nil, -32700, "Invalid metadata protocol input")) != nil {
				return ErrMCPIO
			}
			return ErrMCPProtocol
		}
		var request mcpRequest
		if decodeNamesJSON(frame, &request) != nil || request.JSONRPC != "2.0" || request.Method == "" || (len(request.ID) != 0 && !validMCPID(request.ID)) {
			if server.writeResponse(output, mcpFailure(nil, -32600, "Invalid metadata protocol request")) != nil {
				return ErrMCPIO
			}
			continue
		}
		// Notifications never produce responses. Only initialization changes state.
		if len(request.ID) == 0 {
			if request.Method == "notifications/initialized" && initialized && emptyMCPParams(request.Params) {
				ready = true
			}
			continue
		}
		response := mcpResponse{JSONRPC: "2.0", ID: request.ID}
		switch request.Method {
		case "initialize":
			// Clients may add newer clientInfo keys; only the fields used here are
			// validated.
			var params struct {
				ProtocolVersion string                     `json:"protocolVersion"`
				Capabilities    json.RawMessage            `json:"capabilities"`
				ClientInfo      map[string]json.RawMessage `json:"clientInfo"`
			}
			var clientName string
			validParams := decodeMCPParams(request.Params, &params) == nil
			if validParams {
				if raw, ok := params.ClientInfo["name"]; !ok || json.Unmarshal(raw, &clientName) != nil {
					clientName = ""
				}
			}
			if initialized || !validParams || params.ProtocolVersion == "" || clientName == "" {
				response = mcpFailure(request.ID, -32602, "Invalid metadata protocol parameters")
			} else {
				initialized = true
				version := mcpVersion
				switch params.ProtocolVersion {
				case "2024-11-05", "2025-03-26", "2025-06-18":
					version = params.ProtocolVersion
				}
				response.Result = struct {
					ProtocolVersion string `json:"protocolVersion"`
					Capabilities    struct {
						Tools struct{} `json:"tools"`
					} `json:"capabilities"`
					ServerInfo struct {
						Name    string `json:"name"`
						Version string `json:"version"`
					} `json:"serverInfo"`
					Instructions string `json:"instructions"`
				}{ProtocolVersion: version, Instructions: mcpInstructions, ServerInfo: struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				}{"secret-metadata", server.version}}
			}
		case "ping":
			if !emptyMCPParams(request.Params) {
				response = mcpFailure(request.ID, -32602, "Invalid metadata protocol parameters")
			} else {
				response.Result = struct{}{}
			}
		case "tools/list":
			if !ready {
				response = mcpFailure(request.ID, -32600, "Metadata protocol is not initialized")
			} else if !emptyMCPParams(request.Params) {
				response = mcpFailure(request.ID, -32602, "Invalid metadata protocol parameters")
			} else {
				response.Result = struct {
					Tools []mcpTool `json:"tools"`
				}{metadataTools()}
			}
		case "tools/call":
			if !ready {
				response = mcpFailure(request.ID, -32600, "Metadata protocol is not initialized")
			} else {
				response = server.call(request)
			}
		default:
			response = mcpFailure(request.ID, -32601, "Metadata method is not available")
		}
		if server.writeResponse(output, response) != nil {
			return ErrMCPIO
		}
	}
}

// decodeMCPParams drops the client-reserved _meta object, then decodes the other
// fields strictly. Its content is never used or echoed, but it must be an object
// and stays within the frame's duplicate-key, nesting and size limits. Clients
// that serialize an absent _meta as null are accepted.
func decodeMCPParams(data []byte, result any) error {
	var fields map[string]json.RawMessage
	if decodeNamesJSON(data, &fields) != nil {
		return ErrMCPProtocol
	}
	if meta, ok := fields["_meta"]; ok {
		if len(meta) == 0 || meta[0] != '{' && string(meta) != "null" {
			return ErrMCPProtocol
		}
		delete(fields, "_meta")
		data, _ = json.Marshal(fields)
	}
	return decodeNamesJSON(data, result)
}

func emptyMCPParams(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	var params struct{}
	return decodeMCPParams(data, &params) == nil
}

func (server *MCPServer) call(request mcpRequest) mcpResponse {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments,omitempty"`
		// The tasks capability is not declared, so the specification requires
		// task metadata to be ignored and the call processed normally.
		Task map[string]json.RawMessage `json:"task,omitempty"`
	}
	if decodeMCPParams(request.Params, &params) != nil {
		return mcpFailure(request.ID, -32602, "Invalid metadata tool parameters")
	}
	// Reject unsupported capabilities before parsing arguments or reading any store.
	usage := mcpUsage(params.Name)
	if usage == "" {
		return mcpFailure(request.ID, -32602, "Metadata tool is not available")
	}
	if len(params.Arguments) == 0 {
		params.Arguments = json.RawMessage("{}")
	}
	var fields map[string]json.RawMessage
	if decodeNamesJSON(params.Arguments, &fields) != nil {
		return mcpFailure(request.ID, -32602, "Invalid metadata tool parameters")
	}
	// Check exact fields first: ignored fields must not accidentally imply scoping.
	for field := range fields {
		allowed := (params.Name == "show" && (field == "reference" || field == "selectors")) || (params.Name == "diff" && (field == "left" || field == "right" || field == "left_selectors" || field == "right_selectors"))
		if !allowed {
			return mcpToolError(request.ID, usage)
		}
	}
	for _, field := range []string{"selectors", "left_selectors", "right_selectors"} {
		var selectors store.Selectors
		if raw, ok := fields[field]; ok && (json.Unmarshal(raw, &selectors) != nil || validateMetadataSelectors(selectors) != nil) {
			return mcpToolError(request.ID, mcpSelectors)
		}
	}
	var arguments mcpArguments
	if decodeNamesJSON(params.Arguments, &arguments) != nil {
		return mcpToolError(request.ID, usage)
	}
	var result any
	var err error
	switch params.Name {
	case "health":
		result = MCPHealth{Version: store.MetadataVersion, Status: "ready", Stores: len(server.references)}
	case "list":
		inventory := server.list()
		if len(inventory.Stores) == 0 {
			return mcpToolError(request.ID, mcpNoneRead)
		}
		result = inventory
	case "show":
		if arguments.Reference == "" {
			return mcpToolError(request.ID, usage)
		}
		if !server.allowed[arguments.Reference] {
			return mcpToolError(request.ID, mcpNotAllowed)
		}
		result, err = server.inventory([]string{arguments.Reference}, arguments.Selectors)
		if errors.Is(err, ErrMetadataRead) {
			return mcpToolError(request.ID, "The store"+mcpUnreadable)
		}
	case "diff":
		if arguments.Left == "" || arguments.Right == "" {
			return mcpToolError(request.ID, usage)
		}
		if !server.allowed[arguments.Left] || !server.allowed[arguments.Right] {
			return mcpToolError(request.ID, mcpNotAllowed)
		}
		left, readErr := server.metadata(arguments.Left)
		if readErr != nil {
			return mcpToolError(request.ID, "The left store"+mcpUnreadable)
		}
		right, readErr := server.metadata(arguments.Right)
		if readErr != nil {
			return mcpToolError(request.ID, "The right store"+mcpUnreadable)
		}
		result, err = DiffMetadata(left, right, arguments.LeftSelectors, arguments.RightSelectors)
	}
	if errors.Is(err, ErrMetadataAmbiguous) {
		return mcpToolError(request.ID, mcpAmbiguous)
	}
	if err != nil {
		return mcpFailure(request.ID, -32603, "Store metadata is unavailable")
	}
	data, err := json.Marshal(result)
	if err != nil {
		return mcpFailure(request.ID, -32603, "Store metadata is unavailable")
	}
	if len(data) > MaxMCPOutputBytes/2 {
		return mcpToolError(request.ID, mcpTooLarge)
	}
	return mcpResponse{JSONRPC: "2.0", ID: request.ID, Result: mcpContent{Content: []mcpText{{"text", string(data)}}}}
}

// mcpUsage names a tool's valid arguments, or is empty for an unknown tool.
func mcpUsage(tool string) string {
	switch tool {
	case "list", "health":
		return "This tool takes no arguments. Call it again with {}."
	case "show":
		return "show needs reference (string) and accepts selectors (object), nothing else. Call list to find a reference."
	case "diff":
		return "diff needs left and right (strings) and accepts left_selectors and right_selectors (objects), nothing else. Call list to find references."
	}
	return ""
}

func (server *MCPServer) metadata(reference string) (store.Metadata, error) {
	if !server.allowed[reference] {
		return store.Metadata{}, ErrMCPConfig
	}
	metadata, err := server.read(reference, server.directory)
	if err != nil || metadata.Reference != reference || validateMetadata(metadata) != nil {
		return store.Metadata{}, ErrMetadataRead
	}
	return metadata, nil
}

func (server *MCPServer) inventory(references []string, selectors store.Selectors) (Inventory, error) {
	metadata := make([]store.Metadata, 0, len(references))
	for _, reference := range references {
		item, err := server.metadata(reference)
		if err != nil {
			return Inventory{}, err
		}
		metadata = append(metadata, item)
	}
	return BuildInventory(metadata, selectors)
}

// list keeps configuration order. One unreadable store never hides the others.
func (server *MCPServer) list() mcpInventory {
	result := mcpInventory{Inventory: Inventory{Version: store.MetadataVersion, Stores: make([]InventoryStore, 0, len(server.references))}, Unavailable: make([]string, 0)}
	for _, reference := range server.references {
		item, err := server.inventory([]string{reference}, nil)
		if err != nil {
			result.Unavailable = append(result.Unavailable, reference)
			continue
		}
		result.Stores = append(result.Stores, item.Stores...)
	}
	return result
}

func metadataTools() []mcpTool {
	text := func(description string) string {
		return `{"type":"string","description":"` + description + `"}`
	}
	labels := func(description string) string {
		return `{"type":"object","additionalProperties":{"type":"string"},"description":"` + description + `"}`
	}
	none := `{"type":"object","properties":{},"additionalProperties":false}`
	specs := []struct{ name, description, schema string }{
		{"list", "Call this first to find which approved store holds a key. Returns stores, each with its reference, backend and records (key, labels, present), and unavailable: references that could not be read. Never returns values.", none},
		{"show", "Use this to look at one store, or to check which keys exist for given labels. Returns stores as list does, with one entry. With selectors each key appears once, and present is false if no record matches.", `{"type":"object","properties":{"reference":` + text("Reference exactly as list returned it, for example file:/abs/path/team.secret or keychain:team") + `,"selectors":` + labels(`Labels to select, for example {\"env\":\"prod\"}. Omit to see every record.`) + `},"required":["reference"],"additionalProperties":false}`},
		{"diff", "Use this to find keys missing from one of two stores, or from one of two label sets in the same store. Returns records: each key with present and labels for left and right. It cannot tell whether values differ.", `{"type":"object","properties":{"left":` + text("First reference, as list returned it, for example file:/abs/path/team.secret") + `,"right":` + text("Second reference, for example keychain:team; may equal left") + `,"left_selectors":` + labels(`Labels for left, for example {\"env\":\"dev\"}. If omitted, only unlabeled records count.`) + `,"right_selectors":` + labels(`Labels for right, for example {\"env\":\"prod\"}. If omitted, only unlabeled records count.`) + `},"required":["left","right"],"additionalProperties":false}`},
		{"health", "Check that the server runs. Returns status and the number of approved stores without opening them; call list to see which can be read.", none},
	}
	tools := make([]mcpTool, 0, len(specs))
	for _, spec := range specs {
		tool := mcpTool{Name: spec.name, Description: spec.description, InputSchema: json.RawMessage(spec.schema)}
		tool.Annotations.ReadOnlyHint = true
		tools = append(tools, tool)
	}
	return tools
}

func mcpToolError(id json.RawMessage, text string) mcpResponse {
	return mcpResponse{JSONRPC: "2.0", ID: id, Result: mcpContent{Content: []mcpText{{"text", text}}, IsError: true}}
}

func mcpFailure(id json.RawMessage, code int, message string) mcpResponse {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: code, Message: message}}
}

func (server *MCPServer) writeResponse(output io.Writer, response mcpResponse) error {
	data, err := json.Marshal(response)
	if err != nil {
		return ErrMCPIO
	}
	if len(data)+1 > MaxMCPOutputBytes {
		data, _ = json.Marshal(mcpFailure(response.ID, -32603, "Metadata response exceeds limit"))
	}
	data = append(data, '\n')
	if n, err := output.Write(data); err != nil || n != len(data) {
		return ErrMCPIO
	}
	return nil
}

func validMCPID(data []byte) bool {
	if len(data) > 66 {
		return false
	}
	if len(data) > 0 && data[0] == '"' {
		var id string
		if json.Unmarshal(data, &id) != nil || id == "" || len(id) > 64 {
			return false
		}
		for _, r := range id {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
				return false
			}
		}
		return true
	}
	id, err := strconv.ParseUint(string(data), 10, 53)
	return err == nil && id <= 1<<53-1 && strconv.FormatUint(id, 10) == string(data)
}

// decodeNamesJSON rejects duplicate keys, excessive nesting, invalid UTF-8,
// unknown typed fields and trailing JSON. It returns only a fixed error category.
func decodeNamesJSON(data []byte, result any) error {
	if len(data) == 0 || !utf8.Valid(data) {
		return ErrMCPProtocol
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	keys := 0
	if validateNamesJSON(decoder, 0, &keys) != nil {
		return ErrMCPProtocol
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ErrMCPProtocol
	}
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(result) != nil || bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return ErrMCPProtocol
	}
	return nil
}

func validateNamesJSON(decoder *json.Decoder, depth int, keys *int) error {
	if depth > 32 {
		return ErrMCPProtocol
	}
	token, err := decoder.Token()
	if err != nil {
		return ErrMCPProtocol
	}
	delim, container := token.(json.Delim)
	if !container {
		return nil
	}
	seen := make(map[string]bool)
	for decoder.More() {
		if delim == '{' {
			token, err := decoder.Token()
			name, ok := token.(string)
			if err != nil || !ok || seen[name] || *keys >= 4096 {
				return ErrMCPProtocol
			}
			seen[name] = true
			*keys++
		}
		if validateNamesJSON(decoder, depth+1, keys) != nil {
			return ErrMCPProtocol
		}
	}
	end, err := decoder.Token()
	if err != nil || (delim == '{' && end != json.Delim('}')) || (delim == '[' && end != json.Delim(']')) {
		return ErrMCPProtocol
	}
	return nil
}
