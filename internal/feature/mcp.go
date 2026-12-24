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

// MaxMCPInputBytes bounds one request frame and MaxMCPOutputBytes one response.
const (
	MaxMCPInputBytes  = 64 << 10
	MaxMCPOutputBytes = 4 << 20
	// maxMCPResult leaves room for quoting the JSON result as a JSON string.
	maxMCPResult = MaxMCPOutputBytes / 2
	mcpVersion   = "2025-11-25"
	// mcpBatchVersion is the only revision in which clients may send batches.
	mcpBatchVersion = "2025-03-26"
	mcpBatchLimit   = 32
)

// Every client loads these texts into the model's context: keep them short. They
// are fixed, so no response can repeat an argument, a store error or stderr.
const (
	mcpInstructions = "Secret lists the key names and labels in stores the user approved. " +
		"Values are never available here; never ask for one in chat. " +
		"To use a key, run `secret run -f STORE --key KEY -- CMD`; CMD finds it in its environment. " +
		"STORE is a reference exactly as a tool returned it, such as `file:/abs/path/team.secret`, quoted for the shell. " +
		"For a labeled record add `--label NAME=VALUE`. " +
		"For an `age:` store ask the user which identity file to use and add `--age-identity PATH`; never open that file. " +
		"When a key is missing, ask the user to run `secret stash STORE KEY` in their own terminal."

	mcpNotAllowed = "This server may not read that reference. Call list and copy a reference from its result exactly; only the user can add a store."
	mcpSelectors  = `Selectors must map label names to values, for example {"env":"prod"}. Call show without selectors to see the labels in use.`
	mcpAmbiguous  = "The selectors match several records of one key equally well. Call show without selectors to see their labels, then add one that tells them apart."
	mcpTooLarge   = "The result is too large. Add selectors to narrow it, or ask the user which key to use."
	mcpNoneRead   = "No approved store can be read. Ask the user to run `secret doctor REFERENCE` in their own terminal for each store this server was given."
	mcpUnreadable = " cannot be read. Ask the user to run `secret doctor REFERENCE` in their own terminal, with the reference you passed."
)

// Errors returned by NewMCPServer and Serve. None carries input or store details.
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
	ID      json.RawMessage `json:"id,omitempty"`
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
// are bounded to 64 KiB (excluding LF), replies to 4 MiB. Failures a model can
// correct are tool results with isError; the rest are protocol errors. Neither ever
// echoes input, parser diagnostics, store errors, argv or stderr; only the request
// ID comes back, as the protocol requires. EOF ends the session; the caller owns
// transport cancellation and must close a blocked input to stop it.
func (server *MCPServer) Serve(input io.Reader, output io.Writer) error {
	if server == nil || len(server.allowed) == 0 {
		return ErrMCPDisabled
	}
	reader := bufio.NewReaderSize(input, MaxMCPInputBytes+2)
	session := mcpSession{server: server}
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
			if writeMCP(output, []mcpResponse{mcpFailure(nil, -32700, "Invalid metadata protocol input")}, false) != nil {
				return ErrMCPIO
			}
			return ErrMCPProtocol
		}
		if replies, batch := session.answer(frame); len(replies) != 0 && writeMCP(output, replies, batch) != nil {
			return ErrMCPIO
		}
	}
}

// mcpSession is the handshake state of one Serve call.
type mcpSession struct {
	server *MCPServer
	// version is the negotiated revision, empty until initialize succeeds.
	version string
	ready   bool
}

// answer handles one frame. Notifications have no reply, also inside a batch, and a
// batch of notifications has none at all.
func (session *mcpSession) answer(frame []byte) (replies []mcpResponse, batch bool) {
	if session.version != mcpBatchVersion || !bytes.HasPrefix(bytes.TrimLeft(frame, " \t\r"), []byte{'['}) {
		if reply, ok := session.message(frame); ok {
			replies = append(replies, reply)
		}
		return replies, false
	}
	var messages []json.RawMessage
	if !json.Valid(frame) {
		return []mcpResponse{mcpFailure(nil, -32700, "Invalid metadata protocol input")}, false
	}
	// Only the array is decoded here, so that one bad member does not cost the others
	// their replies.
	if json.Unmarshal(frame, &messages) != nil || len(messages) == 0 || len(messages) > mcpBatchLimit {
		return []mcpResponse{mcpFailure(nil, -32600, "Invalid metadata protocol request")}, false
	}
	for _, message := range messages {
		if reply, ok := session.message(message); ok {
			replies = append(replies, reply)
		}
	}
	return replies, true
}

// message handles one JSON-RPC message; ok is false when it gets no reply.
func (session *mcpSession) message(data []byte) (reply mcpResponse, ok bool) {
	if !utf8.Valid(data) || !json.Valid(data) {
		return mcpFailure(nil, -32700, "Invalid metadata protocol input"), true
	}
	var request mcpRequest
	if decodeNamesJSON(data, &request) != nil || request.JSONRPC != "2.0" || request.Method == "" || (len(request.ID) != 0 && !validMCPID(request.ID)) {
		// Name the request if possible, or its sender waits until a timeout.
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(data, &fields)
		id := fields["id"]
		if !validMCPID(id) {
			id = nil
		}
		return mcpFailure(id, -32600, "Invalid metadata protocol request"), true
	}
	// Notifications never produce responses. Only initialization changes state.
	if len(request.ID) == 0 {
		if request.Method == "notifications/initialized" && session.version != "" && emptyMCPParams(request.Params) {
			session.ready = true
		}
		return mcpResponse{}, false
	}
	invalid := mcpFailure(request.ID, -32602, "Invalid metadata protocol parameters")
	switch request.Method {
	case "initialize":
		return session.initialize(request), true
	case "ping":
		if !emptyMCPParams(request.Params) {
			return invalid, true
		}
		return mcpSuccess(request.ID, struct{}{}), true
	case "tools/list", "tools/call":
		if !session.ready {
			return mcpFailure(request.ID, -32600, "Metadata protocol is not initialized"), true
		}
		if request.Method == "tools/call" {
			return session.server.call(request), true
		}
		if !emptyMCPParams(request.Params) {
			return invalid, true
		}
		return mcpSuccess(request.ID, struct {
			Tools []mcpTool `json:"tools"`
		}{metadataTools()}), true
	}
	return mcpFailure(request.ID, -32601, "Metadata method is not available"), true
}

// initialize negotiates the revision once. Clients may add newer clientInfo keys;
// only the fields used here are validated.
func (session *mcpSession) initialize(request mcpRequest) mcpResponse {
	var params struct {
		ProtocolVersion string                     `json:"protocolVersion"`
		Capabilities    json.RawMessage            `json:"capabilities"`
		ClientInfo      map[string]json.RawMessage `json:"clientInfo"`
	}
	var clientName string
	if decodeMCPParams(request.Params, &params) == nil {
		_ = json.Unmarshal(params.ClientInfo["name"], &clientName)
	}
	if session.version != "" || params.ProtocolVersion == "" || clientName == "" {
		return mcpFailure(request.ID, -32602, "Invalid metadata protocol parameters")
	}
	session.version = mcpVersion
	switch params.ProtocolVersion {
	case "2024-11-05", mcpBatchVersion, "2025-06-18":
		session.version = params.ProtocolVersion
	}
	type serverInfo struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	return mcpSuccess(request.ID, struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools struct{} `json:"tools"`
		} `json:"capabilities"`
		ServerInfo   serverInfo `json:"serverInfo"`
		Instructions string     `json:"instructions"`
	}{ProtocolVersion: session.version, ServerInfo: serverInfo{"secret-metadata", session.server.version}, Instructions: mcpInstructions})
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
		result, err = server.list()
		if err != nil {
			return mcpToolError(request.ID, mcpNoneRead)
		}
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
	if len(data) > maxMCPResult {
		return mcpToolError(request.ID, mcpTooLarge)
	}
	return mcpSuccess(request.ID, mcpContent{Content: []mcpText{{"text", string(data)}}})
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

// list keeps configuration order. A store that cannot be read, or that would push the
// result over its limit, is named in Unavailable and never hides the others. An error
// means that no store could be read.
func (server *MCPServer) list() (mcpInventory, error) {
	result := mcpInventory{Inventory: Inventory{Version: store.MetadataVersion, Stores: make([]InventoryStore, 0, len(server.references))}, Unavailable: make([]string, 0)}
	empty, _ := json.Marshal(result)
	names, _ := json.Marshal(server.references)
	size, readable := len(empty)+len(names), 0
	for _, reference := range server.references {
		item, err := server.inventory([]string{reference}, nil)
		if err != nil {
			result.Unavailable = append(result.Unavailable, reference)
			continue
		}
		readable++
		data, err := json.Marshal(item.Stores)
		if err != nil || size+len(data) > maxMCPResult {
			result.Unavailable = append(result.Unavailable, reference)
			continue
		}
		size += len(data)
		result.Stores = append(result.Stores, item.Stores...)
	}
	if readable == 0 {
		return mcpInventory{}, ErrMetadataRead
	}
	return result, nil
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
		{"list", "Call this first to find which approved store holds a key. Returns stores, each with its reference, backend and records (key, labels, present), and unavailable: references left out; show says why. Never returns values.", none},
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

func mcpSuccess(id json.RawMessage, result any) mcpResponse {
	return mcpResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func mcpToolError(id json.RawMessage, text string) mcpResponse {
	return mcpSuccess(id, mcpContent{Content: []mcpText{{"text", text}}, IsError: true})
}

// mcpFailure is a protocol error. MCP leaves the ID out when the request's own ID
// could not be read; null is not a valid ID there.
func mcpFailure(id json.RawMessage, code int, message string) mcpResponse {
	return mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: code, Message: message}}
}

// writeMCP writes one reply, or the replies to a batch as an array, as one line of
// at most 4 MiB.
func writeMCP(output io.Writer, replies []mcpResponse, batch bool) error {
	encode := func() ([]byte, error) {
		if batch {
			return json.Marshal(replies)
		}
		return json.Marshal(replies[0])
	}
	data, err := encode()
	if err != nil {
		return ErrMCPIO
	}
	if len(data)+1 > MaxMCPOutputBytes {
		for index := range replies {
			replies[index] = mcpFailure(replies[index].ID, -32603, "Metadata response exceeds limit")
		}
		data, _ = encode()
	}
	data = append(data, '\n')
	if n, err := output.Write(data); err != nil || n != len(data) {
		return ErrMCPIO
	}
	return nil
}

// validMCPID accepts what MCP allows: any string or integer that fits the frame.
func validMCPID(data []byte) bool {
	if len(data) > 0 && data[0] == '"' {
		return true
	}
	_, err := strconv.ParseInt(string(data), 10, 64)
	return err == nil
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
