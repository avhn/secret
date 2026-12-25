package feature

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/avhn/secret/internal/store"
	"github.com/avhn/secret/internal/testutil"
)

const mcpTestInitialize = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"synthetic-client","version":"1"}}}` + "\n" + `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"

func mcpTestServer(t *testing.T) *MCPServer {
	t.Helper()
	server, err := NewMCPServer(MCPConfig{Enabled: true, Stores: []string{"libsecret:synthetic"}, Directory: testutil.TempDir(t), Version: "1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	server.read = func(reference, directory string) (store.Metadata, error) {
		return store.Metadata{Version: 1, Reference: reference, Backend: "libsecret", Records: []store.MetadataRecord{
			{Key: "TOKEN", Labels: map[string]string{}, Account: "0123456789abcdef0123456789abcdef"},
			{Key: "TOKEN", Labels: map[string]string{"env": "prod"}, Account: "fedcba9876543210fedcba9876543210"},
			{Key: "ONLY_PROD", Labels: map[string]string{"env": "prod"}, Account: "11111111111111111111111111111111"},
		}}, nil
	}
	return server
}

func mcpTestCall(id int, name string, arguments any) string {
	data, _ := json.Marshal(struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Method  string `json:"method"`
		Params  any    `json:"params"`
	}{"2.0", id, "tools/call", struct {
		Name      string `json:"name"`
		Arguments any    `json:"arguments"`
	}{name, arguments}})
	return string(data) + "\n"
}

// mcpTestText returns the single text item of a tool result and its isError flag.
func mcpTestText(t *testing.T, response mcpResponse) (string, bool) {
	t.Helper()
	data, err := json.Marshal(response.Result)
	if err != nil {
		t.Fatal(err)
	}
	var result mcpContent
	if response.Error != nil || json.Unmarshal(data, &result) != nil || len(result.Content) != 1 || result.Content[0].Type != "text" {
		t.Fatalf("not a tool result: %+v", response.Error)
	}
	return result.Content[0].Text, result.IsError
}

func mcpTestServe(t *testing.T, server *MCPServer, input string) ([]mcpResponse, []byte, error) {
	t.Helper()
	var output bytes.Buffer
	err := server.Serve(strings.NewReader(input), &output)
	responses := make([]mcpResponse, 0)
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	for decoder.More() {
		var response mcpResponse
		if err := decoder.Decode(&response); err != nil {
			t.Fatal(err)
		}
		responses = append(responses, response)
	}
	return responses, output.Bytes(), err
}

func TestMCPSchemaGolden(t *testing.T) {
	server := mcpTestServer(t)
	input := mcpTestInitialize + `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n"
	input += mcpTestCall(2, "list", map[string]any{})
	input += mcpTestCall(3, "show", map[string]any{"reference": "libsecret:synthetic", "selectors": map[string]string{"env": "dev"}})
	input += mcpTestCall(4, "diff", map[string]any{"left": "libsecret:synthetic", "right": "libsecret:synthetic", "left_selectors": map[string]string{"env": "prod"}, "right_selectors": map[string]string{"env": "dev"}})
	input += mcpTestCall(5, "health", map[string]any{})
	input += mcpTestCall(6, "get", map[string]any{"reference": "libsecret:synthetic"})
	input += mcpTestCall(7, "show", map[string]any{"reference": "libsecret:outside"})
	responses, output, err := mcpTestServe(t, server, input)
	if err != nil || len(responses) != 8 {
		t.Fatalf("MCP session: %v, %d responses", err, len(responses))
	}
	// Golden outer JSON is normalized, but text content remains exact wire JSON.
	var documents []json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(output))
	for decoder.More() {
		var document json.RawMessage
		if err := decoder.Decode(&document); err != nil {
			t.Fatal(err)
		}
		documents = append(documents, document)
	}
	got, err := json.MarshalIndent(documents, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("..", "..", "testdata", "feature", "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(append(got, '\n'), want) {
		t.Fatalf("MCP schema differs:\n%s", got)
	}
}

func TestMCPInitializationNotificationParams(t *testing.T) {
	initialize := strings.SplitN(mcpTestInitialize, "\n", 2)[0] + "\n"
	for _, tt := range []struct {
		name   string
		params string
		ready  bool
	}{
		{"omitted", "", true},
		{"empty object", `,"params":{}`, true},
		{"spaces", `,"params": { }`, true},
		{"tabs and carriage return", ",\"params\":\t{ \t } \r", true},
		{"meta object", `,"params":{"_meta":{"synthetic":1}}`, true},
		{"nonempty object", `,"params":{"unexpected":true}`, false},
		{"meta string", `,"params":{"_meta":"x"}`, false},
		{"null", `,"params":null`, false},
		{"array", `,"params":[]`, false},
		{"string", `,"params":""`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := initialize + `{"jsonrpc":"2.0","method":"notifications/initialized"` + tt.params + "}\n"
			input += `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n"
			input += mcpTestCall(2, "health", map[string]any{})
			responses, _, err := mcpTestServe(t, mcpTestServer(t), input)
			if err != nil || len(responses) != 3 {
				t.Fatalf("MCP handshake: %v, %d responses", err, len(responses))
			}
			if responses[0].Error != nil {
				t.Fatal("initialization failed")
			}
			for _, response := range responses[1:] {
				if (response.Error == nil) != tt.ready {
					t.Fatalf("notification readiness = %t, want %t", response.Error == nil, tt.ready)
				}
			}
		})
	}
}

func TestMCPAllowlistAndForbiddenMethods(t *testing.T) {
	server := mcpTestServer(t)
	calls := 0
	server.read = func(string, string) (store.Metadata, error) {
		calls++
		return store.Metadata{}, errors.New("synthetic-provider-stderr-sentinel")
	}
	input := mcpTestInitialize
	for _, method := range []string{"get", "stash", "run", "exec", "import", "export", "rotate", "rename", "delete", "resources/read", "resources/list", "prompts/list", "unknown"} {
		input += `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{"reference":"libsecret:synthetic","value":"synthetic-secret-sentinel","argv":"synthetic-child-argv-sentinel"}}` + "\n"
		input += mcpTestCall(2, method, map[string]any{"reference": "libsecret:synthetic"})
	}
	for _, ref := range []string{"libsecret:synthetic-other", "libsecret:../synthetic", "LIBSECRET:synthetic", "keychain:synthetic", "file:" + filepath.Join(testutil.TempDir(t), "outside.secret"), "synthetic"} {
		input += mcpTestCall(3, "show", map[string]any{"reference": ref})
		input += mcpTestCall(4, "diff", map[string]any{"left": "libsecret:synthetic", "right": ref})
	}
	for _, arguments := range []map[string]any{
		{"reference": "libsecret:synthetic", "value": "synthetic-secret-sentinel"},
		{"reference": "libsecret:synthetic", "selectors": map[string]string{"bad-name": "prod"}},
		{"reference": "libsecret:synthetic", "left": "libsecret:synthetic"},
	} {
		input += mcpTestCall(5, "show", arguments)
	}
	input += mcpTestCall(6, "health", map[string]any{"reference": "libsecret:synthetic"})
	input += mcpTestCall(7, "list", map[string]any{"reference": "libsecret:synthetic"})
	responses, output, err := mcpTestServe(t, server, input)
	if err != nil || calls != 0 {
		t.Fatalf("forbidden method or reference read metadata: %v, %d calls", err, calls)
	}
	// Forbidden methods and tools are protocol errors; bad calls of a real tool
	// are tool errors.
	const protocolErrors = 1 + 2*13
	for index, response := range responses[1:] {
		if index+1 < protocolErrors {
			if response.Error == nil {
				t.Fatal("unsupported metadata request succeeded")
			}
		} else if _, failed := mcpTestText(t, response); !failed {
			t.Fatal("invalid metadata call succeeded")
		}
	}
	for _, sentinel := range []string{"synthetic-secret-sentinel", "synthetic-child-argv-sentinel", "synthetic-provider-stderr-sentinel", "outside.secret"} {
		if bytes.Contains(output, []byte(sentinel)) {
			t.Fatal("MCP echoed untrusted diagnostic or parameters")
		}
	}
	// Provider failures become fixed errors, not provider stderr.
	responses, output, err = mcpTestServe(t, server, mcpTestInitialize+mcpTestCall(1, "show", map[string]any{"reference": "libsecret:synthetic"}))
	if _, failed := mcpTestText(t, responses[1]); err != nil || calls != 1 || !failed || bytes.Contains(output, []byte("synthetic-provider-stderr-sentinel")) {
		t.Fatal("provider diagnostic escaped")
	}
}

func TestMCPConfigurationAndOwnership(t *testing.T) {
	for _, config := range []MCPConfig{
		{}, {Stores: []string{"libsecret:synthetic"}},
		{Enabled: true}, {Enabled: true, Stores: []string{"file:relative"}},
		{Enabled: true, Stores: []string{"libsecret:synthetic"}},
		{Enabled: true, Stores: []string{"libsecret:../escape"}, Directory: testutil.TempDir(t)},
		{Enabled: true, Stores: []string{"libsecret:synthetic", "libsecret:synthetic"}, Directory: testutil.TempDir(t)},
		{Enabled: true, Stores: []string{"file:" + filepath.Join(testutil.TempDir(t), "bad\npath")}},
	} {
		if _, err := NewMCPServer(config); err == nil {
			t.Fatal("invalid MCP configuration accepted")
		}
	}
	refs := []string{"libsecret:synthetic"}
	server, err := NewMCPServer(MCPConfig{Enabled: true, Stores: refs, Directory: testutil.TempDir(t)})
	if err != nil {
		t.Fatal(err)
	}
	refs[0] = "libsecret:outside"
	if server.references[0] != "libsecret:synthetic" || server.allowed["libsecret:outside"] {
		t.Fatal("allowlist aliases caller storage")
	}
	server.read = func(string, string) (store.Metadata, error) {
		metadata := syntheticMetadata([]byte("TOKEN=synthetic\n"))
		return metadata, nil
	}
	responses, _, err := mcpTestServe(t, server, mcpTestInitialize+mcpTestCall(1, "show", map[string]any{"reference": "libsecret:synthetic"}))
	if _, failed := mcpTestText(t, responses[1]); err != nil || !failed {
		t.Fatal("accepted metadata for a different reference")
	}
}

func TestMCPProtocolBoundsAndFraming(t *testing.T) {
	server := mcpTestServer(t)
	calls := 0
	server.read = func(string, string) (store.Metadata, error) { calls++; return store.Metadata{}, nil }
	for _, input := range []string{
		`{`, `[]`, `null`, `{"jsonrpc":"2.0","id":1,"method":"ping"} {}`,
		`{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"show","arguments":{"reference":"libsecret:synthetic","reference":"libsecret:outside"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"show","arguments":{"selectors":{"env":"prod","env":"dev"}}}}`,
		`{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, `{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":{"synthetic-sentinel":1},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","params":null}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","extra":"synthetic-sentinel"}`,
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xff\"}",
		`{"jsonrpc":"2.0","id":1,"method":"ping","params":` + strings.Repeat(`[`, 34) + `0` + strings.Repeat(`]`, 34) + `}`,
	} {
		responses, output, err := mcpTestServe(t, server, input+"\n")
		if err != nil || len(responses) != 1 || responses[0].Error == nil || calls != 0 {
			t.Fatalf("invalid frame accepted: %v", err)
		}
		if bytes.Contains(output, []byte("synthetic-sentinel")) {
			t.Fatal("invalid frame echoed")
		}
	}
	// Notifications, including forbidden methods, cause no output or metadata I/O.
	responses, _, err := mcpTestServe(t, server, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"get"}}`+"\n")
	if err != nil || len(responses) != 0 || calls != 0 {
		t.Fatal("notification invoked store")
	}
	for _, size := range []int{MaxMCPInputBytes, MaxMCPInputBytes + 1} {
		frame := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
		frame += strings.Repeat(" ", size-len(frame))
		responses, output, err := mcpTestServe(t, server, frame+"\n")
		if size == MaxMCPInputBytes {
			if err != nil || len(responses) != 1 || responses[0].Error != nil {
				t.Fatal("exact input ceiling rejected")
			}
		} else if !errors.Is(err, ErrMCPProtocol) || len(output) == 0 {
			t.Fatal("oversized input not rejected")
		}
	}
	responses, _, err = mcpTestServe(t, server, `{"jsonrpc":"2.0","id":"opaque_1","method":"ping"}`)
	if err != nil || len(responses) != 1 || responses[0].Error != nil {
		t.Fatal("final EOF frame rejected")
	}
	// Metadata tools are unavailable until the handshake completes.
	responses, _, err = mcpTestServe(t, server, mcpTestCall(1, "health", map[string]any{}))
	if err != nil || responses[0].Error == nil {
		t.Fatal("uninitialized tools allowed")
	}
}

type mcpFailWriter struct{}

func (mcpFailWriter) Write([]byte) (int, error) { return 0, errors.New("synthetic-output-error") }

type mcpShortWriter struct{}

func (mcpShortWriter) Write(data []byte) (int, error) { return len(data) - 1, nil }

type mcpFailReader struct{}

func (mcpFailReader) Read([]byte) (int, error) { return 0, errors.New("synthetic-input-error") }

func TestMCPTransportAndResponseBounds(t *testing.T) {
	server := mcpTestServer(t)
	for _, writer := range []io.Writer{mcpFailWriter{}, mcpShortWriter{}} {
		if err := server.Serve(strings.NewReader(mcpTestInitialize), writer); !errors.Is(err, ErrMCPIO) {
			t.Fatal("write failure lost")
		}
	}
	if err := server.Serve(mcpFailReader{}, io.Discard); !errors.Is(err, ErrMCPIO) {
		t.Fatal("read failure lost")
	}
	if err := (*MCPServer)(nil).Serve(strings.NewReader(""), io.Discard); !errors.Is(err, ErrMCPDisabled) {
		t.Fatal("nil MCP enabled")
	}
	var output bytes.Buffer
	for _, batch := range []bool{false, true} {
		output.Reset()
		replies := []mcpResponse{mcpSuccess(json.RawMessage("1"), strings.Repeat("x", MaxMCPOutputBytes))}
		if err := writeMCP(&output, replies, batch); err != nil {
			t.Fatal(err)
		}
		if output.Len() > MaxMCPOutputBytes || !bytes.Contains(output.Bytes(), []byte("Metadata response exceeds limit")) || !bytes.Contains(output.Bytes(), []byte(`"id":1`)) {
			t.Fatal("output ceiling not enforced")
		}
	}
}

// TestMCPRequestIDs checks that every ID the specification allows comes back
// unchanged, and that a rejected request is still named when its ID is readable.
func TestMCPRequestIDs(t *testing.T) {
	ping := func(id string) string { return `{"jsonrpc":"2.0","id":` + id + `,"method":"ping"}` }
	for _, tt := range []struct {
		name, input, id string
		code            int
	}{
		{"zero", ping("0"), "0", 0},
		{"negative", ping("-1"), "-1", 0},
		{"large", ping("9007199254740993"), "9007199254740993", 0},
		{"empty string", ping(`""`), `""`, 0},
		{"punctuation", ping(`"ordinary.id/1"`), `"ordinary.id/1"`, 0},
		{"fraction", ping("1.5"), "", -32600},
		{"null", ping("null"), "", -32600},
		{"unknown field", `{"jsonrpc":"2.0","id":7,"method":"ping","extra":1}`, "7", -32600},
		{"duplicate argument", `{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"show","name":"show"}}`, `"a"`, -32600},
		{"no method", `{"jsonrpc":"2.0","id":7}`, "7", -32600},
		{"batch before 2025-03-26", `[` + ping("7") + `]`, "", -32600},
		{"truncated", `{"jsonrpc":"2.0","id":7`, "", -32700},
		{"two values", ping("7") + ping("8"), "", -32700},
		{"invalid UTF-8", ping("\"\xff\""), "", -32700},
	} {
		t.Run(tt.name, func(t *testing.T) {
			responses, output, err := mcpTestServe(t, mcpTestServer(t), tt.input+"\n")
			if err != nil || len(responses) != 1 {
				t.Fatalf("%d replies, %v", len(responses), err)
			}
			code := 0
			if responses[0].Error != nil {
				code = responses[0].Error.Code
			}
			if string(responses[0].ID) != tt.id || code != tt.code {
				t.Errorf("id %s, code %d, want %s and %d", responses[0].ID, code, tt.id, tt.code)
			}
			if bytes.Contains(output, []byte(`"id":null`)) {
				t.Error("null is not an MCP request ID")
			}
		})
	}
}

// TestMCPBatches covers revision 2025-03-26, the only one that defines batches.
func TestMCPBatches(t *testing.T) {
	ping := func(id string) string { return `{"jsonrpc":"2.0","id":` + id + `,"method":"ping"}` }
	const note = `{"jsonrpc":"2.0","method":"notifications/progress","params":{}}`
	many := strings.TrimSuffix(strings.Repeat(ping("1")+",", mcpBatchLimit+1), ",")
	for _, tt := range []struct{ name, version, input, want string }{
		{"mixed", mcpBatchVersion, `[` + ping("1") + `,` + note + `,` + ping(`"b"`) + `]`, `[{"jsonrpc":"2.0","id":1,"result":{}},{"jsonrpc":"2.0","id":"b","result":{}}]`},
		{"notifications only", mcpBatchVersion, `[` + note + `]`, ``},
		{"one bad message", mcpBatchVersion, ` [1,` + ping("2") + `]`, `[{"jsonrpc":"2.0","error":{"code":-32600,"message":"Invalid metadata protocol request"}},{"jsonrpc":"2.0","id":2,"result":{}}]`},
		{"duplicate field", mcpBatchVersion, `[{"jsonrpc":"2.0","id":1,"method":"ping","method":"ping"},` + ping("2") + `]`, `[{"jsonrpc":"2.0","id":1,"error":{"code":-32600,"message":"Invalid metadata protocol request"}},{"jsonrpc":"2.0","id":2,"result":{}}]`},
		{"initialize again", mcpBatchVersion, `[` + strings.TrimSpace(mcpTestInitialize[:strings.Index(mcpTestInitialize, "\n")]) + `]`, `[{"jsonrpc":"2.0","id":0,"error":{"code":-32602,"message":"Invalid metadata protocol parameters"}}]`},
		{"empty", mcpBatchVersion, `[]`, `{"jsonrpc":"2.0","error":{"code":-32600,"message":"Invalid metadata protocol request"}}`},
		{"too many", mcpBatchVersion, `[` + many + `]`, `{"jsonrpc":"2.0","error":{"code":-32600,"message":"Invalid metadata protocol request"}}`},
		{"truncated", mcpBatchVersion, `[` + ping("1"), `{"jsonrpc":"2.0","error":{"code":-32700,"message":"Invalid metadata protocol input"}}`},
		{"later revision", "2025-06-18", `[` + ping("1") + `]`, `{"jsonrpc":"2.0","error":{"code":-32600,"message":"Invalid metadata protocol request"}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			initialize := strings.Replace(mcpTestInitialize, "2025-06-18", tt.version, 1)
			var output bytes.Buffer
			if err := mcpTestServer(t).Serve(strings.NewReader(initialize+tt.input+"\n"), &output); err != nil {
				t.Fatal(err)
			}
			_, got, _ := strings.Cut(output.String(), "\n")
			if strings.TrimSuffix(got, "\n") != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestCompletionAndMCPNeverFetchProviderValues(t *testing.T) {
	dir := testutil.TempDir(t)
	if runtime.GOOS != "windows" {
		tools := filepath.Join(dir, "tools")
		if err := testutil.Mkdir(tools, 0700); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(dir, "provider-called")
		for _, name := range []string{"security", "secret-tool"} {
			if err := testutil.WriteFile(filepath.Join(tools, name), []byte("#!/bin/sh\nprintf called > \"$SYNTH_ITEM7_PROVIDER_MARKER\"\nprintf synthetic-provider-stderr-sentinel >&2\nexit 1\n"), 0700); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("PATH", tools)
		t.Setenv("SYNTH_ITEM7_PROVIDER_MARKER", marker)
		t.Cleanup(func() {
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Error("names-only feature invoked a value provider")
			}
		})
	}
	for _, backend := range []string{"libsecret", "keychain"} {
		manifest := []byte("secret-manifest-v1\nbackend=" + backend + "\nTOKEN\t\t0123456789abcdef0123456789abcdef\n")
		if err := testutil.WriteFile(filepath.Join(dir, "synthetic.keys"), manifest, 0600); err != nil {
			t.Fatal(err)
		}
		ref := backend + ":synthetic"
		metadata, err := ReadMetadata(ref, dir)
		if err != nil {
			t.Fatal(err)
		}
		if keys, err := Complete(CompletionRequest{Flag: "--key"}, []store.Metadata{metadata}); err != nil || !reflect.DeepEqual(keys, []string{"TOKEN"}) {
			t.Fatal("provider key completion")
		}
		server, err := NewMCPServer(MCPConfig{Enabled: true, Stores: []string{ref}, Directory: dir})
		if err != nil {
			t.Fatal(err)
		}
		input := mcpTestInitialize + mcpTestCall(1, "list", map[string]any{}) + mcpTestCall(2, "show", map[string]any{"reference": ref}) + mcpTestCall(3, "diff", map[string]any{"left": ref, "right": ref}) + mcpTestCall(4, "health", map[string]any{})
		responses, output, err := mcpTestServe(t, server, input)
		if err != nil || len(responses) != 5 {
			t.Fatal("provider metadata MCP")
		}
		for _, response := range responses {
			if response.Error != nil {
				t.Fatal("provider metadata method failed")
			}
		}
		for _, response := range responses[1:] {
			if _, failed := mcpTestText(t, response); failed {
				t.Fatal("provider metadata tool failed")
			}
		}
		if bytes.Contains(output, []byte("synthetic-provider-stderr-sentinel")) {
			t.Fatal("provider stderr in MCP")
		}
	}
	// File values are parsed privately and never affect metadata responses.
	path := filepath.Join(dir, "synthetic.secret")
	ref := "file:" + path
	server, err := NewMCPServer(MCPConfig{Enabled: true, Stores: []string{ref}})
	if err != nil {
		t.Fatal(err)
	}
	var previous []byte
	for _, value := range [][]byte{[]byte("synthetic-secret-sentinel"), []byte("changed-longer-synthetic-secret-sentinel")} {
		data := append(append([]byte("TOKEN="), value...), '\n')
		if err := testutil.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		_, output, err := mcpTestServe(t, server, mcpTestInitialize+mcpTestCall(1, "list", map[string]any{}))
		if err != nil || bytes.Contains(output, value) {
			t.Fatal("file value exposed by MCP")
		}
		if previous != nil && !bytes.Equal(previous, output) {
			t.Fatal("changing values changed MCP metadata")
		}
		previous = append([]byte(nil), output...)
	}
}

func FuzzMCPProtocol(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"get","params":{"value":"synthetic"}}`))
	for _, params := range []string{`{"_meta":{"progressToken":1}}`, `{"_meta":null}`, `{"_meta":{},"_meta":{}}`, `{"name":"list","arguments":{},"_meta":{"progressToken":"a"}}`} {
		f.Add([]byte(mcpTestInitialize + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":` + params + "}\n" + `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":` + params + "}\n"))
	}
	for _, params := range []string{
		`{"name":"show","arguments":{}}`,
		`{"name":"show","arguments":{"reference":"libsecret:outside"}}`,
		`{"name":"show","arguments":{"reference":["libsecret:synthetic"]}}`,
		`{"name":"show","arguments":{"reference":"libsecret:synthetic","selectors":{"env":"prod"}}}`,
		`{"name":"show","arguments":{"reference":"libsecret:synthetic","selectors":{"bad-name":1}}}`,
		`{"name":"diff","arguments":{"left":"libsecret:synthetic","right":"libsecret:synthetic","left_selectors":{"env":"dev"},"right_selectors":null}}`,
		`{"name":"list","arguments":{"reference":"libsecret:synthetic"},"task":{"ttl":1}}`,
		`{"name":"health","arguments":[],"task":1}`,
	} {
		f.Add([]byte(mcpTestInitialize + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":` + params + "}\n"))
	}
	f.Add([]byte(`{"jsonrpc":"2.0","id":"probe","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}` + "\n" + mcpTestInitialize))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxMCPInputBytes+1 {
			t.Skip()
		}
		server := &MCPServer{references: []string{"libsecret:synthetic"}, allowed: map[string]bool{"libsecret:synthetic": true}, read: func(reference, directory string) (store.Metadata, error) {
			if reference != "libsecret:synthetic" {
				t.Fatal("protocol expanded the configured allowlist")
			}
			return store.Metadata{Version: 1, Reference: reference, Backend: "libsecret", Records: []store.MetadataRecord{}}, nil
		}}
		var output bytes.Buffer
		_ = server.Serve(bytes.NewReader(data), &output)
		decoder := json.NewDecoder(&output)
		for decoder.More() {
			var response mcpResponse
			if err := decoder.Decode(&response); err != nil {
				t.Fatal("invalid response JSON")
			}
		}
	})
}

func TestMCPInitializeAcceptsClientExtensions(t *testing.T) {
	for _, tt := range []struct {
		name   string
		params string
		ok     bool
	}{
		{"current client fields", `{"protocolVersion":"2025-11-25","capabilities":{"roots":{}},"clientInfo":{"name":"claude-code","version":"2.1","title":"Claude","websiteUrl":"https://example.invalid","icons":[]},"_meta":{"progressToken":1}}`, true},
		{"missing client name", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"version":"1"}}`, false},
		{"non-string client name", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":7}}`, false},
		{"missing protocol version", `{"capabilities":{},"clientInfo":{"name":"c"}}`, false},
		{"null meta", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c"},"_meta":null}`, true},
		{"unknown top-level field", `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c"},"unexpected":true}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := `{"jsonrpc":"2.0","id":0,"method":"initialize","params":` + tt.params + "}\n"
			responses, _, err := mcpTestServe(t, mcpTestServer(t), input)
			if err != nil || len(responses) != 1 {
				t.Fatalf("initialize: %v, %d responses", err, len(responses))
			}
			if (responses[0].Error == nil) != tt.ok {
				t.Fatalf("accepted = %v, want %v", responses[0].Error == nil, tt.ok)
			}
		})
	}
}

func TestMCPClientMeta(t *testing.T) {
	methods := []struct{ method, fields string }{
		{"ping", ""}, {"tools/list", ""}, {"tools/call", `"name":"health","arguments":{}`}, {"tools/call", `"name":"list"`},
	}
	for _, tt := range []struct {
		name, fields string
		ok           bool
	}{
		{"progress token", `"_meta":{"progressToken":"synthetic-meta-sentinel"}`, true},
		{"empty", `"_meta":{}`, true},
		{"nested", `"_meta": { "a":{"b":[1,null]} }`, true},
		{"null", `"_meta":null`, true},
		{"string", `"_meta":"synthetic-meta-sentinel"`, false},
		{"array", `"_meta":[]`, false},
		{"number", `"_meta":1`, false},
		{"duplicate", `"_meta":{},"_meta":{}`, false},
		{"duplicate inside", `"_meta":{"a":1,"a":2}`, false},
		{"other case", `"_META":{}`, false},
		{"unknown sibling", `"_meta":{},"synthetic-meta-sentinel":1`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, call := range methods {
				params := tt.fields
				if call.fields != "" {
					params = call.fields + "," + params
				}
				input := mcpTestInitialize + `{"jsonrpc":"2.0","id":1,"method":"` + call.method + `","params":{` + params + "}}\n"
				responses, output, err := mcpTestServe(t, mcpTestServer(t), input)
				if err != nil || len(responses) != 2 {
					t.Fatalf("%s: %v, %d responses", call.method, err, len(responses))
				}
				if (responses[1].Error == nil) != tt.ok {
					t.Errorf("%s accepted = %t, want %t", call.method, !tt.ok, tt.ok)
				}
				if bytes.Contains(output, []byte("synthetic-meta-sentinel")) || bytes.Contains(output, []byte("_meta")) {
					t.Errorf("%s echoed _meta", call.method)
				}
			}
		})
	}
	// _meta does not raise the frame limit and never counts as a tool argument.
	oversized := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":{"a":"` + strings.Repeat("x", MaxMCPInputBytes) + `"}}}` + "\n"
	if _, _, err := mcpTestServe(t, mcpTestServer(t), oversized); !errors.Is(err, ErrMCPProtocol) {
		t.Error("oversized _meta accepted")
	}
	responses, _, err := mcpTestServe(t, mcpTestServer(t), mcpTestInitialize+mcpTestCall(1, "list", map[string]any{"_meta": map[string]any{}}))
	if _, failed := mcpTestText(t, responses[1]); err != nil || !failed {
		t.Error("_meta accepted as a tool argument")
	}
}

func TestMCPInitializeResult(t *testing.T) {
	for _, tt := range []struct{ requested, want string }{
		{"2024-11-05", "2024-11-05"},
		{"2025-03-26", "2025-03-26"},
		{"2025-06-18", "2025-06-18"},
		{"2025-11-25", "2025-11-25"},
		{"2026-07-28", "2025-11-25"},
		{"synthetic-version-sentinel", "2025-11-25"},
	} {
		for _, release := range []struct{ configured, want string }{{"1.2.3", "1.2.3"}, {"", "dev"}} {
			server, err := NewMCPServer(MCPConfig{Enabled: true, Stores: []string{"libsecret:synthetic"}, Directory: testutil.TempDir(t), Version: release.configured})
			if err != nil {
				t.Fatal(err)
			}
			input := `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"` + tt.requested + `","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}` + "\n"
			_, output, err := mcpTestServe(t, server, input)
			var response struct {
				Result struct {
					ProtocolVersion string
					ServerInfo      struct{ Name, Version string }
					Instructions    string
				}
			}
			if err != nil || json.Unmarshal(output, &response) != nil {
				t.Fatalf("initialize: %v", err)
			}
			got := response.Result
			if got.ProtocolVersion != tt.want || got.ServerInfo.Name != "secret-metadata" || got.ServerInfo.Version != release.want || got.Instructions != mcpInstructions {
				t.Errorf("%s: unexpected initialize result %+v", tt.requested, got)
			}
			if bytes.Contains(output, []byte("sentinel")) {
				t.Error("initialize echoed the requested version")
			}
		}
	}
}

// Clients load these texts into the model's context, so their size is a contract.
func TestMCPContextBudget(t *testing.T) {
	if words := len(strings.Fields(mcpInstructions)); words > 110 {
		t.Errorf("instructions have %d words, want at most 110", words)
	}
	for _, want := range []string{"secret run -f STORE --key KEY -- CMD", "secret stash STORE KEY", "file:/abs/path/", "never ask for one in chat", "--age-identity PATH"} {
		if !strings.Contains(mcpInstructions, want) {
			t.Errorf("instructions lack %q", want)
		}
	}
	data, err := json.Marshal(struct {
		Tools []mcpTool `json:"tools"`
	}{metadataTools()})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("tools/list result: %d bytes", len(data))
	if len(data) > 2500 {
		t.Errorf("tools/list result has %d bytes, want at most 2500", len(data))
	}
	for _, tool := range metadataTools() {
		var schema struct {
			Properties map[string]struct{ Description string }
		}
		if json.Unmarshal(tool.InputSchema, &schema) != nil || tool.Description == "" {
			t.Fatalf("%s: invalid schema or no description", tool.Name)
		}
		for name, property := range schema.Properties {
			if !strings.Contains(property.Description, "for example") {
				t.Errorf("%s.%s has no example", tool.Name, name)
			}
		}
	}
}

func TestMCPToolErrors(t *testing.T) {
	const ok, tied, broken = "libsecret:ok", "libsecret:tied", "libsecret:broken"
	const sentinel = "synthetic-sentinel"
	list, show, diff := mcpUsage("list"), mcpUsage("show"), mcpUsage("diff")
	for _, tt := range []struct {
		name, tool, arguments string
		want                  string // the isError text; empty for success
		code                  int    // the protocol error code, if any
		reads                 int
	}{
		{"list", "list", `{}`, "", 0, 3},
		{"list with argument", "list", `{"synthetic-sentinel":1}`, list, 0, 0},
		{"health with argument", "health", `{"reference":"libsecret:ok"}`, list, 0, 0},
		{"show", "show", `{"reference":"libsecret:ok","selectors":{"env":"prod"}}`, "", 0, 1},
		{"show null selectors", "show", `{"reference":"libsecret:ok","selectors":null}`, "", 0, 1},
		{"show missing reference", "show", `{}`, show, 0, 0},
		{"show null reference", "show", `{"reference":null}`, show, 0, 0},
		{"show reference type", "show", `{"reference":["synthetic-sentinel"]}`, show, 0, 0},
		{"show unknown argument", "show", `{"reference":"libsecret:ok","synthetic-sentinel":"synthetic-sentinel"}`, show, 0, 0},
		{"show other case", "show", `{"Reference":"libsecret:ok"}`, show, 0, 0},
		{"show selector type", "show", `{"reference":"libsecret:ok","selectors":"synthetic-sentinel"}`, mcpSelectors, 0, 0},
		{"show selector value type", "show", `{"reference":"libsecret:ok","selectors":{"env":7}}`, mcpSelectors, 0, 0},
		{"show selector name", "show", `{"reference":"libsecret:ok","selectors":{"synthetic-sentinel":"prod"}}`, mcpSelectors, 0, 0},
		{"show not allowed", "show", `{"reference":"libsecret:synthetic-sentinel"}`, mcpNotAllowed, 0, 0},
		{"show unreadable", "show", `{"reference":"libsecret:broken"}`, "The store" + mcpUnreadable, 0, 1},
		{"show ambiguous", "show", `{"reference":"libsecret:tied","selectors":{"env":"prod","region":"eu"}}`, mcpAmbiguous, 0, 1},
		{"diff", "diff", `{"left":"libsecret:ok","right":"libsecret:tied"}`, "", 0, 2},
		{"diff missing right", "diff", `{"left":"libsecret:ok"}`, diff, 0, 0},
		{"diff unknown argument", "diff", `{"left":"libsecret:ok","right":"libsecret:ok","selectors":{"env":"synthetic-sentinel"}}`, diff, 0, 0},
		{"diff selectors", "diff", `{"left":"libsecret:ok","right":"libsecret:ok","right_selectors":{"env":"synthetic sentinel"}}`, mcpSelectors, 0, 0},
		{"diff right not allowed", "diff", `{"left":"libsecret:ok","right":"libsecret:synthetic-sentinel"}`, mcpNotAllowed, 0, 0},
		{"diff left unreadable", "diff", `{"left":"libsecret:broken","right":"libsecret:ok"}`, "The left store" + mcpUnreadable, 0, 1},
		{"diff right unreadable", "diff", `{"left":"libsecret:ok","right":"libsecret:broken"}`, "The right store" + mcpUnreadable, 0, 2},
		{"diff ambiguous", "diff", `{"left":"libsecret:ok","right":"libsecret:tied","right_selectors":{"env":"prod","region":"eu"}}`, mcpAmbiguous, 0, 2},
		{"unknown tool", "synthetic-sentinel", `{}`, "", -32602, 0},
		{"arguments array", "show", `["synthetic-sentinel"]`, "", -32602, 0},
		{"arguments null", "list", `null`, "", -32602, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server, err := NewMCPServer(MCPConfig{Enabled: true, Stores: []string{ok, tied, broken}, Directory: testutil.TempDir(t)})
			if err != nil {
				t.Fatal(err)
			}
			reads := 0
			server.read = func(reference, _ string) (store.Metadata, error) {
				reads++
				if reference == broken {
					return store.Metadata{}, errors.New(sentinel)
				}
				records := []store.MetadataRecord{{Key: "TOKEN", Labels: map[string]string{"env": "prod"}, Account: strings.Repeat("0", 32)}}
				if reference == tied {
					records = append(records, store.MetadataRecord{Key: "TOKEN", Labels: map[string]string{"region": "eu"}, Account: strings.Repeat("1", 32)})
				}
				return store.Metadata{Version: 1, Reference: reference, Backend: "libsecret", Records: records}, nil
			}
			input := mcpTestInitialize + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tt.tool + `","arguments":` + tt.arguments + "}}\n"
			responses, output, err := mcpTestServe(t, server, input)
			if err != nil || len(responses) != 2 {
				t.Fatalf("session: %v, %d responses", err, len(responses))
			}
			if reads != tt.reads {
				t.Errorf("%d metadata reads, want %d", reads, tt.reads)
			}
			if bytes.Contains(output, []byte("sentinel")) {
				t.Errorf("response echoed input or a store error: %s", output)
			}
			if tt.code != 0 {
				if responses[1].Error == nil || responses[1].Error.Code != tt.code {
					t.Fatalf("got %+v, want protocol error %d", responses[1].Error, tt.code)
				}
				return
			}
			text, failed := mcpTestText(t, responses[1])
			if failed != (tt.want != "") || failed && text != tt.want {
				t.Errorf("isError = %t, text %q, want %q", failed, text, tt.want)
			}
		})
	}
}

func TestMCPListPartial(t *testing.T) {
	const first, second = "libsecret:first", "libsecret:second"
	for _, tt := range []struct {
		name        string
		broken      map[string]bool
		stores      []string
		unavailable []string
	}{
		{"all readable", nil, []string{first, second}, []string{}},
		{"one unreadable", map[string]bool{first: true}, []string{second}, []string{first}},
		{"none readable", map[string]bool{first: true, second: true}, nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server, err := NewMCPServer(MCPConfig{Enabled: true, Stores: []string{first, second}, Directory: testutil.TempDir(t)})
			if err != nil {
				t.Fatal(err)
			}
			server.read = func(reference, _ string) (store.Metadata, error) {
				if tt.broken[reference] {
					return store.Metadata{}, errors.New("synthetic-sentinel")
				}
				return store.Metadata{Version: 1, Reference: reference, Backend: "libsecret", Records: []store.MetadataRecord{}}, nil
			}
			responses, output, err := mcpTestServe(t, server, mcpTestInitialize+mcpTestCall(1, "list", map[string]any{}))
			if err != nil || bytes.Contains(output, []byte("sentinel")) {
				t.Fatalf("list: %v", err)
			}
			text, failed := mcpTestText(t, responses[1])
			if tt.stores == nil {
				if !failed || text != mcpNoneRead {
					t.Fatalf("isError = %t, text %q", failed, text)
				}
				return
			}
			var got mcpInventory
			if failed || json.Unmarshal([]byte(text), &got) != nil || got.Version != store.MetadataVersion {
				t.Fatalf("invalid list result %q", text)
			}
			var stores []string
			for _, item := range got.Stores {
				stores = append(stores, item.Reference)
			}
			if !reflect.DeepEqual(stores, tt.stores) || !reflect.DeepEqual(got.Unavailable, tt.unavailable) {
				t.Errorf("stores %v, unavailable %v", stores, got.Unavailable)
			}
		})
	}
	// The CLI document shares Inventory and must not gain the MCP field.
	data, err := json.Marshal(Inventory{Version: 1, Stores: []InventoryStore{}})
	if err != nil || string(data) != `{"version":1,"stores":[]}` {
		t.Errorf("CLI inventory JSON changed: %s", data)
	}
}

func TestMCPResultTooLarge(t *testing.T) {
	server := mcpTestServer(t)
	server.read = func(reference, _ string) (store.Metadata, error) {
		record := store.MetadataRecord{Key: strings.Repeat("K", 1024), Account: strings.Repeat("0", 32)}
		records := make([]store.MetadataRecord, MaxMCPOutputBytes/2/1024)
		for index := range records {
			records[index] = record
		}
		return store.Metadata{Version: 1, Reference: reference, Backend: "libsecret", Records: records}, nil
	}
	reference := server.references[0]
	responses, _, err := mcpTestServe(t, server, mcpTestInitialize+mcpTestCall(1, "list", map[string]any{})+mcpTestCall(2, "show", map[string]any{"reference": reference}))
	if err != nil {
		t.Fatal(err)
	}
	var got mcpInventory
	if text, failed := mcpTestText(t, responses[1]); failed || json.Unmarshal([]byte(text), &got) != nil || len(got.Stores) != 0 || !reflect.DeepEqual(got.Unavailable, server.references) {
		t.Errorf("list does not name the oversized store: %.80s", text)
	}
	if text, failed := mcpTestText(t, responses[2]); !failed || text != mcpTooLarge {
		t.Error("oversized result is not a tool error")
	}
}

// TestMCPLargeStoreKeepsOthers fills the result with one store and checks that the
// stores around it are still listed.
func TestMCPLargeStoreKeepsOthers(t *testing.T) {
	names := []string{"libsecret:before", "libsecret:large", "libsecret:after"}
	server, err := NewMCPServer(MCPConfig{Enabled: true, Stores: names, Directory: testutil.TempDir(t)})
	if err != nil {
		t.Fatal(err)
	}
	server.read = func(reference, _ string) (store.Metadata, error) {
		records := []store.MetadataRecord{{Key: "TOKEN", Account: strings.Repeat("0", 32)}}
		if reference == "libsecret:large" {
			for index := 0; index < 45000; index++ {
				records = append(records, store.MetadataRecord{Key: fmt.Sprintf("K%d", index), Account: strings.Repeat("0", 32)})
			}
		}
		return store.Metadata{Version: 1, Reference: reference, Backend: "libsecret", Records: records}, nil
	}
	responses, output, err := mcpTestServe(t, server, mcpTestInitialize+mcpTestCall(1, "list", map[string]any{}))
	if err != nil || len(output) > MaxMCPOutputBytes {
		t.Fatalf("%d bytes, %v", len(output), err)
	}
	text, failed := mcpTestText(t, responses[1])
	var got mcpInventory
	if failed || json.Unmarshal([]byte(text), &got) != nil {
		t.Fatalf("list failed: %.80s", text)
	}
	if len(got.Stores) != 2 || got.Stores[0].Reference != names[0] || got.Stores[1].Reference != names[2] || !reflect.DeepEqual(got.Unavailable, names[1:2]) {
		t.Errorf("%d stores listed, unavailable %v", len(got.Stores), got.Unavailable)
	}
}

// Specification 2025-11-25 requires a server without the tasks capability to
// ignore task metadata, and clients of later revisions probe before initialize.
func TestMCPNewerClients(t *testing.T) {
	for _, tt := range []struct {
		name, task string
		ok         bool
	}{
		{"task", `{"ttl":60000,"synthetic-sentinel":1}`, true},
		{"empty", `{}`, true},
		{"string", `"synthetic-sentinel"`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := mcpTestInitialize + `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"health","arguments":{},"task":` + tt.task + "}}\n"
			responses, output, err := mcpTestServe(t, mcpTestServer(t), input)
			if err != nil || (responses[1].Error == nil) != tt.ok || bytes.Contains(output, []byte("sentinel")) {
				t.Fatalf("task metadata: %v, %+v", err, responses[1].Error)
			}
		})
	}
	probe := `{"jsonrpc":"2.0","id":9,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}` + "\n"
	responses, _, err := mcpTestServe(t, mcpTestServer(t), probe+mcpTestInitialize+mcpTestCall(1, "health", map[string]any{}))
	if err != nil || len(responses) != 3 || responses[0].Error == nil || responses[0].Error.Code != -32601 || responses[1].Error != nil || responses[2].Error != nil {
		t.Fatal("a discovery probe prevents the initialize fallback")
	}
}
