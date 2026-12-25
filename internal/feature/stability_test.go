package feature

import (
	"encoding/json"
	"regexp"
	"slices"
	"testing"

	"github.com/avhn/secret/internal/testutil"
)

// docs/stability.md promises the MCP tools, their arguments and the protocol
// revisions. The golden transcript covers the results.
func TestStabilityMCP(t *testing.T) {
	promised := testutil.StabilityTable(t, "MCP")
	for _, tool := range metadataTools() {
		arguments, found := promised[tool.Name]
		if !found {
			t.Errorf("%s is missing from docs/stability.md", tool.Name)
			continue
		}
		var schema struct {
			Properties map[string]json.RawMessage `json:"properties"`
		}
		if err := json.Unmarshal(tool.InputSchema, &schema); err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for name := range schema.Properties {
			got = append(got, name)
		}
		want := slices.Clone(arguments)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: the program has %q, docs/stability.md %q", tool.Name, got, want)
		}
		delete(promised, tool.Name)
	}
	for name := range promised {
		t.Errorf("docs/stability.md promises the tool %s, which does not exist", name)
	}

	revisions := regexp.MustCompile(`\b20\d\d-\d\d-\d\d\b`).FindAllString(testutil.StabilitySection(t, "MCP"), -1)
	if len(revisions) != 4 {
		t.Fatalf("docs/stability.md names %d protocol revisions, want 4", len(revisions))
	}
	for _, revision := range revisions {
		session := mcpSession{server: &MCPServer{}}
		params, _ := json.Marshal(map[string]any{
			"protocolVersion": revision, "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test", "version": "1"},
		})
		session.initialize(mcpRequest{ID: json.RawMessage("1"), Params: params})
		if session.version != revision {
			t.Errorf("asked for protocol revision %s, got %q", revision, session.version)
		}
	}
}
