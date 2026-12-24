package feature

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/avhn/secret/internal/backend"
	"github.com/avhn/secret/internal/store"
	"github.com/avhn/secret/internal/testutil"
)

func TestCompatAuditLog(t *testing.T) {
	fixtures := testutil.NewCompat(t, "v0.6.3")
	log, err := OpenAudit(AuditConfig{Enabled: true, Directory: filepath.Join(fixtures.Root, "audit")})
	if err != nil {
		t.Fatal(err)
	}
	records, err := log.Query(AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(fixtures.Read(t, "audit/audit.jsonl"))), "\n")
	if len(records.Events) != len(lines) {
		t.Fatalf("%d events, want %d", len(records.Events), len(lines))
	}
	actions := map[store.OperatorAction]bool{}
	for i, line := range lines {
		data, err := json.Marshal(records.Events[i])
		if err != nil {
			t.Fatal(err)
		}
		testutil.JSONKeeps(t, "event", testutil.DecodeJSON(t, []byte(fixtures.Expand(line))), testutil.DecodeJSON(t, data))
		actions[records.Events[i].Action] = true
	}
	// Every action that v0.6.3 could write.
	for _, action := range []string{"register", "age-init", "age-rekey", "import", "export", "rotate", "rename", "delete"} {
		if !actions[store.OperatorAction(action)] {
			t.Errorf("no %s event", action)
		}
	}
}

// compatAnswer reduces a response to the fields that carry meaning: descriptions,
// instructions and the server's own release number are free to change.
func compatAnswer(t *testing.T, reply map[string]any) map[string]any {
	t.Helper()
	answer := map[string]any{"id": reply["id"]}
	if reply["error"] != nil {
		answer["refused"] = true
		return answer
	}
	result := reply["result"].(map[string]any)
	// Since v0.6.3 a refused tool call is a result with isError, not an error.
	if result["isError"] == true {
		answer["refused"] = true
		return answer
	}
	if content, ok := result["content"].([]any); ok {
		answer["content"] = testutil.DecodeJSON(t, []byte(content[0].(map[string]any)["text"].(string)))
		return answer
	}
	answer["result"] = result
	return answer
}

func TestCompatMCPTranscript(t *testing.T) {
	fixtures := testutil.NewCompat(t, "v0.6.3")
	directory := filepath.Join(fixtures.Root, "secrets")
	// Not fixtures.JSON: the requests are JSON inside strings.
	var sessions []struct {
		Version  string
		Requests []string
		Answers  []json.RawMessage
	}
	if err := json.Unmarshal(fixtures.Read(t, "mcp.json"), &sessions); err != nil || len(sessions) != 4 {
		t.Fatal("transcript", err)
	}
	stores := []string{"file:" + filepath.Join(directory, "app.secret"), "keychain:compat"}
	for _, session := range sessions {
		t.Run(session.Version, func(t *testing.T) {
			server, err := NewMCPServer(MCPConfig{Enabled: true, Stores: stores, Directory: directory})
			if err != nil {
				t.Fatal(err)
			}
			var input, output bytes.Buffer
			for _, request := range session.Requests {
				input.WriteString(fixtures.Expand(request) + "\n")
			}
			if err := server.Serve(&input, &output); err != nil {
				t.Fatal(err)
			}
			replies := strings.Split(strings.TrimSpace(output.String()), "\n")
			if len(replies) != len(session.Answers) {
				t.Fatalf("%d replies, want %d", len(replies), len(session.Answers))
			}
			for i, reply := range replies {
				old := testutil.DecodeJSON(t, []byte(fixtures.Expand(string(session.Answers[i])))).(map[string]any)
				// v0.6.3 offered 2025-06-18 for a version it did not know. The
				// current server knows this one and accepts it.
				if result, ok := old["result"].(map[string]any); ok && session.Version == "2025-11-25" && result["protocolVersion"] != nil {
					result["protocolVersion"] = session.Version
				}
				current := compatAnswer(t, testutil.DecodeJSON(t, []byte(reply)).(map[string]any))
				if old["refused"] != current["refused"] {
					t.Errorf("answer %d: refused %v is now %v", i, old["refused"], current["refused"])
				}
				testutil.JSONKeeps(t, "answer", old, current)
			}
		})
	}
}

// compatField is the length-prefixed field of the v0.6.3 age layout.
func compatField(out, data []byte) []byte {
	return append(binary.BigEndian.AppendUint32(out, uint32(len(data))), data...)
}

// The encoder below is written from the v0.6.3 source and deliberately shares no
// code with the current one. The repository holds no private key, so no age store
// can be a fixture.
func TestCompatAgeStore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix age filesystem")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(home, ".secrets")
	keys := filepath.Join(directory, ".age-keys")
	if err := os.MkdirAll(keys, 0700); err != nil {
		t.Fatal(err)
	}
	var identities []*age.X25519Identity
	var recipients []string
	var parsed []age.Recipient
	for range 2 {
		identity, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal("generate")
		}
		identities = append(identities, identity)
		recipients = append(recipients, identity.Recipient().String())
		parsed = append(parsed, identity.Recipient())
	}
	slices.Sort(recipients)

	manifest := "secret-manifest-v1\nbackend=age\n" +
		"TOKEN\t\t11111111111111111111111111111111\n" +
		"TOKEN\tenv=prod,region=eu\t22222222222222222222222222222222\n" +
		"SINGLE\t\t33333333333333333333333333333333\n"
	dotenv := "TOKEN=synthetic-age-token\n" +
		"[env=prod,region=eu]\nTOKEN=synthetic-age-prod\n" +
		"[]\nSINGLE='synthetic age quoted'\n"
	metadata := binary.BigEndian.AppendUint32(nil, uint32(len(recipients)))
	for _, recipient := range recipients {
		metadata = compatField(metadata, []byte(recipient))
	}
	metadata = compatField(metadata, []byte(manifest))
	prefix := compatField([]byte("secret-age-store-v1\n"), metadata)
	hash := sha256.Sum256(prefix)
	payload := compatField(append([]byte("secret-age-payload-v1\n"), hash[:]...), []byte(dotenv))
	envelope := bytes.NewBuffer(slices.Clone(prefix))
	writer, err := age.Encrypt(envelope, parsed...)
	if err != nil {
		t.Fatal("encrypt")
	}
	if _, err := writer.Write(payload); err != nil || writer.Close() != nil {
		t.Fatal("encrypt")
	}
	identity := filepath.Join(keys, "identity")
	if os.WriteFile(identity, []byte(identities[0].String()+"\n"), 0600) != nil || os.WriteFile(filepath.Join(directory, "sealed.secret.age"), envelope.Bytes(), 0600) != nil {
		t.Fatal("write fixture")
	}

	type record struct {
		Key, Labels, Account string
	}
	want := []record{
		{"TOKEN", "", strings.Repeat("1", 32)},
		{"TOKEN", "env=prod,region=eu", strings.Repeat("2", 32)},
		{"SINGLE", "", strings.Repeat("3", 32)},
	}
	names, err := ReadMetadata("age:sealed", directory)
	if err != nil {
		t.Fatal(err)
	}
	var got []record
	for _, item := range names.Records {
		got = append(got, record{item.Key, store.CanonicalLabels(item.Labels), item.Account})
	}
	if !reflect.DeepEqual(got, want) || names.Backend != "age" {
		t.Fatalf("names: %v", got)
	}
	snapshot, err := backend.AgeConfig{Home: home, SecretsDir: directory, IdentityFile: identity}.Read("age:sealed")
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	values := []string{"synthetic-age-token", "synthetic-age-prod", "synthetic age quoted"}
	if len(snapshot.Records) != len(want) {
		t.Fatalf("%d records", len(snapshot.Records))
	}
	for i, item := range snapshot.Records {
		if item.Key != want[i].Key || store.CanonicalLabels(item.Labels) != want[i].Labels || string(item.Value) != values[i] {
			t.Errorf("record %d differs", i)
		}
	}
}
