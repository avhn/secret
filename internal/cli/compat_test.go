package cli

import (
	"bytes"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/avhn/secret/internal/testutil"
)

// The invocations are the ones that v0.6.3 ran to write the reports.
func TestCompatReports(t *testing.T) {
	fixtures := testutil.NewCompat(t, "v0.6.3")
	t.Setenv("HOME", fixtures.Root)
	t.Setenv("SECRETS_DIR", filepath.Join(fixtures.Root, "secrets"))
	t.Setenv("SECRETS_ENV", filepath.Join(fixtures.Root, "absent"))
	invocations := fixtures.JSON(t, "reports/invocations.json").(map[string]any)
	run := func(t *testing.T, args ...string) []byte {
		t.Helper()
		var out, diagnostic bytes.Buffer
		if status := Main(args, nil, &out, &diagnostic); status != 0 {
			t.Fatalf("status %d: %s", status, diagnostic.String())
		}
		return out.Bytes()
	}
	for _, name := range []string{"list", "show", "show-env", "show-provider", "diff", "diff-stores", "audit", "doctor"} {
		t.Run(name, func(t *testing.T) {
			// Path modes and aliases are reported differently on Windows.
			if name == "doctor" && runtime.GOOS == "windows" {
				t.Skip("Unix doctor report")
			}
			var args []string
			for _, arg := range invocations[name].([]any) {
				args = append(args, arg.(string))
			}
			old := fixtures.JSON(t, "reports/"+name+".json")
			current := testutil.DecodeJSON(t, run(t, args...))
			if name == "doctor" {
				compatDoctor(t, old.(map[string]any), current.(map[string]any))
				return
			}
			if name == "list" {
				compatStoreOrder(old)
				compatStoreOrder(current)
			}
			testutil.JSONKeeps(t, name, old, current)
		})
	}
	// Each filter must select from the same log. Its ten events are a minute apart.
	auditDir := filepath.Join(fixtures.Root, "audit")
	for _, filter := range []struct {
		option, value string
		events        int
	}{
		{"--since", "2026-01-02T03:12:00Z", 2},
		{"--until", "2026-01-02T03:05:30Z", 2},
		{"--action", "import", 3},
		{"--target", "age:sealed", 3},
		{"--key", "OPTOKEN", 1},
		{"--outcome", "declined", 1},
		{"--limit", "4", 4},
	} {
		report := testutil.DecodeJSON(t, run(t, "audit", "--audit-dir", auditDir, "--format=json", filter.option, filter.value))
		if events := report.(map[string]any)["events"].([]any); len(events) != filter.events {
			t.Errorf("audit %s %s: %d events, want %d", filter.option, filter.value, len(events), filter.events)
		}
	}
	// The text report of show carries the value lengths.
	want := fixtures.Expand(string(fixtures.Read(t, "show.txt")))
	if got := string(run(t, "show", filepath.Join(fixtures.Root, "secrets", "app.secret"))); got != want {
		t.Errorf("show text:\n%s\nwant:\n%s", got, want)
	}
}

// compatStoreOrder sorts the stores of a list report and drops repeats. v0.6.3
// listed a store with a leading dot twice and first; it is now listed once and
// last, which the changelog records as a fix.
func compatStoreOrder(document any) {
	reference := func(store any) string {
		return strings.TrimPrefix(store.(map[string]any)["reference"].(string), "file:")
	}
	report := document.(map[string]any)
	stores := report["stores"].([]any)
	slices.SortStableFunc(stores, func(a, b any) int { return strings.Compare(reference(a), reference(b)) })
	report["stores"] = slices.CompactFunc(stores, func(a, b any) bool { return reference(a) == reference(b) })
}

// compatDoctor matches checks by kind and target, because rows may be added.
func compatDoctor(t *testing.T, old, current map[string]any) {
	t.Helper()
	testutil.JSONKeeps(t, "version", old["version"], current["version"])
	testutil.JSONKeeps(t, "candidates", old["candidates"], current["candidates"])
	identity := func(row map[string]any) string {
		kind, target := row["kind"].(string), row["target"].(string)
		// After v0.6.3 the trust check is about the launcher, not a milestone.
		if kind == "trust" && (target == "m4" || target == "launcher") {
			target = "launcher"
		}
		// The report comes from macOS; this row names the platform.
		if kind == "compatibility" {
			target = "platform"
		}
		return kind + " " + target
	}
	rows := map[string]map[string]any{}
	for _, row := range current["checks"].([]any) {
		row := row.(map[string]any)
		rows[identity(row)] = row
	}
	for _, row := range old["checks"].([]any) {
		row := row.(map[string]any)
		id := identity(row)
		kind := row["kind"].(string)
		// After v0.6.3 doctor omits these rows.
		if kind == "artifact" || kind == "checksum" {
			continue
		}
		next, ok := rows[id]
		if !ok {
			t.Errorf("check is gone: %s", id)
			continue
		}
		if _, ok := next["detail"].(string); !ok {
			t.Errorf("%s: no detail text", id)
		}
		// Which keystore programs exist depends on the machine.
		if kind == "backend" && !strings.Contains(row["target"].(string), ":") {
			if _, ok := next["status"].(string); !ok {
				t.Errorf("%s: no status text", id)
			}
			continue
		}
		testutil.JSONKeeps(t, id+".status", row["status"], next["status"])
	}
}
