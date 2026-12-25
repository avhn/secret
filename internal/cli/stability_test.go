package cli

import (
	"reflect"
	"slices"
	"testing"

	"github.com/avhn/secret/internal/feature"
	"github.com/avhn/secret/internal/testutil"
)

// docs/stability.md promises commands and options. A command or option that
// disappears fails here, and so does a new one that the page does not mention.
func TestStabilityCommands(t *testing.T) {
	promised := testutil.StabilityTable(t, "Commands and options")
	unpromised := []string{"hook", "register"}
	for _, page := range commandPages {
		options, found := promised[page.name]
		if slices.Contains(unpromised, page.name) {
			if found {
				t.Errorf("%s is listed as stable and as open to change", page.name)
			}
			continue
		}
		if !found {
			t.Errorf("%s is missing from docs/stability.md", page.name)
			continue
		}
		var got []string
		for _, option := range page.options {
			got = append(got, option.name())
		}
		want := slices.Clone(options)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: the program has %q, docs/stability.md %q", page.name, got, want)
		}
		delete(promised, page.name)
	}
	for name := range promised {
		t.Errorf("docs/stability.md promises %s, which does not exist", name)
	}
	// The older name of --audit-dir stays accepted, although help leaves it out.
	if _, _, err := featureOptions("audit", []string{"--directory", t.TempDir()}); err != nil {
		t.Errorf("audit --directory: %v", err)
	}
}

func TestStabilityJSON(t *testing.T) {
	examples := testutil.StabilityExamples(t, "JSON")
	reports := []struct {
		name string
		kind reflect.Type
	}{
		{"list and show", reflect.TypeFor[feature.Inventory]()},
		{"diff", reflect.TypeFor[feature.MetadataDiff]()},
		{"doctor", reflect.TypeFor[feature.DoctorReport]()},
		{"audit", reflect.TypeFor[feature.AuditRecords]()},
	}
	if len(examples) != len(reports) {
		t.Fatalf("%d JSON examples, want %d", len(examples), len(reports))
	}
	for i, report := range reports {
		for _, problem := range testutil.SameJSONShape(examples[i], report.kind) {
			t.Errorf("%s: %s", report.name, problem)
		}
	}
}
