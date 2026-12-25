package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/avhn/secret/internal/feature"
	"github.com/avhn/secret/internal/store"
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

// The commands with their own parsers must know the options that the table, and so
// the page, gives them. The others parse with the table itself. get checks for a
// terminal first, so tests/test-operator.py checks its options.
func TestStabilityParsers(t *testing.T) {
	isolateCLI(t)
	for _, name := range []string{"run", "exec", "clip", "stash", "show"} {
		for _, option := range findCommand(name).options {
			if status, _, diagnostic := runCLI(name, option.name()); status != 1 || !strings.Contains(diagnostic, option.name()+" needs a") {
				t.Errorf("%s %s without a value: status %d, %q", name, option.name(), status, diagnostic)
			}
		}
	}
}

func TestStabilityRepeatedOptions(t *testing.T) {
	_, text, _ := strings.Cut(testutil.StabilitySection(t, "Commands and options"), "These options can repeat:")
	text, _, found := strings.Cut(text, "`audit` takes `--key` once.")
	if !found {
		t.Fatal("docs/stability.md does not list the options that can repeat")
	}
	repeated := map[string]bool{}
	for _, page := range commandPages {
		for _, option := range page.options {
			if option.kind == "*" {
				repeated[option.name()] = true
			}
		}
	}
	for name := range repeated {
		if !strings.Contains(text, "`"+name+"`") {
			t.Errorf("docs/stability.md does not say that %s can repeat", name)
		}
	}
	if listed := strings.Count(text, "`") / 2; listed != len(repeated) {
		t.Errorf("docs/stability.md lists %d options that can repeat, the program has %d", listed, len(repeated))
	}
	// run and exec have their own parser, which must keep every value.
	launch, err := parseLaunch([]string{"-f", "a", "-f", "b", "--key", "A", "--key", "B", "--optional-key", "C", "--optional-key", "D",
		"--env", "dev", "--label", "region=eu", "--label", "tier=web", "--", "true"}, store.Locator{Home: "/synthetic", IsFile: func(string) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	if len(launch.files) != 2 || !slices.Equal(launch.required, []string{"A", "B"}) || !slices.Equal(launch.optional, []string{"C", "D"}) || len(launch.selectors) != 3 {
		t.Errorf("repeated options of run: %+v", launch)
	}
	for _, page := range commandPages {
		for _, option := range page.options {
			if repeated[option.name()] && option.kind != "*" && page.name+option.name() != "audit--key" {
				t.Errorf("%s %s cannot repeat", page.name, option.name())
			}
		}
	}
}

// docs/usage.md lists the promised environment variables. It would still describe a
// renamed one, so look for each in the source.
func TestStabilityEnvironment(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "usage.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, table, _ := strings.Cut(strings.ReplaceAll(string(page), "\r\n", "\n"), "\n## Environment variables\n")
	table, _, _ = strings.Cut(table, "\n## ")
	var source strings.Builder
	for _, dir := range []string{".", filepath.Join("..", "backend"), filepath.Join("..", "secure")} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no source in %s: %v", dir, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			text, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			source.Write(text)
		}
	}
	found := 0
	for _, row := range strings.Split(table, "\n") {
		cells := strings.Split(row, "|")
		if len(cells) != 5 || !strings.Contains(cells[2], "CLI") {
			continue
		}
		for i, name := range strings.Split(cells[1], "`") {
			if i%2 == 0 {
				continue
			}
			found++
			if !strings.Contains(source.String(), `"`+name+`"`) {
				t.Errorf("no code reads %s", name)
			}
		}
	}
	if found < 9 {
		t.Errorf("only %d variables found in docs/usage.md", found)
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
		for _, name := range testutil.OptionalJSON(report.kind) {
			if !strings.Contains(testutil.StabilitySection(t, "JSON"), "\n- `"+name+"` ") {
				t.Errorf("%s: docs/stability.md does not say when %s is absent", report.name, name)
			}
		}
	}
}
