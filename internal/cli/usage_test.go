package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/avhn/secret/internal/feature"
	"github.com/avhn/secret/internal/store"
	"github.com/avhn/secret/internal/testutil"
)

const pastedValue = "synthetic-pasted-value"

// isolateCLI points every default at an absent path below a disposable HOME.
func isolateCLI(t *testing.T) {
	t.Helper()
	home := testutil.TempDir(t)
	t.Setenv("HOME", home)
	t.Setenv("SECRETS_DIR", filepath.Join(home, "absent"))
	t.Setenv("SECRETS_ENV", filepath.Join(home, "absent.env"))
}

func runCLI(args ...string) (int, string, string) {
	var out, diagnostic bytes.Buffer
	status := Main(args, nil, &out, &diagnostic)
	return status, out.String(), diagnostic.String()
}

func TestHelpPages(t *testing.T) {
	isolateCLI(t)
	_, top, _ := runCLI("help")
	if lines := strings.Count(top, "\n"); lines > 42 {
		t.Errorf("overview has %d lines", lines)
	}
	for i := range commandPages {
		page := &commandPages[i]
		t.Run(page.name, func(t *testing.T) {
			_, want, _ := runCLI("help", page.name)
			requests := [][]string{{page.name, "--help"}, {page.name, "-h"}}
			// TestForgottenMarkerIsNotHelp covers operands of run and exec.
			if page.name != "help" && page.name != "run" && page.name != "exec" {
				requests = append(requests, []string{page.name, "synthetic-operand", "--help"})
			}
			for _, args := range requests {
				if status, out, diagnostic := runCLI(args...); status != 0 || out != want || diagnostic != "" {
					t.Errorf("%v: status %d stderr %q", args, status, diagnostic)
				}
			}
			if !slices.Contains(commandGroups, page.group) || !strings.Contains(top, "\n  "+page.name+" ") {
				t.Error("missing from the overview")
			}
			if len(page.usage) == 0 || len(page.examples) == 0 || page.details == "" || page.exit == "" {
				t.Error("incomplete page")
			}
			usage := strings.Join(page.usage, " ")
			for _, option := range page.options {
				if !strings.Contains(usage, option.name()) {
					t.Errorf("usage omits %s", option.name())
				}
				if !slices.Contains([]string{"", "*", "?"}, option.kind) || (option.kind == "?") == strings.Contains(option.flag, " ") {
					t.Errorf("inconsistent option %s", option.flag)
				}
			}
			for _, line := range strings.Split(want+top, "\n") {
				if len(line) > 80 || strings.ContainsFunc(line, func(r rune) bool { return r > 126 }) {
					t.Errorf("line is too wide or not ASCII: %q", line)
				}
			}
		})
	}
}

// Main refuses names without a page, so each dispatched command has one. The
// reverse is checked here: a page without a handler reaches the final default.
func TestEveryPageIsDispatched(t *testing.T) {
	isolateCLI(t)
	for _, page := range commandPages {
		_, _, diagnostic := runCLI(page.name)
		if strings.Contains(diagnostic, "not implemented") || strings.Contains(diagnostic, "unknown subcommand") {
			t.Errorf("%s has a page but no handler", page.name)
		}
	}
}

func TestHelpRequestScope(t *testing.T) {
	isolateCLI(t)
	for _, tc := range []struct {
		name string
		args []string
		help bool
	}{
		{"child option after marker", []string{"run", "-f", "absent", "--", "child", "--help"}, false},
		{"exec child short option", []string{"exec", "-f", "absent", "--", "child", "-h"}, false},
		{"before marker", []string{"run", "-f", "absent", "-h", "--", "child"}, true},
		{"option value", []string{"completion", "--command", "run", "--prefix", "--help"}, false},
		{"after a switch", []string{"import", "--dry-run", "--help"}, true},
		{"marker", []string{"show", "--", "--help"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, out, _ := runCLI(tc.args...)
			if strings.HasPrefix(out, "Usage: ") != tc.help {
				t.Fatalf("help = %t, want %t", !tc.help, tc.help)
			}
		})
	}
}

func TestUnknownCommand(t *testing.T) {
	isolateCLI(t)
	plain := "secret: unknown subcommand; use secret help\n"
	suggest := func(name string) string {
		return "secret: unknown subcommand; did you mean " + name + "? use secret help\n"
	}
	for _, tc := range []struct{ word, want string }{
		{"shwo", suggest("show")}, {"statsh", suggest("stash")}, {"lst", suggest("list")},
		{"complteion", suggest("completion")}, {"Doctor", suggest("doctor")}, {"runn", suggest("run")},
		{"frobnicate", plain}, {"", plain}, {"x", plain}, {"--yes", plain},
		{pastedValue, plain}, {strings.Repeat("show", 5000), plain},
	} {
		for _, args := range [][]string{{tc.word}, {"help", tc.word}} {
			status, out, diagnostic := runCLI(args...)
			if status != 1 || out != "" || diagnostic != tc.want {
				t.Errorf("%.20q: status %d stderr %q", args, status, diagnostic)
			}
		}
	}
	if status, _, diagnostic := runCLI("help", "run", pastedValue); status != 1 || diagnostic != "secret: help takes at most one command name\n" {
		t.Errorf("extra help operand: status %d stderr %q", status, diagnostic)
	}
}

func checkUsageError(t *testing.T, sub, want string, status int, out, diagnostic string) {
	t.Helper()
	first, rest, _ := strings.Cut(diagnostic, "\n")
	if status != 1 || out != "" || first != "secret: "+want || !strings.HasPrefix(rest, "usage: secret "+sub) || strings.Count(rest, "\n") != len(findCommand(sub).usage) {
		t.Errorf("%s: status %d stderr %q, want %q", sub, status, diagnostic, want)
	}
	if strings.Contains(diagnostic, pastedValue) {
		t.Errorf("%s: error echoes input", sub)
	}
}

func TestFeatureUsageErrors(t *testing.T) {
	dir, ref := featureFixture(t)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"diff"}, "diff needs one or two REF arguments"},
		{[]string{"diff", "--label", "env=dev", ref}, "diff does not support --label"},
		{[]string{"diff", "--" + pastedValue, ref}, "unsupported option for diff"},
		{[]string{"diff", "--env", "dev", ref}, "--env must be given twice, for the left and the right side"},
		{[]string{"diff", "--env", "bad " + pastedValue, "--env", "dev", ref}, "--env is not a valid label value"},
		{[]string{"diff", "--left-label", pastedValue, ref}, "--left-label is not a valid label, or conflicts with another selector"},
		{[]string{"diff", "--format=" + pastedValue, ref}, "--format must be json"},
		{[]string{"diff", "--format=json", "--format=json", ref}, "--format may be given only once"},
		{[]string{"diff", ref, "--format"}, "--format needs a value"},
		{[]string{"doctor", "--store", ref}, "doctor does not support --store"},
		{[]string{"doctor", "--path", pastedValue}, "--path must be an absolute path without . or .. parts"},
		{[]string{"doctor", "--ripgrep-config="}, "--ripgrep-config needs a value"},
		{[]string{"doctor", "keychain:../" + pastedValue}, "REF must be a store name, a path, " + referenceForms},
		{[]string{"audit"}, "audit needs --audit-dir"},
		{[]string{"audit", "--audit-dir", pastedValue}, "--audit-dir must be an absolute path without . or .. parts"},
		{[]string{"audit", "--directory", pastedValue}, "--audit-dir must be an absolute path without . or .. parts"},
		{[]string{"audit", "--directory"}, "--directory needs a value"},
		{[]string{"audit", "--audit-dir", dir, "--directory", pastedValue}, "--audit-dir and --directory are the same option; give only one"},
		{[]string{"audit", "--directory=" + dir, "--audit-dir=" + dir}, "--directory and --audit-dir are the same option; give only one"},
		{[]string{"audit", "--directory", dir, "--directory", dir}, "--directory may be given only once"},
		{[]string{"doctor", "--directory", dir}, "doctor does not support --directory"},
		{[]string{"audit", "--audit-dir", dir, "--action", pastedValue}, "--action must be register, age-init, age-rekey, import, export, rotate, rename or delete"},
		{[]string{"audit", "--audit-dir", dir, "--outcome", pastedValue}, "--outcome must be success, failure, declined or recovery_required"},
		{[]string{"audit", "--audit-dir", dir, "--target", pastedValue}, "--target must be " + referenceForms},
		{[]string{"audit", "--audit-dir", dir, "--key", pastedValue}, "--key is not a valid key name"},
		{[]string{"audit", "--audit-dir", dir, "--limit", "10001"}, "--limit must be a number from 1 to 10000"},
		{[]string{"audit", "--audit-dir", dir, "--limit", "0"}, "--limit must be a number from 1 to 10000"},
		{[]string{"audit", "--audit-dir", dir, "--since", pastedValue}, "--since must be an RFC3339 time, such as 2026-01-31T00:00:00Z"},
		{[]string{"audit", pastedValue}, "audit takes options only"},
		{[]string{"completion", pastedValue}, "SHELL must be bash, zsh, fish or powershell"},
		{[]string{"completion", "bash", pastedValue}, "a shell name takes no other arguments"},
		{[]string{"completion", "bash", "--command", "run"}, "a shell name takes no other arguments"},
		{[]string{"completion", "--command", pastedValue}, "--command is not a secret command"},
		{[]string{"completion", "--flag", pastedValue}, "--flag must be reference, --from, --to, --into, --key, --optional-key or --label"},
		{[]string{"mcp"}, "mcp needs --store"},
		{[]string{"mcp", ref}, "mcp takes options only"},
		{[]string{"mcp", "--store", pastedValue}, "--store must be " + referenceForms},
		{[]string{"mcp", "--store", ref, "--store", ref}, "--store allows at most 64 different references, and keystores need an absolute SECRETS_DIR"},
		{[]string{"list", "--backend", pastedValue}, "--backend must be age"},
		{[]string{"show", "--format=" + pastedValue}, "--format must be json"},
	} {
		status, out, diagnostic := runCLI(tc.args...)
		checkUsageError(t, tc.args[0], tc.want, status, out, diagnostic)
	}
}

func TestOperatorUsageErrors(t *testing.T) {
	dir, ref := featureFixture(t)
	key := filepath.Join(filepath.Dir(dir), ".secrets", ".age-keys", "identity")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"import"}, "import needs --from"},
		{[]string{"import", "--from", "op:SYNTHETIC"}, "import needs --into"},
		{[]string{"import", "--from", pastedValue, "--into", ref}, "--from must be dotenv:ABS_PATH, op:ID or bw:ID"},
		{[]string{"import", "--from", "op:SYNTHETIC", "--into", ref}, "import from op or bw needs --map"},
		{[]string{"import", "--from", "op:SYNTHETIC", "--into", ref, "--map", pastedValue}, "--map must be FIELD=KEY"},
		{[]string{"import", "--from", "op:SYNTHETIC", "--into", pastedValue}, "--into must be " + referenceForms},
		{[]string{"import", "--to", ref}, "import does not support --to"},
		{[]string{"import", "--dry-run=" + pastedValue}, "--dry-run takes no value"},
		{[]string{"import", "--from", "op:" + pastedValue + "/", "--into", ref, "--map", "password=TOKEN"}, refusedRequest("import")},
		{[]string{"export", "--from", ref}, "export needs --to"},
		{[]string{"export", "--from", ref, "--to", ref}, "--to must be a keystore or age reference, never a file"},
		{[]string{"export", "--from", ref, "--to", "libsecret:team"}, "export needs --on-conflict=fail"},
		{[]string{"export", "--from", ref, "--to", "libsecret:team", "--on-conflict=" + pastedValue}, "export needs --on-conflict=fail"},
		{[]string{"rotate", ref}, "rotate needs REF KEY"},
		{[]string{"rotate", pastedValue, "TOKEN"}, "REF must be " + referenceForms},
		{[]string{"delete", ref, pastedValue}, "KEY is not a valid key name"},
		{[]string{"delete", ref, "TOKEN", "--yes"}, "unsupported option for delete"},
		{[]string{"rename", ref, "TOKEN"}, "rename needs REF OLD NEW"},
		{[]string{"rename", ref, "TOKEN", pastedValue}, "NEW is not a valid key name"},
		{[]string{"rename", ref, "TOKEN", "NEXT", "--label", pastedValue}, "--label is not a valid label, or conflicts with another selector"},
		{[]string{"rotate", ref, "TOKEN", "--age-identity", pastedValue}, "--age-identity" + ageKeyPathRule},
		{[]string{"age-init"}, "age-init needs one age:NAME"},
		{[]string{"age-init", "age:team"}, "age-init needs --age-identity"},
		{[]string{"age-init", "age:team", "--age-identity", key}, "age-init needs --age-recipients"},
		{[]string{"age-init", "age:team", "--age-identity", key, "--age-recipients", pastedValue}, "--age-recipients" + ageKeyPathRule},
		{[]string{"age-rekey", "age:team", "--age-identity", key, "--age-recipients", key}, "age-rekey needs --age-new-identity"},
	} {
		var out, diagnostic bytes.Buffer
		c := command{out: &out, errOut: &diagnostic, dir: dir, loc: store.Locator{Home: filepath.Dir(dir)}}
		console := &fakeOperatorConsole{}
		terminal := &OperatorTerminal{console: console}
		var status int
		if strings.HasPrefix(tc.args[0], "age-") {
			status = c.ageOperateTerminal(tc.args[0], tc.args[1:], terminal)
		} else {
			status = c.operateTerminal(tc.args[0], tc.args[1:], terminal)
		}
		checkUsageError(t, tc.args[0], tc.want, status, out.String(), diagnostic.String())
		if console.reads != 0 {
			t.Errorf("%v: prompted before validation", tc.args)
		}
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "register needs onepassword:NAME KEY"},
		{[]string{"onepassword:team", "TOKEN"}, "register needs --reference"},
		{[]string{"onepassword:team", "TOKEN", "--reference", pastedValue, "--account", pastedValue, "--auth", pastedValue}, "register was refused; check the store name, key, labels and 1Password reference"},
	} {
		_, err := parseRegister(tc.args)
		if err == nil {
			t.Fatal("invalid registration accepted")
		}
		checkUsageError(t, "register", tc.want, 1, "", "secret: "+err.Error()+"\n")
	}
}

// optionAccepted asks the parser that the command really uses. candidate is an
// option name, or name=value when completion offers only that value.
func optionAccepted(t *testing.T, sub, candidate string) bool {
	t.Helper()
	home := testutil.TempDir(t)
	args := []string{candidate}
	switch candidate {
	case "--dry-run":
	case "--age-identity":
		args = append(args, filepath.Join(home, ".secrets", ".age-keys", "identity"))
	case "--label", "--left-label", "--right-label":
		args = append(args, "env=synthetic")
	default:
		if !strings.Contains(candidate, "=") {
			args = append(args, "synthetic")
		}
	}
	switch sub {
	case "help", "hook", "version":
		return false // They take no options; Main compares their operands exactly.
	case "get", "clip", "stash", "run", "exec":
		rest, _, err := ageIdentityOption(sub, args, home)
		if err != nil {
			return false
		}
		if sub == "run" || sub == "exec" {
			rest = append(rest, "-f", "file:"+filepath.Join(home, "synthetic"), "--", "child")
			o, err := parseLaunch(rest, store.Locator{SecretsDir: home, IsFile: func(string) bool { return false }})
			// launch refuses a template for exec after parsing.
			return err == nil && (sub == "run" || o.templateFile == "")
		}
		_, rest, err = selectors(sub, append([]string{"synthetic"}, rest...))
		return err == nil && len(rest) == 1
	}
	_, _, err := featureOptions(sub, args)
	return err == nil
}

// The table is the grammar of the feature commands, so an option added to it is
// accepted at once. This list keeps an option out until its handler exists.
func TestOptionTableMatchesHandlers(t *testing.T) {
	launch := "-f --key --optional-key --env --label --age-identity"
	record := "--env --label --audit-dir --age-identity"
	want := map[string]string{
		"run": launch + " --template-file", "exec": launch,
		"get": "--env --label --age-identity", "clip": "--env --label --age-identity", "stash": "--env --label --age-identity",
		"list": "--backend --format", "show": "--format --env --label",
		"import": "--from --into --map --dry-run " + record, "export": "--from --to --on-conflict --key --dry-run " + record,
		"rotate": record, "rename": record, "delete": record,
		"age-init":  "--age-recipients --age-identity --audit-dir",
		"age-rekey": "--age-recipients --age-identity --age-new-identity --audit-dir",
		"register":  "--reference --account --auth --label",
		"diff":      "--format --env --left-label --right-label", "doctor": "--format --path --ripgrep-config",
		"audit":      "--audit-dir --format --action --target --key --outcome --limit --since --until",
		"completion": "--command --flag --prefix -f --env --label", "mcp": "--store",
		"hook": "", "help": "", "version": "",
	}
	for _, page := range commandPages {
		var got []string
		for _, option := range page.options {
			got = append(got, option.name())
		}
		expected := strings.Fields(want[page.name])
		slices.Sort(got)
		slices.Sort(expected)
		if _, listed := want[page.name]; !listed || !slices.Equal(got, expected) {
			t.Errorf("%s documents %q, handler takes %q", page.name, got, expected)
		}
	}
}

func TestForgottenMarkerIsNotHelp(t *testing.T) {
	featureFixture(t)
	for _, sub := range []string{"run", "exec"} {
		for _, args := range [][]string{{"-f", "synthetic", "./deploy.sh", "--help"}, {"-f", "synthetic", "psql", "-h", "db"}} {
			if status, out, _ := runCLI(append([]string{sub}, args...)...); status != 1 || out != "" {
				t.Errorf("%s %v: status %d, printed help %t", sub, args, status, out != "")
			}
		}
		if status, out, _ := runCLI(sub, "-f", "synthetic", "--help"); status != 0 || out == "" {
			t.Errorf("%s -f synthetic --help printed no help", sub)
		}
	}
}

func TestCompletionMatchesParsers(t *testing.T) {
	var universe []string
	for _, page := range commandPages {
		for _, option := range page.options {
			if !slices.Contains(universe, option.name()) {
				universe = append(universe, option.name())
			}
		}
	}
	isolateCLI(t)
	complete := func(args ...string) []string {
		t.Helper()
		status, out, diagnostic := runCLI(append([]string{"completion"}, args...)...)
		if status != 0 || diagnostic != "" {
			t.Fatalf("completion %q: status %d stderr %q", args, status, diagnostic)
		}
		return strings.Fields(out)
	}
	commands := complete()
	var want []string
	for _, page := range commandPages {
		// register stays inactive, so completion does not offer it.
		if page.name != "register" {
			want = append(want, page.name)
		}
	}
	slices.Sort(want)
	if !slices.Equal(commands, want) {
		t.Fatalf("completion commands %q, want %q", commands, want)
	}
	for _, sub := range commands {
		t.Run(sub, func(t *testing.T) {
			candidates := complete("--command", sub)
			var offered []string
			for _, candidate := range candidates {
				name, _, _ := strings.Cut(candidate, "=")
				offered = append(offered, name)
				if !optionAccepted(t, sub, candidate) {
					t.Errorf("offers %s, which the parser rejects", candidate)
				}
			}
			for _, name := range universe {
				accepted := optionAccepted(t, sub, name)
				if accepted != slices.Contains(offered, name) {
					t.Errorf("%s: parser accepts %t, completion offers %t", name, accepted, !accepted)
				}
				if accepted != (findCommand(sub).option(name) != nil) {
					t.Errorf("%s: parser accepts %t, help documents %t", name, accepted, !accepted)
				}
			}
		})
	}
	if got := complete("--command", "show", "--prefix", "--f"); !slices.Equal(got, []string{"--format=json"}) {
		t.Errorf("fixed value printed as %q", got)
	}
	for _, flag := range completionNameFlags {
		if _, err := feature.Complete(feature.CompletionRequest{Flag: flag}, nil); err != nil {
			t.Errorf("documented --flag %s rejected", flag)
		}
	}
}

func TestDefaultsTreatDotFilesLikeAShell(t *testing.T) {
	dir, ref := featureFixture(t)
	hidden := filepath.Join(dir, ".hidden.secret")
	for path, content := range map[string]string{
		hidden: "HIDDEN=synthetic\n",
		// macOS writes such companions on volumes without extended attributes.
		filepath.Join(dir, "._team.keys"): "synthetic", filepath.Join(dir, "._team.wincred-keys"): "synthetic",
	} {
		if err := testutil.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	status, out, diagnostic := runCLI("list")
	if want := strings.TrimPrefix(ref, "file:") + "\n" + hidden + "\n"; status != 0 || out != want {
		t.Errorf("list: status %d stderr %q got %q, want %q", status, diagnostic, out, want)
	}
}

func TestDefaultsReadTheDirectoryLiterally(t *testing.T) {
	dir := filepath.Join(testutil.TempDir(t), "br[a]cket")
	if err := testutil.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "one.secret")
	if err := testutil.WriteFile(path, []byte("TOKEN=synthetic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECRETS_DIR", dir)
	t.Setenv("SECRETS_ENV", filepath.Join(dir, "missing.env"))
	if status, out, diagnostic := runCLI("list"); status != 0 || out != path+"\n" {
		t.Errorf("list: status %d stdout %q stderr %q", status, out, diagnostic)
	}
}

func TestDoctorAcceptsStoreNames(t *testing.T) {
	dir, ref := featureFixture(t)
	path := strings.TrimPrefix(ref, "file:")
	target := func(path string) string { return `"target":"` + strings.ReplaceAll(path, `\`, `\\`) + `"` }
	for _, name := range []string{"synthetic", path, ref} {
		status, out, diagnostic := runCLI("doctor", "--format=json", name)
		if status != 0 || !strings.Contains(out, `"kind":"mode",`+target(path)) {
			t.Errorf("doctor %q: status %d stderr %q", name, status, diagnostic)
		}
		if strings.Contains(out, "default CLI") {
			t.Error("doctor still claims a Bash default CLI")
		}
	}
	status, out, _ := runCLI("doctor", "--format=json", "missing-store")
	if status != 0 || !strings.Contains(out, target(filepath.Join(dir, "missing-store.secret"))+`,"status":"missing"`) {
		t.Error("doctor did not report a missing store name")
	}
}

func TestMissingKeyHint(t *testing.T) {
	dir, ref := featureFixture(t)
	path := strings.TrimPrefix(ref, "file:")
	spaced := filepath.Join(dir, "it's spaced.secret")
	if err := testutil.WriteFile(spaced, []byte("EMPTY=\nTOKEN=synthetic-private-four\n"), 0600); err != nil {
		t.Fatal(err)
	}
	windows := os.PathSeparator == '\\'
	const missing = " is missing or empty; stash it with: secret stash "
	const only = " exists only under labels that were not selected; select them with --env or --label, or stash it with: secret stash "
	for _, tc := range []struct {
		name    string
		options []string
		want    string
	}{
		{"named store", []string{"-f", "synthetic", "--key", "MISSING"}, "MISSING" + missing + "synthetic MISSING"},
		{"last store", []string{"-f", "synthetic", "-f", path, "--key", "MISSING"}, "MISSING" + missing + shellQuote(path, windows) + " MISSING"},
		{"quoted path", []string{"-f", spaced, "--key", "EMPTY"}, "EMPTY" + missing + shellQuote(spaced, windows) + " EMPTY"},
		{"selectors", []string{"-f", "synthetic", "--label", "region=eu", "--env=prod", "--key", "MISSING"}, "MISSING" + missing + "--env prod --label region=eu synthetic MISSING"},
		{"other labels", []string{"-f", "synthetic", "--key", "OTHER"}, "OTHER" + only + "synthetic OTHER"},
		{"other labels in earlier store", []string{"-f", ref, "-f", spaced, "--env", "dev", "--key", "OTHER"}, "OTHER" + only + "--env dev " + shellQuote(spaced, windows) + " OTHER"},
	} {
		for _, mode := range []string{"run", "exec"} {
			t.Run(tc.name+" "+mode, func(t *testing.T) {
				status, out, diagnostic := runCLI(append(append([]string{mode}, tc.options...), "--", "never-started")...)
				if status != 1 || out != "" || diagnostic != "secret: "+tc.want+"\n" {
					t.Fatalf("status %d stderr %q, want %q", status, diagnostic, tc.want)
				}
			})
		}
	}
	identity := filepath.Join(dir, "a key")
	c := command{ageIdentity: identity}
	if got, want := c.stashHint(launchOptions{files: []string{"age:team"}, lastFile: "age:team"}), "secret stash --age-identity "+shellQuote(identity, windows)+" age:team"; got != want {
		t.Errorf("age hint %q, want %q", got, want)
	}
	for _, path := range []string{"a\x1bb", "a\nb", "it\u2019s", "\xff", "a\u202eb", "a\u2028b"} {
		if got, exact := quotePath(path); exact {
			t.Errorf("a command would show an unsafe path as %q", got)
		}
	}
	readOnly := c.stashHint(launchOptions{files: []string{ref, "onepassword:team"}, lastFile: "onepassword:team"})
	if got := missingKeyError("TOKEN", false, readOnly).Error(); got != "TOKEN is missing or empty; add it at its provider, the last store is read-only" {
		t.Errorf("read-only hint %q", got)
	}
}

func TestShellQuote(t *testing.T) {
	for _, tc := range []struct {
		text    string
		windows bool
		want    string
	}{
		{"/abs/team.secret", false, "/abs/team.secret"},
		{"keychain:team", false, "keychain:team"},
		{"a b", false, "'a b'"}, {"it's", false, `'it'\''s'`}, {"$(x)", false, "'$(x)'"},
		{"~/x", false, "'~/x'"}, {`a\b`, false, `'a\b'`}, {"", false, "''"},
		{`C:\stores\team.secret`, true, `C:\stores\team.secret`},
		{`C:\my stores\it's`, true, `'C:\my stores\it''s'`},
	} {
		if got := shellQuote(tc.text, tc.windows); got != tc.want {
			t.Errorf("shellQuote(%q, %t) = %q, want %q", tc.text, tc.windows, got, tc.want)
		}
	}
}
