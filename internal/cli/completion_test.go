package cli

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/avhn/secret/internal/testutil"
)

func TestCompletionScripts(t *testing.T) {
	isolateCLI(t)
	_, help, _ := runCLI("help", "completion")
	for shell := range completionShells {
		status, out, diagnostic := runCLI("completion", shell)
		if status != 0 || diagnostic != "" || !strings.Contains(out, "secret completion ") || !strings.Contains(out, "-- "+shell) && !strings.Contains(out, "'--' "+shell) {
			t.Errorf("%s: status %d stderr %q", shell, status, diagnostic)
		}
		if strings.Contains(out, "\r") {
			t.Errorf("%s: script has carriage returns", shell)
		}
		if !strings.Contains(help, "secret completion "+shell) {
			t.Errorf("%s: help has no line to load the script", shell)
		}
	}
}

func TestOperandsComeFromUsage(t *testing.T) {
	want := map[string]string{
		"get": "FILE KEY", "clip": "FILE KEY SECONDS", "show": "FILE ...", "stash": "FILE KEY",
		"rotate": "REF KEY", "rename": "REF OLD NEW", "delete": "REF KEY",
		"age-init": "age:NAME", "age-rekey": "age:NAME", "register": "onepassword:NAME KEY",
		"diff": "REF REF", "doctor": "REF ...", "completion": "bash|zsh|fish|powershell",
		"hook": "claude|codex", "help": "CMD",
	}
	for i := range commandPages {
		page := &commandPages[i]
		if got := strings.Join(page.operands(), " "); got != want[page.name] {
			t.Errorf("%s: operands %q, want %q", page.name, got, want[page.name])
		}
	}
	if got := findCommand("show").operand(5); got != "FILE" {
		t.Errorf("repeated operand is %q", got)
	}
	if got := findCommand("get").operand(2); got != "" {
		t.Errorf("operand past the end is %q", got)
	}
}

// completionFixture has file, keychain and age stores; only names matter.
func completionFixture(t *testing.T) string {
	t.Helper()
	dir, _ := featureFixture(t)
	account := strings.Repeat("0123456789abcdef", 2)
	for name, content := range map[string]string{
		"team.keys":         "secret-manifest-v1\nbackend=keychain\nPASSWORD\tenv=dev\t" + account + "\n",
		"broken.keys":       "synthetic",
		"vault.secret.age":  "synthetic",
		".hidden.secret":    "HIDDEN=synthetic-private\n",
		"with space.secret": "SPACED=synthetic-private\n",
		"-dash.secret":      "DASH=synthetic-private\n",
		"._team.keys":       "synthetic",
	} {
		if err := testutil.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func completeTyped(t *testing.T, line string) (string, []string) {
	t.Helper()
	status, out, diagnostic := passCLI(t, []string{"completion", "--", "zsh"}, []byte(line))
	if status != 0 || diagnostic != "" || strings.Contains(out, "synthetic-private") {
		t.Fatalf("%q: status %d stderr %q", line, status, diagnostic)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	return lines[0], lines[1:]
}

func TestCompleteLine(t *testing.T) {
	dir := completionFixture(t)
	file := func(name string) string { return "file:" + filepath.Join(dir, name) }
	dash := filepath.Join(dir, "-dash.secret")
	for _, tc := range []struct{ line, action, want string }{
		{"secret r", "words", "rename|rotate|run"},
		{"secret --", "words", "--help|--version"},
		{"secret reg", "none", ""}, // register is inactive
		{"secret", "none", ""},
		{"", "none", ""},
		{"secret nonsense ", "none", ""},
		{"X=1 command secret sho", "words", "show"},
		{"& 'C:\\my tools\\secret.exe' sho", "words", "show"},
		{"alias show --fo", "words", "--format"},

		{"secret list ", "words", "--backend|--format"},
		{"secret list --format json ", "words", "--backend"},
		{"secret list --format=json -", "words", "--backend|--help"},
		{"secret list --backend ", "words", "age"},
		{"secret show --format=j", "words", "--format=json"},
		{"secret export --on-conflict ", "words", "fail"},
		{"secret export --dry-run --on-c", "words", "--on-conflict"},
		{"secret audit --action re", "words", "register|rename"},
		{"secret audit --outcome d", "words", "declined"},
		{"secret audit --d", "none", ""}, // the older name works but is not offered
		{"secret audit --audit-dir /", "files", ""},
		{"secret audit --directory /", "files", ""},
		{"secret audit --directory=/x --a", "words", "--action"},
		{"secret completion ", "words", "bash|fish|powershell|zsh"},
		{"secret completion --command au", "words", "audit"},
		{"secret completion --command show ", "words", "--env|--flag|--label|--prefix|-f"},
		{"secret completion bash ", "none", ""},
		{"secret completion --flag --o", "words", "--optional-key"},
		{"secret help sta", "words", "stash"},
		{"secret hook c", "words", "claude|codex"},
		{"secret version ", "none", ""},

		{"secret run -f ", "words", dash + "|hidden|keychain:team|synthetic|with space"},
		{"secret run -f h", "words", "hidden"},
		{"secret run -f age:", "words", "age:vault"},
		{"secret run -f ./x", "files", ""},
		{"secret run --template-file ", "files", ""},
		{"secret get --age-identity=/", "files", ""},
		{"secret show synthetic k", "words", "keychain:team"},
		{"secret show -- h", "words", "hidden"},
		{"secret show synthetic -", "words", "--env|--format|--help|--label"},
		{"secret show synthetic -- -", "files", ""},
		{"secret stash synthetic --env prod O", "words", "OTHER"},
		{"secret get synthetic TOKEN ", "words", "--age-identity|--env|--label"},
		{"secret clip synthetic TOKEN 20 ", "words", "--age-identity|--env|--label"},
		{"secret diff synthetic synthetic ", "words", "--env|--format|--left-label|--right-label"},
		{"secret mcp --store file:", "words", strings.Join([]string{file("-dash.secret"), file(".hidden.secret"), file("synthetic.secret"), file("with space.secret")}, "|")},
		{"secret rotate k", "words", "keychain:team"},
		{"secret rotate syn", "none", ""}, // a reference, never a plain path
		{"secret rotate file:/x", "files", ""},
		{"secret mcp --store /x", "none", ""},
		{"secret diff ./x", "files", ""},
		{"secret import --from /x", "none", ""},
		{"secret import --from dotenv:/x", "files", ""},
		{"secret export --to ", "words", "keychain:team"},
		{"secret export --to file:/x", "none", ""},
		{"secret export --from " + file("syn"), "words", file("synthetic.secret")},
		{"secret import --from dotenv:" + filepath.Join(dir, "syn"), "words", "dotenv:" + filepath.Join(dir, "synthetic.secret")},
		{"secret age-rekey ", "words", "age:vault"},
		{"secret age-init ", "none", ""},

		{"secret get synthetic ", "words", "OTHER|TOKEN"},
		{"secret get --env prod synthetic O", "words", "OTHER"},
		{"secret get -dash ", "words", "DASH"}, // the parser reads a store here
		{"secret stash --env dev -dash D", "words", "DASH"},
		{"secret clip --key=x T", "none", ""}, // here --key=x is a store without keys
		{"secret get synthetic -dash T", "words", "TOKEN"},
		{"secret show --format json -dash h", "words", "hidden"},
		{"secret rotate -dash k", "words", "keychain:team"}, // no store name there
		{"secret get --env dev synthetic O", "none", ""},
		{"secret clip 'with space' ", "words", "SPACED"},
		{"secret clip synthetic TOKEN ", "none", ""},
		{"secret run -f synthetic -f keychain:team --key ", "words", "OTHER|PASSWORD|TOKEN"},
		{"secret run --key T -f synthetic --optional-key T", "words", "TOKEN"},
		{"secret run -f synthetic --key=T", "words", "--key=TOKEN"},
		{"secret exec --key=TOKEN -f synthetic --optional-key=O", "words", "--optional-key=OTHER"},
		{"secret run -f=syn", "none", ""}, // the parser refuses it
		{"secret export --from=" + file("synthetic.secret") + " --key=T", "words", "--key=TOKEN"},
		{"secret export --to keychain:team --key ", "none", ""},
		{"secret run -f synthetic --env ", "words", "prod"},
		{"secret run -f synthetic --label=", "words", "--label=env=prod"},
		{"secret run -f synthetic --label env=prod --key O", "words", "OTHER"},
		{"secret run -f broken --key ", "none", ""},
		{"secret rename keychain:team P", "words", "PASSWORD"},
		{"secret rename keychain:team PASSWORD ", "none", ""},
		{"secret audit --target keychain:team --key ", "words", "PASSWORD"},

		{"secret run -f synthetic --k", "words", "--key"},
		{"secret run -f synthetic --", "words", "--|--age-identity|--env|--help|--key|--label|--optional-key|--template-file"},
		{"secret run -f synthetic -- ", "command 5", ""},
		{"secret exec -f 'with space' --  git 'che", "command 5", "git 'che"},
		{"secret run -f -- --key ", "none", ""}, // here -- is a store name
	} {
		if runtime.GOOS == "windows" && strings.Contains(tc.line, dir) {
			tc.line = strings.ReplaceAll(tc.line, `\`, `\\`) // zsh syntax
		}
		action, words := completeTyped(t, tc.line)
		if got := strings.Join(words, "|"); action != tc.action || got != tc.want {
			t.Errorf("%q: %s %q, want %s %q", tc.line, action, got, tc.action, tc.want)
		}
	}
	// The home directory is the parent of the stores.
	if _, words := completeTyped(t, "secret get ~/stores/synthetic.secret O"); !slices.Equal(words, []string{"OTHER"}) {
		t.Errorf("unquoted tilde: %q", words)
	}
	if action, _ := completeTyped(t, "secret get '~/stores/synthetic.secret' O"); action != "none" {
		t.Error("quoted tilde was expanded")
	}
	// The words are data, even when they look like options of completion itself.
	if action, words := completeTyped(t, "secret show --help"); action != "words" || !slices.Equal(words, []string{"--help"}) {
		t.Errorf("--help on the line: %s %q", action, words)
	}
}

func TestCompleteLineWithoutStores(t *testing.T) {
	isolateCLI(t)
	if action, _ := completeTyped(t, "secret get de"); action != "files" {
		t.Error("a missing directory is not an empty one")
	}
	if _, err := os.Lstat(os.Getenv("SECRETS_DIR")); err == nil {
		t.Error("completion created the directory")
	}
	for _, tc := range []struct {
		args  []string
		input string
	}{
		{nil, "secret "}, {[]string{"tcsh"}, "secret "}, {[]string{"zsh", "secret "}, "secret "},
		{[]string{"powershell"}, "not base64"}, {[]string{"zsh"}, strings.Repeat("x", maxCompletionLine+1)},
	} {
		if status, out, _ := passCLI(t, append([]string{"completion", "--"}, tc.args...), []byte(tc.input)); status != 1 || out != "" {
			t.Errorf("%q accepted", tc.args)
		}
	}
	if status, _, _ := runCLI("completion", "--", "zsh"); status != 1 {
		t.Error("completion without an input accepted")
	}
}

func TestShortNameMustLeadBack(t *testing.T) {
	dir := completionFixture(t)
	// A file in the working directory hides the store of the same name.
	work := testutil.TempDir(t)
	t.Chdir(work)
	if err := testutil.WriteFile(filepath.Join(work, "synthetic"), []byte("A=synthetic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, words := completeTyped(t, "secret get ")
	if slices.Contains(words, "synthetic") || !slices.Contains(words, filepath.Join(dir, "synthetic.secret")) {
		t.Errorf("ambiguous short name: %q", words)
	}
}

func TestUnsafeStoreNamesAreNotOffered(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("such names cannot exist on Windows")
	}
	dir := completionFixture(t)
	for _, name := range []string{"new\nline", "esc\x1b[31m", "tab\tbed", "bidi\u202e"} {
		if err := testutil.WriteFile(filepath.Join(dir, name+".secret"), []byte("A=synthetic\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, line := range []string{"secret get n", "secret get e", "secret get t", "secret get b"} {
		if action, words := completeTyped(t, line); action != "files" {
			t.Errorf("%q offers %q", line, words)
		}
	}
}

func TestSplitLine(t *testing.T) {
	for _, tc := range []struct {
		shell, line, want string
		quote             rune
	}{
		{"bash", `a  b\ c 'd e'"f g" `, `a|b c|d ef g|`, 0},
		{"bash", `'a\' "b\"\$\n" \`, `a\|b"$\n|`, 0},
		{"bash", `x "a b`, `x|a b`, '"'},
		{"zsh", `x 'a "b`, `x|a "b`, '\''},
		{"zsh", "$(touch) `touch` $HOME *", "$(touch)|`touch`|$HOME|*", 0},
		{"fish", `'it\'s' 'a\\' "\$x"`, `it's|a\|$x`, 0},
		{"bash", `'it\'s'`, `it\s`, '\''},
		{"powershell", "a` b 'it''s' \"say \"\"x\"\" `$y\" C:\\d", `a b|it's|say "x" $y|C:\d`, 0},
		{"powershell", "\u2018a b\u2019 \u201cc d\u201d", "a b|c d", 0},
		{"bash", "\xff\u00fc \u00e9", "\xff\u00fc|\u00e9", 0},
	} {
		words, quote := splitLine(tc.shell, tc.line)
		var got []string
		for _, word := range words {
			got = append(got, word.text)
		}
		if strings.Join(got, "|") != tc.want || quote != tc.quote {
			t.Errorf("%s %q: %q quote %q, want %q quote %q", tc.shell, tc.line, got, quote, tc.want, tc.quote)
		}
	}
}

func TestInsertionQuoting(t *testing.T) {
	const hostile = "a $(x) `y` 'q' \"d\" *!:=\\ü"
	for _, tc := range []struct{ line, region, candidate, want string }{
		{"secret get a", "a", hostile, `a\ \$\(x\)\ ` + "\\`y\\`" + `\ \'q\'\ \"d\"\ \*\!:=\\ü`},
		{"secret get 'a", "a", hostile, "a $(x) `y` '\\''q'\\'' \"d\" *!:=\\ü"},
		{`secret get "a`, "a", hostile, `a \$(x) ` + "\\`y\\`" + ` 'q' \"d\" *"'!'":=\\ü`},
		{"secret show --format=js", "js", "--format=json", "json"},
		{"secret get keychain:", "", "keychain:team", "team"},
		{`secret get a\ b:c`, "c", "a b:cd", "cd"},
		{`secret get file:"/x y`, "/x y", "file:/x yz", "/x yz"},
		{"secret get ", "", "~x", `\~x`},
		// Readline adds no closing quote after text that ends with one.
		{"secret get 'i", "i", "it'", `it'\'''`},
		{`secret get "i`, "i", "i!", `i"'!'""`},
		{"secret get x", "unrelated", "x y", `x\ y`},
	} {
		if got := bashInsertion(tc.line, tc.region, tc.candidate); got != tc.want {
			t.Errorf("bash %q: %q, want %q", tc.line, got, tc.want)
		}
	}
	for candidate, want := range map[string]string{
		"--format=json": "--format=json", "--": "--", `C:\a\b.secret`: `C:\a\b.secret`, "keychain:x": "keychain:x",
		"a b": "'a b'", "it's \u2019": "'it''s \u2019\u2019'", "$x": "'$x'", "*": "'*'", "`": "'`'",
	} {
		if got := powershellInsertion(candidate); got != want {
			t.Errorf("powershell %q: %q, want %q", candidate, got, want)
		}
	}
}

// Readline replaces only the part of the word after the last colon or equals sign.
func TestBashTransport(t *testing.T) {
	completionFixture(t)
	status, out, _ := passCLI(t, []string{"completion", "--", "bash"}, []byte("secret run -f keychain:te\x00te"))
	if status != 0 || out != "words\nteam\n" {
		t.Errorf("status %d reply %q", status, out)
	}
}

func TestPowerShellTransport(t *testing.T) {
	completionFixture(t)
	line := base64.StdEncoding.EncodeToString([]byte(`secret get "with sp`))
	for _, input := range []string{line, line + "\r\n", "\ufeff" + line + "\n"} {
		status, out, _ := passCLI(t, []string{"completion", "--", "powershell"}, []byte(input))
		reply, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
		if status != 0 || err != nil || string(reply) != "words\n'with space'" {
			t.Errorf("%q: status %d reply %q", input, status, reply)
		}
	}
}
