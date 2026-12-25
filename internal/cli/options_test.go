package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/avhn/secret/internal/testutil"
)

func TestOptionsAfterOperands(t *testing.T) {
	dir, _ := featureFixture(t)
	for _, name := range []string{"-dash", "--format"} {
		if err := testutil.WriteFile(filepath.Join(dir, name+".secret"), []byte("DASH=synthetic\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const hint = "; put -- before a name that starts with a dash"
	for _, tc := range []struct {
		args []string
		same []string // succeeds and prints the same as this command
		want string   // or fails with this first line
	}{
		{args: []string{"show", "synthetic", "--env", "prod"}, same: []string{"show", "--env", "prod", "synthetic"}},
		{args: []string{"show", "synthetic", "--label=env=prod"}, same: []string{"show", "--env", "prod", "synthetic"}},
		{args: []string{"show", "synthetic", "--env=prod", "-dash"}, want: "unsupported option for show" + hint},
		{args: []string{"show", "synthetic", "--env=prod", "synthetic"}, same: []string{"show", "--env", "prod", "synthetic", "synthetic"}},
		{args: []string{"show", "--env=prod", "synthetic", "--label", "region=eu"}, same: []string{"show", "--env=prod", "--label", "region=eu", "synthetic"}},
		{args: []string{"show", "synthetic", "--"}, same: []string{"show", "synthetic"}},
		{args: []string{"show", "--", "synthetic"}, same: []string{"show", "synthetic"}},
		// A first word with a dash was a store name before options could follow it.
		{args: []string{"show", "-dash"}, same: []string{"show", filepath.Join(dir, "-dash.secret")}},
		{args: []string{"show", "--", "-dash"}, same: []string{"show", "-dash"}},
		{args: []string{"show", "synthetic", "--", "-dash"}, same: []string{"show", "synthetic", filepath.Join(dir, "-dash.secret")}},
		{args: []string{"show", "--", "--format"}, same: []string{"show", filepath.Join(dir, "--format.secret")}},
		{args: []string{"show", "synthetic", "--" + pastedValue}, want: "unsupported option for show" + hint},
		{args: []string{"show", "synthetic", "--key=" + pastedValue}, want: "show does not support --key"},
		{args: []string{"show", "synthetic", "--age-identity", pastedValue}, want: "show does not support --age-identity"},
		{args: []string{"show", "synthetic", "--env"}, want: "option --env needs an argument"},
		{args: []string{"show", "synthetic", "--env", "prod", "--env", "dev"}, want: "conflicting label selector for env"},
		{args: []string{"stash", "synthetic", "TOKEN", "-" + pastedValue}, want: "unsupported option for stash" + hint},
		{args: []string{"clip", "synthetic", "TOKEN", "--format=json"}, want: "clip does not support --format"},
		// Reading SECONDS proves that the options left three operands.
		{args: []string{"clip", "synthetic", "--env", "prod", "TOKEN", "soon", "--label=region=eu"}, want: "SECONDS must be a number"},
		{args: []string{"clip", "synthetic", "MISSING", "--env", "prod"}, want: "key is not set"},
	} {
		if runtime.GOOS == "windows" && tc.args[0] == "stash" {
			continue // It checks for a console first.
		}
		status, out, diagnostic := runCLI(tc.args...)
		if tc.same != nil {
			wantStatus, want, _ := runCLI(tc.same...)
			if status != 0 || wantStatus != 0 || diagnostic != "" || out != want {
				t.Errorf("%q: status %d stdout %q stderr %q, want %q", tc.args, status, out, diagnostic, want)
			}
			continue
		}
		first, _, _ := strings.Cut(diagnostic, "\n")
		if status != 1 || out != "" || first != "secret: "+tc.want || strings.Contains(diagnostic, pastedValue) {
			t.Errorf("%q: status %d stderr %q, want %q", tc.args, status, diagnostic, tc.want)
		}
	}
	// The selector really applies: without prod OTHER is not selected.
	if _, out, _ := runCLI("show", "synthetic", "--env", "dev"); !strings.Contains(out, "  OTHER=<unset>\n") {
		t.Errorf("--env after FILE was ignored: %q", out)
	}
}

func TestStashOptionsAfterOperands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stash needs a console")
	}
	dir, _ := featureFixture(t)
	for name, args := range map[string][]string{
		"one": {"one", "TOKEN", "--env", "dev"}, "two": {"two", "--label=env=dev", "TOKEN"},
		"three": {"--env=dev", "three", "TOKEN"}, "-four": {"--env", "dev", "--", "-four", "TOKEN"},
	} {
		status, _, diagnostic := passCLI(t, append([]string{"stash"}, args...), []byte("synthetic"))
		data, err := os.ReadFile(filepath.Join(dir, name+".secret"))
		if status != 0 || err != nil || string(data) != "[env=dev]\nTOKEN=synthetic\n" {
			t.Errorf("%q: status %d stderr %q stored %q", args, status, diagnostic, data)
		}
	}
}

// Each refusal says what to change. None may fall back to the generic text.
func TestRequestRefusals(t *testing.T) {
	dir, ref := featureFixture(t)
	key := filepath.Join(filepath.Dir(dir), ".secrets", ".age-keys", "identity")
	for _, sub := range []string{"clip", "stash", "run", "exec"} {
		operands := []string{"age:team", "TOKEN"}
		if sub == "run" || sub == "exec" {
			operands = []string{"-f", "age:team", "--", "never-started"}
		}
		for _, tc := range []struct {
			options []string
			want    string
		}{
			{[]string{"--age-identity", pastedValue}, "--age-identity" + ageKeyPathRule},
			{[]string{"--age-identity="}, "--age-identity" + ageKeyPathRule},
			{[]string{"--age-identity", key, "--age-identity", key}, "--age-identity may be given only once"},
		} {
			args := append(append([]string{sub}, tc.options...), operands...)
			status, out, diagnostic := runCLI(args...)
			checkUsageError(t, sub, tc.want, status, out, diagnostic)
		}
	}
	args := []string{"run", "-f", ref, "-f", "age:team", "--template-file", "absent", "--", "never-started"}
	if status, _, diagnostic := runCLI(args...); status != 1 || diagnostic != "secret: -f number 2: "+errAgeTemplate.Error()+"\n" {
		t.Errorf("age template: status %d stderr %q", status, diagnostic)
	}
	if runtime.GOOS == "windows" {
		return // stash needs a console.
	}
	stash := func(ref, value, want string) {
		t.Helper()
		if status, _, diagnostic := passCLI(t, []string{"stash", ref, "TOKEN"}, []byte(value)); status != 1 || diagnostic != want {
			t.Errorf("stash %s: status %d stderr %q, want %q", ref, status, diagnostic, want)
		}
	}
	_, _, invalid := passCLI(t, []string{"stash", "synthetic", "TOKEN"}, []byte("two\nlines"))
	stash("age:team", "two\nlines", invalid)
	stash("pass:team", "two\nlines", invalid)
	t.Setenv("PASSWORD_STORE_DIR", "relative")
	stash("pass:team", "synthetic", "secret: pass provider operation failed\n")
	t.Setenv("PASSWORD_STORE_DIR", "")
	t.Chdir(filepath.Dir(dir))
	t.Setenv("SECRETS_DIR", "stores")
	stash("pass:team", "synthetic", "secret: "+usageError("stash", "pass stores need an absolute SECRETS_DIR").Error()+"\n")
}
