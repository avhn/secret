package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/avhn/secret/internal/backend"
	"github.com/avhn/secret/internal/feature"
	"github.com/avhn/secret/internal/store"
	"github.com/avhn/secret/internal/testutil"
)

func TestDoctorReport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes and paths differ on Windows")
	}
	dir, _ := featureFixture(t)
	write := func(name, text string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := testutil.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	loose := write("loose name.secret", "A=synthetic\n", 0644)
	broken := write("broken.keys", "nonsense\n", 0600)
	write("team.pass-keys", "secret-manifest-v1\nbackend=pass\n", 0600)
	write("line\nbreak.secret", "A=synthetic\n", 0600)
	if err := os.Symlink(loose, filepath.Join(dir, "linked.secret")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("synthetic.secret", filepath.Join(dir, "private.secret")); err != nil {
		t.Fatal(err)
	}
	// The keystores of the machine that runs the test follow the stores.
	status, out, diagnostic := runCLI("doctor")
	stores, rest, _ := strings.Cut(out, "\nKeystores\n")
	want := "Stores\n" +
		"  ok    " + dir + "\n" +
		"  ok    " + filepath.Join(dir, "team.pass-keys") + "\n" +
		"  fix   " + filepath.Join(dir, "linked.secret") + "\n" +
		"        Other users can reach it. Run: chmod go-rwx '" + loose + "'\n" +
		"  fix   " + loose + "\n" +
		"        Other users can reach it. Run: chmod go-rwx '" + loose + "'\n" +
		"  ok    " + filepath.Join(dir, "private.secret") + "\n" +
		"        Linked to " + filepath.Join(dir, "synthetic.secret") + "\n" +
		"  ok    " + filepath.Join(dir, "synthetic.secret") + "\n" +
		"  fix   " + broken + "\n" +
		"        Stops secret list: invalid manifest backend.\n" +
		"  note  " + dir + "\n" +
		"        Skipped: a store whose name has control or formatting characters was not checked.\n"
	if status != 0 || diagnostic != "" || stores != want {
		t.Errorf("status %d, stderr %q, got:\n%s\nwant:\n%s", status, diagnostic, stores, want)
	}
	if !strings.HasSuffix(rest, "\n3 problems found. No value was read, and agent hooks are not checked here.\n") {
		t.Errorf("ending: %q", rest)
	}

	// The document for scripts carries the same checks, under stable names.
	_, out, _ = runCLI("doctor", "--format=json")
	var report feature.DoctorReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if last := report.Checks[len(report.Checks)-2]; last != (feature.DoctorCheck{Kind: "manifest", Target: broken, Status: "invalid", Detail: "invalid manifest backend"}) {
		t.Errorf("manifest check: %+v", last)
	}
}

func TestDiscoveryErrorsPointToDoctor(t *testing.T) {
	dir, _ := featureFixture(t)
	if err := testutil.WriteFile(filepath.Join(dir, "broken.keys"), []byte("nonsense\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"list", "show"} {
		if status, out, diagnostic := runCLI(sub); status != 1 || out != "" || diagnostic != "secret: invalid manifest backend; secret doctor shows which file\n" {
			t.Errorf("%s: status %d stdout %q stderr %q", sub, status, out, diagnostic)
		}
	}
}

func TestDoctorReportOnNamedStores(t *testing.T) {
	isolateCLI(t)
	_, out, _ := runCLI("doctor")
	dir := os.Getenv("SECRETS_DIR")
	if !strings.HasPrefix(out, "Stores\n  note  "+dir+"\n        Not created yet. secret stash creates it with the first key.\n\nKeystores\n") ||
		!strings.HasSuffix(out, "\nNo problems found. No value was read, and agent hooks are not checked here.\n") {
		t.Errorf("first run:\n%s", out)
	}
	_, out, _ = runCLI("doctor", "absent")
	if !strings.Contains(out, "  fix   "+filepath.Join(dir, "absent.secret")+"\n        Not found.\n") || !strings.Contains(out, "\n1 problem found.") {
		t.Errorf("missing store:\n%s", out)
	}
}

func TestDoctorTextListsRecoveryCandidates(t *testing.T) {
	out := doctorText(feature.DoctorReport{
		Checks:     []feature.DoctorCheck{{Kind: "recovery", Target: "keychain:team", Status: "manual_verification"}},
		Candidates: []feature.DoctorCandidate{{Reference: "keychain:team", Phase: "prepared", Key: "TOKEN", Labels: map[string]string{"env": "dev"}, Account: "0123"}},
	}, "")
	for _, want := range []string{"  fix   keychain:team\n", "  keychain:team  TOKEN [env=dev], account 0123 (prepared)\n", "\n1 problem found."} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestDiffReport(t *testing.T) {
	dir, ref := featureFixture(t)
	other := filepath.Join(dir, "other.secret")
	if err := testutil.WriteFile(other, []byte("TOKEN=synthetic\nLONG_KEY_NAME=synthetic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"synthetic", "other"}, "left   " + ref + "\nright  file:" + other + "\n\nTOKEN          both\nOTHER          neither\nLONG_KEY_NAME  right only\n"},
		{[]string{"--env", "dev", "--env", "prod", "synthetic"}, "left   " + ref + " [env=dev]\nright  " + ref + " [env=prod]\n\nTOKEN  both        right [env=prod]\nOTHER  right only  right [env=prod]\n"},
	} {
		// Paths print as resolved; references keep their spelling.
		want := strings.ReplaceAll(tt.want, "file:", "")
		if status, out, diagnostic := runCLI(append([]string{"diff"}, tt.args...)...); status != 0 || strings.ReplaceAll(out, "file:", "") != want {
			t.Errorf("%v: status %d %s got:\n%s\nwant:\n%s", tt.args, status, diagnostic, out, want)
		}
	}
}

func TestAuditReport(t *testing.T) {
	at := time.Date(2026, 1, 31, 12, 0, 0, 5e8, time.FixedZone("", 3600))
	got := auditText(feature.AuditRecords{Events: []store.AuditEvent{
		{Time: at, Action: store.ActionImport, Source: "dotenv:/a/.env", Target: "file:/a/team.secret", Keys: []string{"A", "B"}, Labels: map[string]string{"env": "dev"}, Outcome: store.AuditSuccess},
		{Time: at, Action: store.ActionDelete, Target: "keychain:team", Keys: []string{"A"}, Outcome: store.AuditDeclined},
	}})
	want := "TIME                  ACTION  OUTCOME   STORE                                  KEYS\n" +
		"2026-01-31T11:00:00Z  import  success   dotenv:/a/.env to file:/a/team.secret  A, B [env=dev]\n" +
		"2026-01-31T11:00:00Z  delete  declined  keychain:team                          A\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := auditText(feature.AuditRecords{}); got != "No matching events.\n" {
		t.Errorf("empty: %q", got)
	}
}

func TestJSONReferences(t *testing.T) {
	dir, _ := featureFixture(t)
	account := strings.Repeat("0", 32)
	if err := testutil.WriteFile(filepath.Join(dir, "team.keys"), []byte("secret-manifest-v1\nbackend=keychain\nTOKEN\t\t"+account+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	path := filepath.Join(dir, "synthetic.secret")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"list"}, "keychain:team|file:" + path},
		{[]string{"show"}, "keychain:team|file:" + path},
		{[]string{"show", "synthetic", path, "file:" + path}, "file:" + path + "|file:" + path + "|file:" + path},
		{[]string{"show", "synthetic.secret", "file:synthetic.secret", "keychain:team"}, "file:" + path + "|file:" + path + "|keychain:team"},
		{[]string{"diff", "synthetic", "keychain:team"}, "file:" + path + "|keychain:team"},
		{[]string{"diff", "./synthetic.secret"}, "file:" + path + "|file:" + path},
	} {
		status, out, diagnostic := runCLI(append([]string{tc.args[0], "--format=json"}, tc.args[1:]...)...)
		type scope struct{ Reference string }
		var document struct {
			Stores      []scope
			Left, Right scope
		}
		if err := json.Unmarshal([]byte(out), &document); err != nil {
			t.Fatalf("%v: status %d stderr %q: %v", tc.args, status, diagnostic, err)
		}
		if tc.args[0] == "diff" {
			document.Stores = []scope{document.Left, document.Right}
		}
		var got []string
		for _, item := range document.Stores {
			got = append(got, item.Reference)
		}
		if strings.Join(got, "|") != tc.want {
			t.Errorf("%v: %q, want %q", tc.args, got, tc.want)
		}
	}
	// Text output keeps the reference as resolved.
	for _, tc := range []struct{ args, want string }{
		{"list", "keychain:team\n" + path + "\n"},
		{"diff ./synthetic.secret", "left   ./synthetic.secret\nright  ./synthetic.secret\n"},
	} {
		if _, out, _ := runCLI(strings.Fields(tc.args)...); !strings.HasPrefix(out, tc.want) {
			t.Errorf("%s: %q, want prefix %q", tc.args, out, tc.want)
		}
	}
}

// The link leads to another directory, whose parent holds a store of the same name.
func TestReportsReadTheSameStoreAsText(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows itself removes .. from the text of a path")
	}
	dir, _ := featureFixture(t)
	other, err := filepath.EvalSymlinks(testutil.TempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := testutil.Mkdir(filepath.Join(other, "target"), 0700); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{filepath.Join(dir, "probe.secret"): "WRONG=synthetic\n", filepath.Join(other, "probe.secret"): "RIGHT=synthetic\n"} {
		if err := testutil.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(other, "target"), filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	right := filepath.Join(other, "probe.secret")
	for _, name := range []string{"file:alias/../probe.secret", "./alias/../probe.secret", dir + "/alias/../probe.secret"} {
		if _, out, _ := runCLI("show", name); !strings.Contains(out, "RIGHT=") {
			t.Fatalf("text show %s: %q", name, out)
		}
		for _, sub := range []string{"show", "diff"} {
			if _, out, diagnostic := runCLI(sub, "--format=json", name); !strings.Contains(out, `"file:`+right+`"`) || !strings.Contains(out, `"RIGHT"`) || strings.Contains(out, "WRONG") {
				t.Errorf("%s %s: %q %q", sub, name, out, diagnostic)
			}
		}
		for _, format := range [][]string{nil, {"--format=json"}} {
			if _, out, diagnostic := runCLI(append([]string{"doctor", name}, format...)...); !strings.Contains(out, right) || strings.Contains(out, filepath.Join(dir, "probe.secret")) {
				t.Errorf("doctor %s: %q %q", name, out, diagnostic)
			}
		}
	}
	t.Setenv("SECRETS_ENV", "alias/../probe.secret")
	for _, sub := range []string{"list", "show"} {
		if _, out, _ := runCLI(sub, "--format=json"); !strings.Contains(out, `"file:`+right+`"`) || !strings.Contains(out, `"RIGHT"`) {
			t.Errorf("%s with SECRETS_ENV: %q", sub, out)
		}
	}
	// doctor checks a folder with or without the slash that Tab adds.
	for _, name := range []string{other, other + "/", "alias/..", "alias/../", "alias/.././."} {
		if status, out, diagnostic := runCLI("doctor", "--format=json", "file:"+name); status != 0 || !strings.Contains(out, `"`+other+`"`) {
			t.Errorf("doctor %s: status %d %q %q", name, status, out, diagnostic)
		}
	}
	// A link that is named last is checked as a link, also with a slash.
	if err := os.Symlink("target", filepath.Join(other, "last")); err != nil {
		t.Fatal(err)
	}
	for _, end := range []string{"", "/", "/."} {
		if _, out, _ := runCLI("doctor", "--format=json", "file:alias/../last"+end); !strings.Contains(out, `"`+filepath.Join(other, "last")+`"`) {
			t.Errorf("link with %q: %q", end, out)
		}
	}
	if status, out, _ := runCLI("show", "--format=json", "file:absent/../probe.secret"); status != 1 || out != "" {
		t.Errorf("unresolvable path: status %d, %q", status, out)
	}
}

// A trailing slash asks for a folder, in JSON as in text.
func TestFileWithTrailingSlash(t *testing.T) {
	dir, _ := featureFixture(t)
	if err := testutil.WriteFile(filepath.Join(dir, "probe.secret"), []byte("TOKEN=synthetic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	separator := string(filepath.Separator)
	for _, end := range []string{"/", separator, "/.", separator + "."} {
		for _, name := range []string{"file:probe.secret" + end, "." + separator + "probe.secret" + end, dir + separator + "probe.secret" + end} {
			for _, args := range [][]string{{"show", name}, {"show", "--format=json", name}, {"diff", "--format=json", name}} {
				if status, out, diagnostic := runCLI(args...); status != 1 || strings.Contains(out, "TOKEN") {
					t.Errorf("%q: status %d, %q %q", args, status, out, diagnostic)
				}
			}
		}
	}
}

// A file in the working directory comes before the store of the same name.
func TestWorkingDirectoryStores(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stash reads only from a console on Windows")
	}
	stores, _ := featureFixture(t)
	dir := t.TempDir()
	t.Chdir(dir)
	stash := []string{"stash", "demo", "TOKEN"}
	if status, out, _ := passCLI(t, stash, []byte("synthetic")); status != 0 || out != "stored TOKEN in "+filepath.Join(stores, "demo.secret")+"\n" {
		t.Errorf("store: status %d, %q", status, out)
	}
	if err := testutil.WriteFile(filepath.Join(dir, "demo"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if status, out, _ := passCLI(t, stash, []byte("synthetic")); status != 0 || out != "stored TOKEN in demo\n" {
		t.Errorf("file: status %d, %q", status, out)
	}
}

// Without HOME and SECRETS_DIR only the default stores are out of reach, and none is
// looked for or created in the working directory.
func TestWithoutHome(t *testing.T) {
	stores, _ := featureFixture(t)
	path := filepath.Join(stores, "base.secret")
	if err := testutil.WriteFile(path, []byte("TOKEN=synthetic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := testutil.TempDir(t)
	t.Chdir(dir)
	for _, name := range []string{"HOME", "USERPROFILE", "SECRETS_DIR", "SECRETS_ENV"} {
		t.Setenv(name, "")
	}
	explicit := [][]string{{"show", path}, {"show", "--format=json", path}, {"diff", path, path}, {"doctor", path}, {"completion", "bash"},
		{"run", "-f", path, "--", os.Args[0], "-test.run=^$"}}
	folder := [][]string{{"list"}, {"list", "--format=json"}, {"list", "--backend=age"}, {"show"}, {"show", "base"}, {"show", "--format=json", "base"}, {"show", "keychain:base"},
		{"doctor"}, {"doctor", "base"}, {"run", "-f", "base", "--", "synthetic-child"}, {"run", "-f", "age:base", "--", "synthetic-child"}}
	for _, args := range explicit {
		// A child on Windows needs a real standard input.
		if status, _, diagnostic := passCLI(t, args, nil); status != 0 {
			t.Errorf("%q: status %d %q", args, status, diagnostic)
		}
	}
	for _, args := range append(folder, []string{"stash", path, "TOKEN"}, []string{"delete", "file:" + path, "TOKEN"}) {
		if status, out, diagnostic := runCLI(args...); status != 1 || out != "" || diagnostic != "secret: "+store.ErrNoHome.Error()+"\n" {
			t.Errorf("%q: status %d %q %q", args, status, out, diagnostic)
		}
	}
	for _, name := range []string{"trap.secret", "trap.keys", "trap.pass-keys", "trap.secret.age", ".secrets.env"} {
		if err := testutil.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, line := range []string{"secret show ", "secret show age:", "secret age-rekey ", "secret run -f "} {
		if status, out, diagnostic := passCLI(t, []string{"completion", "--", "zsh"}, []byte(line)); status != 0 || strings.Contains(out, "trap") {
			t.Errorf("completion of %q: status %d %q %q", line, status, out, diagnostic)
		}
	}
	for _, name := range []string{"trap.secret", "trap.keys", "trap.pass-keys", "trap.secret.age", ".secrets.env"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("the working directory has %v, %v", entries, err)
	}
	t.Setenv("SECRETS_DIR", stores)
	for _, args := range append(explicit, []string{"list"}, []string{"show"}, []string{"show", "base"}, []string{"doctor"}) {
		if status, _, diagnostic := passCLI(t, args, nil); status != 0 {
			t.Errorf("%q with SECRETS_DIR: status %d %q", args, status, diagnostic)
		}
	}
}

// stash writes the file that show reads, or none.
func TestStashPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stash reads only from a console on Windows")
	}
	featureFixture(t)
	dir := testutil.TempDir(t)
	t.Chdir(dir)
	for _, folder := range []string{"other", "other/sub", "real"} {
		if err := testutil.Mkdir(folder, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"link": "other/sub", "loop": "real"} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	for path, file := range map[string]string{
		"link/../a.secret": "other/a.secret", "./link/.././b.secret": "other/b.secret", "real/../c.secret": "c.secret", "./d.secret": "d.secret",
		"real/../fresh/g.secret": "fresh/g.secret", "link/../new/./deep/h.secret": "other/new/deep/h.secret",
		"new.secret/": "", "real/.": "", "real/..": "", "loop/e.secret": "", "real/../loop/f.secret": "", "missing/../i.secret": "",
	} {
		status, out, diagnostic := passCLI(t, []string{"stash", "file:" + path, "TOKEN"}, []byte("synthetic"))
		if file == "" {
			if status != 1 || out != "" || diagnostic == "" {
				t.Errorf("%s: status %d %q %q", path, status, out, diagnostic)
			}
			continue
		}
		if data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(file))); status != 0 || err != nil || string(data) != "TOKEN=synthetic\n" {
			t.Errorf("%s: status %d %q, %v", path, status, diagnostic, err)
		}
		if status, _, diagnostic := runCLI("show", path); status != 0 {
			t.Errorf("show %s: status %d %q", path, status, diagnostic)
		}
	}
	var files []string
	_ = filepath.WalkDir(dir, func(path string, entry os.DirEntry, _ error) error {
		if !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
			files = append(files, entry.Name())
		}
		return nil
	})
	if slices.Sort(files); !slices.Equal(files, []string{"a.secret", "b.secret", "c.secret", "d.secret", "g.secret", "h.secret"}) {
		t.Errorf("files %q", files)
	}
}

func TestAuditCommand(t *testing.T) {
	stores, _ := featureFixture(t)
	dir := filepath.Join(filepath.Dir(stores), "audit")
	status, out, diagnostic := runCLI("audit", "--audit-dir", dir)
	if status != 1 || out != "" || !strings.HasPrefix(diagnostic, "secret: the directory in --audit-dir does not exist; ") || strings.Contains(diagnostic, dir) {
		t.Errorf("missing directory: status %d stdout %q stderr %q", status, out, diagnostic)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("audit created the directory that it reads")
	}
	log, err := feature.OpenAudit(feature.AuditConfig{Enabled: true, Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	event := store.AuditEvent{Version: store.AuditEventVersion, Time: time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC), Action: store.ActionDelete, Target: "keychain:team", Keys: []string{"TOKEN"}, Outcome: store.AuditSuccess}
	if err := log.Record(event); err != nil {
		t.Fatal(err)
	}
	const text = "TIME                  ACTION  OUTCOME  STORE          KEYS\n2026-01-31T12:00:00Z  delete  success  keychain:team  TOKEN\n"
	const document = `{"version":1,"events":[{"version":1,"time":"2026-01-31T12:00:00Z","action":"delete","target":"keychain:team","keys":["TOKEN"],"labels":{},"outcome":"success"}]}` + "\n"
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--audit-dir", dir}, text},
		{[]string{"--directory", dir}, text},
		{[]string{"--audit-dir", dir, "--format=json"}, document},
		{[]string{"--directory=" + dir, "--format", "json"}, document},
	} {
		if status, out, diagnostic := runCLI(append([]string{"audit"}, tc.args...)...); status != 0 || out != tc.want {
			t.Errorf("%v: status %d stderr %q got:\n%s\nwant:\n%s", tc.args, status, diagnostic, out, tc.want)
		}
	}
	if runtime.GOOS == "windows" {
		return // Creating a link needs a privilege there.
	}
	link := dir + "-link"
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if status, _, diagnostic := runCLI("audit", "--audit-dir", link); status != 1 || !strings.Contains(diagnostic, "no symbolic links") || strings.Contains(diagnostic, link) {
		t.Errorf("linked directory: status %d %q", status, diagnostic)
	}
}

// failingProvider stands for a keystore that lost an item or is locked.
type failingProvider struct{ backend.Provider }

func (failingProvider) Get(string, string) ([]byte, error) {
	return []byte(pastedValue), errors.New(pastedValue)
}

func TestStoreErrorsNameTheNextStep(t *testing.T) {
	dir, _ := featureFixture(t)
	account := strings.Repeat("0", 32)
	for name, content := range map[string]string{
		"team.keys":            "secret-manifest-v1\nbackend=keychain\nTOKEN\t\t" + account + "\n",
		"win.wincred-keys":     "secret-manifest-v1\nbackend=wincred\nTOKEN\t\t" + account + "\n",
		"old.onepassword-keys": "synthetic",
		"a b.secret":           "secret-age-store-v1\nsynthetic\n",
	} {
		if err := testutil.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const lookup, unsupported, invalid = "backend lookup failed", "backend not yet supported in the Go build", "invalid store metadata"
	hint := func(message, ref string) string {
		return "secret: " + message + "; check the store with: secret doctor " + ref + "\n"
	}
	envelope, _ := quotePath("file:" + filepath.Join(dir, "a b.secret"))
	unnamed := func(message string) string { return "secret: " + message + "; check your stores with: secret doctor\n" }
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"show", "onepassword:old"}, hint(unsupported, "onepassword:old")},
		{[]string{"show", "onepassword:" + pastedValue}, unnamed(unsupported)},
		{[]string{"clip", "onepassword:" + pastedValue, "TOKEN"}, unnamed(unsupported)},
		{[]string{"run", "-f", "onepassword:old", "--", "never-started"}, hint(unsupported, "onepassword:old")},
		{[]string{"clip", "keychain:team", "TOKEN"}, hint(lookup, "keychain:team")},
		{[]string{"run", "-f", "keychain:team", "--", "never-started"}, hint(lookup, "keychain:team")},
		{[]string{"show", "--format=json", "a b"}, hint(invalid, envelope)},
		{[]string{"diff", "--format=json", "synthetic", "a b"}, hint(invalid, envelope)},
		{[]string{"show", "--format=json", "keychain:../" + pastedValue}, unnamed(invalid)},
		{[]string{"diff", "age:" + pastedValue + "/x"}, unnamed(invalid)},
		{[]string{"register", "onepassword:" + pastedValue, "TOKEN"}, "secret: " + unsupported + "; see: secret help register\n"},
	} {
		var out, diagnostic bytes.Buffer
		c := command{out: &out, errOut: &diagnostic, dir: dir, loc: store.Locator{Home: filepath.Dir(dir), SecretsDir: dir, IsFile: func(string) bool { return false }}}
		status := 0
		if strings.Contains(tc.want, lookup) {
			c.openRead = func(_ context.Context, dir, ref string) ([]store.ManifestRecord, backend.Provider, string, error) {
				records, err := backend.ListNames(dir, ref)
				return records, failingProvider{}, "secret/team", err
			}
			if tc.args[0] == "run" {
				status = c.launch("run", tc.args[1:])
			} else {
				_, err := c.lookup(tc.args[1], tc.args[2], nil)
				status = c.failure(c.storeError(err, tc.args[1]))
			}
		} else {
			status = Main(tc.args, nil, &out, &diagnostic)
		}
		if status != 1 || out.Len() != 0 || diagnostic.String() != tc.want {
			t.Errorf("%v: status %d stdout %q stderr %q, want %q", tc.args, status, out.String(), diagnostic.String(), tc.want)
		}
	}
	if runtime.GOOS != "windows" {
		if _, _, diagnostic := runCLI("clip", "wincred:win", "TOKEN"); diagnostic != hint(unsupported, "wincred:win") {
			t.Errorf("wincred: %q", diagnostic)
		}
	}
}

func TestLockedAuditLog(t *testing.T) {
	stores, _ := featureFixture(t)
	dir := filepath.Join(filepath.Dir(stores), "audit")
	log, err := feature.OpenAudit(feature.AuditConfig{Enabled: true, Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := testutil.Mkdir(filepath.Join(dir, ".audit-lock"), 0700); err != nil {
		t.Fatal(err)
	}
	const step = "a lock exists; make sure that no other secret command is still writing this log, then remove .audit-lock from the audit directory"
	if status, _, diagnostic := runCLI("audit", "--audit-dir", dir); status != 1 || diagnostic != "secret: operator audit failed: "+step+"\n" {
		t.Errorf("query: status %d stderr %q", status, diagnostic)
	}
	result := feature.OperatorResult{Action: store.ActionDelete, Target: "keychain:team", Records: []feature.OperatorRecord{{Key: "TOKEN"}}}
	err = recordOperatorEvents(log, result, nil)
	if err == nil || !strings.HasPrefix(auditIncomplete(err), "operation completed; ") || !strings.HasSuffix(auditIncomplete(err), step) {
		t.Errorf("record: %v", err)
	}
}

func TestTextOutputShowsInvisibleCharacters(t *testing.T) {
	for text, want := range map[string]string{
		"/a/plain name.secret": "/a/plain name.secret",
		`C:\new\team.secret`:   `C:\new\team.secret`,
		"/a/\u00fc'\u2019":     "/a/\u00fc'\u2019",
		"a\nb\tc\x1b[31m\x7f":  `a\nb\tc\x1b[31m\x7f`,
		"a\u202eb\u2028\u009b": `a\u202eb\u2028\u009b`,
		"a\xffb\ufffd":         "a\\xffb\ufffd",
	} {
		if got := visible(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	if runtime.GOOS == "windows" {
		return // Such names cannot exist there.
	}
	dir, _ := featureFixture(t)
	path := filepath.Join(dir, "two\nlines\u202e.secret")
	if err := testutil.WriteFile(path, []byte("TOKEN=synthetic\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, filepath.Join(dir, "link.secret")); err != nil {
		t.Fatal(err)
	}
	folder := path + "x"
	if err := testutil.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	shown := filepath.Join(dir, `two\nlines\u202e.secret`)
	for _, args := range [][]string{{"list"}, {"show"}, {"show", path}, {"diff", path, "synthetic"}, {"doctor"}, {"show", folder}, {"run", "-f", folder, "--", "never-started"}} {
		_, out, diagnostic := runCLI(args...)
		out += diagnostic
		if strings.Contains(out, "two\n") || strings.Contains(out, "\u202e") {
			t.Errorf("%q prints the raw name: %q", args, out)
		}
		if args[0] != "doctor" && !strings.Contains(out, shown) {
			t.Errorf("%q does not name the store: %q", args, out)
		}
	}
	// JSON keeps the exact name.
	_, out, _ := runCLI("show", "--format=json", path)
	var document feature.Inventory
	if err := json.Unmarshal([]byte(out), &document); err != nil || document.Stores[0].Reference != "file:"+path {
		t.Errorf("JSON reference: %q, %v", out, err)
	}
}

func TestMissingStoresAreNotEchoed(t *testing.T) {
	for _, e := range []error{os.ErrNotExist, &os.PathError{Op: "open", Path: pastedValue, Err: os.ErrNotExist}} {
		if got := withoutPath(e); got != errMissingStore {
			t.Errorf("%T: %v", e, got)
		}
	}
	dir, _ := featureFixture(t)
	missing := filepath.Join(dir, "absent")
	if runtime.GOOS != "windows" {
		missing = filepath.Join(dir, "two\nlines\u202e")
	}
	t.Setenv("SECRETS_DIR", missing)
	const fixed = "secret: the store is missing or not a regular file; see the stores with: secret list\n"
	folder := filepath.Dir(missing) + string(filepath.Separator)
	// Windows has no path that starts with one slash or has a colon in a name.
	unixPath := fixed
	if runtime.GOOS == "windows" {
		unixPath = "secret: invalid keystore name\n"
	}
	for ref, want := range map[string]string{
		"keychain:" + pastedValue: fixed, pastedValue: fixed, "file:" + pastedValue: fixed, "./" + pastedValue: fixed,
		// Base64 text and URLs have slashes too.
		"synthetic/K7MDENG/bPxRfi+EY=": fixed, "/9j/synthetic+Q=": unixPath, "/synthetic9jQ=": unixPath,
		"https://user:synthetic@host.invalid/x": unixPath,
		// A typo in a real path must be easy to find.
		folder + "typo.secret":          "secret: " + folder + "typo.secret is missing or not a regular file\n",
		"file:" + folder + "typo\u202e": "secret: " + folder + `typo\u202e is missing or not a regular file` + "\n",
	} {
		for _, args := range [][]string{{"show", ref}, {"clip", ref, "TOKEN"}, {"run", "-f", ref, "--", "never-started"}, {"exec", "-f", ref, "--", "never-started"}} {
			if status, out, diagnostic := runCLI(args...); status != 1 || out != "" || diagnostic != want {
				t.Errorf("%q: status %d stdout %q stderr %q", args, status, out, diagnostic)
			}
		}
	}
	// With several stores the error says which one it is about.
	present := folder + "present.secret"
	if err := testutil.WriteFile(present, []byte("TOKEN=synthetic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for second, want := range map[string]string{
		pastedValue:                     strings.Replace(fixed, "the store", "-f number 2: the store", 1),
		present + "/K7MDENG":            strings.Replace(fixed, "the store", "-f number 2: the store", 1),
		"age:absent":                    "secret: -f number 2: ",
		"keychain:" + pastedValue + "2": "secret: -f number 2: ",
		"keychain:" + pastedValue + "/": "secret: -f number 2: invalid keystore name\n",
	} {
		if status, _, diagnostic := runCLI("run", "-f", present, "-f", second, "--", "never-started"); status != 1 || !strings.HasPrefix(diagnostic, want) || strings.Contains(diagnostic, pastedValue) {
			t.Errorf("%q as the second store: status %d stderr %q", second, status, diagnostic)
		}
	}
	// A missing key is not about one store.
	if status, _, diagnostic := runCLI("run", "-f", present, "-f", present, "--key", "ABSENT", "--", "never-started"); status != 1 || strings.Contains(diagnostic, "number") {
		t.Errorf("missing key: status %d stderr %q", status, diagnostic)
	}
}

func TestDoctorSuggestsOnlyWorkingCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes and names differ on Windows")
	}
	dir, _ := featureFixture(t)
	const manual = "        Other users can reach it; remove the permissions of group and others.\n"
	for name, hidden := range map[string]bool{"plain": false, "FILE": false, "right\u202e": true} {
		path := filepath.Join(filepath.Dir(dir), name)
		if err := testutil.WriteFile(path, []byte("A=synthetic\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.secret")
		_ = os.Remove(link)
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		want := "        Other users can reach it. Run: chmod go-rwx " + path + "\n"
		if hidden {
			want = manual
		}
		// The command for a link names the file that it leads to.
		if _, out, _ := runCLI("doctor", link); !strings.Contains(out, want) || strings.Contains(out, "go-rwx FILE\n") {
			t.Errorf("link to %q:\n%s", name, out)
		}
		status, note := doctorNotes(feature.DoctorCheck{Kind: "mode", Status: "insecure", Target: path}, dir)
		if status != "fix" || "        "+note+"\n" != want {
			t.Errorf("%q: %s %q", name, status, note)
		}
	}
}

func TestStashHintWithDash(t *testing.T) {
	dir, _ := featureFixture(t)
	t.Chdir(dir)
	for name, want := range map[string]string{"synthetic": "synthetic", "-dash": "-- -dash", "--env=prod": "-- '--env=prod'"} {
		if err := testutil.WriteFile(filepath.Join(dir, name+".secret"), []byte("A=synthetic\n"), 0600); err != nil {
			t.Fatal(err)
		}
		_, _, diagnostic := runCLI("run", "-f", name, "--key", "MISSING", "--env", "dev", "--", "never-started")
		hint := "secret stash --env dev " + want + " MISSING\n"
		if !strings.HasSuffix(diagnostic, hint) {
			t.Errorf("%s: %q, want suffix %q", name, diagnostic, hint)
		}
		// The suggestion parses back to the same store and labels.
		selected, operands, err := selectors("stash", strings.Fields(strings.ReplaceAll(hint, "'", ""))[2:])
		if err != nil || len(operands) != 2 || operands[0] != name || selected["env"] != "dev" {
			t.Errorf("%s: %q parses to %q %v, %v", name, hint, operands, selected, err)
		}
	}
}

func TestSuggestionsNameTheExactStore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("such names cannot exist there")
	}
	dir, _ := featureFixture(t)
	t.Chdir(dir)
	for _, name := range []string{"FILE", "two\nlines", "it\u2019s", "-dash"} {
		if err := testutil.WriteFile(name, []byte("A=synthetic\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const unshown = "MISSING is missing or empty; add it to the last store; the command cannot be shown exactly"
	for _, name := range []string{"two\nlines", "it\u2019s"} {
		if _, _, diagnostic := runCLI("run", "-f", name, "--key", "MISSING", "--", "never-started"); diagnostic != "secret: "+unshown+"\n" {
			t.Errorf("run %q: %q", name, diagnostic)
		}
	}
	c := command{dir: dir, ageIdentity: "/a/two\nlines"}
	hint := c.stashHint(launchOptions{files: []string{"age:team"}, lastFile: "age:team"})
	if got := missingKeyError("MISSING", false, hint).Error(); got != unshown {
		t.Errorf("age identity: %q", got)
	}
	for ref, want := range map[string]string{"-dash": "store with: secret doctor -- -dash", "FILE": "store with: secret doctor FILE", "two\nlines": "stores with: secret doctor", "absent": "stores with: secret doctor"} {
		if got := c.storeError(backend.ErrLookup, ref).Error(); !strings.HasSuffix(got, want) {
			t.Errorf("%q: %q, want suffix %q", ref, got, want)
		}
	}
	if status, out, diagnostic := runCLI("doctor", "--", "-dash"); status != 0 || !strings.Contains(out, filepath.Join(dir, "-dash")+"\n") {
		t.Errorf("doctor -- -dash: status %d stdout %q stderr %q", status, out, diagnostic)
	}
}

func TestDoctorDiscoveryIsBounded(t *testing.T) {
	dir, _ := featureFixture(t)
	const total = doctorStoreLimit + 22
	for i := range total {
		if err := testutil.WriteFile(filepath.Join(dir, fmt.Sprintf("broken%03d.keys", i)), []byte("nonsense\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	_, out, _ := runCLI("doctor", "--format=json")
	var report feature.DoctorReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, check := range report.Checks {
		counts[check.Kind]++
	}
	if counts["manifest"] != doctorStoreLimit || counts["discovery"] != 1 {
		t.Errorf("%d broken manifests gave %d checks and %d notes", total, counts["manifest"], counts["discovery"])
	}
	if _, out, _ := runCLI("doctor"); strings.Count(out, "Skipped: only the first 128 stores are checked at once.") != 1 {
		t.Errorf("text report:\n%s", out)
	}
}

func TestDoctorDiscoveryThroughLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink permissions differ on Windows")
	}
	dir, _ := featureFixture(t)
	if err := testutil.WriteFile(filepath.Join(dir, "broken.keys"), []byte("nonsense\n"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(dir), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	opened := func(args ...string) bool {
		_, out, _ := runCLI(append([]string{"doctor"}, args...)...)
		return strings.Contains(out, "invalid manifest backend")
	}
	if !opened("--format=json") || !opened() {
		t.Error("the broken manifest was not reported")
	}
	t.Setenv("SECRETS_DIR", link)
	if _, out, _ := runCLI("doctor", "--format=json"); opened("--format=json") || !strings.Contains(out, "its stores were not checked") {
		t.Errorf("the JSON report opened a manifest behind the link: %s", out)
	}
	if !opened() {
		t.Error("the text report no longer follows the link")
	}
}

func TestDoctorChecksTypographicNames(t *testing.T) {
	dir, _ := featureFixture(t)
	path := filepath.Join(dir, "it\u2019s.secret")
	if err := testutil.WriteFile(path, []byte("A=synthetic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, format := range [][]string{nil, {"--format=json"}} {
		if _, out, _ := runCLI(append([]string{"doctor"}, format...)...); !strings.Contains(out, filepath.Base(path)) || strings.Contains(out, "was not checked") {
			t.Errorf("doctor %q:\n%s", format, out)
		}
	}
}

func TestDoctorInspectsWithinItsBudget(t *testing.T) {
	dir, _ := featureFixture(t)
	for i := range doctorStoreLimit + 22 {
		if err := testutil.WriteFile(filepath.Join(dir, fmt.Sprintf("store%03d.secret", i)), []byte("A=synthetic\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	inspected := 0
	find := func(dir string, follow bool) (refs []string, found []feature.DoctorCheck) {
		inspected = 0
		c := command{dir: dir, loc: store.Locator{Home: filepath.Dir(dir), SecretsDir: dir, SecretsEnv: filepath.Join(filepath.Dir(dir), "absent"), IsFile: func(path string) bool {
			if strings.HasPrefix(path, dir) {
				inspected++
			}
			info, err := os.Stat(path)
			return err == nil && info.Mode().IsRegular()
		}}}
		return c.doctorStores(follow)
	}
	if refs, found := find(dir, false); len(refs) != doctorStoreLimit || len(found) != 1 || inspected != doctorStoreLimit {
		t.Errorf("%d stores, %d notes, %d files inspected", len(refs), len(found), inspected)
	}
	if runtime.GOOS == "windows" {
		return // Symlink permissions differ there.
	}
	link := filepath.Join(filepath.Dir(dir), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if refs, found := find(link, false); len(refs) != 0 || len(found) != 1 || inspected != 0 {
		t.Errorf("behind the link: %d stores, %d notes, %d files inspected", len(refs), len(found), inspected)
	}
	if refs, _ := find(link, true); len(refs) != doctorStoreLimit {
		t.Errorf("the text report checks %d stores behind the link", len(refs))
	}
}

func TestDiscoveredFileIsNeverAProvider(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a colon cannot stand in a file name")
	}
	dir, _ := featureFixture(t)
	t.Chdir(filepath.Dir(dir))
	for _, name := range []string{"onepassword:team", "keychain:team", "age:team", "file:team"} {
		if err := testutil.WriteFile(name, []byte("A=synthetic\n"), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SECRETS_ENV", name)
		want := `"file:` + filepath.Join(filepath.Dir(dir), name) + `"`
		for _, sub := range []string{"list", "show"} {
			if status, out, diagnostic := runCLI(sub, "--format=json"); status != 0 || !strings.Contains(out, `"reference":`+want) {
				t.Errorf("%s %s: status %d stdout %q stderr %q", sub, name, status, out, diagnostic)
			}
		}
		status, out, diagnostic := runCLI("doctor", "--format=json")
		if status != 0 || !strings.Contains(out, `"kind":"mode","target":`+strings.Replace(want, "file:", "", 1)+`,"status":"private"`) {
			t.Errorf("doctor %s: status %d stdout %q stderr %q", name, status, out, diagnostic)
		}
	}
}
