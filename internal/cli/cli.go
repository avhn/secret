// Package cli implements the secret command line: argument parsing, help, completion, launching
// child processes and the terminal prompts for operator commands. cmd/secret calls Main.
//
// The rule to keep: the CLI's own messages carry names, never values or unrecognized argument text.
// get prints a value and therefore requires a terminal as stdout.
package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/avhn/secret/internal/backend"
	"github.com/avhn/secret/internal/feature"
	"github.com/avhn/secret/internal/hook"
	"github.com/avhn/secret/internal/secure"
	"github.com/avhn/secret/internal/store"
	"golang.org/x/term"
)

// Version is the release reported by the version command and the MCP server. main sets it.
var Version = "dev"

type command struct {
	in          *os.File
	out, errOut io.Writer
	ageIdentity string
	dir         string
	loc         store.Locator
	openRead    func(context.Context, string, string) ([]store.ManifestRecord, backend.Provider, string, error)
	// Explicit package-test injection only, never set by Main or the environment.
	onePasswordTest bool
}

func (c command) fail(message string, status int) int {
	fmt.Fprintln(c.errOut, "secret: "+message)
	return status
}
func (c command) failure(e error) int { return c.fail(e.Error(), 1) }
func isTerminal(w io.Writer) bool     { f, ok := w.(*os.File); return ok && term.IsTerminal(int(f.Fd())) }

// firstStoreHint tells a new user how a store comes to exist.
const firstStoreHint = "store a first value with: secret stash NAME KEY"

// discoveryFailure points to doctor, which names the file that stops discovery.
func (c command) discoveryFailure(e error) int {
	if errors.Is(e, store.ErrNoHome) {
		return c.failure(e)
	}
	return c.fail(e.Error()+"; secret doctor shows which file", 1)
}

// openFailure keeps the one read error that tells the user what to change.
func openFailure(e error) error {
	if errors.Is(e, store.ErrTooLarge) {
		return e
	}
	return errors.New("cannot open store")
}

// errMissingStore does not repeat the operand, which may be a pasted value.
var errMissingStore = errors.New("the store is missing or not a regular file; see the stores with: secret list")

// missingStore names path only if the operand cannot be a pasted value: something of
// that name exists, or at least its folder does.
func (c command) missingStore(path string) error {
	if _, err := os.Lstat(path); err != nil && !c.hasOwnFolder(path) {
		return errMissingStore
	}
	return fmt.Errorf("%s is missing or not a regular file", visible(path))
}

// hasOwnFolder reports whether path is in an existing folder other than the root, the
// working directory and SECRETS_DIR. A word, or base64 text with slashes, resolves to
// one of these or to a folder that does not exist.
func (c command) hasOwnFolder(path string) bool {
	folder := filepath.Dir(path)
	info, err := os.Stat(folder)
	if err != nil || !info.IsDir() || filepath.Dir(folder) == folder {
		return false
	}
	for _, other := range []string{".", c.dir} {
		if known, err := os.Stat(other); err == nil && os.SameFile(info, known) {
			return false
		}
	}
	return true
}

// withoutPath replaces the errors of the operating system, which repeat a path as
// it is.
func withoutPath(e error) error {
	// The private opener on Windows returns the bare error, without a path.
	if errors.Is(e, os.ErrNotExist) {
		return errMissingStore
	}
	var pathError *os.PathError
	if errors.As(e, &pathError) {
		return errors.New("cannot open store")
	}
	return e
}

// storeError adds the next step to the errors that say neither which store
// failed nor what to do about it.
func (c command) storeError(e error, ref string) error {
	if errors.Is(e, backend.ErrLookup) || errors.Is(e, backend.ErrUnsupported) || errors.Is(e, feature.ErrMetadata) {
		if shown, ok := c.knownReference(ref); ok {
			return fmt.Errorf("%w; check the store with: secret doctor %s", e, shown)
		}
		return fmt.Errorf("%w; check your stores with: secret doctor", e)
	}
	return withoutPath(e)
}

// knownReference returns a reference as an operand for the shell. It refuses one
// whose store does not exist, because that may be a pasted value, and one that
// cannot be shown exactly.
func (c command) knownReference(ref string) (string, bool) {
	path := strings.TrimPrefix(ref, "file:")
	var err error
	if kind, name, _ := strings.Cut(ref, ":"); providerRef(ref) || ageRef(ref) {
		switch _, err = (store.Locator{}).Resolve(ref); {
		case err != nil:
		case ageRef(ref):
			path, err = store.AgePath(c.dir, ref)
		case kind == "onepassword":
			path = filepath.Join(c.dir, name+".onepassword-keys")
		default:
			path, err = store.ManifestPath(c.dir, ref)
		}
	}
	if err == nil {
		_, err = os.Lstat(path)
	}
	if err != nil {
		return "", false
	}
	return operand(ref)
}
func clear(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
func clearRecords(records []store.Record) {
	for _, record := range records {
		clear(record.Value)
	}
}

// Main runs one invocation with explicit streams. Windows exec inherits file
// outputs directly; if either output is a non-file writer, both are relayed.
// Caller-owned streams remain open. Terminal checks still gate operator access.
func Main(args []string, in *os.File, out, errOut io.Writer) int {
	c := command{in: in, out: out, errOut: errOut}
	if len(args) == 0 {
		return c.fail("subcommand required; use secret help", 1)
	}
	sub := args[0]
	args = args[1:]
	if sub == "--clipboard-clear" {
		if len(args) != 1 {
			return 2
		}
		seconds, err := strconv.Atoi(args[0])
		if err != nil || seconds < 0 || int64(seconds) > int64((1<<63-1)/int64(time.Second)) {
			return 2
		}
		return runClipboardClear(in, seconds, clearClipboardIfUnchanged)
	}
	page := findCommand(sub)
	if page == nil {
		return c.unknownCommand(sub)
	}
	sub = page.name
	if sub == "help" {
		return c.help(args)
	}
	if page.helpRequested(args) {
		return c.help([]string{sub})
	}
	if sub == "hook" {
		if len(args) != 1 || (args[0] != "claude" && args[0] != "codex") {
			return c.fail("hook requires claude or codex", 1)
		}
		if err := hook.Decide(args[0], in, out); err != nil {
			return c.fail("hook output failed", 2)
		}
		return 0
	}
	switch sub {
	case "version":
		if len(args) != 0 {
			return c.fail("version takes no arguments", 1)
		}
		fmt.Fprintf(out, "secret %s (go)\n", Version)
		return 0
	case "get":
		if !isTerminal(out) {
			return c.fail("get is human-terminal-only; use show or run instead", 1)
		}
	}
	home, homeErr := secure.UserHome()
	dir, env := os.Getenv("SECRETS_DIR"), os.Getenv("SECRETS_ENV")
	noDefaults := homeErr != nil && dir == ""
	if homeErr == nil {
		if dir == "" {
			dir = filepath.Join(home, ".secrets")
		}
		if env == "" {
			env = filepath.Join(home, ".secrets.env")
		}
	}
	if noDefaults {
		// These write below SECRETS_DIR whatever their operands are.
		switch sub {
		case "stash", "import", "export", "rename", "rotate", "delete", "register", "age-init", "age-rekey":
			return c.failure(store.ErrNoHome)
		}
	}
	if dir != "" && secure.ValidateStorePath(dir) != nil || env != "" && secure.ValidateStorePath(env) != nil {
		return c.failure(store.ErrInvalidKeystoreName)
	}
	c.dir = dir
	c.loc = store.Locator{Home: home, SecretsDir: dir, SecretsEnv: env, NoDefaults: noDefaults, IsFile: func(p string) bool { s, e := os.Stat(p); return e == nil && s.Mode().IsRegular() }}
	if sub == "age-init" || sub == "age-rekey" {
		return c.ageOperate(sub, args)
	}
	switch sub {
	case "stash", "get", "clip", "run", "exec":
		var err error
		args, c.ageIdentity, err = ageIdentityOption(sub, args, home)
		if err != nil {
			return c.failure(err)
		}
	}
	if sub == "list" {
		for _, arg := range args {
			if arg == "--backend" || strings.HasPrefix(arg, "--backend=") {
				return c.ageList(args)
			}
		}
	}
	if status, handled := c.featureCommand(sub, args); handled {
		return status
	}
	if sub == "run" || sub == "exec" {
		return c.launch(sub, args)
	}
	if sub == "list" {
		if len(args) != 0 {
			return c.fail("list takes no arguments", 1)
		}
		refs, e := c.defaults()
		if e != nil {
			return c.discoveryFailure(e)
		}
		if len(refs) == 0 {
			fmt.Fprintln(errOut, "no secret stores found")
			fmt.Fprintln(errOut, firstStoreHint)
		}
		for _, r := range refs {
			fmt.Fprintln(out, visible(r))
		}
		return 0
	}
	sel, rest, e := selectors(sub, args)
	if e != nil {
		return c.failure(e)
	}
	switch sub {
	case "show":
		var refs []string
		if len(rest) == 0 {
			refs, e = c.defaults()
			if e != nil {
				return c.discoveryFailure(e)
			}
		} else {
			for _, r := range rest {
				ref, er := c.loc.Resolve(r)
				if er != nil {
					return c.failure(er)
				}
				refs = append(refs, ref)
			}
		}
		if len(refs) == 0 {
			fmt.Fprintln(out, "no secret stores found")
		}
		for _, ref := range refs {
			lines, er := c.show(ref, sel)
			if er != nil {
				return c.failure(c.storeError(er, ref))
			}
			fmt.Fprintln(out, visible(ref))
			for _, line := range lines {
				fmt.Fprint(out, line)
			}
		}
	case "stash":
		if len(rest) > 0 {
			if err := backend.ReadOnlyReference(rest[0]); err != nil {
				return c.failure(err)
			}
		}
		if err := requireStashInput(c.in); err != nil {
			return c.failure(err)
		}
		if len(rest) != 2 {
			return c.fail("stash needs FILE KEY", 1)
		}
		if e = store.ValidateIdentity(rest[1], nil); e != nil {
			return c.fail("invalid key name", 1)
		}
		ref, er := c.loc.Resolve(rest[0])
		if er != nil {
			return c.failure(er)
		}
		if er = backend.ReadOnlyReference(ref); er != nil {
			return c.failure(er)
		}
		value, er := c.input(rest[1])
		if er != nil {
			return c.failure(er)
		}
		defer clear(value)
		// The transactions of age and pass stores refuse a value without a reason.
		normalized, er := store.NormalizeValue(value)
		clear(normalized)
		if er != nil {
			return c.failure(er)
		}
		if ageRef(ref) {
			er = (backend.AgeTransaction{Config: c.ageConfig(), Reference: ref}).Apply([]store.Mutation{{Kind: store.MutationPut, Key: rest[1], Labels: sel, Value: value}})
		} else if providerRef(ref) {
			er = backend.Stash(dir, ref, rest[1], sel, value, nil)
		} else {
			er = store.StashWithSecretsDir(dir, strings.TrimPrefix(ref, "file:"), rest[1], sel, value)
		}
		if er != nil {
			return c.failure(requestError(sub, c.storeError(er, ref), "pass stores need an absolute SECRETS_DIR"))
		}
		fmt.Fprintf(out, "stored %s in %s\n", rest[1], visible(strings.TrimPrefix(ref, "file:")))
	case "get", "clip":
		if sub == "get" && len(rest) != 2 {
			return c.fail("get needs FILE KEY", 1)
		}
		if sub == "clip" && len(rest) != 2 && len(rest) != 3 {
			return c.fail("clip needs FILE KEY [SECONDS]", 1)
		}
		secs := 45
		if sub == "clip" && len(rest) == 3 {
			if rest[2] == "" {
				return c.fail("SECONDS must be a number", 1)
			}
			for _, b := range rest[2] {
				if b < '0' || b > '9' {
					return c.fail("SECONDS must be a number", 1)
				}
			}
			secs, e = strconv.Atoi(rest[2])
			if e != nil || int64(secs) > int64((1<<63-1)/int64(time.Second)) {
				return c.fail("SECONDS must be a number", 1)
			}
		}
		ref, er := c.loc.Resolve(rest[0])
		if er != nil {
			return c.failure(er)
		}
		value, er := c.lookup(ref, rest[1], sel)
		if er != nil {
			return c.failure(c.storeError(er, ref))
		}
		defer clear(value)
		if sub == "get" {
			_, er = out.Write(value)
			if er == nil {
				_, er = out.Write([]byte{'\n'})
			}
			if er != nil {
				return c.fail("terminal write failed", 1)
			}
			return 0
		}
		clipboard := clipboardActions{copy: copyClipboard, startClear: startClipboardClear, clearIfUnchanged: clearClipboardIfUnchanged}
		if er = clipboard.copyAndStartClear(value, secs); er != nil {
			return c.failure(er)
		}
		fmt.Fprintf(out, "copied %s; clears in %ds if unchanged\n", rest[1], secs)
	default:
		return c.fail("subcommand is not implemented", 1)
	}
	return 0
}

// missingArgument names an option of this command, never other argument text.
func missingArgument(option string) error {
	return errors.New("option " + option + " needs an argument")
}

// isOperand classifies a word that is not an option of the command, for selectors
// and completion. In place of FILE a word with a dash is an operand, as a store may
// have such a name. After FILE it is an unsupported option.
func isOperand(word string, operands int) bool {
	return operands == 0 || !strings.HasPrefix(word, "-")
}

// selectors reads --env and --label anywhere among the operands, up to a --.
func selectors(sub string, args []string) (store.Selectors, []string, error) {
	s := store.Selectors{}
	var operands []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return s, append(operands, args[i+1:]...), nil
		}
		opt, value, equal := strings.Cut(arg, "=")
		if opt != "--env" && opt != "--label" {
			if !isOperand(arg, len(operands)) {
				if knownOption(opt) {
					return nil, nil, usageError(sub, sub+" does not support "+opt)
				}
				return nil, nil, usageError(sub, "unsupported option for "+sub+"; put -- before a name that starts with a dash")
			}
			operands = append(operands, arg)
			continue
		}
		if !equal {
			i++
			if i == len(args) {
				return nil, nil, missingArgument(opt)
			}
			value = args[i]
		}
		if e := s.AddSelector(opt, value); e != nil {
			return nil, nil, e
		}
	}
	return s, operands, nil
}
func providerRef(ref string) bool {
	return store.ProviderReference(ref) || strings.HasPrefix(ref, "onepassword:")
}

// keystoreManifest returns the reference that one names-only manifest stands for.
func (c command) keystoreManifest(path string) (string, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return "", errors.New("cannot read manifest")
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return "", errors.New("invalid or mismatched manifest")
	}
	data, e := store.ReadFile(path)
	if errors.Is(e, store.ErrTooLarge) {
		return "", e
	}
	if e != nil {
		return "", errors.New("cannot read manifest")
	}
	backendName := ""
	suffix := ".keys"
	if bytes.HasPrefix(data, []byte("secret-manifest-v1\nbackend=keychain\n")) {
		backendName = "keychain"
	} else if bytes.HasPrefix(data, []byte("secret-manifest-v1\nbackend=libsecret\n")) {
		backendName = "libsecret"
	} else if strings.HasSuffix(path, ".pass-keys") && bytes.HasPrefix(data, []byte("secret-manifest-v1\nbackend=pass\n")) {
		backendName = "pass"
		suffix = ".pass-keys"
	} else {
		return "", errors.New("invalid manifest backend")
	}
	ref := backendName + ":" + strings.TrimSuffix(filepath.Base(path), suffix)
	expected, e := store.ManifestPath(c.dir, ref)
	if e != nil || expected != path {
		return "", errors.New("invalid manifest backend")
	}
	_, e = backend.ListNames(c.dir, ref)
	return ref, e
}

// keystoreManifests lists the manifests that keystoreManifest reads.
func (c command) keystoreManifests() []string {
	return append(store.VisiblePaths(c.dir, ".keys"), store.VisiblePaths(c.dir, ".pass-keys")...)
}

// defaults lists every store that a command without a store name uses: keystores,
// then plain file paths.
func (c command) defaults() ([]string, error) {
	refs, e := c.keystoreDefaults()
	if e != nil {
		return nil, e
	}
	files, e := c.loc.Defaults()
	return append(refs, files...), e
}

func (c command) keystoreDefaults() ([]string, error) {
	if c.loc.NoDefaults {
		return nil, store.ErrNoHome
	}
	var refs []string
	for _, path := range c.keystoreManifests() {
		ref, e := c.keystoreManifest(path)
		if e != nil {
			return nil, e
		}
		refs = append(refs, ref)
	}
	if backend.OnePasswordEnabled() || c.onePasswordTest {
		for _, path := range store.VisiblePaths(c.dir, ".onepassword-keys") {
			if _, err := store.ReadManifestV2(path, "onepassword"); err != nil {
				return nil, withoutPath(err)
			}
			ref := "onepassword:" + strings.TrimSuffix(filepath.Base(path), ".onepassword-keys")
			if _, err := c.loc.Resolve(ref); err != nil {
				return nil, err
			}
			refs = append(refs, ref)
		}
	}
	wincredRefs, e := c.wincredDefaults()
	if e != nil {
		return nil, e
	}
	refs = append(refs, wincredRefs...)
	return refs, nil
}
func stored(key, label string) string {
	if label != "" {
		return fmt.Sprintf("  %s [%s]=<stored>\n", key, label)
	}
	return fmt.Sprintf("  %s=<stored>\n", key)
}
func selectManifest(records []store.ManifestRecord, key string, sel store.Selectors) (*store.ManifestRecord, error) {
	var match *store.ManifestRecord
	ambiguous := false
	for i := range records {
		r := &records[i]
		if r.Key != key {
			continue
		}
		qualifies := true
		for n, v := range r.Labels {
			if sel[n] != v {
				qualifies = false
				break
			}
		}
		if !qualifies {
			continue
		}
		if match == nil || len(match.Labels) < len(r.Labels) {
			match = r
			ambiguous = false
		} else if len(match.Labels) == len(r.Labels) {
			if store.CanonicalLabels(match.Labels) != store.CanonicalLabels(r.Labels) {
				ambiguous = true
			}
			match = r
		}
	}
	if ambiguous {
		return nil, fmt.Errorf("ambiguous labels for %s", key)
	}
	return match, nil
}
func (c command) show(ref string, sel store.Selectors) ([]string, error) {
	selected := len(sel) != 0
	if providerRef(ref) || ageRef(ref) {
		var records []store.ManifestRecord
		var e error
		if ageRef(ref) {
			records, e = c.ageNames(ref)
		} else {
			records, e = backend.ListNames(c.dir, ref)
		}
		if e != nil {
			return nil, e
		}
		var lines []string
		if !selected {
			for _, r := range records {
				lines = append(lines, stored(r.Key, store.CanonicalLabels(r.Labels)))
			}
			return lines, nil
		}
		seen := map[string]bool{}
		for _, r := range records {
			if seen[r.Key] {
				continue
			}
			seen[r.Key] = true
			match, er := selectManifest(records, r.Key, sel)
			if er != nil {
				return nil, er
			}
			if match == nil {
				lines = append(lines, "  "+r.Key+"=<unset>\n")
			} else {
				lines = append(lines, stored(r.Key, store.CanonicalLabels(match.Labels)))
			}
		}
		return lines, nil
	}
	path := strings.TrimPrefix(ref, "file:")
	info, e := os.Stat(path)
	if e != nil || !info.Mode().IsRegular() {
		return nil, c.missingStore(path)
	}
	data, e := store.ReadFile(path)
	if e != nil {
		return nil, openFailure(e)
	}
	defer clear(data)
	if store.IsAgeStoreBytes(data) {
		return nil, store.ErrAge
	}
	records, warnings := store.Parse(data)
	defer clearRecords(records)
	for _, w := range warnings {
		fmt.Fprint(c.errOut, w.Text)
	}
	selection, e := store.Select(records, sel)
	if e != nil {
		return nil, e
	}
	return store.ShowLines(records, selected, selection), nil
}
func (c command) lookup(ref, key string, sel store.Selectors) ([]byte, error) {
	if ageRef(ref) {
		snapshot, err := c.ageConfig().Read(ref)
		if err != nil {
			return nil, err
		}
		defer snapshot.Close()
		selection, err := store.Select(snapshot.Records, sel)
		if err != nil {
			return nil, err
		}
		record, ok := selection.Matched[key]
		if !ok {
			return nil, secure.ErrNotFound
		}
		return secure.Clone(record.Value), nil
	}

	if providerRef(ref) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		records, p, service, e := c.openProviderRead(ctx, ref)
		if e != nil {
			return nil, e
		}
		r, e := selectManifest(records, key, sel)
		if e != nil {
			return nil, e
		}
		if r == nil {
			return nil, errors.New("key is not set")
		}
		value, e := p.Get(service, r.Account)
		if e != nil {
			clear(value)
			return nil, backend.ErrLookup
		}
		return value, nil
	}
	path := strings.TrimPrefix(ref, "file:")
	info, e := os.Stat(path)
	if e != nil || !info.Mode().IsRegular() {
		return nil, c.missingStore(path)
	}
	data, e := store.ReadFile(path)
	if e != nil {
		return nil, openFailure(e)
	}
	defer clear(data)
	if store.IsAgeStoreBytes(data) {
		return nil, store.ErrAge
	}
	records, warnings := store.Parse(data)
	defer clearRecords(records)
	for _, w := range warnings {
		fmt.Fprint(c.errOut, w.Text)
	}
	selection, e := store.Select(records, sel)
	if e != nil {
		return nil, e
	}
	r, ok := selection.Matched[key]
	if !ok {
		return nil, errors.New("key is not set")
	}
	return append([]byte(nil), r.Value...), nil
}
