package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/avhn/secret/internal/backend"
	"github.com/avhn/secret/internal/feature"
	"github.com/avhn/secret/internal/secure"
	"github.com/avhn/secret/internal/store"
)

var launchKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Platform supervisors share filtering and retain signals through private cleanup.
// Keeping one channel from creation through cleanup avoids a pre-spawn signal gap.
type templateSupervisor interface {
	runTemplateChild(args, env []string, values [][]byte, signals <-chan os.Signal) int
}

var errAgeTemplate = errors.New("--template-file does not work with age stores; let the command read the exported keys from its environment")

type launchOptions struct {
	files, required, optional, args []string
	selectors                       store.Selectors
	templateFile                    string
	// lastFile is the last -f operand as typed, for the missing-key hint.
	lastFile string
}

func parseLaunch(args []string, loc store.Locator) (launchOptions, error) {
	o := launchOptions{selectors: store.Selectors{}}
	var names []string
	marker := false
	for len(args) > 0 {
		if args[0] == "--" {
			marker = true
			o.args = args[1:]
			break
		}
		option, value, equal := strings.Cut(args[0], "=")
		if !slices.Contains([]string{"-f", "--key", "--optional-key", "--env", "--label", "--template-file"}, option) || equal && option == "-f" {
			return o, errors.New("expected -f, --key, --optional-key, --env, --label, --template-file, or --")
		}
		args = args[1:]
		if !equal {
			if len(args) == 0 {
				return o, missingArgument(option)
			}
			value, args = args[0], args[1:]
		}
		switch option {
		case "-f":
			names = append(names, value)
		case "--key":
			o.required = append(o.required, value)
		case "--optional-key":
			o.optional = append(o.optional, value)
		case "--template-file":
			if value == "" || o.templateFile != "" {
				return o, feature.ErrTemplate
			}
			o.templateFile = value
		default:
			if e := o.selectors.AddSelector(option, value); e != nil {
				return o, e
			}
		}
	}
	if !marker || len(names) == 0 || len(o.args) == 0 {
		return o, errors.New("run/exec require -f FILE and -- CMD")
	}
	for i, name := range names {
		ref, e := loc.Resolve(name)
		if e != nil {
			return o, storeAt(i+1, len(names), e)
		}
		o.files = append(o.files, ref)
		o.lastFile = name
	}
	return o, nil
}

// storeAt says which of several -f options an error is about. Its operand may be a
// pasted value and is not repeated.
func storeAt(position, count int, err error) error {
	if count < 2 {
		return err
	}
	return fmt.Errorf("-f number %d: %w", position, err)
}

// childEnvironment removes every loaded name, including unselected records, from
// ambient. Explicit optional keys are removed even if no store defines them.
// Go's process APIs require string environment entries: those copies and GC
// visibility cannot be erased. Secret bytes never enter command arguments.
// stashHint is the stash command up to its KEY, empty for a read-only store.
func childEnvironment(ambient []string, selection store.Selection, required, optional []string, stashHint string) ([]string, error) {
	if err := validateEnvironmentSelection(selection); err != nil {
		return nil, err
	}
	remove := map[string]bool{"SECRET_CHILD_DATA": true, "SECRET_CHILD_UNSET": true}
	for _, k := range selection.Keys {
		remove[environmentKey(k)] = true
	}
	for _, k := range optional {
		remove[environmentKey(k)] = true
	}
	chosen := map[string]bool{}
	for _, k := range append(append([]string(nil), required...), optional...) {
		if !launchKey.MatchString(k) {
			return nil, errors.New("invalid selector name")
		}
	}
	if len(required)+len(optional) == 0 {
		for k := range selection.Matched {
			chosen[k] = true
		}
	} else {
		for _, k := range required {
			r, ok := selection.Matched[k]
			if !ok || len(r.Value) == 0 {
				return nil, missingKeyError(k, !ok && slices.Contains(selection.Keys, k), stashHint)
			}
			chosen[k] = true
		}
		for _, k := range optional {
			if _, ok := selection.Matched[k]; ok {
				chosen[k] = true
			}
		}
	}
	// Preserve the ambient order while replacing only store and optional names.
	result := make([]string, 0, len(ambient)+len(chosen))
	for _, entry := range ambient {
		k, ok := environmentEntryKey(entry)
		if ok && !remove[environmentKey(k)] {
			result = append(result, entry)
		}
	}
	for _, k := range selection.Keys {
		if chosen[k] {
			result = append(result, k+"="+string(selection.Matched[k].Value))
			delete(chosen, k)
		}
	}
	if err := validateChildEnvironment(result); err != nil {
		return nil, err
	}
	return result, nil
}

// missingKeyError names only the key, which childEnvironment has validated.
// otherLabels means the stores hold the key, but only under unselected labels.
func missingKeyError(key string, otherLabels bool, stashHint string) error {
	message := key + " is missing or empty; "
	if otherLabels {
		message = key + " exists only under labels that were not selected; select them with --env or --label, or "
	}
	switch stashHint {
	case "":
		return errors.New(message + "add it at its provider, the last store is read-only")
	case unshownStash:
		return errors.New(message + "add it to the last store; the command cannot be shown exactly")
	}
	return errors.New(message + "stash it with: " + stashHint + " " + key)
}

// unshownStash is the hint if a name in the command cannot be shown exactly.
const unshownStash = "unshown"

// stashHint names the last -f store, whose values win, with the same selectors.
func (c command) stashHint(o launchOptions) string {
	if len(o.files) == 0 || backend.ReadOnlyReference(o.files[len(o.files)-1]) != nil {
		return ""
	}
	hint := "secret stash"
	// Validated label names and values contain no shell syntax.
	for _, name := range slices.Sorted(maps.Keys(o.selectors)) {
		if name == "env" {
			hint += " --env " + o.selectors[name]
		} else {
			hint += " --label " + name + "=" + o.selectors[name]
		}
	}
	if c.ageIdentity != "" && ageRef(o.files[len(o.files)-1]) {
		identity, exact := quotePath(c.ageIdentity)
		if !exact {
			return unshownStash
		}
		hint += " --age-identity " + identity
	}
	shown, exact := operand(o.lastFile)
	if !exact {
		return unshownStash
	}
	return hint + " " + shown
}

// operand quotes a store name for a suggested command, after "--" if it starts
// with a dash. exact is false if no command can show the name.
func operand(name string) (quoted string, exact bool) {
	quoted, exact = quotePath(name)
	if strings.HasPrefix(name, "-") {
		quoted = "-- " + quoted
	}
	return quoted, exact
}

// invisible reports control and formatting characters, which could drive or
// mislead the terminal.
func invisible(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }

// visible returns text for a person, with an escape such as \n or \u202e in place
// of each invisible character. File names may contain any of them.
func visible(text string) string {
	if !strings.ContainsFunc(text, func(r rune) bool { return invisible(r) || r == utf8.RuneError }) {
		return text
	}
	var b strings.Builder
	for len(text) != 0 {
		r, size := utf8.DecodeRuneInString(text)
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, text[0])
		case invisible(r):
			b.WriteString(strings.Trim(strconv.QuoteRuneToASCII(r), "'"))
		default:
			b.WriteString(text[:size])
		}
		text = text[size:]
	}
	return b.String()
}

// quotePath quotes a path for this platform's shell. exact is false if the path has
// invisible characters or typographic quotes, where PowerShell ends a string.
func quotePath(path string) (quoted string, exact bool) {
	unsafe := func(r rune) bool {
		return invisible(r) || r >= '\u2018' && r <= '\u201b' || r == unicode.ReplacementChar
	}
	if strings.ContainsFunc(path, unsafe) {
		return "", false
	}
	return shellQuote(path, runtime.GOOS == "windows"), true
}

// shellQuote quotes for a POSIX shell, or for PowerShell on Windows, where a
// backslash is an ordinary character. Plain text stays unquoted.
func shellQuote(text string, windows bool) string {
	special := func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_-./:+", r) || windows && r == '\\')
	}
	if text != "" && !strings.ContainsFunc(text, special) {
		return text
	}
	escaped := `'\''`
	if windows {
		escaped = "''"
	}
	return "'" + strings.ReplaceAll(text, "'", escaped) + "'"
}

func (c command) prepareLaunch(o launchOptions) (env []string, all [][]byte, selected map[string][]byte, err error) {
	return c.prepareLaunchWith(o, nil)
}

// Explicit provider injection is for synthetic tests, never environment activation.
func (c command) prepareLaunchWith(o launchOptions, dispatch func(string) (backend.Provider, string, string, error)) (env []string, all [][]byte, selected map[string][]byte, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var selections []store.Selection
	var owned [][]byte
	position := 0 // of the store that is read; an error after the loop is about none.
	defer func() {
		if err != nil && position != 0 {
			err = storeAt(position, len(o.files), err)
		}
		if err != nil {
			for _, v := range owned {
				clear(v)
			}
		}
		if err != nil {
			for _, s := range selections {
				for _, v := range s.AllValues {
					clear(v)
				}
			}
		}
	}()
	for i, ref := range o.files {
		position = i + 1
		if ageRef(ref) {
			if o.templateFile != "" {
				return nil, nil, nil, errAgeTemplate
			}
			snapshot, e := c.ageConfig().Read(ref)
			if e != nil {
				return nil, nil, nil, e
			}
			selected, e := store.Select(snapshot.Records, o.selectors)
			if e != nil {
				snapshot.Close()
				return nil, nil, nil, e
			}
			// Selection borrows all independently owned record values. Transfer
			// them to launch cleanup after clearing the dotenv source buffer.
			secure.Clear(snapshot.Dotenv)
			selections = append(selections, selected)
		} else if providerRef(ref) {
			var records []store.ManifestRecord
			var p backend.Provider
			var service string
			var e error
			if dispatch == nil {
				records, p, service, e = c.openProviderRead(ctx, ref)
			} else {
				records, e = backend.ListNames(c.dir, ref)
				if e == nil {
					p, _, service, e = dispatch(ref)
				}
			}
			if e != nil {
				return nil, nil, nil, c.storeError(e, ref)
			}
			// Read every registered record before selecting any export. A failed read
			// must never silently reduce the redaction set.
			parsed := make([]store.Record, 0, len(records))
			for _, r := range records {
				v, er := p.Get(service, r.Account)
				if er != nil {
					clear(v)
					return nil, nil, nil, c.storeError(backend.ErrLookup, ref)
				}
				owned = append(owned, v)
				parsed = append(parsed, store.Record{Key: r.Key, Value: v, Labels: r.Labels})
			}
			selected, e := store.Select(parsed, o.selectors)
			if e != nil {
				return nil, nil, nil, e
			}
			selections = append(selections, selected)
		} else {
			path := strings.TrimPrefix(ref, "file:")
			info, e := os.Stat(path)
			if e != nil || !info.Mode().IsRegular() {
				return nil, nil, nil, c.missingStore(path)
			}
			data, e := store.ReadFile(path)
			if e != nil {
				return nil, nil, nil, openFailure(e)
			}
			if store.IsAgeStoreBytes(data) {
				secure.Clear(data)
				return nil, nil, nil, store.ErrAge
			}
			parsed, warnings := store.Parse(data)
			for _, w := range warnings {
				fmt.Fprint(c.errOut, w.Text)
			}
			selected, er := store.Select(parsed, o.selectors)
			if er != nil {
				clearRecords(parsed)
				clear(data)
				return nil, nil, nil, er
			}
			// Parser owns copies of every value; source bytes can be cleared now.
			clear(data)
			selections = append(selections, selected)
		}
	}
	position = 0
	selection := store.Merge(selections...)
	env, err = childEnvironment(os.Environ(), selection, o.required, o.optional, c.stashHint(o))
	if err != nil {
		return nil, nil, nil, err
	}
	selected = make(map[string][]byte)
	for key, record := range selection.Matched {
		if len(o.required)+len(o.optional) == 0 {
			selected[key] = record.Value
		}
	}
	for _, key := range append(append([]string(nil), o.required...), o.optional...) {
		if record, ok := selection.Matched[key]; ok {
			selected[key] = record.Value
		}
	}
	return env, selection.AllValues, selected, nil
}

func (c command) launch(mode string, args []string) (status int) {
	o, e := parseLaunch(args, c.loc)
	if e != nil {
		return c.failure(e)
	}
	if o.templateFile != "" && launchTemplateUnsupported() {
		return c.fail("templates are unsupported on Windows before native private rendering", 1)
	}
	if mode == "exec" && o.templateFile != "" {
		return c.fail("templates require supervised run", 1)
	}
	if o.templateFile != "" {
		for i, ref := range o.files {
			if ageRef(ref) {
				return c.failure(storeAt(i+1, len(o.files), errAgeTemplate))
			}
		}
	}
	env, values, selected, e := c.prepareLaunch(o)
	if e != nil {
		return c.failure(e)
	}
	defer func() {
		for _, v := range values {
			clear(v)
		}
	}()
	if mode == "exec" {
		for _, v := range values {
			clear(v)
		}
		return c.execChild(o.args, env)
	}
	if o.templateFile != "" {
		supervisor, ok := any(c).(templateSupervisor)
		if !ok {
			return c.fail("templates require a supported supervisor", 1)
		}
		signals := make(chan os.Signal, 4)
		signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
		defer signal.Stop(signals)
		data, err := readLaunchTemplate(o.templateFile)
		if err != nil {
			return c.failure(err)
		}
		rendered, err := feature.RenderTemplate(c.loc.Home, data, selected)
		secure.Clear(data)
		if err != nil {
			return c.failure(err)
		}
		defer func() {
			if err := rendered.Close(); err != nil {
				status = c.failure(err)
			}
			select {
			case s := <-signals:
				if status == 0 {
					status = 128 + int(s.(syscall.Signal))
				}
			default:
			}
		}()
		// Neither ambient nor selected store values can override the dedicated
		// path. Contents never enter argv or this environment entry.
		filtered := make([]string, 0, len(env)+1)
		for _, entry := range env {
			if key, ok := environmentEntryKey(entry); ok && environmentKey(key) != environmentKey("SECRET_TEMPLATE_FILE") {
				filtered = append(filtered, entry)
			}
		}
		env = append(filtered, "SECRET_TEMPLATE_FILE="+rendered.Path())
		if err := rendered.Validate(); err != nil {
			if cleanupErr := rendered.Close(); cleanupErr != nil {
				return c.failure(cleanupErr)
			}
			return c.failure(err)
		}
		return supervisor.runTemplateChild(o.args, env, values, signals)
	}
	return c.runChild(o.args, env, values)
}

func readLaunchTemplate(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > feature.MaxTemplateBytes {
		return nil, feature.ErrTemplate
	}
	file, err := os.OpenFile(path, os.O_RDONLY|secure.NoWait, 0)
	if err != nil {
		return nil, feature.ErrTemplate
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) || info.Size() > feature.MaxTemplateBytes {
		return nil, feature.ErrTemplate
	}
	data, err := secure.ReadLimited(file, feature.MaxTemplateBytes)
	if err != nil {
		return nil, feature.ErrTemplate
	}
	return data, nil
}
