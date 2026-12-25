package cli

import (
	"bytes"
	"embed"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/avhn/secret/internal/backend"
	"github.com/avhn/secret/internal/feature"
	"github.com/avhn/secret/internal/secure"
	"github.com/avhn/secret/internal/store"
)

// The scripts only pipe the typed line to "secret completion -- SHELL" and apply
// the reply, so all four shells share the decisions in this file. The line is not an
// argument, because it may hold a value and arguments show in the process list.
//
//go:embed completions
var completionScripts embed.FS

// completionShells maps each shell to its script.
var completionShells = map[string]string{
	"bash": "completions/secret.bash", "zsh": "completions/secret.zsh",
	"fish": "completions/secret.fish", "powershell": "completions/secret.ps1",
}

// completionNameFlags are the --flag values that select names from stores.
var completionNameFlags = []string{"reference", "--from", "--to", "--into", "--key", "--optional-key", "--label"}

// completion prints a shell script, or candidates for a caller's own script.
func (c command) completion(args []string) int {
	if len(args) != 0 && args[0] == "--" {
		return c.completeLine(args[1:])
	}
	options, rest, err := featureOptions("completion", args)
	if err != nil {
		return c.failure(err)
	}
	if len(rest) != 0 {
		script, known := completionShells[rest[0]]
		if !known {
			return c.failure(usageError("completion", "SHELL must be bash, zsh, fish or powershell"))
		}
		if len(rest) != 1 || len(options) != 0 {
			return c.failure(usageError("completion", "a shell name takes no other arguments"))
		}
		text, err := completionScripts.ReadFile(script)
		if err == nil {
			_, err = c.out.Write(text)
		}
		if err != nil {
			return c.fail("script output failed", 1)
		}
		return 0
	}
	command, flag := option(options, "--command"), option(options, "--flag")
	if command != "" && findCommand(command) == nil {
		return c.failure(usageError("completion", "--command is not a secret command"))
	}
	if flag != "" && !slices.Contains(completionNameFlags, flag) {
		return c.failure(usageError("completion", "--flag must be reference, --from, --to, --into, --key, --optional-key or --label"))
	}
	sel, err := featureSelectors("completion", options)
	if err != nil {
		return c.failure(err)
	}
	// These options have no ambient discovery. Only explicit -f scopes are read.
	refs, err := c.metadataReferences(options["-f"], false)
	if err != nil {
		return c.failure(err)
	}
	metadata, err := c.readMetadata(refs)
	if err != nil {
		return c.failure(err)
	}
	candidates, err := feature.Complete(feature.CompletionRequest{Command: command, Flag: flag, Prefix: option(options, "--prefix"), Selectors: sel}, metadata)
	if err != nil {
		return c.failure(err)
	}
	if flag == "" {
		candidates = withPrefix(staticCandidates(command), option(options, "--prefix"))
	}
	for _, candidate := range candidates {
		if _, err := fmt.Fprintln(c.out, candidate); err != nil {
			return c.fail("metadata output failed", 1)
		}
	}
	return 0
}

// completionCommands leaves out register, which stays inactive in this build.
func completionCommands() []string {
	var names []string
	for _, page := range commandPages {
		if page.name != "register" {
			names = append(names, page.name)
		}
	}
	return names
}

// staticCandidates lists the commands, or the options of one command. An option
// with a single accepted value is printed with it, as in --format=json.
func staticCandidates(command string) []string {
	if command == "" {
		return completionCommands()
	}
	var names []string
	for _, option := range findCommand(command).options {
		name := option.name()
		if values := literals(option.placeholder()); len(values) == 1 {
			name += "=" + values[0]
		}
		names = append(names, name)
	}
	return names
}

// withPrefix returns the sorted distinct words that start with prefix.
func withPrefix(words []string, prefix string) []string {
	words = slices.DeleteFunc(slices.Clone(words), func(word string) bool { return !strings.HasPrefix(word, prefix) })
	slices.Sort(words)
	return slices.Compact(words)
}

func (o commandOption) placeholder() string {
	_, placeholder, _ := strings.Cut(o.flag, " ")
	return placeholder
}

// literals returns the fixed words of a placeholder such as "json" or
// "claude|codex". Uppercase marks a placeholder that stands for something else.
func literals(placeholder string) []string {
	if placeholder == "" || placeholder != strings.ToLower(placeholder) {
		return nil
	}
	return strings.Split(placeholder, "|")
}

// operands reads the positional placeholders from the first usage line. A final
// "..." repeats the one before it.
func (p *commandPage) operands() []string {
	var result []string
	words := strings.Fields(p.usage[0])[1:]
	for i := 0; i < len(words) && words[i] != "--"; i++ {
		switch word := words[i]; {
		case strings.HasPrefix(word, "[-"):
			for i < len(words)-1 && !strings.HasSuffix(words[i], "]") {
				i++
			}
		case strings.HasPrefix(word, "-"):
			if !strings.Contains(word, "=") {
				i++
			}
		default:
			result = append(result, strings.Trim(word, "[]"))
		}
	}
	return result
}

// operand returns the placeholder at index, or "" past the last one.
func (p *commandPage) operand(index int) string {
	operands := p.operands()
	if last := len(operands) - 1; last > 0 && operands[last] == "..." && index >= last {
		return operands[last-1]
	}
	if index >= len(operands) {
		return ""
	}
	return operands[index]
}

// completionLine is what the words before the cursor say about the command.
type completionLine struct {
	command
	page     *commandPage
	options  map[string][]string
	operands int
	stores   []string // resolved references whose names may be read
}

// maxCompletionLine bounds a request; longer lines get no completion.
const maxCompletionLine = 1 << 20

// completeLine answers one key press for the shell in args. Stdin holds the raw line
// up to the cursor and, for Bash, a NUL and the raw part of the last word that
// readline replaces. The first line of the reply says what to do, the rest are its
// data:
//
//	words      insert one of the following lines
//	files      let the shell complete a file name
//	command N  let the shell complete the child command that starts after N
//	           words; the following text is that command
//	none       nothing is known
//
// PowerShell sends and receives base64, because Windows PowerShell 5.1 neither
// quotes native arguments nor decodes native output reliably. Nothing on the line
// is evaluated, and unreadable stores are skipped without a message.
func (c command) completeLine(args []string) int {
	if len(args) != 1 || completionShells[args[0]] == "" || c.in == nil {
		return c.fail("invalid completion request", 1)
	}
	shell := args[0]
	request, err := secure.ReadLimited(c.in, maxCompletionLine)
	if err == nil && shell == "powershell" {
		// Windows PowerShell 5.1 may put a byte order mark in front.
		request = bytes.TrimSpace(bytes.TrimPrefix(request, []byte("\xef\xbb\xbf")))
		request, err = base64.StdEncoding.AppendDecode(nil, request)
	}
	if err != nil {
		return c.fail("invalid completion request", 1)
	}
	line, region, _ := strings.Cut(string(request), "\x00")
	action, words := c.lineCandidates(shell, line)
	if action == "words" {
		for i, word := range words {
			switch shell {
			case "bash":
				words[i] = bashInsertion(line, region, word)
			case "powershell":
				words[i] = powershellInsertion(word)
			}
		}
	}
	reply := strings.Join(append([]string{action}, words...), "\n")
	if shell == "powershell" {
		reply = base64.StdEncoding.EncodeToString([]byte(reply))
	}
	if _, err := fmt.Fprintln(c.out, reply); err != nil {
		return c.fail("metadata output failed", 1)
	}
	return 0
}

// lineCandidates returns the action and its data as literal text.
func (c command) lineCandidates(shell, line string) (string, []string) {
	words, _ := splitLine(shell, line)
	first := 0
	for first < len(words)-1 && precedesCommand(words[first].text) {
		first++
	}
	first++ // The command itself, which may be an alias or a path.
	if first >= len(words) {
		return "none", nil
	}
	current := words[len(words)-1]
	if first == len(words)-1 {
		names := completionCommands()
		if strings.HasPrefix(current.text, "-") {
			names = []string{"--help", "--version"}
		}
		return completionReply(names, current.text, false)
	}
	l := completionLine{command: c, page: findCommand(words[first].text), options: map[string][]string{}}
	if l.page == nil {
		return "none", nil
	}
	launches := l.page.name == "run" || l.page.name == "exec"
	var pending *commandOption // the option whose value comes next
	marker := false
	for i, word := range words[first+1 : len(words)-1] {
		name, value, equal := strings.Cut(word.text, "=")
		option := l.page.option(name)
		switch {
		case pending != nil:
			l.addOption(*pending, word)
			pending = nil
		case word.text == "--" && !marker:
			if launches {
				child := first + i + 2
				return fmt.Sprintf("command %d", child), []string{line[words[child].start:]}
			}
			marker = true
		case marker || !strings.HasPrefix(word.text, "-"), option == nil && l.readsSelectors() && isOperand(word.text, l.operands):
			l.addStore(l.page.operand(l.operands), word)
			l.operands++
		case option == nil:
		case equal:
			l.addOption(*option, lineWord{text: value})
		case option.kind == "?":
			l.options[option.name()] = append(l.options[option.name()], "true")
		default:
			pending = option
		}
	}
	if pending != nil {
		values, files := l.values(pending.name(), pending.placeholder(), current.text)
		return completionReply(values, current.text, files)
	}
	if name, value, equal := strings.Cut(current.text, "="); equal && !marker && strings.HasPrefix(name, "--") {
		option := l.page.option(name)
		// run and exec take -f only as a separate word, and it has one dash.
		if option == nil || option.kind == "?" {
			return "none", nil
		}
		values, files := l.values(name, option.placeholder(), value)
		joined := make([]string, len(values))
		for i := range values {
			joined[i] = name + "=" + values[i]
		}
		return completionReply(joined, current.text, files)
	}
	if !marker && strings.HasPrefix(current.text, "-") {
		return completionReply(append(l.optionNames(), "--help"), current.text, false)
	}
	operand := l.page.operand(l.operands)
	if l.page.name == "completion" && len(l.options) != 0 {
		operand = "" // SHELL stands alone.
	}
	if operand != "" {
		values, files := l.values("reference", operand, current.text)
		return completionReply(values, current.text, files)
	}
	if marker || current.text != "" {
		return "none", nil
	}
	return completionReply(l.optionNames(), "", false)
}

// readsSelectors reports the commands that selectors parses. show leaves it as soon
// as it gets --format.
func (l *completionLine) readsSelectors() bool {
	return slices.Contains([]string{"show", "stash", "get", "clip"}, l.page.name) && len(l.options["--format"]) == 0
}

// completionReply falls back to file names only when no candidate matches.
func completionReply(words []string, prefix string, files bool) (string, []string) {
	if words = withPrefix(words, prefix); len(words) != 0 {
		return "words", words
	}
	if files {
		return "files", nil
	}
	return "none", nil
}

// precedesCommand skips assignments and the words that fish and PowerShell keep
// in front of a command. Bash and zsh start the line at the command.
func precedesCommand(word string) bool {
	if name, _, ok := strings.Cut(word, "="); ok && launchKey.MatchString(name) {
		return true
	}
	return slices.Contains([]string{"&", ".", "and", "or", "not", "if", "while", "begin", "time", "command", "exec"}, word)
}

// optionNames omits options that were already given and cannot repeat.
func (l *completionLine) optionNames() []string {
	if l.page.name == "completion" && l.operands != 0 {
		return nil // SHELL stands alone.
	}
	var names []string
	for _, option := range l.page.options {
		if option.kind == "*" || len(l.options[option.name()]) == 0 {
			names = append(names, option.name())
		}
	}
	if (l.page.name == "run" || l.page.name == "exec") && len(l.options["-f"]) != 0 {
		names = append(names, "--")
	}
	return names
}

func (l *completionLine) addOption(option commandOption, value lineWord) {
	name := option.name()
	l.options[name] = append(l.options[name], value.text)
	if name != "--to" && name != "--into" { // Keys come from sources.
		l.addStore(option.placeholder(), value)
	}
}

func (l *completionLine) addStore(placeholder string, word lineWord) {
	if placeholder != "FILE" && placeholder != "REF" || word.text == "" {
		return
	}
	name := word.text
	if word.tilde {
		if l.loc.Home == "" {
			return
		}
		name = filepath.Join(l.loc.Home, name[1:])
	}
	if ref, err := l.loc.Resolve(name); err == nil {
		l.stores = append(l.stores, ref)
	}
}

// values lists what an option or operand accepts. files means that a file name
// is accepted too, so the shell takes over when no candidate matches.
func (l *completionLine) values(name, placeholder, prefix string) (values []string, files bool) {
	switch placeholder {
	case "FILE", "REF", "SOURCE":
		files = true
		if l.explicit(placeholder) {
			// A path counts only behind its prefix, and export never writes a file.
			kind := "file:"
			if placeholder == "SOURCE" {
				kind = "dotenv:"
			}
			files = name != "--to" && strings.HasPrefix(prefix, kind)
		}
		return l.storeNames(name, placeholder, prefix), files
	case "age:NAME":
		if l.page.name == "age-init" {
			return nil, false // It only creates new stores.
		}
		return l.storeNames("reference", placeholder, prefix), false
	case "ABS_FILE", "ABS_PATH", "TEMPLATE":
		return nil, true
	case "KEY", "OLD":
		return l.names("--key", prefix), false
	case "N=V":
		return l.names("--label", prefix), false
	case "ENV":
		for _, label := range l.names("--label", "env="+prefix) {
			values = append(values, strings.TrimPrefix(label, "env="))
		}
		return values, false
	case "CMD":
		return completionCommands(), false
	case "FLAG":
		return completionNameFlags, false
	case "ACTION":
		for _, action := range []store.OperatorAction{store.ActionRegister, store.ActionAgeInit, store.ActionAgeRekey, store.ActionImport, store.ActionExport, store.ActionRotate, store.ActionRename, store.ActionDelete} {
			values = append(values, string(action))
		}
		return values, false
	case "OUTCOME":
		return []string{string(store.AuditSuccess), string(store.AuditFailure), string(store.AuditDeclined), string(store.AuditRecovery)}, false
	}
	return literals(placeholder), false
}

// names reads the names-only metadata of the stores on the line. Without a usable
// selection every known name qualifies.
func (l *completionLine) names(flag, prefix string) []string {
	selectors := store.Selectors{}
	for _, name := range []string{"--env", "--label"} {
		for _, value := range l.options[name] {
			_ = selectors.AddSelector(name, value) // An invalid label selects nothing.
		}
	}
	var names []string
	for _, ref := range l.stores {
		item, err := feature.ReadMetadata(ref, l.dir)
		if err != nil {
			continue
		}
		request := feature.CompletionRequest{Command: l.page.name, Flag: flag, Prefix: prefix, Selectors: selectors}
		found, err := feature.Complete(request, []store.Metadata{item})
		if err != nil {
			request.Selectors = nil
			found, _ = feature.Complete(request, []store.Metadata{item})
		}
		names = append(names, found...)
	}
	return names
}

// explicit reports a placeholder that takes full references, not names or paths.
func (l *completionLine) explicit(placeholder string) bool {
	return placeholder == "SOURCE" || placeholder == "REF" && (l.page.group == groupOperate || l.page.name == "mcp" || l.page.name == "audit")
}

// storeNames lists the default directory. Commands that need an explicit
// reference get file:ABS_PATH, the others the short name where it leads back to
// the same file. Age stores stay explicit: they appear once age: is typed.
func (l *completionLine) storeNames(flag, placeholder, prefix string) []string {
	if !slices.Contains(completionNameFlags, flag) {
		flag = "reference"
	}
	var names []string
	add := func(kind, reference string) {
		item := store.Metadata{Version: store.MetadataVersion, Reference: reference, Backend: kind}
		// Complete drops names that are unsafe to print or unfit for the option.
		found, _ := feature.Complete(feature.CompletionRequest{Command: l.page.name, Flag: flag, Prefix: prefix}, []store.Metadata{item})
		names = append(names, found...)
	}
	for _, name := range store.DirectoryNames(l.dir) {
		if strings.HasPrefix(name, ".") {
			continue
		}
		if base, ok := strings.CutSuffix(name, ".secret.age"); ok {
			if placeholder == "age:NAME" || strings.HasPrefix(prefix, "age:") {
				add("age", "age:"+base)
			}
			continue
		}
		if placeholder == "age:NAME" {
			continue
		}
		for _, manifest := range []struct{ suffix, kind string }{{".keys", "keychain"}, {".keys", "libsecret"}, {".pass-keys", "pass"}, {".wincred-keys", "wincred"}} {
			if base, ok := strings.CutSuffix(name, manifest.suffix); ok {
				// Only the names-only manifest says which provider it belongs to.
				if _, err := backend.ListNames(l.dir, manifest.kind+":"+base); err == nil {
					add(manifest.kind, manifest.kind+":"+base)
				}
			}
		}
	}
	if placeholder == "age:NAME" {
		return names
	}
	explicit := l.explicit(placeholder)
	files, _ := l.loc.Defaults()
	for _, path := range files {
		if explicit {
			if absolute, err := filepath.Abs(path); err == nil && explicitReference("file:"+absolute) {
				add("file", "file:"+absolute)
			}
			continue
		}
		name := strings.TrimPrefix(strings.TrimSuffix(filepath.Base(path), ".secret"), ".")
		if ref, err := l.loc.Resolve(name); err == nil && ref == path && !strings.HasPrefix(name, "-") {
			path = name
		}
		add("file", path)
	}
	return names
}

// lineWord is one shell word: its text without quotes and where it starts.
type lineWord struct {
	text  string
	start int
	tilde bool // starts with an unquoted ~/
}

func newLineWord(line, text string, start int) lineWord {
	raw := line[start:]
	return lineWord{text, start, strings.HasPrefix(raw, "~/") || runtime.GOOS == "windows" && strings.HasPrefix(raw, `~\`)}
}

const (
	lineSpace = " \t\r\n"
	// PowerShell treats typographic quotes like ASCII ones.
	singleQuotes = "'\u2018\u2019\u201a\u201b"
	doubleQuotes = "\"\u201c\u201d\u201e"
)

// splitLine splits a raw line into words and removes one level of quoting. It
// never expands anything: variables, substitutions and globs stay literal text.
// The last word is the one at the cursor, empty after a space. quote is the
// quote still open there, or 0.
func splitLine(shell, line string) (words []lineWord, quote rune) {
	escape, single, double := '\\', "'", `"`
	powershell := shell == "powershell"
	if powershell {
		escape, single, double = '`', singleQuotes, doubleQuotes
	}
	var text strings.Builder
	start := -1
	for i := 0; i < len(line); {
		r, size := utf8.DecodeRuneInString(line[i:])
		next, nextSize := utf8.DecodeRuneInString(line[i+size:])
		space := strings.ContainsRune(lineSpace, r)
		if start < 0 {
			if space {
				i += size
				continue
			}
			start = i
		}
		closing := single
		if quote == '"' {
			closing = double
		}
		switch {
		case quote != 0 && strings.ContainsRune(closing, r):
			if powershell && nextSize != 0 && strings.ContainsRune(closing, next) {
				text.WriteRune(next) // A doubled quote stands for one.
				size += nextSize
			} else {
				quote = 0
			}
		case r == escape && escapes(shell, quote, next):
			size += nextSize
			text.WriteString(line[i+1 : i+size])
		case quote != 0:
			text.WriteString(line[i : i+size])
		case strings.ContainsRune(single, r):
			quote = '\''
		case strings.ContainsRune(double, r):
			quote = '"'
		case space:
			words = append(words, newLineWord(line, text.String(), start))
			text.Reset()
			start = -1
		default:
			text.WriteString(line[i : i+size])
		}
		i += size
	}
	if start < 0 {
		start = len(line)
	}
	return append(words, newLineWord(line, text.String(), start)), quote
}

// escapes reports whether the escape character removes itself before next.
func escapes(shell string, quote, next rune) bool {
	switch {
	case quote == 0 || quote == '"' && shell == "powershell":
		return true
	case quote == '"':
		return strings.ContainsRune("$`\"\\\n", next)
	default:
		return shell == "fish" && strings.ContainsRune(`'\`, next)
	}
}

// bashInsertion quotes a candidate for the part of the word that readline
// replaces. That part starts after an open quote and after a character of
// COMP_WORDBREAKS, such as : or =, so what stands before it is cut off.
func bashInsertion(line, region, candidate string) string {
	words, _ := splitLine("bash", line)
	raw := line[words[len(words)-1].start:]
	head, ok := strings.CutSuffix(raw, region)
	if !ok {
		head = ""
	}
	kept, quote := splitLine("bash", head)
	candidate = strings.TrimPrefix(candidate, kept[len(kept)-1].text)
	var b strings.Builder
	for _, r := range candidate {
		switch {
		case quote == '\'' && r == '\'':
			b.WriteString(`'\'`)
		case quote == '"' && r == '!':
			// History expansion also happens inside double quotes, where a
			// backslash would stay in the word.
			b.WriteString(`"'!'"`)
			continue
		case quote == '"' && strings.ContainsRune("$`\"\\", r):
			b.WriteByte('\\')
		case quote == 0 && r < utf8.RuneSelf && !plainRune(r) && !strings.ContainsRune("@%=,", r):
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	// Readline adds the closing quote unless the text already ends with one.
	if quote != 0 && strings.HasSuffix(b.String(), string(quote)) {
		b.WriteRune(quote)
	}
	return b.String()
}

// plainRune reports characters without a meaning in any of the shells.
func plainRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_-./:+", r)
}

// powershellInsertion quotes a candidate for the whole word. PowerShell on Unix
// expands globs in unquoted words, so only plain characters stay unquoted.
func powershellInsertion(candidate string) string {
	var quoted strings.Builder
	plain := true
	for _, r := range candidate {
		plain = plain && (plainRune(r) || r == '=' || r == '\\')
		if strings.ContainsRune(singleQuotes, r) {
			quoted.WriteRune(r)
		}
		quoted.WriteRune(r)
	}
	if plain {
		return candidate
	}
	return "'" + quoted.String() + "'"
}
