package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// commandOption describes one option. flag is "--name VALUE" ("--name" for a
// switch). kind is "" for once, "*" for repeatable and "?" for a switch.
type commandOption struct{ flag, kind, text string }

func (o commandOption) name() string {
	name, _, _ := strings.Cut(o.flag, " ")
	return name
}

// commandPage is one row of the table that gates dispatch, renders all help and
// supplies the option grammar and usage lines of the feature parsers.
type commandPage struct {
	name, group, summary string
	usage                []string // without the leading "secret "; newlines only wrap help
	options              []commandOption
	aliases              map[string]string // accepted older option names, never offered
	details, exit        string
	examples             []string
}

// option finds an option by its name or an older one. Callers store its value
// under option.name(), so that both spellings mean the same.
func (p *commandPage) option(name string) *commandOption {
	if current, ok := p.aliases[name]; ok {
		name = current
	}
	for i := range p.options {
		if p.options[i].name() == name {
			return &p.options[i]
		}
	}
	return nil
}

const (
	groupUse       = "Use secrets"
	groupManage    = "Manage stores"
	groupOperate   = "Operate in your own terminal"
	groupInspect   = "Inspect names only"
	groupIntegrate = "Integrate and other"

	exitDefault   = "0 success, 1 usage or store error."
	exitInventory = "0 success or empty inventory, 1 usage or store error."
)

// commandGroups fixes the order of the overview. Every page belongs to one.
var commandGroups = []string{groupUse, groupManage, groupOperate, groupInspect, groupIntegrate}

const referenceForms = "file:ABS_PATH, age:NAME, keychain:NAME, libsecret:NAME, pass:NAME or wincred:NAME"

const selectorDetails = `Without --env or --label only unlabeled records qualify. The most specific
matching record wins; equally specific different records are an error.`

const operatorDetails = `Needs stdin AND stdout terminals before any access, then exact hidden
confirmation of every target, key and label on the controlling terminal. There
is no yes flag, piped confirmation or operator JSON. Run it directly in your
own terminal, never through agent tools. REF must be explicit: file:ABS_PATH,
age:NAME, keychain:NAME, libsecret:NAME, pass:NAME or wincred:NAME.
Pending recovery requires manual verification; see secret doctor.`

const operandDetails = `Options may stand before or after FILE. Put -- before a FILE that starts with a
dash; no options follow it.
`

const launchDetails = `FILE is a store name, path or reference; see secret help list. Without --key or
--optional-key every matching key is exported. Store keys that do not match are
removed from the child environment.
` + selectorDetails

var (
	formatOption     = commandOption{"--format json", "", "print names-only JSON"}
	envOption        = commandOption{"--env ENV", "*", "same as --label env=ENV"}
	labelOption      = commandOption{"--label N=V", "*", "select a label; repeated labels must all match"}
	exactLabelOption = commandOption{"--label N=V", "*", "label of the exact record; repeatable"}
	identityOption   = commandOption{"--age-identity ABS_FILE", "", "age key file, under HOME/.secrets/.age-keys"}
	auditOption      = commandOption{"--audit-dir ABS_PATH", "", "record names-only events; off otherwise"}
	dryRunOption     = commandOption{"--dry-run", "?", "list names and conflicts; still needs terminals"}

	launchOptionsHelp = []commandOption{
		{"-f FILE", "*", "store to load, required; later files win"},
		{"--key KEY", "*", "export only selected keys; must be nonempty"},
		{"--optional-key KEY", "*", "like --key, but a missing key is left unset"},
		envOption, labelOption, identityOption,
	}
	lifecycleOptions = []commandOption{envOption, exactLabelOption, auditOption, identityOption}
)

var commandPages = []commandPage{
	{
		name: "run", group: groupUse, summary: "run a command with selected keys; redact its output",
		usage:   []string{"run -f FILE [-f FILE ...] [--key KEY] [--optional-key KEY]\n[--env ENV] [--label N=V] [--template-file TEMPLATE]\n[--age-identity ABS_FILE] -- CMD [ARG ...]"},
		options: append(slices.Clone(launchOptionsHelp), commandOption{"--template-file TEMPLATE", "", "render {{KEY}} placeholders to a private file"}),
		details: launchDetails + `

Output: ALL nonempty loaded values are redacted, longest first, on stdout and
stderr. Redaction cannot catch transformed values. Do not print or inspect
credentials. Values are not in this tool's argv or filter argv, but a child can
expose its own in argv: prefer stdin or header files where supported.

Lifetime: run stops its supervised Unix process group, including descendants,
on completion. Filter draining stops after 2 s when descendants hold output
open; the rest is dropped, never printed unfiltered. Unrelated or escaped
processes are not contained. Windows run and exec use native primitives;
each release is tested on Windows.

Templates: exact {{KEY}} placeholders from selected keys are rendered in
HOME/.secrets/.rendered/<random>/payload (0700 directories, 0600 file),
independent of SECRETS_DIR. The child gets the path in SECRET_TEMPLATE_FILE,
not in argv. There is no output directory option. --template-file does not work
with age stores. Limits: 1 MiB template, 16 MiB rendered. Cleanup is best effort
on normal, error and catchable-signal exits; SIGKILL, crashes or power loss can
leave protected plaintext. Cleanup is not guaranteed erasure.`,
		examples: []string{"secret run -f demo --key API_TOKEN -- ./deploy.sh", "secret run -f demo --env dev -- ./serve"},
		exit:     "the child status; 127 command not found, 126 command is not\nexecutable, 1 for a usage, store, filter or other launch error.\nA filter failure takes precedence over the child status.",
	},
	{
		name: "exec", group: groupUse, summary: "run a command with selected keys; output is unfiltered",
		usage:   []string{"exec -f FILE [-f FILE ...] [--key KEY] [--optional-key KEY]\n[--env ENV] [--label N=V] [--age-identity ABS_FILE] -- CMD [ARG ...]"},
		options: launchOptionsHelp,
		details: launchDetails + `

exec is unfiltered: only for human interactive use or configured MCP launchers.
Templates need run. The child status and signals are preserved.`,
		examples: []string{"secret exec -f demo --key API_TOKEN -- my-mcp-server"},
		exit:     "the child status; 127 command not found, 126 command is not\nexecutable, 1 for a usage, store or other launch error.",
	},
	{
		name: "get", group: groupUse, summary: "print one value, only to a human terminal",
		usage:   []string{"get [--env ENV] [--label N=V ...] [--age-identity ABS_FILE]\nFILE KEY"},
		options: []commandOption{envOption, labelOption, identityOption},
		details: `It refuses pipes and captured output, and must never be run through Claude's !
command. Use show or run instead in scripts.
` + operandDetails + selectorDetails,
		examples: []string{"secret get demo API_TOKEN"}, exit: exitDefault,
	},
	{
		name: "clip", group: groupUse, summary: "copy one value to the clipboard, then clear it",
		usage:   []string{"clip [--env ENV] [--label N=V ...] [--age-identity ABS_FILE]\nFILE KEY [SECONDS]"},
		options: []commandOption{envOption, labelOption, identityOption},
		details: `The clipboard is cleared after SECONDS (default 45) only if it still holds the
copied value.
` + operandDetails + selectorDetails,
		examples: []string{"secret clip demo API_TOKEN", "secret clip --env dev demo API_TOKEN 20"}, exit: exitDefault,
	},
	{
		name: "list", group: groupManage, summary: "print store references; explains reference forms",
		usage:   []string{"list [--backend age] [--format json]"},
		options: []commandOption{{"--backend age", "", "list age stores, which defaults never discover"}, formatOption},
		details: `Store references:
  NAME            a file NAME in the current folder, then
                  SECRETS_DIR/NAME.secret, then SECRETS_DIR/.NAME.secret
                  (SECRETS_DIR defaults to ~/.secrets)
  file:PATH       a literal file path; a plain path also works
  keychain:NAME   macOS Keychain; SECRET_KEYCHAIN selects an explicit keychain
                  path (without spaces or quoting)
  libsecret:NAME  Linux Secret Service
  pass:NAME       optional pass 1.7.4 on Linux/macOS; NAME.pass-keys isolates
                  its inventory
  wincred:NAME    native Windows Credential Manager (2560-byte raw blob limit),
                  with names-only NAME.wincred-keys manifests outside Bash
                  discovery. Metadata can be read on other platforms;
                  credential access is unsupported there
  age:NAME        SECRETS_DIR/NAME.secret.age, always explicit. Metadata is
                  unauthenticated and names-only; using a value authenticates
                  the whole store. Unsupported on Windows
Keystore names are simple names, not paths. Legacy provider manifests live at
SECRETS_DIR/NAME.keys. SECRETS_ENV (default ~/.secrets.env) is also listed.`,
		examples: []string{"secret list", "secret list --backend age"}, exit: exitInventory,
	},
	{
		name: "show", group: groupManage, summary: "show key names and lengths, never values",
		usage:   []string{"show [--format json] [--env ENV] [--label N=V ...] [FILE ...]"},
		options: []commandOption{formatOption, envOption, labelOption},
		details: operandDetails + `Without FILE it shows every default store. File stores print value lengths,
keystores print <stored>. Without selectors every labeled record is listed; with
selectors, keys that do not match are marked <unset>. JSON has no lengths.`,
		examples: []string{"secret show demo", "secret show --format=json --env dev demo"}, exit: exitInventory,
	},
	{
		name: "stash", group: groupManage, summary: "store one value from hidden input or stdin",
		usage:   []string{"stash [--env ENV] [--label N=V ...] [--age-identity ABS_FILE]\nFILE KEY"},
		options: []commandOption{envOption, exactLabelOption, identityOption},
		details: operandDetails + `The value is read from hidden terminal input or stdin (Windows needs a console),
never from argv. Only the exact label set is updated. Empty values, NUL, CR,
embedded newlines, boundary whitespace and surrounding quote pairs are rejected;
one final LF is allowed. A value and a whole store can each be up to 16 MiB.
In a file store an exact [N=V,...] header scopes the keys after it; [] resets
the scope.`,
		examples: []string{"secret stash demo API_TOKEN", "secret stash --env dev demo API_TOKEN"}, exit: exitDefault,
	},
	{
		name: "import", group: groupOperate, summary: "insert keys from dotenv, 1Password or Bitwarden",
		usage: []string{"import --from dotenv:ABS_PATH|op:ID|bw:ID --into REF\n[--map FIELD=KEY ...] [--env ENV] [--label N=V ...] [--dry-run]\n[--audit-dir ABS_PATH] [--age-identity ABS_FILE]"},
		options: []commandOption{
			{"--from SOURCE", "", "dotenv:ABS_PATH, op:ID or bw:ID"},
			{"--into REF", "", "store that receives the keys"},
			{"--map FIELD=KEY", "*", "store FIELD as KEY; required for op and bw"},
			envOption, exactLabelOption, dryRunOption, auditOption, identityOption,
		},
		details: `Insert-only: an existing key and label set is a conflict. Age stores are read
with export, never import. Limits: 16 MiB input, 1 MiB importer output, 1024
records; provider limits can be tighter.
` + operatorDetails,
		examples: []string{"secret import --from dotenv:/abs/a.env --into file:/abs/team.secret", "secret import --from op:ITEM_ID --into keychain:team --map password=TOKEN"},
		exit:     exitDefault,
	},
	{
		name: "export", group: groupOperate, summary: "copy keys into a keystore or age store",
		usage: []string{"export --from REF --on-conflict=fail\n--to age:NAME|keychain:NAME|libsecret:NAME|pass:NAME|wincred:NAME\n[--env ENV] [--label N=V ...] [--key KEY ...] [--dry-run]\n[--audit-dir ABS_PATH] [--age-identity ABS_FILE]"},
		options: []commandOption{
			{"--from REF", "", "store to read"},
			{"--to REF", "", "keystore or age store to write, never a file"},
			{"--on-conflict fail", "", "required; an existing key is never replaced"},
			{"--key KEY", "*", "export only selected keys"},
			envOption, labelOption, dryRunOption, auditOption, identityOption,
		},
		details: `Insert-only. Without selectors only unlabeled keys are selected. Plaintext
export targets are prohibited. Limits: 16 MiB input, 1024 records; provider
limits can be tighter.
` + operatorDetails,
		examples: []string{"secret export --from file:/abs/a.secret --to keychain:team --on-conflict=fail"}, exit: exitDefault,
	},
	{
		name: "rotate", group: groupOperate, summary: "replace one value from hidden input",
		usage:    []string{"rotate REF KEY [--env ENV] [--label N=V ...]\n[--audit-dir ABS_PATH] [--age-identity ABS_FILE]"},
		options:  lifecycleOptions,
		details:  "The new value is read hidden and capped at 64 KiB; oversize input is rejected,\nnot truncated.\n" + operatorDetails,
		examples: []string{"secret rotate file:/abs/team.secret API_TOKEN --env prod"}, exit: exitDefault,
	},
	{
		name: "rename", group: groupOperate, summary: "rename one key; keep its value and labels",
		usage:    []string{"rename REF OLD NEW [--env ENV] [--label N=V ...]\n[--audit-dir ABS_PATH] [--age-identity ABS_FILE]"},
		options:  lifecycleOptions,
		details:  operatorDetails,
		examples: []string{"secret rename keychain:team OLD_TOKEN API_TOKEN"}, exit: exitDefault,
	},
	{
		name: "delete", group: groupOperate, summary: "delete one key with its exact labels",
		usage:    []string{"delete REF KEY [--env ENV] [--label N=V ...]\n[--audit-dir ABS_PATH] [--age-identity ABS_FILE]"},
		options:  lifecycleOptions,
		details:  operatorDetails,
		examples: []string{"secret delete keychain:team API_TOKEN"}, exit: exitDefault,
	},
	{
		name: "age-init", group: groupOperate, summary: "create an encrypted age store",
		usage: []string{"age-init age:NAME --age-recipients ABS_FILE\n--age-identity ABS_FILE [--audit-dir ABS_PATH]"},
		options: []commandOption{
			{"--age-recipients ABS_FILE", "", "recipients, under HOME/.secrets/.age-keys"},
			identityOption, auditOption,
		},
		details: `Create-only: an existing store is never replaced. Key files must be private and
under HOME/.secrets/.age-keys; identities are never discovered. Age file
operations are unsupported on Windows.
` + operatorDetails,
		examples: []string{"secret age-init age:team --age-recipients ~/.secrets/.age-keys/team.pub \\\n    --age-identity ~/.secrets/.age-keys/team.key"},
		exit:     exitDefault,
	},
	{
		name: "age-rekey", group: groupOperate, summary: "encrypt an age store for new recipients",
		usage: []string{"age-rekey age:NAME --age-identity ABS_FILE\n--age-recipients ABS_FILE --age-new-identity ABS_FILE\n[--audit-dir ABS_PATH]"},
		options: []commandOption{
			identityOption,
			{"--age-recipients ABS_FILE", "", "new recipients, under HOME/.secrets/.age-keys"},
			{"--age-new-identity ABS_FILE", "", "identity that must open the new ciphertext"},
			auditOption,
		},
		details: `The new identity is proven before ciphertext is published. Key files must be
private and under HOME/.secrets/.age-keys; identities are never discovered. Age
file operations are unsupported on Windows.
` + operatorDetails,
		examples: []string{"secret age-rekey age:team --age-identity ~/.secrets/.age-keys/old.key \\\n    --age-recipients ~/.secrets/.age-keys/new.pub \\\n    --age-new-identity ~/.secrets/.age-keys/new.key"},
		exit:     exitDefault,
	},
	{
		name: "register", group: groupOperate, summary: "link a 1Password field (inactive in this build)",
		usage: []string{"register onepassword:NAME KEY --reference OP_REFERENCE\n--account UUID --auth MODE [--label N=V ...]"},
		options: []commandOption{
			{"--reference OP_REFERENCE", "", "immutable 1Password field reference"},
			{"--account UUID", "", "1Password account"},
			{"--auth MODE", "", "authentication mode, such as service-account"},
			exactLabelOption,
		},
		details:  "Inactive: this build refuses registration, discovery and reads for 1Password\nreferences, and no environment switch enables them. onepassword:NAME stores are\nread-only by design. To copy an item into a store instead, use secret import.",
		examples: []string{"secret help import"}, exit: "1 while the provider is inactive.",
	},
	{
		name: "diff", group: groupInspect, summary: "compare key names and labels of two stores",
		usage: []string{"diff [--format json] [--env LEFT --env RIGHT]\n[--left-label N=V ...] [--right-label N=V ...] REF [REF]"},
		options: []commandOption{
			formatOption,
			{"--env ENV", "*", "give it twice: left side, then right side"},
			{"--left-label N=V", "*", "select a label on the left side"},
			{"--right-label N=V", "*", "select a label on the right side"},
		},
		details:  "One REF compares two selections of the same store. Values are not compared, so\nthe same name on both sides does not mean the same value. REF is a store name,\npath or reference; see secret help list.",
		examples: []string{"secret diff --env dev --env prod demo", "secret diff demo keychain:team"},
		exit:     "0 success, with or without differences; 1 usage or store error.",
	},
	{
		name: "doctor", group: groupInspect, summary: "check permissions, keystores and unfinished changes",
		usage: []string{"doctor [--format json] [--path ABS_PATH ...]\n[--ripgrep-config ABS_PATH] [REF ...]"},
		options: []commandOption{
			formatOption,
			{"--path ABS_PATH", "*", "also check the permissions of a path"},
			{"--ripgrep-config ABS_PATH", "", "check the ripgrep exclusions in this file"},
		},
		details: `Checks every store that secret list shows, or only the given ones. REF is a
store name, path or reference; see secret help list. Nothing is repaired,
unlocked or decrypted. Entries to verify by hand come from the last interrupted
change; older ones may exist.
Doctor cannot tell whether an agent's hook is active, or whether a release is
genuine.`,
		examples: []string{"secret doctor", "secret doctor demo"}, exit: "0 when a report was printed, whatever it says; 1 usage error.",
	},
	{
		name: "audit", group: groupInspect, summary: "query the log of record changes",
		usage: []string{"audit --audit-dir ABS_PATH [--format json] [--action ACTION]\n[--target REF] [--key KEY] [--outcome OUTCOME] [--limit N]\n[--since RFC3339] [--until RFC3339]"},
		options: []commandOption{
			{"--audit-dir ABS_PATH", "", "audit directory, required; also --directory"},
			formatOption,
			{"--action ACTION", "", "register, age-init, age-rekey, import, export,\nrotate, rename or delete"},
			{"--target REF", "", "events for one explicit store reference"},
			{"--key KEY", "", "events that name this key"},
			{"--outcome OUTCOME", "", "success, failure, declined or recovery_required"},
			{"--limit N", "", "newest N events, default 1000, at most 10000"},
			{"--since RFC3339", "", "inclusive start, such as 2026-01-31T00:00:00Z"},
			{"--until RFC3339", "", "inclusive end"},
		},
		aliases: map[string]string{"--directory": "--audit-dir"},
		details: `Audit is off unless an operator command receives --audit-dir ABS_PATH. Logs
rotate at 1 MiB across four 0600 files. Metadata includes names, labels, paths
and provider account IDs, never values, hashes or lengths.`,
		examples: []string{"secret audit --audit-dir /abs/audit --action rotate --limit 20"}, exit: exitDefault,
	},
	{
		name: "completion", group: groupInspect, summary: "print a completion script for your shell",
		usage: []string{
			"completion bash|zsh|fish|powershell",
			"completion [--command CMD] [--flag FLAG] [--prefix TEXT]\n[-f REF ...] [--env ENV] [--label N=V ...]",
		},
		options: []commandOption{
			{"--command CMD", "", "candidates for this command"},
			{"--flag FLAG", "", "names instead of options, for reference, --from,\n--to, --into, --key, --optional-key or --label"},
			{"--prefix TEXT", "", "only candidates that start with TEXT"},
			{"-f REF", "*", "store whose names may be read"},
			envOption, labelOption,
		},
		details: `Add one line to your shell's startup file; no installer edits it for you:
  bash        eval "$(secret completion bash)"
  zsh         eval "$(secret completion zsh)"  (after compinit)
  fish        secret completion fish | source
  powershell  secret completion powershell | Out-String | Invoke-Expression
Tab then completes commands, options and store names, and the key names and
labels of the stores already on the line. It reads names only, never values, and
contacts no provider.
The options are for your own scripts. They print one candidate per line:
commands, the options of CMD, or with --flag the names in the -f stores.`,
		examples: []string{"secret completion zsh", "secret completion --command run --flag --key -f demo"}, exit: exitDefault,
	},
	{
		name: "mcp", group: groupIntegrate, summary: "serve names-only store metadata over MCP stdio",
		usage:    []string{"mcp --store REF [--store REF ...]"},
		options:  []commandOption{{"--store REF", "*", "allow this exact store, required; at most 64"}},
		details:  "MCP is off without an explicit --store allowlist. The stdio server exposes only\nlist, show, diff and health, never values or changes. REF must be explicit:\nfile:ABS_PATH, age:NAME, keychain:NAME, libsecret:NAME, pass:NAME or\nwincred:NAME.",
		examples: []string{"secret mcp --store file:/abs/team.secret --store keychain:team"}, exit: "0 when input ends, 1 configuration or transport error.",
	},
	{
		name: "hook", group: groupIntegrate, summary: "decide one agent tool call read from stdin",
		usage:    []string{"hook claude|codex"},
		details:  "Reads one hook event as JSON on stdin and writes the decision for that host.\nThe installed plugins still run the Bash guard. This is accident prevention, not\na sandbox.",
		examples: []string{"secret hook claude < event.json"}, exit: "0 finished, 1 usage error, 2 output failure.",
	},
	{
		name: "help", group: groupIntegrate, summary: "show the overview or the page of one command",
		usage:    []string{"help [CMD]", "CMD --help"},
		details:  "-h is the same as --help. Help never opens a store or contacts a provider. For\nrun and exec it must come before the child command.",
		examples: []string{"secret help run"}, exit: "0 success, 1 unknown command.",
	},
	{
		name: "version", group: groupIntegrate, summary: "print the version",
		usage:    []string{"version", "--version"},
		details:  "compat/secret in a checkout is the unchanged Bash CLI, kept for rollback. It has\nits own help.",
		examples: []string{"secret version"}, exit: "0 success, 1 usage error.",
	},
}

// findCommand accepts the --help, -h and --version aliases too.
func findCommand(name string) *commandPage {
	switch name {
	case "--help", "-h":
		name = "help"
	case "--version":
		name = "version"
	}
	for i := range commandPages {
		if commandPages[i].name == name {
			return &commandPages[i]
		}
	}
	return nil
}

func overview() string {
	var b strings.Builder
	b.WriteString("Usage: secret COMMAND [OPTIONS]\n")
	for _, group := range commandGroups {
		fmt.Fprintf(&b, "\n%s:\n", group)
		for _, page := range commandPages {
			if page.group == group {
				fmt.Fprintf(&b, "  %-11s %s\n", page.name, page.summary)
			}
		}
	}
	b.WriteString(`
A store is a NAME, a path, or an explicit reference such as keychain:NAME.
Exit status: 0 success, 1 error; run and exec return the child status, 127 for a
missing command or 126 for one that cannot run.
Run "secret help CMD" for options, examples, provider and platform details.
`)
	return b.String()
}

func (p *commandPage) help() string {
	var b strings.Builder
	prefix := "Usage: "
	for _, usage := range p.usage {
		b.WriteString(prefix + "secret " + strings.ReplaceAll(usage, "\n", "\n           ") + "\n")
		prefix = "       "
	}
	fmt.Fprintf(&b, "\n%s%s.\n", strings.ToUpper(p.summary[:1]), p.summary[1:])
	if len(p.options) != 0 {
		b.WriteString("\nOptions:\n")
		for _, option := range p.options {
			fmt.Fprintf(&b, "  %-27s %s\n", option.flag, strings.ReplaceAll(option.text, "\n", "\n"+strings.Repeat(" ", 30)))
		}
	}
	b.WriteString("\n" + p.details + "\n\nExamples:\n")
	for _, example := range p.examples {
		b.WriteString("  " + example + "\n")
	}
	b.WriteString("\nExit status: " + p.exit + "\n")
	return b.String()
}

// helpRequested reports --help or -h before any -- marker. The value of a known
// option is skipped, so a completion prefix or a store named -h stays usable. In
// run and exec the first other word belongs to a child whose -- was forgotten:
// that stays an error instead of a successful help page.
func (p *commandPage) helpRequested(args []string) bool {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--":
			return false
		case "--help", "-h":
			return true
		}
		if option := p.option(args[i]); option != nil && option.kind != "?" {
			i++
		} else if (p.name == "run" || p.name == "exec") && !strings.HasPrefix(args[i], "-") {
			return false
		}
	}
	return false
}

// help prints before any store, provider or environment access.
func (c command) help(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(c.out, overview())
		return 0
	}
	if len(args) != 1 {
		return c.fail("help takes at most one command name", 1)
	}
	page := findCommand(args[0])
	if page == nil {
		return c.unknownCommand(args[0])
	}
	fmt.Fprint(c.out, page.help())
	return 0
}

// unknownCommand never echoes the word, which may be a pasted value.
func (c command) unknownCommand(word string) int {
	if name := suggestCommand(word); name != "" {
		return c.fail("unknown subcommand; did you mean "+name+"? use secret help", 1)
	}
	return c.fail("unknown subcommand; use secret help", 1)
}

// suggestCommand returns the closest command within one edit, or two for words
// longer than five bytes. An adjacent transposition counts as one edit.
func suggestCommand(word string) string {
	limit := 1
	if len(word) > 5 {
		limit = 2
	}
	best := ""
	for _, page := range commandPages {
		if len(word) > len(page.name)+limit {
			continue
		}
		if distance := editDistance(word, page.name); distance <= limit {
			best, limit = page.name, distance-1
		}
	}
	return best
}

func editDistance(a, b string) int {
	rows := make([][]int, len(a)+1)
	for i := range rows {
		rows[i] = make([]int, len(b)+1)
		rows[i][0] = i
	}
	for j := range rows[0] {
		rows[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			rows[i][j] = min(rows[i-1][j]+1, rows[i][j-1]+1, rows[i-1][j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				rows[i][j] = min(rows[i][j], rows[i-2][j-2]+1)
			}
		}
	}
	return rows[len(a)][len(b)]
}

// usageError adds the command's usage to a fixed message. Callers must never put
// argument text in message, except a known option name.
func usageError(sub, message string) error {
	for _, usage := range findCommand(sub).usage {
		message += "\nusage: secret " + strings.ReplaceAll(usage, "\n", " ")
	}
	return errors.New(message)
}

// knownOption reports whether name is an option of any command, so an error may
// repeat it without echoing arbitrary input.
func knownOption(name string) bool {
	return slices.ContainsFunc(commandPages, func(page commandPage) bool { return page.option(name) != nil })
}
