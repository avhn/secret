# Usage and workflows

For installation and names-only MCP registration, start with [setup](setup.md).
`secret help` lists the commands. `secret help CMD` prints the options, examples,
limits and exit statuses of one; `secret CMD --help` does the same in your own
terminal, but the guard denies that form for some commands.

## Stores, providers and labels

### File stores

Stores use `KEY=VALUE` lines. The defaults are `~/.secrets.env` and
`~/.secrets/*.secret`; `SECRETS_ENV` and `SECRETS_DIR` override them.

```bash
secret list                                   # store paths, never contents
secret show ~/.secrets.env                    # API_TOKEN=<40 bytes>
secret stash ~/.secrets.env API_TOKEN         # hidden prompt, atomic write
```

Bare names and paths use file stores. `file:PATH` forces a literal file path,
including paths that look like backend references.

Stash accepts a value without a terminal newline or with one terminal newline,
which it removes. It rejects empty values, embedded newlines or CR, NUL,
leading or trailing whitespace, and wrapping quotes. A value and a whole store
can each be up to 16 MiB.

### Labels and environments

Exact section headers such as `[env=dev,region=eu]` scope the assignments that
follow; `[]` resets to unlabeled. Other bracket lines are ignored. Label names
are identifiers. Label values use letters, digits, underscores, dots or hyphens,
and start with a letter, digit or underscore.

```bash
secret stash --env dev ~/.secrets.env API_TOKEN
secret show --env dev ~/.secrets.env          # selected masked keys and unset keys
secret run -f ~/.secrets.env --env dev --key API_TOKEN -- ./deploy.sh
```

`--env dev` means `--label env=dev`. Repeat `--label name=value` to select
several labels. Without selectors only unlabeled records qualify. For each key
the most specific matching label set wins, and equally specific distinct
matches fail as ambiguous.

`show`, `stash`, `get` and `clip` accept options before or after the store and
key. A `--` ends the options, for a store name that starts with a dash. In `run`
and `exec` all options come before the `--` that starts the child command.

`show` without selectors lists every record with canonical sorted labels and
masked lengths. `stash` updates only the exact label set. `get` and `clip`
select the same record as `run`.

A labeled file is no longer plain dotenv for other tools. Older `secret`
versions read all sections as one flat store, so upgrade before you introduce
headers.

### Keystore stores

`keychain:NAME` and `libsecret:NAME` references select keystore stores. Names
contain only letters, digits, underscores, dots and hyphens, and start with an
alphanumeric or underscore.

```bash
secret stash keychain:team API_TOKEN
secret show keychain:team                     # API_TOKEN=<stored>
```

Each keystore store has a private, atomically written `~/.secrets/NAME.keys`
manifest. It contains key names, canonical labels and random account
identifiers, never values. `list` and `show` use only the manifest, and `show`
displays `<stored>` instead of a byte count.

`run` and `exec` load every registered item before selecting keys. A failed
lookup therefore stops the child, and `run` can redact values from unselected
environments. `get` and `clip` fetch only the selected item. A failed manifest
publish after a successful backend put can leave an unregistered keystore item.

### Linux Secret Service

`libsecret:NAME` uses `secret-tool` and an unlocked Secret Service session.
Values are sent to the provider through stdin and retrieved into a private file.

```bash
secret run -f libsecret:team --key API_TOKEN -- ./deploy.sh
```

### macOS Keychain

`keychain:NAME` uses your default Keychain, or the keychain at an explicit
absolute `SECRET_KEYCHAIN` path. That path may contain only letters, digits,
`_`, `.`, `/` and `-`; paths that need quoting are rejected.

```bash
SECRET_KEYCHAIN=/absolute/team.keychain-db secret show keychain:team
```

Values are hex-encoded into a `security -i` stdin command, never placed in
process arguments. Keychain stash accepts printable UTF-8 text without Unicode
controls or line separators, because `security -w` is a text interface. A
private-file readback must match before the manifest is published. Reads strip
exactly the one newline that `security -w` adds.

A test stub exists for isolated tests. Never use it with real credentials.

### Other backends

[Windows Credential Manager](windows.md) (`wincred:NAME`), [pass](pass.md)
(`pass:NAME`) and [encrypted age stores](#encrypted-age-stores) (`age:NAME`)
have their own pages.

### Run a command

`run` exports only the selected keys. `--key` names a required key and
`--optional-key` an optional one; with no selector it exports all keys. It
replaces every loaded value in the child's output with `<redacted>`.

`run` and `exec` return the child's exit status. As in a shell, 127 means the
command was not found and 126 that it cannot be executed: no execute permission, a
directory, a missing interpreter or an unknown format. Other errors before the
child starts give 1, also when Windows denies access, because it reports a
restricted parent process the same way.

Prefer passing values on stdin. A child that puts a value in its own argv
exposes it to the process list:

```bash
secret run -f ~/.secrets.env --key API_TOKEN -- bash -c \
  'printf "Authorization: Bearer %s\n" "$API_TOKEN" | curl -fsS -H @- https://api.example.test'
```

### Human-only commands

The guard denies these to agents:

- `secret get FILE KEY` prints a value, and only to a terminal.
- `secret exec ...` is `run` without redaction, for interactive tools and MCP
  server launchers that need byte-exact stdio.

```bash
secret get ~/.secrets.env API_TOKEN           # your terminal only
```

### Clipboard

`secret clip FILE KEY [SECONDS]` copies a value and clears the clipboard after
45 seconds unless you have copied something else since.

```bash
secret clip ~/.secrets.env API_TOKEN 20
```

The value never reaches the agent's output, so the guard allows `clip`. The
skill tells the agent to use it only when you ask for the clipboard, and
reading the clipboard back is denied.

Clipboard values are capped at 16 MiB. If timer setup fails after copying, the
CLI attempts an immediate conditional clear. Windows has
[native clipboard support](windows.md#native-clipboard), including best-effort
requests to exclude the value from clipboard history and cloud sync.

## Operator commands and templates

Run operator commands directly in your own terminal, never through agent
tools. The examples use placeholder store paths. To try a development build,
run `go build -o /absolute/private/build/secret ./cmd/secret`.

### Confirmation

Operators require both stdin and stdout to be terminals before any store
access. They then ask for exact hidden confirmation of every target, key and
label identity on the controlling terminal. There is no `--yes`, piped
confirmation or operator JSON.

References must be explicit: `file:ABS_PATH`, `age:NAME`, `keychain:NAME`,
`libsecret:NAME`, `pass:NAME` or `wincred:NAME`.

### Import and export

```bash
secret import --from dotenv:/absolute/source.env --into file:/absolute/team.secret
secret import --from op:OPAQUE_ID --into file:/absolute/team.secret --map password=API_TOKEN
secret export --from file:/absolute/team.secret --to libsecret:team --on-conflict=fail
```

Import and export are insert-only. `op` and `bw` imports require explicit field
mappings. Export requires `--on-conflict=fail`, another keystore or age store as
destination and explicit selectors for labeled records; without selectors only
unlabeled records qualify. `--dry-run` lists names and conflicts
only and still requires real terminals.

### Rotate, rename and delete

```bash
secret rotate file:/absolute/team.secret API_TOKEN --env prod
secret rename file:/absolute/team.secret API_TOKEN SERVICE_TOKEN --env prod
secret delete file:/absolute/team.secret SERVICE_TOKEN --env prod
```

Labels identify the exact record. Rotation reads the new value at a hidden
prompt, never from argv.

### Private templates

Templates use literal `{{KEY}}` placeholders and selected keys only:

```bash
secret run -f file:/absolute/team.secret --key API_TOKEN \
  --template-file /absolute/client.template -- ./consumer
```

The child receives the rendered path in `SECRET_TEMPLATE_FILE`, never file
contents in argv. Output still redacts every loaded literal value. Files live
under the fixed `HOME/.secrets/.rendered/<random>/payload`, independent of
`SECRETS_DIR`, with 0700 directories and a 0600 payload. Missing or unselected
placeholders, unsafe aliases, age stores, `exec` and output-directory options
are rejected.

The supervisor stops its process group before cleanup on normal exit, error or
a catchable signal. SIGKILL, a crash or power loss can leave protected
plaintext. Cleanup is best effort, not secure erasure.

### Names-only metadata

```bash
secret show --format=json file:/absolute/team.secret
secret diff --format=json --env dev --env prod file:/absolute/team.secret
secret doctor --format=json libsecret:team
```

`list --format=json`, `show --format=json`, `diff`, `doctor`, `completion` and
`audit` queries expose only metadata, never values, hashes or lengths. Metadata
may reveal key names, labels, backend kind, store paths and provider account
IDs. Text `show` keeps its masked byte lengths and ordering.

Doctor reports tracked recovery candidates and manual verification guidance.
It does not prove a complete historical orphan inventory or installed-host
trust.

### Tab completion

`secret completion bash|zsh|fish|powershell` prints a script to load from your
shell's startup file; [setup](setup.md#tab-completion) has the line for each
shell. It completes commands, options and their fixed values, store names, and
the key names and labels of the stores already on the line. After `--` in `run`
and `exec` your shell completes the child command as usual.

Each Tab press runs `secret` once. It lists `SECRETS_DIR`, reads names-only
metadata of the stores on the line, and never prints an error, evaluates a name,
contacts a provider or creates a file. `age:` stores appear once you have typed
`age:`.

For your own scripts, `secret completion --command CMD` prints literal
candidates, one per line, and with `--flag` the names in explicit `-f` stores.

### Audit log

Audit is off unless an operator command receives `--audit-dir ABS_PATH`.

```bash
secret audit --directory /absolute/audit --format=json
```

Names-only events rotate across four private 0600 files capped at 1 MiB each.

### MCP server

MCP is off until you allowlist stores explicitly:

```bash
secret mcp --store file:/absolute/team.secret --store libsecret:team
```

The stdio server exposes only `list`, `show`, `diff` and `health`, never values
or mutation. Requests cannot expand the allowlist. Configuring it lets the path
and account metadata above reach its clients. There is no network listener and
no ambient store discovery.

On connection the server tells the agent how to use a key it found: pass the
returned reference to `secret run -f`, and ask you to run `secret stash` when a
key is missing. `list` names a store that it cannot read, or that is too large for
one result, in `unavailable`; `show` on that store says which. A call the agent
can correct, such as a wrong argument, returns a tool error with the next step.
Errors never repeat what the agent sent, apart from the request ID.

The guard denies `diff`, `doctor`, `audit`, `completion` and `mcp` in an agent's
shell, although they print names only. See [Windows support](windows.md) for
platform and lifecycle limits and [CONTRIBUTING.md](../CONTRIBUTING.md) for
the test gates.

## Encrypted age stores

`age:NAME` selects an encrypted file store on Linux and macOS. It uses the
`filippo.io/age` library, authenticates the whole store on
read and writes ciphertext only, atomically.

```bash
secret age-init age:team \
  --age-recipients "$HOME/.secrets/.age-keys/team.recipients" \
  --age-identity "$HOME/.secrets/.age-keys/team.identity"
secret list --backend age
```

`age-init` is create-only. `age-rekey` verifies the new identity before
publication. Both require real terminals and exact target confirmation.

Key files must be private under `HOME/.secrets/.age-keys/`. Value-consuming
commands require an explicit `--age-identity FILE`. Names-only interfaces need
no identity, but their outer metadata is unauthenticated.

Default discovery does not include age stores, so use `list --backend age`.
The Bash CLI does not support them. Windows age filesystem operations are
unsupported. See [age setup, migration, recovery and limits](age.md).

## 1Password stores (inactive)

`onepassword:` stores are switched off in every release, and no environment
variable enables them. `secret import --from op:ID` copies an item instead. See
[why, and what is planned](onepassword.md).
