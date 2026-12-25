# Usage and workflows

This page describes the commands. To install the CLI see
[install](install.md); to connect an agent see [setup](setup.md).

`secret help` lists the commands. `secret help CMD` prints the options,
examples, limits and exit statuses of one. `secret CMD --help` prints the same
in your own terminal; the guard denies that form for some commands in an
agent's shell.

## Stores

### File stores

A file store holds `KEY=VALUE` lines. The defaults are `~/.secrets.env` and
`~/.secrets/*.secret`; `SECRETS_ENV` and `SECRETS_DIR` move them.

```bash
secret list                                   # store paths, never contents
secret show ~/.secrets.env                    # API_TOKEN=<40 bytes>
secret stash ~/.secrets.env API_TOKEN         # hidden prompt, atomic write
```

A bare `NAME` means `~/.secrets/NAME.secret`, or `~/.secrets/.NAME.secret` if
the first does not exist. A file called `NAME` in the current folder comes before
both, so that `-f .env` works. `stash` prints the path of the file it changed. A
path means that file.
`file:PATH` forces a literal file path, including one that looks like another
kind of reference.

The parser accepts what a shell script would write: `export KEY=VALUE`, lines that
start with `#`, and one pair of quotes around a value, which it removes. It expands
nothing. If a key appears twice under the same labels, the last one counts and a
warning says so.

`stash` removes one trailing newline from the value. It rejects empty values,
embedded newlines, CR, NUL, leading or trailing whitespace, and wrapping
quotes.

A value and a whole store can each be up to 16 MiB. `run` accepts 4 MiB of values
from all its stores together, because it looks for each of them in the output. On
Windows it also looks for their UTF-16 forms, so the limit there is about 800 KB.

### Labels and environments

A section header such as `[env=dev,region=eu]` labels the assignments that
follow it. `[]` returns to unlabeled. Other bracket lines are ignored. Label
names are identifiers. Label values use letters, digits, underscores, dots or
hyphens, and start with a letter, digit or underscore.

```bash
secret stash --env dev ~/.secrets.env API_TOKEN
secret show --env dev ~/.secrets.env          # selected masked keys and unset keys
secret run -f ~/.secrets.env --env dev --key API_TOKEN -- ./deploy.sh
```

`--env dev` means `--label env=dev`. Repeat `--label name=value` to select
several labels. Without a selector, only unlabeled records qualify. For each
key the record with the most specific matching labels wins. Two different
records that match equally are an error.

In `show`, `stash`, `get` and `clip` options may stand before or after the
store and key. Put `--` before a store name that starts with a dash. In `run`
and `exec` all options come before the `--` that starts the command.

`show` without a selector lists every record with its labels and masked
length. `stash` updates only the record with exactly the labels you give.
`get` and `clip` select the same record as `run`.

A file with label headers is no longer plain dotenv for other tools. Older
`secret` versions read all sections as one flat store, so upgrade every copy
before you add headers.

### Keystores

`keychain:NAME` (macOS Keychain) and `libsecret:NAME` (Linux Secret Service)
keep the values in the system keystore. `NAME` uses letters, digits,
underscores, dots and hyphens, and starts with a letter, digit or underscore.

```bash
secret stash keychain:team API_TOKEN
secret show keychain:team                     # API_TOKEN=<stored>
secret run -f libsecret:team --key API_TOKEN -- ./deploy.sh
```

Each keystore store has a private list of its keys, `~/.secrets/NAME.keys`.
The list holds key names, labels and random account identifiers, never values.
`list` and `show` read only this list, so `show` prints `<stored>` in place of
a byte count.

- `run` and `exec` load every key in the list before they select. If one
  lookup fails, the child does not start. `get` and `clip` fetch only the
  selected key.
- If `stash` stores a value but cannot then write the list, the keystore keeps
  an item that no list names. `secret doctor` reports what it knows about such
  leftovers.
- `libsecret:` needs `secret-tool` and an unlocked Secret Service session.
- `keychain:` uses your default Keychain. To use another one, set
  `SECRET_KEYCHAIN` to its absolute path. The path may contain only letters,
  digits, `_`, `.`, `/` and `-`.
- A Keychain value must be printable UTF-8 text without control characters or
  line separators.

```bash
SECRET_KEYCHAIN=/absolute/team.keychain-db secret show keychain:team
```

### Other stores

- `wincred:NAME`: [Windows Credential Manager](windows.md).
- `pass:NAME`: [pass](pass.md) with your GnuPG setup, on Linux and macOS.
- `age:NAME`: [encrypted file](#encrypted-age-stores), on Linux and macOS.
- `onepassword:NAME`: [inactive](onepassword.md). To copy a 1Password item
  into a store, use `secret import --from op:ID`.

## Use a value

### Run a command

`run` puts the selected keys into the command's environment and replaces
every loaded value in its output with `<redacted>`. `--key` names a required
key and `--optional-key` one that may be missing. Without either, `run`
exports every matching key. Later `-f` stores override earlier ones. A key
that the stores hold but you did not select is removed from the command's
environment, even if your shell had exported it.

`run` and `exec` return the command's exit status. As in a shell, 127 means that
the command was not found and 126 that it cannot run: no execute permission, a
folder, a missing interpreter or an unknown format. Other problems before the
command starts give 1. See [exit statuses](#exit-statuses).

Pass the value on stdin where the tool allows it. A child that puts a value in
its own arguments shows it in the process list:

```bash
secret run -f ~/.secrets.env --key API_TOKEN -- bash -c \
  'printf "Authorization: Bearer %s\n" "$API_TOKEN" | curl -fsS -H @- https://api.example.test'
```

Redaction matches the exact stored bytes. An encoded, split or otherwise
changed value passes through. See [SECURITY.md](../SECURITY.md#what-it-does-not-protect).

### Give a tool a file

When a tool reads its credential from a file, write a template with literal
`{{KEY}}` placeholders:

```bash
secret run -f file:/absolute/team.secret --key API_TOKEN \
  --template-file /absolute/client.template -- ./consumer
```

The child finds the path of the rendered file in `SECRET_TEMPLATE_FILE`. The
file is private (0600, under `~/.secrets/.rendered/`), and `run` removes it
when the child ends. `run` rejects a placeholder that is missing or not
selected. Templates work with `run` only, and not with `age:` stores.

`run` removes the file on a normal exit, an error or a signal it can catch.
After SIGKILL, a crash or power loss the rendered file can remain. Removal
is not secure erasure.

### Clipboard

`secret clip FILE KEY [SECONDS]` copies a value and clears the clipboard after
45 seconds, unless you have copied something else since.

```bash
secret clip ~/.secrets.env API_TOKEN 20
```

The value does not reach the agent's output, so the guard allows `clip`. The
skill tells the agent to use it only when you ask, and the guard denies reading
the clipboard back. Values over 16 MiB are refused. On Windows see
[native clipboard](windows.md#native-clipboard).

### Commands for you only

The guard denies these in an agent's shell:

- `secret get FILE KEY` prints one value. It refuses to write to anything but
  a terminal.
- `secret exec ...` is `run` without redaction, for interactive tools and for
  [MCP servers that need a credential](setup.md#configured-value-consuming-launchers).

```bash
secret get ~/.secrets.env API_TOKEN           # your terminal only
```

## Change records

Run these commands in your own terminal, never through an agent. Each one
requires a terminal on stdin and stdout before it touches a store. It then
names the store, key and labels it will change and asks you to type an exact
confirmation at a hidden prompt. There is no `--yes` and no way to pipe the
answer.

Name the store explicitly: `file:ABS_PATH`, `age:NAME`, `keychain:NAME`,
`libsecret:NAME`, `pass:NAME` or `wincred:NAME`.

### Import and export

```bash
secret import --from dotenv:/absolute/source.env --into file:/absolute/team.secret
secret import --from op:OPAQUE_ID --into file:/absolute/team.secret --map password=API_TOKEN
secret export --from file:/absolute/team.secret --to libsecret:team --on-conflict=fail
```

- Both only add records. Neither overwrites one.
- `op:` (1Password CLI) and `bw:` (Bitwarden CLI) imports need explicit
  `--map FIELD=KEY` mappings.
- `export` requires `--on-conflict=fail` and a keystore or `age:` store as its
  destination. Without selectors it exports unlabeled records only.
- `--dry-run` lists names and conflicts without writing. It still needs a
  terminal.

### Rotate, rename and delete

```bash
secret rotate file:/absolute/team.secret API_TOKEN --env prod
secret rename file:/absolute/team.secret API_TOKEN SERVICE_TOKEN --env prod
secret delete file:/absolute/team.secret SERVICE_TOKEN --env prod
```

The labels must match the record exactly. `rotate` reads the new value at a
hidden prompt.

### Audit log

Add `--audit-dir ABS_PATH` to any command in this section to record what it
did. Without the option nothing is logged. The log holds key names, labels,
store paths, keystore account IDs and outcomes, never values. It rotates
across four private files of 1 MiB each.

```bash
secret audit --audit-dir /absolute/audit
secret audit --audit-dir /absolute/audit --action rotate --limit 20
```

`audit` prints a readable list of the last 1000 matching events; `--limit` sets
another number, up to 10000. Add `--format=json` for JSON. `--directory`, the
older name of the option here, still works.

The path of the audit directory must have no symbolic links. On macOS `/tmp` is one.

## Inspect stores

These commands print names, never values or value hashes. The names still
tell a reader something: key names, labels, the kind of store, paths and
keystore account IDs. Only text `show` prints masked lengths; JSON has none.

```bash
secret diff --env dev --env prod file:/absolute/team.secret
secret diff demo keychain:team
secret doctor
secret doctor libsecret:team
```

- `diff` compares the key names and labels of two stores, or of two label
  selections in one store. It never compares values, so the same name on both
  sides does not mean the same value.
- `doctor` checks permissions, keystore lists and changes that did not
  finish. Without arguments it checks every store that `secret list` shows;
  with references, only those. `--path ABS_PATH` also checks a path's
  permissions, and `--ripgrep-config ABS_PATH` checks a ripgrep configuration
  for the store exclusions. It repairs nothing. It reports leftovers of the
  last interrupted change for you to verify by hand; older ones may exist. It
  cannot tell whether an agent's hook is active or whether a release is
  genuine.

`diff`, `doctor` and `audit` print a readable report. `list`, `show`, `diff`,
`doctor` and `audit` print JSON with `--format=json`:

```bash
secret show --format=json file:/absolute/team.secret
secret diff --format=json --env dev --env prod file:/absolute/team.secret
secret doctor --format=json libsecret:team
```

The guard denies `diff`, `doctor`, `audit`, `completion` and `mcp` in an
agent's shell, although they print names only. An agent uses `list`, `show`
and the MCP server.

## Tab completion

`secret completion bash|zsh|fish|powershell` prints a script to load from your
shell's startup file; [setup](setup.md#tab-completion) has the line for each
shell. Tab completes commands, options and their fixed values, store names, and
the key names and labels of the stores already on the line. After `--` in `run`
and `exec` your shell completes the child command as usual.

Each Tab press runs `secret` once. It lists `SECRETS_DIR` and reads the names
in the stores on the line. It never prints an error, contacts a keystore or
creates a file. `age:` stores appear once you have typed `age:`.

For your own scripts, `secret completion --command CMD` prints candidates one
per line. Add `--flag --key -f STORE` to list the key names of a store.

## MCP server

The server is off until you name the stores it may show:

```bash
secret mcp --store file:/absolute/team.secret --store libsecret:team
```

It speaks MCP over stdio and has four tools: `list`, `show`, `diff` and
`health`. None returns a value or changes a store. A request cannot add a
store to the list you gave. There is no network listener and no store
discovery. The paths and account IDs described under
[inspect stores](#inspect-stores) reach every client you register it with.

When a client connects, the server tells the agent how to use a key it found:
pass the returned reference to `secret run -f`, and ask you to run
`secret stash` when a key is missing. `list` names a store that it cannot read,
or that is too large for one result, under `unavailable`; `show` on that store
says which. When the agent makes a mistake it can correct, such as a wrong
argument, the tool error says what to do next and does not repeat the agent's
input.

[Setup](setup.md) has the registration for each client.

## Encrypted age stores

`age:NAME` is a file store encrypted with the `filippo.io/age` library, on
Linux and macOS. You create the key files yourself.

```bash
secret age-init age:team \
  --age-recipients "$HOME/.secrets/.age-keys/team.recipients" \
  --age-identity "$HOME/.secrets/.age-keys/team.identity"
secret list --backend age
```

- Key files must be private files under `~/.secrets/.age-keys/`.
- Every command that uses a value needs `--age-identity FILE`.
- `list` shows age stores only with `--backend age`.
- `show`, `diff` and the MCP server read key names without the identity. That
  list of names is not authenticated.

See [age stores](age.md) for key setup, rekeying, recovery and limits.

## Environment variables

| Variable | Read by | Meaning |
| --- | --- | --- |
| `HOME` | CLI, MCP server, installers | Base of the default paths. On Windows the user profile is used when it is unset. Without either, commands still work with paths, or with names if `SECRETS_DIR` is set; `stash` always needs one of the two. Age key files and rendered templates always live under `HOME/.secrets`. |
| `SECRETS_DIR` | CLI, MCP server | Directory of the stores and key lists, by default `~/.secrets`. |
| `SECRETS_ENV` | CLI | The default store outside that directory, by default `~/.secrets.env`. |
| `SECRET_KEYCHAIN` | CLI | Absolute path of the Keychain that `keychain:` stores use. |
| `PASSWORD_STORE_DIR` | CLI, `pass:` stores | Absolute path of the password store, by default `~/.password-store`. |
| `PASSWORD_STORE_SIGNING_KEY` | CLI, `pass:` stores | Full fingerprints of the keys that sign the store. |
| `GNUPGHOME`, `TMPDIR` | CLI, `pass:` stores | Absolute paths that `pass` receives when they are set. |
| `PATH` | CLI | Where the CLI finds `op`, `bw` and the keystore and clipboard programs. `run` and `exec` look for the command in the `PATH` that the command gets, on Windows also with its `PATHEXT`. |
| `SECRET_VERSION` | installers | The release to install instead of the latest one. |
| `INSTALL_DIR` | installers | Where to put the binary, by default `~/.local/bin`. |
| `XDG_CACHE_HOME` | checkout launcher and its installer | Base of the [verified binary cache](install.md), by default `~/.cache`. |

`run` sets `SECRET_TEMPLATE_FILE` for the command when you use
`--template-file`; it does not read it. See [pass](pass.md) for everything that
`pass` receives. `secret hook` also reads the variables that move credential
files, such as `KUBECONFIG`, to protect those files. The installers stop when
`SECRET_RELEASE_COMMIT`, which older ones used, is still set.

## Exit statuses

These are the statuses that Secret sets itself. `run` and `exec` also pass on the
status of the command, whatever it is.

| Status | Meaning |
| --- | --- |
| 0 | Success. `list` and `show` without stores, `diff` with differences and `doctor` with problems are successes too. |
| 1 | A usage or store error, or a command that did not finish. |
| 2 | Only from `secret hook`: the decision could not be written. |
| 126, 127 | Only from `run` and `exec`: the command cannot run, or was not found. |
| 128+N | Only from `run` and `exec`: signal N interrupted Secret itself, such as 130 for Ctrl-C. On Linux and macOS also when signal N ended the command of `run`, such as 143 for SIGTERM. |

A command can exit with a status of this table too, such as 1, 2 or 127, and the
status does not tell the two apart. When Secret fails, it also prints
a line that starts with `secret:` on stderr.
