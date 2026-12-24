# Security

Secret prevents accidents. It keeps credential values out of a coding agent's
context when the agent reaches for them by habit: `cat .env`, `printenv`,
`gh auth token`, a content search over a directory that holds a store. It is
**not a sandbox** and does not contain an agent that is trying to read a
secret.

## Reporting

Report anything that lets a value reach agent output through a path the CLI or
the guard claims to cover. Use GitHub's private vulnerability reporting on
this repository, not a public issue or pull request.

Describe the command or tool call and the decision you observed. **Never
include a real credential.** A synthetic value such as `synthetic-token`
reproduces every case.

Secret does not claim to stop what is listed under
[what it does not protect](#what-it-does-not-protect). Reports about those
items are welcome as hardening suggestions.

## The parts

- **The CLI** runs a command with the keys you name and redacts their values
  from its output.
- **The guard** is a hook for Claude Code and Codex. It denies known
  secret-reading tool calls before they run.
- **The skill** teaches the agent the workflow. It is guidance and enforces
  nothing.
- **The MCP server** lets an agent list key names in stores you approve.

You can use each part alone.

## What it protects

### The CLI

- Values never appear in the CLI's own arguments or messages. `list` and
  `show` print paths, key names and masked lengths.
- `run` passes the selected keys through the child's environment. It replaces
  every loaded value with `<redacted>` on the child's stdout and stderr. If
  the redaction filter fails, `run` stops the child and exits 1; it never
  prints unfiltered output.
- File stores are parsed as `KEY=VALUE` data and never executed as shell code.
- `stash` reads the value from a hidden prompt or stdin. It writes a private
  file and renames it over the store under a lock. It refuses symlinks and
  targets that are not regular files.
- `get` prints only to a terminal. `import`, `export`, `rotate`, `rename` and
  `delete` need a terminal and a typed confirmation.
- A writer that is killed leaves its lock in place. Secret never removes
  another process's lock; you check and remove it.

### The guard

The guard reads each tool call and denies these before they run:

- Reading a store file, or a well-known credential file: cloud CLI
  credentials and configuration (`.aws/credentials`, `.aws/config`, gcloud
  credential files, `.kube/config`), Docker and gh configuration, `.npmrc`,
  `.pypirc`, `.netrc`, `.git-credentials`, `~/.yarnrc.yml`, `.pgpass`, `.vault-token`, Terraform and Cargo
  credential files, SSH private keys, `.envrc` and `/proc/*/environ`. Files
  named by `KUBECONFIG`, `AWS_CONFIG_FILE` or `AWS_SHARED_CREDENTIALS_FILE` in
  the command count too.
- Dumping the environment.
- Commands that print a credential: `gh auth token`,
  `gcloud auth print-access-token`, AWS credential, ECR, STS and SSO token
  output, Azure access tokens, Heroku, Vault, doctl and glab tokens,
  `kubectl create token` and secret contents, `direnv export`, `op read`,
  `pass`, `secret-tool`, `security -w` and clipboard readers.
- Content searches over a tree that holds a protected file.
- Git commands that print file contents, when the index tracks a protected
  file.
- Reading a covered archive member to stdout, and `curl` or `gh api` options
  that read a protected file.
- Writes to `.git`, `.gitmodules` and your Git configuration, which could
  plant a command.
- Every `secret` subcommand except `list`, `show`, `run`, `clip`, `stash` and
  `help`.

It looks through common wrappers such as `env`, `sudo`, `xargs`, package
runners and `sh -c`, through symlinks and brace expansion, and into literal
code passed to interpreters. It reads the command text and never runs it.

A printer piped straight into `secret stash FILE KEY`,
`docker login --password-stdin` or `helm registry login --password-stdin` is
allowed, because the value goes to a consumer and not to output.

`.env.example`, `.env.sample` and `.env.template` stay readable outside
`.secrets/`.

When the guard cannot analyse a call, it denies it. This covers malformed
input, unclosed quotes, calls that are too large and analysis that runs out of
time. The Bash guard needs `jq` and denies everything when `jq` is missing.

### The MCP server

- It is off until you register it with explicit `--store` references. It
  speaks stdio only and opens no network port.
- Its four tools (`list`, `show`, `diff`, `health`) return no values, value
  hashes or lengths and change nothing. A request cannot add a store.
- Reading names from a keystore store never fetches a value.

### Encrypted and keystore stores

- `keychain:`, `libsecret:`, `wincred:` and `pass:` stores keep values in the
  system keystore. Secret keeps only a private list of names.
- `age:` stores are encrypted at rest. A command that uses a value decrypts
  and authenticates the whole file first. Secret writes ciphertext only. See
  [age stores](docs/age.md).

### Windows

Secret checks owners and ACLs in place of Unix modes, runs children in a Job
that ends with it, and reads confirmations only from the console. See
[Windows](docs/windows.md).

## What it does not protect

### The model

- **A determined agent.** The guard matches known commands. An agent that
  works around it is not contained.
- **Hook failures.** Nobody has shown that Claude Code or Codex block a tool
  call when the hook crashes, times out or cannot start. A host may let the
  call through. A disabled or missing hook enforces nothing.
- **The same user.** Any process running as you can read the stores, the key
  files and, while a child runs, its environment. Private permissions and
  Windows ACLs do not stop it, or an administrator.
- **Plaintext at rest.** The default file stores are plaintext with private
  permissions. Use a keystore or an `age:` store for encryption.
- **Secure erasure.** Secret clears its own buffers after use. The runtime,
  libraries, swap and core dumps can keep copies. Rendered templates can
  remain after SIGKILL, a crash or power loss.

### Redaction

- **Changed values.** Redaction matches the exact stored bytes. Base64, URL
  encoding, hex, a substring, a reversed or split value pass through. On
  Windows `run` also matches UTF-16; other code pages pass through.
- **`get` and `exec`.** Neither redacts. The guard denies both to agents.
- **What the child does.** A child can write a value to a file, send it over
  the network or put it in its own arguments, where the process list shows
  it. `run` stops the child's process group when it ends; a process that
  moved itself to another group or session keeps running.
- **The clipboard.** `clip` exposes the value to everything that reads the
  clipboard. The guard allows `clip` for agents because the value does not
  reach their output; the skill limits it to your explicit request, which a
  hook cannot verify. Clearing is best effort.

### Names are visible

Key names, labels, store paths, the kind of store and keystore account IDs
reach the agent, the MCP client, its model and its logs. For `age:` stores,
names, labels, recipients and approximate size are readable without a key, and
the list of names is not authenticated until a value is used. Encryption does
not show who wrote a file or detect an older valid copy put back.

### What the guard does not see

- **Other tools.** The hook covers Claude Code's Bash, Read, Grep, Edit,
  Write, MultiEdit and NotebookEdit tools, and Codex's shell and
  `apply_patch`. Web search, MCP servers, other agents and editors are not
  covered. Codex `write_stdin` to a running session is not checked.
- **Codex working directory.** Codex does not tell the hook a command's
  `workdir`. If it differs from the session directory, relative paths are
  checked against the wrong directory.
- **Indirection.** The guard does not evaluate commands. A variable set
  elsewhere, a file of commands, a computed string, `eval`, an alias, a
  function or an interpreter that reads paths from its input can name a
  protected file without spelling it. A script written and run in one
  command, text piped into an interpreter, a copy, a symlink or an archive
  made in the same command is not traced, and neither is a Git directory built
  by hand. Archive extraction to disk is allowed and member names are not
  inspected. Unusual glob classes and rare option abbreviations can also get
  past it.
- **Inherited variables in arguments.** `basename "$TOKEN"` or `ls "$TOKEN"`
  can print an inherited value. Only `echo` and `printf` are checked. `curl`
  can upload an unresolved shell variable.
- **Programs given an env file.** `docker run --env-file .env`,
  `node --env-file=.env` and `dotenv -e .env -- CMD` are allowed. Obvious
  printers such as `env` and `docker compose config` are denied; any other
  program can still print what it was given.
- **Replaced programs.** The guard trusts command names. A different `cat`,
  `jq` or `secret` earlier on PATH is not detected.
- **Project Yarn files.** A project `.yarnrc.yml` is readable, although
  `npmAuthToken` can hold a secret. Only `~/.yarnrc.yml` is protected.
- **Git history.** Git commands are checked against the names in the current
  index. A protected file that was deleted or renamed can still be read from
  old commits. An ignored, untracked `.env` does not block history commands.
- **Dependency trees.** A content search skips `.git` and `node_modules`
  unless you include them, so a protected file inside them is not noticed.
- **Relocated configuration.** A gh `hosts.yml` moved with `XDG_CONFIG_HOME`
  or `GH_CONFIG_DIR` is not recognized.
- **Windows.** No guard protection is claimed. See
  [Windows hooks](docs/windows.md#hooks).

- **Known gaps in the installed Bash guard.** It misses some explicit-shell
  argument forms, `awk` pipe and `getline` readers, Grep selectors given as a
  whitespace list, recursive `grep` through a symlink to a protected file, `uv`
  tool-runner directory options and some malformed nested backquotes. The Go
  hook closes several of these, but no plugin installs it.

Reviewed differences between the two guards are listed in
[docs/design/hook-tightening.md](docs/design/hook-tightening.md).

### Installation

- The install one-liners run a script before anything is verified. They trust
  GitHub over HTTPS, the repository's owner and tags, and the script.
- The checksum detects a corrupt download. It does not detect a compromised
  release publisher. The installer does not check attestations.
- `curl | sh` cannot guarantee a complete download before the shell starts.
- The installed executable is verified once. Nothing rehashes it later.
- The Claude Desktop bundle has not been tested inside Claude Desktop.

[Installation](docs/install.md) describes a stricter route that checks build
provenance and rehashes the binary before every run.

## Denials you may meet

The guard prefers to deny what it cannot classify. These are deliberate:

- **Long or complex commands.** A command over 256 words, a very long `&&`
  chain or one the guard cannot analyse within two seconds is denied. Split
  it into smaller calls.
- **Shell scripts on stdin.** `sh` without `-c` or a script file is denied,
  including here-documents. Use `sh -c` with literal code.
- **Git aliases.** The guard does not read Git configuration, so it denies
  custom aliases. Run the built-in command.
- **Git in large repositories.** If the index check times out, the guard
  treats the repository as holding a protected file and denies commands that
  print contents.
- **Control characters.** A carriage return inside a line is denied. A
  trailing CR in CRLF input is accepted.
- **Plain `rg`.** It is allowed only when the ripgrep configuration excludes
  store files and no option widens the search. Install
  [`examples/ripgreprc`](examples/ripgreprc); if you copied it earlier, add
  the `--iglob=!.envrc` line.
- **`xargs` with file input.** A reader run by `xargs` from a file or
  here-document is denied, because the guard cannot see the names.
- **Names-only `secret` commands.** `diff`, `doctor`, `audit`, `completion`
  and `mcp` are denied in an agent's shell although they print no values.
