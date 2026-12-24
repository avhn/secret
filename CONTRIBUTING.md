# Contributing

## Quick start

You need Go 1.27.5 or newer, Bash 3.2 or newer, Perl, jq, Python 3, ripgrep
and ShellCheck.

```bash
git clone https://github.com/avhn/secret && cd secret
go build ./...
go test -count=1 ./...
bash tests/test-secret.sh
```

Then make your change on a branch, add a test for it, and run the checks for
the part you touched:

| You changed | Run |
| --- | --- |
| Go code | `gofmt -l .`, `go vet ./...`, `go test -count=1 ./...`, `go test -race ./internal/...` |
| `compat/secret` or a shell test | `bash tests/test-secret.sh`, `bash tests/test-backends.sh`, ShellCheck (below) |
| The guard | `SECRET_TEST_FILTER='git_globals_*' bash tests/test-guard.sh` while you work, then the full guard suites (below) |
| Docs or setup examples | `python3 -I tests/test-setup.py`, `python3 -I scripts/site/validate.py` |

Open a pull request. CI on GitHub Actions decides: it runs the shell suites on
Ubuntu and on macOS with stock Bash 3.2, and the Go checks on Ubuntu, macOS and
Windows. `scripts/ci-scope.sh` picks the jobs a change needs, so a docs-only
change stops after lint. Wait for green before you merge; local checks alone
are not enough.

## Rules

- **Never test against real credentials.** Every suite uses disposable
  directories and synthetic values. Do not point a test at your real stores,
  Keychain or keyring, and do not install hooks into your real HOME.
- Put a focused, table-driven test in the same commit as each behavior
  change.
- A guard test supplies a synthetic tool call, a disposable file layout and
  the exact expected decision. Test the protected path and a nearby safe case.
- If a guard expectation changes, say why in the pull request. Never weaken
  one to make a test pass.
- In Go, keep values as `[]byte`, and out of errors, logs, arguments, JSON and
  the audit log.
- Keep shell code compatible with Bash 3.2: no associative arrays, `mapfile`,
  `readarray` or `${var,,}`.
- Update [ROADMAP.md](ROADMAP.md), [CHANGELOG.md](CHANGELOG.md) and the docs
  in the same pull request as the behavior.
- Commits are signed, lowercase conventional commits (`type(scope): summary`)
  without co-author trailers. Write no em or en dashes and no emojis.
- Tags, releases, registry publication and changes to installed defaults need
  the owner's explicit go-ahead each time. A green check does not grant it.

## Layout

| Path | Contents |
| --- | --- |
| `cmd/secret`, `internal/` | The Go CLI. `internal/cli/usage.go` holds the command table and help texts. |
| `compat/secret` | The original Bash CLI, kept byte for byte. |
| `bin/secret` | Launcher for a verified release binary in a release checkout. |
| `hooks/guard-secrets` | The Bash guard that the plugins install. |
| `hooks/guard-go` | Go hook launcher. No plugin uses it. |
| `skills/`, `codex/`, `.claude-plugin/`, `.codex-plugin/` | Skill, Codex hook template and plugin manifests. |
| `tests/`, `testdata/` | Suites and synthetic fixtures. |
| `scripts/`, `packaging/` | Release, installer and Desktop bundle tooling. |
| `docs/design/` | Plans, decisions and the test record of each milestone. |

The plugins run the Bash guard. Switching them to the Go hook waits for tests
in real Claude Code and Codex sessions that show what the host does when a hook
fails. Do not change `hooks/hooks.json`, `hooks/guard-secrets` or the Codex
hook configuration as part of other work.

## All suites

Use Go 1.27.5 with `GOTOOLCHAIN=local` to match CI, including for fuzzing.

### Go

```bash
gofmt -l .
go build ./...
go vet ./...
GOOS=windows go vet ./...
GOOS=darwin go vet ./...
go test -count=1 ./...
go test -race ./internal/...
go test ./internal/cli ./internal/feature ./internal/secure ./internal/backend ./internal/store
go mod verify
go mod tidy -diff
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
```

Vetting for another OS does not replace the native CI job.

### Shell

```bash
bash tests/test-secret.sh    # CLI; Perl, Python 3 and ripgrep
bash tests/test-backends.sh  # disposable provider stub
bash tests/inventory.sh --check --suite guard  # every Claude Code guard case, split across cores; jq
bash tests/inventory.sh --check --suite codex  # every Codex guard case
SECRET_TEST_FILTER='git_globals_*' bash tests/test-guard.sh  # one group while you work
bash tests/test-compat.sh    # compat/secret is unchanged and runs alone
shellcheck compat/secret bin/secret hooks/guard-secrets hooks/guard-go install.sh scripts/*.sh tests/*.sh
```

On macOS, also run the suites with the stock shell, for example
`BASH_BIN=/bin/bash /bin/bash tests/test-compat.sh`.

`testdata/inventory/` lists every shell test case and its expected result.
When you add or change a case, regenerate it with
`bash tests/inventory.sh --write --suite NAME` and review the diff.
`tests/inventory.sh --check` runs the suite it checks, so do not run that suite
a second time. New case helpers call `in_shard` right after they record the
inventory row; `SECRET_TEST_JOBS=N` sets the number of shards.

### The Go CLI against the shell suites

The four CLI suites (`secret`, `backends`, `libsecret`, `keychain`) test
`compat/secret` unless you set `SECRET_CLI=/absolute/path/to/secret`.

```bash
build_dir="$(mktemp -d)"
go build -o "$build_dir/secret" ./cmd/secret
bash tests/go-cli.sh secret "$build_dir/secret"
go build -tags secretstub -o "$build_dir/secret-stub" ./cmd/secret
bash tests/go-cli.sh backends "$build_dir/secret-stub"
```

`tests/go-cli.sh` compares every case with
`testdata/inventory/go-expected-divergence.tsv`: listed cases must still fail
and all others must pass. The `secretstub` tag enables a directory-backed
provider for the `backends` suite only. Never ship a binary built with it.

### The Go hook against the guard suites

The guard suites test `hooks/guard-secrets` unless you set
`SECRET_GUARD='/absolute/path/to/secret hook claude'` (or `hook codex`).

```bash
bash tests/go-hook.sh guard /absolute/path/to/secret claude
bash tests/go-hook.sh codex /absolute/path/to/secret codex
python3 -I tests/gen-go-hook-divergence.py /absolute/path/to/secret
python3 -I tests/gen-hook-variants.py
```

`tests/go-hook.sh` requires the exact outcomes in
`testdata/inventory/go-hook-divergence.tsv`. The third command regenerates
that file. Every row needs a named entry in
[hook tightening decisions](docs/design/hook-tightening.md); do not add a row
without classifying its cause. The fourth regenerates the denied-command
variants. Never remove a failing variant or change an expectation to hide an
allow.

### Terminal, MCP and age tests

```bash
python3 -I tests/test-operator.py "$build_dir/secret"
bash tests/test-completion.sh "$build_dir/secret"
python3 -I tests/test-age.py "$build_dir/secret"
python3 -I tests/test-onepassword.py
```

The operator and age suites drive the CLI through a pseudo-terminal: confirmations,
hidden input, cancellation, import, JSON output, the MCP server, template cleanup,
and age stores with killed writers. They skip where no PTY is available. The age
suite generates fresh keys for every test; never commit a private key. The
completion suite starts each installed shell with a disposable HOME. The last one
runs the inactive 1Password code against a fake `op`.

Before you change the age dependency, review the exact version, the module
graph, licenses and the vulnerability scan. Only the pinned core age library
is allowed.

### Fuzzing

CI runs each target for 15 seconds. Run one target per invocation:

```bash
for target in FuzzMetadataSelection FuzzPrivateImporterJSON FuzzMCPProtocol; do
  go test ./internal/feature -run '^$' -fuzz "^$target$" -fuzztime=15s -parallel=2
done
go test ./internal/store -run '^$' -fuzz '^FuzzAgeEnvelope$' -fuzztime=15s -parallel=2
go test ./internal/backend -run '^$' -fuzz '^FuzzAgeDecrypt$' -fuzztime=15s -parallel=2
go test ./internal/backend -run '^$' -fuzz '^FuzzAgeKeyFiles$' -fuzztime=15s -parallel=2
```

Do not retry or filter a fuzz failure.

### Keystore tests (CI only)

These talk to a real Secret Service or Keychain, so they run only on the
isolated CI runners. Do not set these variables on your machine.

- Linux: `SECRET_REQUIRE_LIBSECRET=1 bash tests/test-libsecret.sh` and
  `SECRET_REQUIRE_LIBSECRET=1 go test -v ./internal/backend -run '^(TestLibsecretIntegration|TestOperatorLibsecretIntegration)$' -count=1`
- macOS: `SECRET_REQUIRE_KEYCHAIN=1 bash tests/test-keychain.sh` and
  `SECRET_REQUIRE_KEYCHAIN=1 go test -v ./internal/backend -run '^(TestKeychainIntegration|TestOperatorKeychainIntegration)$' -count=1`
- Windows clipboard: `SECRET_REQUIRE_WINDOWS_CLIPBOARD=1`, on a GitHub-hosted
  runner only.

Without the variables, the two shell suites skip where their provider or its
isolation is missing.

### Docs, installer, release and packaging

```bash
export GOTOOLCHAIN=local
python3 -I tests/test-setup.py
python3 -I tests/test-release.py
python3 -I tests/test-registry.py
python3 -I tests/test-mcpb.py
python3 -I scripts/site/validate.py
bash tests/test-launchers.sh
bash tests/test-install.sh
python3 -I tests/test-host-hooks.py # offline classification, no model calls
# Full assembly requires macOS/lipo and the pinned packaging tools below:
assets="$(mktemp -d)"
sh scripts/build-release.sh "$assets"
python3 -I tests/test-plugin.py "$PWD" "$assets" --stage cli-only --manifest-only
python3 -I tests/test-plugin.py "$PWD" "$assets" --stage cli-only
# On macOS, also run the shell suites with stock Bash 3.2:
/bin/bash tests/test-launchers.sh
/bin/bash tests/test-install.sh
```

`tests/test-setup.py` parses every JSON, TOML and command example in
[docs/setup.md](docs/setup.md) and checks its arguments against the CLI
source. Read it before you move a section of that file.

A full release build needs exactly Go 1.27.5, native macOS `lipo`,
Node 26.15.1, npm 11.21.3, Python 3.14.10 and the locked MCPB 2.1.2 validator
(`npm ci --prefix packaging/mcpb --ignore-scripts`). `tests/test-mcpb.py` needs
that validator too. See [docs/release.md](docs/release.md), including the
[advisory review](docs/release.md#packaging-tools-and-advisory-review) for
the packaging tools. An older release rebuilds only with the toolchain its tag
pins.

Build assets and run test installs under disposable HOME and cache
directories. Keep downloaded files in new empty directories, keep scripts
elsewhere and run Python readers with `-I`.

`--stage cli-only` is the default and matches what ships: the Go CLI with the
Bash hooks. `--stage m4.1` checks the future switch to the Go hook and is not a
required check.

`.secret-release-test-fixture` and `SECRET_RELEASE_TEST_ROOT` exist for
disposable test checkouts only. The marker file must never appear in a shipped
tree, even as a dangling symlink, and the variable alone must never bypass
verification.

On a disposable Windows machine, run the installer suite under both PowerShell
editions:

```powershell
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File tests/test-install.ps1
pwsh -NoProfile -NonInteractive -File tests/test-install.ps1
```

### PowerShell parser tests (Windows only)

The Go hook has a PowerShell classifier that is not wired into any hook. Its
tests compare the classifier with the real PowerShell parser, on synthetic
source that is parsed and never executed:

```powershell
$env:GOTOOLCHAIN = 'local'
$desktop = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
& $desktop -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ./tests/test-powershell.ps1 -Edition Desktop -Oracle $desktop
if ($LASTEXITCODE -ne 0) { throw 'Desktop oracle failed' }
# Download the official 7.6.11 x64 zip into a new empty directory, verify its
# pinned SHA-256, then extract into another new empty directory. See the fixture
# README and ci.yml for the exact URL, digest and verification commands.
$core = 'C:\absolute\disposable\PowerShell-7.6.11\pwsh.exe'
& $core -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ./tests/test-powershell.ps1 -Edition Core -Oracle $core
if ($LASTEXITCODE -ne 0) { throw 'Core oracle failed' }
```

The driver accepts PowerShell 5.1 or exactly 7.6.11. On other systems the
tests skip unless `SECRET_PS_ORACLE` is set; `SECRET_PS_ORACLE_REQUIRED=1`
forbids the skip. `SECRET_PS_ORACLE_BUDGET` changes the local mutation count
(CI uses 2,000 per edition). When a run prints a counterexample, save it in
`testdata/hook/powershell/replay.jsonl` before you fix the mismatch. The
[fixture README](testdata/hook/powershell/README.md) has the protocol and pins.

### Tests in real hosts

`.github/workflows/host-hooks.yml` can run Claude Code and Codex with the
hooks, to observe what a host does when a hook fails. It is switched off and
is not a required check. Only the owner can enable it, with a protected
`host-hook-tests` environment and API keys stored as environment secrets.
Never ask for or paste a key in chat, and never add model calls to pull
request checks. The offline part runs anywhere:

```bash
python3 -I tests/test-host-hooks.py
go build -tags hosthookfixture -o ABSOLUTE_FIXTURE tests/host-hook-fixture.go
python3 -I tests/test-host-hooks.py --fixture ABSOLUTE_FIXTURE
```

See [host evidence](docs/design/host-failure-evidence.md) for the pins and
spend limits.

## Security and licensing

Report a suspected value leak through
[private vulnerability reporting](SECURITY.md#reporting), not a public issue
or pull request, and reproduce it with synthetic values only.

The project is licensed [GPL-3.0-or-later](LICENSE). You submit contributions
under the same license. There is no CLA.
