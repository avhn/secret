# Roadmap

Status: `done` = gate passed; `in progress` = work underway; `planned` = not started; `conditional` = optional, pending its own gate; `waiting sponsorship` = remaining work needs paid model usage, accounts or owner-provisioned services before it can run.

**Current milestone:** v0.6.3 (Go and release tooling security patch, coordinated identity bump) is in preparation. v0.6.2 was published on 2026-11-19 at C `6751d3e` (S `c0278a7`) and remains the GitHub Latest release until v0.6.3 is published, with MCP Registry record `io.github.avhn/secret` 0.6.2. v0.6.1 (Git global-option guard correction and the MCPB node-forge override, coordinated identity bump) was published on 2026-11-16 at C `57a24d3` (S `e7f3a99`), with MCP Registry record `io.github.avhn/secret` 0.6.1. v0.6.0 (site redesign, Secret naming, coordinated identity bump) was published on 2026-11-03 at C `032503a` (S `4431d3c`). v0.5.0 (anonymous latest-by-default installers) was published on 2026-11-02 at C `ff5cf56` (S `109449e`). v0.4.1 (install test-fixture patch, no product change) was published on 2026-11-01 at C `eeb628c` (S `8d0d46c`). v0.4.0 was published on 2026-11-01 at C `06027fe` (S `5a54b17`); its Registry publication was blocked by an install-test fixture. M4.1, M5c, M5e steps 5 and 6, and M6 are waiting sponsorship. M0 to M4 are done; v0.2.3 is the first published release. Optional M5b (pass), M5d (age) and M5a (Windows CLI and Credential Manager) are done in the staged Go CLI, and M5c (1Password) is scaffolded with dispatch disabled; M5e (PowerShell) has steps 1 to 4 done with its parser gate green on 5.1 and 7.6.7. This tracker follows the [Go rewrite plan](docs/design/go-rewrite.md); estimates are engineer-days, excluding CI wait and review. M4 is the Linux/macOS release gate; M4.1 gates host evidence and Claude cutover; M5a-M5e are independent optional extensions.

## v0.6.3: Security patch (in preparation)

Patch Go to 1.27.5 and the build-only MCPB node-forge override to 1.4.5.
Refresh the Go x modules, update the vulnerable packaging and CI tools, and
advance all current release identities to 0.6.3. No hook activation or release
inventory changes.

- [ ] Two green integrated candidates (ci, release, plugin install) at source S
- [ ] Checksum-only C, annotated tag, verified draft and publication
- [ ] Six public native installs and the Registry record, then main promoted to S

## v0.6.2: Security patch (done)

Ship golang.org/x/crypto v0.59.0 with x/sys v0.50.0 and x/term v0.48.0,
move release builds to Go 1.27.4 and advance all current identities to 0.6.2.
Installer suites use 0.6.3 as the synthetic next release. The AWS config search
test replays a deadline deny once. No CLI identifier, hook activation or release
inventory changes; published tags remain immutable.

- [x] Two green integrated candidates (ci, release, plugin install) at source S
- [x] Checksum-only C, annotated tag, verified draft and publication
- [x] Six public native installs and the Registry record, then main promoted to S

## v0.6.1: Guard and packaging patch (done)

Ship the Git global-option guard correction and the build-only MCPB node-forge
override (1.4.3, for four advisories that failed the release audit gate) and
advance all current release identities to 0.6.1. Installer suites use 0.6.2 as
the synthetic next release. No CLI identifier, hook activation or release
inventory changes; published tags remain immutable.

- [x] Two green integrated candidates (ci, release, plugin install) at source S
- [x] Checksum-only C, annotated tag, verified draft and publication
- [x] Six public native installs and the Registry record, then main promoted to S

## Git global-option guard correction (done)

Unify Bash Git option boundaries for policy, search and credential printers,
with paired synthetic denial and metadata controls and Go `-P` parity.
Local checks do not replace the applicable hosted CI gates or activate Go hooks.

## v0.5.0: Installer simplification (done)

Latest-by-default anonymous HTTPS installation and updates replace standalone gh
and provenance dependencies. Explicit pins permit rollback; matching installed
digests are no-ops without executing the old binary. Retain all path, ACL, lock
and atomic publication protections and the separate authenticated checkout route.
Current identities advance together to 0.5.0; published v0.4.1 remains immutable.
Native Linux/macOS (including Bash 3.2) and Windows 5.1/7 suites and the hosted
ci, release and plugin install matrices passed; the six public native installs
passed before Registry publication. Hook activation remains out of scope.
## v0.6.0: Site redesign and Secret naming (done)

Rebuild the GitHub Pages home around one concrete example (an agent reading an
environment file today versus `secret run` with literal redaction), name the
product Secret in prose while every command, path, registration ID and protocol
string stays lowercase `secret`, and advance all current release identities to
0.6.0. Builds on the launcher fix (#52), the pinned pass snapshot cache (#53) and
the site (#54). No CLI identifier, security boundary, hook activation, schema,
dependency or release inventory changes; published tags remain immutable.

- [x] Home page with the before/after terminal comparison, install one-liners and first commands
- [x] Site setup page with human install before the agent prompt and an advanced verification section (docs/setup.md order unchanged)
- [x] Site validator version-identity checks against the MCPB manifest template; PR CI validates the site
- [x] Pages deploys only by manual dispatch from main after publication
- [ ] Two green integrated rounds of ci, release and plugin install on the candidate source S
- [ ] Publish, six public native installs, Registry record, then fast-forward main to S

## Windows store parent policy (in progress)

Accept owned store parents with only current-user, SYSTEM and Administrators
allow ACEs, including inheritance, while retaining strict owner-only files and
private working directories. Native synthetic regression coverage includes
operator lifecycle/import/export and names-only MCP reads. Applicable hosted
Windows CI remains required; naming, hook activation and release identity are
unchanged by this work.

## Native Windows clipboard extension (unreleased)

PR C adds native Unicode `clip` copying, bounded clipboard-open retries,
cooperating Windows history/cloud exclusion requests and a detached, pipe-fed
conditional clearer. It preserves Unix providers, command messages, timeout
semantics and all existing hook/consent boundaries. See [Windows clipboard
support and limits](docs/windows.md#native-clipboard-unreleased). This is outside
the historical M5a completion gate and changes no release identity or defaults.

- [x] Implement byte-only native copying and atomic compare-before-clear with synthetic interface tests
- [x] Add a disposable hosted Windows gate with private synthetic store fixtures and no local clipboard access by default
- [x] Cover Job-breakaway fallback, immediate conditional cleanup on timer setup failure and bounded, fully cleared helper input
- [ ] Require green applicable hosted CI, including native clipboard round-trip and detached-clear evidence

Current branding work adds the approved Mute Agent resources, README header and
synced MCPB icon with offline byte checks. Branding does not activate hooks or
authorize publication; it shipped in v0.4.0 and current release identities advance
together to 0.4.1.

## v0.4.1: Install test-fixture patch

Published on 2026-11-01, with immutable tag `v0.4.1` at checksum commit C
`eeb628c` (source S `8d0d46c`). This is the GitHub Latest release. main is at S,
not C; the checksum manifest remains on the release branch at C. The MCP Registry
record 0.4.1 was published after all six public native installs passed.

Based on main after published v0.4.0 at checksum commit C `06027fe` (tag
`v0.4.0`, source S `5a54b17`); the tag and `dist/checksums-v0.4.0.txt` remain
immutable on rel/v0.4.0, not in this tree. The patch changes the install test's
mismatching version to `9.9.9` so release bumps cannot make it equal the pin.
There is no product change. Go 1.27.3, the
[v0.3.0 packaging contract](docs/design/v0.3.0-plan.md), installed Bash hooks
and waiting-sponsorship boundaries stay unchanged.

Historical candidate checks (not re-verified by this documentation update):

- [ ] Review the coordinated 0.4.1 compiled release identity, packaging/manifests, workflows, tests and setup pins without Go hook activation
- [ ] Require green applicable hosted CI, including native install and compatibility gates
- [ ] Review local checks and complete two green candidate rounds of ci, release and plugin install at source S
- [x] Owner authorizes the checksum commit C, adding only `dist/checksums-v0.4.1.txt`
- [ ] Owner authorizes protected release-publish and registry-publish environment tag policies allowing exactly v0.4.1 (reviewers only when the approval gate is enabled)
- [x] Owner authorizes the signed v0.4.1 tag, draft and GitHub publication
- [ ] Complete public native installs on all six runners and confirm the active Registry record: version 0.4.1, MCPB `fileSha256` equal to the checksum manifest
- [x] Owner authorizes promotion of main to source S, never checksum commit C

GitHub publication is complete; Registry publication is not yet complete.
Real Claude Code/Codex/OpenCode compatibility remains a separate evidence boundary.

## v0.4.0: Final CLI naming and Windows refinements

Published on GitHub Releases on 2026-11-01, with immutable tag `v0.4.0` at
checksum commit C `06027fe` (source S `5a54b17`). main was promoted to S, never
C; `dist/checksums-v0.4.0.txt` remains only at C on rel/v0.4.0, not in this tree.

Based on main after published v0.3.4 at checksum commit C `6ee3664`
(source S `5309977`); all published tags and checksum manifests remain immutable.
The release keeps Go 1.27.3 and the [v0.3.0 packaging contract](docs/design/v0.3.0-plan.md).
It adopted final `secret[.exe]` CLI naming with explicit byte-identical Bash rollback,
Windows trusted store parents and native clip, Mute Agent branding and the opt-in
approval gate. Installed Bash hooks and waiting-sponsorship boundaries stayed unchanged.

- [x] Review the coordinated 0.4.0 compiled release identity, packaging/manifests, workflows, tests and setup pins without Go hook activation
- [x] Require green applicable hosted CI, including native Windows parent/clipboard and compatibility gates
- [x] Review local checks and complete two green candidate rounds of ci, release and plugin install at source S
- [x] Owner authorizes the checksum commit C, adding only `dist/checksums-v0.4.0.txt`
- [x] Owner authorizes protected release-publish and registry-publish environment tag policies allowing exactly v0.4.0 (reviewers only when the approval gate is enabled)
- [x] Owner authorizes the signed v0.4.0 tag, draft and GitHub publication
- [ ] Complete public native installs on all six runners and confirm the active Registry record: version 0.4.0, MCPB `fileSha256` equal to the checksum manifest
- [x] Owner authorizes promotion of main to source S, never checksum commit C

GitHub publication is complete. Registry publication was blocked by Linux/macOS
`test_help_unknown_and_pin_validation`: its expected mismatching `--version
0.4.0` equaled the `SECRET_VERSION=0.4.0` pin. Windows public-install jobs passed;
the MCP Registry record stayed at 0.3.4 until v0.4.1. v0.4.1 repairs the fixture without
replacing published assets. Real Claude Code/Codex/OpenCode compatibility remains
a separate approval/evidence boundary.

## v0.3.4: Windows long-lived exec launcher patch

Published on GitHub Releases on 2026-11-01, with immutable tag `v0.3.4` at
checksum commit C `6ee3664` (source S `5309977`), and in the MCP Registry as
`io.github.avhn/secret` 0.3.4. main was promoted to S, never C; the checksum file
remains only at C on rel/v0.3.4, not in this tree.

Based on main after published v0.3.3 at checksum commit C `ea85737`; the existing
v0.3.0, v0.3.1, v0.3.2 and v0.3.3 tags and checksum manifests stay unchanged.
The patch keeps Go 1.27.3, the
[v0.3.0 packaging contract](docs/design/v0.3.0-plan.md), installed Bash CLI/hooks
and all waiting-sponsorship boundaries.

Completed under the approved [Windows exec plan](docs/design/windows-exec-plan.md).
File-backed exec inherits restricted stdio handles without a runtime deadline;
non-file writers retain relay protection with an exec-only shutdown bound. Checked
Job cleanup and failure precedence remain required. Run, Unix exec, templates,
importers, hook rules and inventories are unchanged.

- [x] Implement direct and relay exec lifetime, checked cleanup and native status handling
- [x] Add synthetic protocol, detached lifecycle, shutdown, writer and failure regressions plus separately classified setup examples
- [x] Require green applicable hosted CI, including both Windows lanes, before completion
- [ ] Obtain separately sponsored versioned real-host startup/reconnect/shutdown evidence before claiming client compatibility

- [x] Bump compiled release identity, packaging/manifests, workflows, tests and setup pins equally to 0.3.4 without Go hook activation
- [x] Review local checks and complete two green candidate rounds of ci, release and plugin install at source S
- [x] Owner authorizes the checksum commit C, adding only `dist/checksums-v0.3.4.txt`
- [x] Owner authorizes protected release-publish and registry-publish environment tag policies allowing exactly v0.3.4
- [x] Owner authorizes the signed v0.3.4 tag, draft, publication and Registry publication
- [x] Complete public native installs on all six runners ([run 41266742940](https://github.com/avhn/secret/actions/runs/41266742940)) and confirm the active Registry record: version 0.3.4, MCPB `fileSha256` equal to the checksum manifest

Publication is complete; real Claude Code/Codex/OpenCode compatibility remains
a separate sponsored evidence boundary.

## v0.3.3: Go 1.27.3 toolchain patch

Published on GitHub Releases on 2026-10-30, with immutable tag `v0.3.3` at
checksum commit C `ea85737` (source S `0af5d29`), and in the MCP Registry as
`io.github.avhn/secret` 0.3.3. main holds S, not C, so later PRs keep a source
HEAD. Based on main after the published v0.3.2 checksum commit C `1b246a5`; the existing v0.3.0, v0.3.1 and v0.3.2 tags and checksum manifests
stay unchanged. The patch keeps the
[v0.3.0 packaging contract](docs/design/v0.3.0-plan.md), installed Bash CLI/hooks
and all waiting-sponsorship boundaries.

Development and release builds move to Go 1.27.3, with govulncheck pinned to
v1.9.0 and all current CI using `GOTOOLCHAIN=local`. Published releases remain
reproducible with Go 1.26.10 from their tags. This supersedes the fuzz-only
override below without changing the six targets, budgets or worker counts.

- [x] Prepare the Go 1.27.3 development, CI and release toolchain move and govulncheck v1.9.0 pin without runtime dependency changes
- [x] Bump compiled release identity, packaging/manifests, workflows, tests and setup pins equally to 0.3.3 without Go hook activation
- [x] Review local checks and complete two green candidate rounds of ci, release and plugin install at source S (one macOS go job rerun after a slow-runner timing failure)
- [x] Owner authorizes the checksum commit C, adding only `dist/checksums-v0.3.3.txt`
- [x] Owner authorizes protected release-publish and registry-publish environment tag policies allowing exactly v0.3.3
- [x] Owner authorizes the signed v0.3.3 tag, draft, publication and Registry publication
- [x] Complete public native installs on all six runners ([run 41129090401](https://github.com/avhn/secret/actions/runs/41129090401)) and confirm the active Registry record: version 0.3.3, MCPB `fileSha256` equal to the checksum manifest

## v0.3.2: Installed Windows binary owner patch

Published on GitHub Releases on 2026-10-30, with immutable tag `v0.3.2` at
checksum commit C `1b246a5` (source S `9eec381`), and in the MCP Registry as
`io.github.avhn/secret` 0.3.2. Based on the immutable v0.3.1 checksum
commit C `a2180875`; the existing tag and both `dist/checksums-v0.3.0.txt` and
`dist/checksums-v0.3.1.txt` stay unchanged. The patch keeps the
[v0.3.0 packaging contract](docs/design/v0.3.0-plan.md), installed Bash CLI/hooks
and all waiting-sponsorship boundaries.

- [x] Own the scratch binary as the current user before Move/Replace and correct the published owner only if it still differs, with failure category `publication-owner`
- [x] Add native first-install and replacement owner assertions, correcting a pre-existing `S-1-5-32-544` owner where the test token permits that fixture
- [x] Bump compiled release identity, packaging/manifests, workflows, tests and setup pins equally to 0.3.2 without Go hook activation
- [x] Review local checks and rerun applicable hosted candidate/public-install gates for the changed inputs (two green candidate rounds at S)
- [x] Owner authorizes source/checksum commits, protected environment tag policies, signed tag, draft, publication and Registry publication
- [x] Complete public native installs on all six runners ([run 41030978365](https://github.com/avhn/secret/actions/runs/41030978365)) and confirm the active Registry record: version 0.3.2, MCPB `fileSha256` equal to the checksum manifest

## v0.3.1: Installer and public Windows release-test patch

Published on GitHub Releases on 2026-10-30, with immutable tag `v0.3.1` at
checksum commit C `a2180875`. This release moved public Windows test installs
under private user temp roots, raised gh auth status to 60 seconds and fixed
its PowerShell failure category, without Go hook activation.

Registry workflow [run 40967543855](https://github.com/avhn/secret/actions/runs/40967543855)
was blocked by the `current-user install owner` assertion in
`tests/test-release-windows.ps1`. Elevated tokens default new file owners to
`BUILTIN\Administrators`, and `File.Replace` publishes the scratch file's owner.
A hosted diagnostic with a post-publication owner write passed the full
v0.3.1-tag published-mode suite against the live v0.3.1 release on
windows-latest and windows-11-arm under PowerShell 7 and 5.1. A protected
Modify-only replacement case then showed that write needs `WRITE_OWNER`, so
v0.3.2 owns the scratch binary first; v0.3.1 is not retagged or republished. The changed release inputs still need their own gates.

## v0.3.0: Native installers and names-only MCP packaging

Published on GitHub Releases on 2026-10-29, with immutable annotated tag
`v0.3.0` at checksum commit C `b911c92`. This extended M4 packaging without
completing M4.1: six raw native executables, the Desktop MCPB and Registry
metadata, eight payload checksums and nine attested subjects. All four manifests
are 0.3.0 in that historical release, without installed Bash hook activation.

Registry workflow [run 40816751048](https://github.com/avhn/secret/actions/runs/40816751048)
was blocked by its public Windows install tests: their `RUNNER_TEMP` ancestors
allow untrusted writes, so the installer correctly rejected the destinations.
Hosted diagnostics succeeded under the user temp hierarchy on windows-latest
and windows-11-arm, with PowerShell 5.1 and 7, `--commit` and paths with spaces.
They also identified a cold gh auth invocation exceeding the old 10-second
bound on Windows Arm. v0.3.1 carries the test-root, auth-bound and failure-category
fixes; v0.3.0 is not retagged or republished.

M4.1, M5c, M5e steps 5 and 6, and M6 remain waiting sponsorship. No Registry
publication, Desktop host integration or fail-closed protection is claimed.
Changed release inputs still need their own native hosted evidence and owner
approval under the [release procedure](docs/release.md).

## Owner decisions (2026-10-13)

- Deny indeterminate content-producing commands and malformed supported hook calls, with fixed recovery guidance.
- Cut over Claude Code only on v2.1.295+ with `onFailure: "block"` on every synchronous hook entry and verified host failure tests. Keep Codex on the Bash guard until Codex blocks hook failures. Claim no Windows shell protection until its adapter and host tests exist.
- Keep audit off by default and MCP off until configured; allow names-only JSON.

## Bash guard compatibility exception (2026-10-24)

The owner approved a narrow Bash 3.2 nounset compatibility exception to the
frozen `hooks/guard-secrets`, with no policy change. Stock macOS Bash 3.2.57
CI job `120709429478` failed only `audit28_t19_find_deadline`: after a correct
deny, an empty `read -a parts` result emitted `parts[@]: unbound variable`
(reported runtime line 885, source expansion at lines 941-942). The other 5711
guard cases and the Codex suite passed. Audit empty array expansions without
changing decisions, messages, budgets or deadlines; preserve exact inventories
and require native CI after local Bash 3.2 and current-Bash checks.

## CI fuzz toolchain maintenance (2026-10-28)

Bounded feature and age fuzzing use Go 1.27.3 to avoid the Go 1.26.10 fuzz
coordinator deadline race (go.dev/issue/75804). Keep all six targets, 15-second
budgets and two workers unchanged. Non-fuzz checks and release reproducibility
remain pinned to Go 1.26.10 with `GOTOOLCHAIN=local`; no milestone status changes.
Hosted CI must confirm the workflow change before calling the runner issue fixed.

## Done: Bash-era phases

- Hardened guard: protected input roles and aliases (`b430d30`), parser and search fixes (`3aba0f2`, `fc59cd1`, `ab4fa37`) and fail-safe redaction (`020c540`).
- Labels: parsing and selection (`6ef692d`, `e27df53`), documented in `9078661`.
- Keystore dispatch and libsecret backend: `87d739d`, `fd6f49e`.
- macOS Keychain backend: `ddac1e2`.
- Codex guard support: `a80b9ee`; Codex plugin: `d34251f`.

## M0: Parity substrate

Status: done (merged from PR #3). Estimate: 4-6 days. Goal: establish Go module, synthetic parity corpus, labeled stores and stub backend.

- [x] chore(go): add module and pinned toolchain (`672322d`, LF fix `191ad14`)
- [x] test(corpus): preserve synthetic fixtures and case inventory (`06c2a54`, macOS overrides and keychain `663ca08`)
- [x] feat(store): parse file records and explicit labels with golden assertions (`e34c2ea`)
- [x] test(store): extend parser and selection corpus (`30dae25`, Bash 3.2 generator fix in the stash commit)

Store parser, resolver, and selection helpers now have synthetic Go tests, Bash-generated byte goldens, an extended selection corpus, and a Linux/macOS CI drift check. No Go CLI cutover is claimed.

- [x] feat(store): implement locked atomic stash and v1 manifests (`0cc4a5c`, CRLF fixtures `bc92e1f`, review fixes `0c5f70f`)
- [x] feat(backend): add stub dispatch and provider interface (`e6b2fcd`, review fixes `0c5f70f`)

Go stash now has Bash-generated byte goldens, private locked atomic writes, v1 manifest validation and cross-process concurrency tests. The test-only stub exercises put, readback, and manifest publication failures; production dispatch still returns unsupported providers. A killed writer leaves its tokened lock for manual owner verification and removal, never automatic stealing; the next successful lock owner removes marked private scratch left by that crash. A sol review found a split lock, a lock path differing from Bash, pathname races and a libsecret label mismatch, all fixed in `0c5f70f`. No real provider or CLI cutover is claimed.

Deferred to M5a (Windows): private ACLs for scratch, lock and store files on Windows (Unix modes are not enforced there).

Gate: parser, label, stash and manifest goldens; race/concurrency tests; unchanged Bash CI; no real provider access.

## M1: CLI parity

Status: done (PR #4). Estimate: 5-7 days. Goal: port CLI, provider transports and redacted child execution.

- [x] feat(cli): add inventory and human-only commands (`b21e050`)
- [x] feat(backend): port libsecret transport (`5047953`, with keychain)
- [x] feat(backend): port keychain transport (`5047953`, size message `8bdef90`)
- [x] feat(run): construct selected child environment (`141082e`, with filtering)
- [x] feat(run): filter both output streams and supervise child (`141082e`, review fixes `d0baff2`)
- [x] test(cli): port CLI and backend assertions (`d273fc0`)

Gate: map and pass ~201 CLI, ~63 stub, ~85 libsecret and ~129 keychain cases on appropriate runners; inject failures/signals; no values in argv or diagnostics; Bash 3.2 jobs green.

Result: the four shell suites run against the Go binary through `SECRET_CLI` on the same runners as Bash. CLI 183 passed with 18 deliberate divergences (Bash-only Perl fault injection, covered by Go supervision tests), stub 63/63, libsecret 85/85, keychain 129/129. `tests/go-cli.sh` fails on any unlisted divergence or a listed case that passes, against `testdata/inventory/go-expected-divergence.tsv`. The directory stub exists only under the `secretstub` build tag.

Known differences, kept deliberately: Go run uses separate stdout and stderr pipes with no PTY, so terminal buffering and merged ordering can differ from an interactive session; Unix exec is unfiltered, as in Bash; Windows rejects run and exec until M5a. A sol review found a hanging stalled writer, unbounded provider calls, quadratic redaction, ambient PATH lookup, a pre-start signal gap and usage exit codes, all fixed in `d0baff2`. The Bash CLI remains the shipped CLI until the M4.1 cutover.

## M2: Go hook parity and tightening

Status: done (2026-10-19, merged from `go/m2` under the owner's convergence rule). Goal: replace tokenizer with bounded Bash AST analysis and classify host calls without executing syntax. The installed Bash hook stays active until the M4.1 cutover; open malformed-syntax, raw-limit and coverage items are tracked under M2.1 below.

- [x] feat(hook): decode host envelopes and path roles
- [x] feat(hook): analyse bash AST and bounded expansions
- [x] feat(hook): port command and printer role tables
- [x] feat(hook): certify search config and git grep scope
- [x] feat(hook): guard Codex patches and workdir
- [x] test(hook): classify every bash differential and fuzz seeds

Variant extraction streams command text through stdin to handle 1 MiB synthetic
cases without argv limits. The full denied-command variant corpus is regenerated
from every Bash-deny case (2,902 cases after audit 22
integration), and Go must deny every variant. Focused coverage runs with `python3 -I tests/test-hook-variants.py`;
corpus refreshes still require review. Audit 19 integration also retains literal
KUBECONFIG and per-case HOME metadata, checks inert eval parity, and exercises
Bash 3.2 empty-array paths. Local checks do not replace the CI runner gate.

Ready for review (not ticked): envelope/path roles, bounded Bash AST, command/printer roles, search certification, Codex argv/workdir and bounded patch-header handling (including moves, aliases and malformed-header denial), exact differential classification, and fuzz/variant coverage. The default Go build now uses the AST policy with 64 KiB envelopes and 40 KiB fragments; the deferral and `hooktrial` split are removed. The installed Bash guard and plugin manifests are unchanged.

Audit history: eight read-only differential audit rounds ran synthetic envelopes through both guards and proved leaks at runtime. Each round closed its findings and the regression rerun at 05c7524 confirmed all 1,505 earlier reproducers still deny. The recurring lesson is that modelling a tool's full grammar leaks through every parser difference, so the policy now removes inputs instead of modelling them: git aliases and git config are never resolved (non-built-in subcommands deny), git -c keys and editor or pager values use allowlists, sed passes only a safe command subset, shells reading a script from stdin deny, writes into .git deny, and the Bash guard runs its own git probe isolated from repository config. Audits 9 to 12 split each round into a regression rerun and a new-code review and moved more rules from spellings to structure: wrapper-agnostic nested command analysis, a git token rule and git directory detection for every write target, strict command slots, budgets that deny on overflow, and a raw-text backstop for heredoc bodies, inline code and unmodelled arguments that leaves role-classified operands alone. Because an adversarial auditor always finds another shell spelling, findings from audit 12 on are triaged (policy P19): accidental ordinary-tool leaks, Go looser than Bash, over-denial of everyday commands and fail-open paths block the merge; constructions that need deliberate evasion are documented in SECURITY.md as non-goals. Audit 13 covered command and environment printers plus precise search scope; audit 14 covered message inputs, runner peeling and the Bash performance limit; audit 15 covered launcher environment commands, runner peeling, fd exec, kubectl formats, grep names-only forms and Grep filters; audit 16 covered negative globs, .ignore/.rgignore, fd roots and CI path drift; audit 17 covered producer roots for xargs, call strings, fdfind and keyring.

Audit 21 integration covers fail-closed parse/expansion boundaries, shared
printer and launcher roles, command-scoped cwd options, normalized curl and
Docker inputs, versioned Lua/LuaJIT and per-analysis path metadata. Ordinary
Parallel templates, attached makefile names and metadata children retain parity.
Exact inventories, regenerated deny variants and directional host-envelope tests
remain required. Windows cache performance and cross-platform runner outcomes
still require CI evidence; local cross-vet is not a Windows runtime check.
Corpus replay now shares immutable snapshot trees within one test run, isolates
case-specific search inputs, and preflights existing Windows filename skips.
The Windows policy step disables result caching to avoid post-test filesystem
input rechecks. Fuzz seeds use native absolute fixture paths, with sequential
metadata/configured-path regression coverage; no production decision changes
or Windows host-protection claims follow from these test-infrastructure changes.
Interpreter literal children now share the analysis metadata snapshot and keyed
Git configuration-path proofs, eliminating repeated sibling lookups behind the
Windows audit 24 boundary failure. Deterministic slow-resolver regressions retain
all five input shapes and distinguish deadline exhaustion from file witnesses.
The two-second policy deadline and literal limits are unchanged; native Windows
runtime CI remains required before calling the runner failure resolved.

Audit 22 adds literal interpreter argv launches and argv-label controls,
normalized boolean printer flags and curl file inputs, configured-path branch
unions, authoritative NotebookEdit fields and bounded malformed-envelope checks.
The Windows makefile-arity control retains denial for an invalid embedded drive
colon; cross-vet does not establish a native runtime result.

Audit 23 closes Python triple-quote and prefixed-literal launch gaps, leading gh
API options, decoded curl controls, full literal shell-child dispatch and PyPy
aliases. Bash strictly validates complete envelopes before jq, including workdir
controls and surrogate pairs, and bounds preprocessing and path normalization.
Go mirrors the 4,096-key, 32,768-token and 128-container envelope limits and
bounds unnormalized path components. Permanent deny and must-allow controls
cover both adapters; applicable runtime CI remains the milestone gate.

Audit 24 adds shared interpreter literal fallback and argv classification across
runtime aliases, Bun invocation cwd, configured HOME declaration preservation,
lexical absent-store protection and explicit AWS-root search parity. Shared
Bash scanners count preprocessing against the decision budget, and Go requires
stdin EOF within two seconds. Integration preserves public declaration and
interpreter metadata controls in both adapters; runtime CI remains required.

Audit 25 repairs the audit 24 Bash recursive-search fallback regression and Go
Perl key-position regression, closes pre-existing Go Lua-long-string gaps, and
matches Bash denial of unterminated Perl quote operators. Both scanners resume
following same-line Lua block comments and deny incomplete blocks, and Perl
quote operators retain real delimiters after whitespace-separated comments.
Interpolating Ruby/Perl regex bodies retain nested launch analysis, with public
regex and non-content search controls. Unknown Go producer words now deny
locally instead of relying on the final uncertainty check. Permanent envelopes
retain public hash, Lua, backtick and non-content search
controls. These are synthetic results, not installed-host or runtime CI evidence.

Confirmation audit 25 routes interpreter fallback witnesses through full child
classification, preserves literal argv across Ruby/PHP/Deno launch syntax and
JavaScript interpolation, scopes sudo configured paths, and shares listing roots
with Parallel consumers. Repeated executable options, including make clusters,
all retain analysis. Bash bounds Git-path witnesses and physical resolution,
checks raw envelope path depth, and validates complete shell framing without
turning printed prose into executable source. Its literal-argv normalizer also
retains Ruby pairs, PHP arrays and Deno constructor options during exact replay.
Permanent deny and must-allow
controls cover both adapters; exact inventory, divergence and denied-variant
refreshes remain integration gates. Native runtime CI and installed-host failure
checks are still required before declaring M2 complete.

Confirmation audit 26 bounds Bash raw protected-name scans and removes repeated
suffix matching on long dotted literals. Go shares member-chain and executable
option normalization across interpreter analysis, including Ruby encoding operands
and numeric clusters. Synthetic deadline, protected-launch and must-allow controls
cover both adapters; native runtime CI and installed-host checks remain required.

Confirmation audit 27 covers S0-S22 with source/data-aware interpreter scanning,
child-local launch directories, redirected filename provenance, Docker bind
aliases, complete assignment traversal and bounded field splitting. Both guards
validate malformed framing and bounded input preprocessing; harmless literal
nested eval is certified without execution. Patch EOF markers retain valid
update-hunk behavior. The existing cwd-resolution cache and BSD wc correction
remain in place. Synthetic replay, refreshed inventories and exact differential
records are local evidence, not a green CI matrix or installed-host protection.

Confirmation audit 28 covers T0-T19 with retained Deno launch witnesses, PHP
literal array argv and indexed entries, complete env split-string children,
child-local systemd-run credential paths and strict launcher grammar. Go checks
hidden parameter substitutions, arithmetic quotes, reserved words and coprocess
framing. Wrapped patch validation follows effective stdin scope and cwd. Grep
uses both adapters, explicit mode semantics, case-folded configured paths and
bounded selector unions without dropping prior whole-selector denials. Bash
bounds first-line, credential-selector and brace work and validates arithmetic
commands and continued loops without execution. Integration adds matching Go
selector/component and raw brace-depth limits, isolates patch fixtures from
later search controls, and records retained Go arithmetic/function/time
conservatism as exact divergences. Native platform CI and installed-host failure
checks remain required; local integration does not complete M2.

Confirmation audit 29 adds computed Deno argv keys, constructor child cwd,
path-preserving package launchers, expanded patch headers and inherited Git-root
write protection. Go checks opaque extglobs, deep backquote residue and possible
stored arithmetic syntax across loops and assignment-state merges; bounded raw
literal scans preserve decoded boundaries. Hidden intermediate globs remain
conservative. Bash certifies public Parallel pipelines without dropping protected
scopes. Exact harmless Bash over-denials are reviewed rather than copied into Go.
The owner adopted the convergence rule on 2026-10-18: close real Go-looser reads
and Go crashes, record harmless reviewed differences and track the remaining
malformed-syntax and raw-limit work in M2.1. This is not a claim that every audit
29 item is fixed or that applicable CI and installed-host gates have passed.
The Windows glob follow-up preserves literal ancestors for OS lookup rather than
matching short aliases such as RUNNER~1 against long directory-entry names. A
cross-platform simulated alias/listing mismatch covers protected hidden-directory
globs and public controls under a sibling HOME. Native Windows CI is still required.
Review 935ad4e retains physical parent traversal after literal and wildcarded
symlink components, including missing credential-name context. Grep directory
selectors, visible search roots and relative ripgrep config lookup preserve the
same ordering. Paired synthetic cases retain protected denials and public controls;
Windows cross-vet is not native runtime evidence or an installed-host claim.

The a3b0306 follow-up review certifies effective patch stdin independently from
other heredoc descriptors, rejects opaque patch streams on both guards and keeps
Bash brace-cap failures visible through heuristic argument scans. Focused tests
retain prior same-scope patch denials and safe last-redirect controls. This remains
synthetic evidence, not a completed platform or installed-host gate.

Merge rule P22 originally required every applicable CI job green and a full
three-angle confirmation audit with no class (ii) or class (iv) finding. The
owner's 2026-10-18 convergence decision narrows the immediate work to real
Go-looser protected reads/configuration writes and Go crashes or deadline hangs;
reviewed harmless splits and the named M2.1 malformed-syntax/raw-limit items
remain visible follow-ups, not claims of closure. Shared or Bash-only coverage
gaps (class i) remain backlog, and ordinary-syntax over-denials (class iii) remain
follow-ups. Applicable CI is still required. P22 superseded P21.

Merge gate (2026-10-19, `c079e7f`): all eight CI jobs green, including Ubuntu, macOS and Windows Go with race tests, stock macOS Bash 3.2, isolated libsecret and disposable Keychain. Inventory: Bash guard 5738 cases, Codex 2669, CLI 201, backends 63; Go hook parity with 80 reviewed divergence rows (tightenings, dependency shims and exact reviewed Bash over-denials). Confirmation audits 23 to 29 ran; their remaining class (i) and malformed-input items are listed below.

Last green suites before policy v2: Bash guard 1496/1496, Codex 48/48, CLI 201/201, backends 63/63, Bash 3.2 1478/1478; Go guard exact parity with 25 reviewed divergences, Codex with 2; process-inclusive p99 about 5 ms. See `docs/design/hook-tightening.md` for deliberate tightenings and scope exclusions.

Gate: map ~1389 guard and ~41 Codex cases; review tightening table; meet 5 s host timeout; cross-platform Go and race tests green. Bash guard stays active.

### M2 coverage backlog (class i, non-blocking under P22)

- [ ] Track future shared or Bash-only coverage findings under the P22 class (i) rule
- [x] Review 935ad4e: Docker/Podman bind-source and container-operand
  symlink-parent traversal in Go (merged in #17, CI green). Synthetic reader aliases now deny;
  the frozen Bash guard retains this class (i) gap, not a class (ii) difference.

- [ ] Bash-only: expansion-bearing arithmetic operands remain allowed in retained
  guard contexts (integer declarations, array indices, slices, comparisons and
  C-style for clauses), including implicit integer binds and arithmetic values
  from shell writers or namerefs; the staged Go walker now checks these roles.

- [ ] Audit 28: Bash explicit-shell argv positional operands and option terminators
- [ ] Audit 28: Bash awk pipe/getline protected child reads
- [x] Audit 28: Go closes shared UV tool-runner directory/source options
  (merged in #18, CI green)
- [ ] Audit 28: Bash attached systemd-run --setenv configured credential paths
  (Go already denies these child reads)
- [ ] Audit 28: Bash whitespace-listed Grep selectors (Go now checks their union)
- [x] Audit 28: Go protects relocated gh hosts.yml under XDG_CONFIG_HOME/GH_CONFIG_DIR
  (merged in #18, CI green; retained Bash guard unchanged)
- [ ] Audit 28: Bash recursive grep following protected symlink targets

### M2.1 follow-ups (audit 29 syntax, raw limits and coverage)

- [x] U2: reject malformed/uncertified coprocess reserved-word framing and
  restore redirected simple executable dispatch (Go, merged in #19, CI green)
- [x] U3: certify effective patch stdin across pipelines, redirects and coprocess
  scopes; deny alternate apply_patch argv sources and uncertified patch diff
  inputs even with explicit output (Go, merged in #19, CI green). Retained Bash
  provenance limits and its public ancestor-heredoc over-denial remain unchanged
- [ ] Known gap: the frozen Bash guard still allows several expansion-bearing arithmetic
  operand and untracked-writer forms that staged Go denies (#20). The owner kept Bash
  frozen by policy; Go activation in M4.1 is the fix path
- [ ] U8: malformed code in opaque extglobs; Go now denies the reported forms,
  retain paired malformed-language regression coverage
- [ ] U11: malformed nested backquotes; Go now denies deep residue, while Bash
  still permits some malformed nesting
- [x] U15: Bash/Go raw path-byte and component-byte limit parity (b19f0b9)
- [x] U16: native apply_patch control-byte validation parity (b19f0b9)
- [x] U17: full malformed apply_patch body grammar, beyond header/EOF validation;
  preserve upstream implicit first chunks, empty context and public indentation
  (Go implementation, b19f0b9; installed Bash remains unchanged)
- [ ] Preserve the audit 27 to 29 class (i) backlog: shared and Bash-only coverage
  gaps are not closures merely because Go denies the same command
- [ ] Audit 29 class (i): Bash explicit-shell argv option terminators; interpreter
  parent cwd changes; Python/Ruby child-directory options; ordinary literal argv
  API/options; find -execdir child cwd; TypeScript eval runners; builtin quoted
  reevaluation; Bash syntax/redirect/producer/static-variable gaps; nested
  backquotes; final-component dotglob matches. U10/U12 Go closures cover only
  their named witnesses, not every shared or Bash-only variant
- [x] Audit 29: distinguish the two-second Go analysis budget from the four-second
  input-read, decode and analysis bound, with delayed-stdin synthetic checks
  (b19f0b9; process startup and blocked host output excluded)

Hosted CI for ede0b3b and b19f0b9: [ci 39468276188](https://github.com/avhn/secret/actions/runs/39468276188), [release 39468275873](https://github.com/avhn/secret/actions/runs/39468275873), [plugin install 39468275869](https://github.com/avhn/secret/actions/runs/39468275869) (PR #10).

### M2 follow-ups (over-denials, non-blocking)

- [x] Go: permit `git grep --no-index -q T .env` consistently with existing
  quiet/names-only search exemptions; match-status oracles remain a documented
  policy limit (ede0b3b)
- [x] Go: classify `python3 -m env` as a module, not the shell env printer,
  without exempting protected arguments or known credential modules (ede0b3b)
- [x] Go: retain quiet/names-only modes for `rg --passthru -q` and
  `rg -l --passthru` on explicit `.env` inputs (ede0b3b)
- [x] Review `rg -g '{!*.md,*.secret}'`: retained as an intended conservative
  denial, not a pure-exclusion glob; see documented intended denials below
  (ede0b3b)
- [ ] `kubectl -o custom-columns` and curl uploads of unresolved variables (documented limits, P8)
- [ ] Bash two-second budget on long chains (P20, documented)
- [x] Go denies long conditional-cd chains past the cwd-set cap: precise
  cwd alternatives rise from 32 to 128 under a 16384 per-directory replay
  budget; past either bound Go still denies (merged in #22, CI green)
- [x] Audit 28: Go accepts whole double-quoted decimal constants and indices
  in arithmetic commands, function bodies and loop clauses, including explicit-shell
  argv. Expansion-bearing operands and single quotes retain all base denials;
  the quoted-command-substitution allowance is dropped. Regenerated inventory:
  181 to 165 rows, with 16 literal-quote controls now matching Bash
  (merged in #22, CI green)
- [ ] Audit 28: Go retains `time --` arithmetic framing, single-quoted operands
  and all expansion-bearing arithmetic operands; exact controls are recorded in
  the hook tightening table and divergence inventory
- [ ] Audit 28: Bash PHP descriptor syntax over-denies public proc_open array
  launches; Go public controls stay allowed rather than copying that over-denial

### M2 documented intended denials

- `rg -g '{!*.md,*.secret}'` contains a positive protected-name alternative.
  It is neither an all-negative selector nor a public narrowing proof, so it
  cannot reuse the protective config certificate. The policy deliberately does
  not certify mixed `--glob`/`--iglob` precedence; this does not claim that every
  ripgrep version prints a protected match with the shipped config. See
  [the M2.1 review](docs/design/hook-tightening.md#m21-over-denial-review).

## M3: Operator workflow

Status: done (2026-10-20, PR #8, plan in `docs/design/m3-plan.md`). Estimate: 5-8 days. Goal: add names-only inventory and consent-gated operator features.

- [x] feat(cli): add names-only diff and versioned list/show inventory, preserving legacy text
- [x] feat(cli): add insert-only dotenv/op/bw import and implemented keystore export with collision preflight
- [x] feat(cli): add positional rename/rotate/delete, exact terminal consent and tracked recovery doctor
- [x] feat(run): add anchored private `{{KEY}}` templates, `SECRET_TEMPLATE_FILE` and process-group cleanup
- [x] feat(cli): add names-only completion, opt-in bounded audit and explicit MCP allowlisting
- [x] test(feature): add JSON goldens, byte ownership, fault injection, no-value transport and template guard assertions
- [x] test(integration): wire hosted Unix PTY coverage, isolated provider operator tests with argv sampling and bounded Ubuntu feature fuzzing

Gate: human-only operator path; import/export mocks and implemented real backends; normal/error/catchable-signal rendered-file cleanup; typed JSON goldens; fuzz/race and prior matrix green. SIGKILL, crashes or power loss can leave protected plaintext; no secure-erasure claim. Audit remains opt-in and MCP disabled until configured. Metadata may include paths and provider account IDs, never values, hashes or lengths.

The synthetic operator PTY driver drains output through helper exit, including after its success marker, to avoid Darwin controlling-terminal exit-drain deadlocks. Nonblocking input and exit waits share an overall deadline, with forced trailing-output and stalled-input/exit regressions. Native macOS confirmation remains a hosted gate.

Gate evidence: all eight hosted jobs green on `d84ecc4` in [run 39264874201](https://github.com/avhn/secret/actions/runs/39264874201): lint, Ubuntu/macOS shell suites with macOS Bash 3.2, isolated libsecret and Keychain including `TestOperatorLibsecretIntegration` and `TestOperatorKeychainIntegration`, Ubuntu/macOS PTY operator tests, bounded feature fuzzing, and Go on Ubuntu, macOS and Windows with race tests. Windows Go test and race steps run with `-count=1` because cached runs replay millions of logged fixture stats. The Bash CLI, installed hooks, manifests and M2 policy are unchanged; this is not an installed-protection claim.

## M4: Releasable Linux/macOS core

Status: done (2026-10-24, [v0.2.3](https://github.com/avhn/secret/releases/tag/v0.2.3) published with owner go-ahead for tag, draft and publication; plan docs/design/m4-plan.md). Estimate: 4-6 days. Goal: prepare reproducible, attested Linux/macOS releases without changing installed defaults.

- [x] docs(release): freeze assets, toolchain, checksum and cache contracts (d00072e; current identity v0.2.3)
- [x] build(release): add deterministic artifacts and final-tag attestation workflow (cbf8bc6)
- [x] fix(release): restore annotated runner tags after checkout and upload portable draft bundle names (merged in #14, CI green)
- [x] fix(release): use compatible exact-SAN verification and add read-only real-provenance
  rehearsal for v0.2.3 (merged in #21, CI green)
- [x] feat(plugin): add symlink-safe opt-in verified launchers and bootstrap denial (c66f127)
- [x] test(plugin): add native install, offline, corruption, timeout and concurrency matrix (0bdf573)
- [x] test(host): build deferred real-host harness and offline synthetic classification (84bc6cc)
- [x] fix(plugin): isolate failed denial writes and correct test cache cleanup, Darwin link limits and cwd aliases (27de241, 306618e)
- [x] docs(install): document pins, host limits, release sequence and failure modes; update doctor (d00072e)

Gate: two green integrated candidates, source commit S, checksum-only commit C and immutable final tag at C; byte-reproducible final-tag assets with repository/workflow/commit/ref/subject attestations; hosted native Linux/macOS install matrix plus retained corpus, provider and race CI. The model-using host harness is built but inactive, not a required M4 check. At the M4 gate, the CLI, Claude and Codex hooks and all four manifest versions retained the Bash installation state; the later CLI-only extraction below supersedes CLI naming only. No Windows release or host protection claim. Tag, draft, publication and promotion each need explicit owner go-ahead.

Release evidence for v0.2.3 (source S `7141a13`, checksum commit C `7998002`, full C
`79980020b3ffaea14833684592ffa2c97d78aae0`, signed annotated tag `v0.2.3` peeling to C):

- Candidate 1 on S, first attempts: [ci 40087498442](https://github.com/avhn/secret/actions/runs/40087498442),
  [release 40087548293](https://github.com/avhn/secret/actions/runs/40087548293),
  [plugin install 40087550529](https://github.com/avhn/secret/actions/runs/40087550529).
- Candidate 2 on S, first attempts: ci 40087498442 attempt 2,
  [release 40097441381](https://github.com/avhn/secret/actions/runs/40097441381),
  [plugin install 40097443246](https://github.com/avhn/secret/actions/runs/40097443246).
- A local Go 1.26.10 build at S and the rebuild at C were byte-identical to the hosted
  build-a, build-b and repro manifests; `verify-release.sh --check-source S C` passed.
- [Tag workflow 40107685062](https://github.com/avhn/secret/actions/runs/40107685062):
  both builds, repro, attest, verify and owner-approved `release-publish` passed on the
  first attempt; the draft had all 10 assets and re-verified bundles. Local download
  verified all five subjects online and offline (bundles renamed to `sha256:DIGEST.jsonl`).
- Published 2026-10-24. [Published-asset plugin install 40130118807](https://github.com/avhn/secret/actions/runs/40130118807)
  passed on native Linux x86_64 and aarch64 and macOS arm64 and x86_64.
- At M4 publication the CLI, hooks and manifest versions retained the Bash
  installation. The later owner-approved CLI-only extraction below supersedes
  CLI staging only; hook activation still requires M4.1 evidence.

Earlier candidate evidence (source 306618e): ci 39405526391, release 39405526406, plugin
install 39405526490, all green.

`v0.2.0` was tagged at `29216e7`, but its [tag workflow (run
39696575366)](https://github.com/avhn/secret/actions/runs/39696575366) failed before any
release assets, attestation or draft: checkout replaced the annotated tag with a
lightweight local ref. It is a dead, protected tag that must never be reused, moved or
deleted.

`v0.2.1` was tagged at `229ee0e` (full C
`229ee0ef5a229920f2bbe52f01adce1f7e0ae17c`), but its [tag workflow (run
39790612288)](https://github.com/avhn/secret/actions/runs/39790612288) failed in
`release-verify` after successful builds, byte reproduction and attestation:
gh rejects `--signer-workflow` together with `--cert-identity`. The installer
had the same conflict. This is another dead, protected tag, never to be reused,
moved or deleted. The owner-approved replacement identity was **0.2.2**.

`v0.2.2` was tagged at C `68b2cf8` (full C
`68b2cf8c5e9196f4d79afc032ea95b535751971d`, source S `3001f3c`). Its
[tag workflow (run 39876942544)](https://github.com/avhn/secret/actions/runs/39876942544)
passed every job through `release-verify`, but the owner retired the identity
before approving `release-publish`: a staged Go hook gap involving expansion
operands in arithmetic contexts, fixed by a later PR, led the owner not to
publish it. No draft or release exists. The tag ruleset keeps this dead tag;
never reuse, move or delete it. The owner-approved new release identity is
**0.2.3**, with a new candidate/source/checksum cycle.

## CLI-only extraction from M4.1 (published v0.4.0)

This change shipped in published v0.4.0, after v0.3.4. Current identities and
installer snippets now pin 0.4.1 together for the test-fixture patch.
No published tag or asset may be replaced. Published v0.3.4 installers retain
the staging name. Main's launcher intentionally exits 70 without release-C metadata; use standalone installation or explicit
`compat/secret`. Checkout-launcher instructions target v0.4.0-or-later release C.

Owner-approved narrow policy change: `bin/secret` is the verified Go launcher;
`compat/secret` preserves the last Bash blob and executable mode. Standalone
installers publish `secret` / `secret.exe`; MCPB uses `server/secret[.exe]`.
Release asset grammar and Registry identity stayed unchanged; version pins
advanced together to 0.4.0 in that coordinated release bump. The `cli-only` plugin
contract checks Go CLI plus Bash hooks, not deferred M4.1 activation. Standalone overwrite is intentionally
reclassified: a verified atomic install replaces a safe regular final-name CLI;
failed verification preserves it. No automatic Bash fallback is permitted.

Compatibility gates retain exact inventories, explicit absolute Bash selection,
forced stock Bash 3.2 and a deliberately broken final launcher. Native hosted
installer, packaging, provider and compatibility CI is still required. Every
release, tag, publication and external metadata action needs separate owner approval.

## M4.1: Host evidence and Claude cutover

Status: waiting sponsorship (paid model usage for the real-host harness, plus owner-provisioned protected environment and keys). Goal: prove real host failure behavior before changing the installed hooks.

- [ ] test(host): enable sponsored protected host sessions and record Linux/macOS Claude failure evidence
- [ ] test(codex): record pinned host failure and trust behavior while retaining the Bash guard
- [ ] chore(plugin): bump all four plugin/marketplace manifests to 0.2.3 and add Claude onFailure block
- [ ] feat(hook): switch hooks/hooks.json to guard-go after host evidence
- [x] feat(cli): CLI-only extraction published in v0.4.0 above, no hook activation
- [ ] fix(hook): adopt host-tested neutral output and output-failure contract in internal/hook
- [ ] test(compat): CLI-only compatibility gate implemented above (pending hosted CI); retain it through hook activation

Gate: sponsored `host-hooks.yml` sessions prove Claude Code 2.1.295+ blocks missing/failed launchers, exec errors, post-exec crashes, malformed/schema-invalid output and timeouts on both synchronous groups. Healthy controls must execute the identical tool requests. Configure `vars.SECRET_HOST_TESTS == 'enabled'` and protected secrets only with owner approval; missing authentication or model evidence is incomplete. Enable `tests/test-plugin.py --stage m4.1` only here. Repeat applicable candidate/release gates for the changed source identity before owner-approved promotion; never mutate the M4 tag. Codex stays on Bash.

## M5a: Windows CLI and Credential Manager

Status: done (2026-10-26, PR #29; all eleven ci.yml jobs green, including both
native Windows lanes, in run
[40246119003](https://github.com/avhn/secret/actions/runs/40246119003) at code head
`cf44103`; later commits are documentation only) (owner-approved 2026-10-25;
[binding plan](docs/design/m5a-plan.md)). Estimate: 5-8 days. Goal: native Windows
CLI and names-only CredMan integration. See [Windows support and limits](docs/windows.md).

The four-failure native follow-up adds descendant-handle waits to successful
Job shutdown, retaining identities before early Kill calls as well as Close.
The incompatible-Job fixture exhausts an enclosing active-process allowance;
UI-restricted launches either fail before execution or must demonstrate exact
Job membership, kill-on-close and no breakaway across two generations. ConPTY
witnesses normalize VT/line-wrap rendering and check hidden-input echo after
final output drain. The development-only CMD shim returns blocking status 2 for a missing sibling
regardless of ECHO's errorlevel behavior, and preserves the binary's own status.
Native runtime confirmation is still required; no milestone completion is claimed.
Template cleanup ordering: the native Close defer runs before the outer template
defer, so a successful run removes the payload only after confirmed containment.
After an unconfirmed Close the run already fails with a fixed diagnostic, and the
payload is still removed because retaining plaintext would persist values; a
failed removal reports the existing cleanup error. Follow-up
`TestWindowsTemplateCloseFailureCleanup` injects a failed native Close and requires
the fixed diagnostic and payload removal after Close (windows-latest only).

Native CLI/feature follow-up corrects pre-M5a refusal expectations, private
fixtures, audit retention and lifecycle consent assertions. ConPTY fixtures
suppress redirected standard-handle copies and do not require trailing blank
screen cells to appear literally in VT output. Native cancellation owns its
console input and explicitly enables CTRL_C processing; descendant checks retain
live process handles, not socket EOF or reopened post-exit PIDs. Fixed fixture
failure stages expose startup versus prompt/wait failures without transcripts.
Cross-checks are not native runtime evidence; the hosted gate remains pending.

The 4c7fbbf native hook follow-up retains both legacy physical traversal and native
alias proofs at file-tool boundaries, including Go 1.26 junction metadata. Grep
names-only directory and file-symlink exceptions no longer depend on ancestor
8.3 spellings or bypass native opaque-root denials. Git identity regressions use
the native file-write API; the development shim test disables VCS stamping after
replacing HOME. Native Windows confirmation remains required.

Step 2 storage integration is implemented locally: handle-checked owner-only
protected DACLs now cover production locks/tokens, reads, scratch, replacement
files, v1 manifests, recovery and file mutations. Native path validation and
USERPROFILE fallback are integrated. The pinned Go 1.26.10 os.Root replacement
uses anchored native rename, never delete-first or copy fallback. Data flushes
remain mandatory; Windows directory flushing is not a power-loss guarantee and
successful publication does not remain in recovery solely for that limitation.
Synthetic native tests cover permanent ACL denial versus delete-pending
contention, open-reader/failed/untorn replacement, killed writers and manual
recovery, exact ownership cleanup, loopback UNC and junction-plus-parent traversal.
UNC/share and reparse fixtures are required, not silently skipped. These tests
compile locally but still require windows-latest runtime evidence. No M5a item is
complete.

Steps 3 and 4 are implemented locally: wincred v1 manifests and recovery use
NAME.wincred-keys and NAME.wincred-keys.recovery, outside unchanged Bash *.keys
discovery. Centralized reference-to-manifest paths cover metadata and recovery
consumers. Native generic CredMan calls use only exact secret/NAME/ACCOUNT targets,
current-user local-machine persistence, bounded raw blobs and clear-before-free
ownership. Names-only show, JSON, completion, audit identities and MCP do not fetch
credentials; non-Windows credential dispatch is explicitly unsupported. Portable
injected API tests cover boundaries, wrong identities, failures and buffer cleanup.
A required-provider windows-latest lifecycle step journals random synthetic exact
targets before writes and verifies exact cleanup in-process and under always().
It has not been run locally; hosted native evidence is still required.

The initial native Windows unit-test lane exposed OS-dependent reserved-device
extension acceptance, inherited-DACL backend stub ancestors and a Unix-only
absolute path in the template parser fixture. Explicit device-base rejection and
private/native fixtures address those failures without relaxing production ACLs.
The corrected Windows Go unit lane passed natively at b8399a1; step 5 and
step 6 hosted runtime confirmation remains pending.

Step 5 is implemented locally: run, supervised unfiltered exec and importer
children use native STARTUPINFOEX with PROC_THREAD_ATTRIBUTE_JOB_LIST, restricted
stdio inheritance and a non-inheritable kill-on-close Job. No assign-after-start,
suspended fallback or breakaway is used. Windows supervision bounds runtime to
15 seconds, inherited-pipe drain to 250 ms and console-signal grace to 2 seconds;
Job shutdown is bounded before returning. Run retains two-stream literal
redaction. Explicit UTF-16 environment blocks reject lossy values, NUL and
case-colliding names, and native executable search uses child PATH/PATHEXT without
an implicit shell or implicit cwd search. Portable encoding tests and native
Job, parent-death/grandchild, console-forwarding, environment, exit and cleanup
tests are added to the existing Windows package lanes. Cross-checks are not native
runtime evidence; windows-latest confirmation is still required.

Step 5 review corrections skip every relative PATH entry for bare image names,
including empty/dot entries. Explicit relative image paths still work. Windows
run additionally matches valid UTF-8 values in UTF-16LE/BE, clearing derived byte
buffers and retaining the 4 MiB aggregate matcher bound (up to fivefold growth).
Portable classifier/encoding tests and native planted-image/UTF-16 child-output
tests cover these corrections. Other code pages remain outside coverage.

Step 6 is implemented locally, not native-certified: verified CONIN$/CONOUT$
consent and hidden key-event input restore exact console modes on catchable
cancellation and errors. Redirected operator stdin/stdout and Windows stash stdin
are rejected before storage/provider discovery. Operator reads, templates and
audit use the private native primitives; template cleanup follows bounded Job
containment. Doctor reports handle-checked ACLs and names-only recovery. The
Transaction/operator guards are lifted with native success, fresh-account,
readback, publication, cleanup-failure recovery and pending-recovery tests.
ConPTY cases run only on windows-latest, and real transaction tests extend the
existing gated exact-target CredMan lane. Cross-vet/compilation do not prove
native success; hosted results remain required. Unix behavior is unchanged.

Step 7 is implemented locally: Windows shell envelopes deny with a fixed reason
without Bash parsing, while malformed calls retain their existing denial. Native
file/patch tools use USERPROFILE fallback, strict ambiguous-path rejection,
handle-derived reparse/8.3 identities and case/volume/UNC alias metadata witnesses.
Synthetic Windows tests include public controls, protected aliases, patch moves,
required junction/symlink/loopback-UNC fixtures and native junction-parent opens.
The development-only hooks/guard-go.cmd invokes only its sibling secret.exe and
denies when it is absent. It is not referenced by installed manifests. Unix
adapter expectations and divergence inventories remain unchanged. These native
tests compile locally; windows-latest runtime confirmation remains required.

Step 7 review corrections retain protected roots across local SMB aliases using
NetShareGetInfo plus handle file-ID/volume-serial verification. Unresolved local
shares and ambiguous identity lookups deny; resolved store-directory basename
rules apply outside HOME too. Windows Git writes compare target ancestors with
cwd/workdir gitdirs by identity and include exposed share/drive roots in metadata
signature checks. Required native regressions cover loopback/computer-name/C$
shares, extended-UNC denial, subst drives, junctions, gitfiles and public controls.
Unavailable required share/subst fixtures fail explicitly rather than skipping.
Unix decisions and inventories remain unchanged; native results are still pending.

Run 40232530209 exposed invalid Win32 operands being treated as matching
credential identities, strict file-path validation of generic Bash-policy data,
and dangling symbolic HEAD over-classification. Corrections retain identity
matching for real objects/equal missing suffixes, uncertainty denial for real
metadata failures, and strict native file/patch validation. Portable injected
identity tests cover invalid names and shared ancestors. The PowerShell harness
also retains RUNNER_TEMP as cwd until the disposable work directory exists.
Run 40236374785 still exposed twelve policy public-control failures because
native file semantics remained in shared Bash helpers. Restore all Bash-reachable
path/search behavior to the passing b8399a1 policy: component-wise physical
traversal, case-folded configured-path comparison and legacy Git write checks.
Native validation, metadata identity, home discovery and Git-directory discovery
stay behind file/patch entry points and explicit native Grep scan mode. Native
junction-parent and configured hardlink tests distinguish the two modes. Remove
the audit-cases6-9 Windows exception list and classification: the restored policy
again checks its physical credential witness without a skip. Both-host fixed
all-shell denial and all native UNC/admin-share/subst/junction/gitdir tests remain.
Native rerun evidence remains required; local Windows vet/test compilation is not
runtime evidence. No original audit expectation or inventory row changes.

Resolved follow-up: **dangling symbolic HEAD Git-signature gap** (cross-platform,
Go hook only). Signature discovery adds Git `validate_headref`: a symlink HEAD
whose text starts with `refs/` counts even when unborn, alongside the earlier
regular-file rule and Windows fail-closed unresolvable HEADs. Inventories are
unchanged; the frozen Bash guard is unchanged. See the
[named review entry](docs/design/hook-tightening.md#dangling-symbolic-head-git-signature-gap).

Step 8 is implemented locally, with native evidence pending CI. The unconditional
windows native cli and credman job builds a fresh CLI and separate test-only
ConPTY fixture, then runs tests/test-windows.ps1 with disposable space-containing
HOME/USERPROFILE, store and temp roots. Both cmd and PowerShell cover hidden
stash, names-only inventory, private stdin-verified terminal get, redirected
get-by-stdin rejection, UTF-8/UTF-16LE/BE two-stream filtering, supervised exec, consent ordering, owner-only protected
DACLs, ambiguous paths and the development shim. Required loopback UNC, junction
and subst fixtures fail rather than skip; 8.3 availability is explicit. Exact
synthetic CredMan targets are journaled and flushed before writes, with cleanup
and independent always-step absence verification. Existing native provider,
console, Job, storage and hook package gates remain intact. No native success is
inferred from Linux checks. Step 9 must link green hosted results, account for
mandatory cases and document support/limits before any completion claim.
Installed hooks/manifests and release defaults are unchanged; neither local
checks nor the development shim prove host protection.

- [x] feat(windows): implement handle-safe paths acl and job cleanup (fb3086c, 7e84197, 9018346, bea5ab5, 9e622c7)
- [x] feat(backend): add credential manager with names-only manifest and disposable-target assertions (5f9a2b6, dce01bd)
- [x] test(windows): expand real-runner and hook-shim matrix (2184176, d865201, ee39018, 9165951, d077c60, ebca7fd)

Gate: Windows runner proves ACLs, rename/lock, drive/UNC/junction paths, child lifecycle, exact fetch, no value in argv/output, and file/patch hooks. Shell calls deny when shim runs; document fail-open hosts. Publish Windows assets/Scoop only after M4-equivalent provenance gate.

## M5b: pass backend

Status: done (2026-10-25, PR #26 merged at `f64be81`; owner-approved scope; plan docs/design/m5b-plan.md). Estimate: 2-4 days. Goal: private stdin writes and reads via pass.

- [x] feat(backend): implement pass stdin writes and private reads with synthetic transport and isolated native driver
- [x] test(pass): extend provider reservation, cleanup verification, byte and recovery matrix
- [x] Native GitHub pass jobs green on Linux and macOS: CI run [40207016515](https://github.com/avhn/secret/actions/runs/40207016515) at `f64be81`, `pass (ubuntu-latest)` and `pass (macos-latest)` with every other required job green

Staged implementation uses `NAME.pass-keys`, fresh-account transactions, frozen
GPG options and validated signature policy. Same-name cross-backend export uses
centralized storage paths. See [pass support and recovery](docs/pass.md). The
pinned upstream archive digest and disposable Makefile install are checked in.
Licensing: pass 1.7.4 is GPLv2+ and is only invoked as an optional external
executable, never linked, vendored or bundled (plan Risks section). Support is
staged in the Go CLI only; the installed Bash CLI, guard and plugin manifests are
unchanged and no installed protection is claimed.

Gate: pinned provider version, manifest/readback/no-argv/missing-item tests and licensing review green; otherwise disabled.

## M5c: 1Password backend

Status: waiting sponsorship (a 1Password account for the isolated synthetic vault and CLI evidence, plus the licensing review); scaffolded, dispatch disabled. Owner-approved scope 2026-10-25; plan docs/design/m5c-plan.md. Estimate: 3-5 days. Goal: registered item reads without value exposure.

- [ ] feat(backend): add registered item reads with isolated cli and failure assertions
- [ ] test(onepassword): extend unsupported-write and redaction matrix

Synthetic scaffolding: strict v2 schema/writer, service-account-only fake-op transport, exact registration consent, names-only projections, early read-only rejection and all-record launch/redaction tests. Offline native CI includes a controlling-PTY parent assertion. The required-provider test skips unless explicitly required, then fails while evidence is unavailable.

Gate: named licensing review, sanitized whoami identity evidence from a pinned CLI v2 release (2.18.0 or later), owner-provisioned isolated synthetic-vault integration and green applicable hosted CI before activation or M5c completion. No real op was exercised. Writes/export and session auth remain out of scope. See docs/onepassword.md.

## M5d: age store

Status: done (2026-10-25, PR #28 merged at `c322ac7`; owner-approved scope;
[binding plan](docs/design/m5d-plan.md)). Estimate: 4-7 days. Goal: opt-in encrypted file storage.

- [x] build(age): reviewed exact age v1.3.2 pin, checksums, complete graph, permissive licenses and zero reachable vulnerability findings
- [x] feat(store): bounded envelopes, strict authenticated payload binding and anchored ciphertext publication
- [x] feat(backend): private explicit identities, encryption, stable-account mutation, create-only init and verified rekey
- [x] feat(cli): consent-gated init/rekey, initialized age import destinations, age export sources, authenticated selection-drift rejection and identity-free names-only interfaces
- [x] test(age): per-test keys, recipient/fault/concurrency tests, three bounded fuzz targets, Unix PTY/killed-writer recovery and unchanged inventory gates

Hosted evidence: CI run [40219133634](https://github.com/avhn/secret/actions/runs/40219133634)
at `c322ac7` (stacked on pass), all Linux/macOS/Windows Go, shell, provider and
plugin jobs green. Windows age filesystem operations stay explicitly unsupported
until M5a. The local-only Audit3 ar-48 through ar-53 failures came from a stale
`/tmp/audit2/w` directory on one development machine (they also fail on unchanged
main there) and do not reproduce on hosted runners.

Gate: dependency license/security review, no persisted plaintext, atomic recovery
and recipient/identity isolation green on applicable hosted jobs; otherwise omit.
See [age usage and limitations](docs/age.md). No Bash/default/plugin activation,
release authorization, Windows filesystem support or host fail-closed claim.

## M5e: PowerShell AST

Status: waiting sponsorship (steps 1 to 4 done on 2026-10-27; [binding plan](docs/design/m5e-plan.md)). Steps 5 and 6 need paid real-host Windows sessions and separate owner go-ahead; production PowerShell allows stay disabled until then, and Codex Windows shell calls stay denied. Estimate: 12.5 days (8-14). Goal: host-tested Windows PowerShell shell classification.

- [x] docs(hook): define powershell host and parser contract (bffb75a)
- [x] fix(hook): recognize windows powershell calls and deny unknown contracts (16ee6b4)
- [x] feat(hook): classify powershell ast with safe-source and failure assertions (5d9c8f4, 1395b87)
- [x] test(hook): gate powershell parsing against native editions (5a053d6, 9ba21e5)
- [ ] test(hook): expand real windows host dialect matrix

Parser gate passed in [run 40440119444](https://github.com/avhn/secret/actions/runs/40440119444) at
`d2ea6d8`: inbox Windows PowerShell 5.1.26100 and pinned PowerShell 7.6.7 agree with the Go
projection on 80 corpus and replay cases and 277 accepted fixed-seed generated inputs each. The
first native runs found non-nesting block comments and stream-ordered redirections; a gpt-sol
audit then tightened signature-like comments, quoted `--%` and stream merges (`685a9e5`) and
the oracle JSON and mandatory-parameter checks (`d2ea6d8`). This is syntax and binding
evidence only; host routing stays denied pending steps 5 and 6.

Gate: host/version/workdir contract, static literals/pipelines/redirects/nested blocks checked against PowerShell, dynamic syntax denied, and missing/crash/timeout blocks. Only then claim Windows shell protection; CMD remains denied.

## M6: Bash compatibility

Status: waiting sponsorship (starts after the M4.1 cutover, which needs sponsorship, and two green shipped releases). Estimate: 2-3 days. Goal: maintain explicit rollback until supported hosts can safely retire it.

- [ ] docs(compat): mark bash implementation maintenance-only
- [ ] test(compat): retain differential corpus and explicit rollback CI
- [ ] chore(compat): retire bash rollback (later owner-approved major release only)

Gate: host-by-host docs and manifests, green rollback tests; never remove the installed Codex guard while hook failures remain open. Retirement requires blocking hosts and verified offline binary installation.

## Keeping this tracker current

Tick implemented M4 items with `(pending CI)` until hosted evidence exists. For completed milestones, tick each commit item in the same PR as the change and append its commit hash, for example `- [x] type(scope): summary (abc1234)`. When a milestone gate passes, set status to `done` and record links to the passing GitHub Actions runs alongside its gate. Do not mark gates passed from local tests alone; keep [CHANGELOG.md](CHANGELOG.md) aligned with shipped behavior.
