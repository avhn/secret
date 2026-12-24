# Roadmap

What is planned, in order, and what is waiting on something. Shipped work is in
the [changelog](CHANGELOG.md). Evidence for earlier milestones is in the
[milestone log](docs/design/milestones.md).

## Toward 1.0

**0.7.0: correct and self-explanatory.** MCP requests that carry `_meta` work.
Errors name the store and the option they are about. Every command has its own
help. The README, site, release notes and CI are rewritten or cut down.

**0.8.0: faster guard, better agent tools.** Fewer processes per decision in the
Bash guard with identical decisions on every recorded case. MCP tool
descriptions and structured results an agent can act on. Shell completion
scripts. Bounded store reads.

**0.9.0: first run and polish.** `doctor` output for people. A first run that
says what to do next. Distinct exit codes for launch failures. Options accepted
after the store name. Complete doc comments. Shorter install, Windows and
security docs.

**1.0.0: compatibility promise.** Commands, exit codes, JSON and MCP schemas and
store formats are written down as a contract and tested against stores and
clients from 0.6.3 onward. No new features.

## Waiting

- **Go hooks for Claude Code and Codex.** The compiled hook is built, tested and
  much faster than the Bash guard, but it stays inactive. Turning it on needs
  evidence from real host sessions about how each host behaves when a hook
  crashes, times out or cannot start, plus the owner's approval. Those sessions
  cost model usage. See [host evidence](docs/design/host-failure-evidence.md).
- **Live 1Password reads.** The code exists and dispatch is off. It needs an
  account for an isolated test vault. Importing from `op` works today.
- **PowerShell tool calls.** The parser is done. Allowing any PowerShell command
  needs the same kind of host evidence on Windows.
- **Retiring the Bash CLI rollback** at `compat/secret`, after the Go hooks ship.
