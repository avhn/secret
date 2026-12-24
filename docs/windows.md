# Windows

`secret.exe` runs natively on Windows amd64 and arm64, and every release is
installed and tested on both. This page lists what differs from Linux and
macOS. Everything else in [usage](usage.md) and [setup](setup.md) applies.

No guard protection is claimed on Windows. See [hooks](#hooks).

## Install

Use the [PowerShell one-liner](setup.md#install) to install or update to the
latest release. It needs PowerShell 5.1 or 7 and `curl.exe`, and no GitHub
account.

- The default destination is `$HOME\.local\bin\secret.exe`. The installer adds
  that directory to your user PATH once; open a new terminal afterwards.
- With `irm | iex`, set `SECRET_VERSION` and `INSTALL_DIR` in the same
  PowerShell process to pin a release or a directory. When you run the script
  as a file, `--version` and `--dir` work too.
- Stop MCP clients first. A running `secret.exe` blocks the replacement, and
  the old file then stays.
- The installer refuses a destination with unsafe ACLs, reparse points or
  aliases. It does not repair permissions and changes no execution policy.
- The checksum it verifies detects a corrupt download. It does not detect a
  compromised release publisher. To check provenance, run
  `gh attestation verify FILE --repo avhn/secret` on the downloaded asset.

[Installation](install.md) explains pins, trust and removal. The verified
checkout route and the Bash CLI there are for Linux and macOS; the Bash CLI
runs on Windows only under Git Bash.

For MCP, write file references with an absolute Windows path, for example
`file:C:\ABSOLUTE\STORE DIR\STORE.secret`. The Claude Desktop bundle contains
a Windows amd64 executable only.

## Stores

| Store | On Windows |
| --- | --- |
| File stores | Supported. |
| `wincred:NAME` | Windows Credential Manager, Windows only. |
| `keychain:`, `libsecret:` | Other platforms only. |
| `age:`, `pass:` | Not supported. `secret` rejects them before it opens a file or starts a program. |

### Credential Manager

`wincred:NAME` stores each value as a generic credential named
`secret/NAME/ACCOUNT`, for the current user on this machine. The credentials do
not roam. A value can be at most 2560 bytes.

The list of keys is `SECRETS_DIR\NAME.wincred-keys`. It holds names, labels and
account IDs, never values. `list`, `show` and `doctor` read only that list.
`secret` looks up exactly the credentials in the list and never enumerates
Credential Manager.

`run` loads every value in the list before it starts the child, including
keys you did not select, and stops if one lookup fails. Writing a credential
and updating the list are two steps. If the second fails, `secret doctor`
reports a recovery entry in `NAME.wincred-keys.recovery`. Check it by hand
before you delete anything in Credential Manager.

### File permissions

Windows has no Unix mode bits, so `secret` checks owners and ACLs:

- A store file must be owned by you, with a protected ACL that grants access
  to you alone.
- The store's directory must be owned by you, must not be a reparse point, and
  may grant access only to you, SYSTEM and Administrators. Any other entry,
  including a read-only grant to Users, Everyone or Authenticated Users, makes
  `secret` refuse the store. So do deny entries.
- Templates, audit logs, locks and recovery files are stricter: their
  directories must grant access to you alone.
- `secret` never repairs an ACL, and it rejects filesystems without ACLs.
- `doctor` reports `private` for files and directories only you can reach,
  `trusted_parent` for a store directory accepted under the second rule, and
  `insecure` for anything else.

These ACLs do not protect a store from administrators or from other programs
running as you.

A successful write is flushed to disk, but Windows gives no guarantee that it
survives a power loss. A writer that is killed leaves a `.write-lock` file.
Check that the writer is gone and delete the lock yourself; `secret` never
removes another process's lock.

## Terminal input

`stash`, and every command that asks for confirmation, reads from the Windows
console. `secret` rejects redirected input for these commands before it opens
a store. `get` prints only to a console.

## Running commands

`run` and `exec` start the child directly, without a shell. They find the
program through the child's `PATH` and `PATHEXT` and never search the current
directory implicitly. The child and its descendants run in a Windows Job that
ends with `secret`. If the Job cannot be set up, the child does not start.

- **`run` stops the child after 15 seconds.** Use it for short commands. For a
  longer one in your own terminal, use `exec`, which has no time limit and no
  redaction.
- `run` redacts a value as UTF-8, UTF-16LE and UTF-16BE text. Output in
  another code page is not redacted.
- A `.cmd` or `.bat` file cannot be started directly (status 126). Start it
  with `cmd /c`. If Windows denies access the status is 1, because a restricted
  parent process looks the same.
- A value that cannot be represented in a Windows environment variable, or
  that contains NUL, stops the command before the child starts. So do two key
  names that differ only by case.

## Long-lived configured exec launchers

<a id="long-lived-configured-exec-launchers-unreleased"></a>

`exec` can start an MCP server that needs a credential; see the
[launcher example](setup.md#configured-value-consuming-launchers). The server
uses the client's stdin, stdout and stderr directly. `secret` waits for it
without a time limit and returns its exit status.

- Output is not redacted and can expose values.
- Shutdown belongs to the server. When the client closes stdin, the server
  must exit; `secret` then ends whatever the server left running. `secret`
  does not watch the client. A server that ignores the closed stdin runs until
  the client ends the `secret` process.
- If only a process between the client and `secret` is killed, `secret` and
  the server can keep running.
- When `secret` itself is killed, Windows ends the Job and with it the server.
  The server gets no chance to clean up.
- On Ctrl+C or Ctrl+Break, `secret` forwards the signal, waits two seconds and
  then ends the Job. A client that starts `secret` without a console may be
  unable to deliver these signals at all.
- This was tested with simulated clients. Startup, reconnect and shutdown in
  Claude Code, Codex and OpenCode are untested.

## Native clipboard

`secret clip FILE KEY [SECONDS]` works as on other platforms: 45 seconds by
default, and 0 clears at once. It uses the Windows clipboard directly, without
PowerShell or another program.

- The value must be valid UTF-8 without NUL. Otherwise `clip` fails and leaves
  the clipboard unchanged.
- The clipboard is cleared only if it still holds the copied text.
- `clip` asks Windows to keep the value out of clipboard history and cloud
  sync, and fails if it cannot make the request. Windows features that honor
  the [request][formats] skip the value. Third-party clipboard managers,
  remote desktop redirection and other programs in your session can still
  read it.
- A small helper process clears the clipboard later. It can be stopped early
  by logout, shutdown or a busy clipboard, and then the value stays.
- Run `clip` from your own terminal. Inside `secret run`, `secret exec` or
  another program's Job, the helper ends with that Job and may never clear the
  clipboard.

[formats]: https://learn.microsoft.com/windows/win32/dataxchg/clipboard-formats

## Hooks

The Claude Code and Codex plugins ship the Bash guard, which is not a native
Windows program. Do not rely on a guard on Windows:

- No test shows that Claude Code or Codex on Windows block a tool call when
  the hook fails or cannot start.
- The Go hook (`secret hook`), which no plugin uses, denies every shell call
  on Windows, because it does not parse PowerShell or CMD. Its file checks
  resolve UNC and administrative shares, `subst` drives, junctions and 8.3
  short names where the volume provides them. Short names were tested with
  simulated volumes only. These are checks at decision time and cannot stop a
  later change to the filesystem.
- `hooks/guard-go.cmd` is a development shim. Nothing installs it.
