# Set up Secret MCP

This guide connects Secret to your agent. The MCP server lets the agent list
key names in the stores you approve. It returns no values, runs locally over
stdio and is off until you register it. The steps: install, choose the stores,
register, reconnect, verify. `secret run` itself needs none of this.

## Paste to your agent

```text
Follow https://github.com/avhn/secret/blob/v0.8.0/docs/setup.md to install Secret and register its MCP server. Ask me which store references to use. Do not search for stores or read them, do not handle values, do not run commands that ask for confirmation, and do not work around a guard.
```

## For an AI agent

1. Resolve the installed executable's absolute path on this machine.
2. Ask the human which exact store references this client may see. Do not
   search for stores or infer them from the working directory.
3. Merge only the selected registration into the client's existing
   configuration, at user scope unless asked for project scope. Keep unrelated
   servers and settings; never replace a whole configuration file.
4. Do not run `stash`, `get`, `import`, `export` or any other command that
   handles values or asks for confirmation. Setup needs no value, no credential
   environment variable and no `exec` wrapper.
5. Ask the human to restart or reconnect the client, then verify the tools.
   Registering the server does not permit a hook exception.

## Install

Install or update to the latest release.

Linux/macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/avhn/secret/v0.9.0/install.sh | sh
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/avhn/secret/v0.9.0/install.ps1 | iex
```

The script prints the path of the installed executable. Use that absolute path
in every registration below. Set `SECRET_VERSION` to pin a release and
`INSTALL_DIR` to choose the directory.

The script runs before anything is verified, and `curl | sh`
cannot guarantee a complete download before the shell starts; the
function wrapper mitigates truncation only. The checksum the script verifies
detects a corrupt download. It does not detect a compromised release
publisher. For provenance, run `gh attestation verify FILE --repo avhn/secret`
on the downloaded asset. [Installation](install.md) has the requirements, the
details and a stricter route.

## Migrate an earlier installation

The names and paths in this guide apply from v0.4.0 onward. The published
v0.3.4 installer uses `secret-go` on Unix and
`%LOCALAPPDATA%\Programs\secret\secret-go.exe` on Windows.

After you update from such a release, re-register each MCP client with the
new `secret` or `secret.exe` path and the same store references. Restart the
clients and verify them. Then delete the old `secret-go` file yourself, after
you check that the path is the one that installer printed. On Windows, remove
the old `%LOCALAPPDATA%\Programs\secret` entry from your user PATH if nothing
else uses it. The installer does none of this for you.

## Choose the store scope

In every example, replace `/ABSOLUTE/INSTALL DIR/secret` with the path the
installer printed, and `file:/ABSOLUTE/STORE DIR/STORE.secret` with one exact
reference the human approved. Windows examples use
`C:\ABSOLUTE\INSTALL DIR\secret.exe` and
`file:C:\ABSOLUTE\STORE DIR\STORE.secret`; the doubled backslashes in JSON and
TOML are escaping. These placeholders are paths. Never put a value in
configuration.

The server arguments are `mcp --store STORE_REFERENCE`. A file reference needs
an absolute path: the server expands no tilde, glob or default and scans no
directory. For more stores, repeat `--store` with one reference each, up to 64.
Do not join references with commas. The Desktop bundle accepts one reference.

Keystore references (`keychain:NAME`, `libsecret:NAME`, `pass:NAME`,
`wincred:NAME`) and `age:NAME` also work. The server finds their key-name
lists in `~/.secrets`. If yours are elsewhere, set `SECRETS_DIR` in the
server's environment: `env` in Desktop, Cursor and VS Code JSON,
`[mcp_servers.secret.env]` in Codex and ChatGPT TOML, `environment` in
OpenCode, or `--env SECRETS_DIR=ABSOLUTE_MANIFEST_DIRECTORY` before `--` in
Claude Code. Each keystore works on its own platform only. The server reads an
`age:` store's key names without your identity file, so it cannot tell whether
someone altered the list.

## Clients

These entries follow each client's own documentation as of 2026-10-28
([sources](#sources)). They were not tested in the clients themselves. Use a
current client and read its startup and trust prompts.

### Claude Code

Register at user scope, with the separator before the absolute command:

```sh
claude mcp add --transport stdio --scope user secret -- "/ABSOLUTE/INSTALL DIR/secret" mcp --store "file:/ABSOLUTE/STORE DIR/STORE.secret"
```

For PowerShell, the same client command passes Windows paths as single arguments:

```powershell
claude mcp add --transport stdio --scope user secret -- 'C:\ABSOLUTE\INSTALL DIR\secret.exe' mcp --store 'file:C:\ABSOLUTE\STORE DIR\STORE.secret'
```

Open `/mcp` and select Secret's Reconnect action, or restart Claude Code. User
scope is stored in `~/.claude.json`; do not replace that file manually.

### Claude Desktop: bundle

The release asset is `secret-v0.9.0-desktop.mcpb`, for macOS (Intel and
Apple silicon) and Windows amd64. There is no bundle for Linux or Windows on
Arm. Download it from the v0.9.0 release and
[verify it](install.md#verify-the-complete-release-including-desktop-mcpb)
first. The MCP Registry name is `io.github.avhn/secret`.

In Settings > Extensions > Advanced settings > Extension Developer, choose
Install Extension and select the bundle. Enter exactly one approved reference
in the `store_reference` field, never a value. The field has no default. Quit
and restart Desktop after any change. Do not also add a manual registration
under the same name.

The bundle passes the MCPB validator and its executables are tested on their
platforms, but installation inside Claude Desktop itself is untested. If it
fails, use the manual entry below.

### Claude Desktop: manual JSON

Use Settings > Developer > Edit Config. Merge the secret entry into
`~/Library/Application Support/Claude/claude_desktop_config.json` on macOS, or
`%APPDATA%\Claude\claude_desktop_config.json` on Windows:

```json
{
  "mcpServers": {
    "secret": {
      "command": "/ABSOLUTE/INSTALL DIR/secret",
      "args": ["mcp", "--store", "file:/ABSOLUTE/STORE DIR/STORE.secret"]
    }
  }
}
```

For Windows, the equivalent entry is:

```json
{
  "mcpServers": {
    "secret": {
      "command": "C:\\ABSOLUTE\\INSTALL DIR\\secret.exe",
      "args": ["mcp", "--store", "file:C:\\ABSOLUTE\\STORE DIR\\STORE.secret"]
    }
  }
}
```

Fully quit Desktop, including its background/tray process, and restart it.

### Codex CLI and desktop configuration

Merge this table into `~/.codex/config.toml` (or `CODEX_HOME/config.toml` when
explicitly relocated). Do not create a duplicate table or replace other settings:

```toml
[mcp_servers.secret]
command = "/ABSOLUTE/INSTALL DIR/secret"
args = ["mcp", "--store", "file:/ABSOLUTE/STORE DIR/STORE.secret"]
```

Alternatively, register the same server with the CLI:

```sh
codex mcp add secret -- "/ABSOLUTE/INSTALL DIR/secret" mcp --store "file:/ABSOLUTE/STORE DIR/STORE.secret"
```

Windows TOML uses escaped backslashes:

```toml
[mcp_servers.secret]
command = "C:\\ABSOLUTE\\INSTALL DIR\\secret.exe"
args = ["mcp", "--store", "file:C:\\ABSOLUTE\\STORE DIR\\STORE.secret"]
```

Restart the Codex session or desktop app after saving, and check its MCP
server list before you use the tools. Registering the server does not trust the
[Codex hook](#guard-hook-and-skill).

### ChatGPT desktop

The ChatGPT desktop app runs local stdio servers and shares its MCP
configuration with Codex. Use the Codex TOML entry above, or Settings > MCP
servers > Add server: choose STDIO and enter the same absolute command and the
three arguments separately. Save and restart the app. This setup is untested
with Secret.

ChatGPT in a browser and remote connectors cannot start local commands. Secret
has no HTTP server, tunnel or remote bridge, so use a local client.

### OpenCode

Merge into the global `~/.config/opencode/opencode.json` (or the existing
`opencode.jsonc`). Its local server command is one array, not a shell string:

```json
{
  "mcp": {
    "secret": {
      "type": "local",
      "command": ["/ABSOLUTE/INSTALL DIR/secret", "mcp", "--store", "file:/ABSOLUTE/STORE DIR/STORE.secret"],
      "enabled": true
    }
  }
}
```

Restart the OpenCode session after editing and inspect its MCP connection status.

### Cursor

Merge into the user-wide `~/.cursor/mcp.json`, not a project file unless asked:

```json
{
  "mcpServers": {
    "secret": {
      "command": "/ABSOLUTE/INSTALL DIR/secret",
      "args": ["mcp", "--store", "file:/ABSOLUTE/STORE DIR/STORE.secret"]
    }
  }
}
```

Restart Cursor after editing and enable/review the server in its MCP settings.

### VS Code

Run MCP: Open User Configuration in the Command Palette and merge into that
profile's `mcp.json`. The entry below is for that user file; `settings.json`
and a workspace `.vscode/mcp.json` use other layouts:

```json
{
  "servers": {
    "secret": {
      "type": "stdio",
      "command": "/ABSOLUTE/INSTALL DIR/secret",
      "args": ["mcp", "--store", "file:/ABSOLUTE/STORE DIR/STORE.secret"]
    }
  }
}
```

Review the server trust prompt, and use MCP: List Servers to restart Secret
after changes.

## Verify

Run `version` with the executable's absolute path. The release prints
`secret 0.9.0 (go)`.

After you reconnect, the client shows four tools: `list`, `show`, `diff` and
`health`. Call `health` first, then `list`. `list` names approved stores it
cannot read under `unavailable`; run `secret doctor REFERENCE` in your terminal
for those.

What the server exposes:

- No tool returns a value, a value hash or a value length, and none changes a
  store. There are no resources, prompts or network listeners.
- Key names, labels, backend kinds, store references and paths, and keystore
  account IDs reach the client, its model and its logs.
- `health` reports configuration and the store count. It does not show that a
  keystore is unlocked, that a value is valid or that a guard hook is active.

## Guard hook and skill

The plugin adds the guard, which denies known secret-reading tool calls, and
the skill, which teaches the agent the `secret run` workflow. It is separate
from the MCP server and does not install the CLI. The guard is a Bash script
and needs `jq` and `perl` on the hook's PATH.

Claude Code:

```
/plugin marketplace add avhn/secret
/plugin install secret@secret
```

Codex CLI:

```
codex plugin marketplace add avhn/secret
codex plugin add secret@secret
```

In Codex, open `/hooks` and trust the Secret hook. Codex lists an untrusted
hook but does not run it, and asks again when the hook changes. Review plugin
updates before you accept them.

If your Codex has no plugin marketplace, clone the repository to
`~/.local/share/secret` and install the hook and skill by hand:

```
mkdir -p ~/.codex ~/.codex/skills
jq --arg command "$HOME/.local/share/secret/hooks/guard-secrets" \
  '.hooks.PreToolUse[].hooks[].command = $command' \
  ~/.local/share/secret/codex/hooks.json >~/.codex/hooks.json
ln -s ~/.local/share/secret/skills/secrets ~/.codex/skills/secrets
```

If `~/.codex/hooks.json` already exists, merge the `PreToolUse` groups into it
by hand. Then trust the hook in `/hooks`.

The guard allows plain `rg` only when ripgrep's configuration excludes store
files. Save the [example configuration](../examples/ripgreprc) as
`~/.config/ripgrep/config`, or merge its globs into your own, and add this to
your shell profile:

```
export RIPGREP_CONFIG_PATH="$HOME/.config/ripgrep/config"
```

The guard prevents accidents. It does not see tools outside its hooks, and a
host may let a tool call through when the hook itself fails to run. See
[SECURITY.md](../SECURITY.md#what-it-does-not-protect).

## Tab completion

The installers do not edit shell profiles. To complete commands, options,
store names and key names with Tab, add the line for your shell to its startup
file and open a new terminal. `secret` must be on PATH.

| Shell | Startup file | Line |
| --- | --- | --- |
| Bash 3.2 or newer | `~/.bashrc`, or `~/.bash_profile` on macOS | `eval "$(secret completion bash)"` |
| zsh | `~/.zshrc`, after `compinit` | `eval "$(secret completion zsh)"` |
| fish 3.0 or newer | `~/.config/fish/config.fish` | <code>secret completion fish &#124; source</code> |
| PowerShell 5.1 or 7 | the file named by `$PROFILE` | <code>secret completion powershell &#124; Out-String &#124; Invoke-Expression</code> |

If zsh says to load the completion after compinit, put
`autoload -Uz compinit && compinit` above the line. Completion reads names only;
see [usage](usage.md#tab-completion).

## Configured value-consuming launchers

Some MCP servers need a credential in their environment. `secret exec` can
start such a server, so the client's configuration holds a key name and no
value. This is not the names-only server above, and you set it up yourself: do
not let an agent add it as a way to reach values. It works on Linux and
macOS. Windows long-lived exec shipped in v0.3.4 and differs in one point,
listed under the limits.

Replace the command with the installer's printed absolute executable path and
the store with a human-approved absolute file path. `exec -f` takes a plain
path here, without the `file:` prefix. Keep unrelated servers and settings.

```json
{
  "mcpServers": {
    "openproject-launcher": {
      "command": "/ABSOLUTE/INSTALL DIR/secret",
      "args": ["exec", "-f", "/ABSOLUTE/STORE DIR/STORE.secret", "--key", "OPENPROJECT_API_TOKEN", "--optional-key", "X", "--", "uvx", "openproject-ce-mcp@0.4.1"]
    }
  }
}
```

On Windows, escape the backslashes and keep each argument separate:

```json
{
  "mcpServers": {
    "openproject-launcher": {
      "command": "C:\\ABSOLUTE\\INSTALL DIR\\secret.exe",
      "args": ["exec", "-f", "C:\\ABSOLUTE\\STORE DIR\\STORE.secret", "--key", "OPENPROJECT_API_TOKEN", "--optional-key", "X", "--", "uvx", "openproject-ce-mcp@0.4.1"]
    }
  }
}
```

Limits:

- `exec` output is unfiltered. The launched server receives the selected
  values and can print or send them anywhere.
- The server owns its shutdown. When the client closes stdin, the server must
  exit. A server ignoring EOF or blocked on output keeps running until the
  client terminates it. On Linux and macOS `secret` replaces itself with the
  server, so the client terminates the server directly. On Windows `secret.exe`
  stays as the parent, and killing only a process between the client and
  `secret` may leave it running. See
  [Windows launchers](windows.md#long-lived-configured-exec-launchers).
- The example was tested with simulated clients. Startup, reconnect and
  shutdown in Claude Code, Codex or OpenCode have no real-host evidence yet.
- Adding a launcher does not let your agent run `secret exec`. The guard still
  denies it.

## Update, rollback and remove

To update, stop the client or its Secret server, run the install one-liner
again, then reconnect and verify. Keep the same store references. To pin or
roll back, set `SECRET_VERSION`; with a separate `INSTALL_DIR` you can try
another release before you change a registration. Details are in
[installation](install.md#update-roll-back-and-remove).

Updating the CLI does not update the guard plugin; update that in your client.
The Bash CLI in `compat/secret` has no MCP server.

To remove, stop the server and delete its registration (or uninstall the
Desktop extension). Keep other servers and settings. Then delete the executable
if no other client uses it. Your stores, key-name lists, recovery records and
age key files stay; never let an agent delete them.

## Sources

- [Claude Code MCP](https://code.claude.com/docs/en/mcp)
- [Claude Desktop local servers](https://modelcontextprotocol.io/quickstart/user)
- [Claude Desktop extensions](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop)
- [OpenAI local MCP, ChatGPT desktop and Codex](https://learn.chatgpt.com/docs/extend/mcp)
- [OpenCode MCP](https://opencode.ai/docs/mcp-servers/) and [global configuration](https://opencode.ai/docs/config/)
- [Cursor MCP](https://cursor.com/docs/mcp)
- [VS Code MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)
