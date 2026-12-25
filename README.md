<h1 align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="resources/logo-mark-dark.svg"><img src="resources/logo-mark.svg" width="88" height="88" alt=""></picture><br>Secret</h1>

<p align="center">
  Let coding agents use your credentials without reading them.
</p>

<p align="center">
  <a href="https://github.com/avhn/secret/releases"><img alt="Release" src="https://img.shields.io/github/v/release/avhn/secret?color=5B3DF5"></a>
  <a href="https://github.com/avhn/secret/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/avhn/secret/ci.yml?branch=main&label=ci"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/avhn/secret?color=5B3DF5"></a>
  <a href="docs/install.md"><img alt="Platforms: Linux, macOS, Windows" src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-5B3DF5"></a>
</p>

Secret is a CLI that runs a command with credentials you select by key name.
The value goes into that command's environment, and `secret` replaces it with
`<redacted>` wherever the command prints it. Your agent works with key names,
so it has no reason to open the file that holds the values.

```console
$ secret show ~/.secrets.env
/home/you/.secrets.env
  API_TOKEN=<40 bytes>
$ secret run -f ~/.secrets.env --key API_TOKEN -- ./deploy.sh
deploying with token <redacted> ... ok
```

The last line stands for your script's output. Redaction is literal: see [limits](#limits).

## Install

Install or update the Secret CLI with the same command.

Linux/macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/avhn/secret/v0.9.0/install.sh | sh
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/avhn/secret/v0.9.0/install.ps1 | iex
```

No GitHub account or gh is needed. The script prints the path of the installed
executable. See [pins, paths and verification](docs/install.md).

## Use it

Stash a value once, in your own terminal. The prompt is hidden, so the value
stays out of your shell history and out of the chat:

```sh
secret stash ~/.secrets.env API_TOKEN
```

Then tell your agent which key to use and where it is: "Deploy with API_TOKEN
from ~/.secrets.env, through secret run." The agent runs:

```sh
secret run -f ~/.secrets.env --key API_TOKEN -- ./deploy.sh
```

Only the keys named with `--key` reach the child. [Usage](docs/usage.md)
covers labeled environments, several stores, private templates and the clipboard.

## Connect your agent

`secret run` needs no integration. These parts are optional.

**MCP server.** The agent can list key names in the stores you approve. The
server returns no values, value hashes or lengths. Register it with the
executable's absolute path and an exact store reference:

```sh
claude mcp add --transport stdio --scope user secret -- "/ABSOLUTE/INSTALL DIR/secret" mcp --store "file:/ABSOLUTE/STORE DIR/STORE.secret"
```

For the store above the reference is `file:/home/you/.secrets.env`. It needs `file:`
and the full path; `~` does not work there.

[Setup](docs/setup.md#clients) has the entries for Claude Desktop, Codex,
ChatGPT desktop, OpenCode, Cursor and VS Code.

**Guard hook and skill.** The plugin denies known secret-reading tool calls,
such as `cat` on a store file or an environment dump, and adds a skill file
that tells the agent how to use `secret run`. The first pair is for Claude Code, the
second for Codex, where you also trust the hook in `/hooks`:

```text
/plugin marketplace add avhn/secret
/plugin install secret@secret

codex plugin marketplace add avhn/secret
codex plugin add secret@secret
```

**Other MCP servers.** `secret exec` starts a server that needs a credential,
so the client's configuration holds a key name instead of the value. Its output
is not redacted. See [configured launchers](docs/setup.md#configured-value-consuming-launchers).

```sh
"/ABSOLUTE/INSTALL DIR/secret" exec -f "/ABSOLUTE/STORE DIR/.secrets.env" --key OPENPROJECT_API_TOKEN -- uvx openproject-ce-mcp@0.4.1
```

## Where values can live

The default stores are `KEY=VALUE` files with private permissions:
`~/.secrets.env` and `~/.secrets/*.secret`. Other backends are chosen by
reference and take the same commands.

| Reference | Backend | Platforms |
| --- | --- | --- |
| path, `NAME`, `file:PATH` | Plaintext file, the default | Linux, macOS, Windows |
| `keychain:NAME` | macOS Keychain | macOS |
| `libsecret:NAME` | Secret Service through `secret-tool` | Linux |
| `wincred:NAME` | [Windows Credential Manager](docs/windows.md) | Windows |
| `pass:NAME` | [pass](docs/pass.md) with your GnuPG setup | Linux, macOS |
| `age:NAME` | [age-encrypted file](docs/age.md) | Linux, macOS |

## Commands

| Command | Who runs it | What it does |
| --- | --- | --- |
| `list`, `show` | agent or you | Store paths, and key names with masked lengths. |
| `run` | agent or you | Runs a command with selected keys and redacts its output. |
| `clip` | agent, when you ask | Copies a value to the clipboard and clears it after 45 seconds. |
| `stash` | you | Stores a value from a hidden prompt. |
| `get`, `exec` | you | Prints one value to a terminal. Runs a command without redaction. |
| `import`, `export` | you | Copies records from dotenv, 1Password (`op`), Bitwarden (`bw`) or another store. |
| `rotate`, `rename`, `delete` | you | Changes one record after a confirmation at your terminal. |
| `age-init`, `age-rekey` | you | Creates or rekeys an encrypted store. |
| `diff`, `doctor`, `audit` | you | Names-only comparison, diagnostics, audit log queries. |
| `completion` | you | Prints the [Tab completion script](docs/setup.md#tab-completion) for Bash, zsh, fish or PowerShell. |
| `mcp` | your MCP client | Serves the names-only tools `list`, `show`, `diff` and `health`. |

`secret help` lists the commands; `secret help CMD` prints the options, examples
and limits of one. From an agent's shell the guard lets through `list`, `show`,
`run`, `clip`, `stash` and `help`, and denies every other subcommand. Agent
rules are in the [skill](skills/secrets/SKILL.md).

Commands, options, exit statuses, JSON fields, MCP tools and store formats stay
compatible within 1.x. [Stability](docs/stability.md) says what that covers.

## Limits

Secret prevents accidents. It is not a sandbox.

- Redaction matches the exact stored bytes. Base64, URL encoding, a substring
  or any other transformed form of a value passes through.
- `get` and `exec` do not redact, and `run` cannot control what the child does
  with a value.
- The guard matches known commands. It does not see MCP search tools or other
  tools outside its hooks, and it cannot contain an agent that works around it.
- Key names, labels, store paths and provider account IDs are visible to the agent.
- The default file stores are plaintext on disk with private permissions. Use
  a keystore or an `age:` store for encryption at rest.
- No fail-closed host protection is claimed: a host may let a tool call
  through when the hook itself fails.

The full threat model is in [SECURITY.md](SECURITY.md#what-it-does-not-protect).

## Docs

[Usage](docs/usage.md), [setup](docs/setup.md), [install](docs/install.md),
[Windows](docs/windows.md), [age](docs/age.md), [pass](docs/pass.md),
[security](SECURITY.md), [stability](docs/stability.md),
[contributing](CONTRIBUTING.md),
[roadmap](ROADMAP.md) and the [site](https://avhn.github.io/secret/).

## License

[GPL-3.0-or-later](LICENSE), copyright Mert Dede.
