---
name: secrets
description: >
  Use API tokens, credentials, .env stores, auth headers, deploy keys, or "use my
  token" requests without reading secret values into context. Discover masked key
  names, select a child environment, and recover from secret-guard denials.
argument-hint: "[list | show FILE | use FILE KEY]"
---

# Secrets

Never read stores, or echo, transform, retrieve or inspect values. `secret` hands
them to the command that needs them, outside this conversation.

## Workflow

1. Find the key name. If Secret's MCP tools are connected, prefer them: one `list`
   call shows every approved store's keys, and `diff` compares stores or labels.
   Pass the returned reference to `-f`. Otherwise `secret list` prints store paths
   and `secret show FILE` masked keys, labels and warnings. `NAME` means
   `~/.secrets/NAME.secret`, then `~/.secrets/.NAME.secret`.
2. Run the command with explicit files and keys. Later `-f` files win. A missing
   or empty `--key` fails; a missing `--optional-key` is not exported.
3. If a key is missing, ask the user to run `secret stash FILE KEY` in their own
   terminal. Never ask for a value in chat.

`secret help CMD` explains a command; the guard denies most `secret CMD --help`.

Labels: `[env=dev,region=eu]` scopes the assignments after it, `[]` resets. Select
with `--env dev` or repeated `--label name=value`. The most specific match wins, ties
fail, and without selectors only unlabeled records qualify. `stash` changes only the
exact label set. Other dotenv tools and old `secret` versions ignore the scopes.

## Example

Pass headers on stdin, not in argv:

```bash
secret run -f ~/.secrets.env --key API_TOKEN -- bash -c \
  'printf "Authorization: Bearer %s\n" "$API_TOKEN" | curl -fsS -H @- https://api.example.test/status'
```

## Denial recovery

Never disguise a command, disable a hook or change permissions.

| Denied                              | Do instead                                          |
| ----------------------------------- | --------------------------------------------------- |
| Reading or patching a store         | `secret show`; the user stashes changes             |
| Credential printer, clipboard read  | The user pipes it into `secret stash FILE KEY`      |
| `security ... -g`                   | The user pipes `security ... -w` into `stash`       |
| `secret get`, `secret exec`         | `secret run`                                        |
| Recursive grep, unrestricted rg     | Plain `rg PATTERN DIR` with the protective config   |
| Grep content or count over secrets  | `files_with_matches`, or a safe file or directory   |

Use `secret clip FILE KEY` only when the user asks for the clipboard. Read templates
(`.env.example`, `.env.sample`, `.env.template`) outside `~/.secrets` by explicit
path; the rg config skips them.

## Limits

This is accident prevention, not a vault or sandbox. `run` redacts literal values on
stdout and stderr, not base64, URL encoding, substrings or other transformations. A
child can expose a value in its own argv. `get` is for humans; `exec` is unfiltered
and only for MCP launchers the user configures. The guard is heuristic, denies when
its analysis fails, and does not cover hosted or MCP search tools.
