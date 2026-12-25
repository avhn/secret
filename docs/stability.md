# Stability

From 1.0.0 Secret follows [semantic versioning](https://semver.org/). An upgrade
within 1.x does not break what this page lists. The tests read the tables and the
JSON examples below and compare them with the program.

## Commands and options

These commands keep their names, their options and what they do. New commands and
options can be added. `secret help CMD` explains each one.

| Command | Options |
| --- | --- |
| `run` | `-f`, `--key`, `--optional-key`, `--env`, `--label`, `--age-identity`, `--template-file` |
| `exec` | `-f`, `--key`, `--optional-key`, `--env`, `--label`, `--age-identity` |
| `get`, `clip`, `stash` | `--env`, `--label`, `--age-identity` |
| `list` | `--backend`, `--format` |
| `show` | `--env`, `--label`, `--format` |
| `import` | `--from`, `--into`, `--map`, `--dry-run`, `--env`, `--label`, `--audit-dir`, `--age-identity` |
| `export` | `--from`, `--to`, `--on-conflict`, `--key`, `--dry-run`, `--env`, `--label`, `--audit-dir`, `--age-identity` |
| `rotate`, `rename`, `delete` | `--env`, `--label`, `--audit-dir`, `--age-identity` |
| `age-init` | `--age-recipients`, `--age-identity`, `--audit-dir` |
| `age-rekey` | `--age-recipients`, `--age-identity`, `--age-new-identity`, `--audit-dir` |
| `diff` | `--env`, `--left-label`, `--right-label`, `--format` |
| `doctor` | `--path`, `--ripgrep-config`, `--format` |
| `audit` | `--audit-dir`, `--action`, `--target`, `--key`, `--outcome`, `--limit`, `--since`, `--until`, `--format` |
| `completion` | `--command`, `--flag`, `--prefix`, `-f`, `--env`, `--label` |
| `mcp` | `--store` |
| `help`, `version` | none |

A store is still named by a path, by `NAME`, or with `file:`, `age:`, `keychain:`,
`libsecret:`, `pass:` or `wincred:`.

`run` replaces the exact bytes of every loaded value in the output with
`<redacted>`. `exec` filters nothing. `get` prints only to a terminal. `import`,
`export`, `rotate`, `rename` and `delete` keep asking for a typed confirmation.

[Usage](usage.md) lists the [exit statuses](usage.md#exit-statuses) and the
[environment variables](usage.md#environment-variables). Both are part of this
promise.

## JSON

Scripts should use `--format=json`. Each field keeps its name, type and meaning.
New fields can be added, so ignore the ones you do not know. `account` is there only
when the store has one, and `source` only for `import` and `export`.

`list` and `show`:

```json
{"version": 1, "stores": [{"reference": "file:/home/you/.secrets/team.secret", "backend": "file",
  "records": [{"key": "API_TOKEN", "labels": {"env": "dev"}, "present": true, "account": "id"}]}]}
```

`diff`:

```json
{"version": 1,
 "left": {"reference": "file:/home/you/a.secret", "backend": "file", "selectors": {"env": "dev"}},
 "right": {"reference": "file:/home/you/b.secret", "backend": "file", "selectors": {}},
 "records": [{"key": "API_TOKEN", "left": {"present": true, "labels": {"env": "dev"}},
   "right": {"present": false, "labels": {}}}]}
```

`doctor`:

```json
{"version": 1,
 "checks": [{"kind": "mode", "target": "/home/you/.secrets", "status": "private", "detail": "text"}],
 "candidates": [{"reference": "keychain:team", "phase": "prepared", "key": "API_TOKEN",
   "labels": {"env": "dev"}, "account": "id"}]}
```

`audit`:

```json
{"version": 1, "events": [{"version": 1, "time": "2026-01-02T03:04:05Z", "action": "import",
  "source": "dotenv:/home/you/a.env", "target": "keychain:team", "keys": ["API_TOKEN"],
  "labels": {"env": "dev"}, "outcome": "success"}]}
```

## MCP

The server keeps these tools and arguments. No tool returns a value, a hash or a
length.

| Tool | Arguments |
| --- | --- |
| `health` | none |
| `list` | none |
| `show` | `reference`, `selectors` |
| `diff` | `left`, `right`, `left_selectors`, `right_selectors` |

`show` and `diff` return the JSON above. `list` adds `unavailable`, the approved
stores that could not be read. `health` returns `version`, `status` and `stores`.
The server accepts the protocol revisions 2024-11-05, 2025-03-26, 2025-06-18 and
2025-11-25.

## Files

A 1.x release reads every store, key-name list, recovery record and audit log that
0.6.3 or a later release wrote. File stores stay `KEY=VALUE` lines with headers such
as `[env=dev]`, and no other header syntax will be added. An older release may not be
able to read what a newer one wrote.

## What can change in any release

- Text for people: help, errors, reports without `--format=json`, and the MCP
  server's descriptions and instructions.
- The checks that `doctor` makes, their order and the `detail` texts.
- What the guard denies. It can deny more, and it can stop denying something
  harmless. The changelog names each change.
- The completion scripts and `secret hook`.
- `secret register` and `onepassword:` stores, which are inactive.
- The Bash CLI in `compat/` and the Go packages, which are internal.

The guard prevents accidents. It is not a sandbox, and nothing here promises that a
host blocks a tool call when the hook itself fails. See
[SECURITY.md](../SECURITY.md#what-it-does-not-protect).

## Breaking changes

A release that breaks this page is 2.0.0. The replacement comes first, in a 1.x
release that names it in the changelog. A security fix can be an exception; the
release notes then say so at the top.
