# Encrypted age stores

An `age:NAME` store is a file store encrypted at rest with the
[age](https://github.com/FiloSottile/age) format, on Linux and macOS. You
choose it per store; the default stores stay plaintext. Windows and the Bash
CLI do not support age stores.

## Keys

`age:NAME` is the file `~/.secrets/NAME.secret.age` (under `SECRETS_DIR` if you
set it). A bare `NAME` still means the plaintext `NAME.secret`. `secret list`
shows age stores only with `--backend age`.

You create and back up the keys yourself, with a tool you trust such as
`age-keygen`. `secret` does not generate keys, keep a copy, search for
identities or read an identity from the environment. **If you lose every
identity that can open a store, its contents are gone.**

Key files must meet these rules, and `secret` never fixes them for you:

- Absolute paths under `~/.secrets/.age-keys/`. Create the directory with
  `mkdir -m 700`, or let `age-init` create it after you confirm.
- Directories owned by you with mode 0700. Regular files owned by you with
  mode 0600 or stricter. No symlinks anywhere in the path.
- One native X25519 identity or recipient per line. Empty lines and lines that
  start with `#` are ignored. At most 64 KiB and 32 entries per file.
- SSH, plugin, hybrid, post-quantum, scrypt and passphrase keys are not
  supported.

The guard already denies agents access to `~/.secrets/`. Never paste a private
key into a chat or an agent command.

## Commands

Run these in your own terminal. Replace the paths with your key files.

```sh
secret age-init age:team \
  --age-recipients "$HOME/.secrets/.age-keys/team.recipients" \
  --age-identity "$HOME/.secrets/.age-keys/team.identity"
secret stash --age-identity "$HOME/.secrets/.age-keys/team.identity" age:team TOKEN
secret show age:team
secret show --format=json age:team
secret list --backend age
secret run --age-identity "$HOME/.secrets/.age-keys/team.identity" \
  -f age:team --key TOKEN -- ./consumer
secret age-rekey age:team \
  --age-identity "$HOME/.secrets/.age-keys/team.identity" \
  --age-recipients "$HOME/.secrets/.age-keys/next.recipients" \
  --age-new-identity "$HOME/.secrets/.age-keys/next.identity"
```

- `age-init` creates a store and never replaces an existing one. Every other
  write needs a store that `age-init` created.
- `age-init` and `age-rekey` need a terminal on stdin and stdout and ask you
  to type the action and target, for example `age-init age:team`, at a hidden
  prompt. There is no `--yes`.
- Both decrypt the new file with the identity you gave before they publish it.
- Every command that uses a value needs `--age-identity FILE`: `stash`, `get`,
  `clip`, `run`, `exec`, `import`, `export`, `rotate`, `rename` and `delete`.
- `show`, `diff`, completion and the MCP server need no identity. They read
  key names, labels and account identifiers from the unencrypted header of
  the file. That header is authenticated only when a command decrypts the
  store, so do not base a decision about values on names alone.

`run` decrypts and verifies the whole store before it starts the child,
including keys you did not select. All of them are redacted from the output.
A wrong identity or a damaged file stops the command before the child starts.
`run` rejects `--template-file` together with an age store, so that decrypted
values are not written to disk.

`import` can add records from `dotenv:`, `op:` and `bw:` sources to an age
store. `export` copies from an age store to another age store or a keystore.
Both only add records, and `export` requires `--on-conflict=fail`. Nothing
copies an age store to a plaintext file. The source stays as it was.

With `--audit-dir`, `age-init` and `age-rekey` record the action, the target
and the outcome. The log never holds key paths, recipients or values.

## Rekey and old copies

After `age-rekey`, identities you removed cannot open the new file. They still
open every old copy and backup. `age-rekey` does not erase old copies. If a key
leaked, rotate the values too.

## Interrupted writes

`secret` writes the new ciphertext to a private scratch file, syncs it, and
renames it over the store. It never writes plaintext to disk.

- If a write fails before the rename, the old file is unchanged.
- If the directory sync after the rename fails, `secret` reports that it
  cannot be sure the change will survive a crash. It does not roll back.
- If the writer is killed, a `.write-lock` and possibly a scratch file with
  ciphertext remain. `secret` never removes another process's lock. Check that
  the writer is gone and delete the lock yourself. The next write removes its
  own leftover scratch file. Do not delete other directories.

## Limits

- Encryption protects values at rest. Key names, labels, recipients and the
  approximate file size stay visible.
- Reading a value detects a damaged file and changed names, labels or
  recipients. It does not detect another valid store, or an older copy, put in
  its place, and it does not show who wrote the file.
- A store holds at most 16 MiB of values and 1,024 keys.
- `secret` clears its own copies of plaintext and key material after use. The
  age library keeps the private key in a string that cannot be cleared, and the
  Go runtime, swap and core dumps can keep copies. This is not secure erasure.
- A process running as you, or an agent that works around the guard, can read
  the key files.
- Only native X25519 recipients work. `secret` uses the pinned library
  `filippo.io/age v1.3.2` and no external program.

The file format and the review of the library are in the
[design notes](design/m5d-plan.md).
