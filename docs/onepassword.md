# 1Password

## What works today

`secret import` copies fields from a 1Password item into a store. It runs the
1Password CLI (`op`), which you install and sign in to yourself:

```sh
secret import --from op:OPAQUE_ID --into file:/absolute/team.secret --map password=API_TOKEN
```

Run it in your own terminal. See [import](usage.md#import-and-export).

## What does not work

`onepassword:NAME` stores, which would read a value from 1Password each time
you use it, are switched off in every release. No environment variable, flag
or build option turns them on. `secret register` and every other command that
is given an `onepassword:` reference exit with status 1. The exception is
`secret doctor`, which reports whether `op` exists and never runs it.

The feature stays off until two things exist: a licensing review, and tests
against a real 1Password service account. So far it has run only against a
fake `op` program.

## What is planned

The design is fixed, and may still change before release:

- Read-only. `secret` would never write to 1Password. `stash`, `import` into
  the store, `export`, `rotate`, `rename` and `delete` would refuse an
  `onepassword:` store.
- You would register each field once, by its immutable `op://` reference and
  account ID, with a confirmation at your terminal. `secret` would read only
  registered fields and never search a vault.
- Authentication would be a service-account token that you provide in the
  environment. `secret` would not sign in or unlock for you.

Limits that would apply:

- The service-account token would be in the environment of every child that
  `run` starts, and `run` would not redact it.
- `run` would read every registered field before it starts the child. Large
  stores use more of your 1Password rate limit, and a value can change between
  two reads.
- `secret` would trust the `op` it finds on your PATH.

The full contract is in the [design notes](design/m5c-plan.md).
