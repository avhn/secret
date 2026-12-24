# Release procedure

A release is one source commit, one checksum commit on top of it, and one
annotated tag. This page is the procedure and the reasons behind its rules.
What each release contained is in the [changelog](../CHANGELOG.md) and the
[release notes](releases/). `V` below stands for the version, such as `0.7.0`.

| Name | What it is |
| --- | --- |
| S | The candidate source commit on `release/vV`. `main` moves to S after publication. |
| C | The only child of S on `rel/vV`. It adds `dist/checksums-vV.txt` and nothing else. |
| `vV` | The annotated tag at C. Never moved, reused or deleted, even if the release fails. |

The inventory is fixed: six executables (Linux, macOS and Windows on amd64 and
arm64), the Desktop MCPB and `server.json` make eight payloads. Those and the
checksum file are nine attested subjects. With one attestation bundle each, a
release has eighteen public assets.

## Approval boundaries

These actions are public or hard to undo, so each needs the owner's explicit
go-ahead: pushing the tag, creating the draft, publishing it, moving `main` or
an install default, and publishing Registry metadata. Never infer it from a
green build, an earlier release or another agent's message.

Commits and tags are signed. Push with `git-safe-push` and fast-forward with
`git-merge-safe`.

The `release-publish` and `registry-publish` environments must allow exactly
the `vV` tag; the tag workflow checks the first one. Required reviewers on them
are off while there is a single owner. To turn the review gate on, add the
reviewers and set the repository variable `SECRET_RELEASE_APPROVAL_GATE` to
`enabled`; the tag workflow then requires the reviewer rule. When it is on,
agents never approve deployments. A ruleset blocks updating or deleting `v*`
tags. Pull request jobs have read-only permissions and no publishing or model
credentials. Only the attestation job gets OIDC and attestation write access,
and only the draft job can write contents.

## 1. Prepare S

1. Branch `release/vV` from `main`.
2. Move every identity with one command, then review the diff:

   ```sh
   python3 -I scripts/bump-version.py V
   ```

   It leaves history alone: the changelog, design notes, published release
   notes and checksum files. `tests/test-release.py` and `tests/test-plugin.py`
   check that all identities agree.
3. Write `docs/releases/vV.md`. It is published as the release page, so write it
   for someone deciding whether to upgrade: one sentence of summary, at most a
   few highlights, what changed, and how to upgrade. The tag workflow has no
   fallback text and the tests require the file.
4. Record the full detail in the changelog and update the docs the change made
   stale.
5. Open a pull request to `main` and leave it unmerged. Branches named
   `release/*` always run every CI lane.

One complete green run of `ci`, `release` and `plugin install` on S is the
gate. Any later change to the branch makes a new S and needs a new run.
Reproducibility does not depend on repeating the run: two independent jobs
build S, and the tag workflow builds C twice more and compares every byte.

The Bash hooks, both Codex hook configurations and `hooks/hooks.json` stay as
they are, and Go hooks stay inactive, until the
[host evidence](design/host-failure-evidence.md) exists and the owner approves.
The `.secret-release-test-fixture` marker must not exist anywhere in S.

## 2. Create C

Take `checksums-vV.txt` from the `release-reproducible` artifact of the green
run, or rebuild S on macOS and compare:

```sh
sh scripts/build-release.sh /absolute/private/build-output
sh scripts/verify-release.sh --checksums /absolute/private/build-output
```

Create `rel/vV` from S, add only `dist/checksums-vV.txt`, commit it signed and
check the boundary:

```sh
sh scripts/verify-release.sh --check-source FULL_S FULL_C
```

No payload names C, because that would make the checksums depend on
themselves. The build uses S's commit time as `SOURCE_DATE_EPOCH`,
`CGO_ENABLED=0`, `GOAMD64=v1`, `GOARM64=v8.0`, empty `GOFLAGS`, `-trimpath
-buildvcs=false` and a stripped, buildid-free link. Use the toolchain pinned by
the tag you are rebuilding: v0.2.x to v0.3.2 need Go 1.26.10, v0.3.3 to v0.6.1
need Go 1.27.3, v0.6.2 needs Go 1.27.4, later releases name theirs in `go.mod`.

## 3. Tag C

Set both environments to allow exactly `vV`, then push `rel/vV` and the signed
annotated tag. The tag must peel to C, never to S.

The tag workflow rebuilds twice, compares both builds with each other and with
the committed checksums, attests all nine subjects, verifies the attestations
and creates a draft. Every job that reads the tag fetches it again first,
because checkout can replace an annotated tag with a lightweight one.

If anything fails after the tag exists, fix it under the next patch version.

## 4. Check the draft and publish

The workflow verifies each subject like this, and so can anyone else:

```sh
gh attestation verify /absolute/path/to/ASSET --repo avhn/secret \
  --source-digest FULL_C --signer-digest FULL_C --source-ref refs/tags/vV \
  --cert-oidc-issuer https://token.actions.githubusercontent.com \
  --cert-identity https://github.com/avhn/secret/.github/workflows/release.yml@refs/tags/vV \
  --deny-self-hosted-runners --format json
```

The certificate identity already pins the signing workflow. gh rejects
`--signer-workflow` together with `--cert-identity`, and `--owner` together with
`--repo`.

The draft must have eighteen assets and the written notes. Bundles are named
`sha256-DIGEST.jsonl`, because GitHub rewrites colons in asset names. The Unix
checkout installer's `--from-dir` expects gh's `sha256:DIGEST.jsonl` form, so
rename a reviewed scratch copy for that path only. Then publish the draft. The
workflow never does that itself.

## 5. Public installs and the Registry

Publishing starts `registry.yml`. It runs `plugin.yml` against the public assets
on six native runners: ubuntu-latest, ubuntu-24.04-arm, macos-latest,
macos-15-intel, windows-latest and windows-11-arm. Only if all six pass does it
publish `server.json` to the MCP Registry as `io.github.avhn/secret`, using
GitHub OIDC and no stored token. A missing runner blocks the release claim for
that platform. Cross-builds and emulation do not replace it.

To retry a failed Registry run, dispatch `registry.yml` with the exact tag and
C. A repeated identical record is accepted and a conflicting one fails. Never
replace assets or retag to recover.

## 6. Move main

When the public installs and the Registry record are green, fast-forward `main`
to S, never to C: a checksum commit on `main` breaks the source check of every
later candidate. Then dispatch the Pages workflow from `main`. CI on `main`
recognizes that S already passed and stops after lint.

## Packaging tools and advisory review

Building the full set needs macOS with `lipo`, Go 1.27.5 with
`GOTOOLCHAIN=local`, Node 26.15.1, npm 11.21.3 and Python 3.14.10. Install the
locked MCPB validator with `npm ci --prefix packaging/mcpb --ignore-scripts`. No
npm code ships in the bundle.

The build-only advisory policy lives in `scripts/package_mcpb.py`. It accepts one
reviewed finding, GHSA-mrhx-c7xc-m3w5 in Zod 3.25.76: the affected code exists
only in Zod 4, MCPB imports version 3, and the fixed release is outside the
declared range. A test fails if anything loads the v4 code. node-forge and tmp
are held at patched versions by overrides. CI runs `npm audit` with lifecycle
scripts disabled and passes the report to that script; exit statuses other than
0 and 1 fail. Never hide a finding with `--omit=dev`, `--audit-level` or a
success fallback. A changed advisory graph needs a review, not a longer
allowlist.

Registry publication pins mcp-publisher and its checksum in
`scripts/release_manifest.py`. Artwork rules are in
[resources/README.md](../resources/README.md).

Downloads go into new empty directories, scripts stay outside them, and Python
readers run with `-I`.

## Provenance rehearsal

Pull requests also run `scripts/rehearse-release.py`. It rebuilds the tagged but
never published v0.2.2 with its own scripts and Go 1.26.10, then runs today's
verifier and installer against that release's genuine public attestations, with
only the version substituted. A flipped byte, a wrong commit, a wrong source
digest and a wrong tag must all fail. This proves the scripts still accept real
provenance and reject altered provenance. It does not test the new tag's
workflow.

## Tags that were never published

`v0.2.0`, `v0.2.1` and `v0.2.2` are protected tags without a release. The first
two failed in the tag workflow, and the owner retired the third before
publication. Do not reuse, move or delete them.
