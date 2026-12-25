# Install, verify, update and remove

Secret is one executable: `secret` on Linux and macOS, `secret.exe` on Windows.
This page covers getting it, checking what you got, pinning a version, updating,
rolling back and removing it. To connect an agent afterwards, see
[setup](setup.md). Windows differences are in [windows.md](windows.md).

## Install

Linux/macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/avhn/secret/v0.9.0/install.sh | sh
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/avhn/secret/v0.9.0/install.ps1 | iex
```

The script installs the latest release and prints the path of the executable.
The version in the URL pins the script only; see [pins](#pin-a-version-or-a-directory)
for the binary.

| | Linux and macOS | Windows |
| --- | --- | --- |
| Needs | POSIX sh, curl, standard utilities, `sha256sum` or `shasum` | PowerShell 5.1 or 7, `curl.exe` |
| Installs to | `~/.local/bin/secret` | `$HOME\.local\bin\secret.exe`, or the user profile when HOME is unset |
| PATH | unchanged; add the directory yourself | adds the install directory to your user PATH once; open a new terminal |

You need no GitHub account, gh, Go, Node or Python. The installer does not read
stores, register an MCP server, install hooks, edit client configuration or
change the PowerShell execution policy. It has no offline mode and does not
build from source.

## Pin a version or a directory

Set `SECRET_VERSION` to a release version such as `0.9.0` (a leading `v` is
accepted) to install exactly that release. Set `INSTALL_DIR` to choose the
destination. With `irm | iex`, set both in the same PowerShell process first.

When you download the script and run it as a file, it also accepts
`--version V`, `--dir DIR` and `--help`. A version given both ways must agree,
or the script fails.

`--commit` and `SECRET_RELEASE_COMMIT` no longer exist and fail with a pointer
to this page. To pin a commit, use the [verified checkout](#install-from-a-verified-checkout).

## Update, roll back and remove

- **Update:** run the one-liner again. If the installed file already matches
  the release, nothing is written.
- **Roll back:** run it with `SECRET_VERSION` set to the older release. A pin
  may replace a newer version.
- **Remove:** delete the executable. On Windows, also remove the install
  directory from your user PATH if nothing else uses it. Stores are never
  touched; remove them yourself only if you mean to.

Stop MCP clients before you replace the executable. On Windows a running
executable can block the replacement. If the new download fails any check, the
old file stays. The installer never runs the executable that is already
installed, and it never repairs permissions: it refuses a destination with
unsafe ownership, writable parent directories, symlinks, reparse points or
loose ACLs. It also never removes another process's lock. If a lock is left
behind by a killed installer, check that no installer is running and remove it
yourself.

After an update or removal, [reconnect your clients](setup.md#update-rollback-and-remove).

<a id="standalone-install-and-bootstrap-trust"></a>

## What the installer checks, and what it trusts

The installer resolves the latest release once, then downloads that exact tag.
Before it publishes the new binary it checks the release's SHA-256 checksum, the
executable format, the architecture and the version the new binary reports.

What that leaves you trusting:

- GitHub over HTTPS, the repository's owner and tags, and the script itself.
  The script runs before anything is verified.
- The checksum comes from the same release as the binary. It detects a corrupt
  download. It does not detect a compromised release publisher.
- `curl | sh` cannot guarantee a complete download before the shell starts. The
  script wraps its work in a function, which mitigates truncation without
  removing the risk. Download the script, read it and run it as a file if you
  want more.
- The installer does not check attestations. The installed executable is
  verified once, at install time; nothing rehashes it later, so another process
  running as you can replace it.

To check provenance yourself, install gh and run
`gh attestation verify FILE --repo avhn/secret` on the downloaded asset. For
the strongest check, use the [verified checkout](#install-from-a-verified-checkout).

Exit statuses: `install.sh` exits 0 on success, on a no-op and for `--help`, and
1 on any failure. In `curl | sh` the status is the shell's, so an empty or cut
download can look successful without installing anything; check for the printed
path. `install.ps1` throws on failure: handle the error in `iex` callers and do
not read `LASTEXITCODE`.

## Release and platform pins

The current release is 0.9.0, tag `v0.9.0`. Published tags and assets never
change; a fix is a new patch version.

| Platform | Asset suffixes | Tested on every release |
| --- | --- | --- |
| Linux | linux-amd64, linux-arm64 | ubuntu-latest, ubuntu-24.04-arm |
| macOS | darwin-amd64, darwin-arm64 | macos-15-intel, macos-latest, Bash 3.2 |
| Windows | windows-amd64.exe, windows-arm64.exe | windows-latest, windows-11-arm |

Each release is installed on all six runners before and after publication.

The six CLI assets are plain executables named `secret-v0.9.0-SUFFIX`, not
archives. The release also carries `secret-v0.9.0-desktop.mcpb` (the Claude
Desktop bundle, with macOS universal and Windows amd64 executables) and
`server.json` for the MCP Registry name `io.github.avhn/secret`.
`checksums-v0.9.0.txt` lists exactly these eight files. Nine attestation
bundles cover them and the checksum file.

## Install from a verified checkout

<a id="explicit-preinstallation-after-publication"></a>

This route runs no downloaded script. It checks the binary's build provenance
against a commit you trust, and the checkout's `bin/secret` launcher rehashes
the binary before every run. It works on Linux and macOS.

Each release tag is an annotated tag on a commit that holds the release source
plus its checksum file. Call that commit C. Get the full ID of C from the
owner's release records through a channel you trust. Do not take it from the
downloaded binary, from its checksum file or from a `latest` URL.

You need Git, Python 3, POSIX sh, standard utilities, `sha256sum` or
`shasum -a 256`, curl, and gh with `gh attestation` support. Attestation
checks need an authenticated gh, even for public assets: run `gh auth login` in
your own terminal or use an existing `GH_TOKEN`. Never paste or print the
token. Install these tools from a source you trust.

```sh
# In the trusted checkout, after independently authenticating C and the tag:
git checkout --detach FULL_AUTHENTICATED_C
git fetch --no-tags --force origin "refs/tags/v0.9.0:refs/tags/v0.9.0"
test "$(git cat-file -t refs/tags/v0.9.0)" = tag
test "$(git rev-parse HEAD)" = "$(git rev-parse 'refs/tags/v0.9.0^{commit}')"
sh scripts/verify-release.sh --source
sh scripts/install-release.sh
./bin/secret version
```

`install-release.sh` downloads only your platform's asset from
`https://github.com/avhn/secret/releases/download/v0.9.0/`. Before it accepts
the binary it checks the committed checksum and the attestation: repository
`avhn/secret`, workflow `.github/workflows/release.yml`, commit C, the tag,
and the certificate issuer and identity. The script never fetches tags and
rejects lightweight tags, which is why you fetch the tag yourself.

The verified binary lives in `${XDG_CACHE_HOME:-$HOME/.cache}/secret/v0.9.0/`.
Keep that directory private (0700), owned by you and free of symlinks. The
launcher refuses anything else. It does not use a `secret` found on PATH and
does not fall back to Bash.

`bin/secret` works only in a checkout at a release commit, from v0.4.0 onward.
On `main` it exits 70, because `main` has no checksum file for a current
release. In v0.3.4 the launcher was `bin/secret-go`, and `bin/secret` was Bash.

For a checkout you can reproduce, always check out a full reviewed commit ID,
never a moving branch.

### Exit statuses

| Command | Status | Meaning | What to do |
| --- | --- | --- | --- |
| `bin/secret` | 70 | No verified binary in the cache, unsupported platform or digest mismatch | Check the commit and platform, then run `install-release.sh` again |
| `install-release.sh` | 1 | Bad checksum file, corrupt asset, wrong provenance or missing offline trust file | Get the inputs again from a trusted source; never skip the check |
| `install-release.sh` | 2 | Bad arguments | See the usage line it prints |
| `install-release.sh` | 3 | Lock timeout, or a lock left by a killed run | Check that no installer is running, then remove the lock yourself |
| `install-release.sh` | 4 | Unsupported platform or missing tool | Install the tool, or use a supported platform |

## Verify the complete release, including Desktop MCPB

Use this before you install the Desktop bundle or mirror a release. From the
checkout at C, download all eight files and `checksums-v0.9.0.txt`, each into
its own new empty directory, then copy them into one private directory. Do the
same for the nine `sha256-DIGEST.jsonl` attestation bundles. Keep scripts
outside the download directories. Then run:

```sh
sh scripts/verify-release.sh /absolute/private/assets FULL_AUTHENTICATED_C \
  --bundle-dir /absolute/private/bundles
```

This checks every file against the committed checksums, the tag and C, and
every attestation with gh. It may contact GitHub's trust service: a local
bundle does not make the check offline. Keep one bundle file per digest. This
shows that the Desktop bundle is genuine, not that your version of Claude
Desktop can run it (see [setup](setup.md#claude-desktop-bundle)).

## Pre-downloaded and offline installation

On an online machine you trust, download the binary into a new empty
directory. Download its attestation from a second empty directory with
`gh attestation download /absolute/path/to/ASSET --repo avhn/secret`. Copy
both into one private directory. gh names the bundle `sha256:DIGEST.jsonl`,
and `--from-dir` expects that form. Release pages use `sha256-DIGEST.jsonl`;
rename your copy if you took it from there. Then, in the checkout at C:

```sh
sh scripts/install-release.sh --from-dir /absolute/private/release-input
# Once installed, this verifies the warm cache without downloading:
sh scripts/install-release.sh --offline
./bin/secret version
```

`--from-dir` still verifies provenance and contacts the trust service unless
you add `--offline`. A first online install saves `trusted_root.jsonl` in the
versioned cache as a private 0600 file. An install on a machine without network
needs three things: that file from an earlier online install, the exact asset
and its bundle. With them,
`sh scripts/install-release.sh --from-dir /absolute/private/release-input --offline`
verifies without network. Without the trust file it fails. Do not write a trust
file by hand.

Once the cache holds a verified binary, `bin/secret` runs offline. Windows
cannot use this route: use `install.ps1`.

## Migration from the staging name

Releases before v0.4.0 installed the Go CLI as `secret-go` (`secret-go.exe` on
Windows, under `%LOCALAPPDATA%\Programs\secret`). The installer does not
delete that file, remove its PATH entry or change client registrations. After
you update, follow [setup migration](setup.md#migrate-an-earlier-installation),
then delete the old file yourself.

## Explicit Bash rollback

The original Bash CLI ships in the repository as `compat/secret`. It needs
Bash 3.2 or newer (stock macOS Bash works) and Perl. It has `list`, `show`,
`run`, `exec`, `get`, `clip` and `stash` for file, `keychain:` and
`libsecret:` stores, and none of the newer commands or the MCP server.

```bash
git clone https://github.com/avhn/secret ~/.local/share/secret
bash ~/.local/share/secret/compat/secret help
```

Nothing switches to it automatically. To use it as your `secret`, point your
own symlink at it, for example
`ln -s /absolute/trusted/checkout/compat/secret ~/.local/bin/secret`, and do
not overwrite an executable you have not reviewed. On Windows it needs Git Bash
and an explicit `bash /absolute/trusted/checkout/compat/secret`.

The Claude Code and Codex plugins run the Bash guard, `hooks/guard-secrets`,
whichever CLI you use. The repository also holds a Go hook launcher,
`hooks/guard-go`. No plugin uses it. Leave it off: nobody has yet shown that
Claude Code or Codex block a tool call when a hook fails to start.
