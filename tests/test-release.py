#!/usr/bin/env python3
"""Synthetic release-boundary tests. No network, providers or real HOME use."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
VERSION = "1.0.0"
TAG = "v" + VERSION
MANIFEST = "checksums-" + TAG + ".txt"
HISTORICAL_MANIFESTS = ("dist/checksums-v0.3.0.txt", "dist/checksums-v0.3.1.txt",
                        "dist/checksums-v0.3.2.txt")
BINARY_NAMES = sorted("secret-" + TAG + "-" + system + "-" + arch
                      + (".exe" if system == "windows" else "")
                      for system in ("linux", "darwin", "windows") for arch in ("amd64", "arm64"))
NAMES = sorted(BINARY_NAMES + ["secret-" + TAG + "-desktop.mcpb", "server.json"])

# This is a verifier boundary double, not cryptographic or hosted evidence.
GH = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ["GH_CALLS"], "a") as log:
    log.write(json.dumps(args) + "\n")
if args[:2] == ["attestation", "download"]:
    import hashlib
    assert args[3:] == ["--repo", "avhn/secret"]
    digest = hashlib.sha256(pathlib.Path(args[2]).read_bytes()).hexdigest()
    pathlib.Path("sha256:" + digest + ".jsonl").write_text("synthetic bundle " + digest + "\n")
    sys.exit(0)
if args[:2] == ["release", "create"]:
    import shutil
    assert args[2] == "v1.0.0"
    assert "--draft" in args and "--verify-tag" in args
    assert args[args.index("--target") + 1] == os.environ["EXPECTED_COMMIT"]
    assert args[args.index("--repo") + 1] == "avhn/secret"
    assert "--notes" not in args
    assert args[args.index("--notes-file") + 1] == "docs/releases/v1.0.0.md"
    assets = [pathlib.Path(arg) for arg in args if arg.startswith("assets/")]
    assert len(assets) == 18
    destination = pathlib.Path(os.environ["GH_RELEASE_ASSETS"])
    destination.mkdir()
    for asset in assets:
        assert all(char.isascii() and (char.isalnum() or char in "-_.") for char in asset.name)
        shutil.copyfile(asset, destination / asset.name)
    sys.exit(0)
if args[:2] == ["release", "download"]:
    import shutil
    assert args[2:5] == ["v1.0.0", "--repo", "avhn/secret"]
    destination = pathlib.Path(args[args.index("--dir") + 1])
    assert not any(destination.iterdir())
    for asset in pathlib.Path(os.environ["GH_RELEASE_ASSETS"]).iterdir():
        shutil.copyfile(asset, destination / asset.name)
    mode = os.environ.get("GH_MODE")
    if mode == "corrupt-draft":
        (destination / "secret-v1.0.0-linux-amd64").write_bytes(b"corrupt uploaded binary")
    if mode == "extra-draft":
        (destination / "unexpected.exe").write_bytes(b"unexpected")
    if mode == "missing-draft":
        (destination / "server.json").unlink()
    sys.exit(0)
assert args[:2] == ["attestation", "verify"]
for group in (("--owner", "--repo"),
              ("--cert-identity", "--cert-identity-regex", "--signer-repo", "--signer-workflow")):
    assert sum(flag in args for flag in group) <= 1, "mutually exclusive gh flags"
expected = {
    "--repo": "avhn/secret",
    "--source-digest": os.environ["EXPECTED_COMMIT"],
    "--signer-digest": os.environ["EXPECTED_COMMIT"],
    "--source-ref": "refs/tags/v1.0.0",
    "--cert-identity": "https://github.com/avhn/secret/.github/workflows/release.yml@refs/tags/v1.0.0",
    "--cert-oidc-issuer": "https://token.actions.githubusercontent.com",
    "--format": "json",
}
for flag, value in expected.items():
    assert args[args.index(flag) + 1] == value
assert "--deny-self-hosted-runners" in args
mode = os.environ.get("GH_MODE", "valid")
# Emulate gh rejecting authenticated identities that do not match pinned flags.
if mode in ("repo", "workflow", "source", "ref", "issuer", "candidate"):
    print("synthetic public attestation diagnostic", file=sys.stderr)
    sys.exit(1)
name = pathlib.Path(args[2]).name
import hashlib
digest = hashlib.sha256(pathlib.Path(args[2]).read_bytes()).hexdigest()
if "--bundle" in args:
    bundle = pathlib.Path(args[args.index("--bundle") + 1])
    assert bundle.name in ["sha256" + sep + digest + ".jsonl" for sep in (":", "-")]
    assert bundle.read_text() == "synthetic bundle " + digest + "\n"
subject = {"name": name, "digest": {"sha256": digest}}
if mode == "subject": subject["name"] = "wrong-subject"
if mode == "digest": subject["digest"]["sha256"] = "0" * 64
subjects = [subject, subject] if mode == "duplicate" else [subject]
if mode == "malformed-subject": subjects = ["not a subject object"]
statement = {"predicateType": "https://slsa.dev/provenance/v1", "subject": subjects}
if mode == "predicate": statement["predicateType"] = "wrong-predicate"
result = [{"verificationResult": {"statement": statement}}]
if mode == "empty": result = []
print("not-json" if mode == "json" else json.dumps(result))
'''

GO = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
if args == ["env", "GOVERSION"]:
    print(os.environ.get("FAKE_GO_VERSION", "go1.27.5"))
    sys.exit(0)
if args in (["mod", "download"], ["mod", "verify"]):
    sys.exit(0)
assert args[:3] == ["build", "-trimpath", "-buildvcs=false"]
assert args[3] == "-ldflags=-buildid= -s -w -X main.version=1.0.0"
assert args[4] == "-o" and args[6:] == ["./cmd/secret"]
if os.environ.get("GO_FAIL_BUILD") == "1": sys.exit(1)
expected = {"CGO_ENABLED": "0", "GOAMD64": "v1", "GOARM64": "v8.0",
            "GOFLAGS": "", "GOTOOLCHAIN": "local", "GOENV": "off",
            "GOWORK": "off", "GOEXPERIMENT": ""}
for key, value in expected.items(): assert os.environ[key] == value
with open(os.environ["GO_CALLS"], "a") as log:
    log.write(json.dumps({key: os.environ[key] for key in
                         ["GOOS", "GOARCH", "SOURCE_DATE_EPOCH"]}) + "\n")
pathlib.Path(args[5]).write_bytes((os.environ["GOOS"] + "/" + os.environ["GOARCH"]).encode())
'''


# These doubles exercise the frozen assembly interfaces without claiming MCPB
# validation, native lipo slices, Registry schema validation or reproducibility.
PACKAGE = r'''import argparse, os
from pathlib import Path
p = argparse.ArgumentParser()
for flag in ("version", "darwin-amd64", "darwin-arm64", "windows-amd64", "out"):
    p.add_argument("--" + flag, required=True)
a = p.parse_args()
assert a.version == "1.0.0"
if os.environ.get("PACKAGE_FAIL"): raise SystemExit(1)
parts = []
for system, arch in (("darwin", "amd64"), ("darwin", "arm64"), ("windows", "amd64")):
    path = Path(getattr(a, system + "_" + arch))
    suffix = ".exe" if system == "windows" else ""
    assert path.name == "secret-v" + a.version + "-" + system + "-" + arch + suffix
    parts.append(path.read_bytes())
Path(a.out, "secret-v" + a.version + "-desktop.mcpb").write_bytes(b"synthetic mcpb:" + b";".join(parts))
'''

REGISTRY = r'''import argparse, hashlib, json, os
from pathlib import Path
p = argparse.ArgumentParser()
p.add_argument("command", choices=["generate"])
p.add_argument("--version", required=True)
p.add_argument("--assets", required=True)
a = p.parse_args()
if os.environ.get("MANIFEST_FAIL"): raise SystemExit(1)
root = Path(a.assets)
bundle = root / ("secret-v" + a.version + "-desktop.mcpb")
metadata = {"version": a.version, "fileSha256": hashlib.sha256(bundle.read_bytes()).hexdigest()}
(root / "server.json").write_text(json.dumps(metadata, sort_keys=True) + "\n")
assert len(list(root.iterdir())) == 8
manifest = b"".join(hashlib.sha256(path.read_bytes()).hexdigest().encode() + b"  " + path.name.encode() + b"\n"
                    for path in sorted(root.iterdir()))
if os.environ.get("MANIFEST_TRUNCATE"): manifest = b"".join(manifest.splitlines(keepends=True)[:6])
(root / ("checksums-v" + a.version + ".txt")).write_bytes(manifest)
if os.environ.get("MANIFEST_EXTRA"): (root / "unexpected.exe").write_bytes(b"not a release input")
'''

NPM = r'''#!/usr/bin/env python3
import os, sys
if sys.argv[1:] == ["--version"]:
    print(os.environ.get("FAKE_NPM_VERSION", "11.21.3"))
    sys.exit(0)
assert sys.argv[1:3] == ["ci", "--ignore-scripts"]
assert sys.argv[3] == "--prefix" and sys.argv[4].endswith("/packaging/mcpb")
'''


def workflow_jobs(filename):
    workflow = (ROOT / ".github/workflows" / filename).read_text()
    return dict(re.findall(r"^  ([a-z][a-z-]+):\n(.*?)(?=^  [a-z][a-z-]+:|\Z)",
                           workflow, re.MULTILINE | re.DOTALL))


def workflow_step(job, name):
    match = re.search(r"^      - name: " + re.escape(name)
                      + r"\n.*?^        run: \|\n((?:          [^\n]*\n)+)",
                      job, re.MULTILINE | re.DOTALL)
    if match is None:
        raise AssertionError("missing workflow step: " + name)
    return textwrap.dedent(match[1])


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="secret-release-test-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.repo = self.base / "trusted checkout"
        self.repo.mkdir()
        (self.repo / "scripts").mkdir()
        for name in ("build-release.sh", "verify-release.sh"):
            shutil.copyfile(ROOT / "scripts" / name, self.repo / "scripts" / name)
        for name, content in (("package_mcpb.py", PACKAGE), ("release_manifest.py", REGISTRY)):
            (self.repo / "scripts" / name).write_text(content)
        self.tools = self.base / "tools"
        self.tools.mkdir()
        python = ('#!/bin/sh\nif [ "$#" -eq 1 ] && [ "$1" = --version ]; then\n'
                  '  printf "%s\\n" "${FAKE_PYTHON_VERSION:-Python 3.14.10}"\nelse\n'
                  '  exec ' + shlex.quote(sys.executable) + ' "$@"\nfi\n')
        node = '#!/bin/sh\nprintf "%s\\n" "${FAKE_NODE_VERSION:-v26.15.1}"\n'
        for name, content in (("gh", GH), ("go", GO), ("npm", NPM), ("python3", python),
                              ("lipo", "#!/bin/sh\nexit 0\n"), ("node", node)):
            path = self.tools / name
            path.write_text(content)
            path.chmod(0o700)
        home = self.base / "home"
        home.mkdir()
        self.env = {**os.environ, "HOME": str(home), "XDG_CACHE_HOME": str(home / "cache"),
                    "PATH": str(self.tools) + os.pathsep + os.environ["PATH"],
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                    "GH_CALLS": str(self.base / "gh-calls"),
                    "GO_CALLS": str(self.base / "go-calls")}
        # Do not forward authentication to even a synthetic verifier subprocess.
        for name in ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"):
            self.env.pop(name, None)
        self.git("init", "-q")
        self.git("config", "user.name", "Synthetic Release")
        self.git("config", "user.email", "release@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        (self.repo / "go.mod").write_text("module synthetic.invalid/release\n\ngo 1.27.5\n")
        (self.repo / "go.sum").write_bytes(b"")
        self.env.update(GIT_AUTHOR_DATE="2001-01-01T00:00:00Z",
                        GIT_COMMITTER_DATE="2001-01-01T00:00:00Z")
        # S' retains all published checksum files. Only the current version's
        # manifest may define the future checksum-only child C'.
        (self.repo / "dist").mkdir()
        for historical in HISTORICAL_MANIFESTS:
            shutil.copyfile(ROOT / historical, self.repo / historical)
        self.source = self.save("source S")
        self.assets = self.base / "assets"
        self.assets.mkdir()
        for name in NAMES:
            (self.assets / name).write_bytes(("synthetic " + name).encode())
        self.manifest = b"".join(hashlib.sha256((self.assets / name).read_bytes()).hexdigest().encode()
                                  + b"  " + name.encode() + b"\n" for name in NAMES)
        (self.assets / MANIFEST).write_bytes(self.manifest)
        (self.repo / "dist").mkdir(exist_ok=True)
        (self.repo / "dist" / MANIFEST).write_bytes(self.manifest)
        self.env.update(GIT_AUTHOR_DATE="2002-01-01T00:00:00Z",
                        GIT_COMMITTER_DATE="2002-01-01T00:00:00Z")
        self.final = self.save("checksum C")
        self.env["EXPECTED_COMMIT"] = self.final
        self.git("tag", "-a", TAG, "-m", "synthetic release")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], env=self.env,
                                       stderr=subprocess.PIPE).decode().strip()

    def save(self, message):
        self.git("add", ".")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def script(self, name, *args):
        return subprocess.run(["sh", str(self.repo / "scripts" / name), *map(str, args)],
                              env=self.env, cwd=self.base, capture_output=True, text=True)

    def verify(self, *options):
        return self.script("verify-release.sh", self.assets, self.final, *options)

    def assert_ok(self, result):
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    def assert_denied(self, result):
        self.assertNotEqual(result.returncode, 0)

    def test_valid_final_and_all_nine_pinned_verifications(self):
        self.assert_ok(self.verify())
        calls = [json.loads(line) for line in Path(self.env["GH_CALLS"]).read_text().splitlines()]
        self.assertEqual(sorted(Path(call[2]).name for call in calls), sorted(NAMES + [MANIFEST]))

    def test_gh_failure_preserves_public_diagnosis_and_names_subject(self):
        self.env["GH_MODE"] = "source"
        result = self.verify()
        self.assert_denied(result)
        self.assertIn("synthetic public attestation diagnostic", result.stderr)
        self.assertIn("secret: gh attestation verification failed for " + NAMES[0], result.stderr)
        self.assertIn("secret: release verification failed", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_changed_payload_denies_before_provenance(self):
        for name in NAMES:
            with self.subTest(name=name):
                path = self.assets / name
                original = path.read_bytes()
                path.write_bytes(b"changed payload")
                self.assert_denied(self.verify())
                self.assertFalse(Path(self.env["GH_CALLS"]).exists())
                path.write_bytes(original)

    def test_symlink_asset_denies(self):
        target = self.assets / NAMES[0]
        original = self.base / "original"
        target.rename(original)
        target.symlink_to(original)
        self.assert_denied(self.verify())

    def test_manifest_grammar_rejects_whole_file(self):
        lines = self.manifest.splitlines(keepends=True)
        invalid = {
            "blank": self.manifest + b"\n", "missing newline": self.manifest[:-1],
            "crlf": self.manifest.replace(b"\n", b"\r\n"),
            "duplicate": lines[0] + lines[0] + b"".join(lines[2:]),
            "unsorted": b"".join(reversed(lines)), "comment": b"# comment\n" + self.manifest,
            "one space": self.manifest.replace(b"  ", b" "),
            "path": self.manifest.replace(b"  secret", b"  ./secret"),
            "uppercase": self.manifest.upper(),
            "other version": self.manifest.replace(b"v1.0.0", b"v9.9.9"),
            "windows without exe": self.manifest.replace(b".exe", b""),
            "unix with exe": self.manifest.replace(b"linux-amd64\n", b"linux-amd64.exe\n"),
            "six binaries only": b"".join(line for line in lines if b"desktop.mcpb" not in line and b"server.json" not in line),
            "checksum hashes itself": self.manifest + b"0" * 64 + b"  " + MANIFEST.encode() + b"\n",
        }
        for name, content in invalid.items():
            with self.subTest(name=name):
                (self.assets / MANIFEST).write_bytes(content)
                self.assert_denied(self.script("verify-release.sh", "--checksums", self.assets))

    def test_changed_checksum_asset_or_checkout_manifest_denies(self):
        (self.assets / MANIFEST).write_bytes(self.manifest + b"\n")
        self.assert_denied(self.verify())
        (self.assets / MANIFEST).write_bytes(self.manifest)
        (self.repo / "dist" / MANIFEST).write_bytes(self.manifest.replace(b"a", b"b", 1))
        self.assert_denied(self.verify())

    def test_invalid_provenance_and_authenticated_identity_denies(self):
        for mode in ("repo", "workflow", "source", "ref", "issuer", "candidate", "subject",
                     "digest", "duplicate", "malformed-subject", "predicate", "empty", "json"):
            with self.subTest(mode=mode):
                self.env["GH_MODE"] = mode
                self.assert_denied(self.verify())

    def test_wrong_tag_target_denies(self):
        self.git("tag", "-f", "-a", TAG, self.source, "-m", "wrong target")
        self.assert_denied(self.verify())

    def test_lightweight_tag_denies(self):
        self.git("tag", "-d", TAG)
        self.git("tag", TAG)
        self.assert_denied(self.verify())

    def tag_check_steps(self):
        release = workflow_jobs("release.yml")
        plugin = workflow_jobs("plugin.yml")
        return [(name, workflow_step(release[name], "Restore and check annotated release tag"))
                for name in ("release-repro", "release-verify", "release-publish")] + [
                    (name, workflow_step(plugin[name],
                                         "Require final checksum commit C for published verification"))
                    for name in ("plugin-install-linux", "plugin-install-macos")]

    def tag_origin(self):
        origin = self.base / "origin.git"
        subprocess.run(["git", "clone", "--quiet", "--bare", str(self.repo), str(origin)],
                       env=self.env, check=True, capture_output=True)
        self.git("remote", "add", "origin", str(origin))
        self.env.update(GITHUB_SHA=self.final, GITHUB_REF="refs/tags/" + TAG,
                        RELEASE_TAG=TAG, RELEASE_COMMIT=self.final)
        self.git("checkout", "-q", "--detach", self.final)
        return origin

    def run_tag_step(self, step):
        return subprocess.run(["sh", "-eu", "-c", step], cwd=self.repo, env=self.env,
                              capture_output=True, text=True)

    def test_tag_jobs_restore_checkout_clobbered_annotated_tag(self):
        original = self.git("rev-parse", "refs/tags/" + TAG)
        origin = self.tag_origin()
        for name, step in self.tag_check_steps():
            with self.subTest(job=name):
                # Reproduce checkout's tag-push refspec: commit SHA replaces tag object.
                self.git("fetch", "--no-tags", "--force", "origin",
                         self.final + ":refs/tags/" + TAG)
                self.assertEqual(self.git("cat-file", "-t", "refs/tags/" + TAG), "commit")
                self.assert_denied(self.verify())
                self.assert_ok(self.run_tag_step(step))
                self.assertEqual(self.git("rev-parse", "refs/tags/" + TAG), original)
                self.assert_ok(self.verify())
        remote = subprocess.check_output(["git", "--git-dir", str(origin), "rev-parse",
                                          "refs/tags/" + TAG], env=self.env).decode().strip()
        self.assertEqual(remote, original, "restoration must not change the remote tag")

    def test_tag_jobs_reject_remote_lightweight_tag(self):
        self.git("tag", "-f", TAG, self.final)
        self.tag_origin()
        for name, step in self.tag_check_steps():
            with self.subTest(job=name):
                self.assert_denied(self.run_tag_step(step))

    def test_tag_jobs_reject_remote_annotated_tag_at_wrong_commit(self):
        self.git("tag", "-f", "-a", TAG, self.source, "-m", "wrong target")
        self.tag_origin()
        for name, step in self.tag_check_steps():
            with self.subTest(job=name):
                self.assert_denied(self.run_tag_step(step))

    def test_wrong_or_short_source_denies(self):
        for sha in (self.source, self.final[:12], "f" * 40):
            self.assert_denied(self.script("verify-release.sh", self.assets, sha))

    def test_exact_source_boundary_and_shared_epoch(self):
        self.assert_ok(self.script("verify-release.sh", "--check-source", self.source, self.final))
        result = self.script("verify-release.sh", "--source")
        self.assert_ok(result)
        self.assertEqual(result.stdout.strip(), self.source)

    def test_historical_manifest_does_not_select_the_patch_source(self):
        for historical in HISTORICAL_MANIFESTS:
            with self.subTest(manifest=historical):
                self.assertEqual((self.repo / historical).read_bytes(), (ROOT / historical).read_bytes())
        self.assertEqual(self.git("diff-tree", "--no-commit-id", "--name-status", "-r",
                                  self.source, self.final), "A\t" + "dist/" + MANIFEST)
        self.assert_ok(self.script("verify-release.sh", "--check-source", self.source, self.final))
        self.assertEqual(self.script("verify-release.sh", "--source").stdout.strip(), self.source)
        self.git("checkout", "-q", "--detach", self.source)
        for historical in HISTORICAL_MANIFESTS:
            with self.subTest(manifest=historical):
                self.assertEqual((self.repo / historical).read_bytes(), (ROOT / historical).read_bytes())
        result = self.script("verify-release.sh", "--source")
        self.assert_ok(result)
        self.assertEqual(result.stdout.strip(), self.source)

    def test_nonmanifest_input_drift_denies(self):
        for name in ("source.go", ".github/workflows/release.yml", "README.md", "plugin.json",
                     *HISTORICAL_MANIFESTS):
            with self.subTest(name=name):
                self.git("checkout", "-q", "--detach", self.source)
                path = self.repo / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("changed input\n")
                (self.repo / "dist").mkdir(exist_ok=True)
                (self.repo / "dist" / MANIFEST).write_bytes(self.manifest)
                bad_final = self.save("bad checksum commit")
                self.assert_denied(self.script("verify-release.sh", "--check-source", self.source, bad_final))

    def test_source_and_checksum_must_be_adjacent(self):
        self.assert_denied(self.script("verify-release.sh", "--check-source", self.final, self.final))
        (self.repo / "other").write_text("extra commit\n")
        later = self.save("extra commit")
        self.assert_denied(self.script("verify-release.sh", "--check-source", self.source, later))

    def test_existing_manifest_change_is_not_a_new_checksum_boundary(self):
        (self.repo / "dist" / MANIFEST).write_bytes(self.manifest + b"\n")
        later = self.save("changed existing checksum manifest")
        self.assert_denied(self.script("verify-release.sh", "--check-source", self.final, later))
        self.assert_denied(self.script("verify-release.sh", "--source"))

    def test_fixture_marker_cannot_ship(self):
        self.git("checkout", "-q", "--detach", self.source)
        (self.repo / ".secret-release-test-fixture").write_bytes(b"")
        self.save("fixture must not ship")
        self.assert_denied(self.script("verify-release.sh", "--source"))

    def bundles(self):
        directory = self.base / "bundles"
        directory.mkdir()
        for name in NAMES + [MANIFEST]:
            digest = hashlib.sha256((self.assets / name).read_bytes()).hexdigest()
            (directory / ("sha256:" + digest + ".jsonl")).write_text("synthetic bundle " + digest + "\n")
        return directory

    def test_bundle_verification_keeps_authenticated_trust_policy(self):
        bundles = self.bundles()
        (bundles / "trusted_root.jsonl").write_text("untrusted supplied root\n")
        self.assert_ok(self.verify("--bundle-dir", bundles))
        last = json.loads(Path(self.env["GH_CALLS"]).read_text().splitlines()[-1])
        self.assertIn("--bundle", last)
        self.assertNotIn("--custom-trusted-root", last)
        self.assert_denied(self.verify("--offline"))
        for bundle in bundles.glob("sha256:*.jsonl"):
            bundle.unlink()
        self.assert_denied(self.verify("--bundle-dir", bundles))

    def test_workflow_bundle_transport_round_trip(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text()

        def run_step(name, cwd):
            match = re.search(r"^      - name: " + re.escape(name)
                              + r"\n.*?^        run: \|\n((?:          [^\n]*\n)+)",
                              workflow, re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(match, name)
            result = subprocess.run(["sh", "-eu", "-c", textwrap.dedent(match[1])],
                                    cwd=cwd, env=self.env, capture_output=True, text=True)
            self.assert_ok(result)

        self.env.update(GITHUB_SHA=self.final, RUNNER_TEMP=str(self.base))
        assets = self.repo / "assets"
        shutil.copytree(self.assets, assets)
        run_step("Verify final C, tag, certificate, workflow and all nine subjects", self.repo)
        bundles = {path.name: path.read_bytes() for path in assets.glob("sha256:*.jsonl")}
        self.assertEqual(len(bundles), 9)
        for name in bundles:
            self.assertRegex(name, r"^sha256:[0-9a-f]{64}\.jsonl$")

        # Match upload-artifact's validateFilePath restrictions, including colon.
        forbidden = set('\":<>|*?\r\n')
        self.assertTrue(any(set(name) & forbidden for name in bundles))
        run_step("Encode bundle names for artifact transport", self.repo)
        upload = re.search(r"name: release-verified\n          path: (\S+)", workflow)
        self.assertIsNotNone(upload)
        upload_dir = self.repo / upload[1]
        for path in upload_dir.rglob("*"):
            self.assertFalse(set(str(path.relative_to(upload_dir))) & forbidden, path)
        self.assertEqual(sorted(path.name for path in upload_dir.iterdir()),
                         sorted(NAMES + [MANIFEST]
                                + [name.replace("sha256:", "sha256-", 1) for name in bundles]))

        # Model upload/download into a fresh job, then execute the actual restore step.
        approved = self.base / "approved job"
        approved.mkdir()
        downloaded = approved / "assets"
        shutil.copytree(upload_dir, downloaded)
        run_step("Restore gh bundle names after artifact transport", approved)
        self.assertEqual({path.name: path.read_bytes() for path in downloaded.glob("sha256:*.jsonl")},
                         bundles)
        Path(self.env["GH_CALLS"]).unlink()
        self.assert_ok(self.script("verify-release.sh", downloaded, self.final,
                                   "--bundle-dir", downloaded))
        calls = [json.loads(line) for line in Path(self.env["GH_CALLS"]).read_text().splitlines()]
        self.assertEqual(len(calls), 9)
        for call in calls:
            bundle = Path(call[call.index("--bundle") + 1])
            # The verifier resolves paths physically, e.g. macOS /var -> /private/var.
            self.assertEqual(bundle.parent.resolve(), downloaded.resolve())
            self.assertIn(bundle.name, bundles)

        # A renamed bundle is not enough: verification must consume its intact payload.
        bundle.write_text("corrupt transported bundle\n")
        self.assert_denied(self.script("verify-release.sh", downloaded, self.final,
                                       "--bundle-dir", downloaded))

    def draft_step(self, mode):
        self.env.update(GITHUB_SHA=self.final, RUNNER_TEMP=str(self.base), GH_MODE=mode,
                        GH_RELEASE_ASSETS=str(self.base / "draft release"))
        assets = self.repo / "assets"
        shutil.copytree(self.assets, assets)
        for bundle in self.bundles().iterdir():
            shutil.copyfile(bundle, assets / bundle.name)
        step = workflow_step(workflow_jobs("release.yml")["release-publish"],
                             "Reverify approved assets and create draft only")
        return self.run_tag_step(step)

    def test_workflow_draft_portable_names_and_final_reverification(self):
        self.assert_ok(self.draft_step("valid"))
        uploaded = Path(self.env["GH_RELEASE_ASSETS"])
        self.assertEqual(len(list(uploaded.glob("sha256-*.jsonl"))), 9)
        self.assertFalse(list(uploaded.glob("sha256:*.jsonl")))
        calls = [json.loads(line) for line in Path(self.env["GH_CALLS"]).read_text().splitlines()]
        self.assertEqual([call[:2] for call in calls],
                         [["attestation", "verify"]] * 9
                         + [["release", "create"], ["release", "download"]]
                         + [["attestation", "verify"]] * 9)

    def test_workflow_repro_rejects_self_consistent_but_different_payloads(self):
        first, second = self.repo / "artifacts-a", self.repo / "artifacts-b"
        shutil.copytree(self.assets, first)
        shutil.copytree(self.assets, second)
        self.env["EVENT_NAME"] = "push"
        step = workflow_step(workflow_jobs("release.yml")["release-repro"],
                             "Compare all eight payloads and sorted checksum manifest")
        self.assert_ok(self.run_tag_step(step))
        for name in NAMES:
            with self.subTest(name=name):
                path = second / name
                original = path.read_bytes()
                path.write_bytes(b"self-consistent but independently different " + original)
                data = b"".join(hashlib.sha256((second / payload).read_bytes()).hexdigest().encode()
                                + b"  " + payload.encode() + b"\n" for payload in NAMES)
                (second / MANIFEST).write_bytes(data)
                self.assert_ok(self.script("verify-release.sh", "--checksums", second))
                self.assert_denied(self.run_tag_step(step))
                path.write_bytes(original)
                (second / MANIFEST).write_bytes(self.manifest)

    def test_workflow_draft_changed_uploaded_bytes_denies(self):
        self.assert_denied(self.draft_step("corrupt-draft"))

    def test_workflow_draft_extra_download_denies(self):
        self.assert_denied(self.draft_step("extra-draft"))

    def test_workflow_draft_missing_download_denies(self):
        self.assert_denied(self.draft_step("missing-draft"))

    def test_build_frozen_environment_names_flags_and_source_epoch(self):
        self.git("checkout", "-q", "--detach", self.source)
        self.env.update(GOFLAGS="-tags=secretstub", GOAMD64="v4", GOARM64="v9.0",
                        CGO_ENABLED="1", SOURCE_DATE_EPOCH="0", GOTOOLCHAIN="auto")
        output = self.base / "build output"
        self.assert_ok(self.script("build-release.sh", output))
        self.assertEqual(sorted(path.name for path in output.iterdir()), sorted(NAMES + [MANIFEST]))
        self.assert_ok(self.script("verify-release.sh", "--checksums", output))
        calls = [json.loads(line) for line in Path(self.env["GO_CALLS"]).read_text().splitlines()]
        self.assertEqual(len(calls), 6)
        self.assertEqual({call["SOURCE_DATE_EPOCH"] for call in calls},
                         {self.git("show", "-s", "--format=%ct", self.source)})

    def test_build_rejects_nonempty_output_and_wrong_toolchain(self):
        self.assert_denied(self.script("build-release.sh", self.assets))
        for version in ("go1.26.10", "go1.27.4", "go1.27.6"):
            with self.subTest(version=version):
                self.env["FAKE_GO_VERSION"] = version
                result = self.script("build-release.sh", self.base / version)
                self.assert_denied(result)
                self.assertIn("release builds require Go 1.27.5", result.stderr)
                self.assertFalse(Path(self.env["GO_CALLS"]).exists())

    def test_build_rejects_unpinned_packaging_tools_before_compilation(self):
        for name, value in (("FAKE_NODE_VERSION", "v26.10.0"), ("FAKE_NPM_VERSION", "11.19.1"),
                            ("FAKE_PYTHON_VERSION", "Python 3.14.8")):
            with self.subTest(tool=name):
                self.env[name] = value
                result = self.script("build-release.sh", self.base / name)
                self.assert_denied(result)
                self.assertIn("release packaging requires", result.stderr)
                self.assertFalse(Path(self.env["GO_CALLS"]).exists())
                del self.env[name]

    def test_compiler_failure_does_not_produce_an_accepted_manifest(self):
        self.env["GO_FAIL_BUILD"] = "1"
        output = self.base / "failed-build"
        self.assert_denied(self.script("build-release.sh", output))
        self.assertFalse((output / MANIFEST).exists())

    def test_complete_artifact_contract_and_missing_new_payloads(self):
        self.assertEqual(len(BINARY_NAMES), 6)
        self.assertEqual(len(NAMES), 8)
        self.assertEqual([name for name in BINARY_NAMES if "windows" in name],
                         ["secret-" + TAG + "-windows-" + arch + ".exe" for arch in ("amd64", "arm64")])
        for name in NAMES:
            with self.subTest(name=name):
                path = self.assets / name
                content = path.read_bytes()
                path.unlink()
                self.assert_denied(self.verify())
                path.write_bytes(content)
        self.assertFalse(Path(self.env["GH_CALLS"]).exists())

    def test_unexpected_release_inputs_deny(self):
        for name in ("unexpected.exe", "server.json.old", "sha256-" + "0" * 64 + ".jsonl"):
            with self.subTest(name=name):
                path = self.assets / name
                path.write_bytes(b"unexpected")
                self.assert_denied(self.script("verify-release.sh", "--checksums", self.assets))
                path.unlink()

    def test_portable_bundles_verify_without_colon_paths(self):
        bundles = self.bundles()
        for path in bundles.iterdir():
            path.rename(path.with_name(path.name.replace("sha256:", "sha256-", 1)))
        self.assert_ok(self.verify("--bundle-dir", bundles))
        calls = [json.loads(line) for line in Path(self.env["GH_CALLS"]).read_text().splitlines()]
        self.assertEqual(len(calls), 9)
        self.assertTrue(all(Path(call[call.index("--bundle") + 1]).name.startswith("sha256-")
                            for call in calls))
        digest = hashlib.sha256((self.assets / NAMES[0]).read_bytes()).hexdigest()
        (bundles / ("sha256:" + digest + ".jsonl")).write_bytes(b"ambiguous")
        self.assert_denied(self.verify("--bundle-dir", bundles))

    def test_untracked_nested_and_symlink_fixture_markers_deny(self):
        parent = self.repo / "nested"
        parent.mkdir()
        marker = parent / ".secret-release-test-fixture"
        marker.symlink_to(self.base / "missing")
        self.assert_denied(self.script("verify-release.sh", "--source"))
        self.save("nested marker must not ship")
        marker.unlink()
        self.assert_denied(self.script("verify-release.sh", "--source"))

    def test_assembly_failures_and_partial_manifests_never_succeed(self):
        self.git("checkout", "-q", "--detach", self.source)
        for mode in ("PACKAGE_FAIL", "MANIFEST_FAIL", "MANIFEST_TRUNCATE", "MANIFEST_EXTRA"):
            with self.subTest(mode=mode):
                self.env[mode] = "1"
                output = self.base / mode
                self.assert_denied(self.script("build-release.sh", output))
                if mode in ("PACKAGE_FAIL", "MANIFEST_FAIL"):
                    self.assertFalse((output / MANIFEST).exists())
                else:
                    self.assert_denied(self.script("verify-release.sh", "--checksums", output))
                del self.env[mode]

    def test_missing_lipo_fails_before_compilation(self):
        (self.tools / "lipo").unlink()
        # Ensure this is independent of whether the test host has native lipo.
        restricted = self.base / "missing-lipo-tools"
        restricted.mkdir()
        for name in ("go", "node", "npm", "dirname", "mkdir", "git", "python3", "sh"):
            (restricted / name).symlink_to(shutil.which(name, path=self.env["PATH"]))
        self.env["PATH"] = str(restricted)
        result = self.script("build-release.sh", self.base / "missing-lipo")
        self.assert_denied(result)
        self.assertIn("missing lipo", result.stderr)
        self.assertFalse(Path(self.env["GO_CALLS"]).exists())

    def test_build_at_C_matches_S_bytes_and_epoch(self):
        self.git("checkout", "-q", "--detach", self.source)
        first = self.base / "source-build"
        self.assert_ok(self.script("build-release.sh", first))
        (self.repo / "dist").mkdir(exist_ok=True)
        (self.repo / "dist" / MANIFEST).write_bytes((first / MANIFEST).read_bytes())
        final = self.save("reproduced checksum C")
        self.assert_ok(self.script("verify-release.sh", "--check-source", self.source, final))
        second = self.base / "checksum-build"
        self.assert_ok(self.script("build-release.sh", second))
        self.assertEqual({path.name: path.read_bytes() for path in first.iterdir()},
                         {path.name: path.read_bytes() for path in second.iterdir()})
        calls = [json.loads(line) for line in Path(self.env["GO_CALLS"]).read_text().splitlines()]
        self.assertEqual(len(calls), 12)
        self.assertEqual({call["SOURCE_DATE_EPOCH"] for call in calls},
                         {self.git("show", "-s", "--format=%ct", self.source)})

    def test_build_at_C_rejects_manifest_not_reproduced(self):
        result = self.script("build-release.sh", self.base / "different-build")
        self.assert_denied(result)

    def test_historical_rehearsal_keeps_exact_four_binary_contract(self):
        self.git("checkout", "-q", "--detach", self.source)
        legacy_tag = "v0.2.2"
        legacy_manifest = "checksums-" + legacy_tag + ".txt"
        names = sorted("secret-" + legacy_tag + "-" + system + "-" + arch
                       for system in ("linux", "darwin") for arch in ("amd64", "arm64"))
        assets = self.base / "historical-assets"
        assets.mkdir()
        for name in names:
            (assets / name).write_bytes(name.encode())
        data = b"".join(hashlib.sha256((assets / name).read_bytes()).hexdigest().encode()
                        + b"  " + name.encode() + b"\n" for name in names)
        (assets / legacy_manifest).write_bytes(data)
        (self.repo / "dist").mkdir(exist_ok=True)
        (self.repo / "dist" / legacy_manifest).write_bytes(data)
        final = self.save("historical checksum C")
        self.git("tag", "-a", legacy_tag, "-m", "historical identity")
        self.env["EXPECTED_COMMIT"] = final
        # Same mechanical substitution as the rehearsal, only in disposable code.
        verify = self.repo / "scripts/verify-release.sh"
        verify.write_text(verify.read_text().replace("1.0.0", "0.2.2"))
        (self.tools / "gh").write_text(GH.replace("1.0.0", "0.2.2"))
        self.assert_ok(self.script("verify-release.sh", assets, final))
        calls = Path(self.env["GH_CALLS"]).read_text().splitlines()
        self.assertEqual(len(calls), 5, "old subjects are not Windows/MCPB evidence")
        (assets / "secret-v0.2.2-windows-amd64.exe").write_bytes(b"not historical")
        self.assert_denied(self.script("verify-release.sh", "--checksums", assets))

    def test_candidate_source_selection(self):
        self.git("checkout", "-q", "--detach", self.source)
        result = self.script("verify-release.sh", "--source")
        self.assert_ok(result)
        self.assertEqual(result.stdout.strip(), self.source)


class WorkflowTest(unittest.TestCase):
    def test_standalone_latest_and_script_url_release_identity(self):
        for name in ('install.sh', 'install.ps1'):
            source = (ROOT / name).read_text()
            self.assertIn('https://github.com/avhn/secret/releases/latest', source)
            self.assertNotIn(VERSION, source)
            self.assertIn('commit pinning was removed', source)
            self.assertNotIn('Confirm-Attestation', source)
        for name in ('README.md', 'docs/setup.md'):
            source = (ROOT / name).read_text()
            urls = re.findall(r'https://raw\.githubusercontent\.com/avhn/secret/([^/]+)/install\.(?:sh|ps1)', source)
            self.assertEqual(urls, ['v' + VERSION, 'v' + VERSION])

    def test_pages_deploys_only_by_dispatch_and_pull_request_ci_validates_the_site(self):
        pages = (ROOT / ".github/workflows/pages.yml").read_text()
        triggers = re.search(r"^on:\n((?:[ \t]+.*\n)+)", pages, re.MULTILINE).group(1)
        self.assertEqual(triggers.strip(), "workflow_dispatch:")
        self.assertNotIn("push:", pages)
        self.assertIn("    if: github.ref == 'refs/heads/main'\n", workflow_jobs("pages.yml")["deploy"])
        validation = ("python3 -I scripts/site/validate.py --self-test",
                      "python3 -I scripts/site/validate.py\n",
                      "python3 -I scripts/site/generate_social.py --check")
        for command in validation:
            self.assertIn(command, pages)
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("pull_request:", ci)
        lint = workflow_jobs("ci.yml")["lint"]
        for command in validation:
            self.assertIn(command, lint)

    def test_bash_baselines_resolve_physical_identity(self):
        for name in ("secret", "backends", "keychain", "libsecret"):
            source = (ROOT / ("tests/test-" + name + ".sh")).read_text()
            self.assertIn('ROOT="$(cd -P ', source)
            self.assertIn('SECRET="$(cd -P ', source)
            self.assertIn('if [[ "$SECRET" -ef "$ROOT/compat/secret" ]]; then', source)
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertNotIn('SECRET_CLI="$GITHUB_WORKSPACE/compat/secret"', ci)
        # The inventory check runs the suite itself and requires the provider.
        self.assertNotIn('tests/test-keychain.sh', ci)
        self.assertIn('[[ "$suite" == keychain ]] && require_keychain=1',
                      (ROOT / "tests/inventory.sh").read_text())
        self.assertIn('BASH_BIN=/bin/bash /bin/bash tests/inventory.sh --check --suite keychain', ci)

    def test_release_publishes_written_notes(self):
        notes = (ROOT / "docs/releases" / (TAG + ".md")).read_text()
        self.assertTrue(notes.startswith("# Secret " + VERSION + "\n"))
        for heading in ("\n## Highlights\n", "\n## Upgrade\n"):
            self.assertIn(heading, notes)
        self.assertNotRegex(notes, "[\u2013\u2014]|(?i:todo|tbd)")
        self.assertIn("### " + VERSION + " ", (ROOT / "CHANGELOG.md").read_text())

    def test_ci_scope_never_skips_what_a_change_can_break(self):
        def run(*arguments, paths=(), cwd=None):
            result = subprocess.run(["sh", ROOT / "scripts/ci-scope.sh", *arguments], cwd=cwd,
                                    input="".join(path + "\n" for path in paths),
                                    capture_output=True, text=True, check=True)
            return tuple(line.split("=")[1] == "true" for line in result.stdout.splitlines())

        prose, code, everything = (False, False), (True, False), (True, True)
        for paths, expected in (
                (("README.md", "docs/usage.md", "site/index.html"), prose),
                (("docs/usage.md", "internal/cli/cli.go"), code),
                (("scripts/build-release.sh",), code),
                (("unknown/new-directory/file",), code),
                (("packaging/README.md",), code),
                (("hooks/guard-secrets",), everything),
                (("internal/hook/policy/git.go",), everything),
                (("tests/test-codex.sh",), everything),
                (("scripts/ci-ripgrep.sh",), everything),
                (("go.sum",), everything),
                ((), everything)):
            with self.subTest(paths=paths):
                self.assertEqual(run("paths", paths=paths), expected)
        self.assertEqual(run("all"), everything)
        with tempfile.TemporaryDirectory(prefix="scope-") as temporary:
            root, passed = Path(temporary) / "tree", Path(temporary) / "passed"
            root.mkdir()
            passed.write_text("")

            def git(*arguments):
                return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.test",
                                       "-c", "commit.gpgsign=false", *arguments], cwd=root,
                                      capture_output=True, text=True, check=True).stdout.strip()

            def commit(files, remove=()):
                for name in remove:
                    (root / name).unlink()
                for name, content in files.items():
                    (root / name).parent.mkdir(parents=True, exist_ok=True)
                    (root / name).write_text(content)
                git("add", "-A")
                git("commit", "-q", "-m", "synthetic")
                return git("rev-parse", "HEAD")

            git("init", "-q")
            start = commit({"README.md": "a\n", "hooks/a\tb": "one\ntwo\nthree\n"})
            guard = commit({"hooks/extra": "x\n"})
            git("checkout", "-q", start)
            document = commit({"docs/a.md": "x\n"})
            renamed = commit({"docs/a\tb": "one\ntwo\nthree\n"}, remove=["hooks/a\tb"])
            self.assertEqual(run("pull_request", start, document, cwd=root), prose)
            self.assertEqual(run("pull_request", guard, document, cwd=root), prose)
            # Both sides of a rename count, whatever characters the names have.
            self.assertEqual(run("pull_request", document, renamed, cwd=root), everything)
            # A forced push that drops a guard file changes the guard.
            self.assertEqual(run("push", guard, document, passed, cwd=root), everything)
            self.assertEqual(run("push", start, document, passed, cwd=root), prose)
            # On main only lanes that really ran on this tree are dropped.
            for names, expected in ((("lint", "scope"), everything), ((), everything),
                                    (("go (ubuntu-latest)",), (False, True)),
                                    (("go (ubuntu-latest)", "guard (ubuntu-latest)"), prose)):
                passed.write_text("".join(name + "\n" for name in names))
                with self.subTest(passed=names):
                    self.assertEqual(run("push", start, guard, passed, cwd=root), expected)
            for unknown in ("0" * 40, "1" * 40):
                self.assertEqual(run("push", unknown, document, passed, cwd=root), everything)
        jobs = workflow_jobs("ci.yml")
        self.assertIn("release/*) set -- all", jobs["scope"])
        self.assertIn("        shell: bash\n", jobs["scope"])
        # Main reuses results only from a run that tested the tree it pushes.
        self.assertIn('select(any(.jobs[].steps[]; .name == "Tested the head tree" and .conclusion == "success"))',
                      jobs["scope"])
        self.assertIn("      - name: Tested the head tree\n        if: steps.scope.outputs.exact == 'true'\n",
                      jobs["scope"])
        for name in ("go", "guard"):  # The matrix that names the lane's job.
            self.assertRegex(jobs[name], r"(?s)matrix:.*ubuntu-latest")
            self.assertIn("    name: " + name + " (${{ matrix.os }})\n", jobs[name])
        for name, job in jobs.items():
            if "    runs-on:" not in job:
                continue  # The trigger block parses like a job.
            if name in ("scope", "lint"):
                self.assertNotIn("needs:", job)
            else:
                lane = "guard" if name == "guard" else "code"
                self.assertIn("    if: needs.scope.outputs." + lane + " == 'true'\n", job)

    def test_pull_requests_replace_superseded_runs_but_tags_never_cancel(self):
        for name in ("release.yml", "plugin.yml"):
            workflow = (ROOT / ".github/workflows" / name).read_text()
            self.assertIn("  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n", workflow)
            self.assertIn("    paths: ['**', '!docs/**', '!site/**', '!resources/**', '!*.md', "
                          "'docs/releases/**']\n", workflow)

    def test_version_bump_moves_identities_and_keeps_history(self):
        with tempfile.TemporaryDirectory(prefix="bump-") as temporary:
            root = Path(temporary)
            files = {
                "scripts/verify-release.sh": 'VERSION = "1.2.3"\n',
                "README.md": "v1.2.3/install.sh and 11.2.3 and v1.2.3-rc1 and v1.2.30 and v1.2.41 and 1.2.3.4. End 1.2.3.\r\n",
                "tests/test-install.sh": "next:1.2.4 pin:1.2.3\n",
                "CHANGELOG.md": "### 1.2.3\n",
                "docs/design/plan.md": "since v1.2.3\n",
                "docs/releases/v1.2.3.md": "# Secret 1.2.3\n",
                "dist/checksums-v1.2.3.txt": "secret-v1.2.3-linux-amd64\n",
                "go.sum": "example.test/module v1.2.3 h1:synthetic\n"}
            for name, content in files.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_bytes(content.encode())
            (root / "scripts/bump-version.py").write_bytes((ROOT / "scripts/bump-version.py").read_bytes())
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)

            def bump(*arguments):
                return subprocess.run([sys.executable, "-I", root / "scripts/bump-version.py", *arguments],
                                      capture_output=True, text=True)

            for bad in ("1.2.3", "1.2.2", "1.3", "v1.3.0", "01.3.0"):
                self.assertNotEqual(bump(bad).returncode, 0, bad)
            moved = ["README.md", "scripts/verify-release.sh", "tests/test-install.sh"]
            self.assertEqual(bump("1.3.0", "--dry-run").stdout.split(), moved)
            self.assertEqual((root / "README.md").read_bytes().decode(), files["README.md"])
            self.assertEqual(bump("1.3.0").stdout.split(), moved)
            self.assertEqual((root / "README.md").read_bytes(),
                             b"v1.3.0/install.sh and 11.2.3 and v1.3.0-rc1 and v1.2.30 and v1.2.41 and 1.2.3.4. End 1.3.0.\r\n")
            self.assertEqual((root / "tests/test-install.sh").read_text(), "next:1.3.1 pin:1.3.0\n")
            self.assertEqual((root / "scripts/verify-release.sh").read_text(), 'VERSION = "1.3.0"\n')
            for name in set(files) - set(moved):
                self.assertEqual((root / name).read_bytes().decode(), files[name], name)

    def test_macos_plugin_verifies_pinned_shellcheck_before_extraction(self):
        job = workflow_jobs("plugin.yml")["plugin-install-macos"]
        step = workflow_step(job, "Install ShellCheck")
        self.assertNotIn("brew install shellcheck", step)
        self.assertRegex(step, r"(?m)^version=v\d+\.\d+\.\d+$")
        for runner, arch in (("X64", "x86_64"), ("ARM64", "aarch64")):
            with self.subTest(runner=runner):
                self.assertRegex(step, rf"{runner}\)\s+arch={arch}\s+sha256=[0-9a-f]{{64}}\s+;;")
        self.assertLess(step.index("shasum -a 256 -c"), step.index("tar -xzf"))
        self.assertLess(step.index("tar -xzf"), step.index("$GITHUB_PATH"))

    def test_plugin_stage_selection_supports_historical_release_trees(self):
        workflow = (ROOT / ".github/workflows/plugin.yml").read_text()
        selectors = re.findall(r"stage=\"\$\(python3 -I -c '([^']+)'\)\"", workflow)
        self.assertEqual(len(selectors), 5)
        self.assertEqual(len(set(selectors)), 1)
        cases = [('choices=("cli-only", "m4.1")', "v1.0.0", "cli-only"),
                 ('choices=("m4", "m4.1", "v0.3.4")', "v0.3.4", "v0.3.4"),
                 ('choices=("m4", "m4.1")', "v0.2.3", "m4")]
        with tempfile.TemporaryDirectory(prefix="plugin-stage-") as temporary:
            root = Path(temporary)
            (root / "tests").mkdir()
            (root / "testdata/plugin").mkdir(parents=True)
            for source, tag, expected in cases:
                with self.subTest(tag=tag, expected=expected):
                    # Documentation may mention a stage the historical parser
                    # does not accept. Select actual choices, not source substrings.
                    script = ('import argparse\nparser = argparse.ArgumentParser()\n'
                              'parser.add_argument("--stage", ' + source + ')\n'
                              '# unsupported documentation: "cli-only" "v0.2.3"\n'
                              'parser.parse_args()\n')
                    (root / "tests/test-plugin.py").write_text(script)
                    (root / "testdata/plugin/contracts.json").write_text(json.dumps({"tag": tag}))
                    result = subprocess.run([sys.executable, "-I", "-c", selectors[0]],
                                            cwd=root, capture_output=True, text=True, check=True)
                    self.assertEqual(result.stdout.strip(), expected)

    def test_cli_only_stage_keeps_bash_hooks_and_asset_grammar(self):
        contract = json.loads((ROOT / "testdata/plugin/contracts.json").read_text())
        self.assertEqual(contract["cli_stage"], "cli-only")
        self.assertEqual(contract["cli_launcher"], "bin/secret")
        self.assertEqual(contract["bash_compat"], "compat/secret")
        workflow = (ROOT / ".github/workflows/plugin.yml").read_text()
        self.assertIn('--stage "$stage"', workflow)
        self.assertNotIn("--stage m4.1", workflow)
        self.assertIn('sh -n "$cli"', workflow)
        self.assertEqual(workflow.count("if [ -f bin/secret-go ]; then cli=bin/secret-go; fi"), 2)
        self.assertIn("secret-v1.0.0-windows-amd64.exe", contract["assets"])
        for name in ("hooks/hooks.json", ".codex-plugin/hooks.json", "codex/hooks.json"):
            hooks = (ROOT / name).read_text()
            self.assertIn("guard-secrets", hooks)
            self.assertNotIn("guard-go", hooks)
            self.assertNotIn("onFailure", hooks)

    def test_bounded_fuzz_steps_use_the_uniform_pinned_toolchain(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertIn("\nenv:\n  GOTOOLCHAIN: local\n", workflow)
        job = workflow_jobs("ci.yml")["go"]
        self.assertIn('go-version: "1.27.5"', job)
        steps = re.split(r"^      - ", job, flags=re.MULTILINE)[1:]
        fuzz_names = {"Bounded feature fuzzing", "Bounded age fuzzing"}
        found = set()
        for step in steps:
            name = step.splitlines()[0].removeprefix("name: ")
            with self.subTest(step=name):
                if name in fuzz_names:
                    found.add(name)
                    self.assertIn("        if: runner.os == 'Linux'\n", step)
                    self.assertNotIn("GOTOOLCHAIN:", step)
                    self.assertNotIn("continue-on-error", step)
                    commands = [line.strip() for line in step.splitlines() if "go test " in line]
                    for command in commands:
                        self.assertTrue(command.endswith(" -fuzztime=15s -parallel=2"))
                else:
                    self.assertNotIn("go1.27.5", step)
        self.assertEqual(found, fuzz_names)
        self.assertNotRegex(workflow, r"GOTOOLCHAIN: (?!local\b)")
        for target in ("FuzzMetadataSelection", "FuzzPrivateImporterJSON", "FuzzMCPProtocol",
                       "FuzzAgeEnvelope", "FuzzAgeDecrypt", "FuzzAgeKeyFiles"):
            self.assertEqual(job.count(target), 1, target)

    def test_current_workflow_toolchains_match_the_module_and_release_pin(self):
        self.assertIn("\ngo 1.27.5\n", (ROOT / "go.mod").read_text())
        for filename in ("ci.yml", "plugin.yml", "release.yml", "host-hooks.yml"):
            for name, job in workflow_jobs(filename).items():
                versions = re.findall(r"go-version: ['\"]([^'\"]+)['\"]", job)
                for version in versions:
                    with self.subTest(workflow=filename, job=name):
                        # The dead-tag source build must keep its historical toolchain.
                        historical = (filename, name) == ("release.yml", "release-rehearsal")
                        expected = "1.26.10" if historical else "1.27.5"
                        self.assertEqual(version, expected)
                self.assertNotRegex(job, r"GOTOOLCHAIN: (?!local\b)")

    def test_every_tag_check_follows_explicit_annotated_tag_restoration(self):
        for filename, names in (
                ("release.yml", ("release-repro", "release-verify", "release-publish")),
                ("plugin.yml", ("plugin-install-linux", "plugin-install-macos"))):
            if filename == "release.yml":
                fetch = 'git fetch --no-tags --force origin "refs/tags/v1.0.0:refs/tags/v1.0.0"'
                tag_type = 'git cat-file -t refs/tags/v1.0.0'
                peel = "git rev-parse 'refs/tags/v1.0.0^{commit}'"
                final = "$GITHUB_SHA"
            else:
                fetch = 'git fetch --no-tags --force origin "refs/tags/$RELEASE_TAG:refs/tags/$RELEASE_TAG"'
                tag_type = 'git cat-file -t "refs/tags/$RELEASE_TAG"'
                peel = 'git rev-parse "refs/tags/$RELEASE_TAG^{commit}"'
                final = "$RELEASE_COMMIT"
            jobs = workflow_jobs(filename)
            for name in names:
                with self.subTest(workflow=filename, job=name):
                    job = jobs[name]
                    self.assertIn("fetch-depth: 0", job)
                    self.assertIn("persist-credentials: false", job)
                    self.assertLess(job.index("uses: actions/checkout@"), job.index(fetch))
                    self.assertLess(job.index(fetch), job.index(tag_type))
                    self.assertLess(job.index(tag_type), job.index(peel))
                    self.assertIn('test "$(' + peel + ')" = "' + final + '"', job)
                    # Script entry points can inspect tags too, so restore before them.
                    entry = re.search(r"^          sh scripts/verify-release\.sh\b", job, re.MULTILINE)
                    self.assertIsNotNone(entry)
                    self.assertLess(job.index(fetch), entry.start())
                    if filename == "plugin.yml":
                        self.assertIn("if: inputs.published || inputs.commit != ''", job)
                        self.assertIn('test "$RELEASE_TAG" = v1.0.0', job)
                        self.assertLess(job.index(fetch), job.index("--published"))

    def test_real_provenance_rehearsal_is_read_only_and_runs_on_pr_head(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        job = workflow_jobs("release.yml")["release-rehearsal"]
        self.assertIn("  pull_request:\n", workflow)
        self.assertIn("  workflow_dispatch:\n", workflow)
        self.assertIn("if: github.event_name == 'pull_request' || github.event_name == 'workflow_dispatch'", job)
        self.assertIn("ref: ${{ github.event.pull_request.head.sha || github.sha }}", job)
        self.assertIn("fetch-depth: 0", job)
        self.assertIn("persist-credentials: false", job)
        permissions = re.search(r"^    permissions:\n((?:      [^\n]*\n)+)", job, re.MULTILINE)
        self.assertIsNotNone(permissions)
        self.assertEqual(textwrap.dedent(permissions[1]), "contents: read\nattestations: read\n")
        self.assertNotIn("secrets.", job)
        self.assertIn("GH_TOKEN: ${{ github.token }}", job)
        self.assertIn("go-version: '1.26.10'", job)
        self.assertIn("GOTOOLCHAIN: local", job)
        self.assertIn("python3 -I scripts/rehearse-release.py", job)
        rehearsal = (ROOT / "scripts/rehearse-release.py").read_text()
        self.assertIn('TAG = "v0.2.2"', rehearsal)
        self.assertIn('FINAL = "68b2cf8c5e9196f4d79afc032ea95b535751971d"', rehearsal)
        self.assertIn('source.replace("1.0.0", "0.2.2")', rehearsal)
        self.assertIn('"cat-file", "-t", "refs/tags/" + TAG', rehearsal)
        self.assertIn('run("sh", verify, assets, FINAL, env=env)', rehearsal)
        self.assertIn('"--bundle-dir", bundles', rehearsal)
        self.assertIn('run("sh", install, "--from-dir", inputs, env=env)', rehearsal)
        self.assertIn('run("sh", verify, corrupt, FINAL, "--bundle-dir", bundles, env=env, deny=True)', rehearsal)
        self.assertIn('run("sh", install, "--from-dir", corrupt, env=bad_env, deny=True)', rehearsal)
        self.assertIn('run("sh", verify, assets, source, env=env, deny=True)', rehearsal)
        self.assertIn('("--source-digest", source)', rehearsal)
        self.assertIn('("--source-ref", "refs/tags/v1.0.0")', rehearsal)
        self.assertIn('"--offline", "--from-dir", inputs', rehearsal)
        self.assertIn('"worktree", "remove", "--force", worktree', rehearsal)
        self.assertLess(rehearsal.index('worktree / "scripts/build-release.sh"'),
                        rehearsal.index('source.replace("1.0.0", "0.2.2")'))

    def test_gh_attestation_argvs_respect_mutually_exclusive_flag_groups(self):
        # gh 2.102.0 verify/verify.go and download/download.go declare these
        # groups. Scan executable Python argv lists, embedded Python, shell,
        # workflow run blocks and documented commands, without requiring gh.
        groups = ({"--owner", "--repo"},
                  {"--cert-identity", "--cert-identity-regex", "--signer-repo", "--signer-workflow"})
        aliases = {"-o": "--owner", "-R": "--repo", "-i": "--cert-identity-regex"}
        found = []
        paths = subprocess.check_output(["git", "-C", str(ROOT), "ls-files", "--cached", "--others",
                                         "--exclude-standard"], text=True).splitlines()
        for name in paths:
            path = ROOT / name
            if path.suffix not in (".sh", ".py", ".yml", ".md"):
                continue
            text = path.read_text()
            # Shell and Markdown continuations are one argv, not separate lines.
            shell = text.replace("\\\n", " ")
            for match in re.finditer(r"\bgh\s+attestation\s+(verify|download)\b[^\n]*", shell):
                found.append((name, match[1], shlex.split(match[0])))
            sources = [text] if path.suffix == ".py" else re.findall(
                r"<<'PY'[^\n]*\n(.*?)^PY$", text, re.MULTILINE | re.DOTALL)
            for source in sources:
                for node in ast.walk(ast.parse(source)):
                    if not isinstance(node, ast.List) or len(node.elts) < 3:
                        continue
                    prefix = [item.value if isinstance(item, ast.Constant) else None
                              for item in node.elts[:3]]
                    if prefix[:2] == ["gh", "attestation"] and prefix[2] in ("verify", "download"):
                        found.append((name, prefix[2], [item.value for item in node.elts
                                                       if isinstance(item, ast.Constant)
                                                       and isinstance(item.value, str)]))
        self.assertTrue(any(name == "scripts/verify-release.sh" for name, _, _ in found))
        self.assertTrue(any(name == "scripts/install-release.sh" for name, _, _ in found))
        self.assertTrue(any(name == "scripts/rehearse-release.py" for name, _, _ in found))
        for name, operation, argv in found:
            with self.subTest(path=name, operation=operation, argv=argv):
                flags = {aliases.get(arg.split("=", 1)[0], arg.split("=", 1)[0]) for arg in argv}
                for group in groups[:2 if operation == "verify" else 1]:
                    self.assertLessEqual(len(flags & group), 1, "mutually exclusive gh attestation flags")

    def test_independent_full_builds_require_native_macos_and_locked_tools(self):
        jobs = workflow_jobs("release.yml")
        for name in ("release-build-a", "release-build-b"):
            job = jobs[name]
            self.assertIn("runs-on: macos-15-intel", job)
            self.assertIn("node-version: '26.15.1'", job)
            self.assertIn("python-version: '3.14.10'", job)
            self.assertIn('xcrun --find lipo', job)
            self.assertIn('export HOME="$TMPDIR/home"', job)
            self.assertIn('export GOCACHE="$TMPDIR/go-cache" GOMODCACHE="$TMPDIR/go-modules"', job)
            self.assertIn('--ignore-scripts --no-audit --no-fund npm@11.21.3', job)
            self.assertLess(job.index('export HOME='), job.index('npm install '))
            self.assertIn('sh ', job)
            self.assertIn('/scripts/build-release.sh', job)
        self.assertIn('path: source-a', jobs["release-build-a"])
        self.assertIn('path: independently/nested/source-b', jobs["release-build-b"])
        repro = workflow_step(jobs["release-repro"], "Compare all eight payloads and sorted checksum manifest")
        self.assertIn('for asset in artifacts-a/*', repro)
        self.assertIn('find artifacts-a -type f | wc -l)" -eq 9', repro)
        self.assertIn('find artifacts-b -type f | wc -l)" -eq 9', repro)
        self.assertIn('cmp dist/checksums-v1.0.0.txt', repro)
        # The complete build, not the tests, invokes the two frozen lane APIs.
        build = (ROOT / "scripts/build-release.sh").read_text()
        self.assertIn('npm ci --ignore-scripts', build)
        self.assertIn('for os in darwin linux windows', build)
        self.assertIn('suffix=.exe', build)
        self.assertLess(build.index('scripts/package_mcpb.py'), build.index('scripts/release_manifest.py'))
        self.assertIn('generate --version "$version" --assets "$out"', build)
        self.assertIn('git show "HEAD:dist/checksums-v$version.txt" | cmp', build)

    def test_candidate_and_final_job_boundaries(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertIn("  pull_request:\n", workflow)
        self.assertIn("  workflow_dispatch:\n", workflow)
        jobs = dict(re.findall(r"^  (release-[a-z-]+):\n(.*?)(?=^  release-|\Z)",
                               workflow, re.MULTILINE | re.DOTALL))
        self.assertEqual(set(jobs), {"release-build-a", "release-build-b", "release-repro",
                                     "release-attest", "release-verify", "release-publish",
                                     "release-rehearsal"})
        for name in ("release-attest", "release-verify", "release-publish"):
            self.assertIn("github.event_name == 'push'", jobs[name])
            self.assertIn("github.ref == 'refs/tags/v1.0.0'", jobs[name])
            self.assertIn("github.repository == 'avhn/secret'", jobs[name])
        for name in ("release-build-a", "release-build-b"):
            self.assertIn("cache: false", jobs[name])
            self.assertIn("GOMODCACHE=", jobs[name])
            self.assertNotIn("GH_TOKEN:", jobs[name])
        self.assertIn("cmp ", jobs["release-repro"])
        self.assertIn("environment: release-publish", jobs["release-publish"])
        self.assertIn("--draft --title", jobs["release-publish"])
        # The owner approval gate is kept but opt-in through a repository variable.
        self.assertIn('select(.type == "required_reviewers" and (.reviewers | length) > 0)', jobs["release-verify"])
        self.assertIn("if: vars.SECRET_RELEASE_APPROVAL_GATE == 'enabled'", jobs["release-verify"])
        self.assertIn(".deployment_branch_policy.custom_branch_policies == true", jobs["release-verify"])
        self.assertIn('[{"name": "v1.0.0", "type": "tag"}]', jobs["release-verify"])
        self.assertNotIn("prevent_self_review", jobs["release-verify"])
        self.assertIn("attestations: read", jobs["release-verify"])
        for job, dependency in (("release-attest", "release-repro"),
                                ("release-verify", "release-attest"),
                                ("release-publish", "release-verify")):
            self.assertIn("needs: " + dependency, jobs[job])
        self.assertIn("id-token: write", jobs["release-attest"])
        self.assertIn("attestations: write", jobs["release-attest"])
        self.assertIn("contents: write", jobs["release-publish"])
        self.assertIn('--bundle-dir "$PWD/assets"', jobs["release-publish"])
        self.assertIn('--verify-tag --target "$GITHUB_SHA"', jobs["release-publish"])
        self.assertLess(jobs["release-verify"].index("Encode bundle names for artifact transport"),
                        jobs["release-verify"].index("name: release-verified"))
        self.assertLess(jobs["release-publish"].index("Restore gh bundle names after artifact transport"),
                        jobs["release-publish"].index("Reverify approved assets and create draft only"))
        self.assertEqual(workflow.count("contents: write"), 1)
        self.assertEqual(workflow.count("id-token: write"), 1)
        self.assertEqual(workflow.count("attestations: write"), 1)
        for action in re.findall(r"uses: (\S+)", workflow):
            self.assertRegex(action, r"@[0-9a-f]{40}$")


if __name__ == "__main__":
    unittest.main()
