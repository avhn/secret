#!/usr/bin/env python3
"""Move every current release identity to a new version in one step.

    python3 -I scripts/bump-version.py 0.8.0 [--dry-run]

The current version is the one compiled into scripts/verify-release.sh. Every
tracked file that names it is updated, except history (changelog, roadmap,
design notes, published release notes and checksums) and dependency locks. The
installer suites use the following patch version as a synthetic next release,
so that literal moves too. tests/test-release.py and tests/test-plugin.py check
the result independently.
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

HISTORY = ("CHANGELOG.md", "ROADMAP.md", "docs/design/", "docs/releases/", "dist/")
LOCKS = ("go.mod", "go.sum", "packaging/mcpb/package-lock.json")
VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")


def current_version(root):
    """Return the version compiled into the release verifier."""
    source = (root / "scripts/verify-release.sh").read_text()
    match = re.search(r'^VERSION = "(' + VERSION.pattern + r')"$', source, re.MULTILINE)
    if not match:
        raise SystemExit("scripts/verify-release.sh does not name a version")
    return match[1]


def next_patch(version):
    """Return the synthetic next release that the installer suites upgrade to."""
    major, minor, patch = version.split(".")
    return f"{major}.{minor}.{int(patch) + 1}"


def replace(text, pairs):
    """Replace whole version numbers, so 0.6.1 matches in neither 10.6.1 nor 0.6.10."""
    table = dict(pairs)
    pattern = r"(?<![\d.])(?:" + "|".join(re.escape(old) for old in table) + r")(?!\d)"
    return re.sub(pattern, lambda match: table[match[0]], text)


def bump(root, new, dry_run=False):
    """Rewrite tracked files under root and return the paths that changed."""
    old = current_version(root)
    if not VERSION.fullmatch(new):
        raise SystemExit("the new version must be MAJOR.MINOR.PATCH")
    if tuple(map(int, new.split("."))) <= tuple(map(int, old.split("."))):
        raise SystemExit(f"the new version must be later than {old}")
    pairs = ((old, new), (next_patch(old), next_patch(new)))
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, text=True, check=True)
    changed = []
    for name in filter(None, listed.stdout.split("\0")):
        path = root / name
        if name.startswith(HISTORY) or name in LOCKS or path.is_symlink() or not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        # Bytes in, bytes out: line endings and any encoding survive unchanged.
        text = data.decode("utf-8", "surrogateescape")
        updated = replace(text, pairs)
        if updated != text:
            changed.append(name)
            if not dry_run:
                path.write_bytes(updated.encode("utf-8", "surrogateescape"))
    return changed


def main():
    parser = argparse.ArgumentParser(description="Move every current release identity to a new version.")
    parser.add_argument("version")
    parser.add_argument("--dry-run", action="store_true", help="list the files without changing them")
    options = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    print("\n".join(bump(root, options.version, options.dry_run)))


if __name__ == "__main__":
    sys.exit(main())
