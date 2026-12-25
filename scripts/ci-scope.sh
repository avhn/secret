#!/bin/sh
# Decide which CI lanes a change needs. Prints GITHUB_OUTPUT lines.
#
#   ci-scope.sh all                      every lane (release candidates)
#   ci-scope.sh pull_request BASE HEAD   what HEAD changed since it left BASE
#   ci-scope.sh push BEFORE HEAD PASSED  what differs between the two commits
#   ci-scope.sh paths                    changed paths on standard input
#
# PASSED lists the jobs that already succeeded on the same tree, one per line;
# one job stands for its lane, and that lane is dropped.
#
# code:  anything beyond prose, artwork and the site. Runs the full matrix.
# guard: the shell guard, its suites or the Go policy changed. Runs the two
#        exhaustive guard suites, which are deterministic for unchanged inputs.
# An unknown previous commit or an empty list means the change is unknown, so
# every lane runs.
set -eu

report() {
    printf 'code=%s\nguard=%s\n' "$1" "$2"
    exit 0
}

passed=
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
case "${1:-}:$#" in
all:1) report true true ;;
paths:1) cat >"$work/changed" ;;
pull_request:3) git diff -z --no-renames --name-only "$2...$3" >"$work/raw" ;;
push:4)
    # A forced push can leave the previous commit out of this clone.
    git cat-file -e "$2^{commit}" 2>/dev/null || report true true
    git diff -z --no-renames --name-only "$2" "$3" >"$work/raw"
    passed=$4
    ;;
*)
    echo "usage: ci-scope.sh all | pull_request BASE HEAD | push BEFORE HEAD PASSED | paths" >&2
    exit 2
    ;;
esac
# NUL-separated names are never quoted. A line break inside a name only adds lines.
[ ! -f "$work/raw" ] || tr '\0' '\n' <"$work/raw" >"$work/changed"
[ -s "$work/changed" ] || report true true

code=false guard=false
while IFS= read -r path || [ -n "$path" ]; do
    case "$path" in
    docs/* | site/* | resources/* | AGENTS.md | CLAUDE.md | CHANGELOG.md | CONTRIBUTING.md | \
        LICENSE | README.md | ROADMAP.md | SECURITY.md) ;;
    *) code=true ;;
    esac
    case "$path" in
    hooks/* | codex/* | examples/* | internal/hook/* | internal/corpus/* | go.mod | go.sum | \
        .agents/* | .claude-plugin/* | .codex-plugin/* | skills/* | \
        testdata/hook/* | testdata/inventory/* | \
        tests/test-guard* | tests/test-codex.sh | tests/shard.sh | tests/inventory.sh | \
        tests/go-hook.sh | tests/check-go-hook-divergence.py | \
        .github/workflows/ci.yml | scripts/ci-scope.sh | scripts/ci-ripgrep.sh) guard=true ;;
    esac
done <"$work/changed"
if [ -n "$passed" ]; then
    ! grep -qxF 'go (ubuntu-latest)' "$passed" || code=false
    ! grep -qxF 'guard (ubuntu-latest)' "$passed" || guard=false
fi
report "$code" "$guard"
