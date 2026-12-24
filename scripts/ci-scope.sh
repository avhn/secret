#!/bin/sh
# Decide which CI lanes a change needs. Prints GITHUB_OUTPUT lines.
#
#   git -c core.quotePath=false diff --no-renames --name-only BASE...HEAD |
#       sh scripts/ci-scope.sh [--passed FILE]
#   sh scripts/ci-scope.sh --all    every lane (release candidates)
#
# --passed drops the lanes that already ran on this exact commit. FILE lists the
# jobs that ended in success there, one per line; one job stands for its lane.
#
# code:  anything beyond prose, artwork and the site. Runs the full matrix.
# guard: the shell guard, its suites or the Go policy changed. Runs the two
#        exhaustive guard suites, which are deterministic for unchanged inputs.
# An empty list means the diff is unknown, so every lane runs.
set -eu

code=false guard=false seen=false passed=
case "${1:-}" in
--all) code=true guard=true seen=true ;;
'' | --passed)
    [ $# -eq 0 ] || passed=$2
    while IFS= read -r path; do
        [ -n "$path" ] || continue
        seen=true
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
            .github/workflows/ci.yml | scripts/ci-scope.sh) guard=true ;;
        esac
    done
    ;;
*)
    echo "usage: ci-scope.sh [--all | --passed FILE]" >&2
    exit 2
    ;;
esac
[ "$seen" = true ] || { code=true guard=true; }
if [ -n "$passed" ]; then
    ! grep -qxF 'go (ubuntu-latest)' "$passed" || code=false
    ! grep -qxF 'guard (ubuntu-latest)' "$passed" || guard=false
fi
printf 'code=%s\nguard=%s\n' "$code" "$guard"
