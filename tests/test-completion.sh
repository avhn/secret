#!/usr/bin/env bash
# Load the completion scripts into every installed shell and press Tab.
# Usage: bash tests/test-completion.sh /absolute/path/to/secret
# Synthetic stores in a disposable HOME; provider tools are stubs that must not run.
set -euo pipefail
umask 077
BINARY="${1:?usage: test-completion.sh ABSOLUTE_BINARY}"
[[ "$BINARY" == /* && -x "$BINARY" ]] || { printf 'an absolute executable path is required\n' >&2; exit 2; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "$TMP"' EXIT
PASS=0 FAIL=0 SKIP=0
ok() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL %s\n' "$1"; }
skip() { SKIP=$((SKIP + 1)); printf 'skip %s\n' "$1"; }

mkdir -p "$TMP/bin" "$TMP/home/.secrets" "$TMP/work"
# The wrapper records what the process list would show.
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >>"%s"\nexec "%s" "$@"\n' "$TMP/arguments" "$BINARY" >"$TMP/bin/secret"
for tool in security secret-tool pass gpg op; do
    printf '#!/bin/sh\n: >"%s"\n' "$TMP/provider-ran" >"$TMP/bin/$tool"
done
printf '#!/bin/sh\n' >"$TMP/bin/synthetic-child"
chmod 700 "$TMP/bin/"*
stores="$TMP/home/.secrets"
printf 'TOKEN=synthetic-value\nTOTAL=synthetic-value\n[env=prod]\nPROD=synthetic-value\n' >"$stores/demo.secret"
printf 'secret-manifest-v1\nbackend=keychain\nPASSWORD\t\t0123456789abcdef0123456789abcdef\n' >"$stores/team.keys"
printf 'broken\n' >"$stores/broken.keys"
printf 'NEVER=synthetic-value\n' >"$stores/"$'n\new\nline.secret'
# Each hostile name starts with its own letter, except the ones that start hostile.
# shellcheck disable=SC2016  # The names contain shell syntax on purpose.
hostile=('a sp  ace' "b'qu'ote" 'c"dou"ble' 'e$HOME' 'f`touch ran`' 'g$(touch ran)' 'h*[a-z]?' 'i:co:lon'
    'j!bang!' 'K\back\slash' 'l;semi&|<>' 'm{a,b}#^' 'o=equal' 'Q"' "q'" $'p\303\274n\303\257 c' '$(touch ran)' '~tilde' ' space' '*')
for name in "${hostile[@]}"; do
    printf 'HOSTILE_KEY=synthetic-value\n' >"$stores/$name.secret"
done
printf 'HOSTILE_KEY=synthetic-value\n' >"$stores/-dash.secret"
printf '%s\n' "${hostile[@]}" >"$TMP/hostile"
: >"$TMP/work/a file.txt"

export HOME="$TMP/home" PATH="$TMP/bin:$PATH"
unset SECRETS_DIR SECRETS_ENV ENV BASH_ENV ZDOTDIR XDG_CONFIG_HOME
if [[ "$(uname -s)" == Darwin ]]; then export LC_ALL=en_US.UTF-8; else export LC_ALL=C.UTF-8; fi
unset LANG
cd "$TMP/work"
listing() { find "$stores" "$TMP/work" "$TMP/bin" | LC_ALL=C sort; }
listing >"$TMP/before"

# One table for all shells: line, tab, expected candidates joined with |.
cat >"$TMP/cases" <<EOF
secret ro	rotate
secret show --fo	--format
secret show --format 	json
secret show --format=	--format=json
secret list --backend 	age
secret export --on-conflict 	fail
secret help sho	show
secret completion 	bash|fish|powershell|zsh
secret completion --command sho	show
secret run -f de	demo
secret run -f te	
secret run -f keychain:	keychain:team
secret run -f demo --key TO	TOKEN|TOTAL
secret run -f demo --env 	prod
secret run -f demo --env prod --optional-key P	PROD
secret run --key TO -f demo --label 	env=prod
secret get demo TOK	TOKEN
secret run -f keychain:team --key 	PASSWORD
secret run -f 'a sp  ace' --key 	HOSTILE_KEY
secret rotate file:$stores/dem	file:$stores/demo.secret
secret rotate file:$stores/demo.secret TOT	TOTAL
secret nonsense 	
secret run -f missing --key 	
EOF

cat >"$TMP/check.bash" <<'EOF'
# Bash calls the function with the variables that readline would set.
eval "$(secret completion bash)"
set -u
while IFS=$'\t' read -r COMP_LINE want; do
    COMP_POINT=${#COMP_LINE}
    word=${COMP_LINE##* }
    region=${word##*[:=]}
    # shellcheck disable=SC2206  # Quoting does not matter to the function.
    COMP_WORDS=($COMP_LINE)
    [[ -n $word ]] || COMP_WORDS+=("")
    COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
    _secret secret "$region" "" 2>>"$1/noise"
    got=$(IFS='|'; printf '%s' "${COMPREPLY[*]-}")
    # Only the part after the last : or = is replaced.
    short=
    if [[ -n $want ]]; then
        IFS='|' read -ra parts <<<"$want"
        for part in "${parts[@]}"; do short+="|${part#"${word%"$region"}"}"; done
    fi
    [[ "|$got" == "${short:-|}" ]] || { printf 'line [%s] got [%s] want [%s]\n' "$COMP_LINE" "$got" "$want"; exit 1; }
done <"$1/cases"
COMP_LINE='secret run -f demo -- synthetic-ch' COMP_POINT=34
_secret secret synthetic-ch -- 2>>"$1/noise"
[[ "${COMPREPLY[*]}" == synthetic-child ]] || { printf 'no command after the marker\n'; exit 1; }
COMP_LINE='secret run -f demo -- cat x' COMP_POINT=27
_secret secret x cat 2>>"$1/noise"
[[ ${#COMPREPLY[@]} == 0 ]] || { printf 'child arguments are not left to readline\n'; exit 1; }
EOF

cat >"$TMP/check.zsh" <<'EOF'
# Outside the line editor compadd is a stub; press.py uses the real one.
compdef() { [[ "$*" == '_secret secret' ]] }
eval "$(secret completion zsh)"
compadd() { shift; reply+=("$@") }
compset() { return 1 }
_files() { reply+=(FILES) }
_normal() { reply+=("CHILD $CURRENT ${words[*]}") }
try() {
    local line=$1
    words=("${(@s: :)line}") CURRENT=${#words} QIPREFIX= PREFIX=${words[-1]} reply=()
    _secret 2>>$dir/noise
}
dir=$1
while IFS=$'\t' read -r line want; do
    try "$line"
    [[ $want != '' || $line != *' -f te' ]] || want=FILES
    [[ "${(j:|:)reply}" == "$want" ]] || { print -r -- "line [$line] got [${(j:|:)reply}] want [$want]"; exit 1 }
done <"$dir/cases"
try 'secret run -f demo -- git che'
[[ $reply == 'CHILD 2 git che' ]] || { print -r -- "after the marker: $reply"; exit 1 }
EOF

cat >"$TMP/check.fish" <<'EOF'
secret completion fish | source
set -l dir $argv[1]
while read -l -d \t line want
    set -l got (complete "--do-complete=$line" 2>>$dir/noise | string replace -r '\t.*' '')
    test "$line" = 'secret run -f te'; and continue
    if test (string join '|' $got) != "$want"
        printf 'line [%s] got [%s] want [%s]\n' "$line" (string join '|' $got) "$want"
        exit 1
    end
end <$dir/cases
while read -l name
    set -l got (complete '--do-complete=secret get ' 2>>$dir/noise | string replace -r '\t.*' '')
    contains -- "$name" $got; or begin
        printf 'missing store [%s]\n' "$name"
        exit 1
    end
end <$dir/hostile
set -l child (complete '--do-complete=secret run -f demo -- synthetic-ch' | string replace -r '\t.*' '')
test "$child" = synthetic-child; or begin
    printf 'no command after the marker: %s\n' "$child"
    exit 1
end
EOF

cat >"$TMP/check.ps1" <<'EOF'
param($dir)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
secret completion powershell | Out-String | Invoke-Expression
$global:LASTEXITCODE = 7
function Complete-Line($line) { (TabExpansion2 -inputScript $line -cursorColumn $line.Length).CompletionMatches }
foreach ($case in [IO.File]::ReadAllLines("$dir/cases")) {
    $line, $want = $case -split "`t"
    # Without candidates PowerShell offers files, which are not under test here.
    if (-not $want) { continue }
    $got = @(Complete-Line $line | ForEach-Object CompletionText) -join '|'
    if ($got -cne $want) { "line [$line] got [$got] want [$want]"; exit 1 }
}
# The parser must turn each inserted text back into the exact name.
$stores = @(Complete-Line 'secret get ' | ForEach-Object CompletionText)
$names = @($stores | ForEach-Object { Invoke-Expression "Write-Output -- $_" })
foreach ($name in [IO.File]::ReadAllLines("$dir/hostile")) {
    if ($names -cnotcontains $name) { "missing store [$name]"; exit 1 }
}
foreach ($line in 'secret get "a sp', "secret get 'a sp", 'secret get a` sp') {
    $got = @(Complete-Line $line | ForEach-Object CompletionText)
    if ("$got" -cne "'a sp  ace'") { "line [$line] got [$got]"; exit 1 }
}
$got = @(Complete-Line 'secret run -f demo -- synthetic-ch' | ForEach-Object CompletionText)
if ("$got" -cne 'synthetic-child') { "after the marker: $got"; exit 1 }
if ($global:LASTEXITCODE -ne 7) { 'LASTEXITCODE changed'; exit 1 }
if ($Error.Count) { "errors were recorded: $Error"; exit 1 }
EOF

cat >"$TMP/press.py" <<'EOF'
"""Type into an interactive shell, press Tab and read back the parsed words."""
import os, pty, select, sys, time

directory, kind, shell, version = sys.argv[1:]
setup = {
    "bash": "bind 'set bell-style none'; ",
    "zsh": "bindkey -e; autoload -Uz compinit; compinit -D -u; ",
}[kind] + ('eval "$(secret completion ' + kind + ')"; '
           "args() { printf '%s\\0' \"$@\" >../words.new; mv ../words.new ../words; }; args ready\r")
hostile = open(directory + "/hostile").read().splitlines()
cases = []
for name in hostile:
    if name[0].isalpha():
        # The same store from no quote, an open double quote and an open single quote.
        cases += [("secret get " + quote + name[0], name) for quote in ("", '"', "'")]
stores = os.environ["HOME"] + "/.secrets/"
cases += [
    ("secret get a\\ sp", "a sp  ace"), ('secret get "a sp', "a sp  ace"), ("secret get 'a sp", "a sp  ace"),
    ("secret get a' s'p", "a sp  ace"), ("secret get i:co:l", "i:co:lon"), ("secret get i\\:co", "i:co:lon"),
    ('secret get "i:co', "i:co:lon"), ("secret get o=e", "o=equal"), ("secret get \\$\\(", "$(touch ran)"),
    ("secret get '$(", "$(touch ran)"), ('secret get "\\$(', "$(touch ran)"), ("secret get \\~", "~tilde"),
    ("secret get \\ s", " space"), ("secret get \\*", "*"), ("secret get p\u00fc", "p\u00fcn\u00ef c"),
    ("secret get e\\$H", "e$HOME"), ("secret get f\\`t", "f`touch ran`"),
    ("true; secret get dem", "demo"),
    ("secret show --form", "--format"), ("secret show --format=j", "--format=json"),
    ("secret run -f keychain:te", "keychain:team"),
    ("secret get p\u00fcn\u00ef\\ c H", "HOSTILE_KEY"),
    ("secret get 'g$(touch ran)' H", "HOSTILE_KEY"),
    ("secret get ~/.secrets/demo.secret PR", "PROD"),
    ("secret rotate file:" + stores + "dem", "file:" + stores + "demo.secret"),
    # The shell itself takes over for file names and after --.
    ("secret run -f a\\ f", "a file.txt"),
    ("secret show file:a\\ f", "file:a file.txt"),
    ("secret run -f demo --template-file=a\\ f", "--template-file=a file.txt"),
    ("secret run -f demo -- synthetic-c", "synthetic-child"),
    ("secret run -f demo -- cat a", "a file.txt"),
]
if not version.startswith("3."):  # Bash 3.2 completes no command behind an assignment.
    cases.append(("X=1 secret get dem", "demo"))

environment = dict(os.environ, PS1="> ", TERM="xterm", HISTFILE="", BASH_SILENCE_DEPRECATION_WARNING="1")
pid, terminal = pty.fork()
if pid == 0:
    os.execvpe(shell, [shell, "--norc", "--noprofile", "-i"] if kind == "bash" else [shell, "-f", "-i"], environment)
screen, result = b"", os.path.join(directory, "words")


def words(keys):
    global screen
    screen = b""
    os.write(terminal, keys.encode())
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if select.select([terminal], [], [], 0.02)[0]:
            screen += os.read(terminal, 65536)
        if os.path.exists(result):
            with open(result, "rb") as stream:
                text = stream.read()
            os.unlink(result)
            return text.decode().split("\0")[:-1]
    sys.exit("no answer to %r: %r" % (keys, screen))


assert words(setup) == ["ready"]
for typed, want in cases:
    # Ctrl-A puts a recorder in front of the completed line, which then runs.
    prefix = typed[:typed.index("secret")]
    move = "\x01" + "\x06" * len(prefix)
    got = words(typed + "\t" + move + "args \r")
    if got[-1] != want:
        sys.exit("typed %r got %r want %r, screen %r" % (typed, got, want, screen))
    if b"secret: " in screen:
        sys.exit("an error reached the prompt: %r" % screen)
os.write(terminal, b"exit\r")
os.close(terminal)
os.waitpid(pid, 0)
print("%d lines" % len(cases))
EOF

run_check() {
    local name=$1 output
    shift
    : >"$TMP/noise"
    if output=$("$@" 2>&1) && [[ ! -s "$TMP/noise" ]]; then
        ok "$name"
    else
        bad "$name: $output $(cat "$TMP/noise")"
    fi
}

seen=
for shell in /bin/bash "$(command -v bash)"; do
    # shellcheck disable=SC2016  # The tested shell expands it.
    version=$("$shell" -c 'printf %s "$BASH_VERSION"') || continue
    [[ "$seen" != *"[$version]"* ]] || continue
    seen+="[$version]"
    run_check "bash $version: function" "$shell" --norc --noprofile "$TMP/check.bash" "$TMP"
    run_check "bash $version: Tab key" python3 -I "$TMP/press.py" "$TMP" bash "$shell" "$version"
done
if command -v zsh >/dev/null; then
    run_check "zsh: function" zsh -f "$TMP/check.zsh" "$TMP"
    run_check "zsh: Tab key" python3 -I "$TMP/press.py" "$TMP" zsh "$(command -v zsh)" ""
    if zsh -fc 'eval "$(secret completion zsh)"' 2>&1 | grep -q 'after compinit'; then
        ok "zsh: names the missing compinit"
    else
        bad "zsh: names the missing compinit"
    fi
else
    skip "zsh is not installed"
fi
if command -v fish >/dev/null; then
    run_check "fish: complete" fish "$TMP/check.fish" "$TMP"
else
    skip "fish is not installed"
fi
if command -v pwsh >/dev/null; then
    run_check "pwsh: TabExpansion2" pwsh -NoProfile -NonInteractive -File "$TMP/check.ps1" "$TMP"
else
    skip "pwsh is not installed"
fi
if command -v shellcheck >/dev/null; then
    run_check "shellcheck" shellcheck "$ROOT/internal/cli/completions/secret.bash"
else
    skip "shellcheck is not installed"
fi

listing >"$TMP/after"
run_check "nothing was created or evaluated" diff "$TMP/before" "$TMP/after"
if grep -Evq '^completion (-- )?(bash|zsh|fish|powershell)$' "$TMP/arguments"; then
    bad "the typed line became an argument"
else
    ok "the typed line never becomes an argument"
fi
if [[ -e "$TMP/provider-ran" ]]; then bad "a provider tool ran"; else ok "no provider tool ran"; fi
printf '%d passed, %d failed, %d skipped\n' "$PASS" "$FAIL" "$SKIP"
[[ $FAIL -eq 0 ]]
