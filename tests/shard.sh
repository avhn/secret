# shellcheck shell=bash
# Split one guard suite across processes without changing what it asserts.
#
# Sourced by test-guard.sh and test-codex.sh for in_shard, and by inventory.sh
# and go-hook.sh for run_suite. Every shard runs the whole script and records
# every case in the inventory, but executes only its own share of the cases.
# run_suite then requires that all shards saw the same cases in the same order
# and that each case ran in at least one of them.
#
# SECRET_TEST_SHARD=INDEX/TOTAL  select one share inside a suite
# SECRET_TEST_JOBS=N             processes run_suite starts (default: CPU count, at most 8)

SHARD_INDEX=0 SHARD_TOTAL=1 SHARD_CASE=0
if [[ -n "${SECRET_TEST_SHARD:-}" ]]; then
    if ! [[ "$SECRET_TEST_SHARD" =~ ^(0|[1-9][0-9]?)/([1-9][0-9]?)$ ]] ||
        ((BASH_REMATCH[1] >= BASH_REMATCH[2])); then
        printf 'SECRET_TEST_SHARD must be INDEX/TOTAL with INDEX below TOTAL\n' >&2
        exit 2
    fi
    SHARD_INDEX="${BASH_REMATCH[1]}" SHARD_TOTAL="${BASH_REMATCH[2]}"
fi

# in_shard SUITE NAME: succeed when this process owns the next case. A case
# owned by another shard leaves a skip row so results stay aligned by line.
in_shard() {
    SHARD_CASE=$((SHARD_CASE + 1))
    ((SHARD_TOTAL == 1 || SHARD_CASE % SHARD_TOTAL == SHARD_INDEX)) && return 0
    [[ -z "${SECRET_TEST_RESULTS:-}" ]] || printf '%s\t%s\tskip\n' "$1" "$2" >>"$SECRET_TEST_RESULTS"
    return 1
}

# merge_shards RESULTS...: combine aligned per-shard rows. A failure in any
# shard wins; a case that no shard ran is an error, never a pass.
merge_shards() {
    awk -F '\t' '
        FNR == 1 { file++ }
        {
            key = $1 "\t" $2
            if (NF != 3 || $3 !~ /^(pass|fail|skip)$/) { bad = "invalid result row: " $0; exit 1 }
            if (file == 1) { name[FNR] = key; state[FNR] = $3; total = FNR }
            else if (name[FNR] != key) { bad = "shards disagree on case " FNR ": " key; exit 1 }
            else if ($3 == "fail" || state[FNR] == "skip") state[FNR] = $3
            rows[file] = FNR
        }
        END {
            if (bad == "") for (i = 1; i <= file; i++)
                if (rows[i] != total) bad = "shards recorded different case counts"
            if (bad == "") for (i = 1; i <= total; i++)
                if (state[i] == "skip") { bad = "case never ran: " name[i]; break }
            if (bad == "" && (total == 0 || file != ARGC - 1)) bad = "a shard recorded no results"
            if (bad != "") { print bad > "/dev/stderr"; exit 1 }
            for (i = 1; i <= total; i++) print name[i] "\t" state[i]
        }
    ' "$@"
}

# run_suite SCRIPT INVENTORY RESULTS LOG: run one suite, sharded when it
# supports that, and leave the same three files a single run would. Returns
# nonzero when any case failed or the shards cannot be reconciled.
run_suite() {
    local script="$1" inventory="$2" results="$3" log="$4" jobs="${SECRET_TEST_JOBS:-}" i status=0
    local work pids=() files=()
    if [[ -z "$jobs" ]]; then
        jobs="$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf 1)"
        ((jobs <= 8)) || jobs=8
    fi
    grep -q '^source .*/shard\.sh"$' "$script" || jobs=1
    : >"$inventory"
    : >"$results"
    if ((jobs <= 1)); then
        SECRET_TEST_INVENTORY="$inventory" SECRET_TEST_RESULTS="$results" \
            "${BASH_BIN:-bash}" "$script" >"$log" 2>&1
        return
    fi
    work="$(mktemp -d)"
    for ((i = 0; i < jobs; i++)); do
        : >"$work/$i.inventory"
        : >"$work/$i.results"
        SECRET_TEST_SHARD="$i/$jobs" SECRET_TEST_INVENTORY="$work/$i.inventory" \
            SECRET_TEST_RESULTS="$work/$i.results" \
            "${BASH_BIN:-bash}" "$script" >"$work/$i.log" 2>&1 &
        pids+=("$!")
        files+=("$work/$i.results")
    done
    for ((i = 0; i < jobs; i++)); do
        wait "${pids[$i]}" || status=1
        printf '== shard %s/%s\n' "$i" "$jobs"
        # Shard totals would not add up to the suite total printed below.
        sed -E 's/^([0-9]+ passed, [0-9]+ failed)/shard: \1/' "$work/$i.log"
        grep -Eq '^[0-9]+ passed, [0-9]+ failed' "$work/$i.log" ||
            { printf 'shard %s did not finish\n' "$i"; status=1; : >"$work/unfinished"; }
        cmp -s "$work/0.inventory" "$work/$i.inventory" ||
            { printf 'shard %s recorded a different inventory\n' "$i"; status=1; : >"$work/unfinished"; }
    done >"$log"
    cp "$work/0.inventory" "$inventory"
    if [[ ! -e "$work/unfinished" ]] && merge_shards "${files[@]}" >"$results" 2>>"$log"; then
        awk -F '\t' '{ count[$3]++ } END { printf "%d passed, %d failed (%d shards)\n", count["pass"], count["fail"], jobs }' \
            jobs="$jobs" "$results" >>"$log"
        ! grep -q "$(printf '\tfail$')" "$results" || status=1
    else
        status=1
    fi
    rm -rf "$work"
    return "$status"
}
