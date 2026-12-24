# shellcheck shell=bash
# Split one guard suite across processes without changing what it asserts.
#
# Sourced by test-guard.sh and test-codex.sh for in_shard, and by inventory.sh
# and go-hook.sh for run_suite. Every shard runs the whole script and records
# every case in the inventory, but executes only its own share of the cases.
# run_suite then requires that each shard's exit status, printed totals, result
# rows and inventory agree, that all shards saw the same cases in the same order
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

# reconcile STATUS INVENTORY RESULTS LOG: accept a run only when its exit status,
# its printed totals, its result rows and its inventory tell the same story. A
# killed run, an unrecorded failure and a case without a result all differ.
reconcile() {
    local status="$1" inventory="$2" results="$3" log="$4" totals rows
    totals="$(sed -nE 's/^([0-9]+) passed, ([0-9]+) failed.*/\1 \2/p' "$log" | tail -n 1)"
    rows="$(awk -F '\t' '{ count[$3]++ } END { print count["pass"] + 0, count["fail"] + 0 }' "$results")"
    if [[ -z "$totals" ]]; then
        printf 'the suite did not finish (exit %s)\n' "$status"
    elif [[ "$totals" != "$rows" ]]; then
        printf 'printed totals (%s) differ from the recorded results (%s)\n' "$totals" "$rows"
    elif [[ "$totals" == *' 0' && "$status" != 0 ]] || [[ "$totals" != *' 0' && "$status" != 1 ]]; then
        printf 'exit status %s contradicts the totals (%s)\n' "$status" "$totals"
    elif ! cmp -s <(cut -f 1,2 "$inventory") <(cut -f 1,2 "$results"); then
        printf 'recorded cases and results differ\n'
    else
        return 0
    fi
    return 1
}

# run_suite SCRIPT INVENTORY RESULTS LOG: run one suite, sharded when it
# supports that, and leave the same three files a single run would. Returns 1
# when cases failed and 2 when the run itself cannot be trusted.
run_suite() {
    local script="$1" inventory="$2" results="$3" log="$4" jobs="${SECRET_TEST_JOBS:-}" i status=0
    local work pids=() files=() sharded=1 problem
    if [[ -z "$jobs" ]]; then
        jobs="$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf 1)"
        ((jobs <= 8)) || jobs=8
    fi
    grep -q '^source .*/shard\.sh"$' "$script" || sharded=0
    : >"$inventory"
    : >"$results"
    if ((jobs <= 1 || sharded == 0)); then
        SECRET_TEST_SHARD='' SECRET_TEST_INVENTORY="$inventory" SECRET_TEST_RESULTS="$results" \
            "${BASH_BIN:-bash}" "$script" >"$log" 2>&1 || status=$?
        # The CLI and provider suites assert more than they record.
        if ((sharded)) && ! problem="$(reconcile "$status" "$inventory" "$results" "$log" &&
            merge_shards "$results" 2>&1 >/dev/null)"; then
            printf '%s\n' "$problem" >>"$log"
            return 2
        fi
        return "$status"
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
        status=0
        wait "${pids[$i]}" || status=$?
        printf '== shard %s/%s\n' "$i" "$jobs"
        # Shard totals would not add up to the suite total printed below.
        sed -E 's/^([0-9]+ passed, [0-9]+ failed)/shard: \1/' "$work/$i.log"
        reconcile "$status" "$work/$i.inventory" "$work/$i.results" "$work/$i.log" ||
            { printf 'shard %s cannot be trusted\n' "$i"; : >"$work/broken"; }
        cmp -s "$work/0.inventory" "$work/$i.inventory" ||
            { printf 'shard %s recorded a different inventory\n' "$i"; : >"$work/broken"; }
    done >"$log"
    cp "$work/0.inventory" "$inventory"
    status=0
    if [[ ! -e "$work/broken" ]] && merge_shards "${files[@]}" >"$results" 2>>"$log"; then
        awk -F '\t' '{ count[$3]++ } END { printf "%d passed, %d failed (%d shards)\n", count["pass"], count["fail"], jobs }' \
            jobs="$jobs" "$results" >>"$log"
        ! grep -q "$(printf '\tfail$')" "$results" || status=1
    else
        status=2
    fi
    rm -rf "$work"
    return "$status"
}
