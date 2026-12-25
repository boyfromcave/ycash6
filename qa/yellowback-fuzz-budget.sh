#!/usr/bin/env bash
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
#
# The weekly-fuzz job of .github/workflows/yellowback-tests.yml runs every target in one job. Its time per
# target follows from the number of targets and the job's timeout-minutes, so a new target cannot push the job past
# its limit (the job is then cancelled before the step that commits the corpus, for every target).
#
#   qa/yellowback-fuzz-budget.sh <number of targets>   the seconds of -max_total_time for each target
#   qa/yellowback-fuzz-budget.sh --check               exit 1 unless the targets of src/fuzzing fit the job, and the job uses this script
set -euo pipefail
cd "$(dirname "$0")/.."
WORKFLOW=${YELLOWBACK_FUZZ_WORKFLOW:-.github/workflows/yellowback-tests.yml}
RESERVE=90      # minutes for depends, configure, and one link and one merge per target
MOST=1800       # seconds: never more than thirty minutes a target
CAP=360         # minutes: GitHub ends every hosted job at six hours

limit=$(awk '/^  weekly-fuzz:/{f=1} f && /timeout-minutes:/{print $2; exit}' "$WORKFLOW")
[[ "$limit" =~ ^[0-9]+$ ]] || { echo "no timeout-minutes of weekly-fuzz in $WORKFLOW" >&2; exit 1; }

budget() {
    local n=$1 b
    [ "$n" -ge 1 ] || { echo "no fuzz target" >&2; return 1; }
    b=$(( (limit - RESERVE) * 60 / n ))
    [ "$b" -le "$MOST" ] || b=$MOST
    [ "$b" -ge 300 ] || { echo "$n targets leave $b s each in $limit minutes: split the job into a matrix" >&2; return 1; }
    echo "$b"
}

if [ "${1:-}" = --check ]; then
    n=$(cd src/fuzzing && for d in Yellowback* Vault* PQ*; do [ -f "$d/fuzz.cpp" ] && echo "$d"; done | wc -l)
    b=$(budget "$n")
    fail=0
    [ "$limit" -le "$CAP" ] || { echo "weekly-fuzz: timeout-minutes $limit is over the cap of $CAP" >&2; fail=1; }
    [ $(( n * b + RESERVE * 60 )) -le $(( limit * 60 )) ] || { echo "weekly-fuzz: $n targets x $b s + $RESERVE min do not fit $limit min" >&2; fail=1; }
    section=$(awk '/^  weekly-fuzz:/{f=1; next} f && /^  [a-z][a-z-]*:$/{exit} f' "$WORKFLOW")
    grep -q 'budget=\$(qa/yellowback-fuzz-budget.sh ' <<< "$section" || { echo "weekly-fuzz does not take its budget from $0" >&2; fail=1; }
    grep -q -- '-max_total_time=\$budget' <<< "$section" || { echo "weekly-fuzz does not run with -max_total_time=\$budget" >&2; fail=1; }
    if grep -q -- '-max_total_time=[0-9]' <<< "$section"; then echo "weekly-fuzz has a fixed -max_total_time" >&2; fail=1; fi
    [ "$fail" = 0 ] || exit 1
    echo "weekly-fuzz: $n targets x $b s + $RESERVE min reserve = $(( (n * b + RESERVE * 60 + 59) / 60 )) of $limit min"
    exit 0
fi
budget "${1:?the number of targets, or --check}"
