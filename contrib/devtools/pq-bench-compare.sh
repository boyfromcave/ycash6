#!/usr/bin/env bash
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
# Build src/bench/pq_compare.cpp into a 6.25.0-beta6 tree and run it beside this tree's bench_bitcoin
# (beta7 TR-10, doc/pqready.md "Measurements").
#   contrib/devtools/pq-bench-compare.sh <beta6-tree> [out-dir]
# <beta6-tree>: a checkout of v6.25.0-beta6 with depends built for this host. Both trees are configured as
# ./configure --enable-online-rust (the release flags: -O3 -fwrapv -fno-strict-aliasing) and built with
# `make -C src bench/bench_bitcoin`. The runs are sequential, at low priority; run nothing else heavy meanwhile.
set -euo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
old=$(cd "$1" && pwd)
out=${2:-$PWD}
mkdir -p "$out"
git -C "$old" describe --tags --exact-match HEAD | grep -qx 'v6.25.0-beta6' || { echo "$old is not v6.25.0-beta6" >&2; exit 1; }
cp "$here/src/bench/pq_compare.cpp" "$old/src/bench/pq_compare.cpp"
grep -q 'bench/pq_compare.cpp' "$old/src/Makefile.bench.include" ||
    sed -i.orig 's|^  bench/prevector_destructor.cpp$|  bench/prevector_destructor.cpp \\\n  bench/pq_compare.cpp|' "$old/src/Makefile.bench.include"
for t in "$old" "$here"; do
    if [ ! -f "$t/config.status" ]; then (cd "$t" && ./autogen.sh && CONFIG_SITE="$t/depends/$(depends/config.guess)/share/config.site" ./configure --enable-online-rust); fi
    make -C "$t/src" -j"${JOBS:-4}" $(grep -o "rust/gen/include/rust/[a-z_/0-9]*\.h" "$t/src/Makefile.am" | sort -u)
    make -C "$t/src" -j"${JOBS:-4}" bench/bench_bitcoin
done
for t in beta6:"$old" beta7:"$here"; do
    name=${t%%:*}; dir=${t#*:}
    nice -n 10 "$dir/src/bench/bench_bitcoin" > "$out/bench-$name.txt" 2>&1
    grep -E '^(#Benchmark|PQCmp)' "$out/bench-$name.txt" | sed "s/^/$name /"
done
