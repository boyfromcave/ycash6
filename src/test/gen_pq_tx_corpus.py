#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
"""Write the seeds of the PQTransaction fuzz target (src/test/pq_tx_fuzz_harness.h) from the vector files.

  src/test/gen_pq_tx_corpus.py [--out src/fuzzing/PQTransaction/input]

src/test/test_gen_pq_tx_corpus.py checks that the committed seeds equal its output (CI, the Python unit tests).

Every transaction of pq_shared_vectors.json, pq_combined_vectors.json, pq_multisig_spends.json and
pq_bonsai_vectors.json becomes one input: byte 0 (the rules, STRICTENC, PQ_BONSAI, the branch ID), the spent coins,
the transaction. A flag the harness has no bit for (VAULT, CHECKSEQUENCEVERIFY, MINIMALDATA, CLEANSTACK, LOW_S, ...)
is left out: the verdict is the node's under the harness's flags, not the vector's. A file of a single-input spend
gets its scriptSig put in; an input the file gives no coin for spends OP_TRUE of 0. Each file is named
<vector file>-<index>. Stdlib only.
"""
import argparse
import json
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
BRANCHES = {"50515231": 0, "6d5b7a31": 1, "59474e30": 2}


def compact(n):
    if n < 253:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def read_compact(b, i):
    n = b[i]
    if n < 253:
        return n, i + 1
    if n == 253:
        return struct.unpack_from("<H", b, i + 1)[0], i + 3
    if n == 254:
        return struct.unpack_from("<I", b, i + 1)[0], i + 5
    return struct.unpack_from("<Q", b, i + 1)[0], i + 9


def inputs_of(tx):
    """(number of inputs, offsets of each scriptSig (start, end)) of an Overwinter or later transaction."""
    n, i = read_compact(tx, 8)
    spans = []
    for _ in range(n):
        i += 36
        size, j = read_compact(tx, i)
        spans.append((i, j + size))
        i = j + size + 4
    return n, spans


def set_script_sig(tx, n_in, script_sig):
    _, spans = inputs_of(tx)
    start, end = spans[n_in]
    return tx[:start] + compact(len(script_sig)) + script_sig + tx[end:]


def control(flags, branch):
    if branch not in BRANCHES:
        return None
    c = 0
    if "PQ" in flags:
        c = 2 if "PQ_FALCON" in flags else 1
    if "STRICTENC" in flags:
        c |= 4
    if "PQ_BONSAI" in flags:
        c |= 8
    return c | BRANCHES[branch] << 4


def coin(value, script):
    return struct.pack("<q", value) + compact(len(script)) + script


def case_input(flags, branch, spent, tx):
    c = control(flags, branch)
    if c is None:
        return None
    return bytes([c]) + compact(len(spent)) + b"".join(coin(v, s) for v, s in spent) + tx


def single(flags, branch, tx, n_in, amount, script, script_sig):
    tx = set_script_sig(tx, n_in, script_sig)
    n, _ = inputs_of(tx)
    spent = [(amount, script) if i == n_in else (0, b"\x51") for i in range(n)]
    return case_input(flags, branch, spent, tx)


def load(name):
    with open(os.path.join(DATA, name)) as f:
        return json.load(f)


def corpus():
    out = []
    for name in ("pq_shared_vectors.json", "pq_combined_vectors.json"):
        for i, c in enumerate(load(name)["cases"]):
            spent = [(s["value"], bytes.fromhex(s["script"])) for s in c["spent"]]
            out.append(("%s-%03d" % (name.split("_")[1], i), case_input(c["flags"], c["branchId"], spent, bytes.fromhex(c["tx"]))))
    for i, s in enumerate(load("pq_multisig_spends.json")["spends"]):
        out.append(("multisig-%03d" % i, single(s["flags"], s["branchId"], bytes.fromhex(s["tx"]), s["nIn"], s["amount"],
                                                bytes.fromhex(s["scriptPubKey"]), bytes.fromhex(s["scriptSig"]))))
    for i, s in enumerate(load("pq_bonsai_vectors.json")["spends"]):
        coin0 = s["spent"][0]
        out.append(("bonsai-%03d" % i, single(s["flags"], s["branchId"], bytes.fromhex(s["tx"]), s["nIn"], coin0["value"],
                                              bytes.fromhex(coin0["script"]), bytes.fromhex(s["scriptSig"]))))
    return [(n, d) for n, d in out if d is not None]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(HERE, "..", "fuzzing", "PQTransaction", "input"))
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    items = corpus()
    for name, data in items:
        with open(os.path.join(args.out, name), "wb") as f:
            f.write(data)
    print("%d inputs in %s" % (len(items), os.path.normpath(args.out)))


if __name__ == "__main__":
    main()
