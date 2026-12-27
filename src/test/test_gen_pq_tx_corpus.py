#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
"""The committed seeds of the PQTransaction fuzz target equal gen_pq_tx_corpus.py's output byte for byte.

  python3 src/test/test_gen_pq_tx_corpus.py -v
"""
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_pq_tx_corpus  # noqa: E402

INPUT = os.path.join(HERE, "..", "fuzzing", "PQTransaction", "input")


def differences(expected, directory):
    """The names that are missing from `directory`, extra in it, or whose bytes differ."""
    have = {n for n in os.listdir(directory) if not n.startswith(".")}
    problems = ["missing %s" % n for n in sorted(set(expected) - have)]
    problems += ["extra %s" % n for n in sorted(have - set(expected))]
    for name in sorted(set(expected) & have):
        with open(os.path.join(directory, name), "rb") as f:
            if f.read() != expected[name]:
                problems.append("differs %s" % name)
    return problems


class CommittedSeeds(unittest.TestCase):
    def setUp(self):
        self.expected = dict(gen_pq_tx_corpus.corpus())

    def test_committed_equal_generated(self):
        self.assertEqual(len(self.expected), 481)
        self.assertEqual(differences(self.expected, INPUT), [])

    def test_a_changed_seed_is_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = os.path.join(tmp, "input")
            shutil.copytree(INPUT, copy)
            name = sorted(self.expected)[0]
            with open(os.path.join(copy, name), "r+b") as f:
                first = f.read(1)
                f.seek(0)
                f.write(bytes([first[0] ^ 1]))
            os.remove(os.path.join(copy, sorted(self.expected)[1]))
            with open(os.path.join(copy, "stray"), "wb") as f:
                f.write(b"x")
            self.assertEqual(differences(self.expected, copy),
                             ["missing %s" % sorted(self.expected)[1], "extra stray", "differs %s" % name])


if __name__ == "__main__":
    unittest.main()
