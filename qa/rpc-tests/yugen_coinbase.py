#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
SPEC-221 on regtest (yugen-spec 0.6.0 rule CB-2): a coinbase is never a
Yugen transaction. CheckTxInputs skips a coinbase, so a Yugen-leaf coinbase would escape rule 1c.

- Node 0 mines a block past activation; that block is invalidated, its coinbase rewritten as a Yugen leaf
  (the Yugen version group and a leaf transfer field; inputs, outputs and the sidecar kept), the merkle
  root redone and the header solved again. submitblock refuses it: bad-yugen-coinbase.
- The original block, an ordinary coinbase, reconnects (reconsiderblock), and mining continues.

    BITCOIND=<ycashd> ../.venv/bin/python -u qa/rpc-tests/yugen_coinbase.py --srcdir=<src> --tmpdir=<dir>
"""

import struct
from io import BytesIO

from test_framework.mininode import CBlockHeader
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, start_nodes

from yugen_bundle import ARGS, ACT, compact
from yugen_bundle_vb_module import YugenBundleVbModuleTest, dsha, read_compact

YUGEN_VERSION_GROUP_ID = 0x59474E47
FIXED_LEN = 232
LEAFFEE = 1 << 6


def leaf_field(ha):
    """A leaf transfer (not the bundle encoding), then its two proof fields, as the Yugen field serializes them."""
    t = bytearray(FIXED_LEN)
    t[1] = (ha // 16) & 0xff
    t[2] = LEAFFEE
    t[4] = 1
    return compact(len(t)) + bytes(t), compact(100) + b'\x01' * 100 + compact(100) + b'\x02' * 100


def coinbase_len(b):
    """The length of a v4 coinbase with no Sapling or Sprout parts at the start of `b`."""
    j = 8
    nin, j = read_compact(b, j)
    for _ in range(nin):
        j += 36
        sl, j = read_compact(b, j)
        j += sl + 4
    nout, j = read_compact(b, j)
    for _ in range(nout):
        j += 8
        sl, j = read_compact(b, j)
        j += sl
    j += 4 + 4 + 8            # nLockTime, nExpiryHeight, valueBalance
    for _ in range(3):        # no spends, no outputs, no JoinSplits
        assert_equal(b[j], 0)
        j += 1
    return j


class YugenCoinbaseTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir, [ARGS])
        self.is_network_split = False

    def run_test(self):
        n0 = self.nodes[0]
        n0.generate(ACT + 8)
        h = n0.generate(1)[0]
        height = n0.getblockcount()
        raw = bytes.fromhex(n0.getblock(h, 0))
        n0.invalidateblock(h)
        assert n0.getbestblockhash() != h

        hdr = CBlockHeader()
        hdr.deserialize(BytesIO(raw))
        body = raw[len(hdr.serialize()):]
        ntx, i = read_compact(body, 0)
        assert_equal(ntx, 1)
        rest = body[i:]
        n = coinbase_len(rest)
        cb, tail = bytearray(rest[:n]), rest[n:]
        assert_equal(struct.unpack('<I', cb[0:4])[0], 0x80000004)
        cb[4:8] = struct.pack('<I', YUGEN_VERSION_GROUP_ID)
        ha = (height - 4) // 16 * 16
        transfer, proofs = leaf_field(ha)
        ycb = bytes(cb) + transfer + proofs
        # A Yugen txid hashes the serialization with both proof fields empty (N-D7).
        hdr.hashMerkleRoot = int.from_bytes(dsha(bytes(cb) + transfer + b'\x00\x00'), 'little')
        hdr.sha256 = None
        YugenBundleVbModuleTest.solve(hdr)
        bad = hdr.serialize() + compact(1) + ycb + tail
        r = n0.submitblock(bad.hex())
        assert_equal(r, 'bad-yugen-coinbase')
        hdr.rehash()
        assert n0.getbestblockhash() != hdr.hash
        print('ok: a block whose coinbase is a Yugen leaf is refused (bad-yugen-coinbase)')

        n0.reconsiderblock(h)
        assert_equal(n0.getbestblockhash(), h)
        n0.generate(2)
        assert_equal(n0.getblockcount(), height + 2)
        print('ok: the ordinary coinbase reconnects and mining continues')


if __name__ == '__main__':
    YugenCoinbaseTest().main()
