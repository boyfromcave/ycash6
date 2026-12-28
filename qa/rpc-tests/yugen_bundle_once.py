#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
A bundle transaction is mined at most once (yugen-spec 0.6.0 §15.6 rule B1b, SPEC-234; doc/yugen-node.md
N-D16), and a block refused late or by a node fault leaves the node correct (N-D17).

TEST-ONLY PROOFS, as yugen_bundle_vb.py (-yugenteststubproofs), a TEST-ONLY CAP SCHEDULE (4 YEC, 8 YEC from
the block after X) and TEST-ONLY FAULTS (-yugentestfault). One node; the blocks are assembled here.

- T = [deposit d1 of 3 YEC, deposit d2 of 3 YEC], no change. Block X = [coinbase, T]: d1 is applied and d2
  skipped by the cap (S3). Block Y = [coinbase, T], the same txid in the next block (the cap is 8 YEC there,
  so d2 would now apply and d1 be skipped by its spent nullifiers): invalid, bad-yugen-bundle-duplicate.
  T creates no output, so no unspent output at its txid refuses Y (BIP 30 is silent): the verdict is the
  rule's. d2's coin stays unspent and B is unchanged.
- Block Z = [coinbase, T2, T2], one bundle twice in one block: invalid, bad-yugen-bundle-duplicate (a verdict
  at the first submission; before the rule the two passes disagreed and the node treated it as its own fault).
  Z1 = [coinbase, T2] connects.
- The record is undone with its block: with X (and Z1) disconnected, T is mined again in X' at the same
  height.
- A block whose coinbase claims too much (bad-cb-amount) is refused after its Yugen transfers were applied:
  the pool state is taken back at once, and the same bundle then connects in a correct block.
- A mutated transaction list. [coinbase, X, T, T] has the Merkle root, so the block hash, of [coinbase, X, T]:
  the block check refuses it bad-txns-duplicate before any Yugen rule, body-replaceable (the hash is not
  marked invalid), and the three-transaction body of the same hash then connects.
- Node faults (the pool state unavailable where a bundle's coins are decided, and where the chain supply
  check reads the pool balance): the block is not connected and not marked invalid; submitted again it
  connects. One path: the accounting of a verifier failure (yugen-verifier-failed).
"""

import os
import time
from decimal import Decimal
from io import BytesIO

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CBlockHeader
from test_framework.util import assert_equal, start_node, stop_node
from test_framework.vault import ecdsa_sign_der

from yugen_bundle import ARGS, YUGEN_BRANCH_ID, bundle_tx, compact
from yugen_bundle_vb import COIN, FEE, dep_sighash, push, vout
from yugen_bundle_vb_module import YugenBundleVbModuleTest, dsha, merkle_root, read_compact


class YugenBundleOnceTest(YugenBundleVbModuleTest):
    def two_deposits(self, node, coins, seed):
        records = [{'vb': -3 * COIN, 'vout': vout([]),
                    'vin': [{'txid': bytes.fromhex(c[0])[::-1].hex(), 'index': c[1], 'script_sig': ''}]} for c in coins]
        _, _, _, hashes = self.make_vb(node, records, seed)
        for i, c in enumerate(coins):
            d = dep_sighash(YUGEN_BRANCH_ID, 2, hashes[i], [(bytes.fromhex(c[0])[::-1], c[1])], 0, 3 * COIN, c[2])
            sig = ecdsa_sign_der(c[3], d) + b'\x01'
            records[i]['vin'][0]['script_sig'] = (push(sig) + push(self.pubkey(c[3]))).hex()
        b, pa, pb, _ = self.make_vb(node, records, seed)
        return bundle_tx(b), pa, pb

    def withdrawals(self, node, amounts, seed):
        payee = bytes.fromhex(node.validateaddress(node.getnewaddress())['scriptPubKey'])
        b, pa, pb, _ = self.make_vb(node, [{'vb': a, 'vout': vout([(a, payee)])} for a in amounts], seed)
        return bundle_tx(b), [pa, pb]

    def swap_block(self, node, bundle_hex, proofs, copies=1, fee=None):
        """Mine a block with one ordinary transaction (of fee `fee` YEC when given), invalidate it, and return
        that block with its transactions replaced by `copies` copies of the bundle, the coinbase unchanged (it
        claims the ordinary transactions' fees), the merkle root and sidecar redone and the header solved again."""
        if fee is None:
            for _ in range(120):
                try:
                    node.sendtoaddress(node.getnewaddress(), 0.01)
                    break
                except JSONRPCException:
                    time.sleep(0.5)
        else:
            u = [x for x in node.listunspent() if x['amount'] > fee + 1][0]
            raw = node.createrawtransaction([{'txid': u['txid'], 'vout': u['vout']}], {node.getnewaddress(): u['amount'] - fee})
            node.sendrawtransaction(node.signrawtransaction(raw)['hex'], True)
        h = node.generate(1)[0]
        first = bytes.fromhex(node.getrawtransaction(node.getblock(h)['tx'][1]))
        raw = bytes.fromhex(node.getblock(h, 0))
        node.invalidateblock(h)
        hdr = CBlockHeader()
        hdr.deserialize(BytesIO(raw))
        body = raw[len(hdr.serialize()):]
        ntx, i = read_compact(body, 0)
        assert ntx >= 2, ntx
        rest = body[i:]
        cb = rest[:rest.index(first)]
        tx = bytes.fromhex(bundle_hex)
        hdr.hashMerkleRoot = int.from_bytes(merkle_root([dsha(cb)] + [dsha(tx)] * copies), 'little')
        hdr.sha256 = None
        self.solve(hdr)
        sidecar = compact(1) + dsha(tx)
        sidecar += compact(len(proofs)) + b''.join(compact(len(p)) + p for p in (bytes.fromhex(x) for x in proofs))
        out = hdr.serialize() + compact(1 + copies) + cb + tx * copies + sidecar
        hdr.rehash()
        return out.hex(), hdr.hash

    def shape_blocks(self, node, bundle_hex, proofs):
        """One solved header and two bodies under it: [coinbase, X, T, T] and [coinbase, X, T] (X the ordinary
        transaction of the block this starts from). The two lists have one Merkle root, so one block hash."""
        for _ in range(120):
            try:
                node.sendtoaddress(node.getnewaddress(), 0.01)
                break
            except JSONRPCException:
                time.sleep(0.5)
        h = node.generate(1)[0]
        first = bytes.fromhex(node.getrawtransaction(node.getblock(h)['tx'][1]))
        raw = bytes.fromhex(node.getblock(h, 0))
        node.invalidateblock(h)
        hdr = CBlockHeader()
        hdr.deserialize(BytesIO(raw))
        body = raw[len(hdr.serialize()):]
        ntx, i = read_compact(body, 0)
        assert ntx == 2, ntx
        rest = body[i:]
        cb = rest[:rest.index(first)]
        tx = bytes.fromhex(bundle_hex)
        root = merkle_root([dsha(cb), dsha(first), dsha(tx)])
        assert root == merkle_root([dsha(cb), dsha(first), dsha(tx), dsha(tx)])
        hdr.hashMerkleRoot = int.from_bytes(root, 'little')
        hdr.sha256 = None
        self.solve(hdr)
        sidecar = compact(1) + dsha(tx)
        sidecar += compact(len(proofs)) + b''.join(compact(len(p)) + p for p in (bytes.fromhex(x) for x in proofs))
        mutated = hdr.serialize() + compact(4) + cb + first + tx * 2 + sidecar
        valid = hdr.serialize() + compact(3) + cb + first + tx + sidecar
        hdr.rehash()
        return mutated.hex(), valid.hex(), hdr.hash

    def lock(self, node, coins):
        """Keep the wallet from spending `coins` (lockunspent)."""
        assert node.lockunspent(False, [{'txid': c[0], 'vout': c[1]} for c in coins])

    def status(self, node, block_hash):
        st = [t['status'] for t in node.getchaintips() if t['hash'] == block_hash]
        return st[0] if st else 'none'

    def log_has(self, text):
        with open(os.path.join(self.options.tmpdir, 'node0', 'regtest', 'debug.log')) as f:
            return text in f.read()

    def flush_pool(self, node):
        """Mine the ordinary transactions the assembled blocks left in the pool."""
        node.generate(1)
        assert_equal(node.getrawmempool(), [])

    def run_test(self):
        n0, n1 = self.nodes
        stop_node(n1, 1)
        self.results = []
        self.reg = self.helper('regroot')
        n0.generate(140)
        for _ in range(120):
            if n0.getbalance() >= 20:
                break
            time.sleep(0.5)
        # The deposits spend c1 and c2 outside the wallet: lock them so that no wallet send (c2's funding, the
        # ordinary transactions of swap_block) spends them first. Locks are in memory: set again after the restart.
        c1 = self.coin(n0, 3)
        self.lock(n0, [c1])
        c2 = self.coin(n0, 3)
        hx = n0.getblockcount() + 1
        stop_node(n0, 0)
        cap = ['-yugentestvaluecap=%d,%d:%d' % (4 * COIN, hx + 1, 8 * COIN)]
        self.nodes[0] = n0 = start_node(0, self.options.tmpdir, list(ARGS) + cap)
        self.lock(n0, [c1, c2])

        # ---- across blocks ----
        T, pa, pb = self.two_deposits(n0, [c1, c2], 91)
        self.refused(n0, T, [pa, pb], 'bad-yugen-bundle-skips')
        blk, bx = self.swap_block(n0, T, [pa, pb])
        r = n0.submitblock(blk)
        self.check('block X [coinbase, T] connects', n0.getbestblockhash() == bx, str(r))
        assert_equal(n0.getblockcount(), hx)
        txid = n0.getblock(bx)['tx'][1]
        b_x = n0.yugen_getinfo()['pool_balance_zat']
        self.check('X: d1 applied, d2 skipped by the cap (S3); T creates no output',
                   b_x == 3 * COIN - FEE and n0.gettxout(c1[0], c1[1]) is None and n0.gettxout(c2[0], c2[1]) is not None and
                   n0.gettxout(txid, 0) is None, str(b_x))
        g = n0.yugen_getinfo()
        self.check('the next block has the raised cap (d2 would fit there)', g['pool_cap_next_zat'] == 8 * COIN, str(g))

        blk2, by = self.swap_block(n0, T, [pa, pb])
        r = n0.submitblock(blk2)
        self.check('block Y [coinbase, T] (the same txid again) is invalid: bad-yugen-bundle-duplicate',
                   r == 'bad-yugen-bundle-duplicate' and n0.getbestblockhash() == bx and self.status(n0, by) == 'invalid',
                   str((r, self.status(n0, by))))
        self.check('Y changed nothing: B as after X, d2\'s coin unspent',
                   n0.yugen_getinfo()['pool_balance_zat'] == b_x and n0.gettxout(c2[0], c2[1]) is not None)
        self.refused(n0, T, [pa, pb], 'bad-yugen')   # nor in the pool (its nullifiers, then the rule)

        # ---- in one block ----
        T2, q = self.withdrawals(n0, [100000000, 50000000], 93)
        blk3, bz = self.swap_block(n0, T2, q, copies=2)
        r = n0.submitblock(blk3)
        self.check('block Z [coinbase, T2, T2] is invalid at once: bad-yugen-bundle-duplicate (a verdict, not a node fault)',
                   r == 'bad-yugen-bundle-duplicate' and self.status(n0, bz) == 'invalid' and
                   n0.yugen_getinfo()['pool_balance_zat'] == b_x, str((r, self.status(n0, bz))))
        blk4, bz1 = self.swap_block(n0, T2, q)
        r = n0.submitblock(blk4)
        b_z1 = b_x - 150000000 - 2 * FEE
        self.check('block Z1 [coinbase, T2] connects',
                   n0.getbestblockhash() == bz1 and n0.yugen_getinfo()['pool_balance_zat'] == b_z1, str(r))
        blk5, bz2 = self.swap_block(n0, T2, q)
        r = n0.submitblock(blk5)
        self.check('T2 again in the next block is invalid',
                   n0.getbestblockhash() == bz1 and self.status(n0, bz2) == 'invalid' and
                   r in ('bad-yugen-bundle-duplicate', 'bad-txns-BIP30'), str(r))

        # ---- the record is undone with its block ----
        n0.invalidateblock(bx)
        assert_equal(n0.getblockcount(), hx - 1)
        self.check('X disconnected: B = 0, both coins unspent',
                   n0.yugen_getinfo()['pool_balance_zat'] == 0 and n0.gettxout(c1[0], c1[1], False) is not None)
        if txid in n0.getrawmempool():   # T may be resurrected only if every transfer applies at the next height
            raise AssertionError('T pooled though d2 would be skipped')
        blk6, bx2 = self.swap_block(n0, T, [pa, pb])
        r = n0.submitblock(blk6)
        self.check('after the disconnect T is mined again at the same height (X\')',
                   n0.getbestblockhash() == bx2 and n0.getblockcount() == hx and
                   n0.yugen_getinfo()['pool_balance_zat'] == b_x, str(r))
        self.flush_pool(n0)

        # ---- a block refused after its Yugen transfers were applied (bad-cb-amount) ----
        before = n0.yugen_getinfo()
        T3, q3 = self.withdrawals(n0, [50000000], 95)
        blk7, bbad = self.swap_block(n0, T3, q3, fee=Decimal('0.01'))   # the coinbase claims 0.01, T3 pays 0.001
        r = n0.submitblock(blk7)
        after = n0.yugen_getinfo()
        self.check('a block whose coinbase claims too much is invalid (bad-cb-amount) and the pool state is taken back',
                   r == 'bad-cb-amount' and self.status(n0, bbad) == 'invalid' and after == before and
                   self.log_has('refused after its transfers were applied: undone'), str((r, before, after)))
        self.flush_pool(n0)
        blk8, bgood = self.swap_block(n0, T3, q3)
        r = n0.submitblock(blk8)
        self.check('the same bundle then connects in a correct block, applied once',
                   n0.getbestblockhash() == bgood and
                   n0.yugen_getinfo()['pool_balance_zat'] == before['pool_balance_zat'] - 50000000 - FEE, str(r))
        self.flush_pool(n0)

        # ---- a mutated transaction list: the Merkle guard answers before B1b, and never for the block hash ----
        b0 = n0.yugen_getinfo()['pool_balance_zat']
        T5, q5 = self.withdrawals(n0, [5000000], 99)
        mutated, valid, bm = self.shape_blocks(n0, T5, q5)
        r = n0.submitblock(mutated)
        self.check('[coinbase, X, T, T] (the Merkle root of [coinbase, X, T]) is refused bad-txns-duplicate, its hash not marked invalid',
                   'bad-txns-duplicate' in str(r) and n0.getbestblockhash() != bm and self.status(n0, bm) != 'invalid' and
                   n0.yugen_getinfo()['pool_balance_zat'] == b0, str((r, self.status(n0, bm))))
        r = n0.submitblock(valid)
        self.check('[coinbase, X, T] of the same block hash then connects',
                   n0.getbestblockhash() == bm and n0.yugen_getinfo()['pool_balance_zat'] == b0 - 5000000 - FEE,
                   str((r, self.status(n0, bm))))
        self.flush_pool(n0)

        # ---- node faults: never a verdict, one path ----
        # The pool state unavailable where a bundle's coins are decided.
        # -zapwallettxes=2: no wallet transaction off the active chain (T of the disconnected blocks above) is
        # reaccepted at start-up, so the first block with a bundle, the one that consumes the fault, is blk9.
        stop_node(n0, 0)
        self.nodes[0] = n0 = start_node(0, self.options.tmpdir, list(ARGS) + cap + ['-yugentestfault=coins:1', '-zapwallettxes=2'])
        b0 = n0.yugen_getinfo()['pool_balance_zat']
        T4, q4 = self.withdrawals(n0, [10000000], 97)
        blk9, bf = self.swap_block(n0, T4, q4)
        r = n0.submitblock(blk9)
        self.check('coins fault: the block is not connected and not marked invalid (%s)' % r,
                   n0.getbestblockhash() != bf and self.status(n0, bf) != 'invalid' and
                   n0.yugen_getinfo()['pool_balance_zat'] == b0 and self.log_has('not connected, will retry'),
                   str((r, self.status(n0, bf))))
        r = n0.submitblock(blk9)
        self.check('coins fault: submitted again, the block connects',
                   n0.getbestblockhash() == bf and n0.yugen_getinfo()['pool_balance_zat'] == b0 - 10000000 - FEE, str(r))
        self.flush_pool(n0)
        # The pool balance unavailable to the chain supply check (ZIP 209): the check is never skipped.
        stop_node(n0, 0)
        self.nodes[0] = n0 = start_node(0, self.options.tmpdir, list(ARGS) + cap + ['-yugentestfault=balance:1'])
        tip, height = n0.getbestblockhash(), n0.getblockcount()
        try:
            n0.generate(1)
            r = 'mined'
        except JSONRPCException as e:
            r = e.error['message']
        self.check('balance fault: the block is not connected and not marked invalid (%s)' % r,
                   n0.getbestblockhash() == tip and
                   not [t for t in n0.getchaintips() if t['status'] == 'invalid' and t['height'] > height] and
                   self.log_has('the pool balance for the chain supply check'), str(n0.getchaintips()[:3]))
        n0.generate(1)
        info = n0.getblockchaininfo()
        self.check('balance fault: the next block connects, the supply identity checked',
                   n0.getblockcount() == height + 1 and n0.getbestblockhash() != tip, str(info['blocks']))

        self.nodes[1] = start_node(1, self.options.tmpdir, ARGS)
        failed = [n for n, ok in self.results if not ok]
        assert not failed, 'failed: %s' % failed


if __name__ == '__main__':
    YugenBundleOnceTest().main()
