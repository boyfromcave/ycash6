#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Bonsai across the node lines (beta7 BZ-6 steps 1, 2, 4 and 5; docs/plans/beta7/sections/bonsai.md).

PQREADY at 5, Bonsai at H_B = 130 (first use the same height). Node 0 and node 1 (ycash6) are not connected: each block
goes to the other by submitblock. The other lines (pq_shared_cross_line.OtherLines):

  YCASH_DD_YCASHD   ycash-dd has no Bonsai: it follows to the first Bonsai spend, refuses that block and stays at its
                    parent; its mempool names OP_CHECKPQSIG scheme unknown or not active;
  KOGANY_BIN        koganyd judges every block, when its getblockchaininfo.pqfeatures names bonsai.

  1. below H_B a Bonsai spend is refused by both nodes, in the mempool and in a block; from H_B node 0 mines a spend
     that node 1 accepts and node 1 mines one that node 0 accepts: the same tip and gettxoutsetinfo hash
  2. ycash-dd as above
  3. a soak: --soak blocks (default 40) of random spends of the three schemes (SLH-DSA, FN-DSA-512, Bonsai), each block
     made by a random node, the same tip and UTXO hash on every line after each (--seed)
  4. measured: the connect time of a block of --big (240, about 1.9 MB) Bonsai spends against the same count of SLH-DSA spends (the worst
     block of each scheme the run makes): the Bonsai block is not slower

    ZCASHD=<ycashd> python qa/rpc-tests/pq_bonsai_cross_line.py --tmpdir=<dir> [--soak=40] [--seed=1] [--big=240]
"""

import random
import time

from test_framework import pq
from test_framework import vault as v
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import PQREADY_BRANCH_ID, assert_equal, nuparams, signing_branch_id, start_node
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, wif_to_secret
from pq_bonsai_rule import bonsai_key, bonsai_spend, slh_spend, has_bonsai
from pq_shared_cross_line import OtherLines

PQ_H, H_B = 5, 130
VALUE = 1000000
FEE = 100000
SCHEME = 'OP_CHECKPQSIG scheme unknown or not active'
NOT_YET = 'pq-bonsai-not-yet'
REJECTED = 'rejected'


class Signer(object):
    """A key of one scheme with its script and a spend of one coin of it."""

    def __init__(self, kind, label):
        self.kind = kind
        if kind == 'bonsai':
            self.key = bonsai_key(label)
            self.spk = self.key.script
        elif kind == 'slh':
            self.sk = v.pq_owner_secret(label)
            self.spk = pq.pqpkh_script_of(pq.SCHEME_SLH_DSA_SHA2_128S, bytes(self.sk)[32:64])
        else:
            self.pk, self.sk = pq.falcon_keygen(bytes(label.encode().ljust(48, b'.'))[:48])
            self.spk = pq.pqpkh_script_of(pq.SCHEME_FN_DSA_512, self.pk)

    def spend(self, coin, outs, branch):
        if self.kind == 'bonsai':
            return bonsai_spend(self.key, coin, outs, branch)
        if self.kind == 'slh':
            return slh_spend(self.sk, self.spk, coin, outs, branch)
        tx = v.make_tx([(coin[0], coin[1], v.SEQUENCE_FINAL)], outs)
        msg = pq.pq_sighash(tx, 0, self.spk, coin[2], branch)
        tx.vin[0].scriptSig = pq.pq_scriptsig(self.pk, pq.falcon_sign(self.sk, msg) + bytes([pq.SIGHASH_ALL]))
        tx.rehash()
        return tx


class BonsaiCrossLineTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def add_options(self, parser):
        parser.add_option('--soak', dest='soak', default=40, type='int')
        parser.add_option('--seed', dest='seed', default=1, type='int')
        parser.add_option('--big', dest='big', default=240, type='int')

    def node_args(self, i):
        return list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalconheight=%d' % PQ_H,
                                           '-pqbonsaiheight=%d' % H_B, '-pqfeaturesuseheight=%d' % H_B, '-debug=bench']

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i)) for i in range(2)]
        self.is_network_split = True

    # -- every block to every line

    def dd_follow(self, raw, label):
        """ycash-dd takes every block up to the first that holds a Bonsai spend, and refuses that one."""
        dd = self.dd
        if dd is None or self.dd_cut:
            return
        got = dd.submitblock(raw)
        if got is None:
            assert_equal(dd.getbestblockhash(), self.nodes[0].getbestblockhash())
            assert_equal(dd.gettxoutsetinfo()['hash_serialized'], self.nodes[0].gettxoutsetinfo()['hash_serialized'])
            return
        assert_equal(got, REJECTED)
        self.dd_cut = dd.getbestblockhash()
        print('    ycash-dd refuses %s and stays at %d %s' % (label, dd.getblockcount(), self.dd_cut))

    def mine(self, miner, txs=(), label='a block', expect=None):
        node = self.nodes[miner]
        for t in txs:
            node.sendrawtransaction(v.tx_hex(t))
        bh = node.generate(1)[0]
        raw = node.getblock(bh, 0)
        if txs:
            assert_equal(len(node.getblock(bh)['tx']), 1 + len(txs))
        self.give_other(miner, raw, label)

    def give_other(self, miner, raw, label):
        other = self.nodes[1 - miner]
        assert_equal(other.submitblock(raw), None)
        self.lines.block(raw, None, label)
        self.dd_follow(raw, label)
        n0, n1 = self.nodes
        assert_equal(n0.getbestblockhash(), n1.getbestblockhash())
        assert_equal(n0.gettxoutsetinfo()['hash_serialized'], n1.gettxoutsetinfo()['hash_serialized'])

    def generate(self, n):
        for _ in range(n):
            self.mine(0)

    def fund(self, signers, count, value=VALUE):
        """`count` coins of `value` to each signer's script, from one mature coinbase coin of node 0 per 50 coins."""
        n = self.nodes[0]
        coins = {s: [] for s in signers}
        outs = [(value, s.spk) for s in signers for _ in range(count)]
        txs = []
        while outs:
            part, outs = outs[:50], outs[50:]
            cb = n.getblock(n.getblockhash(self.next_coinbase), 2)['tx'][0]
            self.next_coinbase += 1
            out = cb['vout'][0]
            amount = int(out['valueZat'])
            tx = v.make_tx([(cb['txid'], 0, 0xffffffff)], part + [(amount - value * len(part) - FEE, bytes.fromhex(out['scriptPubKey']['hex']))])
            v.sign_p2pkh_input(tx, 0, wif_to_secret(n.dumpprivkey(out['scriptPubKey']['addresses'][0])), amount, signing_branch_id(n))
            tx.rehash()
            txs.append(tx)
            for i, (val, spk) in enumerate(part):
                coins[[s for s in signers if s.spk == spk][0]].append((tx.hash, i, val))
        self.mine(0, txs, 'funding')
        return coins

    def run_test(self):
        assert has_bonsai(self.nodes[0]), 'this build has no Bonsai (pq::BonsaiBuilt)'
        pq.falcon_set_build_dir(self.options.tmpdir)
        assert pq.falcon_signer_available(), 'the Falcon signer does not build: this test needs a C compiler'
        self.dd_cut = None
        self.lines = OtherLines(self, 'bonsai', 2, self.node_args(0), dd_has_feature=False)
        self.dd, self.lines.dd = self.lines.dd, None      # ycash-dd has no Bonsai: dd_follow judges it
        self.next_coinbase = 1
        self.out = v.node_spk(self.nodes[0])
        rnd = random.Random(self.options.seed)
        self.generate(110)
        bonsai, slh, falcon = Signer('bonsai', 'cross-a'), Signer('slh', 'cross-s'), Signer('falcon', 'cross-f')
        coins = self.fund([bonsai, slh, falcon], 40)

        print('1. below H_B = %d: refused by both, in the mempool and in a block' % H_B)
        self.generate(H_B - 2 - self.nodes[0].getblockcount())
        early = bonsai.spend(coins[bonsai].pop(), [(VALUE - FEE, self.out)], PQREADY_BRANCH_ID)
        for n in self.nodes:
            try:
                n.sendrawtransaction(v.tx_hex(early))
                raise AssertionError('a Bonsai spend relayed below H_B')
            except JSONRPCException as e:
                assert NOT_YET in e.error['message'], e.error['message']
        res, _ = mine_block_raw(self.nodes[0], [v.tx_hex(early)])
        assert_equal(res, REJECTED)
        print('    refused by node 0 in block %d: %s' % (H_B - 1, res))
        # node 1 is given the same block by its own template.
        res1, _ = mine_block_raw(self.nodes[1], [v.tx_hex(early)])
        assert_equal(res1, REJECTED)
        self.generate(1)
        assert_equal(self.nodes[0].getblockcount(), H_B - 1)

        print('   from H_B: each node mines a Bonsai spend the other accepts')
        self.mine(0, [early], 'a Bonsai spend mined by node 0')
        self.mine(1, [bonsai.spend(coins[bonsai].pop(), [(VALUE - FEE, self.out)], PQREADY_BRANCH_ID)], 'a Bonsai spend mined by node 1')
        if self.dd is not None:
            assert self.dd_cut is not None, 'ycash-dd took the first Bonsai spend'
            assert_equal(self.dd_cut, self.nodes[0].getblockhash(H_B - 1))
            try:
                self.dd.sendrawtransaction(v.tx_hex(bonsai.spend(coins[bonsai][-1], [(VALUE - FEE, self.out)], PQREADY_BRANCH_ID)))
                raise AssertionError('ycash-dd relayed a Bonsai spend')
            except JSONRPCException as e:
                assert SCHEME in e.error['message'], e.error['message']
                print('    ycash-dd mempool: %s' % e.error['message'])

        print('3. soak: %d blocks of random spends of the three schemes (seed %d)' % (self.options.soak, self.options.seed))
        counts = {'bonsai': 0, 'slh': 0, 'falcon': 0}
        pools = [bonsai, slh, falcon]
        for b in range(self.options.soak):
            txs = []
            for _ in range(rnd.randint(1, 4)):
                s = rnd.choice([p for p in pools if coins[p]] or [None])
                if s is None:
                    break
                coin = coins[s].pop(rnd.randrange(len(coins[s])))
                to = rnd.choice(pools)
                tx = s.spend(coin, [(coin[2] - FEE, to.spk)], signing_branch_id(self.nodes[0]))
                txs.append(tx)
                counts[s.kind] += 1
                coins[to].append((tx.hash, 0, coin[2] - FEE))
            self.mine(rnd.randint(0, 1), txs, 'soak block %d' % b)
        print('    spent: %r; the same tip %s and UTXO set on both nodes' % (counts, self.nodes[0].getbestblockhash()))

        print('4. measured: a block of %d Bonsai spends against one of %d SLH-DSA spends' % (self.options.big, self.options.big))
        big = self.fund([bonsai, slh], self.options.big)
        times = {}
        branch = signing_branch_id(self.nodes[0])
        for s in (bonsai, slh):
            txs = [s.spend(c, [(c[2] - FEE, self.out)], branch) for c in big[s]]
            res, bh = mine_block_raw(self.nodes[0], [v.tx_hex(t) for t in txs])
            assert_equal(res, None)
            raw = self.nodes[0].getblock(bh, 0)
            start = time.time()
            assert_equal(self.nodes[1].submitblock(raw), None)
            times[s.kind] = (len(raw) // 2, (time.time() - start) * 1000)
            self.lines.block(raw, None, 'a block of %s spends' % s.kind)
            print('    %d %s spends: %d bytes, connected in %.1f ms' % (len(txs), s.kind, times[s.kind][0], times[s.kind][1]))
        assert times['bonsai'][1] <= times['slh'][1], 'the Bonsai block is slower than the SLH-DSA block: %r' % times
        if self.dd is not None:
            assert_equal(self.dd.getbestblockhash(), self.dd_cut)


if __name__ == '__main__':
    BonsaiCrossLineTest().main()
