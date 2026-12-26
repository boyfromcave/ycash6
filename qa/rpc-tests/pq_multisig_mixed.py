#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Falcon multisig across the node lines and across a regtest PQREADY height (beta7 MS-10 steps 3 and 4;
docs/plans/beta7/sections/falcon-multisig.md).

PQREADY and Falcon at 120, first use at 126. Node 0 and node 1 (ycash6) are not connected: every block goes to every
line by submitblock (pq_shared_cross_line.OtherLines: ycash-dd with YCASH_DD_YCASHD, kogany with KOGANY_BIN when it
reports pqfeatures.multisig).

  1. outputs 20 <32> 52 c3 made below PQREADY are ordinary outputs; their spend in block 119 is REFUSED by every line;
     in block 120 it is valid on every line
  2. from first use a spend is relayed; a reorganisation to below PQREADY drops it from the mempool, and after the
     return the block holds it
  3. measured, for 2-of-3, 3-of-5 and 5-of-16: the scriptSig equals the table of falcon-multisig.md 3.4
     (1,575k + 2 + 32n + o) and the input that plus 43; the transaction size, its ZIP-317 fee, the signing time and
     the connect time of a block of 20 spends
  4. after each block: the same tip and gettxoutsetinfo hash on every line

    ZCASHD=<ycashd> python qa/rpc-tests/pq_multisig_mixed.py --tmpdir=<dir>
"""

import time

from test_framework import pq
from test_framework import vault as v
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import PQREADY_BRANCH_ID, assert_equal, nuparams, signing_branch_id, start_node
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, wif_to_secret
from pq_multisig_policy import Policy
from pq_shared_cross_line import OtherLines
from wallet_pq_shared import conventional_fee

PQ_H, H_U = 120, 126
VALUE = 5000000
FEE = 100000
BAD_OPCODE = 'mandatory-script-verify-flag-failed (Opcode missing or not understood)'


def table_script_sig(k, n):
    o = 1 if n <= 2 else (2 if n <= 7 else 3)
    return 1575 * k + 2 + 32 * n + o


class MultisigMixedTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def node_args(self, i):
        return list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalconheight=%d' % PQ_H,
                                           '-pqfeaturesuseheight=%d' % H_U, '-par=%d' % (1 + 3 * i), '-debug=bench']

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i)) for i in range(2)]
        self.is_network_split = True

    def submit(self, raw, label, expect=None):
        answers = [n.submitblock(raw) for n in self.nodes]
        assert_equal(answers[0], expect)
        assert_equal(answers[1], 'rejected' if expect and expect.startswith('mandatory') else expect)
        self.lines.block(raw, answers[0], label)
        if expect is None:
            assert_equal(self.nodes[0].getbestblockhash(), self.nodes[1].getbestblockhash())
            assert_equal(self.nodes[0].gettxoutsetinfo()['hash_serialized'], self.nodes[1].gettxoutsetinfo()['hash_serialized'])
            self.lines.same_state(self.nodes[0])
        print('    %-9s block %d: %s%s' % ('ACCEPTED' if expect is None else 'refused', self.nodes[0].getblockcount() + (expect is not None),
                                         label, '' if expect is None else ': ' + expect))

    def block(self, txs, label, expect=None):
        outer = self

        class Feed(object):
            def getblocktemplate(self):
                return outer.nodes[0].getblocktemplate()

            def submitblock(self, raw):
                outer.submit(raw, label, expect)
                return expect
        mine_block_raw(Feed(), [v.tx_hex(t) for t in txs])

    def generate(self, n):
        for _ in range(n):
            bh = self.nodes[0].generate(1)[0]
            raw = self.nodes[0].getblock(bh, 0)
            assert_equal(self.nodes[1].submitblock(raw), None)
            self.lines.block(raw, None, 'block')
        self.lines.same_state(self.nodes[0])

    def fund(self, policies, count):
        n = self.nodes[0]
        cb = n.getblock(n.getblockhash(self.next_coinbase), 2)['tx'][0]
        self.next_coinbase += 1
        out = cb['vout'][0]
        amount = int(out['valueZat'])
        outs = [(VALUE, p.spk) for p in policies for _ in range(count)]
        tx = v.make_tx([(cb['txid'], 0, 0xffffffff)], outs + [(amount - VALUE * len(outs) - FEE, bytes.fromhex(out['scriptPubKey']['hex']))])
        v.sign_p2pkh_input(tx, 0, wif_to_secret(n.dumpprivkey(out['scriptPubKey']['addresses'][0])), amount, signing_branch_id(n))
        tx.rehash()
        self.block([tx], 'funding %d multisig outputs' % len(outs))
        coins = {p: [] for p in policies}
        for i, (_val, spk) in enumerate(outs):
            coins[[p for p in policies if p.spk == spk][0]].append((tx.hash, i, VALUE))
        return coins

    def spend(self, policy, coin, branch=None):
        tx = v.make_tx([(coin[0], coin[1], v.SEQUENCE_FINAL)], [(coin[2] - FEE, self.out)])
        tx.vin[0].scriptSig = policy.script_sig(tx, 0, coin[2], branch or signing_branch_id(self.nodes[0]))
        tx.rehash()
        return tx

    def run_test(self):
        pq.falcon_set_build_dir(self.options.tmpdir)
        assert pq.falcon_signer_available(), 'the Falcon signer does not build: this test needs a C compiler'
        self.lines = OtherLines(self, 'multisig', 2, self.node_args(0))
        self.next_coinbase = 1
        self.out = v.node_spk(self.nodes[0])
        keys = []
        for i in range(16):
            pk, sk = pq.falcon_keygen(bytes([0x60 + i]) * 48)
            keys.append((pk, sk, pq.key_hash(pq.SCHEME_FN_DSA_512, pk)))
        p23, p35, p516 = Policy(2, keys[:3]), Policy(3, keys[3:8]), Policy(5, keys)
        self.generate(105)
        coins = self.fund([p23, p35, p516], 22)

        print('1. below PQREADY (%d): refused by every line; valid from its first block' % PQ_H)
        self.generate(PQ_H - 2 - self.nodes[0].getblockcount())
        early = self.spend(p23, coins[p23].pop(), PQREADY_BRANCH_ID)
        self.block([early], 'a 2-of-3 spend in the last block before PQREADY', BAD_OPCODE)
        for n in self.nodes:
            try:
                n.sendrawtransaction(v.tx_hex(early))
                raise AssertionError('relayed below PQREADY')
            except JSONRPCException as e:
                print('    mempool of a node below PQREADY: %s' % e.error['message'])
        self.generate(1)
        self.block([early], 'the same spend in block %d' % PQ_H)

        print('2. first use (%d): relayed; a reorganisation to below PQREADY drops it' % H_U)
        self.generate(H_U - 1 - self.nodes[0].getblockcount())
        held = self.spend(p23, coins[p23].pop())
        txid = self.nodes[0].sendrawtransaction(v.tx_hex(held))
        assert txid in [t['hash'] for t in self.nodes[0].getblocktemplate()['transactions']]
        low = self.nodes[0].getblockhash(PQ_H - 1)
        self.nodes[0].invalidateblock(low)
        assert_equal(self.nodes[0].getblockcount(), PQ_H - 2)
        assert txid not in self.nodes[0].getrawmempool(), 'the multisig spend stayed in the mempool below PQREADY'
        print('    reorganised to %d: the mempool no longer holds the spend' % (PQ_H - 2))
        self.nodes[0].reconsiderblock(low)
        assert_equal(self.nodes[0].getbestblockhash(), self.nodes[1].getbestblockhash())
        self.block([held], 'the spend after the return')

        print('3. measured')
        self.rows = []
        for name, p, n in (('2-of-3', p23, 3), ('3-of-5', p35, 5), ('5-of-16', p516, 16)):
            start = time.time()
            txs = [self.spend(p, coins[p].pop()) for _ in range(20)]
            sign_ms = (time.time() - start) * 1000 / 20
            sig = len(txs[0].vin[0].scriptSig)
            assert_equal(sig, table_script_sig(p.k, n))
            size = len(v.tx_hex(txs[0])) // 2
            fee = conventional_fee(None, v.tx_hex(txs[0]))
            res, bh = mine_block_raw(self.nodes[0], [v.tx_hex(t) for t in txs])
            assert_equal(res, None)
            raw = self.nodes[0].getblock(bh, 0)
            start = time.time()
            assert_equal(self.nodes[1].submitblock(raw), None)
            connect_ms = (time.time() - start) * 1000
            self.lines.block(raw, None, '20 spends of a %s' % name)
            self.lines.same_state(self.nodes[0])
            self.rows.append((name, sig, sig + 43, size, fee, sign_ms, connect_ms))
            print('    %-7s scriptSig %5d (table), input %5d, tx %5d bytes, fee %5d, signing %.1f ms, a block of 20 connected in %.1f ms'
                  % self.rows[-1])


if __name__ == '__main__':
    MultisigMixedTest().main()
