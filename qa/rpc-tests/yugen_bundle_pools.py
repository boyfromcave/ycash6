#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The transparent pools by type (beta3 item 2, src/valuepools.cpp) across a Yugen bundle block (finding KY-17).

TEST-ONLY PROOFS, as yugen_bundle_vb.py, whose deposit-and-withdrawal bundle this test mines. A bundle has no
inputs or outputs of its own: its undo entry is the applied mask, then the coins its applied deposits spent, and its
applied records' outputs are coins at its txid (spec 0.5.4 §15.5, §15.6 B9). The index counts those coins.

- the bundle block and every block after it are monitored, on both nodes;
- at every height, `transparentPools.transparent` equals `valuePools` transparent (value-pools note §5 item 2) and
  the pools sum to it;
- the bundle block's transparent change is its coinbase's outputs, less the 3-YEC deposited coin, plus the
  0.5-YEC change and the 1-YEC withdrawal; all three coins are P2PKH (transparent_ecc);
- disconnecting the bundle's block (invalidateblock) leaves the tip at its parent's record; reconsiderblock gives
  the bundle block's record back;
- node 1, restarted with blocks/valuepools deleted, fills the index from its block and undo files to the same records.
"""

import os
import shutil

from test_framework.util import assert_equal, start_node, stop_node, connect_nodes_bi, sync_blocks

from yugen_bundle import ARGS, bundle_tx
from yugen_bundle_vb import COIN, YugenBundleVbTest


def pools_by_height(node):
    return {h: node.getblock(node.getblockhash(h))['transparentPools'] for h in range(node.getblockcount() + 1)}


class YugenBundlePoolsTest(YugenBundleVbTest):
    def check_chain(self, node, what):
        """Every block of node's chain monitored, transparentPools.transparent == valuePools transparent."""
        bad = []
        for h in range(node.getblockcount() + 1):
            b = node.getblock(node.getblockhash(h))
            tp = b['transparentPools']
            vp = [p for p in b['valuePools'] if p['id'] == 'transparent'][0]
            if not tp['monitored'] or tp['transparent']['chainValueZat'] != vp['chainValueZat'] or \
                    sum(p['chainValueZat'] for p in tp['pools']) != tp['transparent']['chainValueZat']:
                bad.append((h, tp, vp))
        self.check(what, not bad, str(bad[:1]))

    def run_test(self):
        n0, n1 = self.nodes
        self.results = []
        self.reg = self.helper('regroot')
        n0.generate(140)
        sync_blocks([n0, n1])
        self.fund_pool(n0, n1, 5)

        coin = self.coin(n0, 3)
        change = bytes.fromhex(n0.validateaddress(n0.getnewaddress())['scriptPubKey'])
        payee = bytes.fromhex(n0.validateaddress(n0.getnewaddress())['scriptPubKey'])
        sync_blocks([n0, n1])

        b, pa, pb = self.vb_bundle(n0, coin, change, payee, 41)
        txid = n0.submitbundle({'tx': bundle_tx(b), 'proofs': [pa, pb]})['txid']
        tip = n0.generate(1)[0]
        n0.generate(2)
        sync_blocks([n0, n1])
        blk = n0.getblock(tip, 2)
        assert_equal([t['txid'] for t in blk['tx']][1:], [txid])

        for i, node in enumerate((n0, n1)):
            self.check_chain(node, 'node %d: every block monitored and transparent == valuePools transparent' % i)
        tp = n0.getblock(tip)['transparentPools']
        coinbase = sum(int(round(o['value'] * COIN)) if 'valueZat' not in o else o['valueZat'] for o in blk['tx'][0]['vout'])
        expect = coinbase - 3 * COIN + 50000000 + 100000000
        self.check('the bundle block moves transparent by coinbase - deposit + change + withdrawal',
                   tp['transparent'].get('valueDeltaZat') == expect, '%s != %d' % (tp['transparent'], expect))
        ecc = tp['pools'][0]
        self.check('the deposited coin, the change and the withdrawal are transparent_ecc',
                   ecc['id'] == 'transparent_ecc' and ecc.get('valueDeltaZat') == expect, str(ecc))
        self.check('getblockchaininfo is monitored after a bundle block', n0.getblockchaininfo()['transparentPools']['monitored'])

        # Disconnect and reconnect: the records are per block, the tip's is the one shown.
        before = pools_by_height(n0)
        parent = n0.getblock(tip)['previousblockhash']
        n0.invalidateblock(tip)
        info = n0.getblockchaininfo()['transparentPools']
        want = n0.getblock(parent)['transparentPools']
        self.check('disconnect: getblockchaininfo shows the parent record',
                   info['monitored'] and info['transparent']['chainValueZat'] == want['transparent']['chainValueZat'],
                   str((info, want)))
        n0.reconsiderblock(tip)
        sync_blocks([n0, n1])
        self.check('reconnect: the same records', pools_by_height(n0) == before)

        # The startup fill reads the bundle's undo entry the same way.
        stop_node(n1, 1)
        shutil.rmtree(os.path.join(self.options.tmpdir, 'node1', 'regtest', 'blocks', 'valuepools'))
        self.nodes[1] = n1 = start_node(1, self.options.tmpdir, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        self.check('fill from blocks after a bundle block: the same records', pools_by_height(n1) == before)
        self.check_chain(n1, 'node 1 after the fill: every block monitored')

        failed = [n for n, ok in self.results if not ok]
        assert not failed, 'failed: %s' % failed


if __name__ == '__main__':
    YugenBundlePoolsTest().main()
