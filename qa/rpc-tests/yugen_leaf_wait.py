#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
-yugenleafwait: a leaf transfer waits in the pool before a block template takes it, so that the
bundle carrying it is mined and not the leaf (mining policy, no consensus change).

TEST-ONLY bundle proofs (-yugenteststubproofs, as yugen_bundle.py); the leaves are real sends by
the Yugen wallet engine (yewd-yugen, YEWD_YUGEN), as in yugen_bundle_supersede.py.

Node 0 mines with -yugenleafwait=WAIT, node 1 without it.
- a leaf deposit never waits: the next block holds it;
- a leaf transfer is in both pools, and node 0's template and next block leave it out;
- the bundle carrying it supersedes it and the block after holds the bundle;
- a second leaf transfer with no bundle is left out at first and mined once WAIT seconds passed;
- node 1, without the option, takes a leaf transfer into its next block at once.
"""

import json
import tempfile
import time

from test_framework.util import assert_equal, connect_nodes_bi, start_nodes, sync_blocks, sync_mempools
from yugen_bundle import ARGS
from yugen_bundle_supersede import YugenBundleSupersedeTest, leaf_transfer

WAIT = 45


class YugenLeafWaitTest(YugenBundleSupersedeTest):
    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [ARGS + ['-yugenleafwait=%d' % WAIT], ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def send(self, to, amount):
        sent = self.wallet('send', json.dumps([to, amount]))
        leaf = sent if isinstance(sent, str) else sent['txid']
        sync_mempools(self.nodes)
        return leaf, time.time()

    def template_txids(self, node):
        return [t['hash'] for t in node.getblocktemplate()['transactions']]

    def run_test(self):
        n0, n1 = self.nodes
        self.reg = self.helper('regroot')
        self.wdir = tempfile.mkdtemp(prefix='yewd-yugen-', dir=self.options.tmpdir)
        n0.generate(140)
        sync_blocks(self.nodes)
        dep = self.wallet('depositaddress')
        dep = dep if isinstance(dep, str) else dep['address']
        fund = n0.sendtoaddress(dep, 5)
        n0.generate(1)

        # A leaf deposit never waits.
        self.wallet('shield', json.dumps([fund]))
        deposits = n0.getrawmempool()
        assert_equal(len(deposits), 1)
        blk = n0.getblock(n0.generate(1)[0])
        assert deposits[0] in blk['tx'], 'the leaf deposit waited'
        n0.generate(20)
        sync_blocks(self.nodes)

        # A leaf transfer waits: not in node 0's template, nor in its next block.
        to = self.wallet('newaddress')
        to = to if isinstance(to, str) else to['address']
        leaf, _ = self.send(to, 1.0)
        assert leaf in n0.getrawmempool() and leaf in n1.getrawmempool()
        assert leaf not in self.template_txids(n0)
        blk = n0.getblock(n0.generate(1)[0])
        assert leaf not in blk['tx'], 'the leaf transfer did not wait'
        assert leaf in n0.getrawmempool()

        # Its bundle supersedes it and is mined.
        t = leaf_transfer(n0.getrawtransaction(leaf))
        txhex, proofs = self.make(n0, 1, 8, t[1], [t])
        r = n0.submitbundle({'tx': txhex, 'proofs': proofs})
        assert r['accepted']
        blk = n0.getblock(n0.generate(1)[0])
        assert r['txid'] in blk['tx'] and leaf not in blk['tx'], blk['tx']
        n0.generate(20)
        sync_blocks(self.nodes)

        # With no bundle the leaf is mined once the wait is over.
        leaf, sent_at = self.send(to, 1.0)
        blk = n0.getblock(n0.generate(1)[0])
        if time.time() < sent_at + WAIT - 5:
            assert leaf not in blk['tx'], 'the second leaf transfer did not wait'
        time.sleep(max(0, sent_at + WAIT + 2 - time.time()))
        blk = n0.getblock(n0.generate(1)[0])
        assert leaf in blk['tx'], 'the leaf transfer was not mined after the wait'
        n0.generate(20)
        sync_blocks(self.nodes)

        # A node without the option takes a leaf transfer at once.
        leaf, _ = self.send(to, 1.0)
        assert leaf in self.template_txids(n1)
        blk = n1.getblock(n1.generate(1)[0])
        assert leaf in blk['tx'], 'a node without -yugenleafwait held the leaf'
        sync_blocks(self.nodes)
        assert_equal(n0.getrawmempool(), [])


if __name__ == '__main__':
    YugenLeafWaitTest().main()
