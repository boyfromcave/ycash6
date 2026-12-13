#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The Sapling-withdraw-only height at start-up (doc/yugen-node.md, "Sapling withdraw-only": the order of
the heights and the changed-height guard).

  the order   refused: a withdraw-only height with no step 2 height, below the step 2 height, below the
              Yugen height, with no Yugen height, and one that is not a block height
  node 0      Vault 16, Yugen 32, step 2 20, W 40, a chain of 50: a W moved (up, down, removed, above
              the tip) is refused naming -reindex; the same W starts; -reindex with W at 45 reaches the
              tip and records it; then W 45 starts with no -reindex and W 40 is refused
  node 1      W 60, tip 40: W moved between heights above the tip starts and is recorded; one at the tip is not
  node 2      a chain of 50 with no W (no record), then W at 40: refused as a database with no record

The Yugen verifier helper must be at src/yugen-leafverify or $YUGEN_LEAFVERIFY.

    ZCASHD=<ycashd> python qa/rpc-tests/sapling_withdraw_only_heights.py --portseed=<n> --tmpdir=<dir>
"""

import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    VAULT_BRANCH_ID, assert_equal, assert_start_raises_init_error, bitcoind_processes, nuparams, start_node, stop_node,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS
from test_framework.yugen_util import yugen_helper

YUGEN_BRANCH_ID = 0x59474E30
VERIFIER = '-yugenverifier=' + yugen_helper('YUGEN_LEAFVERIFY', 'yugen-leafverify')
BASE = list(YCASH_UPGRADE_ARGS) + [nuparams(VAULT_BRANCH_ID, 16), VERIFIER]
YUGEN = BASE + [nuparams(YUGEN_BRANCH_ID, 32)]
STEP2 = '-pqcoinbaseonlyheight=20'
CHANGED = 'The Sapling withdraw-only height has changed'
REINDEX = 'You need to rebuild the database using -reindex'
NO_RECORD = "This node's block database has no record of the Sapling withdraw-only height"


def wo(h):
    return ['-saplingwithdrawonlyheight=%d' % h] if h is not None else []


class SaplingWithdrawOnlyHeightsTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.cache_behavior = 'clean'

    def setup_network(self, split=False):
        self.nodes = [start_node(0, self.options.tmpdir, YUGEN + [STEP2] + wo(40)),
                      start_node(1, self.options.tmpdir, YUGEN + [STEP2] + wo(60)),
                      start_node(2, self.options.tmpdir, YUGEN + [STEP2])]
        self.is_network_split = False

    def refused(self, i, args, label, messages=(CHANGED, REINDEX)):
        for message in messages:
            assert_start_raises_init_error(i, self.options.tmpdir, args, message)
            bitcoind_processes.pop(i, None)
        print('    refused   %s' % label)

    def started(self, i, args, label):
        node = start_node(i, self.options.tmpdir, args)
        print('    started   %s' % label)
        return node

    def run_test(self):
        print('== the order of the heights')
        # node 0's index for the order checks (each refused process exits at once)
        stop_node(self.nodes[0], 0)
        for args, msg, label in [
            (YUGEN + wo(40), 'The Sapling withdraw-only height requires a post-quantum-only coinbase height (step 2)', 'no step 2'),
            (YUGEN + ['-pqcoinbaseonlyheight=50'] + wo(40), 'The Sapling withdraw-only height must not be below the post-quantum-only coinbase height (step 2)', 'below step 2'),
            (YUGEN + [STEP2] + wo(31), 'The Sapling withdraw-only height requires Yugen active at or below it', 'below Yugen'),
            (BASE + [STEP2] + wo(40), 'The Sapling withdraw-only height requires Yugen active at or below it', 'no Yugen'),
            (YUGEN + [STEP2, '-saplingwithdrawonlyheight=abc'], '-saplingwithdrawonlyheight must be a block height', 'not a height'),
            (YUGEN + [STEP2, '-saplingwithdrawonlyheight=-1'], '-saplingwithdrawonlyheight must be a block height', 'negative'),
        ]:
            self.refused(0, args, label, messages=(msg,))
        stop_node(self.started(0, YUGEN + [STEP2] + wo(32), 'W at the Yugen height (32), above step 2'), 0)
        stop_node(self.started(0, YUGEN + ['-pqcoinbaseonlyheight=40'] + wo(40), 'W at the step 2 height (40)'), 0)

        print('== node 0: W at 40, a chain of 50')
        node = self.started(0, YUGEN + [STEP2] + wo(40), 'W at 40')
        info = node.getblockchaininfo()['saplingWithdrawOnly']
        assert_equal(info, {'height': 40, 'nextblock': False})
        node.generate(50)
        tip = node.getbestblockhash()
        stop_node(node, 0)
        self.refused(0, YUGEN + [STEP2] + wo(45), 'W moved up to 45')
        self.refused(0, YUGEN + [STEP2] + wo(35), 'W moved down to 35')
        self.refused(0, YUGEN + [STEP2], 'W removed')
        self.refused(0, YUGEN + [STEP2] + wo(60), 'W moved above the tip, to 60 (the old height is below it)')
        assert_start_raises_init_error(0, self.options.tmpdir, YUGEN + [STEP2] + wo(45), '(45, was 40)')
        bitcoind_processes.pop(0, None)
        node = self.started(0, YUGEN + [STEP2] + wo(40), 'the same W')
        assert_equal(node.getbestblockhash(), tip)
        stop_node(node, 0)
        node = self.started(0, YUGEN + [STEP2] + wo(45) + ['-reindex'], 'W at 45 with -reindex')
        deadline = time.time() + 300
        while node.getblockcount() < 50:
            assert time.time() < deadline, 'the reindex did not reach the tip'
            time.sleep(0.5)
        assert_equal(node.getbestblockhash(), tip)
        stop_node(node, 0)
        node = self.started(0, YUGEN + [STEP2] + wo(45), 'W at 45 again, no -reindex: recorded')
        assert_equal(node.getblockchaininfo()['saplingWithdrawOnly'], {'height': 45, 'nextblock': True})
        stop_node(node, 0)
        self.refused(0, YUGEN + [STEP2] + wo(40), 'the old W (40)')
        self.nodes[0] = self.started(0, YUGEN + [STEP2] + wo(45), 'W at 45')

        print('== node 1: W at 60, tip 40, W changed above the tip')
        node = self.nodes[1]
        node.generate(40)
        stop_node(node, 1)
        for h, label in ((50, 'W moved to 50'), (41, 'W moved to 41, the next block'), (None, 'W removed'), (45, 'W at 45')):
            args = YUGEN + [STEP2] + wo(h)
            stop_node(self.started(1, args, label), 1)
        self.refused(1, YUGEN + [STEP2] + wo(40), 'W at 40, the tip')
        self.nodes[1] = self.started(1, YUGEN + [STEP2] + wo(45), 'W at 45')

        print('== node 2: a chain with no W and no record')
        node = self.nodes[2]
        assert 'saplingWithdrawOnly' not in node.getblockchaininfo()
        node.generate(50)
        stop_node(node, 2)
        self.refused(2, YUGEN + [STEP2] + wo(40), 'W at 40 below the tip of a datadir with no record', messages=(NO_RECORD, REINDEX))
        stop_node(self.started(2, YUGEN + [STEP2] + wo(60), 'W at 60, above the tip: nothing to guard, recorded'), 2)
        self.nodes[2] = self.started(2, YUGEN + [STEP2] + wo(60), 'W at 60 again')


if __name__ == '__main__':
    SaplingWithdrawOnlyHeightsTest().main()
