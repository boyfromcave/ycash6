#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The two heights of the PQREADY coinbase rule at start-up (doc/pqready.md, "Start-up" and "Changed heights").

The heights are no upgrades (no branch ID), so the rewind a changed upgrade height gets does not see them.
The block tree records the heights the chain was validated under, and a node started with another step 1 or
step 2 height refuses to start, naming -reindex, when a block it holds is at or above the smaller of the old
and the new height. With -reindex every block is validated again and the new heights are recorded.

Regtest, PQREADY at 5.

  node 0   step 1 at 10, step 2 at 20, a chain of 30 blocks: every change at or below the tip is refused;
           the same heights start; -reindex with step 2 at 25 reaches the tip (its blocks from 20 pay
           post-quantum addresses) and records 25; -reindex-chainstate is refused like a plain start
  node 1   step 1 at 10, no step 2, 30 blocks of legacy coinbase: step 2 at 25 is refused; with -reindex
           the chain stops at 24, the last block that meets the new rule, and the node mines on from there
  node 2   15 blocks: changes of a height above the tip are accepted and recorded, one at or below it is not
           (with the Falcon height, which the record holds too: moved above the tip accepted, below it refused)
  node 3   the schedule: a step 2 height where the founders' reward of before the Ycash upgrade is still
           required is refused (no coinbase could meet both rules)
  node 4   a datadir from the previous release (no record): only with PREV_YCASHD=<the previous ycashd> set,
           which builds a regtest chain with Vault (so PQREADY, so step 1) at 5; this ycashd refuses it with the
           no-record message, starts it with -reindex, and starts a fresh one of the previous release with no
           step height and nothing recorded (CI's functional shard that runs this script fetches the
           previous release's published ycashd for it: PREV_YCASHD_TAG in .github/workflows/yellowback-tests.yml)

    ZCASHD=<ycashd> python qa/rpc-tests/pqready_coinbase_heights.py --portseed=<n> --tmpdir=<dir>
"""

import os
import shutil
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    OVERWINTER_BRANCH_ID, PQREADY_BRANCH_ID, SAPLING_BRANCH_ID, VAULT_BRANCH_ID, assert_equal, assert_start_raises_init_error,
    bitcoind_processes, nuparams, start_node, stop_node,
)
from test_framework import pq
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS

PQ_H = 5
CHANGED = 'The heights of the post-quantum coinbase rule have changed'
REINDEX = 'You need to rebuild the database using -reindex'
NO_RECORD = "This node's block database has no record of the heights of the post-quantum coinbase rule"
FOUNDERS = "The post-quantum-only coinbase height (step 2) must not be at a height that still requires the founders' reward (before the Ycash upgrade)"


def heights(step1=None, step2=None):
    return (['-pqcoinbaseheight=%d' % step1] if step1 is not None else []) + (['-pqcoinbaseonlyheight=%d' % step2] if step2 is not None else [])


class PQReadyCoinbaseHeightsTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 5
        self.cache_behavior = 'clean'

    def node_args(self, extra):
        return list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H)] + list(extra)

    def setup_network(self, split=False):
        self.nodes = [start_node(0, self.options.tmpdir, self.node_args(heights(10, 20))),
                      start_node(1, self.options.tmpdir, self.node_args(heights(10))),
                      start_node(2, self.options.tmpdir, self.node_args(heights(10)))]
        self.is_network_split = False

    def refused(self, i, extra, label, messages=(CHANGED, REINDEX), raw=False):
        for message in messages:
            assert_start_raises_init_error(i, self.options.tmpdir, extra if raw else self.node_args(extra), message)
            bitcoind_processes.pop(i, None)
        print('    refused   %s' % label)

    def started(self, i, extra, label):
        node = start_node(i, self.options.tmpdir, self.node_args(extra))
        print('    started   %s' % label)
        return node

    def log(self, i, needle):
        with open(os.path.join(self.options.tmpdir, 'node%d' % i, 'regtest', 'debug.log'), encoding='utf-8', errors='replace') as f:
            return [l for l in f if needle in l]

    def is_pq(self, node, height):
        out = node.getblock(node.getblockhash(height), 2)['tx'][0]['vout'][0]
        return bool(pq.parse_pqpkh(bytes.fromhex(out['scriptPubKey']['hex'])))

    def run_test(self):
        tmp = self.options.tmpdir

        print('== node 0: step 1 at 10, step 2 at 20, tip 30')
        node = self.nodes[0]
        node.generate(30)
        tip = node.getbestblockhash()
        assert not self.is_pq(node, 19) and self.is_pq(node, 20)
        stop_node(node, 0)
        self.refused(0, heights(10, 25), 'step 2 moved up to 25 (blocks 20 to 24 were held to it)')
        self.refused(0, heights(10, 19), 'step 2 moved down to 19')
        self.refused(0, heights(10), 'step 2 removed')
        self.refused(0, heights(10, 40), 'step 2 moved above the tip, to 40 (the old height is below it)')
        self.refused(0, heights(12, 20), 'step 1 moved up to 12')
        self.refused(0, heights(8, 20), 'step 1 moved down to 8')
        self.refused(0, heights(None, 20), 'step 1 left to its default, PQREADY\'s height (%d)' % PQ_H)
        assert_start_raises_init_error(0, tmp, self.node_args(heights(10, 25)), 'step 1: 10, was 10; step 2: 25, was 20')
        bitcoind_processes.pop(0, None)
        node = self.started(0, heights(10, 20), 'the same heights')
        assert_equal(node.getbestblockhash(), tip)
        stop_node(node, 0)
        node = self.started(0, heights(10, 25) + ['-reindex'], 'step 2 at 25 with -reindex')
        deadline = time.time() + 300
        while node.getblockcount() < 30:
            assert time.time() < deadline, 'the reindex did not reach the tip'
            time.sleep(0.5)
        assert_equal(node.getbestblockhash(), tip)
        stop_node(node, 0)
        node = self.started(0, heights(10, 25), 'step 2 at 25 again, no -reindex: recorded')
        assert_equal(node.getbestblockhash(), tip)
        stop_node(node, 0)
        self.refused(0, heights(10, 20), 'the old heights (step 2 at 20)')
        self.refused(0, heights(10, 20) + ['-reindex-chainstate'], 'the same with -reindex-chainstate (it does not repeat the acceptance checks)')
        self.nodes[0] = self.started(0, heights(10, 25), 'step 2 at 25')

        print('== node 1: no step 2, 30 legacy coinbase blocks; then step 2 at 25')
        node = self.nodes[1]
        node.generate(30)
        assert not self.is_pq(node, 25) and not self.is_pq(node, 30)
        stop_node(node, 1)
        self.refused(1, heights(10, 25), 'step 2 at 25: blocks 25 to 30 pay legacy coinbase')
        finished = len(self.log(1, 'Reindexing finished'))
        node = self.started(1, heights(10, 25) + ['-reindex'], 'the same with -reindex')
        deadline = time.time() + 300
        while len(self.log(1, 'Reindexing finished')) == finished:     # every block read and offered
            assert time.time() < deadline, 'the reindex did not finish'
            time.sleep(0.5)
        assert_equal(node.getblockcount(), 24)
        print('    the reindexed chain stops at 24: block 25 does not meet the new rule')
        node.generate(2)
        assert self.is_pq(node, 25) and self.is_pq(node, 26)
        print('    it mines on: blocks 25 and 26 pay the wallet\'s post-quantum address')
        stop_node(node, 1)
        self.nodes[1] = self.started(1, heights(10, 25), 'step 2 at 25, no -reindex: recorded')

        print('== node 2: tip 15; a height changed above the tip')
        node = self.nodes[2]
        node.generate(15)
        stop_node(node, 2)
        for extra, label in ((heights(10, 20), 'step 2 set, at 20'), (heights(10, 18), 'step 2 moved to 18'),
                             (heights(10, 16), 'step 2 moved to 16, the next block'), (heights(10), 'step 2 removed again')):
            stop_node(self.started(2, extra, label), 2)
        self.refused(2, heights(12), 'step 1 moved from 10 to 12, below the tip')
        self.refused(2, heights(10, 15), 'step 2 at 15, the tip')
        # the record holds the Falcon height too (check 2 reads it; none recorded so far)
        stop_node(self.started(2, heights(10) + ['-pqfalconheight=20'], 'Falcon at 20, above the tip'), 2)
        self.refused(2, heights(10) + ['-pqfalconheight=12'], 'Falcon moved from 20 to 12, below the tip',
                     messages=(CHANGED, 'Falcon: 12, was 20', REINDEX))
        stop_node(self.started(2, heights(10), 'Falcon removed (20, above the tip)'), 2)
        self.nodes[2] = node = self.started(2, heights(10, 16), 'step 2 at 16')
        node.generate(1)
        assert self.is_pq(node, 16)

        print('== node 3: the schedule and the founders\' reward of before the Ycash upgrade')
        no_ycash = [nuparams(OVERWINTER_BRANCH_ID, 1), nuparams(SAPLING_BRANCH_ID, 1), nuparams(PQREADY_BRANCH_ID, PQ_H)]
        node = start_node(3, tmp, no_ycash)
        last = None
        for h in range(1, 400):
            if node.getblocksubsidy(h)['founders'] > 0:
                last = h
        stop_node(node, 3)
        assert last is not None and last > PQ_H + 2, last
        for step2 in (PQ_H + 1, 50, last):
            self.refused(3, no_ycash + heights(None, step2), 'step 2 at %d, no Ycash upgrade (the founders\' reward runs to %d)' % (step2, last),
                         messages=(FOUNDERS,), raw=True)
        node = start_node(3, tmp, no_ycash + heights(None, last + 1))
        print('    started   step 2 at %d, the first height past it' % (last + 1))
        self.nodes.append(node)

        prev = os.environ.get('PREV_YCASHD')
        if not prev:
            print('== node 4: SKIPPED, a datadir from the previous release needs PREV_YCASHD=<its ycashd>')
            return
        print('== node 4: a datadir from the previous release (%s), no record' % prev)
        vault = list(YCASH_UPGRADE_ARGS) + [nuparams(VAULT_BRANCH_ID, PQ_H)]     # PQREADY implied at 5 here
        old = start_node(4, tmp, vault, binary=prev)
        old.generate(20)
        stop_node(old, 4)
        self.refused(4, vault, 'the previous release\'s chain at 20, step 1 at 5 (implied): no record', messages=(NO_RECORD, REINDEX), raw=True)
        node = start_node(4, tmp, vault + ['-reindex'])
        deadline = time.time() + 300
        while node.getblockcount() < 20:
            assert time.time() < deadline, 'the reindex did not reach 20'
            time.sleep(0.5)
        print('    started   the same with -reindex: the chain is validated again and the heights recorded')
        stop_node(node, 4)
        stop_node(start_node(4, tmp, vault), 4)
        print('    started   again with no -reindex')
        # no step height (no PQREADY): a fresh datadir of the previous release starts as it did
        shutil.rmtree(os.path.join(tmp, 'node4', 'regtest'))
        plain = list(YCASH_UPGRADE_ARGS)
        old = start_node(4, tmp, plain, binary=prev)
        old.generate(20)
        stop_node(old, 4)
        node = start_node(4, tmp, plain)
        assert_equal(node.getblockcount(), 20)
        node.generate(1)
        stop_node(node, 4)
        print('    started   a fresh datadir of the previous release at 20 with no step height (nothing to guard)')


if __name__ == '__main__':
    PQReadyCoinbaseHeightsTest().main()
