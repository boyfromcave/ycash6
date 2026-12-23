#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The Sapling-no-deposit height at start-up (doc/yugen-node.md, "Sapling no-deposit": the order of
the heights and the changed-height guard).

  the order   refused: a no-deposit height with no step 2 height, below the step 2 height, below the
              Yugen height, with no Yugen height, and one that is not a block height
  node 0      Vault 16, Yugen 32, step 2 20, W 40, a chain of 50: a W moved (up, down, removed, above
              the tip) is refused naming -reindex; the same W starts; -reindex with W at 45 reaches the
              tip and records it; then W 45 starts with no -reindex and W 40 is refused
  node 1      W 60, tip 40: W moved between heights above the tip starts and is recorded; one at the tip is not
              then its record under the key of releases up to 6.25.0-beta6 only: guarded as before, starts
              with no -reindex; two records that differ: refused naming both and -reindex, which mends it
  node 2      a chain of 50 with no W (no record); the option's name up to 6.25.0-beta6 does nothing; then
              W at 40: refused as a database with no record

The Yugen verifier helper must be at src/yugen-leafverify or $YUGEN_LEAFVERIFY.

    ZCASHD=<ycashd> python qa/rpc-tests/sapling_no_deposit_heights.py --portseed=<n> --tmpdir=<dir>
"""

import os
import struct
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
CHANGED = 'The Sapling no-deposit height has changed'
REINDEX = 'You need to rebuild the database using -reindex'
NO_RECORD = "This node's block database has no record of the Sapling no-deposit height"


def nd(h):
    return ['-saplingnodepositheight=%d' % h] if h is not None else []


def crc32c(data):
    crc = 0xffffffff
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
    return crc ^ 0xffffffff


KEEP = object()


def set_records(datadir, old=KEEP, current=KEEP):
    """Sets (a height), deletes (None) or keeps the stopped node's records of W: the key of releases up to
    6.25.0-beta6 and the current one. One LevelDB write batch in a log file of its own, newer than every
    other, which the node replays when it opens the block index."""
    index = os.path.join(datadir, 'regtest', 'blocks', 'index')
    numbers = [int(f.split('.')[0].split('-')[-1]) for f in os.listdir(index) if f[0].isdigit() or f.startswith('MANIFEST')]
    number = max(numbers) + 10
    ops, count = b'', 0
    for name, height in ((b'saplingwithdrawonlyheight', old), (b'saplingnodepositheight', current)):
        if height is KEEP:
            continue
        count += 1
        key = b'F' + bytes([len(name)]) + name
        ops += bytes([0 if height is None else 1, len(key)]) + key
        if height is not None:
            ops += b'\x04' + struct.pack('<i', height)
    # sequence number (above any the test reaches, and rising from call to call), then the count
    batch = struct.pack('<QI', (1 << 40) + (number << 16), count) + ops
    crc = crc32c(b'\x01' + batch)          # record type FULL
    masked = (((crc >> 15) | (crc << 17)) + 0xa282ead8) & 0xffffffff
    with open(os.path.join(index, '%06d.log' % number), 'wb') as f:
        f.write(struct.pack('<IHB', masked, len(batch), 1) + batch)


class SaplingNoDepositHeightsTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.cache_behavior = 'clean'

    def setup_network(self, split=False):
        self.nodes = [start_node(0, self.options.tmpdir, YUGEN + [STEP2] + nd(40)),
                      start_node(1, self.options.tmpdir, YUGEN + [STEP2] + nd(60)),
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
            (YUGEN + nd(40), 'The Sapling no-deposit height requires a post-quantum-only coinbase height (step 2)', 'no step 2'),
            (YUGEN + ['-pqcoinbaseonlyheight=50'] + nd(40), 'The Sapling no-deposit height must not be below the post-quantum-only coinbase height (step 2)', 'below step 2'),
            (YUGEN + [STEP2] + nd(31), 'The Sapling no-deposit height requires Yugen active at or below it', 'below Yugen'),
            (BASE + [STEP2] + nd(40), 'The Sapling no-deposit height requires Yugen active at or below it', 'no Yugen'),
            (YUGEN + [STEP2, '-saplingnodepositheight=abc'], '-saplingnodepositheight must be a block height', 'not a height'),
            (YUGEN + [STEP2, '-saplingnodepositheight=-1'], '-saplingnodepositheight must be a block height', 'negative'),
        ]:
            self.refused(0, args, label, messages=(msg,))
        stop_node(self.started(0, YUGEN + [STEP2] + nd(32), 'W at the Yugen height (32), above step 2'), 0)
        stop_node(self.started(0, YUGEN + ['-pqcoinbaseonlyheight=40'] + nd(40), 'W at the step 2 height (40)'), 0)

        print('== node 0: W at 40, a chain of 50')
        node = self.started(0, YUGEN + [STEP2] + nd(40), 'W at 40')
        info = node.getblockchaininfo()['saplingNoDeposit']
        assert_equal(info, {'height': 40, 'nextblock': False})
        node.generate(50)
        tip = node.getbestblockhash()
        stop_node(node, 0)
        self.refused(0, YUGEN + [STEP2] + nd(45), 'W moved up to 45')
        self.refused(0, YUGEN + [STEP2] + nd(35), 'W moved down to 35')
        self.refused(0, YUGEN + [STEP2], 'W removed')
        self.refused(0, YUGEN + [STEP2] + nd(60), 'W moved above the tip, to 60 (the old height is below it)')
        assert_start_raises_init_error(0, self.options.tmpdir, YUGEN + [STEP2] + nd(45), '(45, was 40)')
        bitcoind_processes.pop(0, None)
        node = self.started(0, YUGEN + [STEP2] + nd(40), 'the same W')
        assert_equal(node.getbestblockhash(), tip)
        stop_node(node, 0)
        node = self.started(0, YUGEN + [STEP2] + nd(45) + ['-reindex'], 'W at 45 with -reindex')
        deadline = time.time() + 300
        while node.getblockcount() < 50:
            assert time.time() < deadline, 'the reindex did not reach the tip'
            time.sleep(0.5)
        assert_equal(node.getbestblockhash(), tip)
        stop_node(node, 0)
        node = self.started(0, YUGEN + [STEP2] + nd(45), 'W at 45 again, no -reindex: recorded')
        assert_equal(node.getblockchaininfo()['saplingNoDeposit'], {'height': 45, 'nextblock': True})
        stop_node(node, 0)
        self.refused(0, YUGEN + [STEP2] + nd(40), 'the old W (40)')

        print('== node 0: the record under the old key')
        datadir = os.path.join(self.options.tmpdir, 'node0')
        set_records(datadir, old=45, current=None)
        self.refused(0, YUGEN + [STEP2] + nd(40), 'W at 40, only the old key (45)', messages=('(40, was 45)', REINDEX))
        for label in ('W at 45, only the old key (45)', 'W at 45, both keys (45)'):
            node = self.started(0, YUGEN + [STEP2] + nd(45), label)
            assert_equal(node.getbestblockhash(), tip)
            stop_node(node, 0)
        # The start above wrote the current key: without the old one the record is still there.
        set_records(datadir, old=None)
        stop_node(self.started(0, YUGEN + [STEP2] + nd(45), 'W at 45, only the current key'), 0)
        set_records(datadir, old=40)
        for h in (45, 40):
            self.refused(0, YUGEN + [STEP2] + nd(h), 'W at %d, two records that differ' % h, messages=(
                'two different records of the Sapling no-deposit height (45, and 40 written by', REINDEX))
        node = self.started(0, YUGEN + [STEP2] + nd(45) + ['-reindex'], 'W at 45 with -reindex')
        deadline = time.time() + 300
        while node.getblockcount() < 50:
            assert time.time() < deadline, 'the reindex did not reach the tip'
            time.sleep(0.5)
        stop_node(node, 0)
        self.nodes[0] = self.started(0, YUGEN + [STEP2] + nd(45), 'W at 45, one record again')

        print('== node 1: W at 60, tip 40, W changed above the tip')
        node = self.nodes[1]
        node.generate(40)
        stop_node(node, 1)
        for h, label in ((50, 'W moved to 50'), (41, 'W moved to 41, the next block'), (None, 'W removed'), (45, 'W at 45')):
            args = YUGEN + [STEP2] + nd(h)
            stop_node(self.started(1, args, label), 1)
        self.refused(1, YUGEN + [STEP2] + nd(40), 'W at 40, the tip')
        self.nodes[1] = self.started(1, YUGEN + [STEP2] + nd(45), 'W at 45')

        print('== node 2: a chain with no W and no record')
        node = self.nodes[2]
        assert 'saplingNoDeposit' not in node.getblockchaininfo()
        node.generate(50)
        stop_node(node, 2)
        node = self.started(2, YUGEN + [STEP2, '-saplingwithdrawonlyheight=40'], 'the old option at 40, below the tip: no effect')
        assert 'saplingNoDeposit' not in node.getblockchaininfo()
        stop_node(node, 2)
        self.refused(2, YUGEN + [STEP2] + nd(40), 'W at 40 below the tip of a datadir with no record', messages=(NO_RECORD, REINDEX))
        stop_node(self.started(2, YUGEN + [STEP2] + nd(60), 'W at 60, above the tip: nothing to guard, recorded'), 2)
        self.nodes[2] = self.started(2, YUGEN + [STEP2] + nd(60), 'W at 60 again')


if __name__ == '__main__':
    SaplingNoDepositHeightsTest().main()
