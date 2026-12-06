#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
A node re-connects every stored Yugen block from its own data, offline (beta6.1; found building a
fast-testnet snapshot, blocks 513,815 and 513,818 of testnet-yb-fast).

A bundle's two proofs are sidecar data: the block files hold the committed bytes only (SER_DISK), the
sidecar is kept beside them (<datadir>/yugen/proofs/blk-<hash>.bin), and once the block is
MAX_REORG_LENGTH deep the proof store drops the bundle's own file (PruneProofStore). Before the fix a
-reindex read the block back without its sidecar, AcceptBlock's SaveSidecar deleted the stored file,
and the block could not be connected again ("bad-yugen-bundle-proofs-missing") without a peer.

TEST-ONLY PROOFS (-yugenteststubproofs), as yugen_bundle.py.

- node 0 mines a bundle; node 1 takes the block, with its sidecar, by relay;
- 100 more blocks: on node 1 the bundle's proof file is pruned and only the block's sidecar file holds
  the proofs;
- with node 0 stopped (no peer), node 1 restarted with -reindex reaches the same tip and Yugen root; so
  it does with -reindex-chainstate and with a plain restart; the sidecar file is still there;
- serving: node 2, offline from the start, syncs from node 1 alone and takes the bundle block by getdata,
  its proofs served from node 1's stored sidecar (ReadBlockFromDisk, AttachSidecar), not the pruned store.
"""

import json
import os
import time

import test_framework.util as util
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal, connect_nodes_bi, start_node, start_nodes, stop_node, sync_blocks,
)
from yugen_bundle import ARGS, YUGEN_BRANCH_ID, ACT, bundle_tx, YugenBundleTest

MAX_REORG_LENGTH = 99   # main.h: COINBASE_MATURITY - 1


class YugenProofStoreReindexTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.setup_clean_chain = True

    def setup_network(self, split=False):
        self.nodes = start_nodes(3, self.options.tmpdir, [ARGS] * 3)   # node 2 stays offline until the end
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    helper = YugenBundleTest.helper
    fund_pool = YugenBundleTest.fund_pool

    def proofs_dir(self, i):
        return os.path.join(self.options.tmpdir, 'node%d' % i, 'regtest', 'yugen', 'proofs')

    def debug_log(self, i):
        with open(os.path.join(self.options.tmpdir, 'node%d' % i, 'regtest', 'debug.log')) as f:
            return f.read()

    def wait_for_height(self, i, height, timeout=300):
        """Until node i reaches `height`; fails at once if its process exits, and shows its debug.log tail on a timeout."""
        deadline = time.time() + timeout
        while self.nodes[i].getblockcount() < height:
            if util.bitcoind_processes[i].poll() is not None:
                raise AssertionError("node %d exited (status %s):\n%s" % (i, util.bitcoind_processes[i].returncode, self.log_tail(i)))
            if time.time() > deadline:
                raise AssertionError("node %d at %d, not %d, after %ds:\n%s" % (i, self.nodes[i].getblockcount(), height, timeout, self.log_tail(i)))
            time.sleep(0.5)

    def log_tail(self, i, lines=40):
        return "\n".join(self.debug_log(i).splitlines()[-lines:])

    def restart_offline(self, extra, tip, height, root):
        stop_node(self.nodes[1], 1)
        self.nodes[1] = n1 = start_node(1, self.options.tmpdir, list(ARGS) + extra)
        self.wait_for_height(1, height)
        assert_equal(n1.getpeerinfo(), [])
        assert_equal(n1.getblockcount(), height)
        assert_equal(n1.getbestblockhash(), tip)
        assert_equal(n1.yugen_getinfo()['root'], root)
        assert 'proofs-missing' not in self.debug_log(1), 'a block was refused for missing proofs'

    def mine_buried_bundle(self, n0, n1):
        """Node 0 mines a bundle, node 1 takes the block with its sidecar by relay, and the block is buried past
        MAX_REORG_LENGTH: node 1's proof store prunes the bundle's own file, the block's sidecar file keeps the
        proofs. Returns (the block hash, the bundle's txid)."""
        self.reg = self.helper('regroot')
        n0.generate(140)
        sync_blocks([n0, n1])
        self.fund_pool(n0, n1, 5)
        sync_blocks([n0, n1])

        h = n0.getblockcount() + 1
        ha = (h - 1) // 16 * 16
        a = n0.yugen_getanchor(ha)
        req = {'anchor': {'slot': (ha // 16) & 0xff, 'anchor_root': a['root'], 'reg_root': self.reg,
                          'block_hash': a['block_hash']},
               'n': 4, 'seed': 7, 'payee': '', 'branch_id': YUGEN_BRANCH_ID, 'network': 2,
               'height': h, 'activation': ACT}
        path = os.path.join(self.options.tmpdir, 'tb.json')
        with open(path, 'w') as f:
            json.dump(req, f)
        b, pa, pb = self.helper('testbundle', path).split()
        txid = n0.submitbundle({'tx': bundle_tx(bytes.fromhex(b)), 'proofs': [pa, pb]})['txid']
        blk = n0.generate(1)[0]
        assert txid in n0.getblock(blk)['tx']
        sync_blocks([n0, n1])
        assert_equal(n1.getbestblockhash(), blk)

        # Bury the bundle block past MAX_REORG_LENGTH: node 1's proof store prunes the bundle's own file,
        # the block's sidecar file keeps the proofs.
        n0.generate(MAX_REORG_LENGTH + 1)
        sync_blocks([n0, n1])
        files = os.listdir(self.proofs_dir(1))
        assert txid + '.bin' not in files, 'the bundle\'s proof file was not pruned: %s' % files
        assert 'blk-%s.bin' % blk in files, 'node 1 stored no sidecar for the bundle block: %s' % files
        return blk, txid

    def run_test(self):
        n0, n1, n2 = self.nodes
        blk, txid = self.mine_buried_bundle(n0, n1)
        tip, height, root = n1.getbestblockhash(), n1.getblockcount(), n1.yugen_getinfo()['root']

        # No peer from here on.
        stop_node(n0, 0)

        self.restart_offline(['-reindex'], tip, height, root)
        assert 'blk-%s.bin' % blk in os.listdir(self.proofs_dir(1)), 'the reindex dropped the stored sidecar'
        assert_equal(len(self.nodes[1].yugen_getblockdata(height - MAX_REORG_LENGTH - 1)['bundles']), 1)
        self.restart_offline(['-reindex-chainstate'], tip, height, root)
        self.restart_offline([], tip, height, root)
        assert 'blk-%s.bin' % blk in os.listdir(self.proofs_dir(1))

        # Serving: node 2 syncs from node 1 alone (node 0 is stopped) and takes the bundle block with its proofs.
        assert_equal(n2.getblockcount(), 0)
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks([self.nodes[1], n2], timeout=120)
        assert_equal(n2.getbestblockhash(), tip)
        assert_equal(n2.yugen_getinfo()['root'], root)
        assert_equal(len(n2.yugen_getblockdata(height - MAX_REORG_LENGTH - 1)['bundles']), 1)
        self.nodes[0] = start_node(0, self.options.tmpdir, list(ARGS))   # for the framework's shutdown


if __name__ == '__main__':
    YugenProofStoreReindexTest().main()
