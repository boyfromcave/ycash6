#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Peer relay of a mempool bundle with its two root proofs (doc/yugen-node.md N-D19), and the template
budget submitbundle shares with the template (N-D20). TEST-ONLY stub proofs (-yugenteststubproofs).

Nodes in a line, 0 - 1 - 2: a bundle submitted on node 0 reaches node 2's mempool through node 1,
and a block mined on node 2 holds it; every node then agrees on the Yugen root. A bundle that fits
W5 but not the template's coinbase reserve is refused by submitbundle, loudly. The proofs are outside
the txid and wtxid, so a peer's copy padded over that budget must not keep the honest copy out: peer A
sends the padded copy, peer B then sends the valid one, and the valid one is taken.
"""

import json
import os
import time

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import NetworkThread, NodeConn
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal, connect_nodes_bi, p2p_port, start_nodes, sync_blocks,
)
from tx_expiry_helper import TestNode
from yugen_bundle import ARGS, YUGEN_BRANCH_ID, ACT, bundle_tx, YugenBundleTest
from yugen_strip import PROTO, compact, msg_rawtx


def relay_msg(tx, pa, pb):
    """A "tx" message of a bundle with its two proofs after the transaction (N-D19)."""
    a, b = bytes.fromhex(pa), bytes.fromhex(pb)
    return msg_rawtx(bytes.fromhex(tx) + compact(2) + compact(len(a)) + a + compact(len(b)) + b)


class YugenBundleMempoolRelayTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.setup_clean_chain = True

    def setup_network(self, split=False):
        self.nodes = start_nodes(3, self.options.tmpdir, [ARGS] * 3)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        self.is_network_split = False

    helper = YugenBundleTest.helper
    fund_pool = YugenBundleTest.fund_pool

    def make_bundle(self, node, seed, pad_a, pad_b):
        h = node.getblockcount() + 1
        ha = (h - 1) // 16 * 16
        a = node.yugen_getanchor(ha)
        req = {'anchor': {'slot': (ha // 16) & 0xff, 'anchor_root': a['root'], 'reg_root': self.reg,
                          'block_hash': a['block_hash']},
               'n': 4, 'seed': seed, 'payee': '', 'branch_id': YUGEN_BRANCH_ID, 'network': 2,
               'height': h, 'activation': ACT, 'pad_a': pad_a, 'pad_b': pad_b}
        path = os.path.join(self.options.tmpdir, 'tb-%d.json' % seed)
        with open(path, 'w') as f:
            json.dump(req, f)
        b, pa, pb = self.helper('testbundle', path).split()
        return bundle_tx(bytes.fromhex(b)), pa, pb

    def wait_mempool(self, node, txid, timeout=120):
        end = time.time() + timeout
        while time.time() < end:
            if txid in node.getrawmempool():
                return
            time.sleep(0.5)
        raise AssertionError('bundle %s never reached the mempool' % txid)

    def run_test(self):
        n0, n1, n2 = self.nodes
        self.reg = self.helper('regroot')
        n0.generate(140)
        sync_blocks(self.nodes)
        self.fund_pool(n0, n1, 5)
        sync_blocks(self.nodes)

        # N-D20: proofs that fit W5 but not W5 less the template's coinbase reserve are refused.
        tx, pa, pb = self.make_bundle(n0, 9, 1800000, 630000)
        try:
            n0.submitbundle({'tx': tx, 'proofs': [pa, pb]})
            raise AssertionError('a bundle over the template budget was accepted')
        except JSONRPCException as e:
            assert 'yugen-bundle-over-template-budget' in e.error['message'], e.error
        assert_equal(n0.getrawmempool(), [])

        # N-D19: a bundle submitted on node 0 is mined by node 2, two hops away. Large proofs (2.3 MB)
        # make the "tx" message larger than the stock 2 MiB limit.
        tx, pa, pb = self.make_bundle(n0, 5, 1500000, 800000)
        r = n0.submitbundle({'tx': tx, 'proofs': [pa, pb]})
        txid = r['txid']
        self.wait_mempool(n1, txid)
        self.wait_mempool(n2, txid)
        tip = n2.generate(1)[0]
        assert txid in n2.getblock(tip)['tx']
        sync_blocks(self.nodes, timeout=60)
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), tip)
            assert_equal(n.yugen_getinfo()['root'], n2.yugen_getinfo()['root'])
            assert_equal(len(n.yugen_getblockdata(n.getblockcount())['bundles']), 1)
            assert_equal(n.getrawmempool(), [])

        # Review 2: a copy of an honest bundle with proofs padded over the template budget is refused,
        # but as corruption-possible, so the same wtxid with valid proofs from another peer is taken.
        # The bundle commits to its proofs' hashes, so the copy is the honest transaction with the padded
        # proofs of a twin bundle built with other padding: the same transaction, only the proofs differ.
        _, bad_a, bad_b = self.make_bundle(n0, 7, 1800000, 630000)
        tx, pa, pb = self.make_bundle(n0, 7, 1500000, 800000)
        bad_tx = tx
        peer_a, peer_b = TestNode(), TestNode()
        peer_a.add_connection(NodeConn('127.0.0.1', p2p_port(0), n0, peer_a, 'regtest', PROTO))
        peer_b.add_connection(NodeConn('127.0.0.1', p2p_port(0), n0, peer_b, 'regtest', PROTO))
        NetworkThread().start()
        peer_a.wait_for_verack()
        peer_b.wait_for_verack()
        peer_a.send_message(relay_msg(bad_tx, bad_a, bad_b))
        peer_a.sync_with_ping()
        assert_equal(n0.getrawmempool(), [])
        peer_b.send_message(relay_msg(tx, pa, pb))
        peer_b.sync_with_ping()
        end = time.time() + 120
        while not n0.getrawmempool() and time.time() < end:
            time.sleep(0.5)
        assert_equal(len(n0.getrawmempool()), 1)


if __name__ == '__main__':
    YugenBundleMempoolRelayTest().main()
