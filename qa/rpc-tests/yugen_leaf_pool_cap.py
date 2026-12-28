#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
-yugenleafpoolbytes: the bytes of the Yugen leaves (transfers and deposits) a mempool holds are
capped; bundles are not counted (mempool policy, no consensus change; lead architect 2026-12-04).

TEST-ONLY bundle proofs (-yugenteststubproofs, as yugen_bundle.py); the leaves are real sends by
the Yugen wallet engine (yewd-yugen, YEWD_YUGEN), here attached to node 1, which has no cap.

- node 0 with a cap below one leaf takes no leaf, neither from its peer nor by sendrawtransaction
  (yugen-leaf-pool-full); the peer is not penalised and stays connected;
- node 0 restarted with room for one leaf takes a leaf transfer from its peer and refuses the next
  leaf (a deposit) while the first is pooled;
- a bundle carrying the first leaf is accepted at the cap (bundles are not counted) and supersedes
  it; the refused deposit is then taken (a capacity refusal is not remembered), and mined.
"""

import json
import os
import subprocess
import tempfile
import time

from test_framework.authproxy import JSONRPCException
from test_framework.util import (
    assert_equal, connect_nodes_bi, rpc_auth_pair, rpc_port, start_node, start_nodes, stop_node,
    sync_blocks, sync_mempools,
)
from yugen_bundle import ARGS, WALLET, deposit_source, engine_address, leaf_deposit
from yugen_bundle_supersede import YugenBundleSupersedeTest, leaf_transfer

WNODE = 1   # the wallet engine's node


class YugenLeafPoolCapTest(YugenBundleSupersedeTest):
    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [ARGS + ['-yugenleafpoolbytes=1'], ARGS + ['-yugenleafpoolbytes=0']])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def wallet(self, *args):
        u, p = rpc_auth_pair(WNODE)
        r, w = os.pipe()
        os.write(w, ('44' * 32 + '\n').encode())
        os.close(w)
        try:
            out = subprocess.run([WALLET, '-network=regtest', '-node=127.0.0.1:%d' % rpc_port(WNODE), '-rpcuser=' + u,
                                  '-rpcpassword=' + p, '-datadir=' + self.wdir, '-seedfd=3'] + list(args),
                                 capture_output=True, text=True, timeout=1800, pass_fds=(3,),
                                 preexec_fn=lambda: os.dup2(r, 3))
        finally:
            os.close(r)
        assert out.returncode == 0, (args[:1], out.stdout, out.stderr[-2000:])
        return json.loads(out.stdout)

    def txid(self, sent):
        return sent if isinstance(sent, str) else sent['txid']

    def refused_full(self, node, txid):
        raw = self.nodes[WNODE].getrawtransaction(txid)
        try:
            node.sendrawtransaction(raw)
            raise AssertionError('leaf over the cap accepted')
        except JSONRPCException as e:
            assert 'yugen-leaf-pool-full' in e.error['message'], e.error['message']

    def peer_ok(self, node):
        peers = node.getpeerinfo()
        assert len(peers) >= 1, 'peer disconnected'
        for p in peers:
            assert_equal(p['banscore'], 0)

    def settle(self, txid):
        """Wait for the relay to have happened (node 1 announced, node 0 judged) and check node 0 kept nothing."""
        time.sleep(10)
        assert txid in self.nodes[1].getrawmempool()
        assert txid not in self.nodes[0].getrawmempool()

    def run_test(self):
        n0, n1 = self.nodes
        self.reg = self.helper('regroot')
        self.wdir = tempfile.mkdtemp(prefix='yewd-yugen-', dir=self.options.tmpdir)
        n0.generate(140)
        sync_blocks(self.nodes)
        # the deposits are built and sent by the wallet engine's node (WNODE), from coins node 0 pays it
        dep = engine_address(self.wallet)
        src1, _ = deposit_source(n1, 5, n0.sendtoaddress)
        src2, _ = deposit_source(n1, 5, n0.sendtoaddress)
        n0.generate(1)
        sync_blocks(self.nodes)

        # A cap below one leaf: node 0 takes no leaf (a bundles-only node), and does not penalise the peer.
        d1 = leaf_deposit(self.nodes[WNODE], src1, dep, 5)
        self.settle(d1)
        self.refused_full(n0, d1)
        self.peer_ok(n0)
        size = n1.getrawmempool(True)[d1]['size']
        print('leaf deposit size:', size)
        assert size > 1000000, size
        blk = n1.getblock(n1.generate(1)[0])
        assert d1 in blk['tx']
        n1.generate(20)
        sync_blocks(self.nodes)

        # Room for one leaf.
        stop_node(n0, 0)
        cap = size + size // 2
        self.nodes[0] = n0 = start_node(0, self.options.tmpdir, ARGS + ['-yugenleafpoolbytes=%d' % cap])
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)

        to = self.wallet('newaddress')
        to = to if isinstance(to, str) else to['address']
        leaf = self.txid(self.wallet('send', json.dumps([to, 1.0])))
        sync_mempools(self.nodes)
        assert leaf in n0.getrawmempool()

        # The next leaf (a deposit) is over the cap at node 0 while the first is pooled.
        d2 = leaf_deposit(self.nodes[WNODE], src2, dep, 5)
        self.settle(d2)
        self.refused_full(n0, d2)
        self.peer_ok(n0)
        assert leaf in n0.getrawmempool()

        # A bundle is not counted: the one carrying the first leaf is accepted and supersedes it.
        t = leaf_transfer(n0.getrawtransaction(leaf))
        txhex, proofs = self.make(n0, 1, 8, t[1], [t])
        r = n0.submitbundle({'tx': txhex, 'proofs': proofs})
        assert r['accepted']
        mp = n0.getrawmempool()
        assert r['txid'] in mp and leaf not in mp, mp

        # The refused deposit was not remembered: with room again node 0 takes it.
        n0.sendrawtransaction(n1.getrawtransaction(d2))
        assert d2 in n0.getrawmempool()
        self.peer_ok(n0)
        blk = n0.getblock(n0.generate(1)[0])
        assert r['txid'] in blk['tx'] and d2 in blk['tx'] and leaf not in blk['tx'], blk['tx']
        sync_blocks(self.nodes)
        assert_equal(n0.getrawmempool(), [])


if __name__ == '__main__':
    YugenLeafPoolCapTest().main()
