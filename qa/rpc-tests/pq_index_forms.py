#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""Coins of the two new output forms made before the update (beta7 IN-12, contract §2.6).

A node without a form (here: -pqmultisigforms=0, as 6.25.0-beta6 had neither) writes no address index row for a
multisig output `0x20 <32> OP_2 OP_CHECKPQMULTISIG` and counts it as transparent_ecc. Restarted in place with the form,
the node must end with the same rows and pools as a node that reindexed:
- getaddressbalance, getaddressdeltas, getaddressutxos and transparentPools (tip and every block) equal a -reindex node;
- a restart with nothing to do walks no coins;
- a build without the form writing in between (more such coins) is made good at the next start too;
- a multisig output in a new block is indexed at once.
Bonsai (`... OP_3 OP_CHECKPQSIG`) is built in this binary, so -pqmultisigforms=0 alone does not hide it: its coin is a
known form at every start. Its index key, Hash160(3 || keyHash) as Falcon's and SLH-DSA's, is tested in test_pq_hooks
(pq_hooks_forms_tests/address_index_type, both switches forced on).
"""

import hashlib
import os
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal, connect_nodes_bi, hex_str_to_bytes, start_node, stop_node, sync_blocks,
)
from test_framework import vault as v
from test_framework import yellowback_model as ym

COIN = 100000000
MULTISIG_RQK = bytes([0x4c, 0x55, 0x84])   # contract §2.6


def multisig_spk(policy_hash):
    return b'\x20' + policy_hash + bytes([0x52, 0xc3])


def bonsai_spk(key_hash):
    return b'\x20' + key_hash + bytes([0x53, 0xc2])


def h32(tag):
    return hashlib.sha256(tag.encode()).digest()


class PQIndexFormsTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def node_args(self, forms, extra=()):
        return ['-experimentalfeatures', '-insightexplorer', '-txindex', '-acceptnonstdtxn=1', '-pqmultisigforms=%d' % forms] + list(extra)

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(0)) for i in range(2)]
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def restart(self, i, forms, extra=()):
        stop_node(self.nodes[i], i)
        self.nodes[i] = start_node(i, self.options.tmpdir, self.node_args(forms, extra))

    def reconnect(self):
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)

    def pay(self, outs):
        """Mines a block on node 0 with one wallet transaction paying `outs` [(zatoshis, script)]."""
        node = self.nodes[0]
        need = sum(value for value, _ in outs)
        fee = 100000
        coins, have = [], 0
        for u in sorted(node.listunspent(1), key=lambda u: (u['txid'], u['vout'])):
            if (u['txid'], u['vout']) in self.used or not u['spendable']:
                continue
            coins.append(u)
            self.used.add((u['txid'], u['vout']))
            have += int(round(u['amount'] * COIN))
            if have >= need + fee:
                break
        assert have >= need + fee, 'the wallet is short'
        change = hex_str_to_bytes(node.validateaddress(node.getnewaddress())['scriptPubKey'])
        tx = v.make_tx([(u['txid'], u['vout'], v.SEQUENCE_FINAL) for u in coins], list(outs) + [(have - need - fee, change)])
        signed = node.signrawtransaction(v.tx_hex(tx))
        assert signed['complete'], signed
        txid = node.sendrawtransaction(signed['hex'])
        node.generate(1)
        assert txid in node.getblock(node.getbestblockhash())['tx']
        return txid

    def views(self, node):
        """Everything the index answers for the two multisig addresses, and the pools of every block."""
        out = {}
        for a in self.addresses:
            q = {'addresses': [a]}
            out[a] = (node.getaddressbalance(q), node.getaddressdeltas(q),
                      sorted(node.getaddressutxos(q), key=lambda u: (u['txid'], u['outputIndex'])))
        out['tip'] = node.getblockchaininfo()['transparentPools']
        out['blocks'] = [node.getblock(node.getblockhash(h))['transparentPools'] for h in range(node.getblockcount() + 1)]
        return out

    def walks(self, i):
        with open(os.path.join(self.options.tmpdir, 'node%d' % i, 'regtest', 'debug.log')) as f:
            log = f.read()
        return log.count('coins of the new forms made by a release without them'), log.count('no coin of the new forms')

    def assert_same(self, label):
        a, b = self.views(self.nodes[0]), self.views(self.nodes[1])
        for k in a:
            assert_equal(a[k], b[k])
        print('  %s: the updated node equals the reindexed node' % label)
        return a

    def pool(self, tp, name):
        return [p for p in tp['pools'] if p['id'] == name][0] if 'pools' in tp else tp[name]

    def run_test(self):
        self.used = set()
        node = self.nodes[0]
        node.generate(110)
        sync_blocks(self.nodes)

        m1, m2 = h32('policy one'), h32('policy two')
        self.addresses = [ym.base58check_encode(MULTISIG_RQK + m) for m in (m1, m2)]
        print('Without the form: two multisig coins of one address, a Bonsai coin, at two heights')
        self.pay([(COIN, multisig_spk(m1)), (COIN // 2, bonsai_spk(h32('bonsai key')))])
        node.generate(2)
        self.pay([(COIN // 4, multisig_spk(m1)), (3 * COIN // 10, multisig_spk(m2))])
        sync_blocks(self.nodes)
        off = node.getblockchaininfo()['transparentPools']

        print('Update in place (node 0) and a node that reindexed (node 1), both with the form')
        self.restart(0, 1)
        self.restart(1, 1, ['-reindex'])
        self.reconnect()
        assert_equal(self.nodes[1].getblockcount(), self.nodes[0].getblockcount())
        got = self.assert_same('update in place')
        assert_equal(self.walks(0), (1, 0))
        m1view = got[self.addresses[0]]
        assert_equal(m1view[0]['balance'], COIN + COIN // 4)
        assert_equal(len(m1view[1]), 2)
        assert_equal(len(m1view[2]), 2)
        assert_equal(got[self.addresses[1]][0]['balance'], 3 * COIN // 10)
        assert got['tip'] != off, 'the pools moved'
        print('  pools without the form: %s' % str(off)[:200])
        print('  pools with the form:    %s' % str(got['tip'])[:200])

        print('A restart with nothing to do walks no coin')
        self.restart(0, 1)
        self.reconnect()
        assert_equal(self.walks(0), (1, 0))
        self.assert_same('restart')

        print('A build without the form writes in between: one more coin, made good at the next start')
        stop_node(self.nodes[1], 1)
        self.restart(0, 0)
        self.pay([(COIN // 5, multisig_spk(m2))])
        self.restart(0, 1)
        self.nodes[1] = start_node(1, self.options.tmpdir, self.node_args(1))   # connects the new block with the form
        self.reconnect()
        got = self.assert_same('after a build without the form')
        # Three walks that find coins: the start without the form changes the forms mask (Bonsai only) and finds the
        # Bonsai coin; the next start with the form finds the new multisig coin.
        assert_equal(self.walks(0)[0], 3)
        assert_equal(got[self.addresses[1]][0]['balance'], 3 * COIN // 10 + COIN // 5)

        print('A new block with the form: indexed at once, on both nodes')
        self.pay([(COIN // 10, multisig_spk(m1))])
        sync_blocks(self.nodes)
        got = self.assert_same('new block')
        assert_equal(got[self.addresses[0]][0]['balance'], COIN + COIN // 4 + COIN // 10)


if __name__ == '__main__':
    PQIndexFormsTest().main()
