#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The wallet's own post-quantum mining address (doc/pqready.md, "The coinbase rule"): a node with a wallet and
no -mineraddress keeps mining across step 2 of the PQREADY coinbase rule with no act by its operator.

Regtest with -regtestshieldcoinbase, PQREADY at 5, step 1 at 10, step 2 at 20.

  node 0   Falcon active (-pqfalcon): the mining address is FN-DSA-512 (rqf...)
  node 1   Falcon not active: SLH-DSA-SHA2-128s (rqs...)
  node 2   -mineraddress, a P2PKH address: the refusal that names what to set

- below 20, through step 1, the coinbase pays the wallet's P2PKH address as before, and the wallet holds no
  mining address;
- from 20 it pays one post-quantum address, made once (one log line names it), the same for every block and
  after a restart; each node's own scheme;
- the reward is spent after maturity with z_sendmany to a transparent address, with change;
- node 2, whose -mineraddress is P2PKH, builds no template at 20: pq-coinbase-miner-address, with what to set.

    ZCASHD=<ycashd> python qa/rpc-tests/pqready_mining_key.py --portseed=<n> --tmpdir=<dir>
"""

import os
import time
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, nuparams, start_node, stop_node, wait_and_assert_operationid_status,
    z_sendmany_opid,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS

PQ_H, STEP1, STEP2 = 5, 10, 20
LEGACY_MINER = 'legacy-miner'


class PQReadyMiningKeyTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.cache_behavior = 'clean'

    def node_args(self, i):
        args = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-regtestshieldcoinbase',
                                           '-pqcoinbaseheight=%d' % STEP1, '-pqcoinbaseonlyheight=%d' % STEP2]
        if i == 0:
            args.append('-pqfalcon')
        if i == 2 and self.legacy_miner:
            args += ['-mineraddress=%s' % self.legacy_miner, '-minetolocalwallet=0']
        return args

    def setup_network(self, split=False):
        # each node mines its own chain: the scheme of the mining address is the node's own
        self.legacy_miner = None
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i)) for i in range(2)]
        self.legacy_miner = self.nodes[0].getnewaddress()
        self.nodes.append(start_node(2, self.options.tmpdir, self.node_args(2)))
        self.is_network_split = False

    def coinbase_out(self, node, height):
        vout = node.getblock(node.getblockhash(height), 2)['tx'][0]['vout']
        assert_equal(len(vout), 1)
        return vout[0]['scriptPubKey']

    def log_lines(self, i):
        with open(os.path.join(self.options.tmpdir, 'node%d' % i, 'regtest', 'debug.log'), encoding='utf-8', errors='replace') as f:
            return [l for l in f if 'this wallet now mines to its new post-quantum address' in l]

    def logged_once(self, i):
        """The one log line of the mining address. The node writes its log asynchronously: the line can reach the file
        after the RPC that caused it has answered, so wait for it, then assert that it is the only one."""
        deadline = time.time() + 120
        while not self.log_lines(i):
            assert time.time() < deadline, 'node %d logged no new mining address' % i
            time.sleep(0.25)
        lines = self.log_lines(i)
        assert_equal(len(lines), 1)
        return lines[0]

    def run_node(self, i, prefix):
        node = self.nodes[i]
        print('== node %d (%s)' % (i, prefix))
        node.generate(STEP2 - 1)
        for h in (PQ_H + 1, STEP1 - 1, STEP1, STEP2 - 1):     # above the fund mandate (regtest: 5)
            assert_equal(self.coinbase_out(node, h)['hex'][:6], '76a914')
        assert_equal(self.log_lines(i), [])
        print('    blocks up to %d, through step 1 (%d): the wallet\'s P2PKH address, no mining address made' % (STEP2 - 1, STEP1))

        node.generate(3)
        spk = self.coinbase_out(node, STEP2)
        address = spk['addresses'][0]
        assert address.startswith(prefix), address
        assert_equal(spk['hex'][-4:], {'rqf': '52c2', 'rqs': '51c2'}[prefix])
        for h in (STEP2 + 1, STEP2 + 2):
            assert_equal(self.coinbase_out(node, h), spk)
        line = self.logged_once(i)
        assert address in line, line
        assert_equal(node.validateaddress(address)['ismine'], True)
        print('    blocks %d to %d: %s, made once and logged' % (STEP2, STEP2 + 2, address))

        stop_node(node, i)
        self.nodes[i] = node = start_node(i, self.options.tmpdir, self.node_args(i))
        node.generate(100)
        assert_equal(self.coinbase_out(node, node.getblockcount()), spk)
        assert_equal(len(self.log_lines(i)), 1)
        print('    after a restart: the same address, no new key')

        # the reward of block 20 is mature: an ordinary send to a transparent address, with change
        dest = node.getnewaddress()
        txid = wait_and_assert_operationid_status(node, z_sendmany_opid(node, address, [(dest, Decimal('1'))]))
        tx = node.getrawtransaction(txid, 1)
        mined = {node.getblock(node.getblockhash(h))['tx'][0] for h in range(STEP2, STEP2 + 3)}
        assert {v['txid'] for v in tx['vin']} <= mined, tx['vin']
        assert_equal(tx['vShieldedOutput'], [])
        assert_equal(len(tx['vout']), 2)
        node.generate(1)
        assert_equal(node.getrawtransaction(txid, 1)['confirmations'], 1)
        assert [o for o in tx['vout'] if o['scriptPubKey'].get('addresses') == [dest] and o['value'] == Decimal('1')], tx['vout']
        print('    the mature reward spent with z_sendmany to a transparent address, with change: %s' % txid)

    def run_test(self):
        self.run_node(0, 'rqf')
        self.run_node(1, 'rqs')

        print('== node 2: a P2PKH -mineraddress at step 2')
        node = self.nodes[2]
        node.generate(STEP2 - 1)
        try:
            node.generate(1)
            raise AssertionError('a P2PKH -mineraddress mined at step 2')
        except JSONRPCException as e:
            msg = e.error['message']
            for part in ('pq-coinbase-miner-address', 'from height %d a coinbase pays post-quantum addresses only' % STEP2,
                         '-mineraddress is not a post-quantum address', '`getnewaddress pq`', 'mineraddress=<that address>',
                         'minetolocalwallet=0', 'restart'):
                assert part in msg, (part, msg)
            print('    refused   %s' % msg)
        assert_equal(node.getblockcount(), STEP2 - 1)


if __name__ == '__main__':
    PQReadyMiningKeyTest().main()
