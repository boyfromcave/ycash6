#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
#
# getaddressutxos lists exactly the unspent coins when blocks create and spend many coins at once:
# connected, disconnected, connected again, and after a restart. The check of the address unspent index
# at start runs once.

import os

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, start_nodes, stop_nodes, wait_bitcoinds

OUTPUTS = 100
SPENT = 90
BLOCKS = 3
FEE = Decimal('0.02')
CHECKED = 'address unspent index checked in'


class AddressIndexSameBlockTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 1
        self.cache_behavior = 'clean'

    def setup_network(self, split=False):
        self.start()
        self.is_network_split = False

    def start(self):
        self.nodes = start_nodes(1, self.options.tmpdir, [[
            '-txindex', '-experimentalfeatures', '-insightexplorer', '-allowdeprecated=getnewaddress']])

    def checks(self):
        with open(os.path.join(self.options.tmpdir, 'node0', 'regtest', 'debug.log'), encoding='utf8') as f:
            return [line for line in f if CHECKED in line]

    def send(self, inputs, outputs):
        node = self.nodes[0]
        signed = node.signrawtransaction(node.createrawtransaction(inputs, outputs))
        assert_equal(signed['complete'], True)
        return node.sendrawtransaction(signed['hex'], True)

    def compare(self, unspent):
        """The index against the coin set, and both against the number expected."""
        node = self.nodes[0]
        coins = {c for c in self.coins if node.gettxout(c[0], c[1], False) is not None}
        rows = node.getaddressutxos({'addresses': self.addresses})
        listed = {(r['txid'], r['outputIndex']) for r in rows}
        assert_equal(len(rows), len(listed))
        assert_equal((len(listed - coins), len(coins - listed)), (0, 0))
        assert_equal(len(coins), unspent)

    def run_test(self):
        node = self.nodes[0]
        node.generate(100 + BLOCKS)
        self.addresses = [node.getnewaddress() for _ in range(OUTPUTS + 1)]
        many, one = self.addresses[:OUTPUTS], self.addresses[OUTPUTS]
        coinbases = node.listunspent(100)[:BLOCKS]
        assert_equal(len(coinbases), BLOCKS)

        self.coins, blocks = set(), []
        for coinbase in coinbases:
            each = ((coinbase['amount'] - FEE) / OUTPUTS).quantize(Decimal('0.00000001'), 'ROUND_DOWN')
            a = self.send([{'txid': coinbase['txid'], 'vout': coinbase['vout']}], {addr: each for addr in many})
            b = self.send([{'txid': a, 'vout': n} for n in range(SPENT)], {one: each * SPENT - FEE})
            blocks += node.generate(1)
            assert_equal(sorted(node.getblock(blocks[-1])['tx'][1:]), sorted([a, b]))
            self.coins |= {(a, n) for n in range(OUTPUTS)} | {(b, 0)}
        connected = BLOCKS * (OUTPUTS - SPENT + 1)
        self.compare(connected)

        for _ in range(2):
            node.invalidateblock(blocks[0])
            self.compare(0)
            node.reconsiderblock(blocks[0])
            assert_equal(node.getbestblockhash(), blocks[-1])
            self.compare(connected)

        for _ in range(2):
            stop_nodes(self.nodes)
            wait_bitcoinds()
            self.start()
            node = self.nodes[0]
            self.compare(connected)
            lines = self.checks()
            assert_equal(len(lines), 1)
            assert ' 0 rows of spent coins erased' in lines[0], lines[0]


if __name__ == '__main__':
    AddressIndexSameBlockTest().main()
