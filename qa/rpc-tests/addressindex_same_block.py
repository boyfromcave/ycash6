#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
#
# getaddressutxos lists exactly the unspent coins when blocks create and spend many coins at once:
# connected, disconnected, connected again, and after a restart. The check of the address unspent index
# at start runs once per insight database, not during a rebuild, and is recorded only when it has finished:
# a damaged coin table refuses the start, and the next start with a good one checks again.

import glob
import os
import shutil
import time

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_start_raises_init_error,
    start_nodes,
    stop_nodes,
    wait_bitcoinds,
)

OUTPUTS = 100
SPENT = 90
BLOCKS = 3
FEE = Decimal('0.02')
CHECKED = 'address unspent index checked in'
CHECKING = 'Checking the address index...'
ARGS = ['-txindex', '-experimentalfeatures', '-insightexplorer', '-allowdeprecated=getnewaddress']


class AddressIndexSameBlockTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 1
        self.cache_behavior = 'clean'

    def setup_network(self, split=False):
        self.start()
        self.is_network_split = False

    def start(self, *extra):
        self.nodes = start_nodes(1, self.options.tmpdir, [ARGS + list(extra)])

    def stop(self):
        stop_nodes(self.nodes)
        wait_bitcoinds()

    def log(self, text):
        with open(os.path.join(self.options.tmpdir, 'node0', 'regtest', 'debug.log'), encoding='utf8') as f:
            return [line for line in f if text in line]

    def wait_for(self, what, condition):
        deadline = time.time() + 300
        while not condition():
            assert time.time() < deadline, what
            time.sleep(0.5)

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
        node.generate(300)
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

        # A new node has no chain at its first start; the second start checks, and no later one.
        checks = 1
        assert_equal(len(self.log(CHECKED)), 0)
        for _ in range(2):
            self.stop()
            self.start()
            self.compare(connected)
            assert_equal(len(self.log(CHECKED)), checks)

        # A rebuild does not check. -reindex makes a new insight database: from here on the check is due.
        tip = self.nodes[0].getblockcount()
        for rebuild, finished in (('-reindex', 'Reindexing finished'), ('-reindex-chainstate', None)):
            self.stop()
            self.start(rebuild)
            self.wait_for(rebuild, lambda: self.nodes[0].getblockcount() == tip and (finished is None or self.log(finished)))
            self.compare(connected)
            assert_equal(len(self.log(CHECKED)), checks)
        coinbases = sorted(bytes.fromhex(self.nodes[0].getblock(str(h))['tx'][0])[::-1] for h in range(1, tip + 1))
        self.stop()

        # Another refusal after the coin database was opened, which writes its log to a table.
        assert_start_raises_init_error(0, self.options.tmpdir, ARGS + ['-lightwalletd'], 'to change -lightwalletd')
        chainstate = os.path.join(self.options.tmpdir, 'node0', 'regtest', 'chainstate')
        shutil.copytree(chainstate, chainstate + '.good')
        key, damaged = coinbases[len(coinbases) // 2][4:], 0
        for name in glob.glob(os.path.join(chainstate, '*.ldb')):
            with open(name, 'r+b') as f:
                at = f.read().find(key)
                if at >= 0:
                    f.seek(at)
                    f.write(bytes(8))
                    damaged += 1
        assert_equal(damaged, 1)
        checking = len(self.log(CHECKING))
        assert_start_raises_init_error(0, self.options.tmpdir, ARGS + ['-checklevel=0', '-checkblocks=1'],
                                       'Error opening block database')
        assert_equal(len(self.log(CHECKING)), checking + 1)
        assert_equal(len(self.log(CHECKED)), checks)

        shutil.rmtree(chainstate)
        os.rename(chainstate + '.good', chainstate)
        for _ in range(2):
            self.start()
            self.compare(connected)
            lines = self.log(CHECKED)
            assert_equal(len(lines), checks + 1)
            assert ' 0 rows of spent coins erased' in lines[-1], lines[-1]
            self.stop()
        self.start()


if __name__ == '__main__':
    AddressIndexSameBlockTest().main()
