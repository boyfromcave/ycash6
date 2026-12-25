#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
#
# A node never serves insight indexes that lack blocks. A run without -insightexplorer that leaves the chain where it
# was needs nothing; after one that moved it, -insightexplorer is refused until -reindex or -reindex-chainstate, which
# build new indexes. Every start with -insightexplorer looks for the blocks in the insight database.

import os
import shutil
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_start_raises_init_error,
    start_nodes,
    stop_nodes,
    sync_blocks,
    wait_bitcoinds,
)

OFF = ['-txindex', '-experimentalfeatures', '-allowdeprecated=getnewaddress']
ON = OFF + ['-insightexplorer']
REFUSED = 'address index lacks blocks of the chain'


class InsightIndexToggleTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 1
        self.cache_behavior = 'clean'

    def setup_network(self, split=False):
        self.start(ON)
        self.is_network_split = False

    def start(self, args, *extra):
        self.nodes = start_nodes(1, self.options.tmpdir, [args + list(extra)])
        self.node = self.nodes[0]

    def stop(self):
        stop_nodes(self.nodes)
        wait_bitcoinds()

    def restart(self, args, *extra):
        self.stop()
        self.start(args, *extra)

    def refused(self):
        """Stops the node; the refusal stays until a rebuild."""
        self.stop()
        for _ in range(2):
            assert_start_raises_init_error(0, self.options.tmpdir, ON, REFUSED)

    def rebuild(self, args, option):
        self.start(args, option)
        deadline = time.time() + 300
        while self.node.getblockcount() < self.height:
            assert time.time() < deadline, option
            time.sleep(0.5)
        assert_equal(self.node.getblockcount(), self.height)

    def block(self):
        """One block that pays 1 YEC to the address."""
        sync_blocks(self.nodes)     # the wallet has the last block too
        txid = self.node.sendtoaddress(self.address, 1)
        block = self.node.generate(1)[0]
        assert txid in self.node.getblock(block)['tx']
        self.height = self.node.getblockcount()
        return txid

    def compare(self, paid):
        """The three indexes against the payments of the active chain."""
        assert_equal(sorted(r['txid'] for r in self.node.getaddressutxos({'addresses': [self.address]})), sorted(paid))
        assert_equal(sorted(r['txid'] for r in self.node.getaddressdeltas({'addresses': [self.address]})), sorted(paid))
        for txid in paid:
            spent = self.node.getrawtransaction(txid, 1)['vin'][0]
            assert_equal(self.node.getspentinfo({'txid': spent['txid'], 'index': spent['vout']})['txid'], txid)
        chain = {self.node.getblockhash(h) for h in range(1, self.height + 1)}
        assert_equal(chain - set(self.node.getblockhashes(2**31 - 1, 0)), set())

    def run_test(self):
        self.node.generate(110)
        # An address the wallet does not spend from.
        key = self.node.validateaddress(self.node.getnewaddress())['pubkey']
        self.address = self.node.createmultisig(1, [key])['address']
        paid = [self.block()]
        self.compare(paid)

        # Off with the chain where it was, also after a block was taken back and connected again; then on for a block,
        # and started again: nothing is left of the run without the index.
        self.restart(OFF)
        tip = self.node.getbestblockhash()
        self.node.invalidateblock(tip)
        self.node.reconsiderblock(tip)
        assert_equal(self.node.getbestblockhash(), tip)
        self.restart(OFF)
        self.restart(ON)
        paid.append(self.block())
        self.restart(ON)
        self.compare(paid)

        # Off for a block, and once more: refused. -reindex-chainstate and -reindex each build new indexes.
        for rebuild in ('-reindex-chainstate', '-reindex'):
            self.restart(OFF)
            paid.append(self.block())
            self.restart(OFF)
            self.refused()
            self.rebuild(ON, rebuild)
            self.compare(paid)
            self.restart(ON)
            self.compare(paid)

        # Off while a payment moves to another block: no row of the old one is left after -reindex-chainstate.
        self.node.generate(1)
        paid.append(self.block())
        self.restart(OFF)
        tip = self.node.getbestblockhash()
        self.node.invalidateblock(self.node.getblockhash(self.height - 1))
        self.node.generate(2)
        assert paid[-1] in self.node.getblock(str(self.height - 1))['tx']
        assert self.node.getbestblockhash() != tip
        self.refused()
        self.rebuild(ON, '-reindex-chainstate')
        self.compare(paid)

        # The chain rebuilt without the index.
        for rebuild in ('-reindex-chainstate', '-reindex'):
            self.stop()
            self.rebuild(OFF, rebuild)
            self.block()
            self.refused()
            self.rebuild(ON, '-reindex')

        # An older copy of the insight database put back. A release that records no stop leaves the same state when it runs
        # without the index for a block.
        self.stop()
        index = os.path.join(self.options.tmpdir, 'node0', 'regtest', 'blocks', 'insight-index')
        shutil.copytree(index, index + '.old')
        self.start(ON)
        self.block()
        self.stop()
        shutil.rmtree(index)
        os.rename(index + '.old', index)
        assert_start_raises_init_error(0, self.options.tmpdir, ON, REFUSED)
        self.start(OFF)     # the refusal names this way out
        self.refused()
        self.rebuild(ON, '-reindex')

        # Off while the last block is only taken back: the index has a row for every block left, only the record shows it.
        self.node.generate(1)
        self.restart(OFF)
        self.node.invalidateblock(self.node.getbestblockhash())
        self.restart(OFF)
        self.refused()
        self.rebuild(ON, '-reindex-chainstate')


if __name__ == '__main__':
    InsightIndexToggleTest().main()
