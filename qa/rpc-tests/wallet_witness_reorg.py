#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
"""The wallet's Sapling witnesses follow a reorganisation: in a new wallet, and across a restart."""

import os
import shutil
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal, connect_nodes_bi, initialize_chain_clean, p2p_port, start_node, stop_node, sync_blocks,
    sync_mempools, wait_and_assert_operationid_status,
)

ARGS = [
    '-allowdeprecated=z_getnewaddress',
    '-allowdeprecated=z_getbalance',
    '-allowdeprecated=legacy_privacy',
]


class WalletWitnessReorgTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2

    def setup_chain(self):
        initialize_chain_clean(self.options.tmpdir, self.num_nodes)

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, ARGS) for i in range(2)]
        connect_nodes_bi(self.nodes, 0, 1)

    def restart(self, *extra):
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, ARGS + list(extra))
        sync_blocks(self.nodes[:1])

    def disconnect(self):
        for i in range(2):
            self.nodes[i].disconnectnode('127.0.0.1:%d' % p2p_port(1 - i))

    def shield(self):
        """Node 1 shields one coinbase output."""
        sync_blocks(self.nodes[1:])     # the wallet has seen its last block
        n = self.nodes[1]
        opid = n.z_shieldcoinbase('*', self.z1, None, 1)['opid']
        return wait_and_assert_operationid_status(n, opid)

    def reorganise(self):
        """Node 0 takes over node 1's longer chain."""
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)

    def spend(self):
        """Node 0 spends its note to itself: the note's anchor must be one of the active chain."""
        n = self.nodes[0]
        opid = n.z_sendmany(self.z0, [{'address': self.z0, 'amount': Decimal('1')}], 1, None)
        txid = wait_and_assert_operationid_status(n, opid)
        assert txid in n.getrawmempool()
        sync_mempools(self.nodes)
        self.nodes[1].generate(1)
        sync_blocks(self.nodes)
        assert_equal(n.gettransaction(txid)['confirmations'], 1)

    def run_test(self):
        self.nodes[1].generate(105)
        self.z1 = self.nodes[1].z_getnewaddress('sapling')
        self.shield()
        self.nodes[1].generate(1)
        sync_blocks(self.nodes)

        print('A new wallet without notes: the first block it sees is a replaced one')
        stop_node(self.nodes[0], 0)
        os.remove(os.path.join(self.options.tmpdir, 'node0', 'regtest', 'wallet.dat'))
        self.nodes[0] = start_node(0, self.options.tmpdir, ARGS)
        self.nodes[1].invalidateblock(self.nodes[1].getbestblockhash())
        self.nodes[1].generate(2)
        self.reorganise()

        print('A new wallet: the first block it sees holds its note and is replaced')
        stop_node(self.nodes[0], 0)
        os.remove(os.path.join(self.options.tmpdir, 'node0', 'regtest', 'wallet.dat'))
        self.nodes[0] = start_node(0, self.options.tmpdir, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        self.z0 = self.nodes[0].z_getnewaddress('sapling')
        opid = self.nodes[1].z_sendmany(self.z1, [{'address': self.z0, 'amount': Decimal('3')}], 1, None)
        wait_and_assert_operationid_status(self.nodes[1], opid)
        sync_mempools(self.nodes)
        self.disconnect()
        self.nodes[0].generate(1)
        sync_blocks(self.nodes[:1])
        assert_equal(self.nodes[0].z_getbalance(self.z0), Decimal('3'))
        self.shield()
        self.nodes[1].generate(2)
        self.reorganise()
        self.spend()

        print('A wallet written at a block that is replaced before the node stops')
        self.shield()
        sync_mempools(self.nodes)
        self.disconnect()
        self.nodes[0].generate(1)
        sync_blocks(self.nodes[:1])
        self.restart('-rescan')     # writes the witnesses at the tip
        self.shield()
        self.nodes[1].generate(2)
        self.reorganise()
        self.restart()
        connect_nodes_bi(self.nodes, 0, 1)
        self.nodes[1].generate(2)
        sync_blocks(self.nodes)
        self.spend()

        print('A wallet ahead of the chain state by more blocks than the witness cache holds')
        self.nodes[1].generate(40)      # the wallet's block locator is coarse: put the note below its next entry
        sync_blocks(self.nodes)
        stop_node(self.nodes[0], 0)
        datadir = os.path.join(self.options.tmpdir, 'node0', 'regtest')
        for d in ('blocks', 'chainstate'):
            shutil.copytree(os.path.join(datadir, d), os.path.join(self.options.tmpdir, d))
        self.nodes[0] = start_node(0, self.options.tmpdir, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        self.shield()
        self.nodes[1].generate(101)
        sync_blocks(self.nodes)
        self.restart('-rescan')
        stop_node(self.nodes[0], 0)
        for d in ('blocks', 'chainstate'):
            shutil.rmtree(os.path.join(datadir, d))
            shutil.move(os.path.join(self.options.tmpdir, d), datadir)
        self.nodes[0] = start_node(0, self.options.tmpdir, ARGS)
        self.nodes[1].generate(1)
        self.reorganise()
        self.spend()


if __name__ == '__main__':
    WalletWitnessReorgTest().main()
