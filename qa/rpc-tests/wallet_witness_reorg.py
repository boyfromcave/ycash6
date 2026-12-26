#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
"""The wallet's shielded note witnesses across restarts and replaced blocks.

A case ends with one transaction that spends all notes of node 0. Node 1 must accept and mine it."""

import os
import shutil
import time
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
FEE = None


class WalletWitnessReorgTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2

    def setup_chain(self):
        initialize_chain_clean(self.options.tmpdir, self.num_nodes)

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, ARGS) for i in range(2)]
        self.connect()

    def start(self, *extra):
        self.nodes[0] = start_node(0, self.options.tmpdir, ARGS + list(extra))
        sync_blocks(self.nodes[:1])

    def restart(self, *extra):
        """Node 0 is not connected afterwards."""
        stop_node(self.nodes[0], 0)
        self.start(*extra)

    def path(self, name):
        return os.path.join(self.options.tmpdir, 'node0', 'regtest', name)

    def connect(self):
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)

    def disconnect(self):
        for i in range(2):
            self.nodes[i].disconnectnode('127.0.0.1:%d' % p2p_port(1 - i))
        for _ in range(240):
            if not any(n.getpeerinfo() for n in self.nodes):
                return
            time.sleep(0.25)
        raise AssertionError('the nodes are still connected')

    def generate(self, count):
        self.nodes[1].generate(count)
        sync_blocks(self.nodes)

    def pay(self, address, amount):
        """Node 1 pays from its shielded notes; the payment is in both mempools."""
        opid = self.nodes[1].z_sendmany(self.z1, [{'address': address, 'amount': Decimal(amount)}], 1, FEE)
        wait_and_assert_operationid_status(self.nodes[1], opid)
        sync_mempools(self.nodes)

    def shield(self):
        """Node 1 shields one coinbase output, so its next block changes the note commitment tree."""
        sync_blocks(self.nodes[1:])     # the wallet has seen its last block
        opid = self.nodes[1].z_shieldcoinbase('*', self.z1, FEE, 1)['opid']
        wait_and_assert_operationid_status(self.nodes[1], opid)

    def root(self, i, height):
        """The note commitment tree: a replaced block with the same tree would prove nothing."""
        return self.nodes[i].getblock(str(height))['finalsaplingroot']

    def replace(self, count):
        """Node 1, which does not have node 0's last blocks, mines a longer chain; node 0 takes it over."""
        height, tip = self.nodes[0].getblockcount(), self.nodes[0].getbestblockhash()
        root = self.root(0, height)
        self.shield()
        self.nodes[1].generate(count + 1)
        assert_equal(self.nodes[1].getblockcount(), height + 1)
        self.connect()
        assert self.nodes[0].getblockhash(height) != tip
        assert self.root(0, height) != root

    def spend(self, amount, relay=True):
        """Node 0 spends all its notes, together at least the amount, in one transaction."""
        n = self.nodes[0]
        balance = n.z_getbalance(self.z0)
        assert balance >= Decimal(amount), balance
        opid = n.z_sendmany(self.z0, [{'address': self.z0, 'amount': balance - Decimal('0.01')}], 1, FEE)
        txid = wait_and_assert_operationid_status(n, opid)
        if not relay:   # -walletbroadcast=0
            n.sendrawtransaction(n.gettransaction(txid)['hex'])
        sync_mempools(self.nodes)
        assert txid in self.nodes[1].getrawmempool()
        self.generate(1)
        assert txid in self.nodes[1].getblock(self.nodes[1].getbestblockhash())['tx']
        assert_equal(n.gettransaction(txid)['confirmations'], 1)

    def new_wallet(self, *extra):
        stop_node(self.nodes[0], 0)
        os.remove(self.path('wallet.dat'))
        self.start(*extra)

    def test_new_wallet(self):
        """A new wallet follows the replacement of blocks it has seen."""
        print('new wallet')
        self.new_wallet()
        n = self.nodes[0]
        block = n.getblockhash(n.getblockcount() - 99)
        n.invalidateblock(block)
        n.generate(1)                   # the wallet sees the removed blocks before this one
        sync_blocks([n])
        n.reconsiderblock(block)
        sync_blocks([n])
        n.generate(1)
        sync_blocks([n])
        self.replace(1)

        # First with a scan that starts and ends at the tip, because the chain is older than the wallet's keys. It
        # guards against an abort only: with keys from the future a later scan finds nothing.
        for extra in (['-rescan', '-mocktime=%d' % (time.time() + 5 * 3600)], []):
            print('new wallet')
            self.new_wallet(*extra)
            self.z0 = self.nodes[0].z_getnewaddress('sapling')
            self.connect()
            self.pay(self.z0, 3)
            self.disconnect()
            self.nodes[0].generate(1)
            sync_blocks(self.nodes[:1])
            assert_equal(self.nodes[0].z_getbalance(self.z0), Decimal('3'))
            self.replace(1)
        self.spend(3)

    def test_written_at_replaced_block(self):
        for extra in ([], ['-reindex']):
            print('restart at a replaced block')
            self.pay(self.z0, 2)        # mined in the replaced block, and again at the same height
            self.disconnect()
            self.nodes[0].generate(1)
            self.restart('-rescan')     # writes the witnesses at the tip
            self.replace(1)
            self.restart(*extra)
            self.connect()
            self.generate(2)
            self.spend(4)

    def test_import(self, *extra):
        print('key import, then restart')
        self.generate(140)
        self.restart('-rescan')
        self.connect()
        self.generate(119)
        self.shield()
        sync_mempools(self.nodes)
        self.disconnect()
        self.nodes[0].generate(1)
        sync_blocks(self.nodes[:1])
        self.nodes[0].z_importkey(self.nodes[1].z_exportkey(self.z1), 'yes', 0)
        self.replace(1)
        self.restart(*extra)
        self.connect()
        self.spend(2)

    def test_deep(self):
        print('80 blocks replaced')
        self.generate(140)
        self.pay(self.z0, 2)
        self.generate(3)
        self.pay(self.z0, 1)
        self.disconnect()
        self.nodes[0].generate(80)
        self.restart('-rescan')
        self.replace(80)
        self.restart()
        self.connect()
        self.spend(5)

    def test_ahead(self, count, replaced):
        """The chain state on disk is older than the wallet's best block, as after an unclean stop.

        Without a replaced block the case checks that a start keeps every witness."""
        print('chain data behind the wallet (%d, %d)' % (count, replaced))
        stop_node(self.nodes[0], 0)
        copy = os.path.join(self.options.tmpdir, 'chainstate')
        shutil.copytree(self.path('chainstate'), copy)
        self.start()
        self.connect()
        height = self.nodes[0].getblockcount()
        self.pay(self.z0, 2)
        self.generate(count)
        self.restart('-rescan')         # writes the wallet
        if replaced:                    # and then not again before the stop
            root = self.root(1, height + count)
            self.nodes[1].invalidateblock(self.nodes[1].getblockhash(height + count - replaced + 1))
            self.shield()
            self.nodes[1].generate(replaced + 1)
            assert self.root(1, height + count) != root
            self.connect()
        stop_node(self.nodes[0], 0)
        shutil.rmtree(self.path('chainstate'))
        shutil.move(copy, self.path('chainstate'))
        self.start()                    # and connects the blocks it has
        with open(self.path('debug.log'), encoding='utf8', errors='replace') as log:
            assert 'notes rewound to height %d ' % height in log.read()
        self.restart()
        self.connect()
        self.generate(1)
        self.spend(4)

    def test_repair(self):
        print('repair at start')
        self.generate(5)
        self.restart('-rescan')
        self.connect()
        self.pay(self.nodes[1].z_getnewaddress('sapling'), 1)
        self.disconnect()
        n = self.nodes[0]
        best = n.getbestblockhash()
        root = self.root(0, n.getblockcount())
        n.invalidateblock(best)
        other = n.generate(1)[0]
        assert self.root(0, n.getblockcount()) != root
        sync_blocks([n])
        n.z_importkey(self.nodes[1].z_exportkey(self.z1), 'yes', 0)     # writes the witnesses, not the best block
        n.invalidateblock(other)
        n.reconsiderblock(best)
        sync_blocks([n])
        assert_equal(n.getbestblockhash(), best)
        self.restart()
        self.connect()
        self.generate(1)
        self.spend(2)

    def test_rolled_back_spend(self):
        print('spend rolled back')
        self.restart('-walletbroadcast=0')
        n = self.nodes[0]
        balance = n.z_getbalance(self.z0)
        opid = n.z_sendmany(self.z0, [{'address': self.z0, 'amount': balance - Decimal('0.01')}], 1, FEE)
        txid = wait_and_assert_operationid_status(n, opid)
        n.sendrawtransaction(n.gettransaction(txid)['hex'])
        n.generate(1)
        sync_blocks([n])
        assert_equal(n.gettransaction(txid)['confirmations'], 1)
        self.replace(1)
        assert txid not in self.nodes[1].getrawmempool()
        self.generate(101)
        self.pay(self.z1, 1)            # a wallet looks for spent notes in a block with a spend
        self.generate(1)
        assert_equal(n.z_getbalance(self.z0), balance)
        self.spend(2, relay=False)

    def test_catch_up(self):
        print('send during catch-up')
        self.restart()
        self.connect()
        self.generate(270)              # the note is below every block that the wallet's locator names
        n1 = self.nodes[1]
        height = n1.getblockcount()
        stop_node(self.nodes[0], 0)
        copy = os.path.join(self.options.tmpdir, 'copy')
        for name in ('blocks', 'chainstate'):
            shutil.copytree(self.path(name), os.path.join(copy, name))
        self.start()
        self.connect()
        self.pay(self.z0, 2)            # a second note, above the older chain data
        self.generate(100)
        self.shield()                   # the tree at the wallet's block differs from the one at the second note
        self.generate(50)
        self.restart('-rescan')         # writes the wallet
        stop_node(self.nodes[0], 0)
        for name in ('blocks', 'chainstate'):
            shutil.rmtree(self.path(name))
            shutil.move(os.path.join(copy, name), self.path(name))
        self.start()
        n = self.nodes[0]
        assert_equal(n.getblockcount(), height)
        for h in range(height + 1, height + 13):
            n.submitblock(n1.getblock(n1.getblockhash(h), 0))
        for _ in range(240):            # both notes
            balance = n.z_getbalance(self.z0)
            if balance > 2:
                break
            time.sleep(0.5)
        assert balance > 2, balance
        # The witnesses of the two notes end at different blocks: the send fails, and the node keeps running.
        opid = n.z_sendmany(self.z0, [{'address': self.z0, 'amount': balance - Decimal('0.01')}], 1, FEE)
        for _ in range(240):
            status = n.z_getoperationstatus([opid])[0]['status']
            if status in ('success', 'failed'):
                break
            time.sleep(0.5)
        assert_equal(status, 'failed')
        assert_equal(n.getblockcount(), height + 12)
        self.connect()
        self.generate(1)
        self.spend(3)

    def test_import_after_removed_blocks(self):
        print('key import after a restart')
        for _ in range(9):
            self.pay(self.z0, 1)
            self.shield()
            self.generate(1)
        self.restart('-rescan')
        self.restart()
        n = self.nodes[0]
        position = os.path.getsize(self.path('debug.log'))
        key = self.nodes[1].z_exportkey(self.nodes[1].z_getnewaddress('sapling'))
        n.z_importkey(key, 'yes', 0)
        for _ in range(3):
            n.generate(6)
            sync_blocks([n])
            block = n.getblockhash(n.getblockcount() - 4)
            n.invalidateblock(block)
            n.z_importkey(key, 'yes', 0)    # scans before the wallet has seen the removed blocks
            time.sleep(3)
            n.getblockcount()               # the node runs
            n.reconsiderblock(block)
            n.generate(1)
            sync_blocks([n])
        with open(self.path('debug.log'), 'rb') as log:
            log.seek(position)
            assert b"the wallet's chain differs" not in log.read()
        self.nodes[1].generate(30)
        self.connect()
        self.spend(9)

    def test_import_after_single_payments(self):
        print('key import after blocks with one payment each')
        for _ in range(4):              # two commitments a block: every note's witness ends a block with a full subtree
            self.pay(self.z0, 1)
            self.generate(1)
        self.restart()
        position = os.path.getsize(self.path('debug.log'))
        self.nodes[0].z_importkey(self.nodes[1].z_exportkey(self.nodes[1].z_getnewaddress('sapling')), 'yes', 0)
        with open(self.path('debug.log'), 'rb') as log:
            log.seek(position)
            assert b"the wallet's chain differs" not in log.read()
        self.connect()
        self.generate(1)
        self.spend(4)

    def test_tip_note(self, older):
        print('note in the tip block')
        self.new_wallet()
        self.connect()
        self.z0 = self.nodes[0].z_getnewaddress('sapling')
        if older:
            self.pay(self.z0, 1)
            self.generate(1)
        self.pay(self.z0, 1)
        self.pay(self.nodes[1].z_getnewaddress('sapling'), 1)
        self.generate(1)
        self.restart('-rescan')
        n = self.nodes[0]
        best = n.getbestblockhash()
        txs = n.getblock(best)['tx']
        assert_equal(len(txs), 3)
        n.invalidateblock(best)
        n.prioritisetransaction(txs[2], 0.0, 100000000)
        for _ in range(20):             # the same transactions in another order: another tree
            other = n.generate(1)[0]
            if n.getblock(other)['tx'][1:] == [txs[2], txs[1]]:
                break
            n.invalidateblock(other)
        else:
            raise AssertionError('the order of the block did not change')
        sync_blocks([n])
        n.z_importkey(self.nodes[1].z_exportkey(self.nodes[1].z_getnewaddress('sapling')), 'yes', 0)    # writes the witnesses, not the best block
        n.invalidateblock(other)
        n.reconsiderblock(best)
        sync_blocks([n])
        assert_equal(n.getbestblockhash(), best)
        self.restart()
        self.connect()
        self.spend(2 if older else 1)

    def run_test(self):
        self.nodes[1].generate(105)
        self.z1 = self.nodes[1].z_getnewaddress('sapling')
        for _ in range(3):
            self.shield()
            self.nodes[1].generate(1)
        sync_blocks(self.nodes)
        self.test_new_wallet()
        self.test_written_at_replaced_block()
        self.test_import()
        self.test_import('-reindex-chainstate')
        self.test_deep()
        for count, replaced in ((20, 0), (20, 20), (150, 0), (150, 1)):
            self.test_ahead(count, replaced)
        self.test_repair()
        self.test_rolled_back_spend()
        self.test_catch_up()
        self.test_import_after_removed_blocks()
        self.test_import_after_single_payments()
        self.test_tip_note(False)
        self.test_tip_note(True)


if __name__ == '__main__':
    WalletWitnessReorgTest().main()
