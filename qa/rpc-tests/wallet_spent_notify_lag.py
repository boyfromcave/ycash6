#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

# Wallets learn of connected blocks asynchronously (ThreadNotifyWallets). Right after a block
# mines one of the wallet's spends, before the wallet is notified, that spend is in neither the
# mempool nor (for the wallet) a block. The wallet must still treat the spent coin or note as spent:
# listunspent and z_listunspent must not list it and a send must not pick it (bad-txns-inputs-spent,
# bad-txns-sapling-duplicate-nullifier). A send also waits for the wallet to be notified of the tip,
# so that it finds the change the block confirmed.
# The test calls the wallet straight after generate, without waiting for fullyNotified.

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, start_nodes, wait_and_assert_operationid_status


class WalletSpentNotifyLag(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir, extra_args=[[
            '-anchorconfirmations=1', '-allowdeprecated=getnewaddress', '-allowdeprecated=accounts']])
        self.is_network_split = False

    def stale(self, node):
        return [(u['txid'], u['vout']) for u in node.listunspent()
                if node.gettxout(u['txid'], u['vout'], True) is None]

    def transparent(self, node):
        for rnd in range(8):
            spent = []
            for _ in range(3):
                txid = node.sendtoaddress(node.getnewaddress(), 1)
                spent += [(i['txid'], i['vout']) for i in node.getrawtransaction(txid, 1)['vin']]
            node.generate(1)
            # no sync: the wallet may not have been notified of the block yet
            listed = {(u['txid'], u['vout']) for u in node.listunspent(0)}
            assert_equal([s for s in spent if s in listed], [])
            assert_equal(self.stale(node), [])
            # coin selection must not pick a spent coin
            if rnd % 3 == 0:
                node.sendtoaddress(node.getnewaddress(), 1)
            elif rnd % 3 == 1:
                node.sendmany('', {node.getnewaddress(): 1})
            else:
                node.sendfrom('', node.getnewaddress(), 1)
            self.sync_all()
            assert_equal(self.stale(node), [])

    def one_note(self, node):
        """Six sends from an address with one Sapling note, each right after the block that mines the last one."""
        source = node.z_getnewaddress('sapling')
        dest = node.z_getnewaddress('sapling')
        shield = node.z_shieldcoinbase('*', source)
        funding = wait_and_assert_operationid_status(node, shield['opid'])
        node.generate(1)
        self.sync_all()
        assert_equal([n['txid'] for n in node.z_listunspent(1, 9999999, False, [source])], [funding])

        for _ in range(6):
            opid = node.z_sendmany(source, [{'address': dest, 'amount': Decimal('0.1')}], 1)
            txid = wait_and_assert_operationid_status(node, opid)
            node.generate(1)
            # no sync, as above
            listed = [n['txid'] for n in node.z_listunspent(0, 9999999, False, [source])]
            assert funding not in listed, 'the note this send spent is still listed'
            funding = txid        # the change is the one note the next send can spend
        # The last block confirmed the sixth payment: a merge right after it takes all six.
        merge = node.z_mergetoaddress([dest], source)
        assert_equal(merge['mergingNotes'], 6)
        wait_and_assert_operationid_status(node, merge['opid'])
        self.sync_all()

    def run_test(self):
        node = self.nodes[0]
        node.generate(110)
        self.sync_all()
        self.transparent(node)
        self.one_note(node)


if __name__ == '__main__':
    WalletSpentNotifyLag().main()
