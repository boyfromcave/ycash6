#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

# The wallet locks while a send runs (walletlock, or the timer of walletpassphrase). The operation either
# succeeds or ends with an error, and after an error nothing was sent and no note or coin stays locked.
# The lock comes 0 to 45 ms after the call, so it meets every step before the proofs. Then a locked wallet
# with an empty key pool: fundrawtransaction, which needs a change key, ends with an error.
# One file on both C++ node lines.

import os
import time
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    start_nodes,
    wait_and_assert_operationid_status,
    wait_bitcoinds,
)

SENDS = int(os.getenv('LOCK_SENDS', '60'))
PASS = 'test'
# The wallet's unlock error, and the transaction builder's when it signs a transparent input.
LOCK_ERRORS = ('enter the wallet passphrase with walletpassphrase first', 'Failed to sign transaction')
ARGS = ['-experimentalfeatures', '-developerencryptwallet', '-keypool=1']
if os.getenv('ZCASHD'):
    ARGS += ['-anchorconfirmations=1', '-allowdeprecated=getnewaddress', '-allowdeprecated=getrawchangeaddress']


class WalletLockDuringSend(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir, extra_args=[ARGS])
        self.is_network_split = False

    def finish(self, opid):
        deadline = time.time() + 300      # as wait_and_assert_operationid_status
        while time.time() < deadline:
            res = self.nodes[0].z_getoperationresult([opid])
            if res:
                return res[0]
            time.sleep(0.05)
        raise AssertionError('timeout: ' + opid)

    def sends(self, name, call, spendable):
        """SENDS / 3 calls, the wallet locked during each. spendable(): the outputs the source can spend."""
        node = self.nodes[0]
        errors = {}
        for i in range(SENDS // 3):
            node.walletpassphrase(PASS, 600)
            before, txs = spendable(), node.getwalletinfo()['txcount']
            opid = call()
            time.sleep((i % 10) * 0.005)
            node.walletlock()
            res = self.finish(opid)
            assert_equal(node.listlockunspent(), [])
            if res['status'] == 'success':
                node.generate(1)
                self.sync_all()
            else:
                message = res['error']['message']
                assert any(e in message for e in LOCK_ERRORS), message
                errors[message] = errors.get(message, 0) + 1
                assert_equal(node.getwalletinfo()['txcount'], txs)
                assert_equal(spendable(), before)
                # The same send succeeds once the wallet is unlocked: its notes are not locked.
                node.walletpassphrase(PASS, 600)
                wait_and_assert_operationid_status(node, call())
                node.generate(1)
                self.sync_all()
        print('%s: %d calls, errors: %s' % (name, SENDS // 3, errors))

    def run_test(self):
        node = self.nodes[0]
        node.generate(110)
        self.sync_all()
        source = node.z_getnewaddress('sapling')
        dest = node.z_getnewaddress('sapling')
        taddr = node.getnewaddress()
        node.sendtoaddress(taddr, 5)
        wait_and_assert_operationid_status(node, node.z_shieldcoinbase('*', source)['opid'])
        node.generate(1)
        self.sync_all()
        node.encryptwallet(PASS)
        wait_bitcoinds()
        self.nodes = start_nodes(1, self.options.tmpdir, extra_args=[ARGS])
        node = self.nodes[0]

        def notes():
            return sorted((n['txid'], n['outindex']) for n in node.z_listunspent(1, 9999999, False, [source, dest]))

        def coins():
            return sorted((u['txid'], u['vout']) for u in node.listunspent())

        self.sends('Sapling send', lambda: node.z_sendmany(
            source, [{'address': dest, 'amount': Decimal('0.1')}], 1), notes)
        # The merge takes one payment and the change back to the same address.
        self.sends('Sapling merge', lambda: node.z_mergetoaddress([source, dest], source)['opid']
                   if len(notes()) > 1 else node.z_sendmany(source, [{'address': dest, 'amount': Decimal('0.1')}], 1), notes)

        def from_taddr():
            args = ['ANY_TADDR', [{'address': taddr, 'amount': Decimal('1')}], 1]
            return node.z_sendmany(*args, None, 'NoPrivacy') if os.getenv('ZCASHD') else node.z_sendmany(*args)
        self.sends('transparent send', from_taddr, coins)

        node.walletlock()
        try:
            for _ in range(20):
                node.getrawchangeaddress()
            raise AssertionError('the key pool of a locked wallet does not run out')
        except JSONRPCException as e:
            assert_equal(e.error['code'], -12)
        raw = node.createrawtransaction([], {taddr: Decimal('0.5')})
        try:
            node.fundrawtransaction(raw)
            raise AssertionError('fundrawtransaction found a change key')
        except JSONRPCException as e:
            assert 'eypool ran out' in e.error['message'], e.error
        node.getblockcount()


if __name__ == '__main__':
    WalletLockDuringSend().main()
