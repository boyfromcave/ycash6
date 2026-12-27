#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""An in-place upgrade from the legacy ycashd 4.5.0 (doc/release-notes.md, "Upgrading from ycashd 4.5.0").

ycashd 4.5.0 (YCASHD_LEGACY) mines on regtest, funds a transparent and a Sapling address and
stops. This node then opens the same data directory: without -reindex it refuses with the
-reindex message (6.x cannot read a 4.5.0 block index), with -reindex it must show the same chain,
value pools, balances, transactions and keys, and spend both kinds of funds. Last, 4.5.0
is started again on a copy of the upgraded directory: it must refuse with the -reindex message
or start on the same chain, never crash.

Without YCASHD_LEGACY the test SKIPs.
"""

import os
import shutil
import subprocess
import sys
import time
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal, initialize_chain_clean, start_node, stop_node,
    wait_and_assert_operationid_status, wait_bitcoinds, bitcoind_processes,
    assert_start_raises_init_error,
)

LEGACY = os.getenv('YCASHD_LEGACY')
NEW_ARGS = ['-allowdeprecated=z_getnewaddress', '-allowdeprecated=z_getbalance',
            '-allowdeprecated=z_gettotalbalance', '-allowdeprecated=getnewaddress']


def wait_confirmed(node, txid):
    # Both lines update the wallet from a block in a background thread (ThreadNotifyWallets), and
    # 6.x refuses wallet calls while it reindexes: wait for both
    for _ in range(600):
        try:
            if node.gettransaction(txid)['confirmations'] > 0:
                return
        except JSONRPCException as e:
            if 'reindexing' not in e.error['message']:
                raise
        time.sleep(0.1)
    raise AssertionError("the wallet never saw %s confirmed" % txid)


def legacy_version(path):
    out = subprocess.run([path, '-version'], capture_output=True, text=True).stdout
    return out.splitlines()[0] if out else ''


class LegacyUpgradeTest(BitcoinTestFramework):
    def setup_chain(self):
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        self.nodes = []
        self.is_network_split = False

    def snapshot(self, node, taddr, zaddr, txids):
        info = node.getblockchaininfo()
        pools = {p['id']: p['chainValueZat'] for p in info['valuePools'] if p['monitored']}
        return {
            'height': info['blocks'],
            'tip': info['bestblockhash'],
            'pools': pools,
            'balance': Decimal(node.getbalance()),
            'total': {k: Decimal(node.z_gettotalbalance()[k]) for k in ('transparent', 'private', 'total')},
            'zbal': Decimal(node.z_getbalance(zaddr)),
            'tbal': Decimal(node.z_getbalance(taddr)),
            'tkey': node.dumpprivkey(taddr),
            'zkey': node.z_exportkey(zaddr),
            'txs': {t: (node.gettransaction(t)['blockhash'], Decimal(node.gettransaction(t)['amount']))
                    for t in txids},
            'notes': sorted((n['txid'], n['outindex'], Decimal(n['amount']))
                            for n in node.z_listunspent(1, 9999999, False, [zaddr])),
        }

    def run_test(self):
        if not LEGACY:
            print("SKIP: legacy_upgrade.py needs YCASHD_LEGACY=<path to ycashd 4.5.0>; nothing was tested")
            return
        version = legacy_version(LEGACY)
        print("legacy binary: " + version)
        assert 'v4.5.0' in version, "YCASHD_LEGACY is not ycashd 4.5.0: " + version

        # 1. ycashd 4.5.0: a chain with transparent and Sapling funds.
        old = start_node(0, self.options.tmpdir, binary=LEGACY)
        self.nodes = [old]
        old.generate(110)
        taddr = old.getnewaddress()
        zaddr = old.z_getnewaddress('sapling')
        t_tx = old.sendtoaddress(taddr, Decimal('10'))
        old.generate(1)
        wait_confirmed(old, t_tx)
        coinbase = [u['address'] for u in old.listunspent() if u['generated']][0]
        op = old.z_shieldcoinbase(coinbase, zaddr)['opid']
        z_tx = wait_and_assert_operationid_status(old, op)
        old.generate(1)
        wait_confirmed(old, z_tx)
        before = self.snapshot(old, taddr, zaddr, [t_tx, z_tx])
        print("4.5.0 state: height %d, pools %s, total %s" % (before['height'], before['pools'], before['total']))
        assert_equal(before['tbal'], Decimal('10'))
        assert before['zbal'] > 0 and before['pools']['sapling'] > 0
        stop_node(old, 0)
        self.nodes = []

        # 2. This node on the same directory. Without -reindex it must refuse cleanly: 6.x reads
        # NU5 fields that 4.5.0 (CLIENT_VERSION 4050050 >= NU5_DATA_VERSION) never wrote.
        assert_start_raises_init_error(0, self.options.tmpdir, NEW_ARGS,
                                       'Please restart with -reindex to recover.')
        bitcoind_processes.pop(0, None)
        wallet = os.path.join(self.options.tmpdir, 'node0', 'regtest', 'wallet.dat')
        assert os.path.getsize(wallet) > 0

        # With -reindex it opens the directory: same chain, pools, balances, transactions, keys.
        new = start_node(0, self.options.tmpdir, NEW_ARGS + ['-reindex'])
        self.nodes = [new]
        for _ in range(600):
            if new.getblockcount() == before['height']:
                break
            time.sleep(0.1)
        wait_confirmed(new, z_tx)
        after = self.snapshot(new, taddr, zaddr, [t_tx, z_tx])
        # 6.x adds the transparent and Orchard pools; the pools 4.5.0 tracked must match
        assert_equal(after['pools'].get('orchard', 0), 0)
        after['pools'] = {k: after['pools'][k] for k in before['pools']}
        for k in before:
            assert_equal((k, after[k]), (k, before[k]))

        # Both kinds of funds still spend.
        t2 = new.getnewaddress()
        z2 = new.z_getnewaddress('sapling')
        op = new.z_sendmany(taddr, [{'address': t2, 'amount': Decimal('3')}], 1, None, 'AllowFullyTransparent')
        t_spend = wait_and_assert_operationid_status(new, op)
        op = new.z_sendmany(zaddr, [{'address': z2, 'amount': Decimal('2')}], 1, None, 'AllowRevealedAmounts')
        z_spend = wait_and_assert_operationid_status(new, op)
        assert_equal(sorted(new.getrawmempool()), sorted([t_spend, z_spend]))
        new.generate(1)
        wait_confirmed(new, t_spend)
        wait_confirmed(new, z_spend)
        assert_equal(Decimal(new.z_getbalance(t2)), Decimal('3'))
        assert_equal(Decimal(new.z_getbalance(z2)), Decimal('2'))
        assert_equal(new.getblockcount(), before['height'] + 1)
        pools = {p['id']: p['chainValueZat'] for p in new.getblockchaininfo()['valuePools'] if p['monitored']}
        fee = -Decimal(new.gettransaction(z_spend)['fee'])           # the z->z fee leaves the Sapling pool
        assert fee > 0
        assert_equal(pools['sapling'], before['pools']['sapling'] - int(fee * 100000000))
        height = new.getblockcount()
        stop_node(new, 0)
        self.nodes = []

        # 3. Downgrade: 4.5.0 on a copy of the upgraded directory refuses cleanly or works.
        src, dst = (os.path.join(self.options.tmpdir, n) for n in ('node0', 'node1'))
        shutil.rmtree(dst)
        shutil.copytree(src, dst)
        os.remove(os.path.join(dst, 'regtest', 'debug.log'))
        try:
            back = start_node(1, self.options.tmpdir, binary=LEGACY)
            self.nodes = [back]
        except Exception as e:
            rc = bitcoind_processes[1].returncode
            print("downgrade: 4.5.0 refused, exit %s: %s" % (rc, str(e).splitlines()[0]))
            assert rc is not None and rc > 0, "4.5.0 crashed on the upgraded directory (exit %s)" % rc
            del bitcoind_processes[1]
            with open(os.path.join(dst, 'regtest', 'debug.log')) as f:
                tail = f.read()[-2000:]
            print("downgrade log tail:\n" + tail)
            assert 'Please restart with -reindex' in tail, "4.5.0 refused without the -reindex message"
        else:
            assert_equal(back.getblockcount(), height)
            print("downgrade: 4.5.0 started on the upgraded directory at height %d" % height)
            stop_node(back, 1)
            self.nodes = []
        wait_bitcoinds()


if __name__ == '__main__':
    LegacyUpgradeTest().main()
