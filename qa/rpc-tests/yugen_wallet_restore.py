#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The Yugen account is made and scanned without a call, and an unfinished scan is not shown as a balance (doc/yugen-node.md
N-A6). Real engine and transfer builder. TEST ONLY: no proofs are made; the verifier's leaf verdict is always ACCEPT.

1. "inactive" below the activation height; then an account, no new address or key counter.
2. Payments to the default and to a one-time address have a time in listtransactions and gettransaction.
3. The phrase restored, with an empty data directory and with the chain kept: z_gettotalbalance alone reaches the full
   balance, and no earlier answer claims to be it. 3b: a one-time address given out after a restore, restored again.
4. Killed in the middle of the scan: the next start goes on. z_getbalance fails until the scan is finished.
5. Encrypted with no account: "locked", then all after walletpassphrase, also when killed in between; locked again, the
   last amounts and height, and z_getbalance fails once they are old.
6. A failing engine: the last amounts, yugen_error, "scanning". A busy one: z_getbalance fails, it gives no old amount.
7. Reorganisations: of empty blocks; of a payment, that is no longer counted unless it is mined again; during the
   scan; while the wallet is locked, when z_getbalance fails.
8. An import replaces a never-used account and no other; encryptwallet right after a start.

With HOSTD (yugen-hostd) the default address is a short one and the scan ends "complete", else "incomplete".
"""

import http.client
import os
import shutil
import stat
import subprocess
import sys
import time
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    VAULT_BRANCH_ID, assert_equal, bitcoind_processes, connect_nodes_bi, nuparams, rpc_auth_pair, rpc_port,
    start_node, stop_node, sync_blocks,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS
from test_framework.yugen_util import yugen_helper

YUGEN_BRANCH_ID = 0x59474E30
WALLET = yugen_helper('YEWD_YUGEN', 'yewd-yugen')
SENDBUILD = yugen_helper('YUGEN_SENDBUILD', 'yugen-sendbuild')
LEAFVERIFY = yugen_helper('YUGEN_LEAFVERIFY', 'yugen-leafverify')
PASS = 'yugen-pass'

# Every other command is the real helper's.
VERIFIER = '''#!%s
import os, sys
if sys.argv[1:2] == ['verify']:
    print('ACCEPT')
    sys.exit(0)
os.execv(%r, [%r] + sys.argv[1:])
'''
PROVER = '''#!%s
import sys
sys.stdin.read()
print('00' * 1000)
'''
# The real engine, each run a second late (the seed's descriptor 3 stays open for it).
SLOW = '''#!%s
import os, sys, time
time.sleep(1)
os.execv(%r, [%r] + sys.argv[1:])
'''
# The real engine, held up while the file exists; it writes to the file that it is held.
BUSY = '''#!%s
import os, sys, time
hold = %r
while os.path.exists(hold):
    with open(hold, 'r+') as f:
        f.write('held')
    time.sleep(0.2)
os.execv(%r, [%r] + sys.argv[1:])
'''
HOSTD = os.environ.get('HOSTD', '')
HOST_PORTS = [int(os.environ.get('HOST_PORT', 33420)) + i for i in (0, 1)]
ACT = 32
DAY = 1152   # blocks of a one-time address's day (spec section 2)
FINAL = 'complete' if HOSTD else 'incomplete'
OTHER = '5c' * 32
KEEP_CHAIN = ('blocks', 'chainstate', 'yugen', 'yellowback')


def wait_for(f, timeout=600):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if f():
            return
        time.sleep(0.2)
    raise AssertionError('timed out')


class YugenWalletRestoreTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True

    def script(self, name, text):
        p = os.path.join(self.options.tmpdir, name)
        with open(p, 'w') as f:
            f.write(text)
        os.chmod(p, stat.S_IRWXU)
        return p

    def setup_network(self, split=False):
        self.phrase_file = os.path.join(self.options.tmpdir, 'phrase.txt')
        self.verifier = self.script('verifier.py', VERIFIER % (sys.executable, LEAFVERIFY, LEAFVERIFY))
        self.prover = self.script('prover.py', PROVER % sys.executable)
        self.slow = self.script('slow.py', SLOW % (sys.executable, WALLET, WALLET))
        self.hosts = []
        self.nodes = [self.start(0), self.start(1)]
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        for i, port in enumerate(HOST_PORTS if HOSTD else []):
            d = os.path.join(self.options.tmpdir, 'host%d' % i)
            os.makedirs(d)
            u, p = rpc_auth_pair(0)
            log = open(os.path.join(d, 'out.log'), 'w')
            self.hosts.append(subprocess.Popen(
                [HOSTD, '-id=H%d' % i, '-datadir=' + d, '-listen=127.0.0.1:%d' % port, '-node=127.0.0.1:%d' % rpc_port(0),
                 '-rpcuser=' + u, '-rpcpassword=' + p, '-network=regtest', '-poll_ms=300'], stdout=log, stderr=subprocess.STDOUT))

    def start(self, i, extra=(), engine=WALLET):
        args = list(YCASH_UPGRADE_ARGS) + [
            '-regtestenablezip209', nuparams(VAULT_BRANCH_ID, 16), nuparams(YUGEN_BRANCH_ID, ACT),
            '-yugenverifier=' + self.verifier, '-yugenbuilder=' + SENDBUILD, '-yugensyncdelay=0',
            '-experimentalfeatures', '-developerencryptwallet', '-debug=yugen', '-exportdir=' + self.options.tmpdir]
        if engine:
            args += ['-yugenprover=' + self.prover, '-yugenwallet=' + engine]
        if HOSTD:
            args.append('-yugenhosts=' + ','.join('127.0.0.1:%d' % p for p in HOST_PORTS))
        return start_node(i, self.options.tmpdir, args + list(extra))

    def netdir(self, *path):
        return os.path.join(self.options.tmpdir, 'node1', 'regtest', *path)

    def restart(self, extra=(), engine=WALLET, wipe=None, kill=False):
        """Node 1 again; `wipe` 'all': the phrase in an empty data directory; 'wallet': the same, the chain kept;
        'fresh': the chain kept, a new wallet."""
        if kill:
            bitcoind_processes[1].kill()
            bitcoind_processes[1].wait()
            del bitcoind_processes[1]
        else:
            stop_node(self.nodes[1], 1)
        if wipe:
            if wipe != 'fresh':
                extra = ['-mnemonicfile=' + self.phrase_file] + list(extra)
            for f in os.listdir(self.netdir()):
                if wipe == 'all' or f not in KEEP_CHAIN:
                    p = self.netdir(f)
                    shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
        self.nodes[1] = self.start(1, extra, engine)
        connect_nodes_bi(self.nodes, 0, 1)
        return self.nodes[1]

    def encrypt(self, wallet='wallet.dat'):
        """encryptwallet ends the node, and the end can overtake the answer: the client then sees a closed connection."""
        try:
            self.nodes[1].encryptwallet(PASS)
        except (ConnectionError, http.client.HTTPException) as e:
            print('   no answer:', repr(e))
        assert_equal(bitcoind_processes[1].wait(), 0)
        del bitcoind_processes[1]
        with open(self.netdir(wallet), 'rb') as f:
            assert b'mkey' in f.read()

    def reorg(self, height):
        """Both nodes leave the chain at `height` for a longer one of new blocks."""
        n = self.nodes[0].getblockcount() - height + 2
        old = self.nodes[0].getblockhash(height)
        for node in self.nodes:
            node.invalidateblock(old)
        self.mine(n)

    def op(self, node, opid):
        for _ in range(600):
            st = node.z_getoperationstatus([opid])[0]
            if st['status'] in ('success', 'failed', 'cancelled'):
                assert_equal((st['status'], st.get('error')), ('success', None))
                return node.z_getoperationresult([opid])[0]['result']
            if st['status'] == 'pending':   # a short address: the hosts serve its record from the next boundary
                self.mine(1)
                time.sleep(2)
            time.sleep(0.5)
        raise AssertionError('operation timed out')

    def mine(self, n):
        self.nodes[0].generate(n)
        sync_blocks(self.nodes)

    def pay(self, to, amount):
        n0 = self.nodes[0]
        t = n0.getnewaddress()
        txid = n0.sendtoaddress(t, amount + 1)
        self.mine(1)
        wait_for(lambda: any(u['txid'] == txid for u in n0.listunspent(1, 9999, [t])))
        r = self.op(n0, n0.z_sendmany(t, [{'address': to, 'amount': amount}], 1))
        self.mine(1)
        return r['txid']

    def balance(self):
        b = self.nodes[1].z_gettotalbalance()
        assert_equal(b['yugen_sync_incomplete'] is None, b['yugen_status'] in ('complete', 'inactive'))
        return b

    def settled(self, want, timeout=900):
        """Polls z_gettotalbalance alone until the scan is finished; no earlier answer may pass for a balance."""
        seen = []
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                b = self.balance()
            except JSONRPCException as e:
                # -28: a node in its initial download answers no balance call at all
                assert_equal(e.error['code'], -28)
                b = {'yugen_status': 'warmup'}
            if b['yugen_status'] != (seen[-1] if seen else None):
                seen.append(b['yugen_status'])
            if b['yugen_status'] in (FINAL, 'complete', 'inactive'):
                assert_equal(Decimal(b['yugen']) + Decimal(b['yugen_pending']), Decimal(want))
                if Decimal(b['yugen']) != want:   # found, and not yet under the wallet's anchor
                    continue
                assert b['yugen_scanned_height'] >= self.nodes[1].getblockcount() - 3, b
                assert_equal(b['yugen_last_sync'] is not None, bool(HOSTD))
                return seen
            time.sleep(0.2)
        raise AssertionError('not settled: %s' % b)

    def yugen_addresses(self):
        return [a for a in self.nodes[1].z_listaddresses() if a.startswith('yq')]

    def seed_lines(self, name):
        with open(self.nodes[1].z_exportwallet(name)) as f:
            return [x.split('=', 1)[1].split()[0] for x in f if x.startswith('yugenseed=')]

    def fails(self, code, text, f, *a):
        try:
            r = f(*a)
        except JSONRPCException as e:
            assert_equal(e.error['code'], code)
            assert text in e.error['message'], e.error
            return
        raise AssertionError('no error: %s' % (r,))

    def run_test(self):
        try:
            self.body()
        finally:
            for h in self.hosts:
                h.kill()

    def body(self):
        n0, n1 = self.nodes
        print('1 the account is made by itself')
        self.mine(20)
        time.sleep(3)
        b = self.balance()
        assert_equal((b['yugen_status'], b['yugen'], b['yugen_scanned_height'], b['yugen_last_sync']), ('inactive', '0.00', None, None))
        assert not os.path.exists(self.netdir('yugenwallet', 'wallet.json'))

        def keys():
            info = n1.getwalletinfo()
            return ({k: info[k] for k in ('keypoololdest', 'keypoolsize', 'mnemonic_seedfp')}, n1.listaddresses(), n1.z_listaddresses())
        before = keys()
        self.mine(100)
        self.settled(0)
        assert_equal(keys(), before)
        assert_equal(len(self.seed_lines('dump')), 1)

        with open(n1.z_exportwallet('phrase')) as f:
            phrase = next(x.split('"')[1] for x in f if 'recovery_phrase=' in x)
        self.script('phrase.txt', phrase + '\n')
        a = n1.z_getnewaddress('yugen')
        a1 = n1.z_getnewaddress('yugen', {'onetime': True})

        print('2 the rows have a time')
        txids = [self.pay(a, 5), self.pay(a1, 3)]
        self.mine(20)
        self.settled(8)
        rows = {r['txid']: r for r in n1.listtransactions('*', 1000) if r.get('pool') == 'yugen'}
        assert_equal(set(rows), set(txids))
        for t in txids:
            blocktime = n1.getblock(n1.getblockhash(rows[t]['blockheight']))['time']
            assert_equal((rows[t]['time'], rows[t]['blocktime']), (blocktime, blocktime))
            d = n1.gettransaction(t)
            assert_equal((d['time'], d['details'][0]['time']), (blocktime, blocktime))

        for wipe in ('all', 'wallet'):
            print('3 the phrase restored:', wipe)
            n1 = self.restart(wipe=wipe)
            print('  ', self.settled(8))
            assert_equal(self.yugen_addresses(), [])
            assert_equal(n1.z_getnewaddress('yugen'), a)
            assert_equal(n1.z_getbalance(a), 8)
            sync_blocks(self.nodes)

        print('3b a one-time address given out after a restore, the next restore on a later day')
        self.pay(n1.z_getnewaddress('yugen', {'onetime': True}), 1)
        self.mine(DAY + 40 - n0.getblockcount())
        self.settled(9)

        print('4 killed in the middle of the scan')
        step = ['-yugenscanchunk=100']
        n1 = self.restart(step, self.slow, 'wallet')
        wait_for(lambda: (self.balance()['yugen_scanned_height'] or 0) >= ACT + 300)
        assert_equal(n1.z_getnewaddress('yugen'), a)
        self.fails(-4, 'not known yet', n1.z_getbalance, a)
        h = self.balance()
        assert_equal(h['yugen_status'], 'scanning')
        n1 = self.restart(step, self.slow, kill=True)
        b = self.balance()
        assert b['yugen_status'] == 'scanning' and b['yugen_scanned_height'] >= h['yugen_scanned_height'], (h, b)
        self.settled(9)
        assert_equal(n1.z_getbalance(a), 9)

        print('5 encrypted and locked')
        n1 = self.restart(engine=None, wipe='wallet')   # no engine: a wallet that never had an account
        assert 'yugen_status' not in n1.z_gettotalbalance()
        self.encrypt()
        n1 = self.nodes[1] = self.start(1, step, self.slow)
        connect_nodes_bi(self.nodes, 0, 1)
        time.sleep(4)
        b = self.balance()
        assert_equal((b['yugen_status'], b['yugen_scanned_height']), ('locked', None))
        n1.walletpassphrase(PASS, 3600)
        wait_for(lambda: (self.balance()['yugen_scanned_height'] or 0) >= ACT + 300)
        h = self.balance()['yugen_scanned_height']
        n1 = self.restart(kill=True)   # killed in the middle of this scan too
        assert_equal(n1.getwalletinfo()['unlocked_until'], 0)
        b = self.balance()
        assert b['yugen_status'] == 'locked' and b['yugen_scanned_height'] >= h, (h, b)
        n1.walletpassphrase(PASS, 3600)
        print('  ', self.settled(9))
        assert_equal(n1.z_getnewaddress('yugen'), a)
        n1.walletlock()
        time.sleep(3)   # an engine run that began before the lock ends
        h = self.balance()['yugen_scanned_height']
        self.mine(5)
        b = self.balance()
        assert_equal((b['yugen_status'], b['yugen'], b['yugen_scanned_height']), ('locked', '9.00', h))
        self.fails(-4, 'the wallet is locked', n1.z_getbalance, a)
        n1.walletpassphrase(PASS, 3600)
        self.settled(9)

        print('6 an engine that does not run')
        n1 = self.restart(engine='/usr/bin/false')
        n1.walletpassphrase(PASS, 3600)
        self.mine(5)
        b = self.balance()
        assert_equal((b['yugen_status'], b['yugen']), ('scanning', '9.00'))
        # (an answer while a background run holds the engine reads the last state, without yugen_error)
        wait_for(lambda: 'engine failed' in self.balance().get('yugen_error', ''))

        print('6b a busy engine')
        hold = os.path.join(self.options.tmpdir, 'hold')
        n1 = self.restart(engine=self.script('busy.py', BUSY % (sys.executable, hold, WALLET, WALLET)))
        n1.walletpassphrase(PASS, 3600)
        self.settled(9)
        self.script('hold', '')
        paid = {self.pay(a, 1): 1}
        self.mine(20)
        wait_for(lambda: os.path.getsize(hold) > 0)   # the background sync of the new boundary holds the engine
        b = self.balance()
        assert_equal((b['yugen_status'], b['yugen']), ('scanning', '9.00'))
        self.fails(-4, 'not known yet', n1.z_getbalance, a)
        os.remove(hold)
        self.settled(10)
        assert_equal(n1.z_getbalance(a), 10)

        print('7 reorganisations')
        n1 = self.restart()
        n1.walletpassphrase(PASS, 3600)
        self.settled(10)
        self.reorg(n0.getblockcount() - 5)
        self.settled(10)
        paid[self.pay(a, 2)] = 2
        h = n0.getblockcount()
        self.mine(20)
        self.settled(12)
        self.reorg(h)

        def held():
            """What the chain holds: a payment may be mined again on the new branch, or not."""
            self.mine(20)
            want = 9 + sum(v for t, v in paid.items() if n0.gettransaction(t)['confirmations'] > 0)
            print('   the chain holds', want)
            return want
        want = held()
        self.settled(want)
        assert_equal(n1.z_getbalance(a), want)
        # two payments in two blocks: a new branch has both in one, or not at all
        paid[self.pay(a, 1)] = 1
        h = n0.getblockcount()
        paid[self.pay(a, 1)] = 1
        self.mine(20)
        self.settled(want + 2)
        n1.walletlock()
        time.sleep(3)   # an engine run that began before the lock ends
        self.reorg(h)
        b = self.balance()
        assert b['yugen_status'] == 'locked' and 'reorganised' in b['yugen_sync_incomplete'], b
        self.fails(-4, 'not known yet', n1.z_getbalance, a)
        n1.walletpassphrase(PASS, 3600)
        want = held()
        self.settled(want)
        n1 = self.restart(['-yugenscanchunk=40'], self.slow, 'wallet')
        wait_for(lambda: (self.balance()['yugen_scanned_height'] or 0) >= n0.getblockcount() - 80)
        b = self.balance()
        assert_equal(b['yugen_status'], 'scanning')
        self.reorg(b['yugen_scanned_height'] - 10)   # below the scanned block, and the payment is not scanned yet
        want = held()
        self.settled(want)
        assert_equal(n1.z_getnewaddress('yugen'), a)
        assert_equal(n1.z_getbalance(a), want)

        print('8 imports of another seed; encryptwallet after a start')
        with open(os.path.join(self.options.tmpdir, 'other'), 'w') as f:
            f.write('yugenseed=%s\n' % OTHER)
        n1 = self.restart(wipe='fresh')
        self.settled(0)
        n1.z_importwallet(os.path.join(self.options.tmpdir, 'other'))
        self.settled(0)
        assert_equal(self.seed_lines('replaced'), [OTHER])
        n1 = self.restart()
        assert_equal(self.seed_lines('replaced2'), [OTHER])
        n1 = self.restart(wipe='fresh', engine=self.slow)
        self.encrypt()
        n1 = self.nodes[1] = self.start(1)
        connect_nodes_bi(self.nodes, 0, 1)
        n1.walletpassphrase(PASS, 3600)
        self.settled(0)
        n1.z_getnewaddress('yugen')
        self.fails(-4, 'may have been used', n1.z_importwallet, os.path.join(self.options.tmpdir, 'other'))


if __name__ == '__main__':
    YugenWalletRestoreTest().main()
