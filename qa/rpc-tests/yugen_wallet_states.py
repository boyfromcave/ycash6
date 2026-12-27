#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The Yugen account's state file against the chain, whatever happened to it: a final status, or an answer of z_getbalance, goes
with the right amount only (doc/yugen-node.md N-A6). Set up as yugen_wallet_restore.py; also runs with HOSTD.

failed    engine runs that save and then fail (the hosts away), then a reorganisation with the same and with another number
          of Yugen outputs
killed    the same with the node killed between the engine's save and its answer
foreign   a state file written elsewhere: another branch, an earlier release's with no first-scan mark,
          in a locked wallet
race      z_getbalance during reorganisations: the right amount or an error
spent     an own payment back in the mempool: its notes are not spendable
backup    wallet.dat of before the first use, copied to an empty directory: one-time payments are found
twofiles  a second wallet file in the same directory does not show the first one's money
unused    an import replaces an account only if nobody can have an address of it; each condition by itself
merge     a dump with another account imports everything else, and says so
busy      many calls while the engine is held, also with one RPC thread: the node answers, and the engine is answered
hold      importwallet while another client keeps asking for the engine: no run starts once the import waits
changed   another -yugenhosts pair: the hosts are read again (HOSTD only)
many      more own payments in 8,064 blocks than the engine's 20 outgoing tags cover, then two restores from the phrase
period    the state file of a copy made at the end of an outgoing-tag period (8,064 blocks), with 12 own payments since then
          whose anchors are in that period
behind    a node that knows the headers of blocks it does not have
numbers   a restore finds paid one-time addresses past the 40th of a day
hostspent a payment to a short address, spent, then a restore: the hosts name the note after its spend was scanned (HOSTD only)
stated    what a host may state of a note (its height and transaction, whatever they are) changes no balance; a payment whose
          engine run fails after the hand-over is reported as sent
unreadable a state file that the engine cannot read: no balance, no engine run on it, the file unchanged
restores  one-time addresses given out between restores of one day, paid before and after the next one; one paid 5 days later;
          no number is given out that a restore does not find
copies    one phrase in two wallets used in turn: each finds what was paid to the other's one-time addresses
sendscan  a payment from the account during the scan is refused
hostwords what the first host states with a note it gives, through a proxy (HOSTD only): its height and transaction change
          nothing, an item over the engine's size limit stops the sessions until the host gives it no more; a queued payment
          whose session loses its outcome
hostreorg a payment to a short address on the new branch, in blocks the hosts were read for before (HOSTD only)
hostheld  the same, the reorganisation during a session with the hosts, and seen first by a balance call's engine run
          (HOSTD only)
searched  a reorganisation between the node's search for one-time addresses and the engine's read of the same blocks: the
          payment on the new branch is found
older     another release (OLDER: its directory, with ycashd and yewd-yugen) on the same data directory, there and back, with
          payments and a reorganisation there
requests  one-time addresses past 40 a day, 9 days old: two rescans keep them; the numbers listed stay few; after a restore
          a paid one stays listed
"""

import http.server
import json
import os
import shutil
import sys
import threading
import time
import urllib.request
from decimal import Decimal

from test_framework.authproxy import AuthServiceProxy, JSONRPCException
from test_framework.mininode import NetworkThread, NodeConn, NodeConnCB, ser_compactsize
from test_framework.util import assert_equal, bitcoind_processes, connect_nodes_bi, p2p_port, stop_node, sync_blocks, sync_mempools
from yugen_wallet_restore import (
    BUSY, DAY, FINAL, HOST_PORTS, HOSTD, KEEP_CHAIN, OTHER, PASS, WALLET, YugenWalletRestoreTest, wait_for,
)

NO_HOSTS = '-yugenhosts=127.0.0.1:1,127.0.0.1:2'
# The real engine; while the file exists its answer is held back, after it has saved its state.
LATE = '''#!%s
import os, subprocess, sys, time
hold = %r
r = subprocess.run([%r] + sys.argv[1:], stdout=subprocess.PIPE, pass_fds=(3,))
while os.path.exists(hold):
    with open(hold, 'r+') as f:
        f.write('held')
    time.sleep(0.2)
sys.stdout.buffer.write(r.stdout)
sys.exit(r.returncode)
'''

# The real engine; while the file exists its scan runs (syncstatus) are held before they start, after the node's search.
HELD_SCAN = '''#!%s
import os, sys, time
hold = %r
try:
    while 'syncstatus' in sys.argv[1:] and os.path.exists(hold):
        with open(hold, 'r+') as f:
            f.write('held')
        time.sleep(0.2)
except FileNotFoundError:
    pass
os.execv(%r, [%r] + sys.argv[1:])
'''

# An engine whose every run fails after a moment: the state stays behind the chain, and every read tries again.
FAILS = '''#!%s
import sys, time
time.sleep(0.3)
sys.exit(1)
'''


# The real engine; `change`, a file of Python, then edits its state `st`, its answer `out` and its exit `code`.
EDITS = '''#!%s
import json, os, subprocess, sys
state = os.path.join(next(a for a in sys.argv if a.startswith('-datadir=')).split('=', 1)[1], 'wallet.json')
method = next(a for a in sys.argv[1:] if not a.startswith('-'))
change = %r
before = json.load(open(state))
r = subprocess.run([%r] + sys.argv[1:], stdout=subprocess.PIPE, pass_fds=(3,))
out, code = r.stdout, r.returncode
if os.path.exists(change):
    st = json.load(open(state))
    exec(open(change).read())
    with open(state + '.edit', 'w') as f:
        json.dump(st, f)
    os.rename(state + '.edit', state)
sys.stdout.buffer.write(out)
sys.exit(code)
'''


class Headers:
    command = b'headers'

    def __init__(self, headers):
        self.headers = headers

    def serialize(self):
        return ser_compactsize(len(self.headers)) + b''.join(h + b'\0' for h in self.headers)


PERIOD = 8064   # blocks of an outgoing-tag period (spec section 2)
CASES = ['failed', 'killed', 'foreign', 'race', 'spent', 'backup', 'twofiles', 'unused', 'merge', 'busy', 'hold', 'changed', 'many', 'numbers', 'hostspent', 'hostreorg', 'hostheld', 'searched', 'older', 'requests', 'period', 'behind',
         'stated', 'unreadable', 'restores', 'copies', 'sendscan', 'hostwords']


class YugenWalletStatesTest(YugenWalletRestoreTest):
    def add_options(self, parser):
        parser.add_option('--cases', dest='cases', default=','.join(CASES), help='the cases to run')

    def body(self):
        self.mine(120)
        self.settled(0)
        self.other = self.nodes[0].z_getnewaddress('yugen', {'onetime': True})
        self.phrases = 0
        for case in self.options.cases.split(','):
            print(case, flush=True)
            getattr(self, 'case_' + case)()

    # --- helpers
    def state(self):
        with open(self.netdir('yugenwallet', 'wallet.json')) as f:
            return json.load(f)

    def zbalance(self, a):
        """The amount, or None while it is not known."""
        try:
            return self.nodes[1].z_getbalance(a)
        except JSONRPCException as e:
            assert_equal(e.error['code'], -4)
            assert 'not known yet' in e.error['message'], e.error
            return None

    def fresh(self, extra=(), **k):
        """Node 1 with a new wallet, the chain kept; its phrase is the one restart(wipe='wallet') restores."""
        n1 = self.restart(extra, wipe='fresh', **k)
        self.settled(0)
        self.phrases += 1
        with open(n1.z_exportwallet('phrase%d' % self.phrases)) as f:
            phrase = next(x.split('"')[1] for x in f if 'recovery_phrase=' in x)
        self.script('phrase.txt', phrase + '\n')
        return n1

    def wipe(self, keep=()):
        for f in os.listdir(self.netdir()):
            if f not in KEEP_CHAIN and f not in keep:
                p = self.netdir(f)
                shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)

    def start1(self, *a, **k):
        self.nodes[1] = self.start(1, *a, **k)
        connect_nodes_bi(self.nodes, 0, 1)
        return self.nodes[1]

    def mine_to(self, top):
        """Blocks up to `top`, and the hosts read up to them. A session with the hosts reads at most 1,536 blocks and there is
        one per 16 blocks: of more blocks at once only 1,536 are read until the next boundary's block, which never comes here."""
        n0 = self.nodes[0]
        while n0.getblockcount() < top:
            self.mine(min(500, top - n0.getblockcount()))
            if HOSTD:
                try:
                    wait_for(lambda: self.state().get('host_synced') == n0.getblockcount() // 16 * 16, 900)
                except AssertionError:
                    raise AssertionError('mine_to(%d): at block %d host_synced is %s' % (top, n0.getblockcount(), self.state().get('host_synced')))

    def off_boundary(self):
        """To the block after a 16-block boundary's middle: no host session falls due in the next few blocks."""
        while self.nodes[0].getblockcount() % 16 != 4:
            self.mine(1)

    def other_branch(self, height, payments, top, raw=()):
        """Node 0, alone, leaves the chain below `height` and forgets what was above; mines the transactions `raw`,
        pays `payments` (address, amount) and passes block `top`. Returns the payments' txids."""
        n0 = self.nodes[0]
        n0.invalidateblock(n0.getblockhash(height))
        stop_node(n0, 0)
        self.nodes[0] = n0 = self.start(0, ['-zapwallettxes=1'])
        wait_for(lambda: n0.getblockcount() == height - 1)
        assert_equal(n0.getrawmempool(), [])
        if raw:
            for tx in raw:
                n0.sendrawtransaction(tx)
            n0.generate(1)
            assert_equal(n0.getrawmempool(), [])
        mine, self.mine = self.mine, lambda n: n0.generate(n)
        txids = [self.pay(a, v) for a, v in payments]
        n0.generate(max(1, top + 3 - n0.getblockcount()))
        self.mine = mine
        return txids

    def join(self):
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes, timeout=300)

    def right(self, a, want, hosts=True):
        """From now on: no wrong amount is final, and it ends right (without `hosts`, after a restart with them)."""
        t0 = time.time()
        while time.time() - t0 < 5:
            b = self.balance()
            if b['yugen_status'] in ('complete', 'incomplete'):
                assert_equal(Decimal(b['yugen']) + Decimal(b['yugen_pending']), Decimal(want))
            assert self.zbalance(a) in (None, 0, want) if Decimal(b['yugen_pending']) else self.zbalance(a) in (None, want), b
        self.mine(20)
        if not hosts:
            self.restart()
        self.settled(want)
        assert_equal(self.nodes[1].z_getbalance(a), want)

    # --- cases
    def after_save(self, stop, start, hosts=True):
        """`stop`: ends node 1 with a state file ahead of what the node knows of its engine's runs."""
        # the last: in the same block on both branches, so that only the commitments differ
        for mine, theirs, back in (([(None, 5)], [('own', 1)], 0), ([(None, 3)], [], 0), ([], [('own', 2)], 0), ([(None, 4)], [('other', 1)], 0),
                                   ([(None, 6)], [('own', 1)], 1)):
            n1 = self.fresh()
            a = n1.z_getnewaddress('yugen', {'onetime': True})
            self.off_boundary()
            self.settled(0)
            start()
            for _, v in mine:
                self.pay(a, v)
            if not mine:
                self.pay(self.other, 1)
            paid = self.nodes[0].getblockcount()
            while self.nodes[0].getblockcount() % 16 != 1:
                self.mine(1)
            wait_for(lambda: (self.state()['scanned'] or 0) >= paid, 100)
            stop()
            self.other_branch(paid - back, [(a if to == 'own' else self.other, v) for to, v in theirs], self.nodes[0].getblockcount())
            if 1 not in bitcoind_processes:
                self.nodes[1] = self.start(1)
            self.join()
            want = sum(v for to, v in theirs if to == 'own')
            print('   before %s, on the new branch %s' % (mine, theirs))
            self.right(a, want, hosts)

    def case_failed(self):
        self.after_save(lambda: None, lambda: self.restart([NO_HOSTS]), hosts=False)

    def case_killed(self):
        hold = os.path.join(self.options.tmpdir, 'late')

        def start():
            self.restart(engine=self.script('late.py', LATE % (sys.executable, hold, WALLET)))
            self.settled(0)
            time.sleep(6)   # the background thread's first run after a start is over: the next one is at the boundary
            self.script('late', '')

        def stop():
            bitcoind_processes[1].kill()
            bitcoind_processes[1].wait()
            del bitcoind_processes[1]
            os.remove(hold)
        self.after_save(stop, start)

    def case_foreign(self):
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen', {'onetime': True})
        self.off_boundary()
        self.pay(a, 6)
        paid = self.nodes[0].getblockcount()
        self.mine(2)
        self.settled_or_scanned(paid)
        stop_node(n1, 1)
        old = self.netdir('..', 'old.json')
        shutil.copy(self.netdir('yugenwallet', 'wallet.json'), old)
        n1 = self.start1()
        self.other_branch(paid, [(a, 2)], self.nodes[0].getblockcount())
        self.join()
        self.right(a, 2)
        stop_node(n1, 1)
        shutil.copy(old, self.netdir('yugenwallet', 'wallet.json'))
        n1 = self.start1()
        self.right(a, 2)

        def edited(change, want=2):
            stop_node(self.nodes[1], 1)
            st = self.state()
            change(st, st['notes'][0])
            with open(self.netdir('yugenwallet', 'wallet.json'), 'w') as f:
                json.dump(st, f)
            self.start1()
            self.right(a, want)
        print('   a note of another amount, one wrongly spent, one beyond the scanned blocks, one at a wrong height')
        edited(lambda st, n: n.update(v=n['v'] * 10))
        edited(lambda st, n: n.update(spent_in='11' * 32))
        edited(lambda st, n: st['notes'].append(dict(n, pos=len(st['leaves']) + 1000, height=st['scanned'] + 10, nf='22' * 32)))
        height = self.state()['notes'][0]['height']
        edited(lambda st, n: n.update(height=st['scanned']))
        assert_equal(self.state()['notes'][0]['height'], height)

        print('   a note listed twice counts once, also while the engine does not run')
        for again in ({}, {'nf': '33' * 32}):
            stop_node(self.nodes[1], 1)
            st = self.state()
            st['notes'].append(dict(st['notes'][0], **again))
            with open(self.netdir('yugenwallet', 'wallet.json'), 'w') as f:
                json.dump(st, f)
            self.start1(engine='/usr/bin/false')
            for _ in range(5):
                b = self.balance()
                assert b['yugen_status'] == 'scanning' and self.total() in (0, 2), b   # 0: cleared for a new scan
                time.sleep(0.3)
            self.restart()
            self.right(a, 2)
            assert_equal(len(self.state()['notes']), 1)

        print('   a height of no block, and a reorganisation just above')
        stop_node(self.nodes[1], 1)
        st = self.state()
        st['notes'][0]['height'] = 4294967295
        with open(self.netdir('yugenwallet', 'wallet.json'), 'w') as f:
            json.dump(st, f)
        self.other_branch(st['scanned'] - 3, [(self.other, 1)], self.nodes[0].getblockcount())   # its output is in a scanned block
        self.start1(engine=None)   # the node follows; an engine run on the old branch would put the height right first
        sync_blocks(self.nodes)
        self.restart()
        self.right(a, 2)

        print('   an earlier release made and scanned the account, a one-time address of before is not in it')
        n1 = self.restart(wipe='wallet')
        self.settled(2)
        a = n1.z_getnewaddress('yugen')
        self.encrypt()
        st = self.state()
        one = st['notes'][0]
        print('   a note listed twice counts once in a locked wallet, where nothing corrects the file')
        with open(self.netdir('yugenwallet', 'wallet.json'), 'w') as f:
            json.dump(dict(st, notes=[one, one]), f)
        n1 = self.start1()
        assert_equal((self.total(), len([u for u in n1.z_listunspent(0) if u.get('pool') == 'yugen'])), (2, 1))
        assert_equal(len(self.state()['notes']), 2)
        stop_node(n1, 1)
        st.update(requests=[], notes=[])
        with open(self.netdir('yugenwallet', 'wallet.json'), 'w') as f:
            json.dump(st, f)
        for f in os.listdir(self.netdir('yugenwallet')):
            if f.startswith('ycashd-') and f != 'ycashd-addresses.txt':
                os.remove(self.netdir('yugenwallet', f))
        n1 = self.start1()
        b = self.balance()   # scanned to the tip, and not to be trusted
        assert_equal((b['yugen_status'], b['yugen']), ('locked', '0.00'))
        self.fails(-4, 'not known yet', n1.z_getbalance, a)
        n1.walletpassphrase(PASS, 3600)
        self.right(a, 2)

    def settled_or_scanned(self, height):
        wait_for(lambda: self.balance() and (self.state()['scanned'] or 0) >= height)

    def case_race(self):
        n0 = self.nodes[0]
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen', {'onetime': True})
        self.pay(a, 5)
        self.mine(20)
        self.settled(5)
        for _ in range(6):
            self.pay(self.other, 1)
            self.mine(1)
            wait_for(lambda: self.balance()['yugen_scanned_height'] == n0.getblockcount())
            old = n0.getblockhash(n0.getblockcount() - 2)
            for node in self.nodes:
                node.invalidateblock(old)
            n0.generate(4)
            sync_blocks(self.nodes)
            for _ in range(20):
                assert self.zbalance(a) in (None, 5)
        self.settled(5)

    def case_spent(self):
        n0 = self.nodes[0]
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen')
        self.pay(a, 7)
        self.mine(20)
        self.settled(7)
        txid = self.op(n1, n1.z_sendmany(a, [{'address': n1.getnewaddress(), 'amount': 2}], 1))['txid']
        sync_mempools(self.nodes)
        self.mine(1)
        spent = n0.getblockcount()
        assert txid in n0.getblock(str(spent))['tx']
        self.settled_or_scanned(spent)
        self.other_branch(spent, [], spent)
        self.join()
        assert txid in n1.getrawmempool()
        wait_for(lambda: self.balance()['yugen_status'] == FINAL)
        assert_equal((self.balance()['yugen'], self.balance()['yugen_pending']), ('0.00', '0.00'))
        assert self.zbalance(a) in (None, 0)
        n1.generate(1)   # node 0 does not have the payment
        sync_blocks(self.nodes)
        assert_equal(n1.getrawmempool(), [])
        self.mine(21)
        wait_for(lambda: self.balance()['yugen_status'] == FINAL)
        b = self.balance()
        assert Decimal('4.9') < Decimal(b['yugen']) + Decimal(b['yugen_pending']) < 5, b

    def case_backup(self):
        n1 = self.restart(engine=None, wipe='fresh')   # a wallet that has not seen Yugen
        stop_node(n1, 1)
        old = self.netdir('..', 'old.dat')
        shutil.copy(self.netdir('wallet.dat'), old)
        n1 = self.start1()
        self.settled(0)
        a = n1.z_getnewaddress('yugen', {'onetime': True})
        self.pay(a, 4)
        self.mine(20)
        self.settled(4)
        stop_node(n1, 1)
        self.wipe()
        shutil.copy(old, self.netdir('wallet.dat'))
        self.start1()
        self.settled(4)

    def case_twofiles(self):
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen')
        self.pay(a, 5)
        self.mine(20)
        self.settled(5)
        w = ['-wallet=second.dat']
        n1 = self.restart(w)

        def nothing():
            for _ in range(6):
                b = self.balance()
                assert_equal((b['yugen'], b['yugen_pending'], b['yugen_status'] in ('no_account', 'locked')), ('0.00', '0.00', True))
                time.sleep(1)
            wait_for(lambda: self.balance()['yugen_status'] == 'locked' or 'another wallet' in self.balance()['yugen_sync_incomplete'], 60)
            assert_equal((self.yugen_addresses(), n1.z_listunspent(0)), ([], []))
            self.fails(-5, 'not found', n1.z_getbalance, a)
            try:
                n1.z_getnewaddress('yugen')
            except JSONRPCException as e:
                assert e.error['code'] in (-4, -13), e.error
            else:
                raise AssertionError('an address in another account')
        nothing()
        self.encrypt('second.dat')
        n1 = self.start1(w)
        nothing()
        self.restart()
        self.settled(5)
        assert_equal(self.yugen_addresses(), [a])

    def imports(self, name, replaced):
        """Imports a dump with another account; whether that took this wallet's place."""
        n1 = self.nodes[1]
        own = self.seed_lines(name)
        assert_equal(len(own), 1)
        with open(os.path.join(self.options.tmpdir, name)) as f:
            assert_equal('unused=1' in next(x for x in f if x.startswith('yugenseed=')), replaced)
        path = os.path.join(self.options.tmpdir, 'other')
        with open(path, 'w') as f:
            f.write('yugenseed=%s\n' % OTHER)
        if replaced:
            assert_equal(n1.z_importwallet(path), None)
        else:
            self.fails(-4, 'may have been used', n1.z_importwallet, path)
        assert_equal(self.seed_lines(name + '2'), [OTHER] if replaced else own)

    def case_unused(self):
        print('   a new wallet')
        self.fresh()
        self.imports('new', True)

        print('   the dump of an unused account does not take its place, made or not made yet')
        dump = self.nodes[1].z_exportwallet('never1')   # (with the account of another dump by now)
        n1 = self.fresh()
        with open(n1.z_exportwallet('never2')) as f, open(dump, 'w') as g:
            line = next(x for x in f if x.startswith('yugenseed='))
            assert 'unused=1' in line
            g.write(line)
        n1 = self.fresh()
        own = self.seed_lines('own1')
        assert 'not imported' in n1.z_importwallet(dump)['warning']
        assert_equal(self.seed_lines('own2'), own)
        a = n1.z_getnewaddress('yugen', {'onetime': True})
        self.pay(a, 4)
        self.mine(20)
        self.settled(4)
        assert 'not imported' in n1.importwallet(dump)['warning']
        self.fails(-4, 'may have been used', n1.z_importwallet, os.path.join(self.options.tmpdir, 'other'))
        self.settled(4)
        for engine in (None, '/usr/bin/false'):
            n1 = self.restart(engine=engine, wipe='wallet')   # no seed record without an engine
            if engine:
                wait_for(lambda: os.path.exists(self.netdir('yugenwallet', 'wallet.json')))
            assert 'not imported' in n1.z_importwallet(dump)['warning']
            self.fails(-4, 'may have been used', n1.z_importwallet, os.path.join(self.options.tmpdir, 'other'))
            self.restart()
            self.settled(4)
            assert_equal(self.seed_lines('own3' if engine else 'own4'), own)

        for marked in ('unused=1', ''):   # its own account, not made yet: accepted, whatever the dump says
            with open(dump + 'own', 'w') as f:
                f.write('yugenseed=%s %s\n' % (own[0], marked))
            n1 = self.restart(engine=None, wipe='wallet')
            assert_equal(n1.z_importwallet(dump + 'own'), None)
            self.restart()
            self.settled(4)

        n1 = self.restart(engine=None, wipe='fresh')
        assert 'not imported' in n1.z_importwallet(dump)['warning']
        self.restart()
        self.settled(0)
        with open(dump) as f:
            assert self.seed_lines('own5')[0] not in f.read()

        print('   it gave an address out')
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen', {'onetime': True})
        assert not os.path.exists(self.netdir('yugenwallet', 'ycashd-unused.txt'))
        self.imports('address', False)

        print('   ... restored; wallet.dat alone copied')
        self.restart(wipe='wallet')
        self.settled(0)
        with open(self.netdir('yugenwallet', 'ycashd-unused.txt'), 'w') as f:
            f.write('11' * 32 + '\n')   # another account's
        self.imports('restored', False)
        self.pay(a, 1)
        self.mine(20)
        self.settled(1)
        stop_node(self.nodes[1], 1)
        shutil.rmtree(self.netdir('yugenwallet'))
        self.start1()
        self.settled(1)
        self.imports('copied', False)

        print('   an earlier release gave an address out')
        n1 = self.fresh()
        stop_node(n1, 1)
        with open(self.netdir('yugenwallet', 'ycashd-addresses.txt'), 'w') as f:
            f.write(a + '\n')
        self.start1()
        self.settled(0)
        self.imports('earlier', False)

        print('   a copy of the unused data directory; the original was paid')
        n1 = self.fresh()
        stop_node(n1, 1)
        old = self.netdir('..', 'olddir')
        shutil.copytree(self.netdir('yugenwallet'), old)
        shutil.copy(self.netdir('wallet.dat'), os.path.join(old, 'wallet.dat'))
        n1 = self.start1()
        self.pay(n1.z_getnewaddress('yugen', {'onetime': True}), 2)
        self.mine(20)
        self.settled(2)
        stop_node(n1, 1)
        self.wipe()
        shutil.copytree(old, self.netdir('yugenwallet'))
        shutil.move(self.netdir('yugenwallet', 'wallet.dat'), self.netdir('wallet.dat'))
        os.remove(self.netdir('yugenwallet', 'ycashd-firstscan.txt'))   # (as after -rescan)
        self.start1()
        self.settled(2)
        self.imports('copy', False)

        print('   the scan is not finished')
        n1 = self.restart(engine='/usr/bin/false', wipe='fresh')
        wait_for(lambda: os.path.exists(self.netdir('yugenwallet', 'wallet.json')))
        self.imports('unfinished', False)
        self.restart()

    def case_merge(self):
        n0 = self.nodes[0]
        t = n0.getnewaddress()
        n0.sendtoaddress(t, 3)
        self.mine(1)
        n1 = self.fresh()
        n1.z_getnewaddress('yugen')
        own = self.seed_lines('own')
        assert_equal(n1.getbalance(), 0)
        dump = n0.z_exportwallet('dump0')
        self.fails(-4, 'everything else was', n1.z_importwallet, dump)
        assert n1.validateaddress(t)['ismine']
        assert_equal(n1.getbalance(), n0.getbalance())   # scanned for, not only imported
        assert_equal(self.seed_lines('merged2'), own)

        print('   a dump whose account was never used')
        n1 = self.fresh()
        k = n1.getnewaddress()
        dump = n1.z_exportwallet('never')
        n1 = self.fresh()
        n1.z_getnewaddress('yugen')
        assert 'not imported' in n1.z_importwallet(dump)['warning']
        assert n1.validateaddress(k)['ismine']

    def case_busy(self):
        hold = os.path.join(self.options.tmpdir, 'hold')
        busy = self.script('busy.py', BUSY % (sys.executable, hold, WALLET, WALLET))
        n1 = self.fresh(engine=busy)
        a = n1.z_getnewaddress('yugen')
        self.script('hold', '')
        self.mine(20)
        wait_for(lambda: os.path.getsize(hold) > 0)
        for calls in ([('z_getbalance', a)] * 8, [('z_getnewaddress', 'yugen')] * 8, [('z_gettotalbalance',), ('z_listunspent',), ('listtransactions',), ('z_getnewaddress', 'yugen')] * 2):
            took = []

            def call(m, *p):
                try:
                    getattr(AuthServiceProxy(n1.url, timeout=120), m)(*p)
                    if m in ('z_getbalance', 'z_getnewaddress'):
                        took.append(999)
                except JSONRPCException as e:
                    assert_equal(e.error['code'], -4)
                took.append(time.time() - t0)
            t0 = time.time()
            threads = [threading.Thread(target=call, args=c) for c in calls]
            for t in threads:
                t.start()
            time.sleep(1)
            t1 = time.time()
            AuthServiceProxy(n1.url, timeout=60).getblockcount()
            other = time.time() - t1
            for t in threads:
                t.join()
            print('   getblockcount after %.1f s, the last of %d calls after %.1f s' % (other, len(calls), max(took)))
            assert other < 3 and len(took) == len(calls) and max(took) < 25, took
        os.remove(hold)
        self.settled(0)

        print('   one RPC thread')
        n1 = self.restart(['-rpcthreads=1'])
        self.settled(0)
        t0 = time.time()
        n1.z_getnewaddress('yugen', {'onetime': True})
        self.mine(2)
        self.settled(0)
        n1.z_getbalance(a)
        assert time.time() - t0 < 30
        self.restart()

    def case_hold(self):
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen')
        self.off_boundary()
        self.settled(0)
        n1 = self.restart(engine=self.script('fails.py', FAILS % sys.executable))
        self.mine(6)
        dump = n1.z_exportwallet('hold%d' % self.phrases)
        stop, runs = threading.Event(), []

        def read():
            node = AuthServiceProxy(n1.url, timeout=120)
            while not stop.is_set():
                self.fails(-4, '', node.z_getbalance, a)
                runs.append(1)
        thread = threading.Thread(target=read)
        thread.start()
        try:
            for _ in range(8):
                runs.clear()
                wait_for(lambda: runs, 60)
                n1.z_importwallet(dump)
        finally:
            stop.set()
            thread.join()
        self.restart()
        self.settled(0)

    def case_changed(self):
        if not HOSTD:
            return
        n1 = self.fresh()
        self.mine(16)
        self.settled(0)
        a = n1.z_getnewaddress('yugen')
        self.pay(a, 3)
        self.mine(20)
        self.settled(3)
        other = '-yugenhosts=' + ','.join('127.0.0.1:%d' % p for p in reversed(HOST_PORTS))
        n1 = self.restart([other])
        b = n1.z_getnewaddress('yugen')
        assert a != b
        self.pay(b, 2)
        self.mine(20)
        self.settled(5)
        n1 = self.restart()
        b = self.balance()
        assert b['yugen_status'] == 'scanning' and b['yugen_last_sync'] is None, b
        self.settled(5)

    def total(self):
        b = self.balance()
        return Decimal(b['yugen']) + Decimal(b['yugen_pending'])

    def send(self, a, amount):
        n1 = self.nodes[1]
        txid = self.op(n1, n1.z_sendmany(a, [{'address': n1.getnewaddress(), 'amount': Decimal(amount)}], 1))['txid']
        n1.generate(1)
        sync_blocks(self.nodes)
        assert_equal(n1.getrawmempool(), [])
        return txid

    def anchored(self):
        """Mines until every note is spendable, and returns the balance."""
        self.mine(20)
        wait_for(lambda: self.balance()['yugen_status'] == FINAL and Decimal(self.balance()['yugen_pending']) == 0)
        return self.total()

    def case_many(self):
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen')
        for _ in range(24):
            self.pay(a, 1)
        self.mine(20)
        self.settled(24)
        for _ in range(24):
            self.send(a, '0.5')
        want = self.anchored()
        assert Decimal('11.9') < want < 12, want
        for more in range(2):
            n1 = self.restart(wipe='wallet')
            assert self.total() in (0, want) or self.balance()['yugen_status'] == 'scanning'
            self.settled(want)
            a = n1.z_getnewaddress('yugen')
            assert_equal(n1.z_getbalance(a), want)
            tags = sum(self.state()['otag_counters'].values())
            print('   restored: %s, outgoing tags used %d' % (want, tags))
            assert_equal(tags, 48 + 2 * more)
            self.send(a, '0.1')
            left = self.anchored()
            assert want - Decimal('0.11') < left < want - Decimal('0.1'), left
            want = left

        print('   4,000 outgoing tags of payments that were never mined')
        stop_node(self.nodes[1], 1)
        st = self.state()
        last = max(st['otag_counters'], key=int)
        st['otag_counters'][last] += 4000
        with open(self.netdir('yugenwallet', 'wallet.json'), 'w') as f:
            json.dump(st, f)
        self.start1()
        self.settled(want)
        self.send(a, '0.1')
        want = self.anchored()
        self.restart(wipe='wallet')
        self.settled(want)

    def case_period(self):
        n0 = self.nodes[0]
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen')
        for _ in range(12):
            self.pay(a, 1)
        last = (n0.getblockcount() // PERIOD + 1) * PERIOD - 1
        self.mine_to(last)
        self.settled(12)
        self.settled_or_scanned(last)
        stop_node(n1, 1)
        old = self.netdir('..', 'oldstate')
        shutil.copytree(self.netdir('yugenwallet'), old)
        n1 = self.start1()
        for _ in range(4):
            for _ in range(3):
                self.op(n1, n1.z_sendmany(a, [{'address': n1.getnewaddress(), 'amount': Decimal('0.5')}], 1))
            n1.generate(1)
            sync_blocks(self.nodes)
        while n1.getrawmempool() and n0.getblockcount() < last + 50:   # a block may leave one out
            n1.generate(1)
            sync_blocks(self.nodes)
        assert_equal(n1.getrawmempool(), [])
        assert_equal(self.state()['otag_counters'], {str(last // PERIOD): 24})
        want = self.anchored()
        assert Decimal('5.9') < want < 6, want
        stop_node(n1, 1)
        shutil.rmtree(self.netdir('yugenwallet'))
        shutil.copytree(old, self.netdir('yugenwallet'))
        assert_equal((self.state()['scanned'], self.state()['otag_counters']), (last, {}))
        self.start1()
        self.settled(want)

    def case_behind(self):
        n0 = self.nodes[0]
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen', {'onetime': True})
        self.pay(a, 1)
        self.mine(20)
        self.settled(1)
        stop_node(n1, 1)
        self.nodes[1] = n1 = self.start(1)   # not connected to node 0
        self.settled(1)
        top = n1.getblockcount()
        mine, self.mine = self.mine, lambda n: n0.generate(n)
        self.pay(a, 2)
        self.mine(20)
        self.mine = mine
        assert_equal((n1.getblockcount(), n1.z_getbalance(a)), (top, 1))
        peer = NodeConnCB()
        peer.create_callback_map()
        conn = NodeConn('127.0.0.1', p2p_port(1), n1, peer, protocol_version=n0.getnetworkinfo()['protocolversion'])
        NetworkThread().start()
        wait_for(lambda: peer.verack_received, 30)
        best = n0.getblockcount()
        conn.send_message(Headers([bytes.fromhex(n0.getblockheader(n0.getblockhash(h), False)) for h in range(top + 1, best + 1)]))
        wait_for(lambda: n1.getblockchaininfo()['headers'] == best, 30)
        b = self.balance()
        assert_equal((b['yugen_status'], b['yugen_sync_incomplete']), ('scanning', 'the node is at block %d of %d' % (top, best)))
        self.fails(-4, 'not known yet', n1.z_getbalance, a)
        conn.disconnect_node()
        connect_nodes_bi(self.nodes, 0, 1)
        self.mine(1)
        self.settled(3)

    def case_numbers(self):
        n1 = self.fresh()
        while self.nodes[0].getblockcount() % DAY > DAY - 100:
            self.mine(20)
        a = [n1.z_getnewaddress('yugen', {'onetime': True}) for _ in range(46)]
        for i, v in ((15, 1), (33, 2), (45, 4)):
            self.pay(a[i], v)
        self.mine(20)
        self.settled(7)
        self.restart(wipe='wallet')
        self.settled(7)

    def edits(self, text=None):
        """What EDITS does from now on."""
        path = os.path.join(self.options.tmpdir, 'change')
        if text is None:
            if os.path.exists(path):
                os.remove(path)
        else:
            self.script('change.new', text)
            os.rename(os.path.join(self.options.tmpdir, 'change.new'), path)
        return path

    def rows(self, a, txid, height, want):
        n1 = self.nodes[1]
        assert self.zbalance(a) in (None, want)
        assert Decimal(self.balance()['yugen']) in (0, want)
        got = [(x['txid'], x['blockheight']) for x in n1.z_listunspent(0) if x.get('pool') == 'yugen']
        assert_equal(got, [(txid, height)])
        assert_equal([x['blockheight'] for x in n1.listtransactions('*', 1000) if x['txid'] == txid], [height])

    def case_stated(self):
        n0 = self.nodes[0]
        n1 = self.fresh(engine=self.script('edits.py', EDITS % (sys.executable, self.edits(), WALLET)))
        a = n1.z_getnewaddress('yugen', {'onetime': True})
        txid = self.pay(a, 6)
        height = next(h for h in range(n0.getblockcount(), 0, -1) if txid in n0.getblock(str(h))['tx'])
        self.mine(20)
        self.settled(6)
        for h, t in ((4294967295, 'x'), (2147483648, ''), (0, txid), (5, '11' * 32)):
            self.edits("for n in st['notes']: n.update(height=%d, txid=%r)" % (h, t))
            self.mine(1)
            self.settled_or_scanned(n0.getblockcount())
            for _ in range(5):
                self.rows(a, txid, height, 6)
                time.sleep(0.3)
        self.edits("for n in st['notes']: n.update(memo='ff' * 512)")   # the payer's bytes, not text
        self.mine(1)
        self.settled_or_scanned(n0.getblockcount())
        assert_equal([(x['memo'], x.get('memoStr')) for x in n1.z_listunspent(0) if x['txid'] == txid], [('ff' * 512, None)])
        self.settled(6)

        print('   payments: the answer lost; lost with the state; an answer that cannot be read')
        left = Decimal(6)
        for change in ("out, code = b'', 1", "st, out, code = before, b'', 1", "out = b'{'"):
            self.edits("if method == 'withdraw':\n    for n in st['notes']: n['height'] = 4294967295\n    " + change)
            to = n1.getnewaddress()
            sent = self.op(n1, n1.z_sendmany(a, [{'address': to, 'amount': 1}], 1))['txid']
            assert sent in n1.getrawmempool()
            assert_equal(self.total(), 0)   # the note is held until the payment is mined
            n1.generate(1)
            sync_blocks(self.nodes)
            assert_equal(n1.getreceivedbyaddress(to), 1)
            left -= 1 + Decimal('0.00255600')
            assert_equal(self.anchored(), left)
        self.edits()

    def case_unreadable(self):
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen', {'onetime': True})
        self.pay(a, 6)
        self.mine(20)
        self.settled(6)
        path = self.netdir('yugenwallet', 'wallet.json')
        for change in (lambda st: st.update(next_change='7'), lambda st: st.update(next_change=-1), lambda st: st.update(next_change=1 << 32),
                       lambda st: st.pop('leaves'), lambda st: st['requests'].append([1]), lambda st: st['otag_counters'].update({'0': -1}),
                       lambda st: st['notes'][0].pop('applied'), lambda st: st['notes'][0].update(v=1.5), lambda st: st.update(host_synced='1'),
                       None):
            stop_node(self.nodes[1], 1)
            with open(path) as f:
                good = f.read()
            st = json.loads(good)
            if change:
                change(st)
                bad = json.dumps(st)
            else:
                bad = json.dumps(st)[:-1] + ', "leaves": []}'   # twice
            with open(path, 'w') as f:
                f.write(bad)
            n1 = self.start1()
            for _ in range(8):
                b = self.balance()
                assert_equal((b['yugen_status'], b['yugen']), ('no_account', '0.00'))
                time.sleep(0.5)
            assert 'cannot be read' in b['yugen_sync_incomplete'], b
            self.fails(-4, 'cannot be read', n1.z_getnewaddress, 'yugen')
            with open(path) as f:
                assert_equal(f.read(), bad)
            stop_node(n1, 1)
            with open(path, 'w') as f:
                f.write(good)
            self.start1()
            self.settled(6)

    def onetime(self):
        a = self.nodes[1].z_getnewaddress('yugen', {'onetime': True})
        return a, self.state()['requests'][-1]

    def case_restores(self):
        n0 = self.nodes[0]
        self.fresh()
        while n0.getblockcount() % DAY > DAY - 400:
            self.mine(50)
        late = []
        given = []
        want = 0
        for _ in range(2):   # before each restore: one paid, one paid after it, one not paid
            now, (day, number) = self.onetime()
            given.append(number)
            self.pay(now, 4)
            want += 4
            self.mine(20)
            self.settled(want)
            late.append(self.onetime()[0])
            self.onetime()
            self.restart(wipe='wallet')
            self.settled(want)
            self.pay(late.pop(), 2)
            want += 2
            self.mine(20)
            self.settled(want)
        a, (_, number) = self.onetime()
        print('   numbers', given + [number])
        assert given[1] >= 20 and number > given[1] + 20, (given, number)
        for _ in range(2):
            self.restart(wipe='wallet')
            self.settled(want)
        old, (day, number) = self.onetime()
        self.mine_to(self.nodes[0].getblockcount() + 5 * DAY)
        self.settled(want)
        self.restart(wipe='wallet')
        self.settled(want)
        self.pay(old, 8)   # given out before the restore, 5 days ago
        self.pay(a, 16)
        want += 24
        self.mine(20)
        self.settled(want)
        self.restart(wipe='wallet')
        self.settled(want)

        print('   256 numbers beyond the highest paid one')
        while n0.getblockcount() % DAY > DAY - 200:
            self.mine(50)
        for _ in range(2):
            a, (day, number) = self.onetime()
            self.pay(a, 32)
            want += 32
            self.mine(20)
            self.settled(want)
            stop_node(self.nodes[1], 1)
            st = self.state()
            st['requests'] += [[day, c] for c in range(number + 1, number + 256)]
            with open(self.netdir('yugenwallet', 'wallet.json'), 'w') as f:
                json.dump(st, f)
            self.start1()
            self.settled(want)
            last, got = self.onetime()
            assert_equal(got, [day, number + 256])
            for _ in range(2):
                self.fails(-4, 'not paid yet', self.onetime)
                assert_equal(self.state()['requests'][-1], [day, number + 256])
            self.pay(last, 64)
            self.fails(-4, 'not paid yet', self.onetime)
            want += 64
            self.mine(20)
            self.settled(want)
            assert_equal(self.onetime()[1], [day, number + 257])
        self.restart(wipe='wallet')
        self.settled(want)

    def read_on(self):
        """A session with the hosts reads at most 1,536 blocks, and there is one per 16 blocks: more blocks until it is done."""
        read = lambda: self.state()['host_synced']
        while HOSTD and read() != self.nodes[0].getblockcount() // 16 * 16:
            last = read()
            self.mine(16)
            wait_for(lambda: read() != last, 120)

    def case_copies(self):
        """One phrase in two wallets, used in turn: B is a finished restore of A."""
        n0 = self.nodes[0]
        self.fresh()

        def swap(put, take):
            stop_node(self.nodes[1], 1)
            for d in filter(None, (put, take)):
                os.makedirs(self.netdir('..', d), exist_ok=True)
            for f in ('yugenwallet', 'wallet.dat'):
                shutil.move(self.netdir(f), self.netdir('..', put, f))
            self.wipe()
            if take:
                for f in ('yugenwallet', 'wallet.dat'):
                    shutil.move(self.netdir('..', take, f), self.netdir(f))
                self.start1()
        swap('A', None)
        self.start1()
        self.restart(wipe='wallet')
        self.settled(0)
        swap('B', 'A')
        want = 0
        for days in (2, 9):
            self.mine_to((n0.getblockcount() // DAY + days) * DAY + 20)
            self.settled(want)
            a, (day, number) = self.onetime()
            self.pay(a, days)
            want += days
            self.mine(20)
            self.settled(want)
            swap('A', 'B')
            self.read_on()
            self.settled(want)
            b, (day2, number2) = self.onetime()
            assert b != a and (day2, number2) == (day, number + 21), (day, number, day2, number2)
            swap('B', 'A')
            self.read_on()
            self.settled(want)

    def case_sendscan(self):
        n0 = self.nodes[0]
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen')
        self.pay(a, 5)
        while n0.getblockcount() < 1000:
            self.mine(100)
        self.mine(20)
        self.settled(5)
        n1 = self.restart(['-yugenscanchunk=50'], self.slow, 'wallet')
        assert_equal(n1.z_getnewaddress('yugen'), a)
        opid = n1.z_sendmany(a, [{'address': n0.getnewaddress(), 'amount': 1}], 1)
        wait_for(lambda: n1.z_getoperationstatus([opid])[0]['status'] in ('success', 'failed'), 120)
        st = n1.z_getoperationstatus([opid])[0]
        assert st['status'] == 'failed' and 'scanned to block' in st['error']['message'], st
        assert_equal(n1.getrawmempool(), [])
        self.restart()
        self.settled(5)

    def case_hostwords(self):
        if not HOSTD:
            return
        n0 = self.nodes[0]
        words, asked = {}, []

        class Proxy(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers['Content-Length']))
                try:
                    with urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:%d' % HOST_PORTS[0], data=body), timeout=60) as r:
                        code, answer = r.status, r.read()
                except urllib.error.HTTPError as e:
                    code, answer = e.code, e.read()
                if json.loads(body)['method'] == 'yh_getpackages':
                    v = json.loads(answer)
                    for item in v.get('result') or []:
                        asked.append(1)
                        for k, w in words.items():
                            if w == 'missing':
                                item.pop(k, None)
                            else:
                                item[k] = w
                    if words.get('twice') and v.get('result'):
                        v['result'] += v['result']
                    answer = json.dumps(v).encode()
                self.send_response(code)
                self.send_header('Content-Length', str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *a):
                pass
        port = HOST_PORTS[0] + 5
        server = http.server.ThreadingHTTPServer(('127.0.0.1', port), Proxy)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        pair = ['-yugenhosts=127.0.0.1:%d,127.0.0.1:%d' % (port, HOST_PORTS[1])]
        try:
            n1 = self.fresh(pair)
            a = n1.z_getnewaddress('yugen')
            want = 0
            # The height and the transaction of a note are those of its place in the tree (doc/yugen-node.md N-A6, "What
            # ycashd adds to the state file"): the engine reads neither word of the host.
            for w in ({'height': 4294967295}, {'height': -1, 'txid': 7}, {'height': '5', 'txid': 'missing'}, {'height': 1.5, 'txid': 'x' * 7000},
                      {'height': 'missing', 'twice': True}, {'height': 18446744073709551615, 'txid': None}, {'txid': '00' * 32}):
                words.clear()
                words.update(w)
                txid = self.pay(a, 2)
                height = next(h for h in range(n0.getblockcount(), 0, -1) if txid in n0.getblock(str(h))['tx'])
                self.mine(20)
                want += 2
                self.settled(want)
                assert_equal([x['blockheight'] for x in n1.z_listunspent(0) if x['txid'] == txid], [height])
            assert asked

            print('   an item over the size limit')
            # The engine reads at most 32,768 bytes of one item of a package list: no session ends, nothing is credited
            # and no balance is final while the host gives such an item; the next session after that finds the payment.
            words.clear()
            words['txid'] = 'x' * 70000
            txid = self.pay(a, 2)
            self.mine(20)
            wait_for(lambda: 'too large' in (self.balance()['yugen_sync_incomplete'] or ''), 300)
            b = self.balance()
            assert b['yugen_status'] == 'scanning' and Decimal(b['yugen']) + Decimal(b['yugen_pending']) == want, b
            assert self.zbalance(a) in (None, want)
            words.clear()
            want += 2
            self.settled(want)
            assert_equal([x['txid'] for x in n1.z_listunspent(0)].count(txid), 1)
            words['height'] = 4294967295
            left = want - 1 - Decimal('0.00255600')
            self.send(a, 1)
            assert_equal(self.anchored(), left)

            print('   a queued payment')
            self.script('edits.py', EDITS % (sys.executable, self.edits(), WALLET))
            other = n0.z_getnewaddress('yugen')
            # the state of a payment handed over: 'submitted', and 'sent' with an earlier engine
            for change in ("SENT = ('sent', 'submitted')\nfor p in st['pending_sends']:\n    if p['state'] in SENT: p.update(state='failed', txid=None, error='no space left')",
                           "SENT = ('sent', 'submitted')\nif any(p['state'] in SENT for p in st['pending_sends']):\n    st, out, code = before, b'', 1"):
                self.edits()
                stop_node(n1, 1)
                st = self.state()
                st['resolved'] = {}   # so that the payment waits for a session again
                with open(self.netdir('yugenwallet', 'wallet.json'), 'w') as f:
                    json.dump(st, f)
                n1 = self.start1(pair, engine=os.path.join(self.options.tmpdir, 'edits.py'))
                self.anchored()
                self.edits(change)
                opid = n1.z_sendmany(a, [{'address': other, 'amount': 1}], 1)

                def over():
                    n1.generate(1)
                    sync_blocks(self.nodes)
                    time.sleep(1)
                    return n1.z_getoperationstatus([opid])[0]['status'] in ('success', 'failed')
                wait_for(over, 200)
                st = n1.z_getoperationstatus([opid])[0]
                assert st['status'] == 'failed' and 'not known whether the queued payment was sent' in st['error']['message'], st
                assert 'pay again only if' in st['error']['message'], st
                self.edits()
                left -= 1 + Decimal('0.00255600')
                for _ in range(2):   # sent, and not sent again
                    n1.generate(20)
                    sync_blocks(self.nodes)
                    assert_equal(self.anchored(), left)
                assert 'waiting' not in [p['state'] for p in self.state()['pending_sends']]
        finally:
            self.edits()
            server.shutdown()
            self.restart()

    def case_hostspent(self):
        if not HOSTD:
            return
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen')
        self.pay(a, 3)
        self.pay(a, 2)
        self.mine(20)
        self.settled(5)
        self.send(a, 1)
        want = self.anchored()
        assert Decimal('3.9') < want < 4, want
        n1 = self.restart(wipe='wallet')
        self.settled(want)
        a = n1.z_getnewaddress('yugen')
        assert_equal(n1.z_getbalance(a), want)
        self.send(a, '3.5')   # needs both notes left
        left = self.anchored()
        assert want - Decimal('3.51') < left < want - Decimal('3.5'), left

    def case_hostreorg(self):
        if not HOSTD:
            return
        n0 = self.nodes[0]
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen')
        t = n0.getnewaddress()
        n0.sendtoaddress(t, 5)
        self.mine(40)
        while n0.getblockcount() % 16 != 2:
            self.mine(1)
        self.settled(0)
        # built before the reorganisation (the hosts resolve no address below their last boundary), with node 0 alone; its
        # anchor is 18 blocks down. Forgotten, so that only the new branch holds it.
        built = n0.getblockcount()
        stop_node(n1, 1)
        txid = self.op(n0, n0.z_sendmany(t, [{'address': a, 'amount': 4}], 1))['txid']
        raw = n0.getrawtransaction(txid)
        assert_equal(n0.getblockcount(), built)
        stop_node(n0, 0)
        self.nodes[0] = n0 = self.start(0, ['-zapwallettxes=1'])
        wait_for(lambda: n0.getblockcount() == built)
        n1 = self.start1()
        self.mine(16)
        self.settled(0)
        self.other_branch(built - 14, [], built + 16, [raw])
        self.join()
        # no new boundary since: the hosts are read again because of the reorganisation, not because of a later block
        assert_equal(n1.getblockcount() // 16, (built + 16) // 16)
        t0 = time.time()
        while self.balance()['yugen_status'] != 'complete':
            assert time.time() - t0 < 120, self.balance()
            time.sleep(0.2)
        self.right(a, 4)

    def built_alone(self, t, a, amount):
        """A payment of `amount` from `t` to `a` that node 0 built, with node 1 stopped, and forgot: no branch holds it yet."""
        n0 = self.nodes[0]
        height = n0.getblockcount()
        stop_node(self.nodes[1], 1)
        raw = n0.getrawtransaction(self.op(n0, n0.z_sendmany(t, [{'address': a, 'amount': amount}], 1))['txid'])
        assert_equal(n0.getblockcount(), height)
        stop_node(n0, 0)
        self.nodes[0] = n0 = self.start(0, ['-zapwallettxes=1'])
        wait_for(lambda: n0.getblockcount() == height)
        return raw

    def case_hostheld(self):
        if not HOSTD:
            return
        hold = os.path.join(self.options.tmpdir, 'hold')
        busy = self.script('busy.py', BUSY % (sys.executable, hold, WALLET, WALLET))
        n0 = self.nodes[0]
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen')
        t = n0.getnewaddress()
        n0.sendtoaddress(t, 5)
        self.mine(40)
        while n0.getblockcount() % 16 != 2:
            self.mine(1)
        self.settled(0)
        built = n0.getblockcount()
        raw = self.built_alone(t, a, 4)
        # the first engine run after a start is the background thread's session with the hosts: held, nothing to scan
        self.script('hold', '')
        n1 = self.start1(engine=busy)
        wait_for(lambda: os.path.getsize(hold) > 0, 120)
        assert_equal((self.state()['scanned'], self.state()['host_synced']), (built, built - 2))
        self.other_branch(built - 14, [], built, [raw])
        self.join()
        assert_equal(n1.getblockcount() // 16, built // 16)   # no new boundary: no session falls due by itself
        stop = threading.Event()

        def read():   # waits for the engine: its run sees the reorganisation before the background thread looks
            node = AuthServiceProxy(n1.url, timeout=120)
            while not stop.is_set():
                node.z_gettotalbalance()
        thread = threading.Thread(target=read)
        thread.start()
        try:
            time.sleep(2)
            assert os.path.getsize(hold) > 0
            os.remove(hold)
            t0 = time.time()
            while self.balance()['yugen_status'] != 'complete':
                assert time.time() - t0 < 120, self.balance()
                time.sleep(0.2)
        finally:
            stop.set()
            thread.join()
        assert_equal(n1.getblockcount() // 16, built // 16)
        self.right(a, 4)
        self.restart()

    def case_searched(self):
        hold = os.path.join(self.options.tmpdir, 'hold')
        held = self.script('heldscan.py', HELD_SCAN % (sys.executable, hold, WALLET, WALLET))
        n0 = self.nodes[0]
        n1 = self.fresh()
        while n0.getblockcount() % DAY > DAY - 300:
            self.mine(20)
        a = [n1.z_getnewaddress('yugen', {'onetime': True}) for _ in range(30)]
        t = n0.getnewaddress()
        n0.sendtoaddress(t, 5)
        self.mine(20)
        self.off_boundary()
        self.settled(0)
        raw = self.built_alone(t, a[25], 4)
        self.wipe()   # the phrase restored: the numbers given out are not known
        n1 = self.start1(['-mnemonicfile=' + self.phrase_file], engine=held)
        self.settled(0)
        assert_equal([x for x in self.state().get('requests') or [] if x[1] == 25], [])
        t0 = n0.getblockcount()
        self.script('hold', '')
        self.mine(4)   # more than a balance call leaves unscanned
        # the balance call's scan is held and given up after 10 s; the background thread's follows, with 300 s
        self.balance()
        with open(hold, 'w'):
            pass
        wait_for(lambda: os.path.getsize(hold) > 0, 120)   # blocks t0 + 1 to t0 + 4 searched, the engine held
        assert_equal(self.state()['scanned'], t0)
        self.other_branch(t0 + 1, [], t0 + 4, [raw])   # the payment is in the first new block
        self.join()
        assert os.path.getsize(hold) > 0
        os.remove(hold)
        t1 = time.time()
        while time.time() - t1 < 10:
            b = self.balance()
            assert b['yugen_status'] != FINAL or Decimal(b['yugen']) + Decimal(b['yugen_pending']) == 4, b
        self.mine(20)
        self.settled(4)
        self.restart()

    def case_older(self):
        older = os.environ.get('OLDER')
        if not older:
            return
        n0 = self.nodes[0]
        n1 = self.fresh()
        a = n1.z_getnewaddress('yugen', {'onetime': True})
        self.pay(a, 2)
        self.mine(20)
        self.settled(2)
        this = os.environ['ZCASHD']
        for dropped in (False, True):
            os.environ['ZCASHD'] = os.path.join(older, 'ycashd')
            n1 = self.restart(engine=os.path.join(older, 'yewd-yugen'))
            print('   ' + n1.getnetworkinfo()['subversion'])
            self.pay(n1.z_getnewaddress('yugen', {'onetime': True}), 3)
            paid = n0.getblockcount()
            self.mine(20)
            want = Decimal(5)
            wait_for(lambda: Decimal(n1.z_gettotalbalance()['yugen']) == want)
            os.environ['ZCASHD'] = this
            if dropped:
                want -= 3
                self.other_branch(paid, [(self.other, 1)], n0.getblockcount())
                n0 = self.nodes[0]
                self.join()
                n1.z_gettotalbalance()
            else:
                self.send(a, 3 - Decimal('0.00255600'))
                self.mine(20)
                want -= 3
            self.restart()
            t0 = time.time()
            while time.time() - t0 < 5:
                b = self.balance()
                assert b['yugen_status'] not in ('complete', 'incomplete') or self.total() == want, b
                assert self.zbalance(a) in (None, want)
            self.settled(want)

    def case_requests(self):
        n0 = self.nodes[0]
        n1 = self.fresh()
        for _ in range(45):
            a = n1.z_getnewaddress('yugen', {'onetime': True})
        issued = [tuple(x) for x in self.state()['requests']][-45:]
        self.pay(a, 7)
        self.mine(20)
        self.settled(7)
        self.mine_to((issued[-1][0] + 9) * DAY + 20)
        self.settled(7)
        for _ in range(2):
            self.restart(['-rescan', '-yugenscanchunk=500'])
            most = 0
            while self.balance()['yugen_status'] not in ('complete', 'incomplete'):
                most = max(most, len(self.state()['requests']))
            self.settled(7)
            have = {tuple(x) for x in self.state()['requests']}
            assert set(issued) <= have
            print('   listed: at most %d, after the scan %d' % (most, len(have)))
            assert most <= 45 + 40, most
        self.mine_to(n0.getblockcount() + 2 * DAY)
        self.settled(7)
        for _ in range(2):
            self.restart(['-rescan'])
            self.settled(7)
        assert set(issued) <= {tuple(x) for x in self.state()['requests']}
        print('   restored: a paid one stays listed after its 7 days, an unpaid one does not')
        a = n1.z_getnewaddress('yugen', {'onetime': True})
        day, number = self.state()['requests'][-1]
        assert_equal(number, 20)   # the rescans listed 0 to 19 of this day
        self.pay(a, 2)
        self.mine(DAY)
        self.settled(9)
        self.restart(wipe='wallet')
        self.settled(9)
        unpaid = {tuple(x) for x in self.state()['requests']} - {(day, number), issued[-1]}
        assert unpaid
        self.mine_to(n0.getblockcount() + 9 * DAY)
        self.settled(9)
        self.mine(20)
        self.settled(9)
        have = {tuple(x) for x in self.state()['requests']}
        assert (day, number) in have and not unpaid & have, (day, number, unpaid & have)


if __name__ == '__main__':
    YugenWalletStatesTest().main()
