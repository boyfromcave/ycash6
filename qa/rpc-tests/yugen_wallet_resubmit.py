#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The Yugen account's engine submits a transfer again when the node no longer knows it (doc/yugen-node.md,
"Payments from the account"). Node 0 withdraws (transfer W, left in its mempool) and queues a payment
to account B's short address; a restart then empties its mempool.

1. A payment that fails in the run whose scan submitted W again is answered with its own error, never
   as sent with W's txid.
2. A scan that submits W again while the payment is queued leaves it queued: it is sent at the next
   scheduled sync, and B receives it.
3. With the state of a run that stopped between the record of the payment's transfer and the record of
   the payment, the payment follows that transfer and is not sent a second time.

The engine runs through a wrapper that names each run in which a transfer was submitted again, and,
while a file exists, fails every run but a payment's (so the test chooses the run that submits W again).
Env: as yugen_wallet.py. Proves 4 leaf transfers.
"""

import json
import os
import stat
import sys
import time
from decimal import Decimal

from test_framework.util import assert_equal, connect_nodes_bi, start_node, stop_node, sync_blocks
from test_framework.yugen_util import known_balance
import yugen_wallet
from yugen_wallet import WALLET, YugenWalletTest, zat

# hosts of its own: it can run beside yugen_wallet.py
yugen_wallet.HOST_PORTS = [int(os.environ.get('HOST_PORT', 33430)) + i for i in (0, 1)]
yugen_wallet.ARGS = [x for x in yugen_wallet.ARGS if not x.startswith('-yugenhosts=')] + [
    '-yugenhosts=' + ','.join('127.0.0.1:%d' % p for p in yugen_wallet.HOST_PORTS)]

# The real engine. A run during which a transfer's "resubmitted" count rose is written to `log` by its method.
ENGINE = '''#!%s
import json, os, subprocess, sys
hold, log, engine = %r, %r, %r
state = os.path.join(next(a for a in sys.argv if a.startswith('-datadir=')).split('=', 1)[1], 'wallet.json')
method = next(a for a in sys.argv[1:] if not a.startswith('-'))
if method not in ('send', 'withdraw') and os.path.exists(hold):
    sys.exit(1)
def resubmitted():
    try:
        with open(state) as f:
            return sum(s.get('resubmitted', 0) for s in json.load(f).get('submitted', []))
    except (OSError, ValueError):
        return 0
before = resubmitted()
r = subprocess.run([engine] + sys.argv[1:], stdout=subprocess.PIPE, pass_fds=(3,))
if resubmitted() > before:
    with open(log, 'a') as f:
        f.write(method + '\\n')
sys.stdout.buffer.write(r.stdout)
sys.stdout.flush()
sys.exit(r.returncode)
'''


class YugenWalletResubmitTest(YugenWalletTest):
    def path(self, *p):
        return os.path.join(self.options.tmpdir, *p)

    def state(self):
        with open(self.path('node0', 'regtest', 'yugenwallet', 'wallet.json')) as f:
            return json.load(f)

    def resubmit_runs(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return f.read().split()

    def restart0(self):
        """Node 0 again, alone, its mempool empty; its account's engine is the wrapper."""
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, yugen_wallet.ARGS + ['-yugenwallet=' + self.engine])
        assert_equal(self.nodes[0].getrawmempool(), [])
        return self.nodes[0]

    def body(self, n0, n1):
        self.hold, self.log, self.engine = self.path('hold'), self.path('resubmitted.log'), self.path('engine.py')
        with open(self.engine, 'w') as f:
            f.write(ENGINE % (sys.executable, self.hold, self.log, WALLET))
        os.chmod(self.engine, stat.S_IRWXU)

        self.mine(140)
        a = n0.z_getnewaddress('yugen')
        b = n1.z_getnewaddress('yugen')
        b_once = n1.z_getnewaddress('yugen', {'onetime': True})
        # two notes: W spends one, the queued payment needs the other
        for v in (5, 3):
            t = n0.getnewaddress()
            n0.sendtoaddress(t, 10)
            self.mine(1)
            self.wait_op(n0, n0.z_sendmany(t, [{'address': n0.z_getnewaddress('yugen', {'onetime': True}), 'amount': v}], 1))
            self.mine(1)
        self.anchored(n0, a, zat(8))
        while n0.getblockcount() % 16 != 2:    # no scheduled sync in the next blocks
            self.mine(1)
        self.anchored(n0, a, zat(8))
        assert n0.getblockcount() % 16 < 8

        t1 = n1.getnewaddress()
        w = self.wait_op(n0, n0.z_sendmany(a, [{'address': t1, 'amount': Decimal('0.5')}]))['txid']
        assert w in n0.getrawmempool()
        n0.z_sendmany(a, [{'address': b, 'amount': 1}])

        def queued():
            return [p for p in self.state().get('pending_sends', []) if p['state'] == 'waiting']
        self.wait_for('the payment is queued', queued, timeout=120)
        assert_equal(self.resubmit_runs(), [])
        print('W %s in the mempool, a payment to B queued' % w)

        # 1. a payment's run submits W again and fails before its own transfer
        open(self.hold, 'w').close()
        n0 = self.restart0()
        op = n0.z_sendmany(a, [{'address': b_once, 'amount': 100}])

        def ended():
            st = n0.z_getoperationstatus([op])[0]
            return st if st['status'] in ('failed', 'success') else None
        st = self.wait_for('the payment that cannot be made', ended, timeout=600)
        assert_equal(self.resubmit_runs(), ['send'])
        assert w in n0.getrawmempool()
        assert_equal(st['status'], 'failed')
        assert w not in json.dumps(st, default=str), st
        assert_equal(len(queued()), 1)
        print('1 a failed payment after W was submitted again: %s' % st['error']['message'])

        # 2. a scan submits W again while the payment is queued
        n0 = self.restart0()
        os.remove(self.hold)
        n0.generate(1)
        self.wait_for('a scan submits W again', lambda: len(self.resubmit_runs()) == 2, timeout=600)
        assert self.resubmit_runs()[1] not in ('send', 'withdraw'), self.resubmit_runs()
        assert w in n0.getrawmempool()
        time.sleep(3)                           # the node's work after the run
        assert_equal(len(queued()), 1)
        with open(self.path('node0', 'regtest', 'debug.log')) as f:
            assert 'the state does not say that transfer' not in f.read()
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes, timeout=300)
        self.mine_to(self.next_boundary())

        def sent():
            ps = self.state()['pending_sends']
            assert all(p['state'] in ('waiting', 'submitted', 'mined') for p in ps), ps
            return [p['txid'] for p in ps if p['state'] in ('submitted', 'mined')]
        q = self.wait_for('the queued payment is sent', sent, timeout=900, mine_every=True)[0]
        assert q != w
        self.wait_for('B receives it', lambda: [r for r in n1.z_listreceivedbyaddress(b, 0) if r['txid'] == q],
                      timeout=600, mine_every=True)
        self.mine(1)
        assert_equal(zat(n1.getreceivedbyaddress(t1, 0)), zat('0.5'))
        self.anchored(n1, b, zat(1))
        assert zat(known_balance(n1, b)) == zat(1)
        print('2 the queued payment %s was sent after W was submitted again: ok' % q)

        # 3. the state of a run that stopped after the engine recorded the payment's transfer and before it recorded
        # the payment: the payment waits beside its transfer. It follows that transfer and is not sent a second time.
        stop_node(n0, 0)
        st = self.state()
        pid = next(p['id'] for p in st['pending_sends'] if p.get('txid') == q)
        assert_equal([t['txid'] for t in st['submitted'] if t.get('queued') == pid], [q])
        for p in st['pending_sends']:
            if p['id'] == pid:
                p.update(state='waiting', txid=None, expiry=None, tried_at=None)
        with open(self.path('node0', 'regtest', 'yugenwallet', 'wallet.json'), 'w') as f:
            json.dump(st, f)
        self.nodes[0] = n0 = start_node(0, self.options.tmpdir, yugen_wallet.ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes, timeout=300)

        def decided():
            return [p for p in self.state()['pending_sends'] if p['id'] == pid and p['state'] != 'waiting']
        self.mine_to(self.next_boundary())
        p = self.wait_for('the payment follows its transfer', decided, timeout=600, mine_every=True)[0]
        assert_equal((p['state'], p['txid']), ('mined', q))
        self.mine_to(self.next_boundary() + 16)     # the sessions that would have sent it again
        time.sleep(5)
        assert_equal([t['txid'] for t in self.state()['submitted'] if t.get('queued') == pid], [q])
        assert_equal(n0.getrawmempool(), [])
        assert_equal(len(n1.z_listreceivedbyaddress(b, 0)), 1)
        print('3 a payment waiting beside its recorded transfer follows it: ok')


if __name__ == '__main__':
    YugenWalletResubmitTest().main()
