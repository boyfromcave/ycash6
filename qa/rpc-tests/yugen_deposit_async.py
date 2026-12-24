#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
A bundled deposit does not hold ycashd's async operation queue (doc/yugen-bundler-first.md "Deposit tracking").

ycashd runs one async operation at a time (-rpcasyncthreads, default 1). A bundled deposit's z_sendmany operation
used to wait until the deposit was mined (up to -yugenbundlerwait blocks), so a second deposit, or any z_* call,
waited behind it. Now the operation ends once the bundler has the deposit (route "bundle", txid "pending") and a
background task follows it, persisted in <datadir>/yugen-deposits.json and read with yugen_depositstatus.

With a stub transfer builder (-yugenbuilder: build, check, submit, status; no proofs) and a stub account engine
(-yugenprover), on one node with the default single async worker:
1. two bundled deposits and an account transfer submitted back to back all finish with no block mined;
   the deposits answer route "bundle", txid "pending", state "submitted"; their coins stay locked;
   the engine is given the bundler list in its environment (YEWD_YUGEN_BUNDLERS);
2. the bundler's status "mined" with a txid shows in yugen_depositstatus;
3. a restart keeps the records and locks the coins again;
4. a capacity refusal ends the operation (state "capacity-wait"); the background task submits again and the
   deposit becomes "submitted";
no leaf in the mempool while the bundler holds them;
5. after -yugenbundlerwait blocks the leaf fallback is tried (logged) (the stub's proofs fail the node's verifier, so
   it is "failed") and the coins are unlocked;
7. the wallet locks while the builder proves: the operation ends with the unlock error, no deposit is recorded and no
   coin stays locked; it locks while the bundler is asked: the operation keeps the bundler's refusal.
Needs yugen-leafverify (the pool tree), as the other yugen_* scripts.
"""

import json
import os
import signal
import stat
import sys
import time
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    VAULT_BRANCH_ID, assert_equal, bitcoind_processes, nuparams, start_node, stop_node, wait_bitcoinds,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS
from test_framework.yugen_util import STUB_SCAN, wait_scanned, yugen_helper

YUGEN_BRANCH_ID = 0x59474E30
LEAFVERIFY = yugen_helper('YUGEN_LEAFVERIFY', 'yugen-leafverify')
WAIT = 4
DEST = 'yqstubdestination0001'

BUILDER = r'''#!%(py)s
import json, os, sys, time
mode, path = sys.argv[1], sys.argv[2]
d = os.environ['YUGEN_STUB_DIR']
inp = json.load(open(path))
ctl = json.load(open(os.path.join(d, 'control.json')))
open(os.path.join(d, 'calls.log'), 'a').write(json.dumps({'mode': mode, 't': time.time(), 'in': {k: v for k, v in inp.items() if k != 'tx'}}) + '\n')
def out(v):
    print(json.dumps(v)); sys.exit(0)
while mode in ctl.get('hold', []) and not os.path.exists(os.path.join(d, 'go')):
    time.sleep(0.05)
if mode in ('check', 'resolve'):
    to = inp.get('to', '')
    if not to.startswith('yq'):
        out({'error': 'not a Yugen payment request or static full address'})
    out({'to': to})
if mode == 'build':
    fee = 255600
    need = inp['amount'] + fee
    nf1, nf2 = os.urandom(32), os.urandom(32)
    t = bytes([0, 0, 0x50, 0]) + nf1 + nf2 + bytes(96 + 68) + (-need & (2**64 - 1)).to_bytes(8, 'little')
    out({'transfer': t.hex(), 'proof_a': '00' * 64, 'proof_b': '00' * 64, 'fee': fee,
         'expiry': inp['anchor_height'] + 96, 'nf1': nf1.hex(), 'transfer_hash': os.urandom(48).hex()})
if mode == 'submit':
    b = inp['bundlers'][0]
    s = ctl.get('submit', 'accept')
    if s == 'refuse':
        out({'error': 'refused'})
    if s == 'transport':
        out({'error': 'transport: every bundler failed'})
    if ctl.get('submit_sleep'):
        time.sleep(ctl['submit_sleep'])
    if s == 'lie':
        out({'accepted': True, 'bundler': b, 'nf1': 'ff' * 32})
    if s == 'capacity':
        out({'accepted': False, 'bundler': b, 'reason': 'capacity'})
    out({'accepted': True, 'bundler': b})
if mode == 'status':
    out(ctl.get('status', {}).get(inp['nf1'], {'status': 'pending'}))
out({'error': 'stub: unknown mode ' + mode})
'''

ENGINE = r'''#!%(py)s
import json, os, sys, time
%(scan)s
d = os.environ['YUGEN_STUB_DIR']
args = [a for a in sys.argv[1:] if not a.startswith('-')]
method = args[0]
open(os.path.join(d, 'engine.log'), 'a').write(json.dumps({'method': method, 't': time.time(),
    'bundlers': os.environ.get('YEWD_YUGEN_BUNDLERS'), 'argv': sys.argv[1:]}) + '\n')
scan()
if method == 'getaddress':
    print(json.dumps('yqstubaccount0001'))
elif method == 'send':
    time.sleep(1)
    print(json.dumps({'txid': '11' * 32, 'submit_route': 'bundler'}))
else:
    print(json.dumps({}))
'''


class YugenDepositAsyncTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_network(self, split=False):
        self.stub = os.path.join(self.options.tmpdir, 'stub')
        os.makedirs(self.stub, exist_ok=True)
        os.environ['YUGEN_STUB_DIR'] = self.stub
        self.control({})
        for name, body in (('builder', BUILDER), ('engine', ENGINE)):
            p = os.path.join(self.stub, name)
            with open(p, 'w') as f:
                f.write(body % {'py': sys.executable, 'scan': STUB_SCAN})
            os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        self.args = list(YCASH_UPGRADE_ARGS) + [
            '-regtestenablezip209', nuparams(VAULT_BRANCH_ID, 16), nuparams(YUGEN_BRANCH_ID, 32),
            '-yugenverifier=' + LEAFVERIFY, '-yugenbuilder=' + os.path.join(self.stub, 'builder'),
            '-yugenprover=' + os.path.join(self.stub, 'engine'), '-yugenbundler=http://127.0.0.1:1',
            '-yugenbundlerwait=%d' % WAIT, '-yugencheckrate=2', '-yugensyncdelay=0', '-experimentalfeatures', '-debug=yugen']
        self.nodes = [start_node(0, self.options.tmpdir, self.args)]
        self.is_network_split = False

    def control(self, c):
        with open(os.path.join(self.stub, 'control.json'), 'w') as f:
            json.dump(c, f)

    def restart(self):
        stop_node(self.nodes[0], 0)
        wait_bitcoinds()
        self.nodes[0] = start_node(0, self.options.tmpdir, self.args)

    def wait_ops(self, ops, timeout=120):
        node = self.nodes[0]
        t0 = time.time()
        while time.time() - t0 < timeout:
            st = node.z_getoperationstatus(ops)
            if len(st) == len(ops) and all(s['status'] in ('success', 'failed') for s in st):
                return {s['id']: s for s in st}
            time.sleep(0.5)
        raise AssertionError('operations still running: %s' % node.z_getoperationstatus(ops))

    def wait_state(self, nf1, state, timeout=90):
        node = self.nodes[0]
        t0 = time.time()
        while time.time() - t0 < timeout:
            ds = node.yugen_depositstatus(nf1)
            if ds['state'] == state:
                return ds
            time.sleep(0.5)
        raise AssertionError('deposit %s: %s, not %s' % (nf1, node.yugen_depositstatus(nf1), state))

    def wait_wallet(self, cond, timeout=60):
        t0 = time.time()
        while not cond():
            assert time.time() - t0 < timeout, 'wallet did not catch up'
            time.sleep(0.5)

    def locked(self):
        return sorted((c['txid'], c['vout']) for c in self.nodes[0].listlockunspent())

    def lock_during(self, mode, source, code, message):
        """The wallet locks while the operation waits for the builder's `mode`."""
        node = self.nodes[0]
        node.walletpassphrase('test', 600)
        records, coins = len(node.yugen_depositstatus()), self.locked()
        self.control({'hold': [mode], 'submit': 'refuse'})
        calls = os.path.join(self.stub, 'calls.log')
        before = open(calls).read().count('"mode": "%s"' % mode)
        op = node.z_sendmany(source, [{'address': DEST, 'amount': Decimal('1')}], 1)
        t0 = time.time()
        while open(calls).read().count('"mode": "%s"' % mode) == before:
            assert time.time() - t0 < 60, mode
            time.sleep(0.05)
        node.walletlock()
        open(os.path.join(self.stub, 'go'), 'w').close()
        error = self.wait_ops([op], 60)[op]['error']
        os.remove(os.path.join(self.stub, 'go'))
        assert_equal((error['code'], message in error['message']), (code, True), str(error))
        assert_equal(self.locked(), coins)
        return len(node.yugen_depositstatus()) - records

    def run_test(self):
        node = self.nodes[0]
        node.generate(140)
        self.wait_wallet(lambda: node.getbalance() > 50)   # the wallet learns of blocks asynchronously
        ta = [node.getnewaddress() for _ in range(6)]
        for a, amt in zip(ta, (3, 4, 5, 6, 7, 8)):
            node.sendtoaddress(a, amt)
        node.generate(1)
        self.wait_wallet(lambda: len(node.listunspent(1, 9999999, ta)) == 6)
        acct = node.z_getnewaddress('yugen')
        assert_equal(acct, 'yqstubaccount0001')
        wait_scanned(node)

        # 1. two deposits and a transfer, back to back, one async worker, no block in between
        h0 = node.getblockcount()
        t0 = time.time()
        ops = [node.z_sendmany(ta[0], [{'address': DEST, 'amount': Decimal('1.5')}], 1),
               node.z_sendmany(ta[1], [{'address': DEST, 'amount': Decimal('2.5')}], 1),
               node.z_sendmany(acct, [{'address': DEST, 'amount': Decimal('0.5')}])]
        st = self.wait_ops(ops, 60)
        print('three operations done in %.1f s' % (time.time() - t0))
        assert_equal(node.getblockcount(), h0)
        assert_equal(node.getrawmempool(), [])   # bundler first: no leaf reaches the mempool
        for op in ops:
            assert_equal(st[op]['status'], 'success', str(st[op]))
        deps = [st[op]['result'] for op in ops[:2]]
        for r in deps:
            assert_equal(r['route'], 'bundle')
            assert_equal(r['txid'], 'pending')
            assert_equal(r['state'], 'submitted')
            assert_equal(r['bundler'], 'http://127.0.0.1:1')
        assert_equal(st[ops[2]]['result']['txid'], '11' * 32)
        nfs = [r['nf1'] for r in deps]
        for nf, op in zip(nfs, ops):
            ds = node.yugen_depositstatus(nf)
            assert_equal(ds['state'], 'submitted')
            assert_equal(ds['operationid'], op)
            assert_equal(ds['accepted_height'], h0)
        assert_equal(len(node.yugen_depositstatus()), 2)
        locked = self.locked()
        assert_equal(len(locked), 2)
        sends = [json.loads(l) for l in open(os.path.join(self.stub, 'engine.log')) if '"send"' in l]
        assert_equal(len(sends), 1)
        assert_equal(sends[0]['bundlers'], 'http://127.0.0.1:1')
        assert '-yugenbundlerwait=%d' % WAIT in sends[0]['argv']

        # 1b. yugen_checktransfer has its own budget (-yugencheckrate=2): the third call within the minute is busy
        recs = json.load(open(os.path.join(self.options.tmpdir, 'node0', 'regtest', 'yugen-deposits.json')))
        dep = recs[0]['dep_tx']
        codes = []
        for _ in range(3):
            try:
                node.yugen_checktransfer({'tx': dep, 'route': 'deposit'})
                codes.append(0)
            except JSONRPCException as e:
                codes.append((e.error['code'], e.error['message']) if e.error['code'] == -25 else e.error['code'])
        assert_equal(codes[2], (-25, 'busy'))
        assert codes[0] != (-25, 'busy') and codes[1] != (-25, 'busy'), codes

        # 1c. "Admit first, verify behind": "cheap" and "proofs" have budgets of their own (the "all" bucket is empty
        # now) and run the same checks before the proofs, so the stub deposit's refusal (its anchor) is the same in
        # every mode; an unknown mode is a parameter error. (The pool's verdicts: gtest YugenVerifyPool.)
        def check(mode):
            try:
                return node.yugen_checktransfer({'tx': dep, 'route': 'deposit', 'checks': mode})
            except JSONRPCException as e:
                return (e.error['code'], e.error['message'])
        cheap = [check('cheap') for _ in range(3)]
        assert cheap[0][0] == -26 and cheap[0][1].startswith('anchor-window: '), cheap
        assert_equal(cheap, [cheap[0]] * 3)
        assert_equal(check('proofs'), cheap[0])
        assert_equal(check('bogus')[0], -8)

        # 2. the bundler's "mined" status names the bundle's txid
        btx = 'ab' * 32
        self.control({'status': {nfs[1]: {'status': 'mined', 'txid': btx}}})
        t0 = time.time()
        while node.yugen_depositstatus(nfs[1])['txid'] != btx:
            assert time.time() - t0 < 30, node.yugen_depositstatus(nfs[1])
            time.sleep(0.5)

        # 2b. a bundler that accepts under another nf1 did not take ours: retried, never "submitted"
        self.control({'submit': 'lie'})
        op = node.z_sendmany(ta[3], [{'address': DEST, 'amount': Decimal('1')}], 1)
        r = self.wait_ops([op], 60)[op]
        assert_equal(r['status'], 'success', str(r))
        assert_equal(r['result']['state'], 'retry')
        nf4 = r['result']['nf1']
        self.control({})
        self.wait_state(nf4, 'submitted', 60)

        # 3. a restart keeps the records and the locks; the coins are locked before any RPC reads the records (F4)
        locked = self.locked()
        assert_equal(len(locked), 3)
        self.restart()
        node = self.nodes[0]
        assert_equal(self.locked(), locked)
        assert_equal([d['state'] for d in node.yugen_depositstatus()], ['submitted'] * 3)
        assert_equal(node.yugen_depositstatus(nfs[1])['txid'], btx)

        # 3b. a crash while the bundler is called: the "submitting" record written before the call is submitted again
        self.control({'submit_sleep': 30})
        op = node.z_sendmany(ta[4], [{'address': DEST, 'amount': Decimal('1')}], 1)
        t0 = time.time()
        while not [d for d in node.yugen_depositstatus() if d['state'] == 'submitting']:
            assert time.time() - t0 < 60
            time.sleep(0.5)
        nf5 = [d for d in node.yugen_depositstatus() if d['state'] == 'submitting'][0]['nf1']
        bitcoind_processes[0].send_signal(signal.SIGKILL)
        bitcoind_processes[0].wait()
        del bitcoind_processes[0]
        self.control({})
        self.nodes[0] = start_node(0, self.options.tmpdir, self.args)
        node = self.nodes[0]
        assert_equal(len(self.locked()), 4)
        self.wait_state(nf5, 'submitted', 60)

        # 4. a capacity refusal ends the operation; the background task submits again
        self.control({'submit': 'capacity'})
        op = node.z_sendmany(ta[2], [{'address': DEST, 'amount': Decimal('1')}], 1)
        r = self.wait_ops([op], 60)[op]
        assert_equal(r['status'], 'success')
        assert_equal(r['result']['state'], 'capacity-wait')
        nf3 = r['result']['nf1']
        assert_equal(node.yugen_depositstatus(nf3)['state'], 'capacity-wait')
        self.control({})
        ds = self.wait_state(nf3, 'submitted', 60)
        assert_equal(ds['bundler'], 'http://127.0.0.1:1')
        assert_equal(len(self.locked()), 5)
        all_nfs = nfs + [nf4, nf5, nf3]

        # 4b. a capacity refusal after an earlier acceptance ends "unsent", not "failed": the bundler may still mine it
        op = node.z_sendmany(ta[5], [{'address': DEST, 'amount': Decimal('1')}], 1)
        nf6 = self.wait_ops([op], 60)[op]['result']['nf1']
        self.control({'submit': 'capacity', 'status': {nf6: {'status': 'dropped'}}})
        self.wait_state(nf6, 'capacity-wait', 60)
        node.generate(WAIT)
        ds = self.wait_state(nf6, 'unsent', 90)
        assert 'may still be mined' in ds['reason'], ds
        self.control({})
        all_nfs.append(nf6)

        # 5. not mined within -yugenbundlerwait blocks: the leaf fallback is tried (refused here: stub proofs). F1: a
        # deposit that may still be mined is never failed: "unsent", coins locked, until expiry + the reorg margin.
        node.generate(WAIT + 1)
        for nf in all_nfs:
            ds = self.wait_state(nf, 'unsent', 60)
            assert ds['reason'], ds
        assert_equal(len(self.locked()), 6)
        log = open(os.path.join(self.options.tmpdir, 'node0', 'regtest', 'debug.log')).read()
        for nf in nfs:
            assert 'deposit %s falls back to a leaf broadcast: not mined within %d blocks' % (nf, WAIT) in log, nf
        expiry = max(node.yugen_depositstatus(nf)['expiry_height'] for nf in all_nfs)
        node.generate(expiry + 10 - node.getblockcount())
        assert_equal(node.yugen_depositstatus(all_nfs[0])['state'], 'unsent')   # at expiry + margin, not past it
        node.generate(1)
        for nf in all_nfs:
            self.wait_state(nf, 'failed', 60)
        assert_equal(self.locked(), [])

        # 6. a damaged record file: a bad record is skipped, the others read; an empty file starts empty
        stop_node(self.nodes[0], 0)
        wait_bitcoinds()
        path = os.path.join(self.options.tmpdir, 'node0', 'regtest', 'yugen-deposits.json')
        recs = json.load(open(path))
        json.dump(recs + [{'nf1': 5}, 'junk'], open(path, 'w'))
        self.nodes[0] = start_node(0, self.options.tmpdir, self.args)
        assert_equal(len(self.nodes[0].yugen_depositstatus()), len(recs))
        stop_node(self.nodes[0], 0)
        wait_bitcoinds()
        open(path, 'w').close()
        self.nodes[0] = start_node(0, self.options.tmpdir, self.args)
        assert_equal(self.nodes[0].yugen_depositstatus(), [])

        # 7. the wallet locks while the operation runs
        self.args.append('-developerencryptwallet')
        self.restart()
        self.nodes[0].encryptwallet('test')
        wait_bitcoinds()
        self.nodes[0] = start_node(0, self.options.tmpdir, self.args)
        assert_equal(self.lock_during('build', ta[0], -13, 'nothing was sent'), 0)
        assert_equal(self.lock_during('submit', ta[0], -26, 'refused'), 1)

if __name__ == '__main__':
    YugenDepositAsyncTest().main()
