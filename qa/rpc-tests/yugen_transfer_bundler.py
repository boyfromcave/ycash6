#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The Yugen account's transfers go to a bundler first (doc/yugen-bundler-first.md rule 4), as its deposits do.

The account's engine (yewd-yugen, -yugenprover) builds a transfer and submits it to this node with submittransfer
(route "leaf"). It calls in with a per-call RPC credential (valid while that engine call runs) the wallet hands it for that call; a submittransfer under
that credential goes to the -yugenbundler list first (yugen-sendbuild submit, route "leaf") and is followed as a
record of kind "transfer" (yugen_depositstatus): the leaf is broadcast only as the fallback.

With a stub bundler client (-yugenbuilder: build, check, submit, status; no proofs) and a stub engine that submits a
transfer the way the real engine does (submittransfer over JSON-RPC with the credential file it is given):
1. a transfer the bundler accepts: the operation succeeds and the bundler got it on route "leaf", the record is
   "submitted". The node did not try the leaf: the same transaction under the node's own credential (the leaf route)
   is refused by the node (the stub's anchor and proofs), so an engine call that had gone that way would have failed;
   the engine's credential no longer opens the RPC after its call;
2. the engine submitting the same transaction again: answered from the record, the bundler is not called again;
   another transaction with the same first nullifier (a rebuild) is refused, naming the held one;
3. a capacity refusal is the engine's error (nothing sent; record "failed"); a transport failure, and a bundler client
   that gives no answer at all, are "retry" (may be held), resubmitted in the background until the bundler takes it;
   a withdrawal (Yugen -> transparent) is routed the same way;
4. submittransfer under the node's own credential is still the leaf route (no bundler call);
5. Yugen -> Sapling: the operation waits for the bundled withdrawal at most -yugenbundlerwait + 2 blocks, then fails
   naming the hop address (the withdrawal is still followed);
6. not mined within -yugenbundlerwait blocks: the leaf fallback is tried (logged; refused here, the stub's anchor and
   proofs fail the node's checks, so "unsent"); past expiry + 10 the record is "failed" and the engine's pending
   notes of it are released in its state file.
Not covered by the stubs: a bundle actually mined (the real-proof end-to-end run) and so the Sapling send after it.
Needs yugen-leafverify (the pool tree), as the other yugen_* scripts.
"""

import base64
import json
import os
import stat
import sys
import time
import urllib.error
import urllib.request
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import VAULT_BRANCH_ID, assert_equal, nuparams, start_node
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS
from test_framework.yugen_util import STUB_SCAN, wait_scanned, yugen_helper

YUGEN_BRANCH_ID = 0x59474E30
LEAFVERIFY = yugen_helper('YUGEN_LEAFVERIFY', 'yugen-leafverify')
WAIT = 4
DEST = 'yqstubdestination0001'
BUNDLER = 'http://127.0.0.1:1'

BUILDER = r'''#!%(py)s
import json, os, sys, time
mode, path = sys.argv[1], sys.argv[2]
d = os.environ['YUGEN_STUB_DIR']
inp = json.load(open(path))
ctl = json.load(open(os.path.join(d, 'control.json')))
open(os.path.join(d, 'calls.log'), 'a').write(json.dumps({'mode': mode, 't': time.time(), 'in': {k: v for k, v in inp.items() if k != 'tx'}, 'tx': inp.get('tx')}) + '\n')
def out(v):
    print(json.dumps(v)); sys.exit(0)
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
    if s == 'transport':
        out({'error': 'transport: every bundler failed'})
    if s == 'slow':
        time.sleep(4)
    if s == 'crash':
        sys.exit(3)   # no answer at all (as a time-out): a bundler may hold it
    if s == 'capacity':
        out({'accepted': False, 'bundler': b, 'reason': 'capacity'})
    out({'accepted': True, 'bundler': b})
if mode == 'status':
    out(ctl.get('status', {}).get(inp['nf1'], {'status': 'pending'}))
out({'error': 'stub: unknown mode ' + mode})
'''

# The engine's submit (yew yewd/yugen/wallet/src/engine.rs `submit`): submittransfer {"tx", "route": "leaf"} on the
# node it is pointed at (-node), authorised by the credential file (-rpccookiefile); a refusal is its error.
ENGINE = r'''#!%(py)s
import base64, json, os, sys, time, urllib.request
%(scan)s
d = os.environ['YUGEN_STUB_DIR']
opts = dict(a[1:].split('=', 1) for a in sys.argv[1:] if a.startswith('-') and '=' in a)
args = [a for a in sys.argv[1:] if not a.startswith('-')]
method = args[0]
cred = open(opts['rpccookiefile']).read().strip()
open(os.path.join(d, 'engine.log'), 'a').write(json.dumps({'method': method, 't': time.time(), 'cred': cred, 'node': opts['node']}) + '\n')
def rpc(m, p):
    req = urllib.request.Request('http://' + opts['node'], data=json.dumps({'id': 1, 'method': m, 'params': p}).encode(),
                                 headers={'Authorization': 'Basic ' + base64.b64encode(cred.encode()).decode(), 'Content-Type': 'application/json'})
    try:
        return json.loads(urllib.request.urlopen(req, timeout=120).read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read())
scan()
if method == 'getaddress':
    print(json.dumps('yqstubaccount0001'))
elif method in ('send', 'withdraw'):
    ctl = json.load(open(os.path.join(d, 'control.json')))
    if ctl.get('engine') == 'gone':   # ends while its request is still served
        import socket
        body = json.dumps({'id': 1, 'method': 'submittransfer', 'params': [{'tx': ctl['tx'], 'route': 'leaf'}]}).encode()
        host, port = opts['node'].split(':')
        c = socket.create_connection((host, int(port)))
        c.sendall(b'POST / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic %%s\r\nContent-Type: application/json\r\nContent-Length: %%d\r\n\r\n%%s'
                  %% (base64.b64encode(cred.encode()), len(body), body))
        time.sleep(2)
        os._exit(1)
    r = rpc('submittransfer', [{'tx': ctl['tx'], 'route': 'leaf'}])
    if r.get('error'):
        print(json.dumps({'error': r['error']['message']}))
        sys.exit(1)
    if ctl.get('engine') == 'lost':   # sent, and no answer
        sys.exit(1)
    # as the engine's mark_pending: the note it spent is pending under the txid the node answered
    wf = os.path.join(opts['datadir'], 'wallet.json')
    st = json.load(open(wf))
    st['notes'].append({'d': '02' + '00' * 6, 'auth': '', 'nkc': '', 'rho': '', 'rcm': '', 'txid': '', 'applied': True,
                        'pos': 1 << 30, 'height': st['scanned'], 'nf': r['result']['nf1'], 'v': 100000, 'pending': r['result']['txid'], 'spent_in': None})
    json.dump(st, open(wf, 'w'))
    print(json.dumps({'txid': r['result']['txid'], 'nf1': r['result']['nf1'], 'node_answer': r['result']}))
else:
    print(json.dumps({}))
'''


class YugenTransferBundlerTest(BitcoinTestFramework):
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
            '-yugenprover=' + os.path.join(self.stub, 'engine'), '-yugenbundler=' + BUNDLER,
            '-yugenbundlerwait=%d' % WAIT, '-yugensyncdelay=0', '-experimentalfeatures', '-debug=yugen']
        self.nodes = [start_node(0, self.options.tmpdir, self.args)]
        self.is_network_split = False

    def control(self, c):
        with open(os.path.join(self.stub, 'control.json'), 'w') as f:
            json.dump(c, f)

    def calls(self, mode):
        p = os.path.join(self.stub, 'calls.log')
        return [json.loads(l) for l in open(p)] if os.path.exists(p) else []

    def submits(self, route):
        return [c for c in self.calls('submit') if c['mode'] == 'submit' and c['in'].get('route') == route]

    def wait_op(self, op, timeout=120):
        node = self.nodes[0]
        t0 = time.time()
        while time.time() - t0 < timeout:
            st = node.z_getoperationstatus([op])
            if st and st[0]['status'] in ('success', 'failed'):
                return st[0]
            time.sleep(0.5)
        raise AssertionError('operation still running: %s' % node.z_getoperationstatus([op]))

    def wait_state(self, nf1, state, timeout=90):
        node = self.nodes[0]
        t0 = time.time()
        while time.time() - t0 < timeout:
            ds = node.yugen_depositstatus(nf1)
            if ds['state'] == state:
                return ds
            time.sleep(0.5)
        raise AssertionError('record %s: %s, not %s' % (nf1, node.yugen_depositstatus(nf1), state))

    def wait_wallet(self, cond, timeout=60):
        t0 = time.time()
        while not cond():
            assert time.time() - t0 < timeout, 'wallet did not catch up'
            time.sleep(0.5)

    def transfer_hex(self):
        """A Yugen leaf transaction with a fresh first nullifier: a stub deposit's leaf, its nf1 replaced."""
        path = os.path.join(self.options.tmpdir, 'node0', 'regtest', 'yugen-deposits.json')
        rec = json.load(open(path))[0]
        nf1 = os.urandom(32).hex()
        assert rec['nf1'] in rec['leaf_tx']
        return rec['leaf_tx'].replace(rec['nf1'], nf1), nf1

    def send(self, acct):
        return self.wait_op(self.nodes[0].z_sendmany(acct, [{'address': DEST, 'amount': Decimal('0.5')}]))

    def run_test(self):
        node = self.nodes[0]
        node.generate(140)
        self.wait_wallet(lambda: node.getbalance() > 50)
        ta = node.getnewaddress()
        node.sendtoaddress(ta, 3)
        node.generate(1)
        self.wait_wallet(lambda: len(node.listunspent(1, 9999999, [ta])) == 1)
        acct = node.z_getnewaddress('yugen')
        assert_equal(acct, 'yqstubaccount0001')
        wait_scanned(node)

        # a stub deposit (its record holds a leaf transaction the transfers below are made from)
        op = node.z_sendmany(ta, [{'address': DEST, 'amount': Decimal('1')}], 1)
        assert_equal(self.wait_op(op)['status'], 'success')
        assert_equal(len(self.submits('deposit')), 1)

        # 1. the bundler accepts: no leaf in the mempool, the bundler has it on route "leaf"
        tx, nf1 = self.transfer_hex()
        self.control({'tx': tx})
        h0 = node.getblockcount()
        r = self.send(acct)
        assert_equal(r['status'], 'success', str(r))
        assert_equal(r['result']['nf1'], nf1)
        assert_equal(r['result']['node_answer']['route'], 'bundle')
        assert_equal(r['result']['node_answer']['state'], 'submitted')
        assert_equal(r['result']['node_answer']['bundler'], BUNDLER)
        leaf = self.submits('leaf')
        assert_equal(len(leaf), 1)
        assert_equal(leaf[0]['tx'], tx)
        assert_equal(leaf[0]['in']['bundlers'], [BUNDLER])
        ds = node.yugen_depositstatus(nf1)
        assert_equal(ds['kind'], 'transfer')
        assert_equal(ds['state'], 'submitted')
        assert_equal(ds['route'], 'bundle')
        assert_equal(ds['accepted_height'], h0)
        assert 'reason' not in ds and 'fallback_reason' not in ds, ds   # no leaf tried
        assert [d for d in node.yugen_depositstatus() if 'kind' not in d]   # the deposit (records of the same second list in nf1 order)
        # control: the leaf route (the node's own credential) refuses this very transaction, so the engine's call
        # above, which succeeded, did not go to the mempool
        n = len(self.calls('submit'))
        try:
            node.submittransfer({'tx': tx, 'route': 'leaf'})
            raise AssertionError('the stub leaf was accepted')
        except JSONRPCException as e:
            assert_equal(e.error['code'], -26)
        assert_equal(len(self.calls('submit')), n)   # and the leaf route calls no bundler

        # the engine's credential lasts its call only: refused once the call ended
        sends = [json.loads(l) for l in open(os.path.join(self.stub, 'engine.log')) if '"send"' in l]
        cred = sends[-1]['cred']
        assert cred.startswith('__yugenengine:'), cred
        req = urllib.request.Request('http://' + sends[-1]['node'], data=b'{"id":1,"method":"getblockcount","params":[]}',
                                     headers={'Authorization': 'Basic ' + base64.b64encode(cred.encode()).decode()})
        try:
            urllib.request.urlopen(req, timeout=30)
            raise AssertionError('the engine credential still opens the RPC')
        except urllib.error.HTTPError as e:
            assert_equal(e.code, 401)

        # 2. the engine submitting the same transfer again: answered from the record, no second bundler call
        r = self.send(acct)
        assert_equal(r['status'], 'success', str(r))
        assert_equal(r['result']['node_answer']['state'], 'submitted')
        assert_equal(r['result']['txid'], ds['transfer_txid'])
        assert_equal(len(self.submits('leaf')), 1)
        # a rebuild: same first nullifier, another transaction: refused, the held txid named, nothing sent
        i = tx.index(nf1) + 64
        rebuilt = tx[:i] + os.urandom(32).hex() + tx[i + 64:]
        self.control({'tx': rebuilt})
        r = self.send(acct)
        assert_equal(r['status'], 'failed', str(r))
        assert ds['transfer_txid'] in r['error']['message'], r
        assert_equal(len(self.submits('leaf')), 1)
        assert_equal(node.yugen_depositstatus(nf1)['transfer_txid'], ds['transfer_txid'])

        # 3. a capacity refusal is the engine's error; a transport failure is retried in the background
        tx2, nf2 = self.transfer_hex()
        self.control({'tx': tx2, 'submit': 'capacity'})
        r = self.send(acct)
        assert_equal(r['status'], 'failed', str(r))
        assert 'capacity' in r['error']['message'], r
        assert_equal(node.yugen_depositstatus(nf2)['state'], 'failed')
        tx3, nf3 = self.transfer_hex()
        self.control({'tx': tx3, 'submit': 'transport'})
        r = self.send(acct)
        assert_equal(r['status'], 'success', str(r))
        assert_equal(r['result']['node_answer']['state'], 'retry')
        self.control({'tx': tx3})
        self.wait_state(nf3, 'submitted', 60)
        # no answer from the bundler client (a crash, as a time-out): no verdict, "retry", may be held
        tx6, nf6 = self.transfer_hex()
        self.control({'tx': tx6, 'submit': 'crash'})
        r = self.send(acct)
        assert_equal(r['status'], 'success', str(r))
        assert_equal(r['result']['node_answer']['state'], 'retry')
        self.control({'tx': tx6})
        self.wait_state(nf6, 'submitted', 60)

        # 3b. a withdrawal (Yugen -> transparent) goes the same way: the bundler first, no leaf in the mempool
        tx5, nf5 = self.transfer_hex()
        self.control({'tx': tx5})
        n = len(self.submits('leaf'))
        r = self.wait_op(node.z_sendmany(acct, [{'address': node.getnewaddress(), 'amount': Decimal('0.5')}]))
        assert_equal(r['status'], 'success', str(r))
        assert_equal(r['result']['nf1'], nf5)
        assert_equal(len(self.submits('leaf')), n + 1)
        assert_equal(node.yugen_depositstatus(nf5)['kind'], 'transfer')
        assert_equal(node.yugen_depositstatus(nf5)['state'], 'submitted')
        assert_equal([json.loads(l)['method'] for l in open(os.path.join(self.stub, 'engine.log'))][-1], 'withdraw')

        # 3c. the engine fails after the transfer was handed over: sent; or while it is: not known
        tx8, nf8 = self.transfer_hex()
        self.control({'tx': tx8, 'engine': 'lost'})
        r = self.send(acct)
        assert_equal((r['status'], r['result']['nf1'], r['result']['txid']), ('success', nf8, node.yugen_depositstatus(nf8)['transfer_txid']))
        tx9, nf9 = self.transfer_hex()
        self.control({'tx': tx9, 'engine': 'gone', 'submit': 'slow'})
        r = self.send(acct)
        assert_equal(r['status'], 'failed', str(r))
        assert 'not known whether the payment was sent' in r['error']['message'] and 'pay again only if' in r['error']['message'], r
        self.wait_state(nf9, 'submitted', 60)
        tx9, nf9 = self.transfer_hex()   # refused: not sent, and said so
        self.control({'tx': tx9, 'submit': 'capacity'})
        r = self.send(acct)
        assert 'capacity' in r['error']['message'] and 'not known' not in r['error']['message'], r

        # 4. submittransfer under the node's own credential is the leaf route: no bundler call (the node's verifier
        # refuses the stub's proofs)
        n = len(self.calls('submit'))
        tx4, _ = self.transfer_hex()
        try:
            node.submittransfer({'tx': tx4, 'route': 'leaf'})
            raise AssertionError('the stub leaf was accepted')
        except JSONRPCException as e:
            assert e.error['code'] in (-25, -26), e.error
        assert_equal(len(self.calls('submit')), n)

        # 5. Yugen -> Sapling: the wait for the bundled withdrawal is bounded (-yugenbundlerwait + 2 blocks)
        tx7, nf7 = self.transfer_hex()
        self.control({'tx': tx7})
        op = node.z_sendmany(acct, [{'address': node.z_getnewaddress('sapling'), 'amount': Decimal('0.5')}])
        t0 = time.time()
        while nf7 not in [d['nf1'] for d in node.yugen_depositstatus()]:
            assert time.time() - t0 < 60, 'the withdrawal was not submitted'
            time.sleep(0.5)
        time.sleep(2)
        assert_equal(node.z_getoperationstatus([op])[0]['status'], 'executing')
        for _ in range(WAIT + 3):
            node.generate(1)
            time.sleep(1.5)
        r = self.wait_op(op, 60)
        assert_equal(r['status'], 'failed', str(r))
        assert 'is with a bundler' in r['error']['message'] and 'yugen_depositstatus' in r['error']['message'], r

        # 6. not mined within -yugenbundlerwait blocks: the leaf fallback was tried (refused: stub anchor and proofs),
        # "unsent"; past expiry + 10 "failed", and the engine's pending notes of it are released
        node.generate(1)
        for nf in (nf1, nf3, nf5, nf6, nf7):
            ds = self.wait_state(nf, 'unsent', 60)
            assert ds['reason'], ds
        log = open(os.path.join(self.options.tmpdir, 'node0', 'regtest', 'debug.log')).read()
        assert 'transfer %s falls back to a leaf broadcast: not mined within %d blocks' % (nf1, WAIT) in log
        wf = os.path.join(self.options.tmpdir, 'node0', 'regtest', 'yugenwallet', 'wallet.json')
        txids = {nf: node.yugen_depositstatus(nf)['transfer_txid'] for nf in (nf1, nf3, nf5, nf6, nf7)}
        pending = {n['pending'] for n in json.load(open(wf))['notes'] if n.get('pending')}
        assert set(txids.values()) <= pending, (txids, pending)
        expiry = max(node.yugen_depositstatus(nf)['expiry_height'] for nf in txids)
        node.generate(expiry + 11 - node.getblockcount())
        for nf in txids:
            self.wait_state(nf, 'failed', 60)
        t0 = time.time()
        while not all(node.yugen_depositstatus(nf).get('released') for nf in txids) and time.time() - t0 < 60:
            time.sleep(0.5)
        pending = {n['pending'] for n in json.load(open(wf))['notes'] if n.get('pending')}
        assert not (set(txids.values()) & pending), (txids, pending)


if __name__ == '__main__':
    YugenTransferBundlerTest().main()
