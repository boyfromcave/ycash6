#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Bonsai coins and Yugen, with the shielding rule on (beta7 BZ-6 steps 3 and 3b; bonsai.md 4.6).

Regtest: PQREADY and Vault at 16, Yugen at 32, Bonsai and first use (H_U) at 60, step 2 at 400. TEST-ONLY bundle
proofs (-yugenteststubproofs, as yugen_bundle.py); the leaf deposits have real proofs (yugen-sendbuild and
yewd-yugen, as yugen_wallet.py).

  1. prover payout: a bundle whose payee is an rqb... script is refused, bad-yugen-bundle-proof (the helper: "bundle
     HostScript"; the bundle rule takes P2SH, P2PKH and schemes 1 and 2 only); the same bundle with an SLH-DSA
     payee is mined and pays it
  2. bundled deposit: a bundle whose deposit spends an OP_3 coin, signed by its key, is refused,
     bad-yugen-bundle-deposit-coin (DepositScriptOk takes schemes 1 and 2 only)
  3. leaf deposit: z_sendmany from the wallet's pqbonsai address to its Yugen one-time address; mined, the coin
     spent, the note in the account
  3b. leaf deposit of an ordinary matured coinbase coin of scheme 1 (SLH-DSA) and of scheme 2 (FN-DSA-512): the
     same call from each mining address. Today's behaviour, asserted: the wallet refuses, "Insufficient funds: have
     0.00" (its Yugen deposit counts no coinbase coin), and the coin stays unspent

Needs src/yugen-leafverify, src/yugen-sendbuild and src/yewd-yugen (or YUGEN_LEAFVERIFY, YUGEN_SENDBUILD,
YEWD_YUGEN). Proves two leaf deposits: up to 20 GB of memory.

    ZCASHD=<ycashd> python qa/rpc-tests/pq_bonsai_yugen.py --tmpdir=<dir>
"""

import time
from decimal import Decimal

from test_framework import pq
from test_framework.authproxy import JSONRPCException
from test_framework.util import (
    PQREADY_BRANCH_ID, VAULT_BRANCH_ID, assert_equal, connect_nodes_bi, nuparams, start_node,
    stop_node, sync_blocks, sync_mempools,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS
from test_framework.yugen_util import yugen_helper

from pq_bonsai_rule import bonsai_key
from yugen_bundle import YugenBundleTest, bundle_tx
from yugen_bundle_vb import dep_sighash, vout

YUGEN_BRANCH_ID = 0x59474E30
ACT, H_U, STEP2 = 32, 60, 400
COIN = 100000000
FEE = 100000
CHANGE = 10000000
BUNDLE_COIN = 'bad-yugen-bundle-deposit-coin'
BUNDLE_PROOF = 'bad-yugen-bundle-proof'
ARGS = list(YCASH_UPGRADE_ARGS) + [
    nuparams(PQREADY_BRANCH_ID, 16), nuparams(VAULT_BRANCH_ID, 16), nuparams(YUGEN_BRANCH_ID, ACT),
    '-pqfalconheight=16', '-pqcoinbaseheight=16', '-pqcoinbaseonlyheight=%d' % STEP2,
    '-pqbonsaiheight=%d' % H_U, '-pqfeaturesuseheight=%d' % H_U, '-regtestshieldcoinbase', '-regtestenablezip209',
    '-yugenverifier=' + yugen_helper('YUGEN_LEAFVERIFY', 'yugen-leafverify'), '-yugenteststubproofs',
    '-yugenbuilder=' + yugen_helper('YUGEN_SENDBUILD', 'yugen-sendbuild'),
    '-yugenprover=' + yugen_helper('YEWD_YUGEN', 'yewd-yugen'), '-yugensyncdelay=0', '-experimentalfeatures',
    '-debug=yugen',
]


class BonsaiYugenTest(YugenBundleTest):
    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, ARGS) for i in range(2)]
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def restart0(self, extra):
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, ARGS + extra)
        connect_nodes_bi(self.nodes, 0, 1)
        return self.nodes[0]

    def debug_has(self, i, needle):
        import os
        with open(os.path.join(self.options.tmpdir, 'node%d' % i, 'regtest', 'debug.log'), errors='replace') as f:
            return any(needle in line for line in f)

    def sync(self):
        sync_blocks(self.nodes)
        sync_mempools(self.nodes)

    def mine(self, n=1):
        self.nodes[0].generate(n)
        self.sync()

    def wait_op(self, node, opid, timeout=3600):
        end = time.time() + timeout
        while time.time() < end:
            st = node.z_getoperationstatus([opid])[0]
            if st['status'] in ('success', 'failed'):
                return st
            time.sleep(2)
        raise AssertionError('operation %s did not finish' % opid)

    def pay(self, address, amount):
        """From the SLH-DSA mining address (the only coins of the wallet under the shielding rule); unmined."""
        n0 = self.nodes[0]
        st = self.wait_op(n0, n0.z_sendmany(self.slh_miner, [{'address': address, 'amount': amount}], 1))
        assert_equal(st['status'], 'success')
        return st['result']['txid']

    def coin_of(self, txid, script):
        tx = self.nodes[0].getrawtransaction(txid, 1)
        o = [o for o in tx['vout'] if o['scriptPubKey']['hex'] == script.hex()][0]
        return txid, o['n'], int(o['valueZat'])

    def leaf_deposit(self, src, dest, amount, label):
        """z_sendmany from the transparent address `src` to the Yugen address `dest`. Returns (status, txid)."""
        n0 = self.nodes[0]
        st = self.wait_op(n0, n0.z_sendmany(src, [{'address': dest, 'amount': amount}], 1))
        if st['status'] != 'success':
            print('    refused   %s: %s' % (label, st['error']['message'][:160]))
            return st, None
        txid = st['result']['txid']
        self.mine(1)
        assert txid in n0.getblock(n0.getbestblockhash())['tx'], label
        assert_equal(n0.getrawtransaction(txid, 1)['confirmations'], 1)
        print('    ACCEPTED  %s: %s mined at %d' % (label, txid, n0.getblockcount()))
        return st, txid

    def run_test(self):
        n0, n1 = self.nodes
        self.results = []
        self.reg = self.helper('regroot')
        key = bonsai_key('yugen')
        # Under the shielding rule an ECC coinbase coin only goes to Sapling: the wallet's coins are post-quantum
        # coinbase coins (the waiver between the steps), so node 0 mines to an SLH-DSA address from block 20.
        self.mine(20)
        self.slh_miner = n0.getnewaddress('pqslh')
        n0 = self.restart0(['-mineraddress=' + self.slh_miner])
        self.mine(120)
        self.fund_engine_pool(n0, n1, 5)
        assert n0.yugen_getinfo()['pool_balance_zat'] > 0
        assert n0.getblockcount() >= H_U

        print('1. prover payout to an rqb... script')
        # Today's behaviour: the Yugen bundle rule takes a payee of P2SH, P2PKH or scheme 1 or 2 only (yugen-ref
        # payout_template_ok), so the helper refuses the bundle ("bundle HostScript") and the node with it.
        b, pa, pb = self.make(n0, 3, 21, key.script.hex())
        try:
            n0.submitbundle({'tx': bundle_tx(b), 'proofs': [pa, pb]})
            raise AssertionError('a bundle with a Bonsai payee was accepted')
        except JSONRPCException as e:
            assert BUNDLE_PROOF in e.error['message'], e.error['message']
        assert self.debug_has(0, '"reason":"bundle HostScript"'), 'the helper did not name the payee script'
        print('    refused   a bundle with a Bonsai payee: %s (helper: bundle HostScript)' % BUNDLE_PROOF)
        slh_payee = bytes.fromhex(n0.validateaddress(n0.getnewaddress('pqslh'))['scriptPubKey'])
        b, pa, pb = self.make(n0, 3, 23, slh_payee.hex())
        btx = n0.submitbundle({'tx': bundle_tx(b), 'proofs': [pa, pb]})['txid']
        self.mine(1)
        last = n0.getblock(n0.getbestblockhash(), 2)['tx'][0]['vout'][-1]
        assert_equal(last['scriptPubKey']['hex'], slh_payee.hex())
        print('    ACCEPTED  the same bundle with an SLH-DSA payee: %s' % btx)

        print('2. a bundled deposit of a Bonsai coin')
        address = n0.decodescript(key.script.hex())['addresses'][0]
        fund = self.pay(address, 1)
        self.mine(1)
        txid, n, zat = self.coin_of(fund, key.script)
        records = [{'vb': -(zat - CHANGE), 'vout': vout([(CHANGE, key.script)]),
                    'vin': [{'txid': bytes.fromhex(txid)[::-1].hex(), 'index': n, 'script_sig': ''}]}]
        hashes = self.helper_bundle(n0, records, 22)[3]
        d = dep_sighash(YUGEN_BRANCH_ID, 2, hashes[0], [(bytes.fromhex(txid)[::-1], n)], 0, zat, key.script)
        records[0]['vin'][0]['script_sig'] = pq.pq_scriptsig(key.pk, key.sign(d) + b'\x01').hex()
        b, pa, pb, _ = self.helper_bundle(n0, records, 22)
        try:
            n0.submitbundle({'tx': bundle_tx(b), 'proofs': [pa, pb]})
            raise AssertionError('a bundled deposit of a Bonsai coin was accepted')
        except JSONRPCException as e:
            assert BUNDLE_COIN in e.error['message'], e.error['message']
            print('    refused   %s' % e.error['message'][:120])
        assert n0.gettxout(txid, n) is not None

        print('3. a leaf deposit of a Bonsai coin from the wallet')
        dest = n0.z_getnewaddress('yugen', {'onetime': True})
        bonsai = n0.getnewaddress('pqbonsai')
        assert bonsai.startswith('rqb'), bonsai
        self.pay(bonsai, 2)
        self.mine(1)
        st, dep = self.leaf_deposit(bonsai, dest, 1, 'a Bonsai coin -> Yugen leaf')
        assert dep is not None, st
        spent = n0.getrawtransaction(dep, 1)['vin']
        assert all(n0.getrawtransaction(i['txid'], 1)['vout'][i['vout']]['scriptPubKey']['hex'].endswith('53c2')
                   for i in spent), spent

        print('3b. a leaf deposit of an ordinary matured coinbase coin, schemes 1 and 2')
        for kind, scheme in (('pqslh', pq.SCHEME_SLH_DSA_SHA2_128S), ('pq', pq.SCHEME_FN_DSA_512)):
            miner = n0.getnewaddress(kind)
            n0 = self.restart0(['-mineraddress=' + miner])
            cbh = n0.generate(1)[0]
            cbtx = n0.getblock(cbh, 2)['tx'][0]
            assert_equal(cbtx['vout'][0]['scriptPubKey']['addresses'], [miner])
            self.mine(100)
            assert n0.gettxout(cbtx['txid'], 0)['confirmations'] >= 101
            # Today's behaviour: the wallet's Yugen deposit takes no coinbase coin (it counts none of them), so the
            # call finds no funds at the mining address and nothing is spent.
            st, dep = self.leaf_deposit(miner, dest, Decimal('0.5'), 'a matured coinbase coin of scheme %d -> Yugen leaf' % scheme)
            assert dep is None, dep
            assert 'Insufficient funds: have 0.00' in st['error']['message'], st
            assert n0.gettxout(cbtx['txid'], 0) is not None
            self.results.append((scheme, st['error']['message']))
        assert_equal(n0.getbestblockhash(), n1.getbestblockhash())

    def fund_engine_pool(self, n0, n1, amount):
        """yugen_bundle.py's fund_pool, the deposit address funded from the post-quantum mining address."""
        import json
        import os
        import subprocess
        import tempfile
        from test_framework.util import rpc_auth_pair, rpc_port
        wdir = tempfile.mkdtemp(prefix='yewd-yugen-', dir=self.options.tmpdir)
        u, p = rpc_auth_pair(0)

        def wallet(*args):
            r, w = os.pipe()
            os.write(w, ('33' * 32 + '\n').encode())
            os.close(w)
            try:
                out = subprocess.run([yugen_helper('YEWD_YUGEN', 'yewd-yugen'), '-network=regtest',
                                      '-node=127.0.0.1:%d' % rpc_port(0), '-rpcuser=' + u, '-rpcpassword=' + p,
                                      '-datadir=' + wdir, '-seedfd=3'] + list(args),
                                     capture_output=True, text=True, timeout=1800, pass_fds=(3,),
                                     preexec_fn=lambda: os.dup2(r, 3))
            finally:
                os.close(r)
            assert out.returncode == 0, (args[:1], out.stdout, out.stderr[-2000:])
            return json.loads(out.stdout)
        dep = wallet('depositaddress')
        dep = dep if isinstance(dep, str) else dep['address']
        fund = self.pay(dep, amount)
        self.mine(1)
        wallet('shield', json.dumps([fund]))
        self.mine(1)

    def helper_bundle(self, node, records, seed):
        """A bundle of `records` (deposits) from the helper, TEST-ONLY proofs, for node's next block."""
        import json
        import os
        h = node.getblockcount() + 1
        ha = (h - 1) // 16 * 16
        a = node.yugen_getanchor(ha)
        req = {'anchor': {'slot': (ha // 16) & 0xff, 'anchor_root': a['root'], 'reg_root': self.reg, 'block_hash': a['block_hash']},
               'n': 0, 'seed': seed, 'payee': '', 'branch_id': YUGEN_BRANCH_ID, 'network': 2, 'height': h,
               'activation': ACT, 'records': records}
        path = os.path.join(self.options.tmpdir, 'tb-bonsai.json')
        with open(path, 'w') as f:
            json.dump(req, f)
        b, pa, pb, hashes = self.helper('testbundle', path).split()
        return bytes.fromhex(b), pa, pb, [bytes.fromhex(x) for x in hashes.split(',')]


if __name__ == '__main__':
    BonsaiYugenTest().main()
