#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The Yugen template trial (doc/yugen-node.md, template policy T-1 and T-2; no consensus change).

TEST-ONLY PROOFS, as yugen_bundle_vb.py (-yugenteststubproofs), and a TEST-ONLY POOL CAP: regtest's supply is
far below 1,000,000 YEC, so both nodes run with -yugentestvaluecap=6 YEC (the cap schedule S3 and the leaf
deposit rule read).

- T-1: two pooled bundles whose deposits each fit the cap but not together (each a 4.5 YEC deposit and a
  withdrawal): both are in the template, the block skips the second one's deposit (S3), and its fee is in
  yugenwithheld; the block mined from the template is accepted on both nodes, that coin stays unspent, and
  the coinbase claims exactly subsidy + fees - yugenwithheld, as getcoinbasetemplatefor said;
- T-2, a helper fault: while A and B are pooled node 0's helper fails every request with an applied mask (the
  trial's for the bundle with the skipped deposit); getblocktemplate leaves both out, and getcoinbasetemplatefor naming them answers -1
  yugen-template-trial-failed: <reason>;
- T-2, a bundle left with nothing applied: two pooled one-deposit bundles (1.5 YEC each) that fit alone but not
  together; getcoinbasetemplatefor naming both answers yugen-template-trial-failed: bad-yugen-bundle-none-applied,
  and the mined block holds exactly one of them (the refused one left out, the trial run again);
- after each of those blocks, getblockchaininfo's chainSupply equals the sum of its valuePools, the yugen pool
  included (ZIP 209 on).

    BITCOIND=<ycashd> ../.venv/bin/python -u qa/rpc-tests/yugen_template_trial.py --srcdir=<src> --tmpdir=<dir>
"""

import json
import os
import time
from decimal import Decimal
from io import BytesIO

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CTransaction, CTxOut
from test_framework.util import assert_equal, connect_nodes_bi, start_nodes, sync_blocks, sync_mempools

from test_framework.vault import ecdsa_sign_der

from yugen_bundle import ARGS, HELPER, YUGEN_BRANCH_ID, bundle_tx
from yugen_bundle_vb import COIN, YugenBundleVbTest, dep_sighash, push, vout

CAP = 6 * COIN
CAP_ARGS = ARGS + ['-yugentestvaluecap=%d' % CAP]


class YugenTemplateTrialTest(YugenBundleVbTest):
    def deposit_record(self, coin, value, change_script):
        txid, n, script, secret = coin
        return {'vb': -(value - 10000000), 'vout': vout([(10000000, change_script)]),
                'vin': [{'txid': bytes.fromhex(txid)[::-1].hex(), 'index': n, 'script_sig': ''}]}

    def signed_bundle(self, node, coin, value, records, seed):
        """`records` with records[0] the deposit of `coin` (value zatoshi), its input signed."""
        txid, n, script, secret = coin
        _, _, _, hashes = self.make_vb(node, records, seed)
        d = dep_sighash(YUGEN_BRANCH_ID, 2, hashes[0], [(bytes.fromhex(txid)[::-1], n)], 0, value, script)
        sig = ecdsa_sign_der(secret, d) + b'\x01'
        records[0]['vin'][0]['script_sig'] = (push(sig) + push(self.pubkey(secret))).hex()
        b, pa, pb, _ = self.make_vb(node, records, seed)
        return b, pa, pb

    def setup_network(self, split=False):
        self.fault = os.path.join(self.options.tmpdir, 'helper-fault')
        # Fails a bundle request with an applied mask (a block's partial application) while the file exists.
        body = ('if [ -f "%s" ]; then for a in "$@"; do if [ -f "$a" ] && grep -q \'"applied":\' "$a"; then '
                'echo "FAIL forced"; exit 1; fi; done; fi\n' % self.fault)
        path = os.path.join(self.options.tmpdir, 'fault-helper.sh')
        with open(path, 'w') as f:
            f.write('#!/bin/sh\n' + body + 'exec "%s" "$@"\n' % HELPER)
        os.chmod(path, 0o755)
        args0 = [a for a in CAP_ARGS if not a.startswith('-yugenverifier=')] + ['-yugenverifier=' + path]
        self.nodes = start_nodes(2, self.options.tmpdir, [args0, CAP_ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def deposit_bundle(self, node, value, seed, withdrawals=()):
        coin = self.coin(node, value / COIN)
        node.lockunspent(False, [{'txid': coin[0], 'vout': coin[1]}])
        change = bytes.fromhex(node.validateaddress(node.getnewaddress())['scriptPubKey'])
        records = [self.deposit_record(coin, value, change)] + [{'vb': a, 'vout': vout([(a, s)])} for a, s in withdrawals]
        b, pa, pb = self.signed_bundle(node, coin, value, records, seed)
        return coin, bundle_tx(b), [pa, pb]

    def cbt(self, node, gbt, txids=None):
        try:
            return node.getcoinbasetemplatefor(node.getnewaddress(), {
                'previousblockhash': gbt['previousblockhash'],
                'txids': txids if txids is not None else [t['hash'] for t in gbt['transactions']]}), None
        except JSONRPCException as e:
            return None, e.error

    def check_supply(self, what):
        """ZIP 209 with Yugen: chainSupply equals the sum of the value pools, the yugen pool
        included, on both nodes and in every block's record."""
        for i, node in enumerate(self.nodes):
            info = node.getblockchaininfo()
            pools = {p['id']: p['chainValueZat'] for p in info['valuePools']}
            ok = 'yugen' in pools and sum(pools.values()) == info['chainSupply']['chainValueZat']
            self.check('%s: node %d chainSupply == sum of valuePools (yugen %s)' % (what, i, pools.get('yugen')), ok,
                       '' if ok else str((info['chainSupply'], pools)))

    def run_test(self):
        n0, n1 = self.nodes
        self.results = []
        self.reg = self.helper('regroot')
        n0.generate(140)
        sync_blocks([n0, n1])
        payee = bytes.fromhex(n0.validateaddress(n0.getnewaddress())['scriptPubKey'])
        coinA, txA, prA = self.deposit_bundle(n0, 46 * COIN // 10, 81, [(COIN // 10, payee)])
        coinB, txB, prB = self.deposit_bundle(n0, 46 * COIN // 10, 82, [(COIN // 2, payee)])
        sync_blocks([n0, n1])
        a = n0.submitbundle({'tx': txA, 'proofs': prA})['txid']

        # T-1: A and B both fit the cap alone; in one block S3 skips B's deposit.
        # T-2, a helper fault (the trial asks the helper for B's applied mask; A alone is cached): no Yugen
        # transaction in the template, and no coinbase for them.
        # getblocktemplate reuses its last template for 5 s while the mempool is unchanged: change it, then wait.
        open(self.fault, 'w').close()
        try:
            b = n0.submitbundle({'tx': txB, 'proofs': prB})['txid']
            n0.sendtoaddress(n0.getnewaddress(), 1)
            time.sleep(6)
            gbt = n0.getblocktemplate()
            ids = [t['hash'] for t in gbt['transactions']]
            r, err = self.cbt(n0, gbt, [a, b])
        finally:
            os.remove(self.fault)
        n0.sendtoaddress(n0.getnewaddress(), 1)
        time.sleep(6)
        self.check('helper fault: getblocktemplate leaves both bundles out', a not in ids and b not in ids, str(ids))
        self.check('helper fault: getcoinbasetemplatefor answers -1 yugen-template-trial-failed',
                   err is not None and err['code'] == -1 and err['message'].startswith('yugen-template-trial-failed: '),
                   str(err or r))

        gbt = n0.getblocktemplate()
        ids = [t['hash'] for t in gbt['transactions']]
        self.check('T-1: both bundles are in the template', a in ids and b in ids, str(ids))
        c, err = self.cbt(n0, gbt)
        self.check('T-1: getcoinbasetemplatefor answers', c is not None, str(err))
        skippedFee = 100000   # B's deposit, fee class 0
        # getblocktemplate reports claimable fees: a bundle's fee without its skipped transfers' fees, and
        # coinbasetxn.fee minus their sum (a pool that builds its own coinbase from them stays within the limit).
        fees = {t['hash']: t['fee'] for t in gbt['transactions']}
        self.check('T-1: getblocktemplate\'s fee of the bundle with the skipped deposit is its applied transfer\'s',
                   {fees.get(a), fees.get(b)} == {2 * skippedFee, skippedFee}, str((fees.get(a), fees.get(b))))
        self.check('T-1: coinbasetxn.fee is minus the sum of the template\'s fees',
                   gbt['coinbasetxn']['fee'] == -sum(fees.values()), str((gbt['coinbasetxn']['fee'], sum(fees.values()))))
        if c:
            self.check('T-1: the template\'s fees are fees - yugenwithheld', sum(fees.values()) == c['fees'] - c['yugenwithheld'],
                       str((sum(fees.values()), c)))
        if c:
            self.check('T-1: yugenwithheld is the skipped deposit\'s fee',
                       c['yugenwithheld'] == skippedFee,
                       str(c))
            self.check('T-1: amount = subsidy - fund + fees - yugenrun - yugenwithheld',
                       c['amount'] == c['subsidy'] - c['fund'] + c['fees'] - c['yugenrun'] - c['yugenwithheld'], str(c))
        try:
            tip = n0.generate(1)[0]
        except JSONRPCException as e:
            tip = None
            self.check('T-1: the block mined from the template is valid', False, e.error['message'])
        if tip:
            sync_blocks([n0, n1])
            blk = n0.getblock(tip, 2)
            self.check('T-1: the block mined from the template is accepted on both nodes',
                       n1.getbestblockhash() == tip and {a, b} <= {t['txid'] for t in blk['tx']},
                       str([t['txid'] for t in blk['tx']]))
            unspent = [n0.gettxout(c[0], c[1]) is not None for c in (coinA, coinB)]
            self.check('T-1: S3 skipped the second deposit (its coin unspent), the first applied', sorted(unspent) == [False, True],
                       str(unspent))
            self.check_supply('T-1 (a deposit, withdrawals, a skipped transfer and its withheld fee)')
            claimed = sum(o['valueZat'] if 'valueZat' in o else round(o['value'] * COIN) for o in blk['tx'][0]['vout'])
            if c:
                self.check('T-1: the coinbase claims subsidy + fees - yugenwithheld',
                           claimed == c['subsidy'] + c['fees'] - c['yugenwithheld'], '%d %s' % (claimed, c))

        # T-2, nothing applied: C and D each fit alone; the second in the block is skipped whole.
        _, txC, prC = self.deposit_bundle(n0, 16 * COIN // 10, 83)
        _, txD, prD = self.deposit_bundle(n0, 16 * COIN // 10, 84)
        sync_blocks([n0, n1])
        cid = n0.submitbundle({'tx': txC, 'proofs': prC})['txid']
        did = n0.submitbundle({'tx': txD, 'proofs': prD})['txid']
        gbt = n0.getblocktemplate()
        ids = [t['hash'] for t in gbt['transactions']]
        self.check('T-2: the template holds exactly one of the two', (cid in ids) != (did in ids), str(ids))
        _, err = self.cbt(n0, gbt, [cid, did])
        self.check('T-2: getcoinbasetemplatefor naming both: yugen-template-trial-failed: bad-yugen-bundle-none-applied',
                   err is not None and err['message'] == 'yugen-template-trial-failed: bad-yugen-bundle-none-applied', str(err))
        c, err = self.cbt(n0, gbt)
        self.check('T-2: getcoinbasetemplatefor answers for the template', c is not None, str(err))
        try:
            tip = n0.generate(1)[0]
            ok = True
        except JSONRPCException as e:
            ok, tip = False, e.error['message']
        self.check('T-2: the block mined from the template is valid', ok, str(tip))
        if ok:
            sync_blocks([n0, n1])
            self.check_supply('T-2')
            txs = set(n0.getblock(tip)['tx'])
            # Review M-2: the other bundle's only deposit would now be skipped by the cap at the tip, so the pool
            # drops it (it holds only bundles whose every transfer applies) rather than rank it by a fee no
            # coinbase can claim.
            self.check('T-2: one bundle mined, the other (its deposit past the cap at the new tip) left the pool',
                       (cid in txs) != (did in txs) and cid not in n0.getrawmempool() and did not in n0.getrawmempool(), str(txs))

        # Review H-2: a bundle with 2.3 MB of proofs and 1.8 MB of ordinary transactions do not fit one block
        # (bytes + proofs <= 4,000,000, W3). The template leaves ordinary transactions out instead of
        # assembling a block its own validity test refuses.
        n0.generate(1)
        sync_blocks([n0, n1])
        h = n0.getblockcount() + 1
        ha = (h - 1) // 16 * 16
        anchor = n0.yugen_getanchor(ha)
        req = {'anchor': {'slot': (ha // 16) & 0xff, 'anchor_root': anchor['root'], 'reg_root': self.reg,
                          'block_hash': anchor['block_hash']},
               'n': 2, 'seed': 85, 'payee': payee.hex(), 'branch_id': YUGEN_BRANCH_ID, 'network': 2,
               'height': h, 'activation': 32, 'pad_a': 1150000, 'pad_b': 1150000}
        path = os.path.join(self.options.tmpdir, 'tb-big.json')
        with open(path, 'w') as f:
            json.dump(req, f)
        big, pa, pb = self.helper('testbundle', path).split()[:3]
        big = n0.submitbundle({'tx': bundle_tx(bytes.fromhex(big)), 'proofs': [pa, pb]})['txid']
        filler = []
        utxos = [u for u in n0.listunspent() if u['amount'] >= 1 and u['spendable']][:20]
        assert len(utxos) == 20, len(utxos)
        for u in utxos:
            raw = n0.createrawtransaction([{'txid': u['txid'], 'vout': u['vout']}], {n0.getnewaddress(): u['amount'] - Decimal('0.14')})   # at the conventional fee of its size
            tx = CTransaction()
            tx.deserialize(BytesIO(bytes.fromhex(raw)))
            tx.vout.append(CTxOut(0, bytes([0x6a, 0x4e]) + (90000).to_bytes(4, 'little') + bytes(90000)))   # OP_RETURN, 90 kB
            signed = n0.signrawtransaction(tx.serialize().hex())
            assert signed['complete'], signed
            filler.append(n0.sendrawtransaction(signed['hex'], True))
        # The selection is a weighted random draw: the bundle is all but always drawn before the block is full
        # of filler; if not, the template is valid without it and the draw is repeated.
        for attempt in range(4):
            time.sleep(6)
            try:
                gbt = n0.getblocktemplate()
                ids = [t['hash'] for t in gbt['transactions']]
                err = None
            except JSONRPCException as e:
                ids, err = [], e.error['message']
            if err is not None or big in ids:
                break
            n0.sendtoaddress(n0.getnewaddress(), 1)
        size = sum(len(t['data']) // 2 for t in gbt['transactions']) if err is None else 0
        self.check('H-2: getblocktemplate answers with the large bundle and only the filler that fits beside its proofs',
                   err is None and big in ids and 0 < len([t for t in filler if t in ids]) < len(filler) and
                   size + (len(pa) + len(pb)) // 2 <= 4000000, str(err or (len(ids), size)))
        try:
            tip = n0.generate(1)[0]
            ok = True
        except JSONRPCException as e:
            ok, tip = False, e.error['message']
        self.check('H-2: the block mined from that template is valid', ok, str(tip))
        if ok:
            sync_blocks([n0, n1], timeout=120)
            left = [t for t in filler if t in n0.getrawmempool()]
            # generate draws its own template: with the bundle some filler stays out; without it (drawn after
            # the filler filled the weight) every filler fits and the bundle waits one block.
            mined = big in n0.getblock(tip)['tx']
            self.check('H-2: the block is accepted on both nodes; the bundle and all the filler never share it',
                       n1.getbestblockhash() == tip and mined == (len(left) > 0) and (mined or big in n0.getrawmempool()),
                       str((mined, len(left))))
            n0.generate(1)
            sync_blocks([n0, n1], timeout=120)
            self.check('H-2: the rest is mined in the next block', n0.getrawmempool() == [])
            self.check_supply('H-2')

        bad = [n for n, ok in self.results if not ok]
        assert not bad, bad


if __name__ == '__main__':
    YugenTemplateTrialTest().main()
