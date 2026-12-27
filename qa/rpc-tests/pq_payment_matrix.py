#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The beta7 payment matrix (beta7 TR-15): plain YEC from and to every address type of the ycashd wallet, before and
after the Sapling no-deposit height W, each payment mined, its received amount and fee checked, and every received
coin spent onward.

Address types: ECC (transparent P2PKH), Sapling, SLH-DSA-SHA2-128s (rqs..., scheme 1), FN-DSA-512 (rqf..., scheme 2),
Bonsai (rqb..., scheme 3), and the Falcon multisig address (rqk..., a 2-of-3 of nodes 0, 1 and 2). Yugen is not a
source or destination here (it is active, as W requires: doc/yugen-node.md "Sapling no-deposit", rule 5).

    PQREADY and Falcon 5, Vault 8, Yugen 16, step 2 120, Bonsai 140, first use H_U 150, W 330

Node 0 sends, node 1 receives, node 2 mines and receives the onward spends. Results (every cell, fee and refusal
text) go to $PQ_MATRIX_OUT (default <tmpdir>/pq_payment_matrix.json).

  1. below W, 25 cells, every source x every destination: z_sendmany from a source address of node 0 to a fresh
     address of node 1; per cell: relayed to node 2, mined; node 1 holds exactly the amount at the address; the fee
     is the input total less the output total, equals gettransaction's fee, is at least ZIP-317's conventional fee
     of the signed transaction when a post-quantum coin is spent (1,000 zat otherwise) and at most 4 times it; a
     post-quantum or Sapling source keeps its change at the source address (D-4)
  2. below W, multisig: each of the five sources pays the rqk... address (z_sendmany), each wallet of the policy lists
     the balance; rqk... pays a fresh address of each transparent and post-quantum type and a second rqk... address
     (pqmultisig_newtx, signed by two wallets, pqmultisig_finalize); rqk... to Sapling is REFUSED by pqmultisig_newtx
     (it pays transparent, post-quantum and multisig addresses only), so that cell goes in two steps, rqk... to ECC,
     then on to Sapling
  3. the boundary, crafted deposits: with the next block W-1, a deposit into Sapling from each of ECC, SLH-DSA,
     FN-DSA, Bonsai and the ECC hop of rqk... enters the three mempools; block W-1 connects without them and they
     leave the mempools; from W each is REFUSED by sendrawtransaction and in a block, bad-txns-sapling-no-deposit; once
     they expire both senders' balances are what they were before them
  4. from W, the same 25 cells and the multisig cells: every deposit into Sapling (ECC, SLH-DSA, FN-DSA, Bonsai and the
     ECC hop to Sapling of rqk...) is REFUSED by z_sendmany at the call, with the wallet's text (pinned word for word:
     NO_DEPOSIT_TEXT); nothing is broadcast and the wallet's balance does not move; Sapling to Sapling and every leg
     out of Sapling still pay
  5. every coin node 1 received (both passes) is spent onward to a fresh ECC address of node 2 (z_mergetoaddress of the
     address; the second rqk... address by pqmultisig_newtx): node 2 holds each value less its fee, and the
     receiving address is empty

With PQ_MATRIX_YEWD=<yewd> nodes 0 and 1 are yewd pairs (the harness's YEWD_BIN pair: ycashd -disablewallet + yewd),
and with PQ_MATRIX_KOGANYD=<koganyd> too their backend is koganyd (YEWD_KOGANY): the same matrix with yewd as the wallet
on the kogany line; node 2 stays a ycashd wallet that mines and judges every block and transaction.

    ZCASHD=<ycashd> [YUGEN_LEAFVERIFY=<yugen-leafverify>] [PQ_MATRIX_YEWD=<yewd> [PQ_MATRIX_KOGANYD=<koganyd>]] \\
        python qa/rpc-tests/pq_payment_matrix.py --tmpdir=<dir>
"""

import json
import os
from decimal import Decimal

from test_framework import kogany
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID,
    VAULT_BRANCH_ID,
    Z_MERGE_NOTE_DEPTH,
    assert_equal,
    connect_nodes_bi,
    nuparams,
    start_node,
    sync_blocks,
    sync_mempools,
    wait_and_assert_operationid_status,
    z_mergetoaddress_call,
    z_sendmany_opid,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, conventional_fee, mine_block_raw, template_coinbase
from test_framework.yugen_util import yugen_helper

YUGEN_BRANCH_ID = 0x59474E30
PQ_H, VAULT_H, YUGEN_H, STEP2, H_B, H_U, W = 5, 8, 16, 120, 140, 150, 330
DEFAULT_FEE = 1000      # the wallet's fee of a send that spends no post-quantum coin (-feepolicy=peroutput)
ECC, SAP, SLH, FN, BZ, MS = 'ECC', 'Sapling', 'SLH-DSA', 'FN-DSA', 'Bonsai', 'multisig'
KINDS = (ECC, SAP, SLH, FN, BZ)
SCHEMES = {1: SLH, 2: FN, 3: BZ}
RULE = 'bad-txns-sapling-no-deposit'
MS_SAPLING_REFUSAL = 'A multisig payment pays transparent, post-quantum and multisig addresses only'
# The wallet's refusal of a deposit into Sapling from W (wallet_tx_builder.cpp SaplingNoDepositMessage).
NO_DEPOSIT_TEXT = ('Sapling no longer accepts new funds: from height %d no transaction may add value to the Sapling pool, and this one '
                   'would add %s YEC (bad-txns-sapling-no-deposit). Send to a transparent, post-quantum or Yugen address; '
                   'Sapling notes can still be spent, with Sapling change.')
HELPER = yugen_helper('YUGEN_LEAFVERIFY', 'yugen-leafverify')
PAIR_YEWD = os.environ.get('PQ_MATRIX_YEWD')
PAIR_KOGANYD = os.environ.get('PQ_MATRIX_KOGANYD')
PAIRS = (0, 1) if PAIR_YEWD else ()

# The kogany pair's backend config: the harness's map (test_framework/kogany.py koganyd_config) has no rows for the
# beta7 regtest heights, step 2, W or Yugen; koganyd's keys are zakura-chain parameters/network/testnet.rs.
_HEIGHT_KEYS = {'-pqbonsaiheight': 'pq_bonsai_height', '-pqfeaturesuseheight': 'pq_features_use_height',
                '-pqcoinbaseheight': 'pq_coinbase_step1_height', '-pqcoinbaseonlyheight': 'pq_coinbase_step2_height',
                '-saplingnodepositheight': 'sapling_no_deposit_height'}
_harness_config = kogany.zakurad_config


def _matrix_config(args, *a, **k):
    heights, rest, yugen = {}, [], None
    for x in args:
        name, _, value = x.partition('=')
        if name in _HEIGHT_KEYS:
            heights[_HEIGHT_KEYS[name]] = int(value)
        elif name == '-nuparams' and int(value.split(':')[0], 16) == 0x59474E30:
            yugen = int(value.split(':')[1])
        elif name != '-yugenverifier':      # a ycashd helper path; koganyd verifies Yugen itself
            rest.append(x)
    cfg, notes = _harness_config(rest, *a, **k)
    old = cfg['network']['network']['params']['activation_heights']
    new = {}
    for key, h in old.items():
        new[key] = h
        if key == 'Vault' and yugen is not None:
            new['Yugen'] = yugen
    new.update(heights)
    cfg['network']['network']['params']['activation_heights'] = new
    return cfg, notes


if PAIR_KOGANYD:
    kogany.zakurad_config = _matrix_config


def zat(x):
    return int((Decimal(x) * 100000000).to_integral_value())


def coins(z):
    return Decimal(z) / 100000000


def money(amount):
    """FormatMoney: at least two decimals, trailing zeros dropped."""
    s = '%.8f' % amount
    while s.endswith('0') and len(s.split('.')[1]) > 2:
        s = s[:-1]
    return s


class PQPaymentMatrixTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.cache_behavior = 'clean'
        self.results = {'cells': [], 'multisig': [], 'refusals': [], 'crafted': [], 'onward': []}

    def node_args(self, i):
        return list(YCASH_UPGRADE_ARGS) + [
            nuparams(PQREADY_BRANCH_ID, PQ_H), nuparams(VAULT_BRANCH_ID, VAULT_H), nuparams(YUGEN_BRANCH_ID, YUGEN_H),
            '-yugenverifier=' + HELPER, '-pqfalconheight=%d' % PQ_H, '-pqcoinbaseheight=%d' % PQ_H,
            '-pqcoinbaseonlyheight=%d' % STEP2, '-pqbonsaiheight=%d' % H_B, '-pqfeaturesuseheight=%d' % H_U,
            '-saplingnodepositheight=%d' % W,
            '-txindex', '-checkmempool=1']

    def start(self, i):
        if i in PAIRS:
            os.environ['YEWD_BIN'] = PAIR_YEWD
            if PAIR_KOGANYD:
                os.environ['YEWD_KOGANY'] = PAIR_KOGANYD
        try:
            return start_node(i, self.options.tmpdir, self.node_args(i))
        finally:
            os.environ.pop('YEWD_BIN', None)
            os.environ.pop('YEWD_KOGANY', None)

    def setup_network(self, split=False):
        self.nodes = [self.start(i) for i in range(self.num_nodes)]
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        connect_nodes_bi(self.nodes, 0, 2)
        self.is_network_split = False

    # ------------------------------------------------------------------ helpers

    def mine(self, n=1):
        sync_mempools(self.nodes)
        blocks = self.nodes[2].generate(n)
        sync_blocks(self.nodes)
        return blocks

    def mine_to(self, height):
        if height > self.nodes[2].getblockcount():
            self.mine(height - self.nodes[2].getblockcount())

    def next_block(self):
        return self.nodes[0].getblockcount() + 1

    def new_address(self, node, kind):
        if kind == ECC:
            return node.getnewaddress()
        if kind == SAP:
            return node.z_getnewaddress('sapling')
        return node.getnewaddress('', {SLH: 'pqslh', FN: 'pq', BZ: 'pqbonsai'}[kind])

    def kind_of(self, node, addr):
        v = node.validateaddress(addr)
        if v.get('isvalid'):
            if addr.startswith('rqk'):
                return MS
            return SCHEMES[v['pqscheme']] if 'pqscheme' in v else ECC
        assert node.z_validateaddress(addr)['isvalid'], addr
        return SAP

    def held(self, node, addr, minconf=1):
        """The value node holds at addr (a multisig address: its pqmultisig_list balance, 1 confirmation)."""
        kind = self.kind_of(node, addr)
        if kind == SAP:
            return sum((Decimal(u['amount']) for u in node.z_listunspent(minconf, 9999999, False, [addr])), Decimal(0))
        if kind == MS:
            assert_equal(minconf, 1)
            return self.ms_entry(node, addr)['balance']
        return sum((u['amount'] for u in node.listunspent(minconf, 9999999, [addr])), Decimal(0))

    def total(self, node):
        return Decimal(node.z_gettotalbalance(1)['total'])

    def network_fee(self, txid):
        """Inputs less outputs, read from node 2's chain (-txindex): transparent in + Sapling value balance - out."""
        raw = self.nodes[2].getrawtransaction(txid, 1)
        vin = 0
        for i in raw['vin']:
            prev = self.nodes[2].getrawtransaction(i['txid'], 1)
            vin += zat(prev['vout'][i['vout']]['value'])
        vout = sum(zat(o['value']) for o in raw['vout'])
        return vin + int(raw.get('valueBalanceZat', 0)) - vout, raw

    def spends_pq(self, raw):
        for i in raw['vin']:
            spk = self.nodes[2].getrawtransaction(i['txid'], 1)['vout'][i['vout']]['scriptPubKey']
            if spk['type'] not in ('pubkeyhash', 'scripthash'):
                return True
        return False

    def check_fee(self, txid, label):
        fee, raw = self.network_fee(txid)
        conv = conventional_fee(raw)
        floor = conv if self.spends_pq(raw) else DEFAULT_FEE
        assert fee >= floor, (label, txid, fee, conv)
        assert fee <= 4 * max(conv, DEFAULT_FEE), (label, txid, fee, conv)
        return fee, raw

    def send_opid(self, node, src, recipients):
        return z_sendmany_opid(node, src, recipients, 1)

    def send(self, node, src, recipients):
        return wait_and_assert_operationid_status(node, self.send_opid(node, src, recipients), timeout=600)

    def mined(self, txid):
        sync_mempools(self.nodes)
        assert txid in self.nodes[2].getrawmempool(), txid
        block = self.mine(1)[0]
        assert txid in self.nodes[2].getblock(block)['tx'], txid

    def refused_at_call(self, node, src, dst, amount, label):
        """z_sendmany to Sapling from W: refused at the call with the wallet's text.

        Nothing is broadcast and nothing moves."""
        before = (self.total(node), node.getrawmempool())
        try:
            opid = self.send_opid(node, src, [(dst, amount)])
        except JSONRPCException as e:
            msg = e.error['message']
        else:
            raise AssertionError('%s: z_sendmany into Sapling from W was accepted (%s)' % (label, opid))
        assert_equal(msg, NO_DEPOSIT_TEXT % (W, money(amount)))
        assert_equal((self.total(node), node.getrawmempool()), before)
        self.results['refusals'].append({'cell': label, 'height': self.next_block(), 'call': 'z_sendmany',
                                         'message': msg})
        print('  REFUSED  %-20s %s' % (label, msg))

    # ------------------------------------------------------------------ the test

    def run_test(self):
        n0, n1, n2 = self.nodes
        self.mine_to(H_U - 1)       # node 2 mines every block: node 0 and node 1 hold no coinbase, so their totals
                                    # move only with the matrix
        info = n0.getblockchaininfo()
        assert info['pqfeatures']['bonsai']['nextblock'] and info['pqfeatures']['multisig']['nextblock'], info
        assert_equal(info['saplingNoDeposit'], {'height': W, 'nextblock': False})
        self.results['nodes'] = {}
        for i, node in enumerate(self.nodes):
            net = node.getnetworkinfo()
            pair = ('yewd + ' + ('koganyd' if PAIR_KOGANYD else 'ycashd')) if i in PAIRS else None
            self.results['nodes'][i] = {'subversion': net['subversion'], 'version': net['version'], 'pair': pair}
        self.results['node'] = self.results['nodes'][0]
        print('chain: PQREADY/Falcon %d, Vault %d, Yugen %d, step 2 %d, Bonsai %d, H_U %d, W %d; nodes %s'
              % (PQ_H, VAULT_H, YUGEN_H, STEP2, H_B, H_U, W, self.results['nodes']))

        self.src = {k: self.new_address(n0, k) for k in KINDS}
        for k in KINDS:
            assert_equal(self.kind_of(n0, self.src[k]), k)
        # An ECC source's change goes to a new transparent change address, so the ECC source gets one coin per send.
        print('fund node 0: 16 2-YEC coins at the ECC source, four 3-YEC coins at each post-quantum source, four 3-YEC'
              ' Sapling notes')
        fund = [n0.getnewaddress() for _ in range(4)]
        for a in fund:
            n2.sendtoaddress(a, Decimal('3.01'))
        for _ in range(16):
            n2.sendtoaddress(self.src[ECC], 2)
        for _ in range(4):
            for k in (SLH, FN, BZ):
                n2.sendtoaddress(self.src[k], 3)
        self.mine(1)
        for a in fund:
            self.send(n0, a, [(self.src[SAP], 3)])
        self.mine(Z_MERGE_NOTE_DEPTH)
        assert_equal(self.held(n0, self.src[ECC]), Decimal(32))
        for k in (SAP, SLH, FN, BZ):
            assert_equal(self.held(n0, self.src[k]), Decimal(12))
        self.setup_multisig()

        received = self.matrix('below W')
        received += self.multisig('below W')
        self.boundary()
        received += self.matrix('from W')
        received += self.multisig('from W')
        self.onward(received)

        out = os.environ.get('PQ_MATRIX_OUT') or os.path.join(self.options.tmpdir, 'pq_payment_matrix.json')
        with open(out, 'w') as f:
            json.dump(self.results, f, indent=1, default=str)
        print('results: %s' % out)

    def matrix(self, phase):
        n0, n1, n2 = self.nodes
        after_w = self.next_block() >= W
        print('the matrix, %s (next block %d): 25 cells, z_sendmany from node 0 to a fresh address of node 1'
              % (phase, self.next_block()))
        total0, total1 = self.total(n0), self.total(n1)
        paid, fees = Decimal(0), Decimal(0)
        received = []
        amount = Decimal('0.10')
        for s in KINDS:
            for d in KINDS:
                amount += Decimal('0.01')
                dst = self.new_address(n1, d)
                assert_equal(self.kind_of(n1, dst), d)
                label = '%s -> %s' % (s, d)
                if after_w and d == SAP and s != SAP:
                    self.refused_at_call(n0, self.src[s], dst, amount, label)
                    self.results['cells'].append({'phase': phase, 'cell': label, 'result': 'REFUSED'})
                    continue
                before_src = self.held(n0, self.src[s])
                txid = self.send(n0, self.src[s], [(dst, amount)])
                self.mined(txid)
                fee, raw = self.check_fee(txid, label)
                assert_equal(n0.gettransaction(txid)['fee'], -coins(fee))
                assert_equal(self.held(n1, dst), amount)
                if s != ECC:      # a post-quantum or Sapling source keeps its change at the source (D-4)
                    assert_equal(self.held(n0, self.src[s]), before_src - amount - coins(fee))
                paid += amount
                fees += coins(fee)
                received.append((phase, s, d, dst, amount))
                row = {'phase': phase, 'cell': label, 'result': 'PAID', 'amount': amount, 'fee': fee,
                       'zip317': conventional_fee(raw), 'inputs': len(raw['vin']), 'txid': txid}
                self.results['cells'].append(row)
                print('  PAID     %-20s %s  fee %6d (ZIP-317 %6d)  %d inputs  %s'
                      % (label, amount, fee, row['zip317'], row['inputs'], txid))
        self.mine(Z_MERGE_NOTE_DEPTH)
        assert_equal(self.total(n0), total0 - paid - fees)
        assert_equal(self.total(n1), total1 + paid)
        print('  node 0: -%s (amounts %s, fees %s); node 1: +%s' % (paid + fees, paid, fees, paid))
        return received

    def setup_multisig(self):
        n = self.nodes
        n0, n1, n2 = n
        keys = [n[i].pqmultisig_newkey()['address'] for i in range(3)]
        made = n0.pqmultisig_create(2, keys)
        self.ms = made['address']
        assert self.ms.startswith('rqk'), self.ms
        for i in range(3):
            assert_equal(n[i].pqmultisig_import(made['record'])['address'], self.ms)
        # node 1's own 2-of-2 with node 2: the rqk... destination of the rqk... -> rqk... cells
        made2 = n1.pqmultisig_create(2, [n1.pqmultisig_newkey()['address'], n2.pqmultisig_newkey()['address']])
        self.ms2 = made2['address']
        for i in (1, 2):
            n[i].pqmultisig_import(made2['record'])
        print('multisig: %s (2-of-3, nodes 0, 1, 2), %s (2-of-2, nodes 1, 2)' % (self.ms, self.ms2))

    def ms_entry(self, node, ms):
        return [x for x in node.pqmultisig_list() if x['address'] == ms][0]

    def multisig(self, phase):
        n = self.nodes
        n0, n1, n2 = n
        after_w = self.next_block() >= W
        print('multisig, %s: every source pays %s...' % (phase, self.ms[:8]))
        start = self.ms_entry(n1, self.ms)
        expect, count = start['balance'], start['utxocount']
        amount = Decimal('1.00')
        for s in KINDS:
            amount += Decimal('0.01')
            label = '%s -> multisig' % s
            txid = self.send(n0, self.src[s], [(self.ms, amount)])
            self.mined(txid)
            fee, raw = self.check_fee(txid, label)
            expect += amount
            assert_equal(self.held(n1, self.ms), expect)
            self.results['multisig'].append({'phase': phase, 'cell': label, 'result': 'PAID', 'amount': amount,
                                             'fee': fee, 'txid': txid})
            print('  PAID     %-20s %s  fee %6d (ZIP-317 %6d)  %s' % (label, amount, fee, conventional_fee(raw), txid))
        for i in range(3):
            e = self.ms_entry(n[i], self.ms)
            assert_equal((e['balance'], e['utxocount']), (expect, count + len(KINDS)))
        print('  each wallet of the policy lists %s in %d coins' % (expect, count + len(KINDS)))

        print('multisig, %s: %s... pays every type (made by node 0, signed by nodes 0 and 2)' % (phase, self.ms[:8]))
        received = []
        amount = Decimal('0.50')
        for d in (ECC, SLH, FN, BZ, MS, SAP):
            amount += Decimal('0.01')
            dst = self.ms2 if d == MS else self.new_address(n1, d)
            label = 'multisig -> %s' % d
            if d == SAP:
                try:
                    n0.pqmultisig_newtx(self.ms, [{'address': dst, 'amount': amount}])
                    raise AssertionError('pqmultisig_newtx paid Sapling')
                except JSONRPCException as e:
                    msg = e.error['message']
                assert msg.startswith(MS_SAPLING_REFUSAL), msg
                self.results['refusals'].append({'cell': label, 'height': self.next_block(), 'call': 'pqmultisig_newtx',
                                                 'message': msg})
                print('  REFUSED  %-20s %s' % (label, msg))
                hop = n1.getnewaddress()
                hop_amount = amount + Decimal('0.001')
                txid, fee = self.ms_pay(hop, hop_amount)
                assert_equal(self.held(n1, hop), hop_amount)
                if after_w:
                    self.refused_at_call(n1, hop, dst, amount, 'multisig -> ECC -> Sapling')
                    self.results['multisig'].append({'phase': phase, 'cell': 'multisig -> ECC -> Sapling',
                                                     'result': 'REFUSED at the second step', 'hop': txid})
                    received.append((phase, MS, ECC, hop, hop_amount))
                    continue
                txid2 = self.send(n1, hop, [(dst, amount)])
                self.mined(txid2)
                fee2, _ = self.check_fee(txid2, 'ECC hop -> Sapling')
                assert_equal(self.held(n1, dst), amount)
                received.append((phase, MS, SAP, dst, amount))
                self.results['multisig'].append({'phase': phase, 'cell': 'multisig -> ECC -> Sapling', 'result': 'PAID',
                                                 'amount': amount, 'fee': [fee, fee2], 'txid': [txid, txid2]})
                print('  PAID     multisig -> ECC -> Sapling %s  fees %d + %d  %s, %s'
                      % (amount, fee, fee2, txid, txid2))
                continue
            before = self.held(n1, dst)
            txid, fee = self.ms_pay(dst, amount)
            assert_equal(self.held(n1, dst), before + amount)
            if d != MS:
                received.append((phase, MS, d, dst, amount))
            self.results['multisig'].append({'phase': phase, 'cell': label, 'result': 'PAID', 'amount': amount,
                                             'fee': fee, 'txid': txid})
            print('  PAID     %-20s %s  fee %6d  %s' % (label, amount, fee, txid))
        if after_w:
            received.append((phase, MS, MS, self.ms2, None))   # the second rqk... address, both passes' coins, once
        self.mine(Z_MERGE_NOTE_DEPTH)
        return received

    def ms_pay(self, dst, amount, ms=None, maker=0, signers=(0, 2)):
        """A payment from a multisig address: newtx by `maker`, signed by `signers`, finalized and sent; mined."""
        n = self.nodes
        ms = ms or self.ms
        before = self.ms_entry(n[maker], ms)['balance']
        r = n[maker].pqmultisig_newtx(ms, [{'address': dst, 'amount': amount}])
        c = r['container']
        for i in signers:
            c = n[i].pqmultisig_sign(c)['container']
        f = n[maker].pqmultisig_finalize(c, True)
        assert f['complete'] and f['sent'], f
        self.mined(f['txid'])
        fee, raw = self.network_fee(f['txid'])
        assert_equal(coins(fee), r['fee'])
        assert fee >= conventional_fee(raw), (fee, conventional_fee(raw))
        assert_equal(self.ms_entry(n[maker], ms)['balance'], before - amount - r['fee'])
        return f['txid'], fee

    def boundary(self):
        """Crafted deposits into Sapling: in the mempools for block W-1, gone when it connects, refused from W."""
        n0, n1, n2 = self.nodes
        hop = n1.getnewaddress()
        self.ms_pay(hop, Decimal('1'))
        self.mine_to(W - 2)
        print('the boundary (next block W-1 = %d): a deposit into Sapling from every transparent and post-quantum type'
              % (W - 1))
        cb, gbt = template_coinbase(n2)       # block W-1 as a pool builds it before the deposits
        totals = (self.total(n0), self.total(n1))
        deposits = []
        for s, node, src in ((ECC, n0, self.src[ECC]), (SLH, n0, self.src[SLH]), (FN, n0, self.src[FN]),
                             (BZ, n0, self.src[BZ]), ('multisig ECC hop', n1, hop)):
            txid = self.send(node, src, [(n1.z_getnewaddress('sapling'), Decimal('0.2'))])
            hex_ = node.getrawtransaction(txid)
            assert node.decoderawtransaction(hex_)['valueBalanceZat'] < 0
            deposits.append((s, node, txid, hex_))
        sync_mempools(self.nodes)
        for _, _, txid, _ in deposits:
            assert all(txid in m.getrawmempool() for m in self.nodes), txid
        result, _ = mine_block_raw(n2, [], coinbase=cb, gbt=gbt)
        assert_equal(result, None)
        sync_blocks(self.nodes)
        assert_equal(n0.getblockcount(), W - 1)
        assert_equal(n0.getblockchaininfo()['saplingNoDeposit'], {'height': W, 'nextblock': True})
        for _, _, txid, _ in deposits:
            assert not any(txid in m.getrawmempool() for m in self.nodes), txid
        print('  block W-1 connected: the five deposits left the three mempools')
        for s, node, txid, hex_ in deposits:
            try:
                n2.sendrawtransaction(hex_)
                raise AssertionError('%s deposit accepted from W' % s)
            except JSONRPCException as e:
                msg = e.error['message']
            assert RULE in msg, msg
            result, _ = mine_block_raw(n2, [hex_])
            assert_equal(result, RULE)
            self.results['crafted'].append({'source': s, 'mempool': msg, 'block': result})
            print('  REFUSED  %-20s deposit: sendrawtransaction "%s", block "%s"' % (s, msg, result))
        assert_equal(n2.getblockcount(), W - 1)
        sync_blocks(self.nodes)
        # The removed deposits stay unmined; each sender's coins come back when the deposit expires.
        expiry = max(n2.decoderawtransaction(hex_)['expiryheight'] for _, _, _, hex_ in deposits)
        self.mine_to(expiry + 1)
        for i, node in ((0, n0), (1, n1)):
            assert_equal(self.total(node), totals[i])
        print('  the deposits expired at %d: the senders\' balances are back (%s, %s)' % (expiry, totals[0], totals[1]))

    def onward(self, received):
        n0, n1, n2 = self.nodes
        print('onward: every coin node 1 received is spent to a fresh ECC address of node 2')
        for phase, s, d, dst, amount in received:
            value = self.held(n1, dst)
            if amount is not None:
                assert value >= amount, (s, d, dst, value, amount)
            to = n2.getnewaddress()
            if d == MS:
                got = value - Decimal('0.001')
                txid, fee = self.ms_pay(to, got, ms=self.ms2, maker=1, signers=(1, 2))
                assert_equal(self.held(n1, dst), value - got - coins(fee))
            else:
                res = z_mergetoaddress_call(n1, [dst], to)
                txid = wait_and_assert_operationid_status(n1, res['opid'], timeout=600)
                self.mined(txid)
                fee, _ = self.check_fee(txid, 'onward %s' % d)
                got = value - coins(fee)
                assert_equal(self.held(n1, dst, 0), Decimal(0))
            assert_equal(n2.getreceivedbyaddress(to), got)
            self.results['onward'].append({'phase': phase, 'cell': '%s -> %s' % (s, d), 'value': value, 'got': got,
                                           'fee': fee, 'txid': txid})
            print('  SPENT    %-8s %-22s coin %s -> node 2 got %s, fee %d  %s'
                  % (phase, '%s -> %s' % (s, d), value, got, fee, txid))
        print('all %d received coins spent onward' % len(received))


if __name__ == '__main__':
    PQPaymentMatrixTest().main()
