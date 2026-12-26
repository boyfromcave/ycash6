#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The plain-YEC post-quantum address chain-wide (owner decision D-Q-20; quantum plan §8.1 "SQ"): rq… on regtest,
Base58Check(3-byte version || keyHash), 53 characters, the version naming the scheme (D-9: rqf… FN-DSA-512, rqs…
SLH-DSA-SHA2-128s; test_framework/pq_address.py reads the versions from the shared vectors file), the TX_PQPKH
script a PQ yrf…/yrs… names. The pre-D-9 form (4C51 || scheme || keyHash) is refused.

- getnewaddress "" "pq" / "pqslh": refused before the vault upgrade; after it an rq… address of the wallet's PQ key
  chain (SLH-DSA while Falcon is inactive), in the address book; validateaddress pqscheme / pqkeyhash;
- refusals: a scheme-2 rq… before Falcon (sendtoaddress), PQ dust, dumpprivkey / signmessage, z_shieldcoinbase
  from an rq… (D-7; z_sendmany and z_mergetoaddress spend one since beta2 D-2/D-6), -mineraddress=rq…;
- pay to rq… with sendtoaddress, sendmany and z_sendmany; receive (listunspent,
  getreceivedbyaddress, listreceivedbyaddress); spend through coin selection (sendtoaddress) at
  max(the wallet's fee, LEGACY_DEFAULT_FEE, -pqfeerate x size, the ZIP-317 conventional fee);
- the insight address index: getaddressbalance / utxos / txids / deltas / mempool by rq… and by the yr… YED form;
- vault_release of an intent paying the wallet's PQ key: by a third party with the address (the owner finds it in
  the index), and by the owner after a restart without the script;
- z_importpqkey (own and foreign keys, refusals); a seed-only restore with -mnemonicfile (and its refusal for an
  existing wallet with another seed); the review follow-ups: the restore derives the first Sapling address and finds
  its note (B-1), an encrypted wallet starts with the restore option still configured and a mismatched seed is still
  refused while it is locked (B-2), z_importpqkey takes a dump's whole pqseed= line and refuses one whose yecaddr=/
  addr= does not name the seed's key under its scheme (B-3), -sendchangeback=1 prices a PQ change output's dust at
  the PQ spend size (B-4), and vault_release names a pqkeyid passed as the recipient. (yed_validateaddress / yed_listtokens transparentAddress = the rq… form is
  checked in yellowback_pq.py, where the YED module is live.)

6.20.0 (ported from ycash-dd d16e02345..d7b2dee30): z_getbalance does not take an rq… address (getreceivedbyaddress
stands in); z_sendmany and z_mergetoaddress pay and spend one since beta2 D-2/D-6 (quantum spec A-15 reversed,
wallet_address_matrix.py); the seed-only restore is
-mnemonicfile, the wallet's recovery phrase (z_exportwallet's recovery_phrase= line), where ycash-dd's -hdseedfile
takes a 32-byte HD seed (two names, two file formats).

    ZCASHD=<ycashd> ../.venv/bin/python -u qa/rpc-tests/wallet_pq_address.py --srcdir=<src> --tmpdir=<dir> --portseed=<n>
"""

import os
import time
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.pq import pqpkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    VAULT_BRANCH_ID,
    assert_equal,
    assert_start_raises_init_error,
    bitcoind_processes,
    connect_nodes_bi,
    nuparams,
    start_node,
    start_nodes,
    stop_node,
    sync_blocks,
    wait_and_assert_operationid_status,
    z_sendmany_opid,
)
from test_framework.pq_address import (FN_DSA, SLH_DSA, decode_pq_address, encode_legacy_pq_address,
                                       encode_pq_address, pq_prefix, pq_version)
from test_framework.yellowback_model import base58check_decode, base58check_encode
from test_framework.yellowback_util import MARGINAL_FEE, conventional_fee

ACTIVATION = 210
DELAY = 3
DEFAULT_FEE = 1000
SLH_PQPKH_SCRIPTSIG = 7938       # spec §2.1


def assert_raises_rpc(substr, fn, *args):
    try:
        fn(*args)
    except JSONRPCException as e:
        assert substr in e.error['message'], 'expected %r in %r' % (substr, e.error['message'])
        return e.error['message']
    raise AssertionError('expected an RPC error containing %r' % substr)


def merge_fails(node, srcs, dst, policy, substr):
    """z_mergetoaddress under ``policy`` fails with ``substr``: refused by the RPC itself, or by its operation."""
    try:
        opid = node.z_mergetoaddress(srcs, dst, None, None, None, None, policy)['opid']
    except JSONRPCException as e:
        assert substr in e.error['message'], 'expected %r in %r' % (substr, e.error['message'])
        return
    for _ in range(300):
        res = node.z_getoperationresult([opid])
        if res:
            assert_equal(res[0]['status'], 'failed')
            assert substr in res[0]['error']['message'], 'expected %r in %r' % (substr, res[0]['error']['message'])
            return
        time.sleep(1)
    raise AssertionError('timeout waiting for %s' % opid)


def zat(x):
    return int((Decimal(x) * 100000000).to_integral_value())


def pq_parts(addr):
    """(network, coin, scheme, keyhash) of a D-9 post-quantum address."""
    parts = decode_pq_address(addr)
    assert parts is not None, addr
    return parts


class WalletPQAddressTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.setup_clean_chain = False

    def node_args(self, i):
        a = [nuparams(VAULT_BRANCH_ID, ACTIVATION), '-debug=vault']
        a += ['-exportdir=%s' % os.path.join(self.options.tmpdir, 'export%d' % i)]
        if i == 0:
            a += ['-txindex', '-experimentalfeatures', '-insightexplorer']
        if i == 2:
            a += ['-experimentalfeatures', '-developerencryptwallet']
        return a

    def setup_network(self, split=False):
        for i in range(self.num_nodes):
            os.makedirs(os.path.join(self.options.tmpdir, 'export%d' % i), exist_ok=True)
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir,
                                 extra_args=[self.node_args(i) + (['-reindex'] if i == 0 else []) for i in range(self.num_nodes)])
        self.connect_all()
        self.is_network_split = False
        self.sync_all()

    def connect_all(self):
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        connect_nodes_bi(self.nodes, 0, 2)

    def restart(self, i, extra=()):
        stop_node(self.nodes[i], i)
        self.nodes[i] = start_node(i, self.options.tmpdir, self.node_args(i) + list(extra))
        for j in range(self.num_nodes):
            if j != i:
                connect_nodes_bi(self.nodes, i, j)
        sync_blocks(self.nodes)

    def mine(self, n=1, node=1):
        self.sync_all()
        self.nodes[node].generate(n)
        self.sync_all()

    def run_test(self):
        n0, n1, n2 = self.nodes

        print('before the vault upgrade: no PQ address')
        assert n0.getblockcount() + 1 < ACTIVATION
        assert_raises_rpc('PQREADY upgrade', n0.getnewaddress, '', 'pq')
        self.mine(ACTIVATION - n0.getblockcount())

        print('help: the address RPCs are supported on Ycash; the unified-account RPCs need NU5 (beta2 item 9)')
        for m in ('getnewaddress', 'z_getnewaddress', 'z_getbalance', 'z_gettotalbalance', 'getrawchangeaddress'):
            text = n0.help(m)
            assert 'Supported on Ycash.' in text and (m + ' is DEPRECATED') not in text and 'will be removed' not in text, (m, text)
        for m in ('z_getnewaccount', 'z_getaddressforaccount', 'z_listaccounts', 'z_getbalanceforaccount'):
            assert 'Not available on Ycash (needs NU5)' in n0.help(m), m
        assert_raises_rpc('require the NU5 network upgrade', n0.z_getnewaccount)
        assert_raises_rpc('require the NU5 network upgrade', n0.z_listaccounts)

        print('getnewaddress "" "pq": an rq… address of the PQ key chain, in the address book')
        a = n0.getnewaddress('', 'pq')
        a2 = n0.getnewaddress('', 'pq')
        a3 = n0.getnewaddress('', 'pqslh')
        b = n0.getnewaddress('', 'pq')
        for x in (a, a2, a3, b):
            assert x.startswith(pq_prefix(SLH_DSA)) and len(x) == 53, x   # rqs…: SLH-DSA, Falcon is not active here
            net, coin, scheme, h = pq_parts(x)
            assert_equal((net, coin, scheme), ('regtest', 'yec', SLH_DSA))
        assert len({a, a2, a3, b}) == 4
        assert_raises_rpc('type must be', n0.getnewaddress, '', 'bogus')
        v = n0.validateaddress(a)
        h = pq_parts(a)[3]
        assert_equal((v['isvalid'], v['ismine'], v['isscript'], v['pqscheme'], v['pqkeyhash']), (True, True, False, 1, h.hex()))
        assert_equal(v['scriptPubKey'], pqpkh_script(1, h).hex())
        assert_equal(v['account'], '')
        assert a in n0.getaddressesbyaccount('')
        assert_equal(n1.validateaddress(a)['ismine'], False)
        assert_equal(n1.validateaddress(a[:-1] + ('1' if a[-1] != '1' else '2'))['isvalid'], False)

        print('refusals')
        falcon = encode_pq_address(FN_DSA, h)
        assert falcon.startswith(pq_prefix(FN_DSA)) and pq_prefix(FN_DSA) != pq_prefix(SLH_DSA), falcon
        assert_equal((n1.validateaddress(falcon)['isvalid'], n1.validateaddress(falcon)['pqscheme']), (True, FN_DSA))
        assert_raises_rpc('FN-DSA-512', n1.sendtoaddress, falcon, 1)
        # D-9 clean cut: the pre-D-9 form is refused for every scheme byte, as is an unregistered version.
        for scheme in (1, 2, 3):
            assert_equal(n1.validateaddress(encode_legacy_pq_address(scheme, h))['isvalid'], False)
        assert_raises_rpc('Invalid', n1.sendtoaddress, encode_legacy_pq_address(SLH_DSA, h), 1)
        unknown = base58check_encode(bytes([pq_version(FN_DSA)[0], pq_version(FN_DSA)[1], pq_version(FN_DSA)[2] + 1]) + h)
        assert_equal(n1.validateaddress(unknown)['isvalid'], False)
        assert_raises_rpc('Transaction amount too small', n1.sendtoaddress, a, Decimal('0.00001'))
        assert_raises_rpc('no WIF key', n0.dumpprivkey, a)
        assert_raises_rpc('does not refer to key', n0.signmessage, a, 'hello')
        assert_equal(n0.z_listaddresses(), [])
        zaddr = n0.z_getnewaddress('sapling')   # node 0's first Sapling key (m/32'/coin'/0'): restored by B-1
        # z_sendmany and z_mergetoaddress spend from a PQ address (beta2 D-2, D-6: wallet_address_matrix.py);
        # z_shieldcoinbase shields its mature coinbase (beta4 item 7a, as yewd: wallet_pq_shieldcoinbase.py), so an
        # address with none gets yewd's -6.
        try:
            n0.z_shieldcoinbase(a, zaddr)
            raise AssertionError('z_shieldcoinbase from an empty post-quantum address did not fail')
        except JSONRPCException as e:
            assert_equal((e.error['code'], e.error['message']), (-6, 'Could not find any coinbase funds to shield.'))

        print('pay to rq…: sendtoaddress, sendmany, z_sendmany')
        t1 = n1.getnewaddress()
        n1.sendtoaddress(t1, 5)
        self.mine(1)
        op = n1.z_sendmany(t1, [{'address': a3, 'amount': Decimal('0.75')}], 1, None, 'AllowFullyTransparent')
        tx_z = wait_and_assert_operationid_status(n1, op)
        tx_a = n1.sendtoaddress(a, 2)
        tx_m = n1.sendmany('', {a2: 1, n1.getnewaddress(): Decimal('0.5')})
        # getunconfirmedbalance had no argument-table row on 6.22.0-beta1, so every call failed (beta2 item 12).
        # A payment from another wallet is untrusted until mined: node 2 (whose wallet is replaced below) sees it.
        assert_equal(n2.getunconfirmedbalance(), Decimal('0'))
        n1.sendtoaddress(n2.getnewaddress(), Decimal('0.25'))
        self.sync_all()
        assert_equal(n2.getunconfirmedbalance(), Decimal('0.25'))
        mem = n0.getaddressmempool({'addresses': [a]})
        assert_equal([(m['txid'], m['satoshis'], m['address']) for m in mem], [(tx_a, zat(2), a)])
        self.mine(1)
        assert_equal(n2.getunconfirmedbalance(), Decimal('0'))
        utx = {u['txid']: u for u in n0.listunspent(1, 9999999, [a, a2, a3])}
        assert_equal(sorted(utx), sorted([tx_a, tx_m, tx_z]))
        assert_equal((utx[tx_a]['address'], utx[tx_a]['amount'], utx[tx_a]['spendable']), (a, Decimal('2'), True))
        assert_equal(utx[tx_a]['scriptPubKey'], pqpkh_script(1, h).hex())
        assert_equal(n0.getreceivedbyaddress(a), Decimal('2'))
        assert_equal(n0.getreceivedbyaddress(a2), Decimal('1'))   # 6.20.0: z_getbalance takes no rq…
        rcv = {r['address']: r['amount'] for r in n0.listreceivedbyaddress(1)}
        assert_equal((rcv[a], rcv[a2], rcv[a3]), (Decimal('2'), Decimal('1'), Decimal('0.75')))
        cats = [(t['category'], t['address']) for t in n0.listtransactions('*', 100) if t['txid'] == tx_a]
        assert_equal(cats, [('receive', a)])

        print('the insight address index: rqs… and its yrs… YED form')
        yr = encode_pq_address(SLH_DSA, h, coin='yed')
        assert yr.startswith(pq_prefix(SLH_DSA, coin='yed')), yr
        for form in (a, yr):
            bal = n0.getaddressbalance({'addresses': [form]})
            assert_equal((bal['balance'], bal['received']), (zat(2), zat(2)))
            assert_equal(n0.getaddresstxids({'addresses': [form]}), [tx_a])
            u = n0.getaddressutxos({'addresses': [form]})
            assert_equal([(x['txid'], x['satoshis'], x['address'], x['script']) for x in u],
                         [(tx_a, zat(2), form, pqpkh_script(1, h).hex())])
            d = n0.getaddressdeltas({'addresses': [form]})
            assert_equal([(x['txid'], x['satoshis'], x['address']) for x in d], [(tx_a, zat(2), form)])
        both = n0.getaddressbalance({'addresses': [a, a2]})
        assert_equal(both['balance'], zat(3))

        print('z_mergetoaddress of a PQ address: the 6.x privacy policy (D-5) refuses a weaker shape than it allows')
        # A PQ coin is a transparent coin: merging one address's coins into Sapling reveals the sender
        # (AllowRevealedSenders), into a transparent or PQ address it is fully transparent (AllowFullyTransparent),
        # and merging two addresses links them (AllowLinkingAccountAddresses; NoPrivacy to a transparent address).
        locks = n0.listlockunspent()
        for srcs, dst, policy, substr in (
                ([a], zaddr, 'FullPrivacy', 'set to `AllowRevealedAmounts` or weaker'),
                ([a], zaddr, 'AllowRevealedRecipients', 'Select AllowRevealedSenders or weaker'),
                ([a], n0.getnewaddress(), 'AllowRevealedSenders', 'transparent recipient'),
                ([a], a3, 'AllowRevealedSenders', 'transparent recipient'),
                ([a, a2], zaddr, 'AllowRevealedSenders', 'Select AllowLinkingAccountAddresses or weaker'),
                ([a, a2], n0.getnewaddress(), 'AllowFullyTransparent', 'Select NoPrivacy')):
            merge_fails(n0, srcs, dst, policy, substr)
        assert_equal(n0.listlockunspent(), locks)            # a refused merge leaves no coin locked
        assert_equal(n0.getaddressbalance({'addresses': [a, a2]})['balance'], zat(3))

        print('spend an rq… coin with z_sendmany from its address, fee max(DEFAULT_FEE, pqfeerate x size, ZIP-317)')
        dest = n1.getnewaddress()
        spend = wait_and_assert_operationid_status(n0, z_sendmany_opid(n0, a, [(dest, Decimal('1.5'))]))
        tx = n0.getrawtransaction(spend, 1)
        pq_in = [i for i in tx['vin'] if len(i['scriptSig']['hex']) // 2 == SLH_PQPKH_SCRIPTSIG]
        assert len(pq_in) >= 1, [len(i['scriptSig']['hex']) // 2 for i in tx['vin']]
        size = len(tx['hex']) // 2
        fee = -n0.gettransaction(spend)['fee']
        # At least max(DEFAULT_FEE, -pqfeerate x size) (-pqfeerate defaults to -minrelaytxfee, 100 zat/kB); the
        # wallet's own minimum (-mintxfee, 1000 zat/kB) prices this large transaction above it, by size.
        # 6.20.0 (q/fees review): a PQ-input transaction never pays below its ZIP-317 conventional fee (an SLH-DSA
        # input is ~53 logical actions); the wallet prices the last coin-selection pass, so allow two actions' slack.
        conv = conventional_fee(tx)
        assert zat(fee) >= max(DEFAULT_FEE, 100 * size // 1000, conv), (fee, size, conv)
        assert zat(fee) <= max(DEFAULT_FEE, 1000 * (size + 1000) // 1000, conv + 2 * MARGINAL_FEE), (fee, size, conv)
        self.mine(1)
        assert_equal(n1.getreceivedbyaddress(dest), Decimal('1.5'))
        # the 2 YEC coin of a is spent and the change returns to a (D-4)
        spent = {(i['txid'], i['vout']) for i in tx['vin']}
        assert (tx_a, utx[tx_a]['vout']) in spent
        assert_equal(n0.getaddressbalance({'addresses': [a]})['balance'], zat(2) - zat(Decimal('1.5')) - zat(fee))

        print('vault_release of an intent paying the wallet PQ key: by a third party, then by the owner after a restart')
        setid = n0.set_create({'seats': 1, 'unlockthreshold': 1, 'cancelthreshold': 1, 'slashthreshold': 1,
                               'maturity': 2, 'livenesswindow': 100, 'bondmin': Decimal('0.5')})['setid']
        self.mine(1)
        assert_equal(n0.set_join(setid, 1, n0.getblockcount() + 500)['complete'], True)
        self.mine(2)
        h0 = n0.getblockcount()
        lk = n0.vault_lock({'tag': 'TEST', 'setid': setid, 'delay': DELAY, 'ownerheight': h0 + 500, 'amount': 6})
        self.mine(1)
        intents = []
        cur = lk['outpoint']
        for amount in (2, 1):
            bu = n0.vault_buildunlock(cur, [{'address': b, 'amount': amount}])
            su = n0.set_signunlock(bu['hex'])
            assert_equal(su['complete'], True)
            txid = n0.vault_send(su['hex'])
            intents.append('%s:%d' % (txid, bu['intents'][0]['vout']))
            self.mine(1)
            cur = [x for x in n0.vault_list({'kind': 'vault', 'setid': setid})][0]['outpoint']
        self.mine(DELAY)
        assert_raises_rpc('recipient script is unknown', n1.vault_release, intents[0])   # n1 holds no key of b
        _, _, sb, hb = pq_parts(b)
        assert_raises_rpc('pass the address or the script, not a pqkeyid', n1.vault_release, intents[0], '%02x' % sb + hb.hex())
        r1 = n1.vault_release(intents[0], b)                                                # a third party, with the address
        self.mine(1)
        u = n0.getaddressutxos({'addresses': [b]})
        assert_equal([(x['txid'], x['satoshis']) for x in u], [(r1, zat(2))])
        self.restart(0)
        n0 = self.nodes[0]
        r2 = n0.vault_release(intents[1])                                                   # the owner, no script
        self.mine(1)
        assert_equal(n0.getrawtransaction(r2, 1)['vout'][0]['scriptPubKey']['hex'], pqpkh_script(1, hb).hex())
        assert_equal(sorted(x['txid'] for x in n0.listunspent(1, 9999999, [b])), sorted([r1, r2]))

        print('-sendchangeback=1 with a PQ input: the change to its rq… address is priced at the PQ dust threshold (B-4)')
        self.restart(0, ['-sendchangeback=1'])
        n0 = self.nodes[0]
        pq_coin = [u for u in n0.listunspent(0) if u['txid'] == r2 and u['address'] == b]
        assert_equal(len(pq_coin), 1)
        v = pq_coin[0]['amount']
        others = [{'txid': u['txid'], 'vout': u['vout']} for u in n0.listunspent(0) if not (u['txid'] == r2 and u['address'] == b)]
        n0.lockunspent(False, others)
        dest = n1.getnewaddress()
        # sendtoaddress selects ECC coins only since beta2 audit M-1, so the PQ coin is no longer its to pick; the B-4
        # change pricing is reached through fundrawtransaction with the PQ coin named as an input
        assert_raises_rpc('Insufficient funds in ordinary transparent addresses; this wallet also holds',
                          n0.sendtoaddress, dest, v - Decimal('0.00001'), '', '', True)
        named = [{'txid': r2, 'vout': pq_coin[0]['vout']}]
        pq_change = pqpkh_script(1, hb).hex()
        funded = n0.fundrawtransaction(n0.createrawtransaction(named, {dest: v - Decimal('0.5')}))
        ftx = n0.decoderawtransaction(funded['hex'])
        assert_equal([(i['txid'], i['vout']) for i in ftx['vin']], [(r2, pq_coin[0]['vout'])])
        change = [o for o in ftx['vout'] if o['scriptPubKey']['hex'] == pq_change]
        assert_equal(len(change), 1)                            # -sendchangeback: the change goes back to b
        fee = funded['fee']
        assert_equal(change[0]['value'], Decimal('0.5') - fee)
        # an amount that leaves 1,000 zat of change: above the P2PKH dust threshold, below the TX_PQPKH one (an
        # SLH-DSA spend is ~8 kB), so the wallet adds it to the fee instead of creating a PQ dust output
        amount = v - fee - Decimal('0.00001')
        funded = n0.fundrawtransaction(n0.createrawtransaction(named, {dest: amount}))
        ftx = n0.decoderawtransaction(funded['hex'])
        assert_equal([(i['txid'], i['vout']) for i in ftx['vin']], [(r2, pq_coin[0]['vout'])])
        assert_equal([o['scriptPubKey']['hex'] == pq_change for o in ftx['vout']], [False])
        assert_equal(funded['changepos'], -1)
        assert_equal(funded['fee'], v - amount)
        n0.lockunspent(True, others)

        print('z_importpqkey')
        export = n0.z_exportwallet('pqexport')
        lines = open(export).read().splitlines()
        seed_hex = None
        for line in lines:
            if line.startswith('pqseed=') and ('yecaddr=%s' % a2) in line:
                seed_hex = line.split()[0][len('pqseed='):].split(':')[2]
        assert seed_hex is not None, 'no pqseed line for %s' % a2
        assert_raises_rpc('unknown post-quantum scheme', n1.z_importpqkey, '4:' + seed_hex)
        assert_raises_rpc('invalid Bonsai key', n1.z_importpqkey, '3:' + seed_hex)   # scheme 3 is Bonsai (BZ-3)
        assert_raises_rpc('the seed must be 48 bytes', n1.z_importpqkey, '1:' + seed_hex[:-2])
        assert_raises_rpc('pqseed must be', n1.z_importpqkey, 'garbage')
        r = n1.z_importpqkey('1:' + seed_hex)
        assert_equal((r['address'], r['added'], r['index'], r['scheme']), (a2, True, None, 1))
        assert_equal(r['pqkeyid'], '01' + r['keyhash'])
        assert_equal(n1.validateaddress(a2)['ismine'], True)
        assert_equal([x['txid'] for x in n1.listunspent(1, 9999999, [a2])], [tx_m] if (tx_m, utx[tx_m]['vout']) not in spent else [])
        assert_equal(n1.z_importpqkey('pqseed=1:0:' + seed_hex, False)['added'], False)   # already held; a foreign index is dropped
        # B-3: a dump's whole line is accepted, and refused when its yecaddr=/addr= does not name the seed's key
        dump_line = [l for l in lines if l.startswith('pqseed=') and ('yecaddr=%s' % a2) in l][0]
        assert_equal(n1.z_importpqkey(dump_line, False)['address'], a2)
        assert_raises_rpc('does not match the key its seed makes', n1.z_importpqkey,
                          dump_line.replace('yecaddr=%s' % a2, 'yecaddr=%s' % a), False)
        # a dump written before D-9 names the key in the 2-byte-version form: still accepted as the same key
        h2 = pq_parts(a2)[3]
        old_line = dump_line.replace('yecaddr=%s' % a2, 'yecaddr=%s' % encode_legacy_pq_address(SLH_DSA, h2))
        old_line = old_line.replace('addr=%s' % encode_pq_address(SLH_DSA, h2, coin='yed'),
                                    'addr=%s' % encode_legacy_pq_address(SLH_DSA, h2, coin='yed'))
        assert old_line != dump_line and ' addr=' + encode_legacy_pq_address(SLH_DSA, h2, coin='yed') in old_line, old_line
        assert_equal(n1.z_importpqkey(old_line, False)['address'], a2)
        assert_raises_rpc('does not match the key its seed makes', n1.z_importpqkey,
                          dump_line.replace('yecaddr=%s' % a2, 'yecaddr=%s' % encode_legacy_pq_address(SLH_DSA, pq_parts(a)[3])), False)
        other_scheme = '2' + dump_line[len('pqseed=1'):].replace('pqseed=', '')
        assert_raises_rpc('under scheme 2', n1.z_importpqkey, 'pqseed=' + other_scheme, False)   # same seed, Falcon key
        falcon_key = n1.z_importpqkey('2:' + seed_hex, False)   # the scheme decides the key: another address
        assert_equal(falcon_key['scheme'], 2)
        assert falcon_key['address'] != a2
        # the owner's own key (already held, as the lookahead): index kept
        own = n0.z_importpqkey('1:' + seed_hex, False)
        assert_equal(own['added'], False)
        assert own['index'] is not None

        print('a Sapling note for node 0\'s first z-address (the seed-only restore finds it, B-1)')
        t2 = n1.getnewaddress()
        n1.sendtoaddress(t2, 2)
        self.mine(1)
        op = n1.z_sendmany(t2, [{'address': zaddr, 'amount': Decimal('0.5')}], 1, None, 'AllowFullyTransparent')
        wait_and_assert_operationid_status(n1, op)
        self.mine(1)
        export1 = n1.z_exportwallet('n1export')   # another seed, for the B-2 refusal

        # A post-quantum -mineraddress is taken on a network with PQREADY (the PQREADY coinbase rule,
        # doc/pqready.md); one of another wallet needs -minetolocalwallet=0, as any -mineraddress does.
        print('-mineraddress=rq… of another wallet is refused at init without -minetolocalwallet=0')
        stop_node(self.nodes[1], 1)
        assert_start_raises_init_error(1, self.options.tmpdir, self.node_args(1) + ['-mineraddress=%s' % a],
                                       '-mineraddress is not in the local wallet')

        print('-mnemonicfile: refused for an existing wallet with another seed')
        assert_start_raises_init_error(1, self.options.tmpdir, self.node_args(1) + ['-mnemonicfile=%s' % export],
                                       '-mnemonicfile applies only when creating a new wallet')
        self.nodes[1] = start_node(1, self.options.tmpdir, self.node_args(1))
        connect_nodes_bi(self.nodes, 0, 1)

        print('-mnemonicfile: a new wallet from node 0\'s seed recovers its PQ coins (rescan from genesis)')
        stop_node(self.nodes[2], 2)
        os.remove(os.path.join(self.options.tmpdir, 'node2', 'regtest', 'wallet.dat'))
        self.nodes[2] = start_node(2, self.options.tmpdir, self.node_args(2) + ['-mnemonicfile=%s' % export])
        n2 = self.nodes[2]
        connect_nodes_bi(self.nodes, 0, 2)
        connect_nodes_bi(self.nodes, 1, 2)
        sync_blocks(self.nodes)
        for x in (a, a2, a3, b):
            assert_equal(n2.validateaddress(x)['ismine'], True)
        n0_pq = sorted((u['txid'], u['vout']) for u in self.nodes[0].listunspent(1, 9999999, [a, a2, a3, b]))
        n2_pq = sorted((u['txid'], u['vout']) for u in n2.listunspent(1, 9999999, [a, a2, a3, b]))
        assert_equal(n2_pq, n0_pq)
        fresh = n2.getnewaddress('', 'pq')
        assert fresh not in (a, a2, a3, b)
        # the restored wallet is ordinary afterwards: a restart keeps it (no -mnemonicfile needed, and the same file is accepted)
        stop_node(self.nodes[2], 2)
        self.nodes[2] = start_node(2, self.options.tmpdir, self.node_args(2) + ['-mnemonicfile=%s' % export])
        n2 = self.nodes[2]
        assert_equal(n2.validateaddress(a)['ismine'], True)
        # B-1: the restored wallet holds node 0's first Sapling address and found its note in the startup rescan
        assert_equal(n2.z_listaddresses(), [zaddr])
        assert_equal(sum(Decimal(u['amount']) for u in n2.z_listunspent(1, 9999999, False, [zaddr])), Decimal('0.5'))

        print('-mnemonicfile: an encrypted (locked) wallet starts with the option still configured (B-2)')
        n2.encryptwallet('sqfix-pass')
        bitcoind_processes[2].wait()
        self.nodes[2] = start_node(2, self.options.tmpdir, self.node_args(2) + ['-mnemonicfile=%s' % export])
        n2 = self.nodes[2]
        assert_equal(n2.getwalletinfo()['unlocked_until'], 0)
        assert_equal(n2.validateaddress(a)['ismine'], True)
        stop_node(self.nodes[2], 2)
        # a seed that is not the wallet's is still refused while the wallet is locked (checked by fingerprint)
        assert_start_raises_init_error(2, self.options.tmpdir, self.node_args(2) + ['-mnemonicfile=%s' % export1],
                                       'and this wallet has another')
        self.nodes[2] = start_node(2, self.options.tmpdir, self.node_args(2))


if __name__ == '__main__':
    WalletPQAddressTest().main()
