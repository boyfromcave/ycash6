#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Falcon multisig policies and co-signer keys in the wallet (beta7 MS-6a; workspace docs/plans/yellowback-pq-multisig-spec.md
4.1 to 4.3, docs/plans/beta7/sections/falcon-multisig.md MS-6a).

Every node runs with the regtest test option -pqmultisigforms (the switch the release flips is not flipped here).

    PQREADY 5, Falcon 10, first use H_U 150

- co-signer keys: pqmultisig_newkey on a wallet restored from the vector phrase gives the addresses of the static
  vector file's "derivations" (indexes 0 and 1); they never move the receive counter (a twin wallet of the same phrase
  that makes none gives the same next receive address); pqmultisig_getkey, and its refusals
- three wallets make the same rqk… address from their keys in any order and save the record; mykeys is each one's seat
- REJECTED: a record whose address does not match; the same address with another k; paying rqk… before H_U
  (sendtoaddress, sendmany, z_sendmany, z_mergetoaddress) and pqmultisig_newtx before H_U; a vault RPC naming rqk…
- the spendable balances do not change when a policy is imported
- from H_U the address is funded from sendtoaddress, z_sendmany and z_mergetoaddress; each wallet lists the balance
- the lead architect's ruling: a multisig coin is post-quantum. z_gettotalbalance with watch-only coins counts it as
  transparent_pq, FN-DSA-512, never as transparent_ecc; listreceivedbyaddress with watch-only shows pqscheme 2;
  without watch-only nothing changes
- a coin paid to a co-signer key's own rqf… address is in the spendable balance (as FN-DSA-512), marked cosignerkey in
  listaddresses, not counted by pqmultisig_list, and can be spent
- z_exportwallet, then z_importwallet into an empty wallet: the same policies, the same keys, the balance
- restore from the seed alone: no multisig balance; with the record: the balance and the wallet's seat (keysearch),
  and the next co-signer key is the one after the seat; a locked wallet imports the record without the search and says so
- with YCASHD_BETA6=<6.25.0-beta6 ycashd>: beta6 opens a wallet with policies and co-signer keys, keeps the records and
  gives the same next receive address as beta7

    ZCASHD=<ycashd> [YCASHD_BETA6=<6.25.0-beta6 ycashd>] python qa/rpc-tests/pq_multisig_wallet.py --tmpdir=<dir>
"""

import json
import os
import shutil
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, bitcoind_processes, connect_nodes_bi, initialize_datadir, nuparams, start_node, stop_node,
    sync_blocks, sync_mempools, wait_and_assert_operationid_status, z_mergetoaddress_call, z_sendmany_wait,
)

PQ_H, FALCON_H, H_U = 5, 10, 150
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
STATIC = os.path.join(REPO, 'src', 'test', 'data', 'pq_multisig_static.json')
WALLET_VECTORS = os.path.join(REPO, 'src', 'test', 'data', 'pq_wallet_vectors.json')
NODES = 6   # 0, 1, 2: the three members; 3, 4: the vector phrase; 5: restores and imports


def assert_raises_rpc(substr, fn, *args):
    try:
        fn(*args)
    except JSONRPCException as e:
        assert substr in e.error['message'], (substr, e.error['message'])
        return e.error
    raise AssertionError('no error, expected %r' % substr)


def by_scheme(total, scheme, key):
    return [Decimal(s[key]) for s in total['pq_by_scheme'] if s['pqscheme'] == scheme][0]


class PQMultisigWalletTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = NODES
        self.setup_clean_chain = True
        self.beta6 = os.getenv('YCASHD_BETA6')
        with open(STATIC) as f:
            self.static = json.load(f)
        with open(WALLET_VECTORS) as f:
            self.phrase = json.load(f)['mnemonic']['phrase']

    def node_args(self, i, extra=None, beta6=False):
        a = [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalconheight=%d' % FALCON_H, '-pqfeaturesuseheight=%d' % H_U,
             '-experimentalfeatures', '-developerencryptwallet', '-exportdir=' + os.path.join(self.options.tmpdir, 'node%d' % i)]
        if not beta6:
            a.append('-pqmultisigforms')
        return a + list(extra or [])

    def phrase_file(self, name, phrase):
        path = os.path.join(self.options.tmpdir, name)
        with open(path, 'w') as f:
            f.write(phrase + '\n')
        return path

    def setup_network(self, split=False):
        self.nodes = []
        for i in range(NODES):
            extra = []
            if i in (3, 4):
                extra = ['-mnemonicfile=' + self.phrase_file('vector-phrase.txt', self.phrase)]
            self.nodes.append(start_node(i, self.options.tmpdir, self.node_args(i, extra)))
        for i in range(1, NODES):
            connect_nodes_bi(self.nodes, 0, i)
        self.is_network_split = False

    def restart(self, i, extra=None, wipe=False, binary=None, beta6=False):
        if i in bitcoind_processes:
            stop_node(self.nodes[i], i)
        if wipe:
            d = os.path.join(self.options.tmpdir, 'node%d' % i, 'regtest')
            for name in ('wallet.dat', 'database', 'db.log'):
                p = os.path.join(d, name)
                if os.path.isdir(p):
                    shutil.rmtree(p)
                elif os.path.exists(p):
                    os.remove(p)
        self.nodes[i] = start_node(i, self.options.tmpdir, self.node_args(i, extra, beta6), binary=binary)
        connect_nodes_bi(self.nodes, 0, i)
        sync_blocks(self.nodes)
        return self.nodes[i]

    def mine(self, n=1, node=0):
        sync_mempools(self.nodes)
        self.nodes[node].generate(n)
        sync_blocks(self.nodes)

    def taddr_with_coins(self, node, least):
        bal = {}
        for u in node.listunspent(1):
            if u['spendable'] and u['address'][:2] not in ('rq', 'yr') and not node.validateaddress(u['address'])['isscript']:
                bal[u['address']] = bal.get(u['address'], 0) + u['amount']
        best = max(bal, key=lambda a: bal[a])
        assert bal[best] >= least, bal
        return best

    def spendable(self, node):
        t = node.z_gettotalbalance(1)
        return (node.getbalance(), t['transparent'], t['transparent_pq'], t['transparent_ecc'], t['total'],
                node.getwalletinfo()['balance'])

    def run_test(self):
        n = self.nodes
        print('chain: PQREADY %d, Falcon %d, H_U %d' % (PQ_H, FALCON_H, H_U))
        self.mine(110)
        for i in (1, 2, 5):
            n[0].sendtoaddress(n[i].getnewaddress(), 20)
        self.mine(1)

        self.cosigner_keys()
        address, record = self.join()
        self.before_use(address, record)
        self.mine(H_U - 1 - n[0].getblockcount())
        assert_equal(n[0].getblockcount() + 1, H_U)
        self.fund(address)
        self.ruling(address)
        self.cosigner_key_paid()
        self.export_import(address)
        self.restore(address, record)
        self.beta6_opens()

    # ------------------------------------------------------------------ the parts

    def cosigner_keys(self):
        n = self.nodes
        print('co-signer keys: the vector derivations, their own counter, getkey')
        vectors = [d for d in self.static['derivations'] if d['ikm'].startswith('0a6d060f')]
        assert_equal([d['index'] for d in vectors][:2], [0, 1])
        k0 = n[3].pqmultisig_newkey()
        k1 = n[3].pqmultisig_newkey()
        assert_equal((k0['index'], k1['index']), (0, 1))
        assert_equal(k0['address'], vectors[0]['addresses']['regtest'])
        assert_equal(k1['address'], vectors[1]['addresses']['regtest'])
        assert_equal(k0['scheme'], 2)
        assert_equal(len(k0['pubkey']), 2 * 897)
        print('    newkey on the vector phrase gives derivations 0 and 1: %s, %s' % (k0['address'], k1['address']))
        # The receive counter does not move: node 4, the same phrase without co-signer keys, gives the same next address.
        assert_equal(n[3].getnewaddress('', 'pq'), n[4].getnewaddress('', 'pq'))
        assert_equal(n[3].getnewaddress('', 'pqslh'), n[4].getnewaddress('', 'pqslh'))
        print('    the next receive addresses equal those of a twin wallet that made no co-signer key')
        g = n[3].pqmultisig_getkey(k0['address'])
        assert_equal(g, {k: k0[k] for k in ('address', 'scheme', 'pubkey', 'keyhash')})
        ordinary = n[3].getnewaddress('', 'pq')
        assert_equal(n[3].pqmultisig_getkey(ordinary)['address'], ordinary)   # any Falcon key of the wallet
        assert_equal(n[4].pqmultisig_getkey(k0['address'])['pubkey'], k0['pubkey'])   # the twin holds it in its look-ahead
        assert_raises_rpc('pqmultisig-no-key', n[0].pqmultisig_getkey, k0['address'])
        assert_raises_rpc('pqmultisig-key-scheme', n[3].pqmultisig_getkey, n[3].getnewaddress('', 'pqslh'))
        assert_raises_rpc('pqmultisig-key-invalid', n[3].pqmultisig_getkey, n[3].getnewaddress())
        print('    REJECTED getkey of a key the wallet does not hold, of SLH-DSA, of a P2PKH address')

    def join(self):
        n = self.nodes
        print('three wallets make the same address and save the record')
        self.keys = [n[i].pqmultisig_newkey() for i in range(3)]
        for i in range(3):
            assert_equal(self.keys[i]['index'], 0)
        addrs = [k['address'] for k in self.keys]
        made = [n[0].pqmultisig_create(2, addrs), n[1].pqmultisig_create(2, addrs[::-1]),
                n[2].pqmultisig_create(2, [addrs[1], self.keys[0]['pubkey'], addrs[2]])]
        address = made[0]['address']
        for m in made:
            assert_equal(m['address'], address)
            assert_equal(m['record'], made[0]['record'])
        assert address.startswith('rqk'), address
        record = made[0]['record']
        before = [self.spendable(n[i]) for i in range(3)]
        for i in range(3):
            r = n[i].pqmultisig_import(json.dumps(record), 'shared %d' % i)
            assert_equal((r['address'], r['k'], r['n'], r['searched']), (address, 2, 3, True))
            assert_equal(r['mykeys'], [self.keys[i]['address']])
        assert_equal([self.spendable(n[i]) for i in range(3)], before)
        print('    %s on all three; mykeys is each seat; the spendable balances did not change' % address)
        again = n[0].pqmultisig_import(record)           # an object, and a second time: present
        assert_equal(again['address'], address)
        assert_equal(len(n[0].pqmultisig_list()), 1)
        assert_equal(n[0].pqmultisig_list()[0]['label'], 'shared 0')
        bad = dict(record)
        bad['address'] = n[0].pqmultisig_create(2, addrs[:2])['address']
        assert_raises_rpc('pqmultisig-record-mismatch', n[0].pqmultisig_import, json.dumps(bad))
        other_k = dict(record)
        other_k['k'] = 3
        assert_raises_rpc('pqmultisig-record-mismatch', n[0].pqmultisig_import, json.dumps(other_k))
        assert_equal(n[0].pqmultisig_list()[0]['k'], 2)
        print('    REJECTED a record whose address does not match; the same address with another k')
        return address, record

    def before_use(self, address, record):
        n = self.nodes
        print('before H_U: paying the address and newtx are refused')
        assert n[0].getblockcount() + 1 < H_U
        t = self.taddr_with_coins(n[1], 5)
        assert_raises_rpc('pq-multisig-not-yet', n[1].sendtoaddress, address, 1)
        assert_raises_rpc('pq-multisig-not-yet', n[1].sendmany, '', {address: 1})
        assert_raises_rpc('pq-multisig-not-yet', n[1].z_sendmany, t, [{'address': address, 'amount': 1}], 1, None, 'AllowFullyTransparent')
        assert_raises_rpc('pq-multisig-not-yet', z_mergetoaddress_call, n[1], [t], address)
        assert_raises_rpc('pqmultisig-not-active', n[0].pqmultisig_newtx, address, [{'address': n[0].getnewaddress(), 'amount': 1}])
        print('    REJECTED sendtoaddress, sendmany, z_sendmany, z_mergetoaddress (pq-multisig-not-yet), pqmultisig_newtx (not-active)')
        try:
            n[0].vault_list({'owner': address})
            raise AssertionError('vault_list took a multisig owner')
        except JSONRPCException as e:
            msg = e.error['message']
            assert 'owner' in msg or 'vault' in msg, msg
            print('    REJECTED vault_list naming rqk…: %s' % msg)
        assert_equal(n[0].validateaddress('yrk' + address[3:])['isvalid'], False)

    def fund(self, address):
        n = self.nodes
        print('from H_U: funded by sendtoaddress, z_sendmany and z_mergetoaddress')
        self.ecc_before = [n[i].z_gettotalbalance(1, True)['transparent_ecc'] for i in range(3)]
        n[0].sendtoaddress(address, 2)
        z_sendmany_wait(n[1], self.taddr_with_coins(n[1], 5), [{'address': address, 'amount': Decimal('1.5')}])
        t2 = n[2].getnewaddress()
        n[2].sendtoaddress(t2, 3)
        self.mine(1)
        opid = z_mergetoaddress_call(n[2], [t2], address)['opid']
        wait_and_assert_operationid_status(n[2], opid)
        self.mine(1)
        self.ms_total = None
        for i in range(3):
            lst = n[i].pqmultisig_list()
            assert_equal(len(lst), 1)
            e = lst[0]
            assert_equal(e['address'], address)
            assert_equal(e['utxocount'], 3)
            assert e['balance'] > Decimal('6.49') and e['balance'] < Decimal('6.5'), e
            assert_equal(e['unconfirmed'], 0)
            assert_equal(e['mykeys'], [self.keys[i]['address']])
            assert_equal(e['keys'], e['record']['keys'])
            self.ms_total = e['balance'] if self.ms_total is None else self.ms_total
            assert_equal(e['balance'], self.ms_total)
        print('    each wallet lists %s in 3 coins' % self.ms_total)

    def ruling(self, address):
        n = self.nodes
        print('the ruling: a multisig coin is post-quantum (FN-DSA-512) in every split')
        for i in range(3):
            w = n[i].z_gettotalbalance(1, True)
            s = n[i].z_gettotalbalance(1, False)
            assert_equal(Decimal(w['transparent']) - Decimal(s['transparent']), self.ms_total)
            assert_equal(Decimal(w['transparent_pq']) - Decimal(s['transparent_pq']), self.ms_total)
            assert_equal(by_scheme(w, 2, 'transparent_pq') - by_scheme(s, 2, 'transparent_pq'), self.ms_total)
            assert_equal(Decimal(w['transparent_ecc']), Decimal(s['transparent_ecc']))   # never ECC
            info = n[i].getwalletinfo()
            assert_equal(info['balance_pq'], sum(by_scheme(info, sch, 'balance_pq') for sch in (1, 2)))
            rows = [r for r in n[i].listreceivedbyaddress(1, False, True) if r['address'] == address]
            assert_equal(len(rows), 1)
            assert_equal((rows[0]['pqscheme'], rows[0]['involvesWatchonly']), (2, True))
            assert_equal(rows[0]['amount'], self.ms_total)
            assert not [r for r in n[i].listreceivedbyaddress(1, False, False) if r['address'] == address]
        print('    z_gettotalbalance(1, true): transparent_pq and FN-DSA-512 rise by %s, transparent_ecc does not;'
              ' listreceivedbyaddress shows pqscheme 2' % self.ms_total)

    def cosigner_key_paid(self):
        n = self.nodes
        print('someone pays a co-signer key\'s own address')
        key = self.keys[1]['address']
        before = Decimal(n[1].z_gettotalbalance(1)['transparent_pq'])
        bal_before = n[1].getbalance()
        n[0].sendtoaddress(key, Decimal('0.5'))
        self.mine(1)
        assert_equal(n[1].getbalance(), bal_before + Decimal('0.5'))
        assert_equal(Decimal(n[1].z_gettotalbalance(1)['transparent_pq']), before + Decimal('0.5'))
        listed = [e for src in n[1].listaddresses() for e in src.get('pq', []) if e['address'] == key]
        assert_equal(len(listed), 1)
        assert_equal(listed[0].get('cosignerkey'), True)
        rows = [r for r in n[1].listreceivedbyaddress(1) if r['address'] == key]
        assert_equal(rows[0].get('cosignerkey'), True)
        assert_equal(n[1].pqmultisig_list()[0]['balance'], self.ms_total)
        print('    spendable, marked cosignerkey, not in pqmultisig_list')
        txid = z_sendmany_wait(n[1], key, [{'address': n[1].getnewaddress(), 'amount': Decimal('0.4')}])
        self.mine(1)
        assert n[1].gettransaction(txid)['confirmations'] >= 1
        assert n[1].z_getbalance(key) < Decimal('0.1')   # the 0.5 coin is spent; its change came back to the key
        print('    and spent: %s' % txid)
        # The paid key counts as handed out: the next co-signer key is index 1 (it was 0 already).
        assert_equal(n[1].pqmultisig_newkey()['index'], 1)

    def export_import(self, address):
        n = self.nodes
        print('z_exportwallet, z_importwallet into an empty wallet')
        n[0].pqmultisig_newkey()   # a second key handed out, in no policy
        n[0].z_exportwallet('pqms')
        path = os.path.join(self.options.tmpdir, 'node0', 'pqms')
        with open(path) as f:
            text = f.read()
        assert 'pqmultisig=' in text and 'pqmultisigkey=2:0:' in text and 'pqmultisigkey=2:1:' in text, text[-2000:]
        assert 'pqmultisigkey=2:2:' not in text          # the look-ahead is not exported
        assert '# WARNING' not in text
        n5 = self.restart(5, wipe=True)
        assert_equal(n5.pqmultisig_list(), [])
        n5.z_importwallet(path)
        lst0, lst5 = n[0].pqmultisig_list(), n5.pqmultisig_list()
        for k in ('address', 'label', 'k', 'n', 'keys', 'mykeys', 'balance', 'utxocount', 'record'):
            assert_equal(lst5[0][k], lst0[0][k])
        for k in (self.keys[0], ):
            assert_equal(n5.pqmultisig_getkey(k['address'])['pubkey'], k['pubkey'])
        print('    the same policy (%s, balance %s), label and keys' % (lst5[0]['address'], lst5[0]['balance']))

    def restore(self, address, record):
        n = self.nodes
        print('restore node 2 from its seed: alone, then with the record')
        n[2].z_exportwallet('seed2')
        with open(os.path.join(self.options.tmpdir, 'node2', 'seed2')) as f:
            phrase = [l.split('"')[1] for l in f if 'recovery_phrase=' in l][0]
        n5 = self.restart(5, extra=['-mnemonicfile=' + self.phrase_file('seed2.txt', phrase), '-rescan'], wipe=True)
        assert_equal(n5.pqmultisig_list(), [])
        w = n5.z_gettotalbalance(1, True)
        assert_equal(Decimal(w['transparent']), Decimal(n5.z_gettotalbalance(1, False)['transparent']))
        print('    seed alone: no policy and no multisig balance (the record is needed: doc/pq-multisig.md)')
        r = n5.pqmultisig_import(json.dumps(record), 'restored', True, 0, 5)
        assert_equal((r['searched'], r['found'], r['mykeys']), (True, 1, [self.keys[2]['address']]))
        e = n5.pqmultisig_list()[0]
        assert_equal((e['balance'], e['utxocount'], e['mykeys']), (self.ms_total, 3, [self.keys[2]['address']]))
        assert_equal(n5.pqmultisig_newkey()['index'], 1)    # the seat (index 0) counts as handed out
        print('    with the record: balance %s, the seat found, the next co-signer key is index 1' % e['balance'])
        # A locked wallet imports the record without the search.
        n5.encryptwallet('pass')
        bitcoind_processes[5].wait()          # encryptwallet stops the node
        del bitcoind_processes[5]
        n5 = self.restart(5)
        lst = n5.pqmultisig_list()
        assert_equal(lst[0]['balance'], self.ms_total)
        record2 = n[0].pqmultisig_create(1, [self.keys[2]['address'], self.keys[0]['address']])['record']
        r = n5.pqmultisig_import(record2)
        assert_equal(r['searched'], False)
        assert 'locked' in r['warning'], r
        assert_raises_rpc('passphrase', n5.pqmultisig_newkey)
        print('    locked: imported, "%s"' % r['warning'])

    def beta6_opens(self):
        n = self.nodes
        if not self.beta6:
            print('beta6 opens the wallet: SKIPPED (no YCASHD_BETA6)')
            return
        print('6.25.0-beta6 opens a wallet with policies and co-signer keys')
        src = os.path.join(self.options.tmpdir, 'node0', 'regtest')
        stop_node(n[0], 0)
        saved = os.path.join(self.options.tmpdir, 'node0-saved')
        shutil.copytree(src, saved)

        def view(binary, beta6):
            node = start_node(0, self.options.tmpdir, self.node_args(0, beta6=beta6), binary=binary)
            out = (node.getbalance(), node.z_gettotalbalance(1)['total'], node.getnewaddress('', 'pq'), node.getnewaddress('', 'pqslh'))
            stop_node(node, 0)
            return out

        seven = view(None, False)
        shutil.rmtree(src)
        shutil.copytree(saved, src)
        six = view(self.beta6, True)
        assert_equal(six, seven)
        print('    the same balances and next receive addresses in beta6 and beta7: %s, %s' % (six[2], six[3]))
        n0 = self.restart(0)    # the file beta6 wrote
        lst = n0.pqmultisig_list()
        assert_equal(len(lst), 1)
        assert_equal(lst[0]['mykeys'], [self.keys[0]['address']])
        assert_equal(lst[0]['balance'], self.ms_total)
        assert_equal(n0.pqmultisig_getkey(self.keys[0]['address'])['pubkey'], self.keys[0]['pubkey'])
        assert_equal(n0.pqmultisig_newkey()['index'], 2)   # the co-signer counter survived beta6
        print('    after beta6 the records, the key and the co-signer counter are all there')


if __name__ == '__main__':
    PQMultisigWalletTest().main()
