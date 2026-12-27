#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Building and co-signing Falcon multisig payments (beta7 MS-6b; workspace docs/plans/yellowback-pq-multisig-spec.md 3.4,
4.3, 4.4, docs/plans/beta7/sections/falcon-multisig.md MS-6b).

Every node runs with the regtest test option -pqmultisigforms (the switch the release flips is not flipped here).

    PQREADY 5, Falcon 10, first use H_U 140, Vault 280 (a branch change for the signatures)

- three wallets share a 2-of-3: each pair of wallets spends (newtx, decode, sign, combine, finalize, send, mined);
  change is the last output, to the same address; newtx locks its coins until the spend
- sign twice: nothing added, the container unchanged; more than k may sign
- 5-of-16, one input and two outputs: the signed transaction is 8,552 bytes (spec 3.4)
- REJECTED: one signer alone (pqmultisig-incomplete); k = 6 at create; a false amount (decode and sign:
  pqmultisig-amount-mismatch); a coin the node does not know (pqmultisig-amounts-unknown); an expired container (sign and
  finalize); signing after a branch change; newtx too close to an upgrade; an expirydelta out of range; 41 inputs of a
  5-of-16 (pqmultisig-too-many-inputs); a wallet without a key (pqmultisig-no-key) or without the policy
  (pqmultisig-unknown-policy); a locked wallet
- the locks end at the expiry height

    ZCASHD=<ycashd> python qa/rpc-tests/pq_multisig_sign.py --tmpdir=<dir>
"""

import base64
import hashlib
import json
import struct
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, VAULT_BRANCH_ID, assert_equal, bitcoind_processes, connect_nodes_bi, nuparams, start_node, stop_node,
    sync_blocks, sync_mempools,
)

PQ_H, FALCON_H, H_U, VAULT_H = 5, 10, 140, 280
COIN = Decimal('1')


def assert_raises_rpc(substr, fn, *args):
    try:
        fn(*args)
    except JSONRPCException as e:
        assert substr in e.error['message'], (substr, e.error['message'])
        return e.error
    raise AssertionError('no error, expected %r' % substr)


def read_compact(b, i):
    c = b[i]
    if c < 253:
        return c, i + 1
    if c == 253:
        return struct.unpack_from('<H', b, i + 1)[0], i + 3
    if c == 254:
        return struct.unpack_from('<I', b, i + 1)[0], i + 5
    return struct.unpack_from('<Q', b, i + 1)[0], i + 9


class Container(object):
    """Enough of the container format (spec 4.4) to change a field and write the checksum again."""

    def __init__(self, text):
        self.b = bytearray(base64.b64decode(text))
        i = 10
        txlen, i = read_compact(self.b, i)
        self.tx_at = i
        nvin, j = read_compact(self.b, i + 8)          # header, version group, then the inputs
        self.nvin = nvin
        self.vin_at = j                                # the first prevout
        i += txlen
        plen, i = read_compact(self.b, i)
        i += plen
        self.amounts_at = i

    def set_amount(self, n, zat):
        struct.pack_into('<q', self.b, self.amounts_at + 8 * n, zat)
        return self

    def set_prevout_hash(self, n, h):
        at = self.vin_at + n * (32 + 4 + 1 + 4)
        self.b[at:at + 32] = h
        return self

    def text(self):
        body = bytes(self.b[:-32])
        return base64.b64encode(body + hashlib.sha256(body).digest()).decode()


class PQMultisigSignTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 4
        self.setup_clean_chain = True

    def node_args(self, i):
        return [nuparams(PQREADY_BRANCH_ID, PQ_H), nuparams(VAULT_BRANCH_ID, VAULT_H), '-pqfalconheight=%d' % FALCON_H,
                '-pqfeaturesuseheight=%d' % H_U, '-pqmultisigforms', '-experimentalfeatures', '-developerencryptwallet']

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i)) for i in range(self.num_nodes)]
        for i in range(1, self.num_nodes):
            connect_nodes_bi(self.nodes, 0, i)
        self.is_network_split = False

    def mine(self, n=1):
        sync_mempools(self.nodes)
        self.nodes[0].generate(n)
        sync_blocks(self.nodes)

    def mine_to(self, h):
        self.mine(h - self.nodes[0].getblockcount())

    def locked(self, node):
        return set((u['txid'], u['vout']) for u in node.listlockunspent())

    def run_test(self):
        n = self.nodes
        print('chain: PQREADY %d, Falcon %d, H_U %d, Vault %d' % (PQ_H, FALCON_H, H_U, VAULT_H))
        self.mine(125)
        for i in (1, 2, 3):
            n[0].sendtoaddress(n[i].getnewaddress(), 10)
        self.mine(1)
        keys = [n[i].pqmultisig_newkey() for i in range(3)]
        made = n[0].pqmultisig_create(2, [k['address'] for k in keys])
        self.addr, record = made['address'], made['record']
        for i in range(3):
            n[i].pqmultisig_import(record)
        assert_raises_rpc('pqmultisig-k-not-relayable', n[0].pqmultisig_create, 6, [n[0].pqmultisig_newkey()['address'] for _ in range(6)])
        print('    REJECTED k = 6 at create (pqmultisig-k-not-relayable)')
        self.mine_to(H_U)
        for _ in range(6):
            n[0].sendtoaddress(self.addr, 1)
        self.mine(1)
        assert_equal(n[1].pqmultisig_list()[0]['utxocount'], 6)
        self.pending = []

        self.pair(maker=0, signers=(0, 1))
        self.pair(maker=1, signers=(0, 2), combine=True)
        self.pair(maker=2, signers=(1, 2))
        self.refusals()
        self.five_of_sixteen()
        self.expiry()
        self.branch_change()
        self.locked_wallet()

    # ------------------------------------------------------------------ the parts

    def pair(self, maker, signers, combine=False):
        n = self.nodes
        payee = n[3].getnewaddress('', 'pq')
        print('a payment made by wallet %d, signed by %d and %d%s' % (maker, signers[0], signers[1], ', combined' if combine else ''))
        before = n[maker].pqmultisig_list()[0]['balance']
        r = n[maker].pqmultisig_newtx(self.addr, [{'address': payee, 'amount': Decimal('0.3')}])
        assert_equal((r['need'], r['have'], len(r['inputs'])), (2, 0, 1))
        assert_equal(r['expiryheight'], min(n[0].getblockcount() + 1 + 1152, VAULT_H - 1))   # below the next upgrade
        op = (r['inputs'][0]['txid'], r['inputs'][0]['vout'])
        assert op in self.locked(n[maker])
        for i in range(3):
            d = n[i].pqmultisig_decode(r['container'])
            assert_equal((d['amounts'], d['address'], d['have'], d['need'], d['complete']), ('checked', self.addr, 0, 2, False))
            assert_equal([o['ismultisigchange'] for o in d['outputs']], [False, True])   # change last, same address
            assert_equal(d['outputs'][1]['address'], self.addr)
            assert_equal(d['fee'], r['fee'])
            assert_equal(d['outputs'][0]['amount'] + d['outputs'][1]['amount'] + d['fee'], r['inputs'][0]['amount'])
        # A second payment does not take the locked coin.
        r2 = n[maker].pqmultisig_newtx(self.addr, [{'address': payee, 'amount': Decimal('0.1')}], {'expirydelta': 4})
        assert (r2['inputs'][0]['txid'], r2['inputs'][0]['vout']) != op
        a, b = signers
        if combine:
            sa = n[a].pqmultisig_sign(r['container'])
            sb = n[b].pqmultisig_sign(r['container'])
            assert_equal((sa['added'], sa['have'], sa['complete']), (1, 1, False))
            assert_raises_rpc('pqmultisig-incomplete', n[a].pqmultisig_finalize, sa['container'])
            c1 = n[maker].pqmultisig_combine([sa['container'], sb['container']])
            c2 = n[maker].pqmultisig_combine([sb['container'], sa['container']])
            assert_equal(c1, c2)
            full = c1['container']
            assert_equal((c1['have'], c1['complete']), (2, True))
        else:
            sa = n[a].pqmultisig_sign(r['container'])
            assert_equal((sa['added'], sa['have'], sa['need'], sa['complete']), (1, 1, 2, False))
            assert_raises_rpc('pqmultisig-incomplete', n[a].pqmultisig_finalize, sa['container'])
            print('    REJECTED one signer alone (pqmultisig-incomplete)')
            again = n[a].pqmultisig_sign(sa['container'])
            assert_equal((again['added'], again['container']), (0, sa['container']))
            sb = n[b].pqmultisig_sign(sa['container'])
            assert_equal((sb['added'], sb['have'], sb['complete']), (1, 2, True))
            full = sb['container']
        third = [i for i in range(3) if i not in signers][0]
        more = n[third].pqmultisig_sign(full)                 # more than k may sign
        assert_equal((more['added'], more['have']), (1, 3))
        f = n[maker].pqmultisig_finalize(more['container'], True)
        assert_equal((f['complete'], f['sent'], f['size']), (True, True, 3410))
        self.mine(1)
        assert n[maker].gettransaction(f['txid'])['confirmations'] == 1
        assert_equal(n[3].getreceivedbyaddress(payee), Decimal('0.3'))
        after = n[maker].pqmultisig_list()[0]['balance']
        assert_equal(after, before - Decimal('0.3') - r['fee'])
        assert op not in self.locked(n[maker])
        print('    sent %s, %d bytes, fee %s; the lock ended with the spend' % (f['txid'], f['size'], r['fee']))
        self.pending.append((maker, (r2['inputs'][0]['txid'], r2['inputs'][0]['vout'])))   # expires in 4 blocks

    def refusals(self):
        n = self.nodes
        print('refusals of sign, decode and newtx')
        payee = n[3].getnewaddress('', 'pq')
        r = n[0].pqmultisig_newtx(self.addr, [{'address': payee, 'amount': Decimal('0.2')}])
        c = Container(r['container'])
        false = Container(r['container']).set_amount(0, int(r['inputs'][0]['amount'] * 100000000) + 50000000).text()
        assert_raises_rpc('pqmultisig-amount-mismatch', n[1].pqmultisig_decode, false)
        assert_raises_rpc('pqmultisig-amount-mismatch', n[1].pqmultisig_sign, false)
        print('    REJECTED a false amount: decode and sign (pqmultisig-amount-mismatch)')
        unknown = Container(r['container']).set_prevout_hash(0, bytes(range(32))).text()
        assert_equal(n[1].pqmultisig_decode(unknown)['amounts'], 'unknown')
        assert_raises_rpc('pqmultisig-amounts-unknown', n[1].pqmultisig_sign, unknown)
        print('    REJECTED a coin the node does not know (pqmultisig-amounts-unknown)')
        assert_raises_rpc('pqmultisig-no-key', n[3].pqmultisig_sign, r['container'])
        assert_raises_rpc('pqmultisig-unknown-policy', n[3].pqmultisig_newtx, self.addr, [{'address': payee, 'amount': 1}])
        for delta in (3, 34561):
            assert_raises_rpc('pqmultisig-expirydelta-out-of-range', n[0].pqmultisig_newtx, self.addr,
                              [{'address': payee, 'amount': 1}], {'expirydelta': delta})
        assert_raises_rpc('Insufficient funds', n[0].pqmultisig_newtx, self.addr, [{'address': payee, 'amount': 100}])
        print('    REJECTED no key, no policy, expirydelta 3 and 34561, more than the address holds')
        # Freeing the coin early with lockunspent: it is offered again.
        n[0].lockunspent(True, [{'txid': i['txid'], 'vout': i['vout']} for i in r['inputs']])
        assert not self.locked(n[0]) & set((i['txid'], i['vout']) for i in r['inputs'])

    def five_of_sixteen(self):
        n = self.nodes
        print('5-of-16: the size of spec 3.4, and the input limit')
        keys = [n[0].pqmultisig_newkey()['address'] for _ in range(16)]
        made = n[0].pqmultisig_create(5, keys)
        addr = made['address']
        assert_equal(made['spendsize'], 8435)
        n[0].pqmultisig_import(made['record'], 'big', False)
        n[1].pqmultisig_import(made['record'], 'big', False)
        n[0].sendtoaddress(addr, 1)
        self.mine(1)
        payee = n[3].getnewaddress('', 'pq')
        r = n[0].pqmultisig_newtx(addr, [{'address': payee, 'amount': Decimal('0.5')}])
        assert_raises_rpc('pqmultisig-no-key', n[1].pqmultisig_sign, r['container'])
        s = n[0].pqmultisig_sign(r['container'])
        assert_equal((s['added'], s['have'], s['need'], s['complete']), (16, 16, 5, True))
        f = n[0].pqmultisig_finalize(s['container'], True)
        assert_equal(f['size'], 8552)
        self.mine(1)
        assert_equal(n[3].getreceivedbyaddress(payee), Decimal('0.5'))
        print('    5-of-16 with one input and two outputs: %d bytes, mined' % f['size'])
        for i in range(41):
            n[2].sendtoaddress(addr, Decimal('0.01'))
            if i % 10 == 9:
                self.mine(1)       # short chains of unconfirmed spends: each batch relays and confirms
        self.mine(1)
        # the change of the spend above (about 0.5) and 41 coins of 0.01: 40 cannot pay 0.885 and its fee, 42 could
        assert_raises_rpc('pqmultisig-too-many-inputs', n[0].pqmultisig_newtx, addr, [{'address': payee, 'amount': Decimal('0.885')}])
        coins = [{'txid': u['txid'], 'vout': u['vout']} for u in n[0].listunspent(1, 9999999, [addr])]
        assert len(coins) >= 41, len(coins)
        assert_raises_rpc('pqmultisig-too-many-inputs', n[0].pqmultisig_newtx, addr,
                          [{'address': payee, 'amount': Decimal('0.1')}], {'inputs': coins[:41]})
        r40 = n[0].pqmultisig_newtx(addr, [{'address': payee, 'amount': Decimal('0.1')}], {'inputs': coins[:40]})
        assert_equal(len(r40['inputs']), 40)
        n[0].lockunspent(True, coins[:40])
        print('    REJECTED 41 inputs of a 5-of-16 (pqmultisig-too-many-inputs); 40 are taken')

    def expiry(self):
        n = self.nodes
        print('an expired container, and the end of its lock')
        r = n[0].pqmultisig_newtx(self.addr, [{'address': n[3].getnewaddress('', 'pq'), 'amount': Decimal('0.2')}], {'expirydelta': 4})
        op = (r['inputs'][0]['txid'], r['inputs'][0]['vout'])
        assert op in self.locked(n[0])
        s = n[1].pqmultisig_sign(r['container'])
        s = n[2].pqmultisig_sign(s['container'])
        self.mine(r['expiryheight'] - n[0].getblockcount())
        assert_raises_rpc('pqmultisig-expired', n[1].pqmultisig_sign, r['container'])
        assert_raises_rpc('pqmultisig-expired', n[0].pqmultisig_finalize, s['container'])
        assert op not in self.locked(n[0])
        for maker, op2 in self.pending:
            assert op2 not in self.locked(n[maker]), (maker, op2)   # the second payments of pair() expired long ago
        print('    REJECTED sign and finalize after the expiry height %d; the coin is free again' % r['expiryheight'])

    def branch_change(self):
        n = self.nodes
        print('the branch ID changes at the Vault height')
        self.mine_to(VAULT_H - 30)
        payee = n[3].getnewaddress('', 'pq')
        r = n[0].pqmultisig_newtx(self.addr, [{'address': payee, 'amount': Decimal('0.2')}])
        assert_equal(r['expiryheight'], VAULT_H - 1)     # at most one below the next upgrade
        assert_equal(n[1].pqmultisig_decode(r['container'])['branchid'], '%08x' % PQREADY_BRANCH_ID)
        self.mine_to(VAULT_H - 4)
        assert_raises_rpc('pqmultisig-branch-changed', n[0].pqmultisig_newtx, self.addr, [{'address': payee, 'amount': Decimal('0.1')}])
        print('    REJECTED newtx with less than 4 blocks before the upgrade (pqmultisig-branch-changed)')
        self.mine_to(VAULT_H)
        assert_raises_rpc('pqmultisig-branch-changed', n[1].pqmultisig_sign, r['container'])
        print('    REJECTED signing after the branch change (pqmultisig-branch-changed)')
        r = n[0].pqmultisig_newtx(self.addr, [{'address': payee, 'amount': Decimal('0.2')}])
        assert_equal(n[1].pqmultisig_decode(r['container'])['branchid'], '%08x' % VAULT_BRANCH_ID)
        s = n[2].pqmultisig_sign(n[1].pqmultisig_sign(r['container'])['container'])
        f = n[0].pqmultisig_finalize(s['container'], True)
        self.mine(1)
        assert_equal(n[0].gettransaction(f['txid'])['confirmations'], 1)
        print('    after the upgrade a new payment under the Vault branch ID is signed and mined')
        self.after_vault = n[0].pqmultisig_newtx(self.addr, [{'address': payee, 'amount': Decimal('0.1')}])

    def locked_wallet(self):
        n = self.nodes
        print('a locked wallet does not sign')
        n[2].encryptwallet('pass')
        bitcoind_processes[2].wait()          # encryptwallet stops the node
        n[2] = start_node(2, self.options.tmpdir, self.node_args(2))
        connect_nodes_bi(self.nodes, 0, 2)
        sync_blocks(self.nodes)
        assert_raises_rpc('walletpassphrase', n[2].pqmultisig_sign, self.after_vault['container'])
        n[2].walletpassphrase('pass', 60)
        s = n[2].pqmultisig_sign(self.after_vault['container'])
        assert_equal(s['added'], 1)
        print('    REJECTED while locked; signed after walletpassphrase')


if __name__ == '__main__':
    PQMultisigSignTest().main()
