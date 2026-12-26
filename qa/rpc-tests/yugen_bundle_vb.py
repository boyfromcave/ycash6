#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Yugen bundle VB records on regtest (spec 0.5.4 §15.1, §15.5, §15.6 B6 and B9).

TEST-ONLY PROOFS, as yugen_bundle.py (-yugenteststubproofs; the helper's `testbundle` builds the
bundle). The deposit signature is real: dep_sighash is computed here from the spec (§15.5) with the
transfer hash the helper reports, and signed with the key of a P2PKH coin of node 0's wallet.

- the pool is funded by one leaf deposit (yewd-yugen), so the withdrawal's value is there;
- a bundle of a deposit (one 3-YEC P2PKH coin: 2.5 YEC into the pool, 0.5 YEC change) and a
  withdrawal (1 YEC to a P2PKH script) is refused with a broken deposit signature
  (bad-yugen-bundle-deposit-script), then accepted by submitbundle, put in the template and mined;
- both nodes: the coin is spent, the outputs exist at the bundle's txid, index 0 the change and
  index 1 the withdrawal; the pool balance moved by 2.5 - 1 YEC less the two fees;
- the withdrawal output is spent by an ordinary transaction (it is a coin like any other);
- a transaction spending a coin that a pooled bundle deposits is refused
  (bad-yugen-bundle-deposit-in-mempool);
- disconnecting the bundle's block (invalidateblock) restores the coin and removes the outputs;
  reconsiderblock connects it again;
- node 1 runs -insightexplorer: its address index debits the deposited coin's address and credits the
  record outputs' addresses (getaddressbalance), and a disconnect undoes both;
- node 1, restarted without its Yugen state file, replays the chain (the applied masks come from
  the block undo data) to the same pool state;
- node 0's wallet reads the bundle's records (doc/yugen-bundler-first.md, "Wallet"): the deposited coin
  is spent and the change and the withdrawal are its coins; a disconnect gives the coin back and
  removes them, a reconnect and a restart (the view kept in wallet.dat) show them again, and the
  change is spent by a transaction the wallet signs;
- yugen_checktransfer's shared refusal codes for what needs no leaf proofs: `malformed`.
"""

import hashlib
import json
import os
import struct
import time

from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal, start_node, stop_node, connect_nodes_bi, sync_blocks, sync_mempools
from test_framework.vault import ecdsa_sign_der
from test_framework.yellowback_model import base58check_decode

from yugen_bundle import ACT, ARGS, YUGEN_BRANCH_ID, YugenBundleTest, bundle_tx, compact


def wallet_coins(node, want=None):
    """The wallet's unspent transparent coins {(txid, n): amount}; with `want`, polled until want(coins) holds
    (the wallet reads a block on its notifier thread) or 20 s pass."""
    for _ in range(80):
        coins = {(u['txid'], u['vout']): u['amount'] for u in node.listunspent(0)}
        if want is None or want(coins):
            break
        time.sleep(0.25)
    return coins

COIN = 100000000
FEE = 100000   # fee class 0 (BASE_FEE), no LEAFFEE in a bundle


def H(dom, *parts):
    """§3: SHAKE256 over "Yg" 0x00 dom || parts, 32 bytes."""
    return hashlib.shake_256(b'Yg\x00' + bytes([dom]) + b''.join(parts)).digest(32)


def Hvar(dom, data):
    return H(dom, struct.pack('<Q', len(data)), data)


def dep_sighash(branch_id, network, th, prevouts, k, amount, script_code):
    """§15.5 dep_sighash; prevouts as (txid in serialization order, index)."""
    ser = [t + struct.pack('<I', i) for t, i in prevouts]
    return H(0x89, struct.pack('<I', branch_id), bytes([network]), th, Hvar(0x87, b''.join(ser)),
             struct.pack('<I', k), ser[k], struct.pack('<Q', amount), Hvar(0x88, script_code))


def push(b):
    assert len(b) < 76
    return bytes([len(b)]) + b


def vout(outs):
    return (compact(len(outs)) + b''.join(struct.pack('<Q', v) + compact(len(s)) + s for v, s in outs)).hex()


class YugenBundleVbTest(YugenBundleTest):
    def make_vb(self, node, records, seed):
        h = node.getblockcount() + 1
        ha = (h - 1) // 16 * 16
        a = node.yugen_getanchor(ha)
        req = {'anchor': {'slot': (ha // 16) & 0xff, 'anchor_root': a['root'], 'reg_root': self.reg,
                          'block_hash': a['block_hash']},
               'n': 0, 'seed': seed, 'payee': '', 'branch_id': YUGEN_BRANCH_ID, 'network': 2,
               'height': h, 'activation': ACT, 'records': records}
        path = os.path.join(self.options.tmpdir, 'tbvb.json')
        with open(path, 'w') as f:
            json.dump(req, f)
        b, pa, pb, hashes = self.helper('testbundle', path).split()
        return bytes.fromhex(b), pa, pb, [bytes.fromhex(x) for x in hashes.split(',')]

    @property
    def args1(self):
        """Node 1 runs the insight explorer indexes in this test only (subclasses restart it with ARGS)."""
        return ARGS + ['-experimentalfeatures', '-insightexplorer', '-txindex'] if type(self) is YugenBundleVbTest else ARGS

    @staticmethod
    def balance(node, addr):
        b = node.getaddressbalance({'addresses': [addr]})
        return b['balance'], b['received']

    def coin(self, node, amount):
        """A P2PKH coin of `amount` YEC at a fresh wallet address, mined: (txid, n, script, secret)."""
        addr = node.getnewaddress()
        secret = base58check_decode(node.dumpprivkey(addr))[1:33]
        script = bytes.fromhex(node.validateaddress(addr)['scriptPubKey'])
        txid = node.sendtoaddress(addr, amount)
        self.coin_addr = addr
        node.generate(1)
        tx = node.getrawtransaction(txid, 1)
        n = [o['n'] for o in tx['vout'] if o['scriptPubKey']['hex'] == script.hex()][0]
        return txid, n, script, secret

    def vb_bundle(self, node, coin, change_script, payee_script, seed, break_sig=False):
        txid, n, script, secret = coin
        records = [{'vb': -250000000, 'vout': vout([(50000000, change_script)]),
                    'vin': [{'txid': bytes.fromhex(txid)[::-1].hex(), 'index': n, 'script_sig': ''}]},
                   {'vb': 100000000, 'vout': vout([(100000000, payee_script)])}]
        _, _, _, hashes = self.make_vb(node, records, seed)
        prev = [(bytes.fromhex(txid)[::-1], n)]
        d = dep_sighash(YUGEN_BRANCH_ID, 2, hashes[0], prev, 0, 3 * COIN, script)
        sig = ecdsa_sign_der(secret, d) + b'\x01'
        if break_sig:
            sig = sig[:-2] + bytes([sig[-2] ^ 1]) + sig[-1:]
        records[0]['vin'][0]['script_sig'] = (push(sig) + push(self.pubkey(secret))).hex()
        b, pa, pb, hashes2 = self.make_vb(node, records, seed)
        assert hashes2 == hashes   # the transfer hash does not cover the script signatures
        return b, pa, pb

    def check_yugen_object(self, node, tip, txid, coin, change_addr, payee_addr, pa, pb):
        """The read-only `yugen` object (doc/yugen-node.md Y-RPC-TX) of the mined bundle and of the pool's
        funding leaf: getrawtransaction and getblock 2 agree and carry what the node knows; decoderawtransaction
        reads the bytes only."""
        h = node.getblock(tip)['height']
        bd = [x for x in node.yugen_getblockdata(h)['bundles'] if x['txid'] == txid][0]
        raw = node.getrawtransaction(txid, 1)
        y = raw['yugen']
        yb = [t for t in node.getblock(tip, 2)['tx'] if t['txid'] == txid][0]['yugen']
        yd = node.decoderawtransaction(raw['hex'])['yugen']
        self.check('yugen object: getblock 2 equals getrawtransaction', yb == y, str((yb, y)))
        dep, wd = y['records']
        got = (y['kind'], y['transfers'], y['applied'], y['skipped_fee_zat'], y['fee_zat'], y['statement'],
               y['proof_a_bytes'], y['proof_b_bytes'], y['weight'])
        want = ('bundle', 2, 2, 0, bd['fee_zat'], bd['stmt'], bd['proof_a_bytes'], bd['proof_b_bytes'],
                raw['size'] + bd['proof_a_bytes'] + bd['proof_b_bytes'])
        self.check('yugen object: the bundle as yugen_getblockdata has it', got == want, str((got, want)))
        self.check('yugen object: the proofs as submitted', (y['proof_a_bytes'], y['proof_b_bytes']) == (len(pa) // 2, len(pb) // 2),
                   str((y['proof_a_bytes'], y['proof_b_bytes'], len(pa) // 2, len(pb) // 2)))
        got = (dep['kind'], dep['applied'], dep['amount_zat'], dep['anchor_height'], dep['nullifiers'][0],
               [(i['txid'], i['vout'], i['address'], i['value_zat']) for i in dep['inputs']],
               [(o['value_zat'], o['address']) for o in dep['outputs']])
        want = ('deposit', True, 250000000 - FEE, (h - 1) // 16 * 16, bd['nf1'][0],
                [(coin[0], coin[1], self.coin_addr, 3 * COIN)], [(50000000, change_addr)])
        self.check('yugen object: the deposit record, its coin and its change', got == want, str((got, want)))
        got = (wd['kind'], wd['amount_zat'], [(o['value_zat'], o['address']) for o in wd['outputs']], wd['inputs'])
        self.check('yugen object: the withdrawal record', got == ('withdrawal', 100000000, [(100000000, payee_addr)], []), str(got))
        got = (yd['statement'], yd['applied'], yd['skipped_fee_zat'], yd['proof_a_bytes'], yd['weight'],
               yd['records'][0]['anchor_height'], yd['records'][0]['inputs'][0]['address'], yd['records'][0]['applied'])
        self.check('decoderawtransaction: the bytes only', got == (None,) * 8, str(got))
        self.check('decoderawtransaction: the same records otherwise',
                   [r['nullifiers'] for r in yd['records']] == [r['nullifiers'] for r in y['records']])
        # The funding leaf deposit (fund_pool), mined in an earlier block.
        leaf = None
        for bh in range(h - 1, h - 6, -1):
            for t in node.getblock(str(bh), 2)['tx']:
                if 'yugen' in t:
                    leaf = t
        lt = node.getrawtransaction(leaf['txid'], 1)
        lh = lt['height']
        y = lt['yugen']
        got = (y['kind'], y['weight'], y['anchor_height'] is not None and y['anchor_height'] % 16 == 0 and y['anchor_height'] < lh,
               y['amount_zat'] == -y['value_balance_zat'] - y['fee_zat'], y['proof_a_bytes'] > 0, y == leaf['yugen'])
        self.check('yugen object: the funding leaf deposit', got == ('leaf-deposit', lt['size'], True, True, True, True), str(got))
        self.check('a transaction that is not Yugen has no yugen object', 'yugen' not in node.getrawtransaction(coin[0], 1))

    @staticmethod
    def pubkey(secret):
        from test_framework.vault import pubkey_of
        return pubkey_of(secret)

    def run_test(self):
        n0, n1 = self.nodes
        self.results = []
        self.reg = self.helper('regroot')
        n0.generate(140)
        sync_blocks([n0, n1])
        self.fund_pool(n0, n1, 5)

        coin = self.coin(n0, 3)
        coin_height = n0.getblockcount()
        change_addr, payee_addr = n0.getnewaddress(), n0.getnewaddress()
        change = bytes.fromhex(n0.validateaddress(change_addr)['scriptPubKey'])
        payee = bytes.fromhex(n0.validateaddress(payee_addr)['scriptPubKey'])
        sync_blocks([n0, n1])
        assert_equal(self.balance(n1, self.coin_addr), (3 * COIN, 3 * COIN))

        bad, pa, pb = self.vb_bundle(n0, coin, change, payee, 41, break_sig=True)
        self.refused(n0, bundle_tx(bad), [pa, pb], 'bad-yugen-bundle-deposit-script')

        b, pa, pb = self.vb_bundle(n0, coin, change, payee, 41)
        r = n0.submitbundle({'tx': bundle_tx(b), 'proofs': [pa, pb]})
        txid = r['txid']
        assert_equal(r['transfers'], 2)
        assert txid in n0.getrawmempool()
        # The coin the pooled bundle deposits is not spent by another pooled transaction.
        raw = n0.createrawtransaction([{'txid': coin[0], 'vout': coin[1]}], {n0.getnewaddress(): 2.9999})
        signed = n0.signrawtransaction(raw)['hex']
        try:
            n0.sendrawtransaction(signed)
            msg = 'accepted'
        except JSONRPCException as e:
            msg = e.error['message']
        self.check('a coin a pooled bundle deposits is not spent again in the pool', 'bad-yugen-bundle-deposit-in-mempool' in msg, msg)

        # The pooled bundle's yugen object: anchors at the next block, the submitted proofs, no mask.
        h_next = n0.getblockcount() + 1
        y = n0.getrawtransaction(txid, 1)['yugen']
        got = (y['applied'], y['statement'], y['skipped_fee_zat'], y['proof_a_bytes'], y['proof_b_bytes'],
               y['records'][0]['applied'], y['records'][0]['anchor_height'], y['fee_zat'])
        want = (None, None, None, len(pa) // 2, len(pb) // 2, None, (h_next - 1) // 16 * 16, 2 * FEE)
        self.check('yugen object of a pooled bundle', got == want, str((got, want)))
        t = n0.getblocktemplate()
        assert txid in [e['hash'] for e in t['transactions']]
        before = n0.yugen_getinfo()['pool_balance_zat']
        tip = n0.generate(1)[0]
        sync_blocks([n0, n1])
        assert txid in n0.getblock(tip)['tx']
        for node in (n0, n1):
            assert node.gettxout(coin[0], coin[1]) is None, 'deposited coin not spent'
            c, w = node.gettxout(txid, 0), node.gettxout(txid, 1)
            assert c and w, (c, w)
            assert_equal((c['valueZat'] if 'valueZat' in c else int(round(c['value'] * COIN)), c['scriptPubKey']['hex']),
                         (50000000, change.hex()))
            assert_equal((w['valueZat'] if 'valueZat' in w else int(round(w['value'] * COIN)), w['scriptPubKey']['hex']),
                         (100000000, payee.hex()))
            assert node.gettxout(txid, 2) is None
        after = n0.yugen_getinfo()['pool_balance_zat']
        assert_equal(after - before, 250000000 - 100000000 - 2 * FEE)
        assert_equal(n1.yugen_getinfo()['pool_balance_zat'], after)
        assert_equal(n1.yugen_getinfo()['root'], n0.yugen_getinfo()['root'])
        self.check('deposit and withdrawal applied: coin spent, outputs 0 and 1 created on both nodes', True)
        mined = lambda u: (coin[0], coin[1]) not in u and (txid, 0) in u and (txid, 1) in u
        u = wallet_coins(n0, mined)
        self.check('wallet: the deposited coin spent, the change and the withdrawal its coins', mined(u), str(u))
        self.check('wallet: the bundle is a wallet transaction', n0.gettransaction(txid)['txid'] == txid)

        # yugen_checktransfer: refusals carry the shared codes (`<code>: <reason>`).
        for hexed, want in (('00', 'malformed: TX decode failed'), (bundle_tx(b), 'malformed: not a Yugen leaf transaction')):
            try:
                n0.yugen_checktransfer({'tx': hexed, 'route': 'deposit'})
                got = None
            except JSONRPCException as e:
                got = (e.error['code'], e.error['message'])
            self.check('checktransfer refusal code: ' + want, got == (-26, want), str(got))
        self.check_yugen_object(n1, tip, txid, coin, change_addr, payee_addr, pa, pb)
        # The address index (node 1, -insightexplorer) sees the bundle's coin movements.
        got = (self.balance(n1, self.coin_addr), self.balance(n1, change_addr), self.balance(n1, payee_addr))
        self.check('address index: the deposit debited, the record outputs credited',
                   got == ((0, 3 * COIN), (50000000, 50000000), (100000000, 100000000)), str(got))
        spent = n1.getspentinfo({'txid': coin[0], 'index': coin[1]})
        self.check('spent index: the deposited coin spent by the bundle', spent['txid'] == txid, str(spent))
        utx = n1.getaddressutxos({'addresses': [payee_addr]})
        self.check('address index: the withdrawal is an unspent output of the bundle',
                   [(u['txid'], u['outputIndex']) for u in utx] == [(txid, 1)], str(utx))

        # The withdrawal output is an ordinary coin.
        raw = n0.createrawtransaction([{'txid': txid, 'vout': 1}], {n0.getnewaddress(): 0.9999})
        prevtx = [{'txid': txid, 'vout': 1, 'scriptPubKey': payee.hex(), 'amount': 1}]
        signed = n0.signrawtransaction(raw, prevtx)
        assert signed['complete'], signed
        spend = n0.sendrawtransaction(signed['hex'])
        sync_mempools([n0, n1])
        n0.generate(1)
        sync_blocks([n0, n1])
        assert n1.gettxout(txid, 1) is None and n1.getrawtransaction(spend, 1)['confirmations'] == 1
        self.check('the withdrawal output is spent by an ordinary transaction', True)
        u = wallet_coins(n0, lambda u: (txid, 1) not in u)
        self.check('wallet: the withdrawal output spent', (txid, 1) not in u and (txid, 0) in u, str(u))

        # B9: disconnecting the bundle's block restores the coin and removes the outputs.
        n0.invalidateblock(tip)
        # Off the active chain: anchors at the block's height, its proofs, no applied mask.
        side = n0.getrawtransaction(txid, 1, tip)
        y = side['yugen']
        got = (side['in_active_chain'], y['applied'], y['statement'], y['records'][0]['applied'],
               y['records'][0]['anchor_height'], y['proof_a_bytes'])
        hb = n0.getblockheader(tip)['height']
        want = (False, None, None, None, (hb - 1) // 16 * 16, len(pa) // 2)
        self.check('yugen object in a block off the active chain', got == want, str((got, want)))
        restored = n0.gettxout(coin[0], coin[1], True)
        self.check('disconnect: the deposited coin is back', restored is not None, str(restored))
        self.check('disconnect: the outputs are gone', n0.gettxout(txid, 0, False) is None)
        back = lambda u: (coin[0], coin[1]) in u and (txid, 0) not in u
        u = wallet_coins(n0, back)
        self.check('wallet after a disconnect: the coin back, the change gone', back(u), str(u))
        assert_equal(n0.yugen_getinfo()['pool_balance_zat'], before)
        n0.reconsiderblock(tip)
        sync_blocks([n0, n1])
        self.check('reconnect: the outputs are back', n0.gettxout(txid, 0) is not None and n0.gettxout(coin[0], coin[1]) is None)
        assert_equal(n0.yugen_getinfo()['pool_balance_zat'], n1.yugen_getinfo()['pool_balance_zat'])
        spent_and_back = lambda u: (coin[0], coin[1]) not in u and (txid, 0) in u
        u = wallet_coins(n0, spent_and_back)
        self.check('wallet after a reconnect: the coin spent, the change back', spent_and_back(u), str(u))

        # Node 1's address index: a disconnect of the bundle's block undoes the bundle's entries.
        n1.invalidateblock(tip)
        got = (self.balance(n1, self.coin_addr), self.balance(n1, change_addr), self.balance(n1, payee_addr))
        self.check('address index after a disconnect: the deposit back, the record outputs gone',
                   got == ((3 * COIN, 3 * COIN), (0, 0), (0, 0)), str(got))
        utx = n1.getaddressutxos({'addresses': [self.coin_addr]})
        self.check('address index after a disconnect: the deposited coin unspent at its block height',
                   [(u['txid'], u['outputIndex'], u['height']) for u in utx] == [(coin[0], coin[1], coin_height)], str(utx))
        n1.reconsiderblock(tip)
        sync_blocks([n0, n1])
        got = (self.balance(n1, self.coin_addr), self.balance(n1, change_addr))
        self.check('address index after a reconnect', got == ((0, 3 * COIN), (50000000, 50000000)), str(got))

        # A replay from blocks (no state file) takes each bundle's applied mask from the undo data.
        info = n1.yugen_getinfo()
        stop_node(n1, 1)
        os.remove(os.path.join(self.options.tmpdir, 'node1', 'regtest', 'yugen', 'state.dat'))
        self.nodes[1] = n1 = start_node(1, self.options.tmpdir, self.args1)
        connect_nodes_bi(self.nodes, 0, 1)
        again = n1.yugen_getinfo()
        self.check('replay without the state file: the same pool state',
                   (again['pool_balance_zat'], again['root'], again['tree_size']) ==
                   (info['pool_balance_zat'], info['root'], info['tree_size']), str((info, again)))

        # Node 0's wallet keeps the bundle's record view across a restart, and its change is spendable.
        stop_node(n0, 0)
        self.nodes[0] = n0 = start_node(0, self.options.tmpdir, ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        u = wallet_coins(n0)
        self.check('wallet after a restart: the coin spent, the change its coin', spent_and_back(u), str(u))
        raw = n0.createrawtransaction([{'txid': txid, 'vout': 0}], {n0.getnewaddress(): 0.4999})
        signed = n0.signrawtransaction(raw)
        self.check('wallet: the change is signed from the wallet alone', signed['complete'], str(signed))
        spend = n0.sendrawtransaction(signed['hex'])
        n0.generate(1)
        u = wallet_coins(n0, lambda u: (txid, 0) not in u)
        self.check('wallet: the change spent', (txid, 0) not in u and n0.gettransaction(spend)['confirmations'] == 1, str(u))

        failed = [n for n, ok in self.results if not ok]
        assert not failed, 'failed: %s' % failed


if __name__ == '__main__':
    YugenBundleVbTest().main()
