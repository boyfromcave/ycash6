#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Sapling withdraw-only (doc/yugen-node.md, "Sapling withdraw-only"; PQREADY plan PQ-D8, PQ-D13, N-6):
from its own height W no transaction may add value to the Sapling pool (a negative Sapling value
balance); Sapling notes are still spent, with Sapling change, to any address.

Regtest: Vault (and so PQREADY and step 1) at 16, Yugen at 32, step 2 at 200, W at 230, the
coinbase shielding rule on (-regtestshieldcoinbase), -checkmempool=1.

  below W       a coinbase shielded into Sapling (z_shieldcoinbase) before step 2, and a transparent
                to Sapling send between step 2 and W (Yugen active), are accepted and mined
  the boundary  with the next block W-1 a deposit and a withdrawal are in both mempools; block W-1 is
                mined without them: when it connects the deposit leaves both mempools (the next block
                is W) and the withdrawal stays and is mined in W
  from W        the deposit is refused by the mempool and in a block (bad-txns-sapling-withdraw-only);
                z_sendmany from a transparent address to Sapling, z_shieldcoinbase into Sapling and
                z_mergetoaddress into Sapling are refused by the wallet at the call, naming the rule;
                Sapling to Sapling, Sapling to transparent with Sapling change, and Sapling to a
                post-quantum address are accepted and mined; the stranding test: a legacy coinbase coin
                made before step 2 is spent to a transparent output; getblockchaininfo.saplingWithdrawOnly
                the operation refuses a unified address recipient whose receiver is Sapling (from a
                transparent address), and z_sendmany from the Yugen account (node 1, the account engine) to
                Sapling is refused at the call; the Sapling change of the withdrawal is a real note
  a reorg       node 0 invalidates W-1, takes a deposit into block W-1' (valid there), then reconsiders:
                the reorg back to the longer chain takes the deposit out of the block and the mempool
  into Yugen    after W the routes into Yugen stay open (PQREADY plan N-6): three bundled deposits, each
                mined: the transparent coin of the Sapling -> transparent withdrawal, the transparent coin
                the legacy coinbase was spent to (legacy coinbase -> transparent -> Yugen), and a
                post-quantum (SLH-DSA) coin; TEST-ONLY bundle proofs (-yugenteststubproofs, as
                yugen_bundle_vb.py), real deposit signatures
  PQ coinbase   z_shieldcoinbase from the wallet's post-quantum mining address into Sapling (ShieldPQCoinbase)
                is refused, naming the rule

The Yugen verifier helper must be at src/yugen-leafverify or $YUGEN_LEAFVERIFY, and the account engine at
src/yewd-yugen or $YEWD_YUGEN (node 1; it makes one address, no proof).

    ZCASHD=<ycashd> python qa/rpc-tests/sapling_withdraw_only.py --portseed=<n> --tmpdir=<dir>
"""

import hashlib
import json
import os
import subprocess
import time
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    VAULT_BRANCH_ID, assert_equal, connect_nodes_bi, nuparams, start_nodes, sync_blocks, sync_mempools,
    wait_and_assert_operationid_status, z_mergetoaddress_call, z_sendmany_opid,
)
from test_framework import pq
from test_framework import vault as v
from test_framework.pq_address import encode_pq_address
from test_framework.yellowback_model import base58check_decode
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, template_coinbase
from test_framework.yugen_util import yugen_helper

from yugen_bundle import bundle_tx
from yugen_bundle_vb import dep_sighash, push, vout

COIN = 100000000
FEE = 100000
YUGEN_BRANCH_ID = 0x59474E30
YUGEN_ACT = 32
STEP2, W = 200, 230
RULE = 'bad-txns-sapling-withdraw-only'
WALLET_RULE = 'Sapling withdraw-only'
HELPER = yugen_helper('YUGEN_LEAFVERIFY', 'yugen-leafverify')
ENGINE = yugen_helper('YEWD_YUGEN', 'yewd-yugen')
ARGS = list(YCASH_UPGRADE_ARGS) + [
    nuparams(VAULT_BRANCH_ID, 16), nuparams(YUGEN_BRANCH_ID, YUGEN_ACT), '-yugenverifier=' + HELPER,
    '-yugenteststubproofs', '-regtestshieldcoinbase', '-pqcoinbaseonlyheight=%d' % STEP2,
    '-saplingwithdrawonlyheight=%d' % W, '-checkmempool=1',
]
CHANGE = 10000000   # the change each bundled deposit returns to its coin's script (0.1 YEC)


# A unified address (ZIP 316) with one Sapling receiver, in Python: F4Jumble and Bech32m. Ycash activates no NU5,
# so the wallet makes no unified address; z_sendmany still takes one as a recipient.
_B32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def _polymod(values):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for x in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ x
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data, frombits, tobits, pad):
    acc, bits, ret, maxv = 0, 0, [], (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    elif not pad:
        assert bits < frombits and not ((acc << (tobits - bits)) & maxv)
    return ret


def bech32_decode_data(s):
    """The data bytes of a Bech32 (Sapling) address."""
    hrp, data = s.rsplit('1', 1)
    values = [_B32.index(c) for c in data]
    assert _polymod(_hrp_expand(hrp) + values) == 1, s
    return bytes(_convertbits(values[:-6], 5, 8, False))


def bech32m_encode(hrp, data):
    values = _convertbits(data, 8, 5, True)
    pm = _polymod(_hrp_expand(hrp) + values + [0] * 6) ^ 0x2bc830a3
    return hrp + '1' + ''.join(_B32[c] for c in values + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


def f4jumble(m):
    l_l = min(64, len(m) // 2)
    l_r = len(m) - l_l

    def h(i, u):
        return hashlib.blake2b(u, digest_size=l_l, person=b'UA_F4Jumble_H' + bytes([i, 0, 0])).digest()

    def g(i, u):
        out = b''.join(hashlib.blake2b(u, digest_size=64, person=b'UA_F4Jumble_G' + bytes([i]) + j.to_bytes(2, 'little')).digest()
                       for j in range((l_r + 63) // 64))
        return out[:l_r]

    def xor(a, b):
        return bytes(x ^ y for x, y in zip(a, b))

    a, b = m[:l_l], m[l_l:]
    x = xor(b, g(0, a))
    y = xor(a, h(0, x))
    d = xor(x, g(1, y))
    c = xor(y, h(1, d))
    return c + d


def unified_sapling_address(zaddr, hrp='uregtest'):
    raw = bech32_decode_data(zaddr)
    assert len(raw) == 43, len(raw)
    body = bytes([0x02, 43]) + raw + hrp.encode().ljust(16, b'\0')
    return bech32m_encode(hrp, f4jumble(body))


class SaplingWithdrawOnlyTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def setup_network(self, split=False):
        # Node 1 runs the Yugen account engine (an address for the Yugen -> Sapling refusal; no proof is made).
        self.nodes = start_nodes(2, self.options.tmpdir, [ARGS, ARGS + ['-yugenprover=' + ENGINE]])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    # ------------------------------------------------------------------ helpers

    def sync(self):
        sync_blocks(self.nodes)

    def mine_to(self, height):
        n = height - self.n0.getblockcount()
        if n > 0:
            self.n0.generate(n)
        self.sync()

    def send(self, src, dst, amount, label):
        txid = wait_and_assert_operationid_status(self.n0, z_sendmany_opid(self.n0, src, [(dst, amount)]))
        print('    ACCEPTED  %s: %s' % (label, txid))
        return txid

    def wallet_refused(self, fn, label):
        try:
            fn()
        except JSONRPCException as e:
            assert WALLET_RULE in e.error['message'] and RULE in e.error['message'], '%s: %r' % (label, e.error['message'])
            print('    refused   %s: %s' % (label, e.error['message'][:120]))
            return
        raise AssertionError('%s: not refused at the call' % label)

    def in_pools(self, txid):
        return [txid in n.getrawmempool() for n in self.nodes]

    def legacy_coinbase(self):
        """A mature P2PKH coinbase output of node 0 made before step 2: (txid, n, zat)."""
        for u in self.n0.listunspent(101):
            if u.get('generated') and u['spendable'] and self.n0.validateaddress(u['address'])['scriptPubKey'].startswith('76a914'):
                gt = self.n0.gettransaction(u['txid'])
                assert self.n0.getblock(gt['blockhash'])['height'] < STEP2
                return u['txid'], u['vout'], int(u['amount'] * COIN)
        raise AssertionError('no mature legacy coinbase')

    def height_of(self, txid, back=12):
        """The height of the block in node 0's active chain, among the last `back`, that holds `txid`, or None
        (read from the chain: the wallet's view of a block just connected can lag)."""
        tip = self.n0.getblockcount()
        for h in range(tip, max(tip - back, 0), -1):
            if txid in self.n0.getblock(self.n0.getblockhash(h))['tx']:
                return h
        return None

    def info(self):
        return self.n0.getblockchaininfo().get('saplingWithdrawOnly')

    def helper(self, *args):
        out = subprocess.run([HELPER] + list(args), capture_output=True, text=True, timeout=600)
        assert out.returncode == 0, out.stdout + out.stderr
        return out.stdout.strip()

    def make_bundle(self, records, seed):
        """A bundle of `records` from the helper (TEST-ONLY proofs, as yugen_bundle_vb.py), for node 0's next block."""
        n0 = self.n0
        h = n0.getblockcount() + 1
        ha = (h - 1) // 16 * 16
        a = n0.yugen_getanchor(ha)
        req = {'anchor': {'slot': (ha // 16) & 0xff, 'anchor_root': a['root'], 'reg_root': self.reg, 'block_hash': a['block_hash']},
               'n': 0, 'seed': seed, 'payee': '', 'branch_id': YUGEN_BRANCH_ID, 'network': 2, 'height': h,
               'activation': YUGEN_ACT, 'records': records}
        path = os.path.join(self.options.tmpdir, 'tbswo.json')
        with open(path, 'w') as f:
            json.dump(req, f)
        b, pa, pb, hashes = self.helper('testbundle', path).split()
        return bytes.fromhex(b), pa, pb, [bytes.fromhex(x) for x in hashes.split(',')]

    def deposit(self, coin, sign, seed, label):
        """One bundled deposit of `coin` = (txid, n, script, zat) into Yugen, its change CHANGE back to the coin's
        script, the input signed by sign(dep_sighash) -> scriptSig; submitted, mined, checked spent."""
        n0 = self.n0
        txid, n, script, zat = coin
        records = [{'vb': -(zat - CHANGE), 'vout': vout([(CHANGE, script)]),
                    'vin': [{'txid': bytes.fromhex(txid)[::-1].hex(), 'index': n, 'script_sig': ''}]}]
        _, _, _, hashes = self.make_bundle(records, seed)
        d = dep_sighash(YUGEN_BRANCH_ID, 2, hashes[0], [(bytes.fromhex(txid)[::-1], n)], 0, zat, script)
        records[0]['vin'][0]['script_sig'] = sign(d).hex()
        b, pa, pb, _ = self.make_bundle(records, seed)
        before = n0.yugen_getinfo()['pool_balance_zat']
        btx = n0.submitbundle({'tx': bundle_tx(b), 'proofs': [pa, pb]})['txid']
        n0.generate(1)
        self.sync()
        assert btx in n0.getblock(n0.getbestblockhash())['tx'], label
        assert n0.gettxout(txid, n) is None, label
        after = n0.yugen_getinfo()['pool_balance_zat']
        assert after > before, (label, before, after)
        print('    ACCEPTED  %s: bundle %s mined at %d, pool %d -> %d zat' % (label, btx, n0.getblockcount(), before, after))

    def ecdsa_signer(self, addr):
        secret = base58check_decode(self.n0.dumpprivkey(addr))[1:33]
        pub = v.pubkey_of(secret)
        return lambda d: push(v.ecdsa_sign_der(secret, d) + b'\x01') + push(pub)

    def coin_at(self, txid, script):
        tx = self.n0.getrawtransaction(txid, 1)
        o = [o for o in tx['vout'] if o['scriptPubKey']['hex'] == script.hex()][0]
        return txid, o['n'], script, int(o['valueZat']) if 'valueZat' in o else int(round(o['value'] * COIN))

    # ------------------------------------------------------------------ the test

    def run_test(self):
        self.n0 = n0 = self.nodes[0]
        n1 = self.nodes[1]

        print('== below W: Sapling takes deposits')
        self.mine_to(150)
        zaddr = n0.z_getnewaddress('sapling')
        zaddr1 = n1.z_getnewaddress('sapling')
        taddr = n0.getnewaddress()
        pqaddr = n0.getnewaddress('pqslh')
        shield = n0.z_shieldcoinbase('*', zaddr, None, 5, None, 'AllowLinkingAccountAddresses')
        txid = wait_and_assert_operationid_status(n0, shield['opid'])
        print('    ACCEPTED  z_shieldcoinbase of %s YEC into Sapling (before step 2): %s' % (shield['shieldingValue'], txid))
        self.mine_to(151)
        self.send(zaddr, taddr, Decimal('20'), 'Sapling -> transparent')
        self.mine_to(STEP2 + 5)
        assert_equal(self.info(), {'height': W, 'nextblock': False})
        txid = self.send('ANY_TADDR', zaddr, Decimal('1'), 'transparent -> Sapling between step 2 and W (Yugen active)')
        self.mine_to(STEP2 + 6)
        assert_equal(self.height_of(txid), STEP2 + 6)

        print('== the boundary: the block before W connects')
        self.mine_to(W - 2)
        cb, gbt = template_coinbase(n0)              # block W-1 as a pool builds it before the two sends
        dep = self.send('ANY_TADDR', zaddr, Decimal('0.5'), 'deposit for the next block W-1')
        wdr = self.send(zaddr, taddr, Decimal('0.5'), 'withdrawal for the next block W-1')
        dep_hex = n0.getrawtransaction(dep)
        assert n0.decoderawtransaction(dep_hex)['valueBalanceZat'] < 0
        sync_mempools(self.nodes)
        assert_equal(self.in_pools(dep), [True, True])
        result, _ = mine_block_raw(n0, [], coinbase=cb, gbt=gbt)
        assert_equal(result, None)
        self.sync()
        assert_equal(n0.getblockcount(), W - 1)
        assert_equal(self.in_pools(dep), [False, False])
        assert_equal(self.in_pools(wdr), [True, True])
        print('    block W-1 connected: the deposit left both mempools, the withdrawal stayed')
        assert_equal(self.info(), {'height': W, 'nextblock': True})
        self.mine_to(W)
        assert_equal(self.height_of(wdr), W)
        print('    the withdrawal is mined in block W')

        print('== from W')
        try:
            n0.sendrawtransaction(dep_hex)
            raise AssertionError('the deposit was accepted')
        except JSONRPCException as e:
            assert RULE in e.error['message'], e.error['message']
            print('    refused   the deposit by the mempool: %s' % e.error['message'])
        result, _ = mine_block_raw(n0, [dep_hex])
        assert_equal(result, RULE)
        assert_equal(n0.getblockcount(), W)
        print('    refused   a block holding the deposit: %s' % result)

        self.wallet_refused(lambda: z_sendmany_opid(n0, taddr, [(zaddr, Decimal('0.25'))]), 'z_sendmany transparent -> Sapling')
        self.wallet_refused(lambda: z_sendmany_opid(n0, pqaddr, [(zaddr, Decimal('0.25'))]), 'z_sendmany post-quantum -> Sapling')
        self.wallet_refused(lambda: n0.z_shieldcoinbase('*', zaddr, None, None, None, 'AllowLinkingAccountAddresses'), 'z_shieldcoinbase into Sapling')
        self.wallet_refused(lambda: z_mergetoaddress_call(n0, ['ANY_TADDR'], zaddr), 'z_mergetoaddress transparent -> Sapling')

        s2s = self.send(zaddr, zaddr1, Decimal('0.3'), 'Sapling -> Sapling (another wallet)')
        s2t = self.send(zaddr, taddr, Decimal('0.3'), 'Sapling -> transparent, with Sapling change')
        d = n0.decoderawtransaction(n0.gettransaction(s2t)['hex'])
        assert d['valueBalanceZat'] > 0 and len(d['vShieldedOutput']) > 0, d

        ua = unified_sapling_address(zaddr1)
        try:
            opid = z_sendmany_opid(n0, taddr, [(ua, Decimal('0.25'))])
        except JSONRPCException as e:
            msg, where = e.error['message'], 'at the call'
        else:
            res = None
            for _ in range(120):
                res = n0.z_getoperationresult([opid])
                if res:
                    break
                time.sleep(0.5)
            assert res and res[0]['status'] == 'failed', res
            msg, where = res[0]['error']['message'], 'in the operation, before any proof'
        assert WALLET_RULE in msg and RULE in msg, msg
        print('    refused   z_sendmany transparent -> a unified address with a Sapling receiver, %s: %s' % (where, msg[:100]))

        yaddr = n1.z_getnewaddress('yugen')
        try:
            n1.z_sendmany(yaddr, [{'address': zaddr, 'amount': Decimal('0.1')}])
            raise AssertionError('Yugen -> Sapling: not refused at the call')
        except JSONRPCException as e:
            assert WALLET_RULE in e.error['message'] and RULE in e.error['message'], e.error['message']
            print('    refused   z_sendmany Yugen account -> Sapling (node 1): %s' % e.error['message'][:120])
        self.mine_to(W + 1)
        for t in (s2s, s2t):
            assert_equal(self.height_of(t), W + 1)
        change = [u for u in n0.z_listunspent(0, 9999999, False, [zaddr]) if u['txid'] == s2t and u['amount'] > 0]
        assert len(change) == 1, n0.z_listunspent(0, 9999999, False, [zaddr])
        print('    the withdrawal\'s Sapling change is a note of %s YEC to %s (output %d)' % (change[0]['amount'], zaddr[:24], change[0]['outindex']))
        s2pq = self.send(zaddr, pqaddr, Decimal('0.2'), 'Sapling -> post-quantum')
        coin = self.legacy_coinbase()
        tx = v.make_tx([(coin[0], coin[1], v.SEQUENCE_FINAL)], [(coin[2] - FEE, bytes.fromhex(n0.validateaddress(taddr)['scriptPubKey']))])
        signed = n0.signrawtransaction(v.tx_hex(tx))
        assert signed['complete'], signed
        strand = n0.sendrawtransaction(signed['hex'])
        print('    ACCEPTED  a legacy coinbase coin made before step 2, spent to a transparent output: %s' % strand)
        self.mine_to(W + 2)
        for t in (s2pq, strand):
            assert_equal(self.height_of(t), W + 2)
        print('    all four mined (blocks W+1 and W+2)')
        self.mine_to(W + 3)

        print('== a reorg across W')
        tip = n0.getbestblockhash()
        h = n0.getblockhash(W - 1)
        n0.invalidateblock(h)
        assert_equal(n0.getblockcount(), W - 2)
        assert_equal(self.info(), {'height': W, 'nextblock': False})
        dep2 = self.send('ANY_TADDR', zaddr, Decimal('0.1'), 'deposit on node 0 with its next block W-1 again')
        n0.generate(1)
        assert dep2 in n0.getblock(n0.getbestblockhash())['tx']
        assert_equal(n0.getblockcount(), W - 1)
        print('    the deposit is mined in block W-1\' (valid below W)')
        n0.reconsiderblock(h)
        assert_equal(n0.getbestblockhash(), tip)
        assert dep2 not in n0.getrawmempool()
        for hh in range(W - 1, n0.getblockcount() + 1):
            assert dep2 not in n0.getblock(n0.getblockhash(hh))['tx'], hh
        print('    the reorg back to the longer chain left the deposit neither in a block nor in the mempool')
        self.sync()
        self.mine_to(W + 4)

        print('== after W: the routes into Yugen stay open (bundled deposits, TEST-ONLY bundle proofs)')
        self.reg = self.helper('regroot')
        tscript = bytes.fromhex(n0.validateaddress(taddr)['scriptPubKey'])
        signer = self.ecdsa_signer(taddr)
        self.deposit(self.coin_at(s2t, tscript), signer, 51, 'Sapling -> transparent -> Yugen (the withdrawal\'s coin)')
        self.deposit(self.coin_at(strand, tscript), signer, 52, 'legacy coinbase -> transparent -> Yugen')
        pk, sk = pq.keygen(pq.SCHEME_SLH_DSA_SHA2_128S, bytes(range(48)))
        kh = pq.key_hash(pq.SCHEME_SLH_DSA_SHA2_128S, pk)
        pqscript = pq.pqpkh_script(pq.SCHEME_SLH_DSA_SHA2_128S, kh)
        fund = n0.sendtoaddress(encode_pq_address(pq.SCHEME_SLH_DSA_SHA2_128S, kh), 1)
        n0.generate(1)
        self.sync()
        pqsign = lambda d: pq.pq_scriptsig(pk, pq.sign(pq.SCHEME_SLH_DSA_SHA2_128S, sk, d) + b'\x01')
        self.deposit(self.coin_at(fund, pqscript), pqsign, 53, 'post-quantum (SLH-DSA) coin -> Yugen')

        print('== after W: a post-quantum coinbase is not shielded into Sapling')
        self.mine_to(STEP2 + 101)
        pqcb = None
        for u in n0.listunspent(100):
            if u.get('generated') and u['spendable'] and u['address'].startswith('rq'):
                pqcb = u['address']
                break
        assert pqcb is not None, 'no mature post-quantum coinbase'
        self.wallet_refused(lambda: n0.z_shieldcoinbase(pqcb, zaddr, None, None, None, 'AllowRevealedSenders'),
                            'z_shieldcoinbase from a post-quantum address into Sapling')
        print('== done')


if __name__ == '__main__':
    SaplingWithdrawOnlyTest().main()
