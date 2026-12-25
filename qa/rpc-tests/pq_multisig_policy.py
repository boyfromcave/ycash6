#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Relay, address, index and pools of Falcon multisig (workspace docs/plans/yellowback-pq-multisig-spec.md 3.6, 3.7).

The node has the rule of OP_CHECKPQMULTISIG and not yet what is outside consensus. Nodes 0 and 1 run with the
regtest test option -pqmultisigforms, which sets that switch; nodes 2 and 3 run without it and are the node as built.
All four enforce relay policy (-acceptnonstdtxn=0) and keep the address index.

With PQ_MULTISIG_BASE_YCASHD=<ycashd of the commit before this rule file was filled> node 2 runs that binary, and
every answer of node 3 that the test reads is compared with node 2's: relay verdicts, the blocks with their pools,
the index, the script and address calls and the help of every call.

    PQREADY 5, Falcon 110, first use H_U 120, coinbase step 1 at 160 and step 2 at 170

- below Falcon, and from Falcon to H_U - 1: an output to the script is not relayed (scriptpubkey); a block holds one
- below H_U a spend is not relayed (pq-multisig-not-yet); a block holds one
- from H_U: 2-of-3 and 5-of-16 are funded, relayed, found by getaddressutxos, spent by relay and mined;
  getblocktemplate gives 20k sigops for each spend
- relay refuses and a block accepts: 6-of-16; 2-of-3 with one extra push; a P2SH wrapper of the script
- relay refuses: an output of 2,540 zatoshi (2,541 is taken); 41 inputs of 5-of-16 (40 are taken)
- after a reorganisation to H_U - 2 the pool still holds a spend and the template for H_U - 1 does not
- the value pools add up at every height, pq_multisig is the model's sum, and node 2 counts the same coins as transparent_ecc
- a coinbase output to the script: valid before step 2, bad-cb-pq-only-output-not-pq from it; getcoinbasetemplatefor
  and -mineraddress refuse the address by name
- the address in validateaddress, z_validateaddress, their help, z_mergetoaddress and a send above the balance
- nodes 2 and 3 follow the same chain, know no such address, have no pq_multisig pool and answer alike
- -pqmultisigforms is refused off regtest
- the YED module (the second part, a network of its own with the vault upgrade and Falcon at 200, run by the first):
  from the Falcon height a TRANSFER or a MINT with its YED output at the script is refused by the mempool and in a
  block, bad-yed-holder; the same TRANSFER to a Falcon key is taken

    ZCASHD=<ycashd> python qa/rpc-tests/pq_multisig_policy.py --portseed=<n> --tmpdir=<dir>
"""

import hashlib
import json
import os
import subprocess
import sys
import time
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CTxOut
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, assert_start_raises_init_error, bitcoind_processes, connect_nodes_bi,
    hex_str_to_bytes, initialize_datadir, nuparams, signing_branch_id, start_node, stop_nodes, sync_blocks,
    wait_bitcoinds, zcashd_binary,
)
from test_framework import pq
from test_framework import vault as v
from test_framework import yellowback_model as ym
from test_framework.yellowback_attest import ArmedModeMixin
from test_framework.yellowback_util import (
    POOLS, REF_LAG, YCASH_UPGRADE_ARGS, YellowbackTestFramework, _select_funding, _spk_of_address, build_mint_tx,
    mine_block_raw, template_coinbase,
)

PQ_H, FALCON_H, H_U, STEP1, STEP2 = 5, 110, 120, 160, 170
OP_CHECKPQMULTISIG = 0xc3
COIN = 100000000
VALUE = COIN // 100          # of every multisig coin
NOT_PQ = 'bad-cb-pq-only-output-not-pq'
NO_COINBASE = 'a multisig address cannot receive a coinbase'


def wait_until(predicate, timeout=60):
    end = time.time() + timeout
    while not predicate():
        assert time.time() < end, 'timed out'
        time.sleep(0.2)


def sha256(b):
    return hashlib.sha256(b).digest()


def hash160(b):
    return hashlib.new('ripemd160', sha256(b)).digest()


class Policy(object):
    """k of the keys, as the output script commits to them."""

    def __init__(self, k, keys):
        self.k = k
        self.keys = sorted(keys, key=lambda key: key[2])     # (pk, sk, key hash), ascending
        self.policy = bytes([k, len(keys)]) + b''.join(key[2] for key in self.keys)
        self.hash = sha256(b'YcashPQMultisig1\x02' + self.policy)
        self.spk = bytes([32]) + self.hash + bytes([0x52, OP_CHECKPQMULTISIG])

    def script_sig(self, tx, n_in, value, branch_id, signers=None, script_code=None):
        """The scriptSig of input n_in: the first k keys sign unless `signers` names others (places in self.keys)."""
        msg = pq.pq_sighash(tx, n_in, script_code or self.spk, value, branch_id)
        out = b''
        for i in sorted(signers if signers is not None else range(self.k)):
            pk, sk, _ = self.keys[i]
            sig = pq.falcon_sign(sk, msg) + b'\x01'
            assert pq.falcon_verify(pk, msg, sig[:-1])
            out += v.push(sig[:520]) + v.push(sig[520:]) + v.push(pk[:520]) + v.push(pk[520:])
        return out + v.push(self.policy)


class PQMultisigPolicyTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 4
        self.cache_behavior = 'clean'
        self.base = os.environ.get('PQ_MULTISIG_BASE_YCASHD')

    def node_args(self, i, extra=None):
        args = list(YCASH_UPGRADE_ARGS) + [
            nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalconheight=%d' % FALCON_H, '-pqfeaturesuseheight=%d' % H_U,
            '-pqcoinbaseheight=%d' % STEP1, '-pqcoinbaseonlyheight=%d' % STEP2,
            '-acceptnonstdtxn=0', '-txindex', '-experimentalfeatures', '-insightexplorer']
        if i < 2:
            args.append('-pqmultisigforms')
        elif not (i == 2 and self.base):
            args.append('-pqmultisigforms=0')       # as built today; the base binary does not know the option
        return args + list(extra or [])

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i), binary=self.base if i == 2 else None) for i in range(4)]
        for i in (1, 2, 3):
            connect_nodes_bi(self.nodes, 0, i)
        self.is_network_split = False

    # ------------------------------------------------------------------ helpers

    def sync(self):
        sync_blocks(self.nodes)

    def mine_to(self, height):
        n = height - self.nodes[0].getblockcount()
        assert n >= 0, (height, self.nodes[0].getblockcount())
        if n:
            self.nodes[0].generate(n)
        self.sync()

    def wallet_tx(self, outs):
        """A signed wallet transaction with the outputs `outs` [(value, script)] first, then change."""
        node = self.nodes[0]
        need = sum(value for value, _ in outs)
        # the conventional fee: 5,000 zatoshi for each 34 bytes of outputs (the inputs are fewer)
        fee = 5000 * (2 + (sum(9 + len(spk) for _, spk in outs) + 34) // 34 + 4)
        coins, have = [], 0
        for u in sorted(node.listunspent(1), key=lambda u: (u['txid'], u['vout'])):
            if (u['txid'], u['vout']) in self.used or not u['spendable']:
                continue
            coins.append(u)
            self.used.add((u['txid'], u['vout']))
            have += int(round(u['amount'] * COIN))
            if have >= need + fee + 10000:
                break
        assert have >= need + fee + 10000, 'the wallet is short'
        tx = v.make_tx([(u['txid'], u['vout'], v.SEQUENCE_FINAL) for u in coins],
                       list(outs) + [(have - need - fee, self.change_spk)])
        signed = node.signrawtransaction(v.tx_hex(tx))
        assert signed['complete'], signed
        return signed['hex']

    def txid(self, hex_):
        return self.nodes[0].decoderawtransaction(hex_)['txid']

    def spend(self, coins, policy, signers=None, front=b'', redeem=None, to=None):
        """Spend `coins` [(txid, n, value)] of `policy` to the wallet. `front` is put before the signers; with
        `redeem` the coins are P2SH wrappers of the script. The fee is the conventional one: 5,000 zatoshi for each
        150 bytes of inputs. The output is a post-quantum one unless `to` is given: it has no sigops of its own."""
        branch = signing_branch_id(self.nodes[0])
        size = len(coins) * (43 + len(front) + 1575 * policy.k + len(v.push(policy.policy)) + (36 if redeem else 0))
        fee = 5000 * (size // 150 + 2)
        tx = v.make_tx([(txid, n, v.SEQUENCE_FINAL) for txid, n, _ in coins],
                       [(sum(c[2] for c in coins) - fee, to or self.pq_spk)])
        sigs = [front + policy.script_sig(tx, i, c[2], branch, signers, redeem) + (v.push(redeem) if redeem else b'')
                for i, c in enumerate(coins)]
        for i, sig in enumerate(sigs):
            tx.vin[i].scriptSig = sig
        return v.tx_hex(tx)

    def off_verdict(self, hex_, label):
        """What the nodes as built say to the transaction: the same."""
        said = []
        for n in self.nodes[2:]:
            try:
                n.sendrawtransaction(hex_, True)
                said.append('taken')
            except JSONRPCException as e:
                said.append('%d %s' % (e.error['code'], e.error['message']))
        assert_equal(said[0], said[1], label)
        self.off_said.append((label, said[0]))

    def relay_refused(self, hex_, reason, label, node=None):
        if node is None:
            self.off_verdict(hex_, label)
        node = node or self.nodes[0]
        try:
            node.sendrawtransaction(hex_, True)
        except JSONRPCException as e:
            assert reason in e.error['message'], '%s: expected %r, got %r' % (label, reason, e.error['message'])
            print('    refused   %s: %s' % (label, e.error['message'][:120]))
            return
        raise AssertionError('%s: relayed' % label)

    def relay_accepted(self, hex_, label):
        """Node 0 takes it and node 1 has it from node 0."""
        self.off_verdict(hex_, label)
        txid = self.nodes[0].sendrawtransaction(hex_, True)
        wait_until(lambda: txid in self.nodes[1].getrawmempool(), timeout=60)
        print('    RELAYED   %s' % label)
        return txid

    def block_accepted(self, hexes, label, coinbase=None, gbt=None):
        node = self.nodes[0]
        result, bh = mine_block_raw(node, hexes, coinbase=coinbase, gbt=gbt)
        assert_equal(result, None, label)
        assert_equal(node.getbestblockhash(), bh)
        self.sync()
        for n in self.nodes:
            assert_equal(n.getbestblockhash(), bh)
        print('    ACCEPTED  block %d: %s' % (node.getblockcount(), label))
        return bh

    def rpc_error(self, fn, expected, label):
        try:
            fn()
        except JSONRPCException as e:
            assert expected in e.error['message'], '%s: expected %r, got %r' % (label, expected, e.error['message'])
            print('    refused   %s: %s' % (label, e.error['message'][:120]))
            return
        raise AssertionError('%s: no error' % label)

    def utxos(self, node, address):
        return sorted((u['txid'], u['outputIndex'], u['satoshis']) for u in node.getaddressutxos({'addresses': [address]}))

    def template_ids(self, node):
        return [t['hash'] for t in node.getblocktemplate()['transactions']]

    def template_sigops(self, txids):
        """The sigops of `txids` in node 0's template, once it holds them all (a template is kept for some seconds)."""
        found = {}

        def all_in():
            found.update({t['hash']: t['sigops'] for t in self.nodes[0].getblocktemplate()['transactions']})
            return all(txid in found for txid in txids)
        wait_until(all_in, timeout=60)
        return tuple(found[txid] for txid in txids)

    # ------------------------------------------------------------------ the pools

    def check_pools(self):
        """Every height: the pools add up; pq_multisig is the sum of the unspent outputs of the form; node 2 has the
        same coins in transparent_ecc."""
        on, off = self.nodes[0], self.nodes[3]
        outs, multisig = {}, 0
        seen_some = False
        for h in range(on.getblockcount() + 1):
            bh = on.getblockhash(h)
            assert_equal(off.getblockhash(h), bh)
            block = on.getblock(bh, 2)
            for tx in block['tx']:
                for i in tx['vin']:
                    if 'coinbase' not in i:
                        multisig -= outs.get((i['txid'], i['vout']), 0)
                for o in tx['vout']:
                    spk = o['scriptPubKey']['hex']
                    is_ms = len(spk) == 70 and spk.startswith('20') and spk.endswith('52c3')
                    assert_equal(o['scriptPubKey']['type'] == 'pqmultisig', is_ms)
                    if is_ms:
                        outs[(tx['txid'], o['n'])] = o['valueZat']
                        multisig += o['valueZat']
            seen_some = seen_some or multisig > 0
            for node in self.nodes[:2]:
                tp = node.getblock(bh)['transparentPools']
                pools = {p['id']: p['chainValueZat'] for p in tp['pools']}
                assert_equal(list(pools)[-1], 'pq_multisig')
                assert_equal(sum(pools.values()), tp['transparent']['chainValueZat'])
                assert_equal(pools['pq_multisig'], multisig)
            tp2 = off.getblock(bh)['transparentPools']
            pools2 = {p['id']: p['chainValueZat'] for p in tp2['pools']}
            assert 'pq_multisig' not in pools2, pools2
            assert_equal(sum(pools2.values()), tp2['transparent']['chainValueZat'])
            assert_equal(tp2['transparent']['chainValueZat'], tp['transparent']['chainValueZat'])
            assert_equal(pools2['transparent_ecc'], pools['transparent_ecc'] + multisig)
            for other in ('transparent_pq', 'pq_channel', 'vault', 'vault_intent'):
                assert_equal(pools2[other], pools[other])
        assert seen_some
        tip = on.getblockchaininfo()['transparentPools']
        assert_equal({p['id']: p['chainValueZat'] for p in tip['pools']}['pq_multisig'], multisig)
        print('    the pools add up at every height to %d; pq_multisig is %d zatoshi at the tip' % (on.getblockcount(), multisig))
        return multisig

    # ------------------------------------------------------------------ the test

    def run_test(self):
        node, peer, base, off = self.nodes
        self.off_said = []
        pq.falcon_set_build_dir(self.options.tmpdir)
        if not pq.falcon_signer_available():
            raise AssertionError('the Falcon signer does not build: this test needs a C compiler')
        self.used = set()
        self.change_spk = hex_str_to_bytes(node.validateaddress(node.getnewaddress())['scriptPubKey'])

        # The keys and the 2-of-3 of the reference model's file: the node gives the model's address.
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'src', 'test', 'data', 'pq_multisig_static.json')) as f:
            static = json.load(f)
        keys = []
        for row in static['keys']:
            pk, sk = pq.falcon_keygen(bytes.fromhex(row['seed']))
            assert_equal(pk.hex(), row['pk'])
            keys.append((pk, sk, pq.key_hash(pq.SCHEME_FN_DSA_512, pk)))
        assert_equal(len(keys), 16)
        p23, p516, p616 = Policy(2, keys[:3]), Policy(5, keys), Policy(6, keys)
        row23 = [r for r in static['policies'] if r['name'] == '2-of-3'][0]
        assert_equal(p23.spk.hex(), row23['script'])
        a23 = row23['addresses']['regtest']
        for n in (node, peer):
            assert_equal(n.decodescript(p23.spk.hex())['addresses'], [a23])
            assert_equal(n.decodescript(p23.spk.hex())['type'], 'pqmultisig')
        a516 = node.decodescript(p516.spk.hex())['addresses'][0]
        assert a516.startswith('rqk') and len(a516) == 53, a516
        # The nodes as built: an unknown script, no address.
        for n in (base, off):
            d = n.decodescript(p23.spk.hex())
            assert_equal(d['type'], 'nonstandard')
            assert 'addresses' not in d, d
            assert_equal(n.validateaddress(a23), {'isvalid': False})
            assert_equal(n.z_validateaddress(a23), {'isvalid': False})

        print('== the address')
        info = node.validateaddress(a23)
        assert_equal(info['isvalid'], True)
        assert_equal(info['scriptPubKey'], p23.spk.hex())
        assert_equal(info['isscript'], False)
        assert_equal(info['pqscheme'], 2)
        assert_equal(info['pqmultisig'], {'policyhash': p23.hash.hex(), 'k': None, 'n': None})
        assert 'pqkeyhash' not in info and 'pqschemename' not in info, info
        z = node.z_validateaddress(a23)
        assert_equal(z['address_type'], 'pqmultisig')
        assert_equal(z['pqmultisig'], info['pqmultisig'])
        for call in ('validateaddress', 'z_validateaddress'):
            assert '"pqmultisig" : {' in node.help(call) and '"policyhash"' in node.help(call)
            assert 'pqmultisig' not in off.help(call)
        for bad in [r['address'] for r in static['invalid_addresses'] if r['network'] == 'regtest']:
            assert_equal(node.validateaddress(bad)['isvalid'], False)

        print('== below Falcon (%d): no output to the script is relayed' % FALCON_H)
        self.mine_to(104)
        feature = {'height': FALCON_H, 'useheight': H_U, 'nextblock': False, 'maxk': 5, 'maxn': 16}
        for n in self.nodes:
            assert_equal(n.getblockchaininfo()['pqfeatures']['multisig'], feature)
        self.pq_spk = hex_str_to_bytes(node.validateaddress(node.getnewaddress('pqslh'))['scriptPubKey'])
        fund_a = self.wallet_tx([(VALUE, p23.spk), (VALUE, p23.spk), (VALUE, p23.spk)])
        self.relay_refused(fund_a, 'scriptpubkey', 'an output to a 2-of-3, next block 105')
        self.mine_to(FALCON_H - 2)
        self.relay_refused(fund_a, 'scriptpubkey', 'the same, next block %d' % (FALCON_H - 1))

        print('== Falcon active, below first use (%d): blocks hold what relay does not' % H_U)
        self.mine_to(FALCON_H - 1)
        self.relay_refused(fund_a, 'scriptpubkey', 'an output to a 2-of-3, next block %d' % FALCON_H)
        self.block_accepted([fund_a], 'three outputs to the 2-of-3')
        fa = self.txid(fund_a)
        coins_a = [(fa, i, VALUE) for i in range(3)]
        for n in (node, peer):
            assert_equal(self.utxos(n, a23), sorted(coins_a))
        self.rpc_error(lambda: off.getaddressutxos({'addresses': [a23]}), 'Invalid address', 'getaddressutxos at a node as built')
        early = self.spend([coins_a[2]], p23)
        self.relay_refused(early, 'pq-multisig-not-yet', 'a 2-of-3 spend, next block %d' % (node.getblockcount() + 1))
        for n in (base, off):
            self.relay_refused(early, 'pq-multisig-not-yet', 'the same at a node as built', node=n)
        self.block_accepted([early], 'the 2-of-3 spend')
        for n in (node, peer):
            assert_equal(self.utxos(n, a23), sorted(coins_a[:2]))
        self.mine_to(H_U - 2)
        self.relay_refused(self.wallet_tx([(VALUE, p23.spk)]), 'scriptpubkey', 'an output to a 2-of-3, next block %d' % (H_U - 1))
        self.relay_refused(self.spend([coins_a[0]], p23), 'pq-multisig-not-yet', 'a 2-of-3 spend, next block %d' % (H_U - 1))

        print('== from first use (%d): relay' % H_U)
        self.mine_to(H_U - 1)
        feature['nextblock'] = True
        for n in self.nodes:
            assert_equal(n.getblockchaininfo()['pqfeatures']['multisig'], feature)
        self.relay_refused(self.wallet_tx([(2540, p23.spk)]), 'dust', 'an output of 2,540 zatoshi')
        dust_txid = self.relay_accepted(self.wallet_tx([(2541, p516.spk)]), 'an output of 2,541 zatoshi')
        wrapper = bytes([0xa9, 0x14]) + hash160(p23.spk) + bytes([0x87])
        fund_b = self.wallet_tx([(VALUE, p23.spk), (VALUE, p516.spk), (VALUE, p616.spk), (VALUE, p23.spk), (VALUE, wrapper)] +
                                [(VALUE, p516.spk)] * 41)
        fb = self.relay_accepted(fund_b, 'outputs to 2-of-3, 5-of-16, 6-of-16, a P2SH wrapper and 41 more to the 5-of-16')
        assert fb not in off.getrawmempool() and fb not in base.getrawmempool()
        node.generate(1)
        self.sync()
        assert_equal(node.getblockcount(), H_U)
        b23, b516, b616, b_extra, b_wrap = [(fb, i, VALUE) for i in range(5)]
        many = [(fb, i, VALUE) for i in range(5, 46)]
        for n in (node, peer):
            assert_equal(self.utxos(n, a23), sorted(coins_a[:2] + [b23, b_extra]))
            assert_equal(len([u for u in self.utxos(n, a516) if u[2] == VALUE]), 42)
            assert_equal(n.getaddressbalance({'addresses': [a23]})['balance'], 4 * VALUE)

        print('== a reorganisation to below first use: the pool keeps a spend, the template does not take it')
        held = self.relay_accepted(self.spend([coins_a[0]], p23), 'a 2-of-3 spend, next block %d' % (H_U + 1))
        self.template_sigops([held])
        last = node.getblockhash(H_U - 1)
        node.invalidateblock(last)
        assert_equal(node.getblockcount(), H_U - 2)
        assert held in node.getrawmempool()
        assert held not in self.template_ids(node)
        short = node.generate(1)[0]
        assert_equal(node.getblockcount(), H_U - 1)
        assert held not in node.getblock(short)['tx']
        assert held in node.getrawmempool()
        self.template_sigops([held])                    # the next block is H_U again
        print('    the template for block %d and the block mined from it leave the spend out; the template for %d has it' % (H_U - 1, H_U))
        node.reconsiderblock(last)
        wait_until(lambda: node.getblockcount() == H_U and node.getbestblockhash() == peer.getbestblockhash(), timeout=60)

        print('== 2-of-3 and 5-of-16: relayed, in the template with 20k sigops, mined')
        s23 = self.relay_accepted(self.spend([b23], p23, signers=[0, 2]), 'a 2-of-3 spend by the first and third key')
        s516 = self.relay_accepted(self.spend([b516], p516, signers=[1, 4, 7, 11, 15]), 'a 5-of-16 spend')
        assert_equal(self.template_sigops([held, s23, s516]), (40, 40, 100))
        bh = node.generate(1)[0]
        self.sync()
        for txid in (held, s23, s516):
            assert txid in node.getblock(bh)['tx']
        for n in (node, peer):
            assert_equal(self.utxos(n, a23), sorted([coins_a[1], b_extra]))
            assert_equal(len([u for u in self.utxos(n, a516) if u[2] == VALUE]), 41)
            spent = n.getspentinfo({'txid': fb, 'index': 0})
            assert_equal(spent['txid'], s23)
            vin = n.getrawtransaction(s23, 1)['vin'][0]
            assert_equal((vin['address'], vin['valueSat']), (a23, VALUE))

        print('== relay refuses, a block accepts')
        six = self.spend([b616], p616)
        assert_equal(len(v.tx_from_hex(six).vin[0].scriptSig), 9967)
        self.relay_refused(six, 'scriptsig-size', 'a 6-of-16 spend')
        extra = self.spend([b_extra], p23, front=b'\x00')
        self.relay_refused(extra, 'bad-txns-nonstandard-inputs', 'a 2-of-3 spend with one extra push')
        wrapped = self.spend([b_wrap], p23, redeem=p23.spk)
        self.relay_refused(wrapped, 'bad-txns-nonstandard-inputs', 'a spend of the P2SH wrapper')
        self.block_accepted([six, extra, wrapped], 'the 6-of-16, the extra push and the P2SH wrapper')

        print('== 41 inputs of 5-of-16')
        self.relay_refused(self.spend(many, p516), 'bad-txns-too-many-sigops', '41 inputs (4,100 sigops)')
        self.relay_refused(self.spend(many[:40], p516, to=self.change_spk), 'bad-txns-too-many-sigops', '40 inputs and a P2PKH output (4,001 sigops)')
        forty = self.relay_accepted(self.spend(many[:40], p516), '40 inputs (4,000 sigops)')
        assert_equal(self.template_sigops([forty]), (4000,))
        bh = node.generate(1)[0]
        self.sync()
        assert forty in node.getblock(bh)['tx']

        print('== the wallet calls that read a post-quantum key from an address')
        zaddr = node.z_getnewaddress('sapling')
        self.rpc_error(lambda: node.z_mergetoaddress([a23], zaddr), 'Unknown address format', 'z_mergetoaddress from the address')
        self.rpc_error(lambda: node.z_mergetoaddress(['ANY_TADDR'], a23), 'Invalid parameter', 'z_mergetoaddress to the address')
        self.rpc_error(lambda: node.sendtoaddress(node.getnewaddress(), 20000000), 'Insufficient funds', 'a send above the balance')
        ref = {'previousblockhash': node.getbestblockhash(), 'txids': []}
        self.rpc_error(lambda: node.getcoinbasetemplatefor(a23, ref), NO_COINBASE, 'getcoinbasetemplatefor the address')
        for n in (base, off):
            self.rpc_error(lambda: n.getcoinbasetemplatefor(a23, ref), 'Invalid address', 'the same at a node as built')

        print('== a coinbase output to the script')

        def coinbase_block(spks):
            cb, gbt = template_coinbase(node)
            total = sum(o.nValue for o in cb.vout)
            cb.vout = [CTxOut(total // len(spks), bytes(spk)) for spk in spks]
            cb.rehash()
            return cb, gbt

        cb, gbt = coinbase_block([p23.spk])
        self.block_accepted([], 'a coinbase paying the script, before step 2', coinbase=cb, gbt=gbt)
        mined = ('%064x' % cb.sha256, 0, cb.vout[0].nValue)
        self.mine_to(STEP2 - 1)
        slh = hex_str_to_bytes(node.validateaddress(node.getnewaddress('pqslh'))['scriptPubKey'])
        for spks, label in (([p23.spk], 'alone'), ([slh, p23.spk], 'after a post-quantum output'), ([p23.spk, slh], 'before one')):
            cb, gbt = coinbase_block(spks)
            best = node.getbestblockhash()
            result, _ = mine_block_raw(node, [], coinbase=cb, gbt=gbt)
            assert_equal(result, NOT_PQ, label)
            assert_equal(node.getbestblockhash(), best)
            print('    refused   block %d, a coinbase paying the script, %s: %s' % (STEP2, label, result))
        cb, gbt = coinbase_block([slh])
        self.block_accepted([], 'a coinbase paying an SLH-DSA script at step 2', coinbase=cb, gbt=gbt)

        print('== the value pools')
        left = self.check_pools()
        # what is left: one 2-of-3 coin, the 2,541 zatoshi, one 5-of-16 coin and the coinbase
        assert_equal(left, 2 * VALUE + 2541 + mined[2])
        for n in (node, peer):
            assert_equal(self.utxos(n, a23), sorted([coins_a[1], mined]))
            assert_equal(self.utxos(n, a516), sorted([many[40], (dust_txid, 0, 2541)]))

        print('== start options')
        initialize_datadir(self.options.tmpdir, 4)
        assert_start_raises_init_error(4, self.options.tmpdir, self.node_args(0, ['-mineraddress=%s' % a23]),
                                       "Invalid address for -mineraddress=<addr>: '%s' (%s)" % (a23, NO_COINBASE))
        bitcoind_processes.pop(4, None)
        assert_start_raises_init_error(4, self.options.tmpdir, self.node_args(3, ['-mineraddress=%s' % a23]),
                                       "Invalid address for -mineraddress=<addr>: Unable to parse '%s' as a Ycash address.)" % a23)
        bitcoind_processes.pop(4, None)
        for chain, args in [('main', [])] + [(p, ['-testnet=1', '-testnetprofile=' + p]) for p in ('fast', 'slow', 'legacy')]:
            datadir = os.path.join(self.options.tmpdir, 'public-' + chain)
            os.makedirs(datadir)
            open(os.path.join(datadir, 'ycash.conf'), 'w').close()
            run = subprocess.run([zcashd_binary(), '-datadir=' + datadir, '-connect=0', '-listen=0', '-server=0',
                                  '-disablewallet', '-pqmultisigforms'] + args,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
            assert run.returncode != 0, chain
            assert '-pqmultisigforms may only be used on regtest.' in run.stdout.decode(), (chain, run.stdout)
        print('    -mineraddress refuses the address by name; -pqmultisigforms is refused off regtest')

        print('== the nodes as built answer alike' + ('' if self.base else ' (both are this build: set PQ_MULTISIG_BASE_YCASHD to compare with the base)'))
        for label, said in self.off_said:
            print('    %-70s %s' % (label, said[:60]))
        self.sync()

        def same(call, *args):
            answers = []
            for n in (base, off):
                try:
                    answers.append(getattr(n, call)(*args))
                except JSONRPCException as e:
                    answers.append(('error', e.error['code'], e.error['message']))
            assert_equal(answers[0], answers[1], '%s %s' % (call, args))
            return answers[0]

        for h in range(node.getblockcount() + 1):
            bh = node.getblockhash(h)
            assert_equal(same('getblockhash', h), bh)
            same('getblock', bh)
            same('getblock', bh, 2)
        info = [n.getblockchaininfo() for n in (base, off)]
        for key in ('chain', 'blocks', 'bestblockhash', 'valuePools', 'transparentPools', 'pqfeatures', 'upgrades', 'consensus'):
            assert_equal(info[0][key], info[1][key], key)
        same('gettxoutsetinfo')
        for spk in (p23.spk, p516.spk, p616.spk, wrapper):
            same('decodescript', spk.hex())
        for address in (a23, a516):
            same('validateaddress', address)
            same('z_validateaddress', address)
            same('getaddressutxos', {'addresses': [address]})
            same('getaddressbalance', {'addresses': [address]})
        for txid in (fa, fb, held, s23, s516, forty, self.txid(six), self.txid(extra), self.txid(wrapped)):
            same('getrawtransaction', txid, 1)
        same('getspentinfo', {'txid': fb, 'index': 0})
        same('getrawmempool')
        commands = [line.split()[0] for line in same('help').splitlines() if line and not line.startswith('==')]
        assert len(commands) > 100, len(commands)
        for command in commands:
            same('help', command)
        print('    %d blocks, the pools, the index, the script and address calls and the help of %d calls' % (node.getblockcount() + 1, len(commands)))

        print('== the YED module, on a network of its own')
        # This network is stopped first: the second part takes its ports (a runner gives the next seed to another test).
        stop_nodes(self.nodes)
        wait_bitcoinds()
        run = subprocess.run([sys.executable, '-u', os.path.abspath(__file__), '--yed', '--srcdir=' + self.options.srcdir,
                              '--tmpdir=' + os.path.join(self.options.tmpdir, 'yed'), '--portseed=%d' % self.options.port_seed],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1500)
        print(run.stdout.decode())
        assert_equal(run.returncode, 0)


YED_FALCON_H = 200
HOLDER = 'bad-yed-holder'


class PQMultisigYedTest(ArmedModeMixin, YellowbackTestFramework):
    """bad-yed-holder for a YED output at the script, from the Falcon height (specification 5)."""

    def add_options(self, parser):
        super().add_options(parser)
        parser.add_option('--yed', dest='yed', default=False, action='store_true', help='this part of the test')

    def node_args(self, i, extra=None):
        return super().node_args(i, list(extra or []) + ['-pqfalconheight=%d' % YED_FALCON_H, '-pqmultisigforms'])

    def raw_transfer(self, node, coin, spk):
        """A TRANSFER of the wallet's P2PKH token `coin` to one YED output at `spk`, with a funding input and change."""
        utxos, total = _select_funding(node, 10000)
        vouts = [(10000, spk), (coin['valueZat'] + total - 20000, _spk_of_address(node.getnewaddress())),
                 (0, bytes([ym.OP_RETURN]) + ym.push(ym.encode_transfer([(0, coin['cents'])])))]
        ins = [(coin['txid'], coin['vout'], b'', 0xFFFFFFFF)] + [(u['txid'], u['vout'], b'', 0xFFFFFFFF) for u in utxos]
        signed = node.signrawtransaction(ym.serialize_tx_v4(ins, vouts, 0, node.getblockcount() + 30).hex())
        assert signed['complete'], signed
        return signed['hex']

    def refused(self, node, hex_, label):
        try:
            node.sendrawtransaction(hex_)
            raise AssertionError('%s: relayed' % label)
        except JSONRPCException as e:
            assert HOLDER in e.error['message'], (label, e.error['message'])
        best = node.getbestblockhash()
        result, _ = mine_block_raw(self.nodes[POOLS[2]], [hex_])
        assert_equal(result, 'bad-yellowback-' + HOLDER, label)
        assert_equal(node.getbestblockhash(), best)
        print('    refused   %s, by the mempool and in a block: %s' % (label, result))

    def run_test(self):
        user = self.nodes[0]
        hashes = [bytes([i + 1]) + bytes(31) for i in range(3)]
        spk = bytes([32]) + sha256(b'YcashPQMultisig1\x02' + bytes([2, 3]) + b''.join(hashes)) + bytes([0x52, OP_CHECKPQMULTISIG])
        assert_equal(user.decodescript(spk.hex())['type'], 'pqmultisig')
        falcon = pq.pqpkh_script(pq.SCHEME_FN_DSA_512, bytes(range(32)))

        self.activate(POOLS, quote_usd=Decimal('4.00'))
        self.mine_round_robin(POOLS, REF_LAG + 1)
        self.mint(user, 10000, 48)                       # below the Falcon height: the token is at a P2PKH key of the wallet
        self.sync_all()
        self.mine(POOLS[1])
        coin = [c for c in user.yed_listunspent() if c['cents'] == 10000 and len(c['address']) == 35][0]
        assert user.getblockcount() < YED_FALCON_H - 1, user.getblockcount()
        self.mine_round_robin(POOLS, YED_FALCON_H - 1 - user.getblockcount())
        assert_equal(user.yed_getinfo()['params']['pq']['falconHeight'], YED_FALCON_H)
        print('    the next block is %d, the Falcon height' % (user.getblockcount() + 1))

        self.refused(user, self.raw_transfer(user, coin, spk), 'a TRANSFER to the script')
        r = user.yed_getinfo()['height'] - REF_LAG
        coll = user.yed_estimatecollateral(10000, 48)['requiredZat']
        payee = user.yed_getfeepayee(r)['default']['payoutAddress']
        mint, _ = build_mint_tx(user, 10000, 48, r, coll, fee_addr=payee, token_script=spk)
        self.refused(user, mint, 'a MINT with its token at the script')
        assert any((c['txid'], c['vout']) == (coin['txid'], coin['vout']) for c in user.yed_listunspent())   # not burned
        # The same TRANSFER to a Falcon key is taken and mined: the refusals above are the script's.
        txid = user.sendrawtransaction(self.raw_transfer(user, coin, falcon))
        self.sync_all()
        self.mine(POOLS[0])
        assert_equal([a['cents'] for a in user.yed_gettxinfo(txid)['assigned'] if a['cents'] > 0], [10000])
        print('    ACCEPTED  the same TRANSFER to a Falcon key, block %d' % user.getblockcount())


if __name__ == '__main__':
    if '--yed' in sys.argv:
        PQMultisigYedTest().main()
    else:
        PQMultisigPolicyTest().main()
