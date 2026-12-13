#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The PQREADY coinbase rule: mining rewards move to post-quantum addresses, in two steps (doc/pqready.md).

Regtest with -regtestshieldcoinbase (coinbase must be shielded, as on mainnet), PQREADY at 5, Falcon with it:

    step 1 at 120 (-pqcoinbaseheight)       a coinbase output paying a post-quantum address is spent without
                                            being shielded first; legacy and Sapling coinbase as before
    step 2 at 240 (-pqcoinbaseonlyheight)   a coinbase pays post-quantum addresses only (no Sapling output, no
                                            value at any other script; an output of value zero is not examined),
                                            and no coinbase coin must be shielded any more

  node 0   the node under test: both heights
  node 1   step 1 only (no step 2 height): its RPCs build the coinbases node 0 must refuse from 240, and it
           never enforces step 2
  node 2   only the PQREADY height: step 1 is PQREADY's height by default
  node 3   start-up refusals

What is asserted, in order:

  start-up    the two heights' order (step 1 at or above PQREADY, step 2 above step 1 and never without it,
              step 2 not below the end of the development-fund mandate); the default
  before 120  a mature post-quantum coinbase spent to a transparent output is refused as it is today,
              `bad-txns-coinbase-spend-has-transparent-outputs`, in the mempool and in a block; the wallet
              refuses the send itself
  from 120    the same transaction is valid, for both schemes (a raw SLH-DSA spend, the wallet's FN-DSA-512
              send, with change); a legacy coinbase still must be shielded; one legacy and one post-quantum
              coinbase input with a transparent output is refused; an immature one is refused; legacy,
              Sapling and post-quantum coinbases all mine, as does one paying the post-quantum shape with an
              unknown scheme byte or a key hash of the wrong length (any script is a valid coinbase output
              until step 2); a P2SH coinbase is not exempt; a reorg to below 120 takes the spend out of the
              mempool; a post-quantum -mineraddress mines, before 120 too (from PQREADY, not below it)
  from 240    a coinbase with a P2PKH, P2SH, P2PK or unknown-scheme output of value (OP_3, OP_0, OP_16,
              OP_1NEGATE, a pushed scheme byte), with a key hash of 20, 31 or 33 bytes, with a Sapling output,
              or with a legacy development-fund output is refused with the exact reason; post-quantum
              outputs with a zero-value data output are accepted; the node's own coinbase drops the -ydf
              output; getcoinbasetemplatefor refuses every kind but "pq"; a legacy coinbase coin mined long
              before is spent to a transparent output (raw, with sendtoaddress, and with z_sendmany from the
              legacy address that holds it, with change; that z_sendmany leaves the coinbase out until 240);
              the boundary in blocks built by hand (a legacy and a P2SH coinbase spent to a transparent output:
              refused in block 239, held by block 240; the mempool takes the spend at tip 239, not at 238); a
              coinbase with a negative Sapling value balance or a JoinSplit is refused by the rules of before;
              a reorg to below 240 restores both old rules and empties the mempool of every spend that needed
              step 2 (those mined above 240 and one that was only in the mempool; none comes back by itself
              when the chain returns, and the one that was never mined is accepted again when sent again);
              a -mineraddress that is not post-quantum is refused at start-up; -reindex reaches the same tip;
              without -mineraddress the wallet mines to a post-quantum address of its own; node 1 mines a
              legacy coinbase above 240

    ZCASHD=<ycashd> python qa/rpc-tests/pqready_coinbase.py --portseed=<n> --tmpdir=<dir>
"""

import time
from decimal import Decimal
from io import BytesIO

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CBlock, CTransaction, CTxOut, Groth16Proof, JSDescription, ZC_NOTECIPHERTEXT_SIZE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, assert_start_raises_init_error, bitcoind_processes, bytes_to_hex_str, connect_nodes_bi,
    hex_str_to_bytes, nuparams, start_node, stop_node, sync_blocks, wait_and_assert_operationid_status,
    z_sendmany_opid,
)
from test_framework import pq
from test_framework import vault as v
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, template_coinbase

COIN = 100000000
FEE = 100000
PQ_H, STEP1, STEP2 = 5, 120, 240
MUST_SHIELD = 'bad-txns-coinbase-spend-has-transparent-outputs'
PREMATURE = 'bad-txns-premature-spend-of-coinbase'
NOT_PQ = 'bad-cb-pq-only-output-not-pq'
SHIELDED_OUT = 'bad-cb-pq-only-shielded-output'

K1 = v.pq_owner_secret('pqready-coinbase-k1')         # an SLH-DSA key held by the test
K1_SPK = pq.pqpkh_script_of(pq.SCHEME_SLH_DSA_SHA2_128S, bytes(K1)[32:64])
DATA = bytes([0x6a, 0x20]) + bytes(range(32))         # OP_RETURN <32 bytes>
P2SH_TRUE = bytes([0xa9, 0x14]) + v.hash160(b'\x51') + bytes([0x87])      # P2SH of OP_1: spent with the push of that script


def block_from(gbt, coinbase_hex):
    """The block a pool builds: the stock template's header fields and transactions, and the coinbase it was given."""
    block = CBlock()
    block.nVersion = gbt['version']
    block.hashPrevBlock = int(gbt['previousblockhash'], 16)
    block.hashFinalSaplingRoot = block.hashBlockCommitments = int(gbt['finalsaplingroothash'], 16)
    block.nTime = gbt['curtime']
    block.nBits = int(gbt['bits'], 16)
    for h in [coinbase_hex] + [t['data'] for t in gbt['transactions']]:
        tx = CTransaction()
        tx.deserialize(BytesIO(hex_str_to_bytes(h)))
        block.vtx.append(tx)
    block.hashMerkleRoot = block.calc_merkle_root()
    block.solve()
    return block


class PQReadyCoinbaseTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 4
        self.cache_behavior = 'clean'

    def node_args(self, i, extra=None):
        # -checkmempool=1 (regtest's default, stated): CTxMemPool::check runs after every block and reorg below
        base = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalcon', '-regtestshieldcoinbase', '-checkmempool=1']
        if i == 0:
            base += ['-pqcoinbaseheight=%d' % STEP1, '-pqcoinbaseonlyheight=%d' % STEP2]
        elif i == 1:
            base += ['-pqcoinbaseheight=%d' % STEP1]
        return base + list(extra or [])

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i)) for i in range(3)]
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    # ------------------------------------------------------------------ helpers

    def init_refused(self, i, extra, msg):
        assert_start_raises_init_error(i, self.options.tmpdir, extra, msg)
        bitcoind_processes.pop(i, None)       # it exited, as asserted: not a node that died

    def tip(self):
        return self.node.getblockcount()

    def sync(self):
        if self.follow:
            sync_blocks(self.nodes[:2])

    def mine_to(self, height):
        n = height - self.tip()
        assert n >= 0, (height, self.tip())
        if n:
            self.node.generate(n)
        self.sync()

    def pqinfo(self, node=None):
        return (node or self.node).getblocktemplate()['pqcoinbase']

    def coinbase_block(self, outs, txs=None, node=None):
        """A block on `node`'s tip whose coinbase is the template's with its outputs replaced by `outs`
        ((share, script): the shares of the template's coinbase value, by weight; a weight of 0 is an
        output of value zero). Returns (submitblock's result, block hash, coinbase txid, values)."""
        node = node or self.node
        cb, gbt = template_coinbase(node)
        total = sum(o.nValue for o in cb.vout)
        weight = sum(w for w, _ in outs)
        values = [total * w // weight for w, _ in outs]
        values[0] += total - sum(values)
        cb.vout = [CTxOut(val, bytes(spk)) for val, (_, spk) in zip(values, outs)]
        cb.rehash()
        result, bh = mine_block_raw(node, txs or [], coinbase=cb, gbt=gbt)
        return result, bh, '%064x' % cb.sha256, values

    def accept_block(self, outs, label, txs=None):
        tip = self.tip()
        result, bh, txid, values = self.coinbase_block(outs, txs)
        assert_equal(result, None, label)
        assert_equal(self.node.getbestblockhash(), bh)
        print('    ACCEPTED  block %d: %s' % (tip + 1, label))
        self.sync()
        return txid, values

    def refuse_block(self, outs, label, reason):
        best = self.node.getbestblockhash()
        result, _, _, _ = self.coinbase_block(outs)
        assert_equal(result, reason, label)
        assert_equal(self.node.getbestblockhash(), best)
        print('    refused   block %d: %s: %s' % (self.tip() + 1, label, result))

    def pool_block(self, address, builder=None, expect=None, label=''):
        """One block paying its whole reward to `address`, as a pool makes it with `builder`'s
        getblocktemplate and getcoinbasetemplatefor, given to node 0."""
        builder = builder or self.node
        gbt = builder.getblocktemplate()
        ref = {'previousblockhash': gbt['previousblockhash'], 'txids': [t['hash'] for t in gbt['transactions']]}
        res = builder.getcoinbasetemplatefor(address, ref)
        block = block_from(gbt, res['data'])
        best = self.node.getbestblockhash()
        result = self.node.submitblock(bytes_to_hex_str(block.serialize()))
        assert_equal(result, expect, label)
        if expect is None:
            assert_equal(self.node.getbestblockhash(), '%064x' % block.sha256)
            print('    ACCEPTED  block %d: %s coinbase (%s)' % (gbt['height'], res['addresstype'], label))
            self.sync()
        else:
            assert_equal(self.node.getbestblockhash(), best)
            print('    refused   block %d: %s coinbase (%s): %s' % (gbt['height'], res['addresstype'], label, result))
        return res

    def confs(self, txid, want=None):
        """The wallet's confirmations of `txid`; the wallet follows the mempool and the tip a moment later."""
        deadline = time.time() + 60
        while True:
            try:
                n = self.node.gettransaction(txid)['confirmations']
                if want is None or n == want:
                    return n
            except JSONRPCException:
                pass
            assert time.time() < deadline, 'the wallet does not show %s (%r)' % (txid, want)
            time.sleep(0.25)

    def tip_coinbase(self, node=None):
        node = node or self.node
        return node.getblock(node.getbestblockhash(), 2)['tx'][0]

    def spk(self, address):
        return hex_str_to_bytes(self.node.validateaddress(address)['scriptPubKey'])

    def k1_spend(self, coins, to_spk, extra_in=None):
        """A transaction spending the K1 coinbase outputs `coins` ((txid, value)), and `extra_in`
        ((txid, n, value) wallet coins, signed by node 0), to one output at `to_spk`."""
        vin = [(txid, 0, v.SEQUENCE_FINAL) for txid, _ in coins] + [(t, n, v.SEQUENCE_FINAL) for t, n, _ in (extra_in or [])]
        value = sum(val for _, val in coins) + sum(val for _, _, val in (extra_in or []))
        tx = v.make_tx(vin, [(value - FEE, to_spk)])
        if extra_in:
            signed = self.node.signrawtransaction(v.tx_hex(tx))
            tx = v.tx_from_hex(signed['hex'])
        for i, (_, val) in enumerate(coins):
            tx.vin[i].scriptSig = pq.pq_scriptsig_from_pushes(pq.pq_sign_input(tx, i, K1_SPK, val, PQREADY_BRANCH_ID, K1))
        return v.tx_hex(tx)

    def legacy_coinbase(self, exclude=()):
        """A mature P2PKH coinbase output of node 0's wallet: (txid, n, zat)."""
        for u in self.node.listunspent(101):
            if u.get('generated') and u['spendable'] and (u['txid'], u['vout']) not in exclude and u['txid'] not in self.kept:
                if self.node.validateaddress(u['address'])['scriptPubKey'].startswith('76a914'):
                    return u['txid'], u['vout'], int(u['amount'] * COIN)
        raise AssertionError('no mature legacy coinbase')

    def legacy_spend(self, coin, to_spk):
        tx = v.make_tx([(coin[0], coin[1], v.SEQUENCE_FINAL)], [(coin[2] - FEE, to_spk)])
        signed = self.node.signrawtransaction(v.tx_hex(tx))
        assert signed['complete'], signed
        return signed['hex']

    def send(self, hex_, label):
        txid = self.node.sendrawtransaction(hex_)
        print('    ACCEPTED  %s' % label)
        return txid

    def refuse(self, hex_, label, expected):
        try:
            self.node.sendrawtransaction(hex_)
        except JSONRPCException as e:
            assert expected in e.error['message'], '%s: expected %r, got %r' % (label, expected, e.error['message'])
            print('    refused   %s: %s' % (label, e.error['message']))
            return
        raise AssertionError('%s: accepted' % label)

    def refuse_in_block(self, hex_, label, expected):
        best = self.node.getbestblockhash()
        result, _ = mine_block_raw(self.node, [hex_])
        assert_equal(result, expected, label)
        assert_equal(self.node.getbestblockhash(), best)
        print('    refused   block %d holding %s: %s' % (self.tip() + 1, label, result))

    def rpc_error(self, fn, expected, label):
        try:
            fn()
        except JSONRPCException as e:
            assert expected in e.error['message'], '%s: expected %r, got %r' % (label, expected, e.error['message'])
            print('    refused   %s: %s' % (label, e.error['message'][:160]))
            return e.error['message']
        raise AssertionError('%s: no error' % label)

    def wallet_send(self, src, dst, amount, expect_refusal=None):
        """z_sendmany src -> dst. With `expect_refusal` the wallet must refuse (at the call or in the operation)."""
        try:
            opid = z_sendmany_opid(self.node, src, [(dst, amount)])
        except JSONRPCException as e:
            assert expect_refusal and expect_refusal in e.error['message'], e.error['message']
            print('    refused   by the wallet: %s' % e.error['message'][:200])
            return None
        if expect_refusal:
            deadline = time.time() + 300
            while True:
                st = self.node.z_getoperationstatus([opid])[0]
                if st['status'] in ('success', 'failed'):
                    break
                assert time.time() < deadline
                time.sleep(1)
            self.node.z_getoperationresult([opid])
            assert_equal(st['status'], 'failed')
            assert expect_refusal in st['error']['message'], st['error']['message']
            print('    refused   by the wallet: %s' % st['error']['message'][:200])
            return None
        return wait_and_assert_operationid_status(self.node, opid)

    def restart(self, extra):
        stop_node(self.nodes[0], 0)
        self.nodes[0] = self.node = start_node(0, self.options.tmpdir, self.node_args(0, extra))
        if self.follow:
            connect_nodes_bi(self.nodes, 0, 1)

    # ------------------------------------------------------------------ the test

    def run_test(self):
        self.node = self.nodes[0]
        self.follow = True
        self.kept = set()          # coinbase a later step needs whole: legacy_coinbase() leaves it
        node1, node2 = self.nodes[1], self.nodes[2]
        tmp = self.options.tmpdir

        print('== start-up: the order of the two heights')
        ycash = list(YCASH_UPGRADE_ARGS)
        pqr = ycash + [nuparams(PQREADY_BRANCH_ID, PQ_H)]
        STEP1_NEEDS_PQ = 'The post-quantum coinbase height (step 1) requires PQREADY active at or below it'
        STEP2_NEEDS_STEP1 = 'The post-quantum-only coinbase height (step 2) requires a post-quantum coinbase height (step 1)'
        STEP2_ABOVE = 'The post-quantum-only coinbase height (step 2) must be above the post-quantum coinbase height (step 1)'
        for extra, msg in [
            (pqr + ['-pqcoinbaseheight=%d' % (PQ_H - 1)], STEP1_NEEDS_PQ),
            (ycash + ['-pqcoinbaseheight=120'], STEP1_NEEDS_PQ),
            (ycash + ['-pqcoinbaseonlyheight=240'], STEP2_NEEDS_STEP1),
            (pqr + ['-pqcoinbaseheight=120', '-pqcoinbaseonlyheight=120'], STEP2_ABOVE),
            (pqr + ['-pqcoinbaseheight=120', '-pqcoinbaseonlyheight=119'], STEP2_ABOVE),
            (pqr + ['-pqcoinbaseonlyheight=%d' % PQ_H], STEP2_ABOVE),          # step 1 defaults to PQREADY's height
            (ycash + [nuparams(PQREADY_BRANCH_ID, 2), '-pqcoinbaseonlyheight=4'],
             'The post-quantum-only coinbase height (step 2) must not be below the end of the development-fund mandate'),
            (pqr + ['-pqcoinbaseheight=abc'], '-pqcoinbaseheight must be a block height'),
            (pqr + ['-pqcoinbaseonlyheight=-3'], '-pqcoinbaseonlyheight must be a block height'),
        ]:
            self.init_refused(3, extra, msg)
            print('    refused   %s: %s' % (' '.join(a for a in extra if a.startswith('-pq')) or '(defaults)', msg))

        print('== the default: step 1 at PQREADY, no step 2 (node 2)')
        node2.generate(PQ_H + 1)
        assert_equal(node2.getblocktemplate()['pqcoinbase'], {'step': 1, 'step1height': PQ_H, 'step2height': -1})

        print('== before step 1')
        self.mine_to(PQ_H)
        assert_equal(self.pqinfo(), {'step': 0, 'step1height': STEP1, 'step2height': STEP2})
        assert_equal(self.pqinfo(node1), {'step': 0, 'step1height': STEP1, 'step2height': -1})
        falcon = self.node.getnewaddress('pq')
        slh = self.node.getnewaddress('pqslh')
        taddr = self.node.getnewaddress()
        taddr1 = node1.getnewaddress()
        zaddr = self.node.z_getnewaddress('sapling')
        t_spk = self.spk(taddr)
        assert_equal(bytes_to_hex_str(self.spk(falcon))[-4:], '52c2')
        assert_equal(bytes_to_hex_str(self.spk(slh))[-4:], '51c2')
        # post-quantum coinbase, both schemes: three to the test's own SLH-DSA key, one each to the wallet's
        k1 = [self.accept_block([(1, K1_SPK)], 'post-quantum (SLH-DSA, the test key)') for _ in range(3)]
        coin_a, coin_b, coin_c = [(txid, vals[0]) for txid, vals in k1]
        res = self.pool_block(falcon, label='the wallet, FN-DSA-512')
        assert_equal(res['pqcoinbase'], {'step': 0, 'step1height': STEP1, 'step2height': STEP2})
        self.pool_block(slh, label='the wallet, SLH-DSA')
        self.pool_block(zaddr, label='Sapling')
        # a P2SH coinbase anyone can spend: not the post-quantum shape, so under the shielding rule until step 2
        p2sh_txid, vals = self.accept_block([(1, P2SH_TRUE)], 'P2SH (of OP_1)')
        p2sh_tx = v.make_tx([(p2sh_txid, 0, v.SEQUENCE_FINAL)], [(vals[0] - FEE, t_spk)])
        p2sh_tx.vin[0].scriptSig = bytes([0x01, 0x51])
        p2sh_spend = v.tx_hex(p2sh_tx)
        # a legacy address of the wallet that holds coinbase and nothing else (z_sendmany from it, below)
        cb_addr = self.node.getnewaddress()
        cb_only = {self.accept_block([(1, self.spk(cb_addr))], 'legacy coinbase to an address of its own')[0] for _ in range(2)}
        self.kept |= cb_only
        self.mine_to(STEP1 - 10)
        spend_a = self.k1_spend([coin_a], t_spk)
        self.refuse(spend_a, 'mature post-quantum coinbase -> transparent, next block %d' % (self.tip() + 1), MUST_SHIELD)
        self.refuse_in_block(spend_a, 'it', MUST_SHIELD)
        self.wallet_send(falcon, taddr, Decimal('1'), expect_refusal='mining rewards')
        # a post-quantum -mineraddress is paid from PQREADY: before step 1 too (its reward is then shielded like any
        # coinbase, pqready_mining_live.py); below PQREADY the template is refused, and on a network without it the start
        fresh = start_node(3, tmp, self.node_args(1, ['-mineraddress=%s' % falcon, '-minetolocalwallet=0']))
        try:
            fresh.generate(1)
            raise AssertionError('a post-quantum -mineraddress mined before PQREADY')
        except JSONRPCException as e:
            assert 'pq-coinbase-miner-address' in e.error['message'] and 'paid from height %d (the PQREADY upgrade)' % PQ_H in e.error['message'], e.error['message']
            print('    refused   generate with a post-quantum -mineraddress at height 1: %s' % e.error['message'])
        stop_node(fresh, 3)
        fresh = start_node(3, tmp, self.node_args(1))
        fresh.generate(PQ_H)
        stop_node(fresh, 3)
        fresh = start_node(3, tmp, self.node_args(1, ['-mineraddress=%s' % falcon, '-minetolocalwallet=0']))
        fresh.generate(1)
        assert_equal(self.tip_coinbase(fresh)['vout'][0]['scriptPubKey']['hex'], bytes_to_hex_str(self.spk(falcon)))
        assert_equal(self.pqinfo(fresh)['step'], 0)
        print('    ACCEPTED  block %d of a node with a post-quantum -mineraddress, before step 1 (%d)' % (PQ_H + 1, STEP1))
        stop_node(fresh, 3)
        self.init_refused(3, ycash + ['-mineraddress=%s' % falcon, '-minetolocalwallet=0'],
                                       'a post-quantum address is paid from the PQREADY upgrade, which this network does not have')

        print('== step 1 (the grace period)')
        self.mine_to(STEP1 - 2)
        self.refuse(spend_a, 'the same, next block %d' % (STEP1 - 1), MUST_SHIELD)
        self.mine_to(STEP1 - 1)
        assert_equal(self.pqinfo()['step'], 1)
        legacy1 = self.legacy_coinbase()
        legacy1_spend = self.legacy_spend(legacy1, t_spk)
        self.refuse(legacy1_spend, 'mature legacy coinbase -> transparent', MUST_SHIELD)
        self.refuse_in_block(legacy1_spend, 'it', MUST_SHIELD)
        self.refuse(p2sh_spend, 'mature P2SH coinbase -> transparent (not the post-quantum shape)', MUST_SHIELD)
        self.refuse_in_block(p2sh_spend, 'it', MUST_SHIELD)
        mixed = self.k1_spend([coin_b], t_spk, extra_in=[legacy1])
        self.refuse(mixed, 'one legacy and one post-quantum coinbase input -> transparent', MUST_SHIELD)
        txid_a = self.send(spend_a, 'mature post-quantum coinbase (SLH-DSA) -> transparent, next block %d' % STEP1)
        # the wallet: an ordinary send from the address that holds the reward, with change
        w_txid = self.wallet_send(falcon, taddr, Decimal('1'))
        assert w_txid is not None
        print('    ACCEPTED  z_sendmany from the FN-DSA-512 address (its coinbase) to a transparent address: %s' % w_txid)
        w_txid2 = self.wallet_send(slh, taddr, Decimal('1'))
        print('    ACCEPTED  z_sendmany from the SLH-DSA address (its coinbase) to a transparent address: %s' % w_txid2)
        # block 120 holds them, and pays the test key again: that coinbase is immature
        mempool = set(self.node.getrawmempool())
        assert {txid_a, w_txid, w_txid2} <= mempool, mempool
        coin_d_txid, vals = self.accept_block([(1, K1_SPK)], 'post-quantum, holding the three spends',
                                              txs=[self.node.getrawtransaction(t) for t in (txid_a, w_txid, w_txid2)])
        block_step1 = self.node.getbestblockhash()
        assert_equal(self.tip(), STEP1)
        for t in (txid_a, w_txid, w_txid2):
            assert_equal(self.confs(t, 1), 1)
        self.refuse(self.k1_spend([(coin_d_txid, vals[0])], t_spk), 'immature post-quantum coinbase -> transparent', PREMATURE)
        # every kind of coinbase mines
        self.node.generate(1)
        cb = self.tip_coinbase()
        assert_equal(cb['vout'][0]['scriptPubKey']['hex'][:6], '76a914')
        print('    ACCEPTED  block %d: legacy coinbase (the wallet\'s own)' % self.tip())
        self.sync()
        self.pool_block(zaddr, label='Sapling')
        self.pool_block(falcon, label='the wallet, FN-DSA-512')
        self.pool_block(node1.addmultisigaddress(1, [taddr1]), builder=node1, label='P2SH, built by node 1')
        # not coinbase-eligible, and until step 2 a valid coinbase output like any other script
        unknown = K1_SPK[:33] + bytes([0x53, 0xc2])
        short_hash = bytes([0x1f]) + bytes(K1_SPK[1:32]) + bytes([0x51, 0xc2])
        self.accept_block([(1000, K1_SPK), (1, unknown), (1, short_hash)],
                          'post-quantum, and the shape with an unknown scheme (OP_3) and with a 31-byte key hash')

        print('== a reorg to below step 1')
        tip_before = self.node.getbestblockhash()
        block_below_step1 = self.node.getblockhash(STEP1 - 1)
        self.node.invalidateblock(block_below_step1)
        assert_equal(self.tip(), STEP1 - 2)
        mempool = set(self.node.getrawmempool())
        assert not ({txid_a, w_txid, w_txid2} & mempool), 'a spend that needs step 1 stayed in the mempool below it'
        self.refuse(spend_a, 'post-quantum coinbase -> transparent, next block %d again' % (STEP1 - 1), MUST_SHIELD)
        self.node.reconsiderblock(block_below_step1)
        deadline = time.time() + 60
        while self.node.getbestblockhash() != tip_before:
            assert time.time() < deadline, 'the chain did not return'
            time.sleep(0.5)
        assert_equal(self.node.getblockhash(STEP1), block_step1)
        assert_equal(self.confs(txid_a, self.tip() - STEP1 + 1), self.tip() - STEP1 + 1)
        print('    the chain returned to %s (height %d)' % (tip_before, self.tip()))

        print('== a post-quantum -mineraddress, with -ydf=5')
        self.restart(['-mineraddress=%s' % falcon, '-ydf=5'])
        self.node.generate(1)
        self.sync()
        cb = self.tip_coinbase()
        assert_equal(cb['vout'][0]['scriptPubKey']['hex'], bytes_to_hex_str(self.spk(falcon)))
        assert_equal(len(cb['vout']), 2)
        fund_spk = hex_str_to_bytes(cb['vout'][1]['scriptPubKey']['hex'])
        assert cb['vout'][1]['valueZat'] > 0 and not pq.parse_pqpkh(fund_spk)
        print('    ACCEPTED  block %d: the node\'s own coinbase pays the post-quantum -mineraddress and a legacy fund output' % self.tip())

        print('== the last blocks before step 2')
        self.mine_to(STEP2 - 2)
        legacy2 = self.legacy_coinbase(exclude=[legacy1[:2]])
        legacy2_spend = self.legacy_spend(legacy2, t_spk)
        self.refuse(legacy2_spend, 'mature legacy coinbase -> transparent, next block %d' % (STEP2 - 1), MUST_SHIELD)
        # the boundary in blocks built by hand: the same two spends are refused in block B-1 and valid in block B
        legacy_b = self.legacy_coinbase(exclude=[legacy1[:2], legacy2[:2]])
        legacy_b_spend = self.legacy_spend(legacy_b, t_spk)
        self.refuse(legacy_b_spend, 'another, at tip %d (the block it could enter is %d)' % (STEP2 - 2, STEP2 - 1), MUST_SHIELD)
        self.refuse_in_block(legacy_b_spend, 'the legacy coinbase spend', MUST_SHIELD)
        self.refuse(p2sh_spend, 'the P2SH coinbase spend', MUST_SHIELD)
        self.refuse_in_block(p2sh_spend, 'the P2SH coinbase spend', MUST_SHIELD)
        self.rpc_error(lambda: self.node.sendtoaddress(taddr1, 20), 'oinbase', 'sendtoaddress that needs coinbase')
        self.wallet_send(cb_addr, taddr1, Decimal('1'), expect_refusal='coinbase outputs will not be selected')
        self.accept_block([(1, t_spk)], 'legacy coinbase at %d' % (STEP2 - 1))
        block_before_step2 = self.node.getbestblockhash()
        assert_equal(self.tip(), STEP2 - 1)

        print('== step 2')
        # at tip B-1 the mempool takes what block B may hold
        txid_lb = self.send(legacy_b_spend, 'the legacy coinbase spend, at tip %d (next block %d)' % (STEP2 - 1, STEP2))
        assert_equal(self.pqinfo(), {'step': 2, 'step1height': STEP1, 'step2height': STEP2})
        assert_equal(self.pqinfo(node1), {'step': 1, 'step1height': STEP1, 'step2height': -1})
        p2sh1 = node1.addmultisigaddress(1, [taddr1])
        gbt = self.node.getblocktemplate()
        ref = {'previousblockhash': gbt['previousblockhash'], 'txids': [t['hash'] for t in gbt['transactions']]}
        for addr, kind in ((taddr, 'p2pkh'), (p2sh1, 'p2sh'), (zaddr, 'sapling')):
            self.rpc_error(lambda: self.node.getcoinbasetemplatefor(addr, ref),
                           'Address type cannot receive a coinbase at height %d: %s (a coinbase pays post-quantum addresses only from height %d)' % (STEP2, kind, STEP2),
                           'getcoinbasetemplatefor %s' % kind)
        res = self.node.getcoinbasetemplatefor(falcon, ref)
        assert_equal((res['addresstype'], res['fund'], res['fundrule']), ('pq', 0, 'none'))      # -ydf=5 pays nothing from step 2
        assert_equal(res['pqcoinbase'], {'step': 2, 'step1height': STEP1, 'step2height': STEP2})
        assert_equal(res['amount'], res['subsidy'] + res['fees'])
        assert self.node.getblocksubsidy(STEP2 - 1)['founders'] > 0
        assert_equal(self.node.getblocksubsidy(STEP2)['founders'], 0)
        # node 1 (no step 2) builds what a pool would for each kind; node 0 refuses the block
        self.pool_block(taddr1, builder=node1, expect=NOT_PQ, label='P2PKH')
        self.pool_block(p2sh1, builder=node1, expect=NOT_PQ, label='P2SH')
        self.pool_block(node1.z_getnewaddress('sapling'), builder=node1, expect=SHIELDED_OUT, label='Sapling')
        p2pk = v.push(hex_str_to_bytes(self.node.validateaddress(taddr)['pubkey'])) + bytes([0xac])
        self.refuse_block([(1, p2pk)], 'P2PK', NOT_PQ)
        self.refuse_block([(1, t_spk)], 'P2PKH', NOT_PQ)
        self.refuse_block([(1, unknown)], 'the post-quantum shape with an unknown scheme (OP_3)', NOT_PQ)
        self.refuse_block([(1, K1_SPK[:-1])], 'the post-quantum shape, one byte short', NOT_PQ)
        # the scheme byte: only a registered scheme's OP_n (OP_1, OP_2) qualifies
        for byte, name in ((0x00, 'OP_0'), (0x60, 'OP_16'), (0x4f, 'OP_1NEGATE'), (0x01, 'the byte 0x01, not OP_1')):
            self.refuse_block([(1, K1_SPK[:33] + bytes([byte, 0xc2]))], 'the post-quantum shape with scheme %s' % name, NOT_PQ)
        self.refuse_block([(1000, K1_SPK), (1, unknown)], 'post-quantum miner and a small unknown-scheme output', NOT_PQ)
        # the key hash: exactly 32 bytes
        key_hash = bytes(K1_SPK[1:33])
        for n in (20, 31, 33):
            spk_n = bytes([n]) + (key_hash + b'\x00')[:n] + bytes([0x51, 0xc2])
            assert n != 31 or spk_n == short_hash          # the script a coinbase paid in the grace period
            self.refuse_block([(1, spk_n)], 'the post-quantum shape with a %d-byte key hash' % n, NOT_PQ)
        self.refuse_block([(1, bytes([0x4c, 0x20]) + key_hash + bytes([0x51, 0xc2]))], 'the key hash pushed with OP_PUSHDATA1', NOT_PQ)
        self.refuse_block([(19, K1_SPK), (1, fund_spk)], 'post-quantum miner and the legacy development-fund output', NOT_PQ)
        self.refuse_block([(1000000, K1_SPK), (1, t_spk)], 'post-quantum miner and a small P2PKH output', NOT_PQ)
        self.refuse_block([(1, DATA), (1, K1_SPK)], 'a data output that carries value', NOT_PQ)
        # routes the rules of before the height already close (they give the reason)
        def add_joinsplit(cb):
            js = JSDescription()
            js.nullifiers = [1, 2]
            js.proof = Groth16Proof()
            js.proof.data = bytes(192)
            js.ciphertexts = [bytes(ZC_NOTECIPHERTEXT_SIZE)] * 2
            cb.vJoinSplit.append(js)
            cb.joinSplitPubKey = 0
            cb.joinSplitSig = bytes(64)

        for label, edit, reason in (
                ('a post-quantum coinbase with a negative Sapling value balance and no shielded output',
                 lambda cb: setattr(cb, 'valueBalance', -COIN), 'Block decode failed'),
                ('a post-quantum coinbase with a JoinSplit', add_joinsplit, 'bad-cb-has-joinsplits')):
            cb, gbt = template_coinbase(self.node)
            cb.vout = [CTxOut(sum(o.nValue for o in cb.vout), bytes(K1_SPK))]
            edit(cb)
            cb.rehash()
            best = self.node.getbestblockhash()
            try:
                result, _ = mine_block_raw(self.node, [], coinbase=cb, gbt=gbt)
            except JSONRPCException as e:     # not a transaction the node reads at all
                result = e.error['message']
            assert_equal(result, reason, label)
            assert_equal(self.node.getbestblockhash(), best)
            print('    refused   block %d: %s: %s' % (STEP2, label, result))
        # block B holding the two spends block B-1 refused. Node 1 has no step 2 and would refuse it, so it is
        # shown on node 0 alone and taken back; the spends return to the mempool and are mined after the split below
        self.follow = False
        self.accept_block([(1, K1_SPK)], 'post-quantum, holding the legacy and the P2SH coinbase spends', txs=[legacy_b_spend, p2sh_spend])
        assert_equal(self.tip(), STEP2)
        assert_equal(self.confs(txid_lb, 1), 1)
        self.node.invalidateblock(self.node.getbestblockhash())
        assert_equal(self.tip(), STEP2 - 1)
        assert txid_lb in self.node.getrawmempool()
        self.follow = True
        self.accept_block([(19, K1_SPK), (1, self.spk(slh)), (0, DATA), (0, t_spk)],
                          'post-quantum miner, a fund paid at a post-quantum script, a zero-value data output and a zero-value P2PKH output')
        assert_equal(self.tip(), STEP2)
        block_step2 = self.node.getbestblockhash()

        print('== no step 2 height: never enforced (node 1)')
        sync_blocks(self.nodes[:2])
        self.follow = False
        node1.generate(2)
        cb = self.tip_coinbase(node1)
        assert_equal(cb['vout'][0]['scriptPubKey']['hex'][:6], '76a914')
        assert_equal(node1.getblockcount(), STEP2 + 2)
        time.sleep(2)
        assert_equal(self.tip(), STEP2)                    # node 0 refuses node 1's legacy blocks
        tips = {t['hash']: t['status'] for t in self.node.getchaintips()}
        assert tips.get(node1.getblockhash(STEP2 + 1)) in (None, 'invalid', 'headers-only'), tips
        print('    node 1 mined legacy coinbase blocks %d and %d; node 0 stays at %d' % (STEP2 + 1, STEP2 + 2, STEP2))

        print('== from step 2: the node\'s own coinbase, and old coinbase is free')
        self.node.generate(1)
        cb = self.tip_coinbase()
        assert_equal([o['scriptPubKey']['hex'] for o in cb['vout']], [bytes_to_hex_str(self.spk(falcon))])
        print('    ACCEPTED  block %d: the node\'s own coinbase, one post-quantum output (no fund output under -ydf=5)' % self.tip())
        txid_l2 = self.send(legacy2_spend, 'legacy coinbase mined at %d -> transparent' % (self.tip() - self.confs(legacy2[0]) + 1))
        txid_mixed = self.send(mixed, 'one legacy and one post-quantum coinbase input -> transparent')
        self.confs(txid_l2, 0), self.confs(txid_mixed, 0)      # the wallet knows their inputs are spent
        held = [{'txid': t, 'vout': 0} for t in sorted(cb_only)]      # sendtoaddress leaves that address's coinbase
        self.node.lockunspent(False, held)
        w_txid3 = self.node.sendtoaddress(self.node.getnewaddress(), 20)
        self.node.lockunspent(True, held)
        print('    ACCEPTED  sendtoaddress spending legacy coinbase: %s' % w_txid3)
        # z_sendmany from the legacy address that holds only coinbase: selected now, with change
        w_txid4 = self.wallet_send(cb_addr, taddr1, Decimal('1'))
        tx4 = self.node.getrawtransaction(w_txid4, 1)
        assert {i['txid'] for i in tx4['vin']} <= cb_only, tx4['vin']
        assert_equal(len(tx4['vout']), 2)                      # the payment and the change
        assert_equal(tx4['vShieldedOutput'], [])
        print('    ACCEPTED  z_sendmany from a legacy address spending its coinbase to a transparent address, with change: %s' % w_txid4)
        self.node.generate(1)
        for t in (txid_l2, txid_mixed, w_txid3, w_txid4):
            assert_equal(self.confs(t, 1), 1)
        tip_before = self.node.getbestblockhash()
        height_before = self.tip()

        print('== a reorg to below step 2')
        legacy3 = self.legacy_coinbase()
        legacy3_spend = self.legacy_spend(legacy3, t_spk)
        txid_l3 = self.send(legacy3_spend, 'another legacy coinbase -> transparent (stays in the mempool)')
        self.node.invalidateblock(block_before_step2)
        assert_equal(self.tip(), STEP2 - 2)
        mempool = set(self.node.getrawmempool())
        # txid_l2, txid_mixed and w_txid4 were mined above step 2: the disconnect puts them back in the mempool
        # (DisconnectTip), and removeForReorg takes them out again with txid_l3, which was never mined
        assert not ({txid_l2, txid_mixed, w_txid4, txid_l3} & mempool), 'a spend that needs step 2 stayed in the mempool below it: %s' % mempool
        self.wallet_send(cb_addr, taddr1, Decimal('1'), expect_refusal='coinbase outputs will not be selected')
        self.refuse(legacy3_spend, 'legacy coinbase -> transparent, next block %d again' % (STEP2 - 1), MUST_SHIELD)
        # below the height a legacy coinbase is valid again, and at the height it is not
        other_spk = self.spk(self.node.getnewaddress())     # not the block just invalidated
        self.accept_block([(1, other_spk)], 'legacy coinbase at %d, on the other branch' % (STEP2 - 1))
        self.refuse_block([(1, other_spk)], 'legacy coinbase at %d, on the other branch' % STEP2, NOT_PQ)
        self.node.reconsiderblock(block_before_step2)
        deadline = time.time() + 60
        while self.node.getbestblockhash() != tip_before:
            assert time.time() < deadline, 'the chain did not return'
            time.sleep(0.5)
        assert_equal(self.tip(), height_before)
        assert_equal(self.node.getblockhash(STEP2), block_step2)
        print('    the chain returned to %s (height %d)' % (tip_before, self.tip()))
        # the mined spends are in their block again; the evicted one does not come back by itself
        for t in (txid_l2, txid_mixed, w_txid3, w_txid4):
            assert_equal(self.confs(t, 1), 1)
        assert txid_l3 not in self.node.getrawmempool()
        assert_equal(self.send(legacy3_spend, 'the evicted legacy coinbase spend, sent again above step 2'), txid_l3)
        self.node.generate(1)
        assert_equal(self.confs(txid_l3, 1), 1)
        tip_before = self.node.getbestblockhash()
        height_before = self.tip()

        print('== start-up at step 2, and -reindex')
        stop_node(self.node, 0)
        self.init_refused(0, self.node_args(0, ['-mineraddress=%s' % taddr]),
                                       'from height %d a coinbase pays post-quantum addresses only' % STEP2)
        print('    refused   a start with a -mineraddress that is not post-quantum')
        self.nodes[0] = self.node = start_node(0, tmp, self.node_args(0, ['-mineraddress=%s' % falcon, '-reindex']))
        deadline = time.time() + 300
        while self.node.getblockcount() < height_before:
            assert time.time() < deadline, 'reindex did not reach the tip'
            time.sleep(1)
        assert_equal(self.node.getbestblockhash(), tip_before)
        print('    -reindex reached the same tip, %s (height %d)' % (tip_before, height_before))
        self.node.generate(1)
        assert_equal(self.tip(), height_before + 1)
        # without -mineraddress the wallet mines to a post-quantum address of its own (pqready_mining_key.py)
        stop_node(self.node, 0)
        self.nodes[0] = self.node = start_node(0, tmp, self.node_args(0))
        self.node.generate(1)
        cb = self.tip_coinbase()
        assert_equal(len(cb['vout']), 1)
        own = hex_str_to_bytes(cb['vout'][0]['scriptPubKey']['hex'])
        assert pq.parse_pqpkh(own) and own not in (self.spk(falcon), self.spk(slh)), cb
        print('    ACCEPTED  block %d: no -mineraddress, the wallet\'s own post-quantum mining address' % self.tip())


if __name__ == '__main__':
    PQReadyCoinbaseTest().main()
