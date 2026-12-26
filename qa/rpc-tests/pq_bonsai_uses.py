#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
What a Bonsai coin can be used for, with the shielding rule on (beta7 BZ-6 step 3; bonsai.md 4.6).

Regtest with -regtestshieldcoinbase: PQREADY at 5, step 1 at 8, Bonsai and first use at 120, step 2 at 400.
Node 0 is the pool, node 1 follows by P2P.

  1. coinbase payout: getcoinbasetemplatefor of an rqb... address is refused below the first-use height and gives a
     coinbase that pays the address in full from it; the block is valid on both nodes
  2. the spend of that coinbase coin, once mature, to a transparent output between the steps: valid (the shielding
     waiver of a post-quantum coinbase coin, bonsai.md 5 R2c); the same spend of an ECC coinbase coin is refused,
     bad-txns-coinbase-spend-has-transparent-outputs
  3. a shared group of 10 Bonsai coins: one signature, the other nine inputs empty, relayed and mined; with the leader
     damaged it is refused
  4. pay to, spend from and change: a spend of a Bonsai coin with a Bonsai change output, relayed and mined

    ZCASHD=<ycashd> python qa/rpc-tests/pq_bonsai_uses.py --tmpdir=<dir>
"""

from io import BytesIO

from test_framework import pq
from test_framework import pqshared
from test_framework import vault as v
from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CTransaction
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, bytes_to_hex_str, connect_nodes_bi, hex_str_to_bytes, nuparams, signing_branch_id,
    start_node, sync_blocks, sync_mempools,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, template_coinbase, wif_to_secret
from pq_bonsai_rule import bonsai_key, bonsai_spend, has_bonsai, slh_key, slh_spend
from wallet_pq_shared import block_from

PQ_H, STEP1, H_B, STEP2 = 5, 8, 120, 400
FEE = 100000
MUST_SHIELD = 'bad-txns-coinbase-spend-has-transparent-outputs'
FALSE = 'Script evaluated without error but finished with a false/empty top stack element'


class BonsaiUsesTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def node_args(self):
        return list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-regtestshieldcoinbase',
                                           '-pqfalconheight=%d' % PQ_H, '-pqcoinbaseheight=%d' % STEP1,
                                           '-pqcoinbaseonlyheight=%d' % STEP2, '-pqbonsaiheight=%d' % H_B,
                                           '-pqfeaturesuseheight=%d' % H_B]

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args()) for i in range(2)]
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def sync(self):
        sync_blocks(self.nodes)
        sync_mempools(self.nodes)

    def mine(self, n=1):
        self.nodes[0].generate(n)
        self.sync()

    def pool_block(self, address):
        """The block of node 0's template whose coinbase getcoinbasetemplatefor makes for `address`."""
        pool = self.nodes[0]
        gbt = pool.getblocktemplate()
        ref = {'previousblockhash': gbt['previousblockhash'], 'txids': [t['hash'] for t in gbt['transactions']]}
        res = pool.getcoinbasetemplatefor(address, ref)
        block = block_from(gbt, res['data'])
        assert_equal(pool.submitblock(bytes_to_hex_str(block.serialize())), None)
        self.sync()
        cb = CTransaction()
        cb.deserialize(BytesIO(hex_str_to_bytes(res['data'])))
        cb.rehash()
        return cb

    def relay(self, tx, expect=None, label=''):
        try:
            txid = self.nodes[0].sendrawtransaction(v.tx_hex(tx))
        except JSONRPCException as e:
            assert expect is not None and expect in e.error['message'], (label, expect, e.error['message'])
            print('    refused   %s: %s' % (label, e.error['message'][:110]))
            return None
        assert expect is None, (label, 'relayed, expected %r' % expect)
        sync_mempools(self.nodes)
        print('    RELAYED   %s' % label)
        return txid

    def run_test(self):
        n0, n1 = self.nodes
        assert has_bonsai(n0), 'this build has no Bonsai (pq::BonsaiBuilt)'
        key = bonsai_key('uses')
        address = n0.decodescript(key.script.hex())['addresses'][0]
        assert address.startswith('rqb'), address
        t_spk = v.node_spk(n0)
        slh_sk, slh_spk = slh_key('uses-funding')
        self.mine(H_B - 2)

        print('1. coinbase payout to %s' % address)
        gbt = n0.getblocktemplate()
        ref = {'previousblockhash': gbt['previousblockhash'], 'txids': []}
        try:
            n0.getcoinbasetemplatefor(address, ref)
            raise AssertionError('getcoinbasetemplatefor paid a Bonsai address below the first-use height')
        except JSONRPCException as e:
            print('    refused   getcoinbasetemplatefor for block %d: %s' % (H_B - 1, e.error['message'][:110]))
        self.mine(1)
        cb = self.pool_block(address)
        assert_equal([o.scriptPubKey for o in cb.vout if o.nValue > 0][0], key.script)
        value = sum(o.nValue for o in cb.vout if o.scriptPubKey == key.script)
        print('    ACCEPTED  block %d pays %d zatoshi to the address, on both nodes' % (n0.getblockcount(), value))
        ecc_cb = n0.getblock(n0.getblockhash(H_B - 2), 2)['tx'][0]

        print('2. the spend of the coinbase coin, to a transparent output, between the steps')
        self.mine(100)
        spend = bonsai_spend(key, (cb.hash, 0, cb.vout[0].nValue), [(cb.vout[0].nValue - FEE, t_spk)], signing_branch_id(n0))
        self.relay(spend, label='the Bonsai coinbase coin to P2PKH')
        out = ecc_cb['vout'][0]
        ecc = v.make_tx([(ecc_cb['txid'], 0, 0xffffffff)], [(int(out['valueZat']) - FEE, t_spk)])
        v.sign_p2pkh_input(ecc, 0, wif_to_secret(n0.dumpprivkey(out['scriptPubKey']['addresses'][0])), int(out['valueZat']),
                           signing_branch_id(n0))
        self.relay(ecc, MUST_SHIELD, 'an ECC coinbase coin to P2PKH')
        self.mine(1)
        assert_equal(n1.gettxout(spend.hash, 0)['confirmations'], 1)

        print('3. a shared group of ten Bonsai coins')
        fund_cb, gbt = template_coinbase(n0)
        fund_cb.vout[0].scriptPubKey = slh_spk
        fund_cb.rehash()
        assert_equal(mine_block_raw(n0, [], coinbase=fund_cb, gbt=gbt)[0], None)
        self.mine(100)
        each = (fund_cb.vout[0].nValue - FEE) // 12
        fund = slh_spend(slh_sk, slh_spk, (fund_cb.hash, 0, fund_cb.vout[0].nValue), [(each, key.script)] * 12, signing_branch_id(n0))
        self.relay(fund, label='an SLH-DSA coinbase coin to twelve Bonsai outputs')
        self.mine(1)
        coins = [(fund.hash, i, each) for i in range(12)]
        spent = [(each, key.script)] * 10
        tx = v.make_tx([(c[0], c[1], v.SEQUENCE_FINAL) for c in coins[:10]], [(each * 10 - FEE, t_spk)])
        msg = pqshared.shared_digest(tx, spent, key.script, signing_branch_id(n0))
        leader = pq.pq_scriptsig(key.pk, key.sign(msg) + bytes([pqshared.SIGHASH_PQ_SHARED]))
        for i in range(10):
            tx.vin[i].scriptSig = leader if i == 0 else b''
        tx.rehash()
        damaged = v.tx_from_hex(v.tx_hex(tx))
        damaged.vin[0].scriptSig = leader[:100] + bytes([leader[100] ^ 1]) + leader[101:]
        damaged.rehash()
        self.relay(damaged, FALSE, 'the group with its leader damaged')
        self.relay(tx, label='ten Bonsai coins, one signature (%d bytes of inputs)' % sum(41 + len(i.scriptSig) for i in tx.vin))
        self.mine(1)
        assert_equal(n1.getrawtransaction(tx.hash, 1)['confirmations'], 1)

        print('4. pay to, spend from and change')
        change = bonsai_spend(key, coins[10], [(each // 2, t_spk), (each - each // 2 - FEE, key.script)], signing_branch_id(n0))
        self.relay(change, label='a Bonsai coin to P2PKH with Bonsai change')
        self.mine(1)
        again = bonsai_spend(key, (change.hash, 1, each - each // 2 - FEE), [(each - each // 2 - 2 * FEE, t_spk)], signing_branch_id(n0))
        self.relay(again, label='the change spent')
        self.mine(1)
        assert_equal(n0.getbestblockhash(), n1.getbestblockhash())
        assert_equal(n0.gettxoutsetinfo()['hash_serialized'], n1.gettxoutsetinfo()['hash_serialized'])


if __name__ == '__main__':
    BonsaiUsesTest().main()
