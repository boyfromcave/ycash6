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
  a reorg       node 0 invalidates W-1, takes a deposit into block W-1' (valid there), then reconsiders:
                the reorg back to the longer chain takes the deposit out of the block and the mempool

The Yugen verifier helper must be at src/yugen-leafverify or $YUGEN_LEAFVERIFY (no bundle is made).

    ZCASHD=<ycashd> python qa/rpc-tests/sapling_withdraw_only.py --portseed=<n> --tmpdir=<dir>
"""

from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    VAULT_BRANCH_ID, assert_equal, connect_nodes_bi, nuparams, start_nodes, sync_blocks, sync_mempools,
    wait_and_assert_operationid_status, z_mergetoaddress_call, z_sendmany_opid,
)
from test_framework import vault as v
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, template_coinbase
from test_framework.yugen_util import yugen_helper

COIN = 100000000
FEE = 100000
YUGEN_BRANCH_ID = 0x59474E30
STEP2, W = 200, 230
RULE = 'bad-txns-sapling-withdraw-only'
WALLET_RULE = 'Sapling withdraw-only'
ARGS = list(YCASH_UPGRADE_ARGS) + [
    nuparams(VAULT_BRANCH_ID, 16), nuparams(YUGEN_BRANCH_ID, 32),
    '-yugenverifier=' + yugen_helper('YUGEN_LEAFVERIFY', 'yugen-leafverify'),
    '-regtestshieldcoinbase', '-pqcoinbaseonlyheight=%d' % STEP2, '-saplingwithdrawonlyheight=%d' % W,
    '-checkmempool=1',
]


class SaplingWithdrawOnlyTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [ARGS, ARGS])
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
        self.mine_to(W + 1)
        for t in (s2s, s2t):
            assert_equal(self.height_of(t), W + 1)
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
        print('== done')


if __name__ == '__main__':
    SaplingWithdrawOnlyTest().main()
