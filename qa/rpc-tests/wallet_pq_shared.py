#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Wallet sends with shared post-quantum signatures (docs/plans/beta7/sections/shared-signatures.md, SS-4).

  node 0   the miner and funder (ECC coins); the pool for the coinbase of node 2's post-quantum address
  node 1   -pqsharesigs=0: signs one coin at a time, as before
  node 2   the default: shares from the first-use height H (-pqfeaturesuseheight) on

  below H      z_mergetoaddress of two Falcon coins signs both (the sizes and fees of today)
  from H       z_mergetoaddress of 1, 2, 10 and 50 coins of one address, for both schemes, and 100 Falcon coins: one
               signature, and the size and the fee of the table in shared-signatures.md §1 (a v4 transaction with
               one post-quantum output, the ZIP-317 conventional fee); node 1 merges 10 Falcon coins one by one
               (16,273 bytes, 54,000 zat)
  z_sendmany   10 coins with change: one signature; the fee is the ZIP-317 conventional fee of the signed
               transaction, or at most one action more
  fundrawtransaction   three named coins of one address are priced in full (the dummy form does not share: the
               caller signs with signrawtransaction, whose default type signs one by one); the default signature is
               accepted, ALL|PQSHARED makes one signature
  z_shieldcoinbase   100 coinbase coins of a Falcon address, one signature
  rejected     a send from a locked wallet (RPC_WALLET_UNLOCK_NEEDED)

    ZCASHD=<ycashd> python qa/rpc-tests/wallet_pq_shared.py --portseed=<n> --tmpdir=<dir>
"""

import time
from decimal import Decimal
from io import BytesIO

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CBlock, CTransaction
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, VAULT_BRANCH_ID, assert_equal, bitcoind_processes, bytes_to_hex_str, connect_nodes_bi,
    hex_str_to_bytes, nuparams, start_node, start_nodes, sync_blocks, sync_mempools,
    wait_and_assert_operationid_status, z_mergetoaddress_call, z_sendmany_opid,
)
from test_framework import vault as v
from test_framework.yellowback_util import (
    YCASH_BLOSSOM_BRANCH_ID, YCASH_BRANCH_ID, YCASH_CANOPY_BRANCH_ID, YCASH_HEARTWOOD_BRANCH_ID,
)

COIN = 100000000
H = 260                     # the first-use height of shared signatures
VALUE = 10000000            # 0.1 YEC a coin
# shared-signatures.md §1: (bytes, fee) of a v4 transaction with one post-quantum output.
TABLE = {
    ('slh', 1): (8054, 27000), ('slh', 2): (8095, 27000), ('slh', 10): (8423, 28000), ('slh', 50): (10063, 33500),
    ('falcon', 1): (1693, 5500), ('falcon', 2): (1734, 6000), ('falcon', 10): (2062, 7000),
    ('falcon', 50): (3702, 12500), ('falcon', 100): (5752, 19000),
}
TODAY = {('falcon', 2): (3313, 11000), ('falcon', 10): (16273, 54000)}
ADDRESS_TYPE = {'slh': 'pqslh', 'falcon': 'pq'}


def zat(x):
    return int(Decimal(str(x)) * COIN)


def block_from(gbt, coinbase_hex):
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


def conventional_fee(tx_json, hex_):
    """The ZIP-317 conventional fee of a transparent-only transaction: 500 per logical action, at least 2 actions."""
    tx = v.tx_from_hex(hex_)
    in_bytes = sum(36 + len(i.scriptSig) + (1 if len(i.scriptSig) < 253 else 3) + 4 for i in tx.vin)
    out_bytes = sum(8 + len(o.scriptPubKey) + 1 for o in tx.vout)
    actions = max(-(-in_bytes // 150), -(-out_bytes // 34))
    return 500 * max(2, actions)


class WalletPQSharedTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.cache_behavior = 'clean'

    def node_args(self, i):
        a = [nuparams(YCASH_BRANCH_ID, 1), nuparams(YCASH_BLOSSOM_BRANCH_ID, 1), nuparams(YCASH_HEARTWOOD_BRANCH_ID, 3),
             nuparams(YCASH_CANOPY_BRANCH_ID, 3), nuparams(PQREADY_BRANCH_ID, 4), nuparams(VAULT_BRANCH_ID, 4),
             '-pqfalconheight=4', '-pqfeaturesuseheight=%d' % H]
        return a + (['-pqsharesigs=0'] if i == 1 else []) + (['-experimentalfeatures', '-developerencryptwallet'] if i == 2 else [])

    def setup_network(self, split=False):
        self.nodes = start_nodes(3, self.options.tmpdir, extra_args=[self.node_args(i) for i in range(3)])
        for i in (1, 2):
            connect_nodes_bi(self.nodes, 0, i)
        self.is_network_split = False

    def sync(self):
        sync_blocks(self.nodes)
        sync_mempools(self.nodes)

    def mine(self, n=1):
        self.sync()
        self.nodes[0].generate(n)
        self.sync()

    def fund(self, node, kind, count):
        """`count` coins of VALUE at a new address of `node`, in one transaction of node 0, confirmed."""
        n0 = self.nodes[0]
        address = node.getnewaddress('', ADDRESS_TYPE[kind])
        spk = bytes.fromhex(node.validateaddress(address)['scriptPubKey'])
        need = VALUE * count + 100000
        ins, total = [], 0
        for u in sorted(n0.listunspent(1), key=lambda u: -u['amount']):
            if u['txid'] in self.used:
                continue
            ins.append((u['txid'], u['vout'], 0xffffffff))
            self.used.add(u['txid'])
            total += zat(u['amount'])
            if total >= need:
                break
        assert total >= need
        change = bytes.fromhex(n0.validateaddress(n0.getnewaddress())['scriptPubKey'])
        tx = v.make_tx(ins, [(VALUE, spk)] * count + [(total - VALUE * count - 50000, change)])
        signed = n0.signrawtransaction(v.tx_hex(tx))
        assert signed['complete'], signed
        n0.sendrawtransaction(signed['hex'])
        self.mine()
        return address

    def tx_of(self, node, txid):
        hex_ = node.gettransaction(txid)['hex']
        return node.decoderawtransaction(hex_), hex_

    def signed_inputs(self, tx):
        return sum(1 for i in tx['vin'] if i['scriptSig']['hex'] != '')

    def merge(self, node, kind, count, dest_kind=None):
        """z_mergetoaddress of `count` new coins of one address to a post-quantum address: (size, fee, signatures)."""
        source = self.fund(node, kind, count)
        dest = node.getnewaddress('', ADDRESS_TYPE[dest_kind or kind])
        res = z_mergetoaddress_call(node, [source], dest, None, 0)
        assert_equal(res['mergingUTXOs'], count)
        txid = wait_and_assert_operationid_status(node, res['opid'], timeout=600)
        tx, hex_ = self.tx_of(node, txid)
        assert_equal(len(tx['vout']), 1)
        fee = VALUE * count - zat(tx['vout'][0]['value'])
        self.mine()
        return len(hex_) // 2, fee, self.signed_inputs(tx)

    def pool_block(self, address):
        pool = self.nodes[0]
        self.sync()
        gbt = pool.getblocktemplate()
        ref = {'previousblockhash': gbt['previousblockhash'], 'txids': [t['hash'] for t in gbt['transactions']]}
        res = pool.getcoinbasetemplatefor(address, ref)
        block = block_from(gbt, res['data'])
        assert_equal(pool.submitblock(bytes_to_hex_str(block.serialize())), None)
        self.sync()

    def run_test(self):
        n0, n1, n2 = self.nodes
        self.used = set()
        self.mine(150)

        print('Below the first-use height: two Falcon coins, each signed by itself')
        assert n0.getblockcount() + 1 < H
        size, fee, sigs = self.merge(n2, 'falcon', 2)
        assert_equal((size, fee, sigs), TODAY[('falcon', 2)] + (2,))

        print('The coinbase of a Falcon address, for z_shieldcoinbase later: 100 blocks')
        miner = n2.getnewaddress('', 'pq')
        for _ in range(100):
            self.pool_block(miner)
        self.mine(max(0, H - 1 - n0.getblockcount()))
        assert_equal(n0.getblockcount(), H - 1)
        assert_equal(n2.getblockchaininfo()['pqfeatures']['sharedsignatures']['nextblock'], True)

        print('From the first-use height: one signature per address, the sizes and fees of the table')
        for kind in ('falcon', 'slh'):
            for count in (1, 2, 10, 50) + ((100,) if kind == 'falcon' else ()):
                size, fee, sigs = self.merge(n2, kind, count)
                print('  %s x %d: %d bytes, fee %d, %d signature(s)' % (kind, count, size, fee, sigs))
                assert_equal((size, fee), TABLE[(kind, count)])
                assert_equal(sigs, 1)

        print('-pqsharesigs=0: ten Falcon coins, each signed by itself')
        size, fee, sigs = self.merge(n1, 'falcon', 10)
        assert_equal((size, fee, sigs), TODAY[('falcon', 10)] + (10,))

        print('z_sendmany of ten coins with change: one signature, the fee of the final size')
        source = self.fund(n2, 'falcon', 10)
        opid = z_sendmany_opid(n2, source, [(n0.getnewaddress(), Decimal('0.55'))])
        txid = wait_and_assert_operationid_status(n2, opid, timeout=600)
        tx, hex_ = self.tx_of(n2, txid)
        assert_equal(self.signed_inputs(tx), 1)
        assert_equal(len(tx['vin']), 6)                      # 0.55 + fee needs six coins of 0.1, largest first
        fee = 6 * VALUE - sum(zat(o['value']) for o in tx['vout'])
        expected = conventional_fee(tx, hex_)
        assert expected <= fee <= expected + 500, (fee, expected)
        self.mine()

        print('fundrawtransaction of three named coins of one address: priced in full, as signrawtransaction signs them')
        source = self.fund(n2, 'falcon', 3)
        coins = [u for u in n2.listunspent(1) if u['address'] == source]
        assert_equal(len(coins), 3)
        raw = n2.createrawtransaction([{'txid': u['txid'], 'vout': u['vout']} for u in coins], {n0.getnewaddress(): Decimal('0.25')})
        funded = n2.fundrawtransaction(raw)
        one_by_one = n2.signrawtransaction(funded['hex'])
        assert one_by_one['complete']
        assert_equal(self.signed_inputs(n2.decoderawtransaction(one_by_one['hex'])), 3)
        assert zat(funded['fee']) >= conventional_fee(None, one_by_one['hex'])
        shared = n2.signrawtransaction(funded['hex'], None, None, 'ALL|PQSHARED')
        assert_equal(self.signed_inputs(n2.decoderawtransaction(shared['hex'])), 1)
        n2.sendrawtransaction(one_by_one['hex'])
        self.mine()

        print('z_shieldcoinbase of 100 coinbase coins of one Falcon address: one signature')
        self.mine(101)                                       # every one of the 100 rewards mature
        zaddr = n2.z_getnewaddress('sapling')
        res = n2.z_shieldcoinbase(miner, zaddr, None, 0)
        assert_equal(res['shieldingUTXOs'], 100)
        txid = wait_and_assert_operationid_status(n2, res['opid'], timeout=600)
        tx, _hex = self.tx_of(n2, txid)
        assert_equal(len(tx['vin']), 100)
        assert_equal(self.signed_inputs(tx), 1)
        self.mine()

        print('Rejected: a locked wallet')
        source = self.fund(n2, 'falcon', 2)
        dest = n2.getnewaddress('', 'pq')
        n2.encryptwallet('pass')
        bitcoind_processes[2].wait()
        self.nodes[2] = n2 = start_node(2, self.options.tmpdir, self.node_args(2))
        connect_nodes_bi(self.nodes, 0, 2)
        try:
            z_mergetoaddress_call(n2, [source], dest, None, 0)
        except JSONRPCException as e:
            assert_equal(e.error['code'], -13)
        else:
            raise AssertionError('a locked wallet merged')
        n2.walletpassphrase('pass', 60)
        size, fee, sigs = self.merge(n2, 'falcon', 2)
        assert_equal((size, fee, sigs), TABLE[('falcon', 2)] + (1,))


if __name__ == '__main__':
    WalletPQSharedTest().main()
