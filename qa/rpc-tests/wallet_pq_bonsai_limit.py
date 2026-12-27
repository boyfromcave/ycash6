#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
A Bonsai key at its signature limit, through the wallet's sends (plan beta7, Bonsai section 4.4; doc/pq-bonsai.md).

Regtest, PQREADY at 5, Bonsai at 20, first use at 30. Node 1 imports the vector key "hd-0" with z_importpqkey and a
count (pqsigcount=), restored to one below the limit of a regular key (2097152), and node 0 pays it one coin. Then:

- sendtoaddress and sendmany are REFUSED and sign nothing: the wallet never chooses a post-quantum coin for them
  (audit M-1), so the count stays;
- z_sendmany of its coin is ACCEPTED: that signature is the key's last, validateaddress shows used = limit, and the
  change goes back to the key;
- z_sendmany of the change FAILS with the key's own reason, "pqbonsai-signature-limit" (SignPQBuilderInputs gives the
  signature creator's error, as CWallet::CreateTransaction does, not a generic signing failure); nothing is sent and
  the count stays at the limit.

    ZCASHD=<ycashd> python qa/rpc-tests/wallet_pq_bonsai_limit.py --portseed=<n> --tmpdir=<dir>
"""

from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID,
    assert_equal,
    connect_nodes_bi,
    nuparams,
    start_nodes,
    sync_blocks,
    sync_mempools,
    wait_and_assert_operationid_status,
    z_sendmany_opid,
)
from test_framework import vault as v
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS

COIN = 100000000
PQ_H, H_B, H_U = 5, 20, 30
LIMIT = 2097152    # PQ_BONSAI_LIMIT_REGULAR
MARGIN = 1024      # PQ_BONSAI_RESTORE_MARGIN: a restored count is the given one plus this
# The vector key "hd-0" of src/test/data/pq_bonsai_vectors.json: its text form and its regtest address.
HD0_TEXT = ('3:0:0:e04b63564201d469ccf1e971527e2893d1d49393f27c91f7b2bc1016093a6afb5efa6af6dced0642c4c628b449871dc2'
            'dfb3b6a000d0dd82e1d1c8e0')
HD0_RQB = 'rqb2f56XY1WHfWLDaGk7ros6HMDgMWUmpZMziUinmpqkctgh5Sz2X'
VALUE = COIN       # 1 YEC a coin


def zat(x):
    return int(Decimal(str(x)) * COIN)


def refused(call, *args):
    """The error message of a call that must fail."""
    try:
        result = call(*args)
    except JSONRPCException as e:
        return e.error['message']
    raise AssertionError('%s%r was accepted: %r' % (call, args, result))


class WalletPQBonsaiLimitTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def setup_network(self, split=False):
        args = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalconheight=%d' % PQ_H,
                                           '-pqbonsaiheight=%d' % H_B, '-pqfeaturesuseheight=%d' % H_U]
        self.nodes = start_nodes(2, self.options.tmpdir, extra_args=[args, args])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def mine(self, n=1):
        sync_blocks(self.nodes)
        sync_mempools(self.nodes)
        self.nodes[0].generate(n)
        sync_blocks(self.nodes)

    def fund(self, address):
        """One coin of VALUE at address, in a transaction of node 0 (its coinbase coins), confirmed."""
        n0 = self.nodes[0]
        spk = bytes.fromhex(n0.validateaddress(address)['scriptPubKey'])
        u = [u for u in sorted(n0.listunspent(1), key=lambda u: -u['amount']) if u['txid'] not in self.used][0]
        self.used.add(u['txid'])
        change = bytes.fromhex(n0.validateaddress(n0.getnewaddress())['scriptPubKey'])
        tx = v.make_tx([(u['txid'], u['vout'], 0xffffffff)], [(VALUE, spk), (zat(u['amount']) - VALUE - 50000, change)])
        signed = n0.signrawtransaction(v.tx_hex(tx))
        assert signed['complete'], signed
        n0.sendrawtransaction(signed['hex'])
        self.mine()

    def used_count(self):
        return self.nodes[1].validateaddress(HD0_RQB)['pqsignatures']['used']

    def send(self, amount, status='success', error=None):
        """z_sendmany of `amount` from the Bonsai address to node 0 (the change goes back to it)."""
        opid = z_sendmany_opid(self.nodes[1], HD0_RQB, [(self.dest, amount)])
        return wait_and_assert_operationid_status(self.nodes[1], opid, status, error, timeout=90)

    def run_test(self):
        n0, n1 = self.nodes
        self.used = set()
        self.mine(H_U + 101)
        assert_equal(n1.getblockchaininfo()['pqfeatures']['bonsai']['nextblock'], True)
        self.dest = n0.getnewaddress()

        print('== z_importpqkey of a Bonsai key restored to one signature below its limit')
        got = n1.z_importpqkey('%s pqsigcount=%d:0' % (HD0_TEXT, LIMIT - MARGIN - 1), False)
        assert_equal((got['scheme'], got['address']), (3, HD0_RQB))
        assert_equal(n1.validateaddress(HD0_RQB)['pqsignatures'],
                     {'used': LIMIT - 1, 'limit': LIMIT, 'mode': 'regular', 'exact': False})
        self.fund(HD0_RQB)
        assert_equal(zat(n1.z_getbalance(HD0_RQB)), VALUE)

        print('== sendtoaddress and sendmany never choose the post-quantum coin: nothing is signed')
        for name, call, args in (('sendtoaddress', n1.sendtoaddress, (self.dest, Decimal('0.5'))),
                                 ('sendmany', n1.sendmany, ('', {self.dest: Decimal('0.5')}))):
            msg = refused(call, *args)
            assert 'post-quantum addresses' in msg, (name, msg)
            assert_equal(self.used_count(), LIMIT - 1)
            print('    refused   %s: %s' % (name, msg[:90]))

        print('== its last signature: z_sendmany of its one coin')
        txid = self.send(Decimal('0.5'))
        tx = n1.decoderawtransaction(n1.gettransaction(txid)['hex'])
        assert_equal(len(tx['vin']), 1)
        assert_equal(self.used_count(), LIMIT)
        self.mine()
        assert zat(n1.z_getbalance(HD0_RQB)) > 0   # the change, back at the key
        print('    ACCEPTED  z_sendmany %s..., the key at %d of %d' % (txid[:16], LIMIT, LIMIT))

        print('== at its limit: the key signs nothing more, and the send says why')
        balance = n1.z_getbalance(HD0_RQB)
        self.send(Decimal('0.1'), 'failed', 'pqbonsai-signature-limit')
        print('    refused   z_sendmany: pqbonsai-signature-limit')
        assert_equal(self.used_count(), LIMIT)
        assert_equal(n1.getrawmempool(), [])
        assert_equal(n1.z_getbalance(HD0_RQB), balance)

if __name__ == '__main__':
    WalletPQBonsaiLimitTest().main()
