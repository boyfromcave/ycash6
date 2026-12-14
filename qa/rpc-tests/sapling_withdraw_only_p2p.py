#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
A Sapling deposit refused at the withdraw-only height scores no peer (doc/yugen-node.md, "Sapling
withdraw-only", rule 1): the height has no branch ID and no protocol version, so a peer whose tip is a
block behind it relays deposits honestly.

Regtest: Vault 16, Yugen 32, step 2 150, W 170. Node 0 (the peer a block behind) makes twelve
transparent -> Sapling deposits with the next block at W - 1, where they are valid and in its mempool.
Node 1 (not linked to node 0) is fed node 0's blocks up to W - 2 and mines block W - 1 itself, so its
next block is W. A P2P probe relays the
twelve deposits to node 1: each is refused (a `reject` message naming bad-txns-sapling-withdraw-only),
none enters node 1's mempool, and the probe stays connected with ban score 0. At DoS 10 per refusal the
eleventh would have banned it.

The Yugen verifier helper must be at src/yugen-leafverify or $YUGEN_LEAFVERIFY (Yugen must be active at
or below W; no Yugen transaction is made).

    ZCASHD=<ycashd> python qa/rpc-tests/sapling_withdraw_only_p2p.py --portseed=<n> --tmpdir=<dir>
"""

import time
from decimal import Decimal

from test_framework.mininode import NetworkThread, NodeConn, mininode_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    VAULT_BRANCH_ID, assert_equal, nuparams, p2p_port, start_nodes, wait_and_assert_operationid_status,
    z_sendmany_opid,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS
from test_framework.yugen_util import yugen_helper
from tx_expiry_helper import TestNode
from yugen_strip import PROTO, msg_rawtx

YUGEN_BRANCH_ID = 0x59474E30
STEP2, W = 150, 170
DEPOSITS = 12
RULE = 'bad-txns-sapling-withdraw-only'
ARGS = list(YCASH_UPGRADE_ARGS) + [
    nuparams(VAULT_BRANCH_ID, 16), nuparams(YUGEN_BRANCH_ID, 32),
    '-yugenverifier=' + yugen_helper('YUGEN_LEAFVERIFY', 'yugen-leafverify'),
    '-pqcoinbaseonlyheight=%d' % STEP2, '-saplingwithdrawonlyheight=%d' % W,
]


class Probe(TestNode):
    """A P2P peer that keeps every `reject` message it receives."""
    def __init__(self):
        super().__init__()
        self.rejects = []

    def on_reject(self, conn, message):
        self.rejects.append(message)


class SaplingWithdrawOnlyP2PTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def setup_network(self, split=False):
        # No node links: node 1 hears of the deposits from the probe only.
        self.nodes = start_nodes(2, self.options.tmpdir, [ARGS, ARGS])
        self.is_network_split = False

    def feed(self, height):
        n0, n1 = self.nodes
        for h in range(n1.getblockcount() + 1, height + 1):
            assert n1.submitblock(n0.getblock(n0.getblockhash(h), 0)) in (None, 'duplicate'), h
        assert_equal(n1.getblockcount(), height)

    def run_test(self):
        n0, n1 = self.nodes

        print('== node 0: twelve deposits with the next block at W - 1')
        n0.generate(120)
        taddrs = [n0.getnewaddress() for _ in range(DEPOSITS)]
        for t in taddrs:
            n0.sendtoaddress(t, Decimal('1'))
        n0.generate(W - 2 - n0.getblockcount())
        assert_equal(n0.getblockcount(), W - 2)
        deadline = time.time() + 60                 # the wallet learns of blocks asynchronously
        while len(n0.listunspent(1, 9999999, taddrs)) < DEPOSITS:
            assert time.time() < deadline, 'the wallet did not see the funding coins'
            time.sleep(0.2)
        zaddr = n0.z_getnewaddress('sapling')
        deposits = []
        for t in taddrs:
            txid = wait_and_assert_operationid_status(n0, z_sendmany_opid(n0, t, [(zaddr, Decimal('0.5'))]))
            deposits.append((txid, n0.getrawtransaction(txid)))
        pool0 = set(n0.getrawmempool())
        assert all(txid in pool0 for txid, _ in deposits), 'a deposit below W was not accepted'
        print('    ACCEPTED  %d deposits on node 0 (next block %d)' % (DEPOSITS, W - 1))

        print('== node 1: the next block is W')
        self.feed(W - 2)
        n1.generate(1)                          # block W - 1, mined by node 1 (node 0 would put the deposits in it)
        assert_equal(n1.getblockcount(), W - 1)
        assert_equal(n0.getblockcount(), W - 2)
        assert_equal(n1.getrawmempool(), [])

        probe = Probe()
        probe.add_connection(NodeConn('127.0.0.1', p2p_port(1), n1, probe, 'regtest', PROTO))
        NetworkThread().start()
        probe.wait_for_verack()
        peers = n1.getpeerinfo()
        assert_equal(len(peers), 1)
        assert_equal(peers[0]['banscore'], 0)

        print('== the probe relays the twelve deposits to node 1')
        for txid, raw in deposits:
            probe.send_message(msg_rawtx(bytes.fromhex(raw)))
            probe.sync_with_ping(timeout=60)
        assert not probe.conn_closed, 'the probe was disconnected'
        peers = n1.getpeerinfo()
        assert_equal(len(peers), 1)
        assert_equal(peers[0]['banscore'], 0)
        assert_equal(n1.listbanned(), [])
        pool1 = set(n1.getrawmempool())
        assert not any(txid in pool1 for txid, _ in deposits), 'node 1 took a deposit at W'
        deadline = time.time() + 30
        while True:
            with mininode_lock:
                refused = {'%064x' % r.data: r.reason.decode() for r in probe.rejects}
            if len(refused) >= DEPOSITS or time.time() > deadline:
                break
            time.sleep(0.2)
        assert_equal(refused, {txid: RULE for txid, _ in deposits})
        print('    refused   %d deposits (%s); the probe is connected, ban score 0' % (DEPOSITS, RULE))
        probe.connection.disconnect_node()


if __name__ == '__main__':
    SaplingWithdrawOnlyP2PTest().main()
