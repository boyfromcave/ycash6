#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
A running miner across step 2 of the PQREADY coinbase rule (doc/pqready.md, "The coinbase rule"): no node
that was mining before the height stops at it for want of a restart, and one that must stop says why.

Regtest with -regtestshieldcoinbase, PQREADY at 5, step 1 at 10, step 2 at 20 (B). Each node has its own chain.

  node 0   a wallet, no -mineraddress: ONE generate call from height 0 to past B
  node 1   the same: a getblocktemplate long poll held while block B-1 arrives
  node 2   the same, with the built-in miner (-gen=1): on regtest it stops after one block (stock), so one
           block per start, on both sides of B; its loop across B cannot be run here
  node 3   a P2PKH -mineraddress, then a Sapling one: the refusal of getblocktemplate and generate at B, the
           start-up warning below B
  node 4   an encrypted wallet, locked at B: refused by name; unlocked once, it mines on, locked again
  node 5   step 1 at 130, step 2 at 131 (a grace period of one block), a post-quantum -mineraddress set
           long before step 1: paid from PQREADY, its reward shielded with z_shieldcoinbase before step 1
           and spent to a transparent address from it, and the node mines through both heights untouched

    ZCASHD=<ycashd> python qa/rpc-tests/pqready_mining_live.py --portseed=<n> --tmpdir=<dir>
"""

import http.client
import os
import threading
import time
from decimal import Decimal
from io import BytesIO

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CTransaction
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, bitcoind_processes, bytes_to_hex_str, get_rpc_proxy, hex_str_to_bytes, nuparams,
    rpc_url, start_node, wait_and_assert_operationid_status, wait_bitcoinds, z_sendmany_opid,
)
from test_framework import pq
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS

PQ_H, STEP1, STEP2 = 5, 10, 20
LATE1, LATE2 = 130, 131
REFUSAL = 'pq-coinbase-miner-address'


class PQReadyMiningLiveTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 6
        self.cache_behavior = 'clean'

    def node_args(self, extra=None, step1=STEP1, step2=STEP2):
        return (list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-regtestshieldcoinbase',
                                            '-pqcoinbaseheight=%d' % step1, '-pqcoinbaseonlyheight=%d' % step2] + list(extra or []))

    def setup_network(self, split=False):
        self.nodes = []            # each case starts its own node, and stops it
        self.is_network_split = False

    def start(self, i, extra=None, **kw):
        node = start_node(i, self.options.tmpdir, self.node_args(extra, **kw))
        self.nodes.append(node)        # the framework stops what is still listed if a case fails
        return node

    def stop(self, node, i):
        self.nodes = [n for n in self.nodes if n is not node]
        try:
            node.stop()
        except (http.client.HTTPException, ConnectionError):
            pass                       # the node may close the connection before it answers
        assert_equal(bitcoind_processes[i].wait(), 0)
        del bitcoind_processes[i]

    def coinbase_out(self, node, height):
        vout = node.getblock(node.getblockhash(height), 2)['tx'][0]['vout']
        assert_equal(len(vout), 1)
        return vout[0]['scriptPubKey']

    def log(self, i, needle):
        with open(os.path.join(self.options.tmpdir, 'node%d' % i, 'regtest', 'debug.log'), encoding='utf-8', errors='replace') as f:
            return [l for l in f if needle in l]

    def wait_height(self, node, height, timeout=180):
        deadline = time.time() + timeout
        while node.getblockcount() < height:
            assert time.time() < deadline, 'height %d not reached (at %d)' % (height, node.getblockcount())
            time.sleep(0.25)

    def confirmed(self, node, txid):
        """The wallet follows the tip a moment later."""
        deadline = time.time() + 60
        while True:
            try:
                if node.gettransaction(txid)['confirmations'] == 1:
                    return
            except JSONRPCException:
                pass
            assert time.time() < deadline, 'the wallet does not show %s in the block' % txid
            time.sleep(0.25)

    def check_crossing(self, node, i, upto):
        for h in range(PQ_H + 1, STEP2):
            assert_equal(self.coinbase_out(node, h)['hex'][:6], '76a914')
        spk = self.coinbase_out(node, STEP2)
        assert pq.parse_pqpkh(hex_str_to_bytes(spk['hex'])), spk
        for h in range(STEP2, upto + 1):
            assert_equal(self.coinbase_out(node, h), spk)
        assert_equal(len(self.log(i, 'this wallet now mines to its new post-quantum address')), 1)
        return spk['addresses'][0]

    def refused(self, fn, parts, label):
        try:
            fn()
        except JSONRPCException as e:
            for part in parts:
                assert part in e.error['message'], '%s: %r not in %r' % (label, part, e.error['message'])
            print('    refused   %s: %s' % (label, e.error['message'][:230]))
            return
        raise AssertionError('%s: no error' % label)

    # ------------------------------------------------------------------ the cases

    def one_generate_call(self):
        print('== node 0: one generate call from height 0 across step 2 (%d)' % STEP2)
        node = self.start(0)
        hashes = node.generate(STEP2 + 6)
        assert_equal(len(hashes), STEP2 + 6)
        assert_equal(node.getblockcount(), STEP2 + 6)
        address = self.check_crossing(node, 0, STEP2 + 6)
        print('    %d blocks in one call: P2PKH below %d, %s from it' % (len(hashes), STEP2, address))
        self.stop(node, 0)

    def long_poll(self):
        print('== node 1: a getblocktemplate long poll held across the last block before step 2')
        node = self.start(1)
        node.generate(STEP2 - 2)
        template = node.getblocktemplate()
        assert_equal((template['height'], template['pqcoinbase']['step']), (STEP2 - 1, 1))
        result = {}

        def poll():
            try:
                proxy = get_rpc_proxy(rpc_url(1), 1, timeout=120)
                result['template'] = proxy.getblocktemplate({'longpollid': template['longpollid']})
            except Exception as e:           # noqa: the main thread reports it
                result['error'] = e

        thread = threading.Thread(target=poll)
        thread.start()
        time.sleep(2)
        assert thread.is_alive(), 'the long poll answered before the tip moved: %r' % result
        node.generate(1)                     # block B-1, P2PKH: the next block is under step 2
        thread.join(120)
        assert not thread.is_alive(), 'the long poll did not answer'
        assert 'error' not in result, 'the long poll that woke on block %d answered with an error: %s' % (STEP2 - 1, result.get('error'))
        woke = result['template']
        assert_equal((woke['height'], woke['pqcoinbase']['step']), (STEP2, 2))
        cb = CTransaction()
        cb.deserialize(BytesIO(hex_str_to_bytes(woke['coinbasetxn']['data'])))
        assert_equal(len(cb.vout), 1)
        assert pq.parse_pqpkh(bytes(cb.vout[0].scriptPubKey)), bytes_to_hex_str(cb.vout[0].scriptPubKey)
        assert_equal(len(self.log(1, 'this wallet now mines to its new post-quantum address')), 1)
        print('    the poll held at tip %d answered at tip %d with a template for %d paying the wallet\'s post-quantum address' % (STEP2 - 2, STEP2 - 1, STEP2))
        node.generate(2)
        assert_equal(self.coinbase_out(node, STEP2)['hex'], bytes_to_hex_str(cb.vout[0].scriptPubKey))
        self.stop(node, 1)

    def built_in_miner(self):
        # On regtest the built-in miner stops after the one block it finds (stock: MineBlocksOnDemand), so its loop
        # cannot run across the height here; it resolves the address as generate does (RefreshMinerAddress), which
        # the two cases above run. What regtest can show: a thread started on either side pays the right address.
        print('== node 2: the built-in miner (-gen=1), one block per start on regtest')
        node = self.start(2)
        node.generate(STEP2 - 3)
        self.stop(node, 2)
        for height in (STEP2 - 2, STEP2 - 1, STEP2, STEP2 + 1):
            node = self.start(2, ['-gen=1', '-genproclimit=1'])
            self.wait_height(node, height)
            time.sleep(1)
            assert_equal(node.getblockcount(), height)
            self.stop(node, 2)
        assert_equal(self.log(2, 'ZcashMiner runtime error'), [])
        node = self.start(2)
        address = self.check_crossing(node, 2, STEP2 + 1)
        print('    blocks %d to %d, one per start: P2PKH below %d, %s from it' % (STEP2 - 2, STEP2 + 1, STEP2, address))
        self.stop(node, 2)

    def legacy_miner_address(self):
        print('== node 3: a -mineraddress that is not post-quantum, running across step 2')
        node = self.start(3)
        taddr = node.getnewaddress()
        zaddr = node.z_getnewaddress('sapling')
        self.stop(node, 3)
        parts = (REFUSAL, 'from height %d a coinbase pays post-quantum addresses only' % STEP2,
                 '-mineraddress is not a post-quantum address', '`getnewaddress pq`', 'mineraddress=<that address>', 'restart')
        warnings = 0
        for kind, address in (('P2PKH', taddr), ('Sapling', zaddr)):
            node = self.start(3, ['-mineraddress=%s' % address])
            warned = self.log(3, 'Warning: -mineraddress is not a post-quantum address. From height %d' % STEP2)
            assert len(warned) == warnings + 1, 'no start-up warning for a %s -mineraddress below step 2' % kind
            warnings = len(warned)
            if node.getblockcount() < STEP2 - 4:
                node.generate(STEP2 - 4 - node.getblockcount())
            assert_equal(node.getblockcount(), STEP2 - 4)
            node.generate(2)
            assert_equal(node.getblocktemplate()['height'], STEP2 - 1)       # the last template it builds
            node.generate(1)
            assert_equal(node.getblockcount(), STEP2 - 1)
            self.refused(lambda: node.getblocktemplate(), parts, 'getblocktemplate, %s -mineraddress, next block %d' % (kind, STEP2))
            self.refused(lambda: node.generate(1), parts, 'generate, the same')
            assert_equal(node.getblockcount(), STEP2 - 1)
            # back three blocks, so that the node starts again (at B-1 the start-up check refuses this address)
            node.invalidateblock(node.getblockhash(STEP2 - 3))
            assert_equal(node.getblockcount(), STEP2 - 4)
            self.stop(node, 3)
        # (the built-in miner's exit at the height cannot be shown on regtest: it stops after one block, see node 2)

    def locked_wallet(self):
        print('== node 4: an encrypted wallet, locked at step 2')
        # a key pool of ten: with the harness's -keypool=1 a locked wallet has no key to reserve at all and
        # generate answers "Keypool ran out" (stock) before the coinbase rule is asked
        flags = ['-experimentalfeatures', '-developerencryptwallet', '-keypool=10']
        node = self.start(4, flags)
        node.generate(STEP2 - 2)
        try:
            node.encryptwallet('pqready')
        except JSONRPCException as e:
            print('    SKIP: this build does not encrypt a wallet (%s)' % e.error['message'][:120])
            self.stop(node, 4)
            return
        wait_bitcoinds()                      # encryptwallet stops the node
        bitcoind_processes.clear()
        self.nodes = [n for n in self.nodes if n is not node]
        node = self.start(4, flags)
        node.generate(1)
        assert_equal(node.getblockcount(), STEP2 - 1)
        self.refused(lambda: node.generate(1),
                     (REFUSAL, 'this node has no -mineraddress and its wallet could not make a post-quantum mining address (it is locked or has no seed)'),
                     'generate at %d, wallet locked' % STEP2)
        self.refused(lambda: node.getblocktemplate(), (REFUSAL,), 'getblocktemplate, the same')
        node.walletpassphrase('pqready', 600)
        node.generate(1)
        spk = self.coinbase_out(node, STEP2)
        assert pq.parse_pqpkh(hex_str_to_bytes(spk['hex'])), spk
        node.walletlock()
        node.generate(2)
        assert_equal(self.coinbase_out(node, STEP2 + 2), spk)
        print('    unlocked once, block %d pays %s; locked again, blocks %d and %d pay the same address' % (STEP2, spk['addresses'][0], STEP2 + 1, STEP2 + 2))
        self.stop(node, 4)

    def early_pq_miner_address(self):
        print('== node 5: a post-quantum -mineraddress set long before step 1 (%d), a grace period of one block (step 2 at %d)' % (LATE1, LATE2))
        late = dict(step1=LATE1, step2=LATE2)
        node = self.start(5, **late)
        node.generate(PQ_H)
        slh = node.getnewaddress('pqslh')
        taddr = node.getnewaddress()
        zaddr = node.z_getnewaddress('sapling')
        slh_spk = node.validateaddress(slh)['scriptPubKey']
        self.stop(node, 5)
        node = self.start(5, ['-mineraddress=%s' % slh], **late)
        assert_equal(self.log(5, 'Warning: -mineraddress is not a post-quantum address'), [])
        node.generate(105)
        assert_equal(node.getblockcount(), 110)
        for h in (PQ_H + 1, 50, 110):
            assert_equal(self.coinbase_out(node, h)['hex'], slh_spk)
        assert_equal(node.getblocktemplate()['pqcoinbase'], {'step': 0, 'step1height': LATE1, 'step2height': LATE2})
        print('    blocks %d to 110, before step 1: the node\'s own coinbase pays the post-quantum -mineraddress' % (PQ_H + 1))
        self.confirmed(node, node.getblock(node.getblockhash(110))['tx'][0])      # the wallet has seen the tip
        # before step 1 its reward is shielded like any coinbase
        try:
            opid = z_sendmany_opid(node, slh, [(taddr, Decimal('1'))])
            status = None
            deadline = time.time() + 300
            while status not in ('success', 'failed'):
                assert time.time() < deadline
                time.sleep(1)
                st = node.z_getoperationstatus([opid])[0]
                status = st['status']
            node.z_getoperationresult([opid])
            assert_equal(status, 'failed')
            message = st['error']['message']
        except JSONRPCException as e:
            message = e.error['message']
        assert 'mining rewards' in message or 'oinbase' in message, message
        print('    refused   z_sendmany from it to a transparent address before step 1: %s' % message[:160])
        res = node.z_shieldcoinbase(slh, zaddr, None, 2)
        shield_txid = wait_and_assert_operationid_status(node, res['opid'])
        node.generate(1)
        self.confirmed(node, shield_txid)
        assert node.z_getbalance(zaddr) > 0
        print('    ACCEPTED  z_shieldcoinbase from the post-quantum address before step 1: %s (%s YEC shielded)' % (shield_txid, node.z_getbalance(zaddr)))
        # through step 1 and step 2, one block apart, in one call and with no restart
        node.generate(LATE2 + 4 - node.getblockcount())
        for h in (LATE1 - 1, LATE1, LATE2, LATE2 + 4):
            assert_equal(self.coinbase_out(node, h)['hex'], slh_spk)
        assert_equal(node.getblocktemplate()['pqcoinbase']['step'], 2)
        print('    blocks %d (step 1), %d (step 2) and on: the same address, the node was not restarted' % (LATE1, LATE2))
        txid = wait_and_assert_operationid_status(node, z_sendmany_opid(node, slh, [(taddr, Decimal('1'))]))
        node.generate(1)
        self.confirmed(node, txid)
        print('    ACCEPTED  z_sendmany from it to a transparent address from step 1: %s' % txid)
        self.stop(node, 5)

    def run_test(self):
        self.one_generate_call()
        self.long_poll()
        self.built_in_miner()
        self.legacy_miner_address()
        self.locked_wallet()
        self.early_pq_miner_address()


if __name__ == '__main__':
    PQReadyMiningLiveTest().main()
