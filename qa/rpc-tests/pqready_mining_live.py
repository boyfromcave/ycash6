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
           block per start, on both sides of B; its loop through B without a pause cannot be run here
  node 3   a P2PKH -mineraddress, then a Sapling one: the refusal of getblocktemplate and generate at B, the
           start-up warning below B
  node 4   an encrypted wallet, locked at B: refused by name (unlocking named first); the built-in miner
           started then waits (one log line, no key pool churn) and mines block B once the wallet is unlocked; locked again,
           the node mines on to the same address
  node 5   step 1 at 130, step 2 at 131 (a grace period of one block), a post-quantum -mineraddress set
           long before step 1: paid from PQREADY, its reward shielded with z_shieldcoinbase before step 1
           and spent to a transparent address from it, and the node mines through both heights untouched
  node 6   a post-quantum -mineraddress below PQREADY with the built-in miner (-gen=1): the start-up warning,
           the miner waits, node 7's blocks bring the tip to PQREADY - 1 and node 6's miner mines block PQREADY
  node 7   (the peer above, then) two getblocktemplate calls at once at B-1: one mining key, one log line
  node 6   again with -disablewallet and the same -mineraddress: one generate call across B pays it; a P2PKH
           -mineraddress is refused at start-up once the next block is under step 2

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
    PQREADY_BRANCH_ID, assert_equal, assert_start_raises_init_error, bitcoind_processes, bytes_to_hex_str, connect_nodes,
    get_rpc_proxy, hex_str_to_bytes, nuparams, p2p_port, rpc_url, start_node, wait_and_assert_operationid_status,
    wait_bitcoinds, z_sendmany_opid,
)
from test_framework import pq
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS

PQ_H, STEP1, STEP2 = 5, 10, 20
LATE1, LATE2 = 130, 131
REFUSAL = 'pq-coinbase-miner-address'


class PQReadyMiningLiveTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 8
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

    def logged(self, i, needle, count=1):
        """Exactly `count` lines with `needle`. The node writes its log asynchronously: a line can reach the file after
        the RPC that caused it has answered, so wait for it, then assert the exact number."""
        self.wait_for(lambda: len(self.log(i, needle)) >= count, '%d log line(s) of node %d with %r' % (count, i, needle))
        lines = self.log(i, needle)
        assert_equal(len(lines), count)
        return lines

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

    def wait_for(self, predicate, what, timeout=120):
        deadline = time.time() + timeout
        while not predicate():
            assert time.time() < deadline, 'timed out: %s' % what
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
        self.logged(i, 'this wallet now mines to its new post-quantum address')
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
        node = self.start(1, ['-debug=rpc'])
        node.generate(STEP2 - 2)
        template = node.getblocktemplate()
        assert_equal((template['height'], template['pqcoinbase']['step']), (STEP2 - 1, 1))
        result = {}
        seen = len(self.log(1, 'ThreadRPCServer method=getblocktemplate'))

        def poll():
            try:
                proxy = get_rpc_proxy(rpc_url(1), 1, timeout=120)
                result['template'] = proxy.getblocktemplate({'longpollid': template['longpollid']})
                result['answered'] = time.time()
            except Exception as e:           # noqa: the main thread reports it
                result['error'] = e

        thread = threading.Thread(target=poll)
        thread.start()
        # the node has the long poll in hand (-debug=rpc logs each call as it arrives), and it is still waiting
        self.wait_for(lambda: len(self.log(1, 'ThreadRPCServer method=getblocktemplate')) > seen, 'the long poll reached the node')
        assert thread.is_alive(), 'the long poll answered before the tip moved: %r' % result
        moved = time.time()
        node.generate(1)                     # block B-1, P2PKH: the next block is under step 2
        thread.join(120)
        assert not thread.is_alive(), 'the long poll did not answer'
        assert 'error' not in result, 'the long poll that woke on block %d answered with an error: %s' % (STEP2 - 1, result.get('error'))
        assert result['answered'] >= moved, 'the long poll answered before block %d was mined' % (STEP2 - 1)
        woke = result['template']
        assert_equal((woke['height'], woke['pqcoinbase']['step']), (STEP2, 2))
        cb = CTransaction()
        cb.deserialize(BytesIO(hex_str_to_bytes(woke['coinbasetxn']['data'])))
        assert_equal(len(cb.vout), 1)
        assert pq.parse_pqpkh(bytes(cb.vout[0].scriptPubKey)), bytes_to_hex_str(cb.vout[0].scriptPubKey)
        self.logged(1, 'this wallet now mines to its new post-quantum address')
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
            warnings += 1                  # one start-up warning for each -mineraddress below step 2
            self.logged(3, 'Warning: -mineraddress is not a post-quantum address. From height %d' % STEP2, warnings)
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
                     (REFUSAL, 'this node has no -mineraddress and its wallet could not make a post-quantum mining address (it is locked or has no seed)',
                      'If the wallet is locked, unlock it (`walletpassphrase`): mining resumes with no restart'),
                     'generate at %d, wallet locked' % STEP2)
        self.refused(lambda: node.getblocktemplate(), (REFUSAL,), 'getblocktemplate, the same')
        # the built-in miner started now (setgenerate is not served on regtest: a restart with -gen=1; an encrypted
        # wallet starts locked) waits on the refusal, logs it once, and mines once the wallet is unlocked
        self.stop(node, 4)
        node = self.start(4, flags + ['-gen=1', '-genproclimit=1'])
        waiting = 'ZcashMiner: waiting: pq-coinbase-miner-address: from height %d' % STEP2
        self.wait_for(lambda: len(self.log(4, waiting)) == 1, 'the built-in miner logs the refusal')
        # the retries do not resolve the address again while the tip and the lock state stay as they are, so the
        # key pool is not touched either (each resolution reserved and returned a key: two lines a second)
        keypool = (len(self.log(4, 'keypool reserve')), len(self.log(4, 'keypool return')))
        time.sleep(2.5)                       # two or more retries of the loop (one a second)
        assert_equal(len(self.log(4, waiting)), 1)
        assert_equal((len(self.log(4, 'keypool reserve')), len(self.log(4, 'keypool return'))), keypool)
        assert_equal(node.getblockcount(), STEP2 - 1)
        assert_equal(self.log(4, 'ZcashMiner runtime error'), [])
        print('    the built-in miner waits at %d with the wallet locked (one log line, no key pool churn)' % (STEP2 - 1))
        node.walletpassphrase('pqready', 600)
        self.wait_height(node, STEP2)
        self.wait_for(lambda: len(self.log(4, 'ZcashMiner: the mining address is accepted again')) == 1, 'the miner resumes')
        spk = self.coinbase_out(node, STEP2)
        assert pq.parse_pqpkh(hex_str_to_bytes(spk['hex'])), spk
        self.stop(node, 4)
        node = self.start(4, flags)              # locked again (an encrypted wallet starts locked)
        node.generate(2)
        assert_equal(self.coinbase_out(node, STEP2 + 2), spk)
        print('    unlocked once, the built-in miner mines block %d to %s; locked again, blocks %d and %d pay the same address' % (STEP2, spk['addresses'][0], STEP2 + 1, STEP2 + 2))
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

    def early_pq_miner_address_built_in(self):
        print('== node 6: a post-quantum -mineraddress below PQREADY (%d), the built-in miner waits; node 7 brings the tip up' % PQ_H)
        node = self.start(6)
        node.generate(PQ_H)                   # PQREADY active: the wallet makes the post-quantum key
        slh = node.getnewaddress('pqslh')
        slh_spk = node.validateaddress(slh)['scriptPubKey']
        node.invalidateblock(node.getblockhash(1))     # back to the genesis block; the key stays in the wallet
        assert_equal(node.getblockcount(), 0)
        self.stop(node, 6)
        node = self.start(6, ['-mineraddress=%s' % slh, '-gen=1', '-genproclimit=1'])
        self.logged(6, 'Warning: -mineraddress is a post-quantum address, which a coinbase pays from height %d' % PQ_H)
        waiting = 'ZcashMiner: waiting: pq-coinbase-miner-address: the post-quantum -mineraddress is paid from height %d' % PQ_H
        self.wait_for(lambda: len(self.log(6, waiting)) >= 1, 'the built-in miner waits below PQREADY')
        assert_equal(node.getblockcount(), 0)
        print('    the miner waits at tip 0: %s' % self.log(6, waiting)[0].split('waiting: ')[1].strip()[:150])
        peer = self.start(7)
        peer.generate(PQ_H - 1)
        connect_nodes(node, 7)
        self.wait_height(node, PQ_H)
        assert_equal(self.coinbase_out(node, PQ_H)['hex'], slh_spk)
        self.logged(6, 'ZcashMiner: the mining address is accepted again')
        assert_equal(self.log(6, 'ZcashMiner runtime error'), [])
        print('    node 7 brought the tip to %d; node 6\'s built-in miner mined block %d to %s' % (PQ_H - 1, PQ_H, slh))
        self.wait_height(peer, PQ_H)
        self.stop(node, 6)
        self.slh_of_node6 = slh
        return peer

    def concurrent_templates(self, node):
        print('== node 7: two getblocktemplate calls at once at %d, the last block below step 2' % (STEP2 - 1))
        node.generate(STEP2 - 1 - node.getblockcount())
        assert_equal(node.getblockcount(), STEP2 - 1)
        results = {}

        def call(k):
            try:
                results[k] = get_rpc_proxy(rpc_url(7), 7, timeout=120).getblocktemplate()
            except Exception as e:           # noqa: reported below
                results[k] = e

        threads = [threading.Thread(target=call, args=(k,)) for k in (0, 1)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(120)
        scripts = []
        for k in (0, 1):
            assert not isinstance(results[k], Exception), results[k]
            assert_equal((results[k]['height'], results[k]['pqcoinbase']['step']), (STEP2, 2))
            cb = CTransaction()
            cb.deserialize(BytesIO(hex_str_to_bytes(results[k]['coinbasetxn']['data'])))
            scripts.append(bytes(cb.vout[0].scriptPubKey))
        assert pq.parse_pqpkh(scripts[0]), bytes_to_hex_str(scripts[0])
        assert_equal(scripts[0], scripts[1])
        self.logged(7, 'this wallet now mines to its new post-quantum address')
        node.generate(1)
        assert_equal(self.coinbase_out(node, STEP2)['hex'], bytes_to_hex_str(scripts[0]))
        print('    both templates pay one new post-quantum address; one log line; block %d pays it' % STEP2)
        self.stop(node, 7)

    def no_wallet(self, peer, address):
        print('== node 6 again, with -disablewallet: its post-quantum -mineraddress, one generate call across step 2')
        flags = ['-disablewallet', '-minetolocalwallet=0']
        node = self.start(6, flags + ['-mineraddress=%s' % address])
        assert_equal(node.getblockcount(), PQ_H)
        spk = node.validateaddress(address)['scriptPubKey']
        node.generate(STEP2 + 2 - PQ_H)
        for h in range(PQ_H, STEP2 + 3):
            assert_equal(self.coinbase_out(node, h)['hex'], spk)
        print('    blocks %d to %d in one call, across step 2, pay %s with no wallet loaded' % (PQ_H + 1, STEP2 + 2, address))
        legacy = peer.getnewaddress()
        self.stop(node, 6)
        assert_start_raises_init_error(6, self.options.tmpdir, self.node_args(flags + ['-mineraddress=%s' % legacy]),
                                       'from height %d a coinbase pays post-quantum addresses only' % STEP2)
        bitcoind_processes.pop(6, None)
        print('    refused   a P2PKH -mineraddress with no wallet at start-up, the next block under step 2')

    def run_test(self):
        self.one_generate_call()
        self.long_poll()
        self.built_in_miner()
        self.legacy_miner_address()
        self.locked_wallet()
        self.early_pq_miner_address()
        peer = self.early_pq_miner_address_built_in()
        self.no_wallet(peer, self.slh_of_node6)
        self.concurrent_templates(peer)


if __name__ == '__main__':
    PQReadyMiningLiveTest().main()
