#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Index reads and starts after rewinds, kills and rebuilds. One node per case, so one case cannot hide another.

1. getblockhashes with noOrphans after invalidateblock and a restart: the timestamp index holds rows of blocks
   the block tree no longer knows; the call answers with the active blocks.
2. A -lightwalletd node started without it and with -reindex-chainstate refuses to start with a message;
   with it, it rebuilds and serves the address index.
3. A kill before the block tree is flushed leaves timestamp rows of the lost blocks; getblockhashes with noOrphans
   answers with the active blocks after the restart.
4. Disconnecting a spend restores the spent output's unspent row with the height of its block.
5. After invalidateblock, a restart with -reindex-chainstate and new blocks, the chain is fully notified (regtest).
6. getblockhashes with noOrphans after invalidateblock, no restart: rows of blocks the block tree knows off the
   active chain are left out.
7. A kill after a reorg onto a fork block the block tree had flushed (known, off the active chain at the restart,
   the old chain longer):
   the address rows of the fork blocks are undone, and getaddressdeltas answers what the active chain holds.
Run one case with --case=N.
"""

import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_start_raises_init_error,
    bitcoind_processes,
    initialize_chain_clean,
    start_node,
    stop_node,
)

INSIGHT = ['-txindex', '-experimentalfeatures', '-insightexplorer', '-allowdeprecated=getnewaddress']
LWD = ['-experimentalfeatures', '-lightwalletd']
LWD_CHANGED = 'to change -lightwalletd'


class IndexRobustTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 8
        self.cache_behavior = 'clean'
        self.setup_clean_chain = True

    def add_options(self, parser):
        parser.add_option('--case', dest='case', type='int', default=0, help='run one case (1-7)')

    def setup_chain(self):
        initialize_chain_clean(self.options.tmpdir, self.num_nodes)

    def setup_network(self, split=False):
        self.nodes = [None] * self.num_nodes
        self.is_network_split = False

    def start(self, i, args):
        self.nodes[i] = start_node(i, self.options.tmpdir, args)
        return self.nodes[i]

    def stop(self, i):
        stop_node(self.nodes[i], i)
        self.nodes[i] = None

    def kill(self, i):
        p = bitcoind_processes.pop(i)
        p.kill()
        p.wait()
        self.nodes[i] = None

    def tip_hashes(self, node):
        return [node.getblockhash(h) for h in range(1, node.getblockcount() + 1)]

    def active_only(self, node):
        hashes = node.getblockhashes(2**31 - 1, 0, {'noOrphans': True})
        assert_equal(hashes, self.tip_hashes(node))

    def case1(self):
        print('case 1: getblockhashes noOrphans after invalidateblock and a restart')
        node = self.start(0, INSIGHT)
        hashes = node.generate(6)
        node.invalidateblock(hashes[3])
        node.generate(4)
        self.stop(0)
        node = self.start(0, INSIGHT)
        assert_equal(node.getblockcount(), 7)
        self.active_only(node)
        self.stop(0)

    def case2(self):
        print('case 2: a -lightwalletd node started without it and with -reindex-chainstate')
        node = self.start(1, LWD)
        node.generate(5)
        addr = node.getblock(node.getblockhash(1), 2)['tx'][0]['vout'][0]['scriptPubKey']['addresses'][0]
        before = node.getaddresstxids(addr)
        self.stop(1)
        assert_start_raises_init_error(1, self.options.tmpdir, ['-reindex-chainstate'], LWD_CHANGED)
        node = self.start(1, LWD + ['-reindex-chainstate'])
        deadline = time.time() + 120
        while node.getblockcount() < 5 and time.time() < deadline:
            time.sleep(0.5)
        assert_equal(node.getblockcount(), 5)
        assert_equal(node.getaddresstxids(addr), before)
        node.generate(1)
        self.stop(1)

    def case3(self):
        print('case 3: a kill before the block tree is flushed, then other blocks')
        node = self.start(2, INSIGHT)
        node.generate(3)
        self.stop(2)                  # a clean stop flushes three blocks
        node = self.start(2, INSIGHT)
        node.generate(5)              # not flushed when the node dies
        time.sleep(2)
        self.kill(2)
        node = self.start(2, INSIGHT)
        node.generate(6 - node.getblockcount() + 3)
        self.active_only(node)
        self.stop(2)

    def case4(self):
        print('case 4: the unspent row of a spent output after the spend is disconnected')
        node = self.start(3, INSIGHT)
        node.generate(110)
        addr = node.getnewaddress()
        node.sendtoaddress(addr, 3)
        funded = node.generate(1)[0]
        funded_height = node.getblockcount()
        utxo = [u for u in node.getaddressutxos({'addresses': [addr]})]
        assert_equal(len(utxo), 1)
        assert_equal(utxo[0]['height'], funded_height)
        txid, vout = utxo[0]['txid'], utxo[0]['outputIndex']
        # The funding transaction has a change output, so spending this one does not spend the transaction's last.
        assert node.gettxout(txid, 1 - vout) is not None
        raw = node.createrawtransaction([{'txid': txid, 'vout': vout}], {node.getnewaddress(): 2.999})
        signed = node.signrawtransaction(raw)
        assert signed['complete']
        node.sendrawtransaction(signed['hex'])
        spend = node.generate(1)[0]
        assert_equal(node.getaddressutxos({'addresses': [addr]}), [])
        node.invalidateblock(spend)
        restored = node.getaddressutxos({'addresses': [addr]})
        assert_equal(len(restored), 1)
        assert_equal(restored[0]['txid'], txid)
        assert_equal(restored[0]['height'], funded_height)
        assert_equal(node.getblock(funded)['height'], funded_height)
        self.stop(3)

    def wait_notified(self, node, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if node.getblockchaininfo().get('fullyNotified'):
                return True
            time.sleep(0.25)
        return False

    def case5(self):
        print('case 5: fully notified after invalidateblock, a restart with -reindex-chainstate and new blocks')
        args = INSIGHT
        node = self.start(4, args)
        hashes = node.generate(6)
        node.invalidateblock(hashes[3])
        node.generate(4)
        self.stop(4)
        node = self.start(4, args + ['-reindex-chainstate'])
        deadline = time.time() + 120
        while node.getblockcount() < 7 and time.time() < deadline:
            time.sleep(0.5)
        node.generate(2)
        assert 'fullyNotified' in node.getblockchaininfo()
        assert self.wait_notified(node), 'the chain is not fully notified'
        self.stop(4)

    def case6(self):
        print('case 6: getblockhashes noOrphans after invalidateblock, no restart')
        node = self.start(5, INSIGHT)
        hashes = node.generate(6)
        node.invalidateblock(hashes[3])
        node.generate(4)
        assert_equal(node.getblockcount(), 7)
        self.active_only(node)
        self.stop(5)

    def coinbase_addrs(self, node, blockhash):
        return set(a for o in node.getblock(blockhash, 2)['tx'][0]['vout'] for a in o['scriptPubKey'].get('addresses', []))

    def case7(self):
        print('case 7: a kill after a reorg onto a flushed fork block, the old chain longer than the fork the block tree holds')
        victim = self.start(6, INSIGHT)
        other = self.start(7, INSIGHT)
        for h in victim.generate(5):
            other.submitblock(victim.getblock(h, 0))
        assert_equal(other.getbestblockhash(), victim.getbestblockhash())
        a = victim.generate(2)
        b = other.generate(1)[0]
        victim.submitblock(other.getblock(b, 0))
        assert_equal(victim.getbestblockhash(), a[1])  # b is known, off the active chain
        victim.gettxoutsetinfo()                       # flushes the chainstate and the block tree with b in it
        rest = other.generate(2)
        for h in rest:
            victim.submitblock(other.getblock(h, 0))
        assert_equal(victim.getbestblockhash(), rest[1])  # the reorg onto b and two more, not flushed
        addrs = set()
        for h in [b] + rest:
            addrs |= self.coinbase_addrs(other, h)
        for h in a:
            addrs |= self.coinbase_addrs(victim, h)
        self.kill(6)
        victim = self.start(6, INSIGHT)
        active = self.tip_hashes(victim)
        assert b not in active                         # the block tree lost the fork after b; a[1] has more work
        for addr in sorted(addrs):
            expected = []
            for height, blockhash in enumerate(active, 1):
                for tx in victim.getblock(blockhash, 2)['tx']:
                    for o in tx['vout']:
                        if addr in o['scriptPubKey'].get('addresses', []):
                            expected.append((tx['txid'], o['n'], height))
            got = [(d['txid'], d['index'], d['height']) for d in victim.getaddressdeltas({'addresses': [addr]})]
            assert_equal(sorted(got), sorted(expected))
        self.stop(6)
        self.stop(7)

    def run_test(self):
        cases = [self.options.case] if self.options.case else [1, 2, 3, 4, 5, 6, 7]
        try:
            for c in cases:
                getattr(self, 'case%d' % c)()
        finally:
            self.nodes = [n for n in self.nodes if n is not None]


if __name__ == '__main__':
    IndexRobustTest().main()
