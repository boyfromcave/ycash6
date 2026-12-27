#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Update in place across a Bonsai output (beta7 BZ-6 step 3a; docs/plans/beta7/sections/bonsai.md). pq_multisig_update.py
runs the same with a Falcon multisig output (MS-10 step 3a).

  YCASHD_BETA6   a 6.25.0-beta6 ycashd (required: without it the test fails, PQ_UPDATE_ALLOW_SKIP=1 makes it a skip)
  KOGANY_BETA6_BIN + KOGANY_BETA7_BIN   the koganyd leg (KoganyLeg): a beta6 koganyd follows node 0, is updated on
                    the same directory with node 0, and ends on the fresh node's tip and pools; skipped when not both set

1. node 0 runs beta6 with -insightexplorer: it mines a hand-made block with an output 20 <32> 53 c2 (the beta6 mempool
   refuses it as non-standard), and more blocks above it
2. node 0 is stopped and started with this build on the same directory: it starts without -reindex and its address
   index has the output (IN-12)
3. from the Bonsai height the output is spent, node 0 restarts again
4. node 1, this build, syncs from genesis: the same tip, gettxoutsetinfo hash, transparentPools and address balance

    YCASHD_BETA6=<beta6 ycashd> ZCASHD=<ycashd> python qa/rpc-tests/pq_bonsai_update.py --tmpdir=<dir>
"""

import os
import time

from test_framework import vault as v
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, connect_nodes_bi, initialize_datadir, nuparams, p2p_port, signing_branch_id, start_node,
    stop_node, sync_blocks,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, wif_to_secret
from pq_bonsai_rule import bonsai_key, bonsai_spend
from pq_shared_cross_line import Y6_ONLY, skip_leg, strip_args

PQ_H, H_FEATURE = 5, 130
VALUE = 50000000
FEE = 100000
# The 6.25.0-beta6 release's exact version strings: the subversion (as in golden/pq_bonsai_history_beta6.json) and the build
# string with the commit of tag v6.25.0-beta6. A build of this tree says 6.25.0-beta7; a beta6-numbered build
# of a later commit has the same subversion, so the build string is what tells it from the release.
BETA6_SUBVERSION = '/YcashCpp:6.25.0-beta6/'
BETA6_BUILD = 'v6.25.0-beta6-0378051b2'


class KoganyLeg(object):
    """A koganyd follower of ycashd node `peer`, first the beta6 binary (KOGANY_BETA6_BIN), then the beta7 one
    (KOGANY_BETA7_BIN) on the same directory. Absent binaries: `active` is False and the reason is printed."""

    def __init__(self, tmpdir, peer, feature):
        self.tmpdir, self.peer, self.node = tmpdir, peer, None
        self.old_bin, self.new_bin = os.getenv('KOGANY_BETA6_BIN'), os.getenv('KOGANY_BETA7_BIN')
        self.active = bool(self.old_bin and self.new_bin)
        if not self.active:
            skip_leg('koganyd update', 'KOGANY_BETA6_BIN (a v1.9.0-ycash.beta6 koganyd) and KOGANY_BETA7_BIN (a koganyd '
                     'that reports pqfeatures.%s) are not both set' % feature)

    def start(self, args, new):
        from test_framework import kogany
        self.node = kogany.KoganyNode(0, self.tmpdir, self.new_bin if new else self.old_bin)
        config, notes = kogany.koganyd_config(args, 0, [p2p_port(self.peer)], self.node.datadir)
        self.node.write_config(config, notes)
        self.node.start()
        print('    koganyd (%s) started on %s' % ('beta7' if new else 'beta6', self.node.datadir))

    def stop(self):
        self.node.stop()

    def tip(self):
        return self.node.rpc.getbestblockhash()

    def wait_tip(self, want, what, timeout=120):
        end = time.time() + timeout
        while self.tip() != want:
            assert time.time() < end, 'koganyd: %s (tip %s, want %s)' % (what, self.tip(), want)
            time.sleep(0.5)

    def pools(self):
        return self.node.rpc.getblockchaininfo().get('transparentPools')


class UpdateInPlaceTest(BitcoinTestFramework):
    """The form is given by the subclass: form_script(), spend_form(coin, outs, branch), feature, feature_args."""
    feature = 'bonsai'
    form_hex = '53c2'

    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'
        self.setup_clean_chain = True

    def feature_args(self):
        return ['-pqbonsaiheight=%d' % H_FEATURE, '-pqfeaturesuseheight=%d' % H_FEATURE]

    def form_script(self):
        self.key = bonsai_key('update-in-place')
        return self.key.script

    def spend_form(self, coin, outs, branch):
        return bonsai_spend(self.key, coin, outs, branch)

    def node_args(self, new=True):
        base = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalconheight=%d' % PQ_H,
                                           '-experimentalfeatures', '-insightexplorer', '-txindex']
        return base + self.feature_args() if new else strip_args(base, Y6_ONLY) + ['-acceptnonstdtxn=0']

    def setup_network(self, split=False):
        self.nodes = []
        self.is_network_split = True

    def run_test(self):
        old_bin = os.getenv('YCASHD_BETA6')
        if not old_bin:
            reason = 'YCASHD_BETA6 is not set (a 6.25.0-beta6 ycashd)'
            if os.getenv('PQ_UPDATE_ALLOW_SKIP') == '1':
                skip_leg('beta6 ycashd', reason)
                return
            raise AssertionError(reason)
        kog = KoganyLeg(self.options.tmpdir, 0, self.feature)
        tmp = self.options.tmpdir
        for i in range(2):
            initialize_datadir(tmp, i)

        print('1. beta6 mines a block with an output %s' % self.form_hex)
        old = start_node(0, tmp, self.node_args(new=False), binary=old_bin)
        self.nodes = [old]   # a failed step still stops it: wait_bitcoinds waits for every started node
        info = old.getnetworkinfo()
        print('    node 0: %s' % info['subversion'])
        assert_equal(info['subversion'], BETA6_SUBVERSION, 'YCASHD_BETA6 is not the 6.25.0-beta6 release')
        assert_equal(old.getinfo()['build'], BETA6_BUILD, 'YCASHD_BETA6 is not the 6.25.0-beta6 release')
        if kog.active:
            kog.start(self.node_args(new=False), new=False)
        old.generate(101)
        spk = self.form_script()
        assert spk.hex().endswith(self.form_hex) and len(spk) == 35, spk.hex()
        cb = old.getblock(old.getblockhash(1), 2)['tx'][0]
        out = cb['vout'][0]
        amount = int(out['valueZat'])
        tx = v.make_tx([(cb['txid'], 0, 0xffffffff)], [(VALUE, spk), (amount - VALUE - FEE, bytes.fromhex(out['scriptPubKey']['hex']))])
        v.sign_p2pkh_input(tx, 0, wif_to_secret(old.dumpprivkey(out['scriptPubKey']['addresses'][0])), amount, signing_branch_id(old))
        tx.rehash()
        try:
            old.sendrawtransaction(v.tx_hex(tx))
            raise AssertionError('beta6 relayed the output')
        except JSONRPCException as e:
            assert 'scriptpubkey' in e.error['message'], e.error['message']
            print('    beta6 mempool (-acceptnonstdtxn=0): %s' % e.error['message'])
        res, bh = mine_block_raw(old, [v.tx_hex(tx)])
        assert_equal(res, None)
        old.generate(5)
        made_at = old.getblock(bh)['height']
        assert_equal(old.gettxout(tx.hash, 0)['scriptPubKey']['hex'], spk.hex())
        before = (old.getbestblockhash(), old.gettxoutsetinfo()['hash_serialized'])
        print('    the output is in block %d; beta6 tip %d' % (made_at, old.getblockcount()))
        if kog.active:
            kog.wait_tip(before[0], 'the beta6 koganyd follows the beta6 ycashd')
            kog.stop()
        stop_node(old, 0)
        self.nodes = []

        print('2. this build on the same directory')
        node = start_node(0, tmp, self.node_args())
        self.nodes = [node]
        if kog.active:
            kog.start(self.node_args(), new=True)       # no -reindex: it must start on the beta6 directory
            kog.wait_tip(before[0], 'the beta7 koganyd starts on the beta6 directory')
        assert_equal((node.getbestblockhash(), node.gettxoutsetinfo()['hash_serialized']), before)
        address = node.decodescript(spk.hex())['addresses'][0]
        deadline = time.time() + 60
        while not node.getaddressutxos({'addresses': [address]}):
            assert time.time() < deadline, 'the address index has no row for the output made by beta6'
            time.sleep(0.5)
        assert_equal([(u['txid'], u['outputIndex'], u['satoshis']) for u in node.getaddressutxos({'addresses': [address]})],
                     [(tx.hash, 0, VALUE)])
        print('    started without -reindex; the address index has the output at %s' % address)

        print('3. spent from the feature height %d' % H_FEATURE)
        node.generate(H_FEATURE - 1 - node.getblockcount())
        spend = self.spend_form((tx.hash, 0, VALUE), [(VALUE - FEE, v.node_spk(node))], signing_branch_id(node))
        res, _ = mine_block_raw(node, [v.tx_hex(spend)])
        assert_equal(res, None)
        assert_equal(node.gettxout(tx.hash, 0), None)
        node.generate(2)
        if kog.active:
            kog.wait_tip(node.getbestblockhash(), 'the beta7 koganyd follows the spend')
            kog.stop()
        stop_node(node, 0)
        self.nodes = []
        node = start_node(0, tmp, self.node_args())
        self.nodes = [node]
        if kog.active:
            kog.start(self.node_args(), new=True)
            kog.wait_tip(node.getbestblockhash(), 'the beta7 koganyd after its restart')

        print('4. a node synced from genesis has the same state')
        fresh = start_node(1, tmp, self.node_args())
        self.nodes.append(fresh)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes, timeout=120)
        for call in (lambda n: n.getbestblockhash(), lambda n: n.gettxoutsetinfo()['hash_serialized'],
                     lambda n: n.getblockchaininfo()['transparentPools'],
                     lambda n: n.getaddressbalance({'addresses': [address]}),
                     lambda n: n.getaddressdeltas({'addresses': [address]})):
            assert_equal(call(node), call(fresh))
        bal = node.getaddressbalance({'addresses': [address]})
        assert_equal((bal['balance'], bal['received']), (0, VALUE))   # the reply also carries txcount
        if kog.active:
            assert_equal(kog.tip(), fresh.getbestblockhash())
            if kog.pools() is not None:
                assert_equal(kog.pools(), fresh.getblockchaininfo()['transparentPools'])
            print('    koganyd updated in place: the same tip%s as the fresh node' % ('' if kog.pools() is None else ' and pools'))
            kog.stop()
        print('    tip %d, the UTXO hash, the pools and the address balance equal those of the fresh node' % node.getblockcount())


if __name__ == '__main__':
    UpdateInPlaceTest().main()
