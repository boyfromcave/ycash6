#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
A beta6 directory that holds outputs of both new forms goes beta7, beta6, beta7 in place (beta7 TR-9 step 7;
docs/plans/beta7/sections/test-and-release.md). pq_bonsai_update.py and pq_multisig_update.py run the direct path.

  YCASHD_BETA6   a 6.25.0-beta6 ycashd (required: without it the test fails, PQ_UPDATE_ALLOW_SKIP=1 makes it a skip)
  KOGANY_BETA6_BIN + KOGANY_BETA7_BIN   two koganyd followers take the same path on their own directories: kogany0
                 is checked as a plain node (tip, pools), kogany1 as the insight node (also its address index);
                 skipped when not both set (PQ_CROSS_LINE_REQUIRE=1 makes that a failure)

1. node 0 runs beta6 with the address index: a hand-made block with 20 <32> 53 c2 and 20 <32> 52 c3
2. beta7 on the same directory, no -reindex: the index has both outputs; it mines 3 blocks
3. beta6 again on that directory, no -reindex: it mines a second block with one output of each form
4. beta7 again: the index has all four outputs; from the feature height all four are spent; restart
5. node 1, beta7, syncs from genesis: the same tip, UTXO hash, pools, address balances and deltas; koganyd the same

    YCASHD_BETA6=<beta6 ycashd> ZCASHD=<ycashd> python qa/rpc-tests/pq_datadir_roundtrip.py --tmpdir=<dir>
"""

import os
import subprocess
import time

from test_framework import pq
from test_framework import vault as v
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, connect_nodes_bi, initialize_datadir, nuparams, p2p_port, signing_branch_id,
    start_node, stop_node, sync_blocks, zcashd_binary,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, wif_to_secret
from pq_bonsai_rule import bonsai_key, bonsai_spend
from pq_multisig_policy import Policy
from pq_shared_cross_line import Y6_ONLY, skip_leg, strip_args

PQ_H, H_FEATURE = 5, 130
VALUE = 50000000
FEE = 100000
BETA6_COMMIT = '0378051b2'   # the v6.25.0-beta6 tag; --version prints it, a later build prints its own


class Follower(object):
    """koganyd k follows ycashd node 0, beta6 or beta7 binary on the same directory."""

    def __init__(self, k, tmpdir, old_bin, new_bin):
        self.k, self.tmpdir, self.old_bin, self.new_bin, self.node = k, tmpdir, old_bin, new_bin, None

    def start(self, args, new):
        from test_framework import kogany
        self.node = kogany.KoganyNode(self.k, self.tmpdir, self.new_bin if new else self.old_bin)
        config, notes = kogany.koganyd_config(args, self.k, [p2p_port(0)], self.node.datadir)
        self.node.write_config(config, notes)
        self.node.start()

    def wait_tip(self, want, what, timeout=120):
        end = time.time() + timeout
        while self.node.rpc.getbestblockhash() != want:
            assert self.node.alive(), 'koganyd %d stopped: %s' % (self.k, what)
            assert time.time() < end, 'koganyd %d: %s' % (self.k, what)
            time.sleep(0.5)

    def stop(self):
        self.node.stop()


class DatadirRoundTripTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'
        self.setup_clean_chain = True

    def node_args(self, new=True):
        base = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalconheight=%d' % PQ_H,
                                           '-experimentalfeatures', '-insightexplorer', '-txindex']
        if new:
            return base + ['-pqbonsaiheight=%d' % H_FEATURE, '-pqfeaturesuseheight=%d' % H_FEATURE]
        return strip_args(base, Y6_ONLY) + ['-acceptnonstdtxn=0']

    def setup_network(self, split=False):
        self.nodes = []
        self.is_network_split = True

    def forms(self):
        self.bonsai = bonsai_key('datadir-roundtrip')
        pq.falcon_set_build_dir(self.options.tmpdir)
        assert pq.falcon_signer_available(), 'the Falcon signer does not build: this test needs a C compiler'
        keys = []
        for i in range(3):
            pk, sk = pq.falcon_keygen(bytes([0x50 + i]) * 48)
            keys.append((pk, sk, pq.key_hash(pq.SCHEME_FN_DSA_512, pk)))
        self.policy = Policy(2, keys)
        for spk, form in ((self.bonsai.script, '53c2'), (self.policy.spk, '52c3')):
            assert spk.hex().endswith(form) and len(spk) == 35, spk.hex()
        return self.bonsai.script, self.policy.spk

    def mine_forms(self, node, height):
        """A block with one output of each form, funded by the coinbase of `height`. Returns the txid."""
        cb = node.getblock(node.getblockhash(height), 2)['tx'][0]
        out = cb['vout'][0]
        amount = int(out['valueZat'])
        own = bytes.fromhex(out['scriptPubKey']['hex'])
        tx = v.make_tx([(cb['txid'], 0, 0xffffffff)],
                       [(VALUE, self.spks[0]), (VALUE, self.spks[1]), (amount - 2 * VALUE - FEE, own)])
        v.sign_p2pkh_input(tx, 0, wif_to_secret(node.dumpprivkey(out['scriptPubKey']['addresses'][0])), amount,
                           signing_branch_id(node))
        tx.rehash()
        res, _ = mine_block_raw(node, [v.tx_hex(tx)])
        assert_equal(res, None)
        return tx.hash

    def index_rows(self, node, address):
        return sorted((u['txid'], u['outputIndex'], u['satoshis']) for u in node.getaddressutxos({'addresses': [address]}))

    def wait_index(self, node, want, what):
        deadline = time.time() + 60
        while [self.index_rows(node, a) for a in self.addresses] != want:
            assert time.time() < deadline, '%s: index %r, want %r' % (what, [self.index_rows(node, a) for a in self.addresses], want)
            time.sleep(0.5)

    def switch(self, new, kogs):
        """Stop node 0 and the followers; start them with the other binary on the same directories."""
        tip = self.node.getbestblockhash()
        for k in kogs:
            k.wait_tip(tip, 'follows node 0 before the switch')
            k.stop()
        stop_node(self.node, 0)
        self.nodes = []
        self.node = start_node(0, self.options.tmpdir, self.node_args(new), binary=None if new else self.old_bin)
        self.nodes = [self.node]   # a failed step still stops it: wait_bitcoinds waits for every started node
        assert_equal(self.node.getbestblockhash(), tip)
        for k in kogs:
            k.start(self.node_args(new), new)
            k.wait_tip(tip, 'starts on its directory as %s, no reindex' % ('beta7' if new else 'beta6'))
        if new and kogs:
            features = kogs[0].node.rpc.getblockchaininfo().get('pqfeatures') or {}
            missing = [f for f in ('bonsai', 'multisig') if f not in features]
            if missing:
                skip_leg('koganyd round trip', 'KOGANY_BETA7_BIN reports no pqfeatures.%s' % ' or '.join(missing))
                for k in kogs:
                    k.stop()
                del kogs[:]

    def run_test(self):
        self.kogs = []
        try:
            self.run_steps()
        finally:
            for k in self.kogs:
                if k.node is not None and k.node.alive():
                    k.stop()

    def run_steps(self):
        self.old_bin = os.getenv('YCASHD_BETA6')
        if not self.old_bin:
            reason = 'YCASHD_BETA6 is not set (a 6.25.0-beta6 ycashd)'
            if os.getenv('PQ_UPDATE_ALLOW_SKIP') == '1':
                skip_leg('beta6 ycashd', reason)
                return
            raise AssertionError(reason)
        kb6, kb7 = os.getenv('KOGANY_BETA6_BIN'), os.getenv('KOGANY_BETA7_BIN')
        kogs = [Follower(k, self.options.tmpdir, kb6, kb7) for k in (0, 1)] if kb6 and kb7 else []
        self.kogs = list(kogs)
        if not kogs:
            skip_leg('koganyd round trip', 'KOGANY_BETA6_BIN and KOGANY_BETA7_BIN are not both set')
        tmp = self.options.tmpdir
        for i in range(2):
            initialize_datadir(tmp, i)
        self.spks = self.forms()

        print('1. beta6 mines a block with an output of each form')
        old_ver = subprocess.check_output([self.old_bin, '--version']).decode().splitlines()[0]
        new_ver = subprocess.check_output([zcashd_binary(), '--version']).decode().splitlines()[0]
        assert old_ver.endswith('v6.25.0-beta6-' + BETA6_COMMIT), 'YCASHD_BETA6 is not the 6.25.0-beta6 release: %s' % old_ver
        assert BETA6_COMMIT not in new_ver, 'ZCASHD is the beta6 release, not this build: %s' % new_ver
        self.node = start_node(0, tmp, self.node_args(new=False), binary=self.old_bin)
        self.nodes = [self.node]
        for k in kogs:
            k.start(self.node_args(new=False), new=False)
        self.node.generate(101)
        first = self.mine_forms(self.node, 1)
        self.node.generate(2)

        print('2. beta7 on the beta6 directory')
        self.switch(True, kogs)
        self.addresses = [self.node.decodescript(s.hex())['addresses'][0] for s in self.spks]
        self.wait_index(self.node, [[(first, 0, VALUE)], [(first, 1, VALUE)]], 'beta7 after beta6')
        self.node.generate(3)

        print('3. beta6 on the directory beta7 has used')
        self.switch(False, kogs)
        second = self.mine_forms(self.node, 2)
        self.node.generate(2)

        print('4. beta7 again; all four outputs spent from the feature height %d' % H_FEATURE)
        self.switch(True, kogs)
        want = [sorted([(first, 0, VALUE), (second, 0, VALUE)]), sorted([(first, 1, VALUE), (second, 1, VALUE)])]
        self.wait_index(self.node, want, 'beta7 after beta6 mined again')
        self.node.generate(H_FEATURE - 1 - self.node.getblockcount())
        branch = signing_branch_id(self.node)
        spends = []
        for txid in (first, second):
            spends.append(bonsai_spend(self.bonsai, (txid, 0, VALUE), [(VALUE - FEE, v.node_spk(self.node))], branch))
            tx = v.make_tx([(txid, 1, v.SEQUENCE_FINAL)], [(VALUE - FEE, v.node_spk(self.node))])
            tx.vin[0].scriptSig = self.policy.script_sig(tx, 0, VALUE, branch, signers=[0, 2])
            tx.rehash()
            spends.append(tx)
        res, _ = mine_block_raw(self.node, [v.tx_hex(t) for t in spends])
        assert_equal(res, None)
        for txid in (first, second):
            assert_equal(self.node.gettxout(txid, 0), None)
            assert_equal(self.node.gettxout(txid, 1), None)
        self.node.generate(2)
        self.switch(True, kogs)         # the restart

        print('5. a node synced from genesis has the same state')
        fresh = start_node(1, tmp, self.node_args())
        self.nodes = [self.node, fresh]
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes, timeout=120)
        calls = [lambda n: n.getbestblockhash(), lambda n: n.gettxoutsetinfo()['hash_serialized'],
                 lambda n: n.getblockchaininfo()['transparentPools']]
        for a in self.addresses:
            calls += [lambda n, a=a: n.getaddressbalance({'addresses': [a]}),
                      lambda n, a=a: n.getaddressdeltas({'addresses': [a]})]
        for call in calls:
            assert_equal(call(self.node), call(fresh))
        for a in self.addresses:
            got = self.node.getaddressbalance({'addresses': [a]})
            assert_equal((got['balance'], got['received']), (0, 2 * VALUE))
        for k in kogs:
            k.wait_tip(fresh.getbestblockhash(), 'ends on the tip')
            pools = k.node.rpc.getblockchaininfo().get('transparentPools')
            assert pools is not None, 'koganyd %d reports no transparentPools' % k.k
            assert_equal(pools, fresh.getblockchaininfo()['transparentPools'])
        if kogs:
            ins = kogs[1].node.rpc
            for a in self.addresses:
                got = ins.getaddressbalance({'addresses': [a]})
                assert_equal((got['balance'], got['received']), (0, 2 * VALUE))
                assert_equal(ins.getaddressutxos({'addresses': [a]}), [])
            print('    koganyd plain: tip and pools equal; koganyd insight: also the address balances')
            for k in kogs:
                k.stop()
        print('    tip %d: UTXO hash, pools, balances and deltas equal those of the fresh node' % self.node.getblockcount())


if __name__ == '__main__':
    DatadirRoundTripTest().main()
