#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The missed node: a 6.25.0-beta6 ycashd beside beta7 nodes (beta7 TR-6 step 4; test-and-release.md).

  YCASHD_BETA6   the 6.25.0-beta6 ycashd (required; PQ_UPDATE_ALLOW_SKIP=1 makes its absence a skip)
  KOGANY_BETA6_BIN + KOGANY_BETA7_BIN   the koganyd leg: a beta6 koganyd follows node 0 through every case and is
                    updated on its directory where the beta6 ycashd is; skipped when not both set

PQREADY and Falcon (multisig) at 5, step 1 at 8, step 2 at 20, Bonsai at 140, first use H_U = 200 with the peer minimum
-pqfeaturesprotocolversion of this build. Nodes 0 and 1 run this build, node 2 beta6.

Before H_U, a hand-made block with each new form (a shared group, a 2-of-3 multisig spend, a Bonsai spend, a coinbase
to rqb...), while node 2 is still beta6:
  (a) most work on the beta6 side: node 0 mines the block alone; node 2 and node 1 mine two blocks; once joined every
      node is on the beta6 side's chain, without help
  (b) most work on the beta7 side: node 2 refuses the block and stops at its parent; after the update on the same
      directory the recovery brings it back. The commands that worked are printed (RECOVERY ...).
At H_U the beta6 node is cut (its peers drop it: protocol version), stops at H_U - 1, and after the update comes back.

    YCASHD_BETA6=<beta6 ycashd> ZCASHD=<ycashd> python qa/rpc-tests/pq_beta7_split.py --tmpdir=<dir>
"""

import os
import time

from test_framework import pq
from test_framework import pqshared
from test_framework import vault as v
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, connect_nodes, initialize_datadir, nuparams, signing_branch_id,
    start_node, stop_node,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, template_coinbase
from test_framework.pq_address import encode_pq_address
from pq_bonsai_rule import bonsai_key, bonsai_spend
from pq_bonsai_update import KoganyLeg
from pq_multisig_policy import Policy
from pq_shared_cross_line import Y6_ONLY, skip_leg, strip_args

PQ_H, STEP1, STEP2, H_F, H_U = 5, 8, 20, 140, 200
VALUE = 5000000
PQ_FEATURES_PROTOCOL_VERSION = 270400       # src/version.h
FEE = 60000


def wait_for(predicate, what, timeout=60):
    end = time.time() + timeout
    while not predicate():
        if time.time() > end:
            raise AssertionError('timed out: ' + what)
        time.sleep(0.5)


class Beta7SplitTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.cache_behavior = 'clean'
        self.setup_clean_chain = True

    def node_args(self, new=True):
        base = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqcoinbaseheight=%d' % STEP1,
                                           '-pqcoinbaseonlyheight=%d' % STEP2, '-pqfalconheight=%d' % PQ_H,
                                           '-pqbonsaiheight=%d' % H_F, '-pqfeaturesuseheight=%d' % H_U,
                                           '-pqfeaturesprotocolversion=%d' % self.min_version, '-debug=net']
        if self.miner_address:
            base += ['-mineraddress=' + self.miner_address, '-minetolocalwallet=0']      # from step 2 a coinbase pays a post-quantum address
        return base if new else strip_args(base, Y6_ONLY)

    def setup_network(self, split=False):
        self.old_bin = os.getenv('YCASHD_BETA6')
        self.nodes = []
        self.is_network_split = True

    def start(self, i, new):
        return start_node(i, self.options.tmpdir, self.node_args(new), binary=None if new else self.old_bin)

    def run_test(self):
        if not self.old_bin:
            reason = 'YCASHD_BETA6 is not set (a 6.25.0-beta6 ycashd)'
            if os.getenv('PQ_UPDATE_ALLOW_SKIP') == '1':
                skip_leg('beta6 ycashd', reason)
                return
            raise AssertionError(reason)
        self.kog = KoganyLeg(self.options.tmpdir, 0, 'sharedsignatures, multisig and bonsai')
        pq.falcon_set_build_dir(self.options.tmpdir)
        assert pq.falcon_signer_available(), 'the Falcon signer does not build: this test needs a C compiler'
        tmp = self.options.tmpdir
        for i in range(3):
            initialize_datadir(tmp, i)
        self.min_version = PQ_FEATURES_PROTOCOL_VERSION
        self.miner_address = None
        fpk, fsk = pq.falcon_keygen(bytes(range(9, 57)))
        self.falcon = (fpk, fsk, pq.pqpkh_script_of(pq.SCHEME_FN_DSA_512, fpk))
        self.nodes = [self.start(0, True), self.start(1, True), self.start(2, False)]
        n0, n1, old = self.nodes
        old_version = old.getnetworkinfo()['protocolversion']
        print('this build: protocol %d; beta6 (%s): protocol %d' % (self.min_version, old.getnetworkinfo()['subversion'], old_version))
        assert old_version < self.min_version, 'the beta6 node already has the peer minimum'
        for a, b in ((0, 1), (1, 2), (0, 2)):
            connect_nodes(self.nodes[a], b)
        self.prepare()
        if self.kog.active:
            self.kog.start(self.node_args(new=False), new=False)
            self.kog.wait_tip(self.nodes[0].getbestblockhash(), 'the beta6 koganyd syncs')
        self.case_a()
        self.case_b()
        self.cut_at_use_height()

    # -- coins of each form, made before step 2 (beta6 takes the outputs: ordinary scripts)

    def prepare(self):
        n0 = self.nodes[0]
        n0.generate(STEP2 - 1)
        self.tip_all()
        fpk, fsk = self.falcon[:2]
        self.miner_address = encode_pq_address(pq.SCHEME_FN_DSA_512, pq.key_hash(pq.SCHEME_FN_DSA_512, fpk))
        for i in range(3):
            stop_node(self.nodes[i], i)
        self.nodes = [self.start(0, True), self.start(1, True), self.start(2, False)]
        for a, b in ((0, 1), (1, 2), (0, 2)):
            connect_nodes(self.nodes[a], b)
        n0 = self.nodes[0]
        keys = []
        for i in range(3):
            pk, sk = pq.falcon_keygen(bytes([0x50 + i]) * 48)
            keys.append((pk, sk, pq.key_hash(pq.SCHEME_FN_DSA_512, pk)))
        self.policy = Policy(2, keys)
        self.bonsai = bonsai_key('beta7-split')
        self.rqb = n0.decodescript(self.bonsai.script.hex())['addresses'][0]
        # From step 2 every coinbase pays a post-quantum address: the coinbase pays the Falcon key of the test.
        n0.generate(105)
        coins = []
        for h in range(STEP2, STEP2 + 3):
            cb = n0.getblock(n0.getblockhash(h), 2)['tx'][0]
            assert_equal(cb['vout'][0]['scriptPubKey']['hex'], self.falcon[2].hex())
            coins.append((cb['txid'], 0, int(cb['vout'][0]['valueZat'])))
        self.tip_all()
        self.coins = {'shared': [], 'multisig': [], 'bonsai': []}
        branch = signing_branch_id(n0)
        for coin, form in zip(coins, ('shared', 'multisig', 'bonsai')):
            spk = {'shared': self.falcon[2], 'multisig': self.policy.spk, 'bonsai': self.bonsai.script}[form]
            each = (coin[2] - FEE) // 6
            tx = v.make_tx([(coin[0], coin[1], v.SEQUENCE_FINAL)], [(each, spk)] * 6)
            msg = pq.pq_sighash(tx, 0, self.falcon[2], coin[2], branch)
            tx.vin[0].scriptSig = pq.pq_scriptsig(fpk, pq.falcon_sign(fsk, msg) + bytes([pq.SIGHASH_ALL]))
            tx.rehash()
            assert_equal(mine_block_raw(n0, [v.tx_hex(tx)])[0], None)
            self.coins[form] = [(tx.hash, i, each) for i in range(6)]
        n0.generate(H_F - n0.getblockcount())
        self.tip_all()
        print('the coins of the three forms are in blocks below %d; all three nodes at %d' % (H_F, n0.getblockcount()))

    def tip_all(self):
        wait_for(lambda: len(set(n.getbestblockhash() for n in self.nodes)) == 1, 'the three nodes on one tip')

    def forms_block_txs(self):
        branch = signing_branch_id(self.nodes[0])
        out = v.node_spk(self.nodes[0])
        shared_coins = [self.coins['shared'].pop(), self.coins['shared'].pop()]
        tx_s = v.make_tx([(c[0], c[1], v.SEQUENCE_FINAL) for c in shared_coins], [(sum(c[2] for c in shared_coins) - FEE, out)])
        pqshared.sign_group(tx_s, [(c[2], self.falcon[2]) for c in shared_coins], self.falcon[2], pq.SCHEME_FN_DSA_512,
                            self.falcon[0], self.falcon[1], branch)
        tx_s.rehash()
        c = self.coins['multisig'].pop()
        tx_m = v.make_tx([(c[0], c[1], v.SEQUENCE_FINAL)], [(c[2] - FEE, out)])
        tx_m.vin[0].scriptSig = self.policy.script_sig(tx_m, 0, c[2], branch)
        tx_m.rehash()
        c = self.coins['bonsai'].pop()
        tx_b = bonsai_spend(self.bonsai, c, [(c[2] - FEE, out)], branch)
        return [tx_s, tx_m, tx_b]

    def forms_block(self, node):
        """A block on `node`'s tip with the three spends and a coinbase to the Bonsai address: (hex, hash)."""
        cb, gbt = template_coinbase(node)
        cb.vout[0].scriptPubKey = self.bonsai.script
        cb.rehash()
        res, bh = mine_block_raw(node, [v.tx_hex(t) for t in self.forms_block_txs()], coinbase=cb, gbt=gbt)
        assert_equal(res, None)
        return bh

    def mine_pq(self, node, n):
        """`n` blocks; -mineraddress pays the Falcon key (from step 2 a coinbase pays a post-quantum script)."""
        if n:
            node.generate(n)

    def split(self):
        """Node 0 drops every peer (connect_nodes is addnode onetry: nothing reconnects)."""
        n0 = self.nodes[0]
        for p in n0.getpeerinfo():
            n0.disconnectnode(p['addr'])
        wait_for(lambda: n0.getconnectioncount() == 0, 'node 0 alone')

    def case_a(self):
        print('(a) most work on the beta6 side')
        n0, n1, old = self.nodes
        self.split()
        bh = self.forms_block(n0)
        self.mine_pq(old, 2)
        wait_for(lambda: n1.getbestblockhash() == old.getbestblockhash(), 'node 1 follows the beta6 node')
        connect_nodes(n0, 1)
        wait_for(lambda: n0.getbestblockhash() == old.getbestblockhash(), 'node 0 reorganises to the beta6 side', 120)
        assert bh not in [n0.getbestblockhash()]
        connect_nodes(n0, 2)
        self.tip_all()
        print('    every node on %s at %d without help; the forms block %s is stale' % (old.getbestblockhash(), old.getblockcount(), bh[:16]))
        print('    beta6 ban list: %r' % old.listbanned())
        if self.kog.active:
            self.kog.wait_tip(old.getbestblockhash(), '(a): the beta6 koganyd ends on the beta6 side\'s chain')
            print('    koganyd beta6 on the same chain without help')

    def case_b(self):
        print('(b) most work on the beta7 side')
        n0, n1, old = self.nodes
        parent = n0.getbestblockhash()
        bh = self.forms_block(n0)
        self.mine_pq(n0, 1)
        wait_for(lambda: n1.getbestblockhash() == n0.getbestblockhash(), 'node 1 follows')
        time.sleep(5)
        assert_equal(old.getbestblockhash(), parent)
        bans = old.listbanned()
        print('    beta6 stops at the parent %d %s; its ban list %r' % (old.getblockcount(), parent, [b['address'] for b in bans]))
        if self.kog.active:
            assert_equal(self.kog.tip(), parent)
            self.kog_update('case (b)')
        self.update_and_recover(bh, 'case (b)')

    def update_and_recover(self, failed_hash, label):
        """Stop node 2, start this build on its directory, and try the recovery commands one at a time."""
        old = self.nodes[2]
        stop_node(old, 2)
        node = start_node(2, self.options.tmpdir, self.node_args(True))
        self.nodes[2] = node
        steps = []
        node.clearbanned()
        steps.append('clearbanned')
        connect_nodes(node, 0)
        steps.append('addnode <peer> onetry')
        target = self.nodes[0].getbestblockhash()
        try:
            wait_for(lambda: node.getbestblockhash() == target, 'the new binary alone', 20)
        except AssertionError:
            if failed_hash is None:
                raise
            node.reconsiderblock(failed_hash)
            steps.append('reconsiderblock %s' % failed_hash)
            wait_for(lambda: node.getbestblockhash() == target, 'after reconsiderblock', 60)
        print('    RECOVERY %s, node 2 (ycashd beta6 -> this build): %s' % (label, '; '.join(steps)))
        # Back to beta6 for the next case.
        stop_node(node, 2)
        self.nodes[2] = self.start(2, False)
        for i in (0, 1):
            connect_nodes(self.nodes[2], i)
        self.tip_all()

    def kog_update(self, label, back_to_beta6=True):
        """The beta6 koganyd stopped; the beta7 binary on its directory must reach node 0's tip."""
        self.kog.stop()
        self.kog.start(self.node_args(True), new=True)
        self.kog.wait_tip(self.nodes[0].getbestblockhash(), '%s: the updated koganyd reaches the tip' % label)
        print('    RECOVERY %s, koganyd beta6 -> beta7: the new binary on the same directory, nothing else' % label)
        self.kog.stop()
        if back_to_beta6:
            self.kog.start(self.node_args(new=False), new=False)

    def cut_at_use_height(self):
        print('at H_U = %d: the beta6 node is cut' % H_U)
        n0, n1, old = self.nodes
        self.mine_pq(n0, H_U - 2 - n0.getblockcount())
        self.tip_all()
        self.mine_pq(n0, 1)          # the next block is H_U: the peer minimum applies from H_U - 1
        wait_for(lambda: old.getconnectioncount() == 0 or old.getblockcount() == H_U - 1, 'the cut or the block')
        self.mine_pq(n0, 1)
        bh = self.forms_block(n0)
        time.sleep(5)
        print('    beta6: tip %d, %d peers; the network at %d (block %s holds the forms)' % (
            old.getblockcount(), old.getconnectioncount(), n0.getblockcount(), bh[:16]))
        assert old.getblockcount() < n0.getblockcount()
        assert_equal(old.getconnectioncount(), 0)
        stop_node(old, 2)
        node = start_node(2, self.options.tmpdir, self.node_args(True))
        self.nodes[2] = node
        node.clearbanned()
        connect_nodes(node, 0)
        wait_for(lambda: node.getbestblockhash() == n0.getbestblockhash(), 'the updated node at the tip', 60)
        print('    RECOVERY at H_U, node 2 (ycashd beta6 -> this build): clearbanned; addnode <peer> onetry')
        if self.kog.active:
            assert self.kog.node.rpc.getblockcount() < n0.getblockcount(), 'the beta6 koganyd took the blocks from H_U'
            self.kog_update('at H_U', back_to_beta6=False)


if __name__ == '__main__':
    Beta7SplitTest().main()
