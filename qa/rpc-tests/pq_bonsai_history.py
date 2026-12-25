#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Old blocks with Bonsai outputs (plan beta7, Bonsai section 5 and BZ-3 steps 2 and 3): a chain that a node without
scheme 0x03 built and judged, validated again by this build with a Bonsai height.

  node 0   the old rule: the released 6.25.0-beta6 ycashd, and no other program. Two ways:
           live    YCASHD_BETA6 names the binary. Its SHA-256 must be BETA6_SHA256 (the ycashd of the release
                   asset ycashd_v6.25.0-beta6_linux_x86_64.tar.gz), or the test fails before a node starts.
           replay  without the variable: the blocks and verdicts that a live run recorded,
                   golden/pq_bonsai_history_beta6.json, whose SHA-256 must be RECORD_SHA256. No node 0 runs.
           This build is never node 0.
  node 1   this build, Bonsai height = PQREADY's height (5): the fast testnet's case
  node 2   this build, Bonsai height 120: above step 1 (8), below step 2 (130)
  node 3   this build, Bonsai height 136: above step 2

Regtest with -regtestshieldcoinbase, PQREADY at 5, step 1 at 8, step 2 at 130, Vault at 140. Node 0 builds every
block; each is then given to nodes 1, 2 and 3. The chain holds OP_3 outputs of ordinary transactions, OP_3 coinbase
outputs below step 1 and between the steps, the vault and the intent shape with an OP_3 owner made below Vault,
and coinbases with price tags that name scheme 3 (the YED module is not live on this chain: that such a tag is not
counted is in pq_bonsai_rule.py and in pq_bonsai_rule_tests).

- a block node 0 accepted is accepted by nodes 1, 2 and 3, with the same tip and the same vault_getinfo.statehash;
- a block node 0 refused is accepted by this build only where the plan allows more: it holds a spend of scheme
  0x03 at or above the node's Bonsai height (R1, R2c), or its coinbase pays an OP_3 script from step 2 (R2a);
  the node is then put back on node 0's chain;
- below its Bonsai height a node refuses each of those with node 0's reason: a transparent spend of an OP_3
  coinbase coin with bad-txns-coinbase-spend-has-transparent-outputs, an OP_3 coinbase at step 2 with
  bad-cb-pq-only-output-not-pq, and a spend with the script error of the old rule, also in a build that has the
  scheme (every node runs -par=1, so that submitblock answers with the script's error, not with "rejected");
- from Vault a block that creates the vault or the intent shape with an OP_3 owner is refused by all,
  bad-txns-vault-malformed;
- a build in which pq::BonsaiBuilt() is false gives node 0's verdict and reason for every block.

To make the recording again (only when the chain of this test changes), then set RECORD_SHA256:
    YCASHD_BETA6=<the released ycashd> PQ_BONSAI_HISTORY_RECORD=qa/rpc-tests/golden/pq_bonsai_history_beta6.json ...
It holds every block (hex) with the old node's verdict, tip and vault state, for this test and for the other node lines.

PQ_BONSAI_EXPECT=on|off (pq_bonsai_rule.has_bonsai): the run fails unless the build has, or has not, the scheme.

    ZCASHD=<ycashd> [YCASHD_BETA6=<the released ycashd>] python qa/rpc-tests/pq_bonsai_history.py --portseed=<n> --tmpdir=<dir>
"""

import hashlib
import json
import os

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CBlock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, VAULT_BRANCH_ID, assert_equal, bytes_to_hex_str, nuparams, start_node,
)
from test_framework import pq
from test_framework import vault as v
from test_framework import yellowback_model as ym

from pq_bonsai_rule import (
    BONSAI, EVAL_FALSE, FEE, MALFORMED, MUST_SHIELD, NOT_PQ, NOT_YET, OLD_BRANCH, SCHEME, bonsai_key, bonsai_scriptsig, bonsai_spend, coinbase_for,
    has_bonsai, intent_shaped, slh_key, slh_spend, vault_shaped,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS

PQ_H = 5
STEP1, STEP2, VAULT_H = 8, 130, 140
LATE = 120          # node 2's Bonsai height
LATER = 136         # node 3's Bonsai height
OLD, SAME, ABOVE, AFTER = 0, 1, 2, 3
NEW = ((SAME, PQ_H), (ABOVE, LATE), (AFTER, LATER))

# The ycashd of the release asset ycashd_v6.25.0-beta6_linux_x86_64.tar.gz
# (the archive: 9b54f79e932505fefd811dc097c28b5d8be510057bd4f837ceef8c8360378191, its line in the release's SHA256SUMS).
BETA6_SHA256 = '99021abedb759c8568c2f4dded6ac92424dfbae2e2a48013fa7a0cff06e7e9ed'
RECORD = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'golden', 'pq_bonsai_history_beta6.json')
RECORD_SHA256 = 'a01cbbd00e91372309d3903cc0a6e185e9777ff43a62c5011f3677ac00e76888'
FORMAT = 'ycash-pq-bonsai-history-2'
MINED = 'mined by node 0'
BLOCKS, REFUSED, MORE = 169, 26, 15     # of the chain: all blocks given, refused by the old rule, of those admitted by a build with the scheme at PQREADY
UTXO_FIELDS = ('height', 'bestblock', 'transactions', 'txouts', 'hash_serialized', 'total_amount')


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for part in iter(lambda: f.read(1 << 20), b''):
            h.update(part)
    return h.hexdigest()


class PQBonsaiHistoryTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 4
        self.cache_behavior = 'clean'
        self.events = []

    def node_args(self, i):
        base = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), nuparams(VAULT_BRANCH_ID, VAULT_H), '-regtestshieldcoinbase', '-par=1',
                                           '-pqcoinbaseheight=%d' % STEP1, '-pqcoinbaseonlyheight=%d' % STEP2]
        return base + ([] if i == OLD else ['-pqbonsaiheight=%d' % dict(NEW)[i]])

    def setup_network(self, split=False):
        self.old_binary = os.getenv('YCASHD_BETA6')
        self.node = {}
        if self.old_binary:
            # The old rule is the released program, by its hash: not a file that only says so.
            got = sha256_file(self.old_binary)
            print('== node 0, the old rule, live: %s\n   SHA-256 %s' % (self.old_binary, got))
            assert_equal(got, BETA6_SHA256, 'YCASHD_BETA6 is not the ycashd of the 6.25.0-beta6 release (linux x86_64)')
            self.node[OLD] = start_node(OLD, self.options.tmpdir, self.node_args(OLD), binary=self.old_binary)
            self.replay = None
        else:
            got = sha256_file(RECORD)
            print('== node 0, the old rule, replay: %s\n   SHA-256 %s' % (RECORD, got))
            assert_equal(got, RECORD_SHA256, 'the recording is not the one this test pins')
            with open(RECORD) as f:
                self.replay = json.load(f)
            assert_equal(self.replay['format'], FORMAT)
            assert_equal(self.replay['oldSha256'], BETA6_SHA256)
            for name, i in (('old', OLD), ('bonsaiAtPQReady', SAME), ('bonsaiAt%d' % LATE, ABOVE), ('bonsaiAt%d' % LATER, AFTER)):
                assert_equal(self.replay['args'][name], self.node_args(i), 'the recording was made with other arguments')
        for i, _ in NEW:
            self.node[i] = start_node(i, self.options.tmpdir, self.node_args(i))
        self.nodes = [self.node[i] for i in sorted(self.node)]
        self.is_network_split = False

    # -- blocks ------------------------------------------------------------

    def make_block(self, outs=None, txs=None, tag=None):
        """A solved block on node 0's tip: (hex, hash, coinbase txid, coinbase values)."""
        old = self.node[OLD]
        cb, gbt, values = coinbase_for(old, outs or [(1, self.slh_spk)], tag)
        block = CBlock()
        block.nVersion = gbt['version']
        block.hashPrevBlock = int(gbt['previousblockhash'], 16)
        block.hashBlockCommitments = int(gbt['finalsaplingroothash'], 16)
        block.nTime = gbt['curtime']
        block.nBits = int(gbt['bits'], 16)
        block.vtx = [cb] + list(txs or [])
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        return bytes_to_hex_str(block.serialize()), '%064x' % block.sha256, '%064x' % cb.sha256, values

    def give(self, i, block_hex, block_hash):
        """Node i's verdict of a block on its tip: None when it became the tip, else the reason."""
        node = self.node[i]
        result = node.submitblock(block_hex)
        if result is None:
            assert_equal(node.getbestblockhash(), block_hash)
            return None
        assert node.getbestblockhash() != block_hash, result
        return result

    def event(self, label, height, block_hex, block_hash, verdict, **more):
        """What the old node said of a block, and where it then stood."""
        old = self.node[OLD]
        e = {'label': label, 'height': height, 'hash': block_hash, 'block': block_hex, 'old': verdict,
             'tip': old.getbestblockhash(), 'statehash': old.vault_getinfo()['statehash']}
        e.update(more)
        return e

    def same_state(self, e):
        for i, _ in NEW:
            assert_equal(self.node[i].getbestblockhash(), e['tip'], '%s: node %d is on another tip' % (e['label'], i))
            assert_equal(self.node[i].vault_getinfo()['statehash'], e['statehash'], '%s: node %d has another vault state' % (e['label'], i))

    def mempool_reason(self, i, tx_hex):
        """Why node i's mempool refuses the transaction, or None when it takes it."""
        try:
            self.node[i].sendrawtransaction(tx_hex)
        except JSONRPCException as e:
            return e.error['message']
        return None

    def judge(self, e):
        """This build's verdict of one block that the old node judged (live or recorded)."""
        height, label = e['height'], e['label']
        self.events.append(e)
        if e['old'] is None:
            # A block that the old rule accepts: so does this build, whatever its Bonsai height.
            for i, _ in NEW:
                verdict = self.give(i, e['block'], e['hash'])
                assert_equal(verdict, None, 'block %d (%s): the old node accepted, node %d refuses: %s' % (height, label, i, verdict))
            self.same_state(e)
            if label != MINED:
                print('    ACCEPTED  block %d by all: %s' % (height, label))
            return
        # A block the old rule refuses. `more` names why this build may accept it (None: it may not): 'spend' = a
        # spend of scheme 0x03, valid from the node's Bonsai height; 'coinbase' = an OP_3 coinbase from step 2.
        # `active`: the script's reason in a node whose Bonsai height is reached, where it is not the old one.
        more, script = e['more'], e['reason'] == SCHEME
        said = []
        for i, bonsai_height in NEW:
            reached = self.built and height >= bonsai_height
            verdict = self.give(i, e['block'], e['hash'])
            said.append('ACCEPTED' if verdict is None else 'refused')
            if reached and more is not None:
                assert_equal(verdict, None, 'block %d (%s): node %d refuses what its rule admits: %s' % (height, label, i, verdict))
                # back to the old node's chain
                self.node[i].invalidateblock(e['hash'])
                assert_equal(self.node[i].getbestblockhash(), e['tip'])
                continue
            # never the reverse, and with the reason of the old rule: the nodes run -par=1, so submitblock gives the
            # script's own error. Only a node that has the scheme active may name another one (`active`).
            assert verdict is not None, 'block %d (%s): node %d accepts a block the old rule refuses' % (height, label, i)
            if reached and e['active'] is not None:
                assert e['active'] in verdict, 'block %d (%s): node %d: %r, expected %r' % (height, label, i, verdict, e['active'])
            else:
                assert_equal(verdict, e['old'], 'block %d (%s): node %d gives another answer' % (height, label, i))
            if script or e['reason'] == MUST_SHIELD:
                got = self.mempool_reason(i, e['tx'])
                # This build's relay test answers before the script and before the shielding rule.
                expected = e['active'] if reached and e['active'] is not None else NOT_YET if self.built else e['oldMempool']
                assert got is not None and expected in got, 'block %d (%s): the mempool of node %d: %r, expected %r' % (height, label, i, got, expected)
        self.same_state(e)
        print('    block %d, %s: old %r; %s'
              % (height, label, e['old'], '; '.join('Bonsai at %d: %s' % (h, w) for (_, h), w in zip(NEW, said))))
        if more is not None and self.built:
            self.more.append((height, label, more))

    def chain(self, label, outs=None, txs=None, tag=None):
        """A block that the old node accepts (live)."""
        height = self.node[OLD].getblockcount() + 1
        block_hex, block_hash, cb_txid, values = self.make_block(outs, txs, tag)
        verdict = self.give(OLD, block_hex, block_hash)
        assert_equal(verdict, None, '%s: the old node refused a block of its chain' % label)
        self.judge(self.event(label, height, block_hex, block_hash, None))
        return cb_txid, values

    def plain(self, n):
        """n blocks of the old node's own miner (live)."""
        old = self.node[OLD]
        for _ in range(n):
            block_hash = old.generate(1)[0]
            self.judge(self.event(MINED, old.getblockcount(), old.getblock(block_hash, 0), block_hash, None))

    def mine_to(self, height):
        n = height - self.node[OLD].getblockcount()
        assert n >= 0, (height, n)
        if n:
            self.plain(n)

    def refused_by_old(self, label, reason, more, outs=None, txs=None, active=None):
        """A block the old node refuses (live). `reason` is in submitblock's answer; SCHEME is the error of a script
        (every node runs -par=1: with script threads the answer would be "rejected" alone). `more` and `active`: see judge."""
        old = self.node[OLD]
        height = old.getblockcount() + 1
        block_hex, block_hash, _, _ = self.make_block(outs, txs)
        verdict = self.give(OLD, block_hex, block_hash)
        tx_hex = why = None
        if reason == SCHEME:
            assert verdict is not None and SCHEME in verdict, '%s: the old node: %r' % (label, verdict)
            tx_hex = v.tx_hex(txs[0])
            why = self.mempool_reason(OLD, tx_hex)
            assert why is not None and SCHEME in why, '%s: the old mempool: %r' % (label, why)
        else:
            assert verdict is not None and reason in verdict, '%s: the old node: %r, expected %r' % (label, verdict, reason)
            if reason == MUST_SHIELD:
                tx_hex = v.tx_hex(txs[0])
                why = self.mempool_reason(OLD, tx_hex)
                assert why is not None, label
        self.judge(self.event(label, height, block_hex, block_hash, verdict, reason=reason, more=more, active=active, tx=tx_hex, oldMempool=why))

    def branch(self):
        return VAULT_BRANCH_ID if self.node[OLD].getblockcount() + 1 >= VAULT_H else PQREADY_BRANCH_ID

    # -- the run -----------------------------------------------------------

    def run_test(self):
        self.built = has_bonsai(self.node[SAME])
        self.more = []
        print('== nodes 1, 2 and 3: this build %s' % ('with scheme 0x03' if self.built else 'WITHOUT scheme 0x03 (pq::BonsaiBuilt is false): every verdict must equal node 0\'s'))
        if self.replay is None:
            utxo = self.live()
        else:
            print('   recorded from %s' % self.replay['old'])
            for e in self.replay['blocks']:
                self.judge(e)
            utxo = self.replay['utxo']

        print('== the whole chain')
        self.same_state(self.events[-1])
        for i, _ in NEW:
            got = self.node[i].gettxoutsetinfo()
            for field in UTXO_FIELDS:
                assert_equal(str(got[field]), utxo[field], 'gettxoutsetinfo.%s of node %d' % (field, i))
        refused = sum(1 for e in self.events if e['old'])
        print('   %d blocks given to all, %d of them refused by the old rule' % (len(self.events), refused))
        assert_equal((len(self.events), refused), (BLOCKS, REFUSED))
        print('   accepted by this build and refused by the old rule (each put back): %d' % len(self.more))
        for height, label, why in self.more:
            print('     block %d: %s [%s]' % (height, label, {'spend': 'a spend of scheme 0x03', 'coinbase': 'R2a: an OP_3 coinbase from step 2'}[why]))
        if self.built:
            assert_equal(sorted(set(w for _, _, w in self.more)), ['coinbase', 'spend'])
            assert_equal(len(self.more), MORE)
        else:
            assert_equal(self.more, [])
        # R8, not consensus: how the builds class the OP_3 coins (printed for the report, not compared).
        for i in sorted(self.node):
            pools = self.node[i].getblockchaininfo().get('transparentPools')
            print('   node %d transparentPools: %s' % (i, json.dumps(pools, default=str)[:400]))

    def live(self):
        """Node 0 builds and judges the chain; each block goes to judge(). Returns node 0's gettxoutsetinfo."""
        old = self.node[OLD]
        version = old.getnetworkinfo()['subversion']
        print('   %s' % version)
        assert 'bonsai' not in old.getblockchaininfo().get('pqfeatures', {})
        key, other = bonsai_key('owner'), bonsai_key('other')
        self.slh_sk, self.slh_spk = slh_key('pq-bonsai-history-funding')
        t_spk = v.p2pkh_script_of_pubkey(v.pubkey_of(v.fixed_secret('pq-bonsai-history-out')))
        tag3 = ym.tag_push_v2(1, 50000000, 1, BONSAI, pq.key_hash(BONSAI, key.pk))
        tag4 = ym.tag_push_v2(0, 50000000, 1, 4, pq.key_hash(BONSAI, key.pk))

        print('== below step 1 and between the steps: OP_3 coinbase outputs')
        self.mine_to(PQ_H)
        fund_txid, fund_vals = self.chain('a coinbase paying SLH-DSA and OP_3, below step 1', [(3, self.slh_spk), (1, key.script)])
        cb_low = (fund_txid, 1, fund_vals[1])
        self.chain('a coinbase paying SLH-DSA, with a price tag that names scheme 3', tag=tag3)
        txid, vals = self.chain('a coinbase paying OP_3 alone, at step 1', [(1, key.script)])
        cb_step1 = (txid, 0, vals[0])
        txid, vals = self.chain('a coinbase paying OP_3 and SLH-DSA, with a tag that names scheme 4', [(1, other.script), (3, self.slh_spk)], tag=tag4)
        cb_mixed = (txid, 0, vals[0])
        slh = []
        for _ in range(3):
            txid, vals = self.chain('a coinbase paying SLH-DSA')
            slh.append((txid, 0, vals[0]))

        print('== OP_3 outputs of an ordinary transaction, and the template shapes with an OP_3 owner (Vault not active)')
        self.mine_to(PQ_H + 100)
        share = (fund_vals[0] - FEE) // 8
        outs = [(share, key.script)] * 5 + [(share, other.script), (share, vault_shaped(key, 1)), (share, intent_shaped(key))]
        fund = slh_spend(self.slh_sk, self.slh_spk, (fund_txid, 0, fund_vals[0]), outs, PQREADY_BRANCH_ID)
        self.chain('six OP_3 outputs, a vault-shaped and an intent-shaped output', txs=[fund], tag=tag3)
        coins = [(fund.hash, n, share) for n in range(5)]

        print('== spends of scheme 0x03 at 107: above PQREADY, below node 2\'s Bonsai height')
        to_t = [(share - FEE, t_spk)]
        self.refused_by_old('a spend of an OP_3 output', SCHEME, 'spend', txs=[bonsai_spend(key, coins[0], to_t, PQREADY_BRANCH_ID)])
        self.refused_by_old('a transparent spend of the OP_3 coinbase coin of block 6', MUST_SHIELD, 'spend',
                            txs=[bonsai_spend(key, cb_low, [(cb_low[2] - FEE, t_spk)], PQREADY_BRANCH_ID)])
        self.refused_by_old('a spend with one changed signature bit', SCHEME, None, active=EVAL_FALSE,
                            txs=[bonsai_spend(key, coins[2], to_t, PQREADY_BRANCH_ID, damage=True)])
        wrong = bonsai_spend(other, coins[3], to_t, PQREADY_BRANCH_ID)
        self.refused_by_old('a spend signed by another Bonsai key', SCHEME, None, active=EVAL_FALSE, txs=[wrong])
        # The vault-shaped coin is an ordinary coin: its owner branch runs <keyHash> OP_3 OP_CHECKPQSIG.
        shaped = v.make_tx([(fund.hash, 6, 0xFFFFFFFE)], to_t, lock_time=1)
        shaped.vin[0].scriptSig = bonsai_scriptsig(key, shaped, 0, vault_shaped(key, 1), share, PQREADY_BRANCH_ID, bytes([v.OP_2]))
        shaped.rehash()
        self.refused_by_old('a spend of the vault-shaped coin by its OP_3 owner branch', SCHEME, 'spend', txs=[shaped])
        self.plain(1)

        print('== node 2\'s Bonsai height, 120')
        self.mine_to(LATE - 2)
        self.refused_by_old('a spend of an OP_3 output at 119', SCHEME, 'spend', txs=[bonsai_spend(key, coins[1], to_t, PQREADY_BRANCH_ID)])
        self.refused_by_old('a transparent spend of the OP_3 coinbase coin of block 8 at 119', MUST_SHIELD, 'spend',
                            txs=[bonsai_spend(key, cb_step1, [(cb_step1[2] - FEE, t_spk)], PQREADY_BRANCH_ID)])
        self.chain('a coinbase paying OP_3 at 119', [(1, key.script)])
        self.refused_by_old('a spend of an OP_3 output at 120', SCHEME, 'spend', txs=[bonsai_spend(key, coins[1], to_t, PQREADY_BRANCH_ID)])
        self.refused_by_old('a transparent spend of the OP_3 coinbase coin of block 8 at 120', MUST_SHIELD, 'spend',
                            txs=[bonsai_spend(key, cb_step1, [(cb_step1[2] - FEE, t_spk)], PQREADY_BRANCH_ID)])
        self.chain('a coinbase paying OP_3 at 120', [(1, key.script)])

        print('== step 2, 130')
        self.mine_to(STEP2 - 1)
        self.refused_by_old('a coinbase paying OP_3 at step 2', NOT_PQ, 'coinbase', outs=[(1, key.script)])
        self.refused_by_old('a coinbase paying OP_3 and SLH-DSA at step 2', NOT_PQ, 'coinbase', outs=[(1, key.script), (1, self.slh_spk)])
        self.refused_by_old('a coinbase paying P2PKH at step 2', NOT_PQ, None, outs=[(1, t_spk)])
        self.refused_by_old('a coinbase paying an OP_4 script at step 2', NOT_PQ, None,
                            outs=[(1, pq.key_hash(BONSAI, key.pk).join([b'\x20', bytes([v.OP_4, v.OP_CHECKPQSIG])]))])
        self.chain('a coinbase paying SLH-DSA at step 2, with a tag that names scheme 3', tag=tag3)
        # No coin must be shielded now, so the old rule comes to the script and refuses the scheme.
        self.refused_by_old('a spend of the OP_3 coinbase coin of block 9, above step 2', SCHEME, 'spend',
                            txs=[bonsai_spend(other, cb_mixed, [(cb_mixed[2] - FEE, t_spk)], PQREADY_BRANCH_ID)])

        print('== node 3\'s Bonsai height, 136: above step 2')
        self.mine_to(LATER - 2)
        for _ in range(2):
            at = old.getblockcount() + 1
            self.refused_by_old('a coinbase paying OP_3 at %d' % at, NOT_PQ, 'coinbase', outs=[(1, key.script)])
            self.refused_by_old('a spend of an OP_3 output at %d' % at, SCHEME, 'spend', txs=[bonsai_spend(key, coins[1], to_t, PQREADY_BRANCH_ID)])
            self.refused_by_old('a spend with one changed signature bit at %d' % at, SCHEME, None, active=EVAL_FALSE,
                                txs=[bonsai_spend(key, coins[2], to_t, PQREADY_BRANCH_ID, damage=True)])
            self.plain(1)
        assert_equal(old.getblockcount(), LATER)

        print('== Vault, 140')
        self.mine_to(VAULT_H - 2)
        half = (slh[0][2] - FEE) // 2
        below = slh_spend(self.slh_sk, self.slh_spk, slh[0], [(half, vault_shaped(key, 2)), (half, intent_shaped(key))], PQREADY_BRANCH_ID)
        self.chain('the vault and the intent shape with an OP_3 owner, the last block before Vault', txs=[below])
        state = old.vault_getinfo()['statehash']
        for name, spk in (('vault', vault_shaped(key, 3)), ('intent', intent_shaped(key))):
            tx = slh_spend(self.slh_sk, self.slh_spk, slh[1], [(slh[1][2] - FEE, spk)], VAULT_BRANCH_ID)
            self.refused_by_old('creating the %s shape with an OP_3 owner at Vault' % name, MALFORMED, None, txs=[tx])
        both = slh_spend(self.slh_sk, self.slh_spk, slh[1], [(slh[1][2] - FEE - 1000, t_spk), (1000, vault_shaped(key, 3))], VAULT_BRANCH_ID)
        self.refused_by_old('the vault shape beside an ordinary output', MALFORMED, None, txs=[both])
        plain = slh_spend(self.slh_sk, self.slh_spk, slh[1], [(slh[1][2] - FEE, key.script)], VAULT_BRANCH_ID)
        self.chain('an ordinary OP_3 output at Vault, with a tag that names scheme 3', txs=[plain], tag=tag3)
        assert_equal(old.getblockcount(), VAULT_H)
        assert_equal(old.vault_getinfo()['statehash'], state)
        self.refused_by_old('a spend of an OP_3 output signed for the PQREADY branch ID, above Vault', SCHEME, None, active=OLD_BRANCH,
                            txs=[bonsai_spend(key, (plain.hash, 0, slh[1][2] - FEE), [(slh[1][2] - 2 * FEE, t_spk)], PQREADY_BRANCH_ID)])
        self.refused_by_old('the same signed for the Vault branch ID', SCHEME, 'spend',
                            txs=[bonsai_spend(key, (plain.hash, 0, slh[1][2] - FEE), [(slh[1][2] - 2 * FEE, t_spk)], VAULT_BRANCH_ID)])
        self.refused_by_old('creating the vault shape with an OP_3 owner above Vault', MALFORMED, None,
                            txs=[slh_spend(self.slh_sk, self.slh_spk, slh[2], [(slh[2][2] - FEE, vault_shaped(key, 3))], VAULT_BRANCH_ID)])
        self.plain(3)

        utxo = {field: str(value) for field, value in old.gettxoutsetinfo().items() if field in UTXO_FIELDS}
        path = os.getenv('PQ_BONSAI_HISTORY_RECORD')
        if path:
            with open(path, 'w') as f:
                json.dump({'format': FORMAT, 'old': version, 'oldSha256': BETA6_SHA256,
                           'args': {'old': self.node_args(OLD), 'bonsaiAtPQReady': self.node_args(SAME), 'bonsaiAt%d' % LATE: self.node_args(ABOVE),
                                    'bonsaiAt%d' % LATER: self.node_args(AFTER)},
                           'utxo': utxo, 'blocks': self.events}, f, indent=0, sort_keys=True)
                f.write('\n')
            print('   written: %s, SHA-256 %s' % (path, sha256_file(path)))
        return utxo


if __name__ == '__main__':
    PQBonsaiHistoryTest().main()
