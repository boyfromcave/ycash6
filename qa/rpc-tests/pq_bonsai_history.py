#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Old blocks with Bonsai outputs (plan beta7, Bonsai section 5 and BZ-3 steps 2 and 3): a chain that a node without
scheme 0x03 built and judged, validated again by this build with a Bonsai height.

  node 0   the old rule. The binary named by YCASHD_BETA6 (a 6.25.0-beta6 ycashd); without that variable this
           build on a network with no Bonsai height, which says so in its first line.
  node 1   this build, Bonsai height = PQREADY's height (5): the fast testnet's case
  node 2   this build, Bonsai height 120: above step 1 (8), below step 2 (130)

Regtest with -regtestshieldcoinbase, PQREADY at 5, step 1 at 8, step 2 at 130, Vault at 140. Node 0 builds every
block; each is then given to nodes 1 and 2. The chain holds OP_3 outputs of ordinary transactions, OP_3 coinbase
outputs below step 1 and between the steps, the vault and the intent shape with an OP_3 owner made below Vault,
and price tags that name scheme 3.

- a block node 0 accepted is accepted by nodes 1 and 2, with the same tip and the same vault_getinfo.statehash;
- a block node 0 refused is accepted by this build only where the plan allows more: it holds a spend of scheme
  0x03 at or above the node's Bonsai height (R1, R2c), or its coinbase pays an OP_3 script from step 2 (R2a);
  the node is then put back on node 0's chain;
- below its Bonsai height node 2 refuses each of those with node 0's reason: a transparent spend of an OP_3
  coinbase coin with bad-txns-coinbase-spend-has-transparent-outputs;
- from Vault a block that creates the vault or the intent shape with an OP_3 owner is refused by all three,
  bad-txns-vault-malformed;
- a build in which pq::BonsaiBuilt() is false gives node 0's verdict and reason for every block.

PQ_BONSAI_HISTORY_RECORD=<file> writes every block (hex) with the three verdicts, for the other node lines.

    ZCASHD=<ycashd> [YCASHD_BETA6=<old ycashd>] python qa/rpc-tests/pq_bonsai_history.py --portseed=<n> --tmpdir=<dir>
"""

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
    BONSAI, EVAL_FALSE, FEE, MALFORMED, MUST_SHIELD, NOT_PQ, NOT_YET, OLD_BRANCH, REJECTED, SCHEME, bonsai_key, bonsai_scriptsig, bonsai_spend, coinbase_for,
    has_bonsai, intent_shaped, slh_key, slh_spend, vault_shaped,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS

PQ_H = 5
STEP1, STEP2, VAULT_H = 8, 130, 140
LATE = 120          # node 2's Bonsai height
OLD, SAME, ABOVE = 0, 1, 2


class PQBonsaiHistoryTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.cache_behavior = 'clean'
        self.events = []

    def node_args(self, i):
        base = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), nuparams(VAULT_BRANCH_ID, VAULT_H), '-regtestshieldcoinbase',
                                           '-pqcoinbaseheight=%d' % STEP1, '-pqcoinbaseonlyheight=%d' % STEP2]
        return base + {OLD: [], SAME: ['-pqbonsaiheight=%d' % PQ_H], ABOVE: ['-pqbonsaiheight=%d' % LATE]}[i]

    def setup_network(self, split=False):
        self.old_binary = os.getenv('YCASHD_BETA6')
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i), binary=self.old_binary if i == OLD else None) for i in range(3)]
        self.is_network_split = False

    # -- blocks ------------------------------------------------------------

    def make_block(self, outs=None, txs=None, tag=None):
        """A solved block on node 0's tip: (hex, hash, coinbase txid, coinbase values)."""
        old = self.nodes[OLD]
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
        node = self.nodes[i]
        result = node.submitblock(block_hex)
        if result is None:
            assert_equal(node.getbestblockhash(), block_hash)
            return None
        assert node.getbestblockhash() != block_hash, result
        return result

    def record(self, label, height, block_hex, verdicts):
        self.events.append({'label': label, 'height': height, 'block': block_hex,
                            'verdicts': {'old': verdicts[OLD], 'bonsaiAtPQReady': verdicts[SAME], 'bonsaiAt%d' % LATE: verdicts[ABOVE]}})

    def same_state(self, label):
        old = self.nodes[OLD]
        tip, state = old.getbestblockhash(), old.vault_getinfo()['statehash']
        for i in (SAME, ABOVE):
            assert_equal(self.nodes[i].getbestblockhash(), tip, '%s: node %d is on another tip' % (label, i))
            assert_equal(self.nodes[i].vault_getinfo()['statehash'], state, '%s: node %d has another vault state' % (label, i))

    def chain(self, label, outs=None, txs=None, tag=None):
        """A block that the old rule accepts: so does this build, whatever its Bonsai height."""
        height = self.nodes[OLD].getblockcount() + 1
        block_hex, block_hash, cb_txid, values = self.make_block(outs, txs, tag)
        verdicts = [self.give(i, block_hex, block_hash) for i in range(3)]
        assert_equal(verdicts[OLD], None, '%s: the old node refused a block of its chain' % label)
        for i in (SAME, ABOVE):
            assert_equal(verdicts[i], None, 'block %d (%s): the old node accepted, node %d refuses: %s' % (height, label, i, verdicts[i]))
        self.same_state(label)
        self.record(label, height, block_hex, verdicts)
        print('    ACCEPTED  block %d by all three: %s' % (height, label))
        return cb_txid, values

    def plain(self, n):
        """n blocks of the old node's own miner."""
        old = self.nodes[OLD]
        for block_hash in old.generate(n):
            block_hex = old.getblock(block_hash, 0)
            for i in (SAME, ABOVE):
                assert_equal(self.give(i, block_hex, block_hash), None)
            self.record('mined by node 0', old.getblock(block_hash)['height'], block_hex, [None, None, None])
        self.same_state('mined blocks')

    def mine_to(self, height):
        n = height - self.nodes[OLD].getblockcount()
        assert n >= 0, (height, n)
        if n:
            self.plain(n)

    def mempool_reason(self, i, tx):
        """Why node i's mempool refuses tx, or None when it takes it."""
        try:
            self.nodes[i].sendrawtransaction(v.tx_hex(tx))
        except JSONRPCException as e:
            return e.error['message']
        return None

    def refused_by_old(self, label, reason, more, outs=None, txs=None, active=None):
        """A block the old rule refuses. `reason` is submitblock's answer, or SCHEME for a script that fails: the answer
        is then REJECTED and the mempool gives the script's reason. `more` names why this build may accept the block
        (None: it may not): 'spend' = a spend of scheme 0x03, valid from the node's Bonsai height; 'coinbase' = an
        OP_3 coinbase from step 2. `active`: the script reason of a node whose Bonsai height is reached, where it is
        not the old one (a signature that it checked)."""
        old = self.nodes[OLD]
        height, tip = old.getblockcount() + 1, old.getbestblockhash()
        block_hex, block_hash, _, _ = self.make_block(outs, txs)
        verdicts = [self.give(i, block_hex, block_hash) for i in range(3)]
        script = reason == SCHEME
        if script:
            assert_equal(verdicts[OLD], REJECTED, label)
            why = self.mempool_reason(OLD, txs[0])
            assert why is not None and SCHEME in why, '%s: the old mempool: %r' % (label, why)
        else:
            assert verdicts[OLD] is not None and reason in verdicts[OLD], '%s: the old node: %r, expected %r' % (label, verdicts[OLD], reason)
        for i, bonsai_height in ((SAME, PQ_H), (ABOVE, LATE)):
            reached = self.built and height >= bonsai_height
            if reached and more is not None:
                assert_equal(verdicts[i], None, 'block %d (%s): node %d refuses what its rule admits: %s' % (height, label, i, verdicts[i]))
                # back to the old node's chain
                self.nodes[i].invalidateblock(block_hash)
                assert_equal(self.nodes[i].getbestblockhash(), tip)
                continue
            # never the reverse, and with the reason of the old rule
            assert verdicts[i] is not None, 'block %d (%s): node %d accepts a block the old rule refuses' % (height, label, i)
            assert_equal(verdicts[i], verdicts[OLD], 'block %d (%s): node %d gives another answer' % (height, label, i))
            if script or reason == MUST_SHIELD:
                got = self.mempool_reason(i, txs[0])
                # This build's relay test answers before the script and before the shielding rule.
                expected = active if reached and active is not None else NOT_YET if self.built else self.mempool_reason(OLD, txs[0])
                assert got is not None and expected in got, 'block %d (%s): the mempool of node %d: %r, expected %r' % (height, label, i, got, expected)
        self.same_state(label)
        self.record(label, height, block_hex, verdicts)
        print('    block %d, %s: old %r; Bonsai at %d: %s; Bonsai at %d: %s'
              % (height, label, verdicts[OLD], PQ_H, 'ACCEPTED' if verdicts[SAME] is None else 'refused',
                 LATE, 'ACCEPTED' if verdicts[ABOVE] is None else 'refused'))
        if more is not None and self.built:
            self.more.append((height, label, more))

    def branch(self):
        return VAULT_BRANCH_ID if self.nodes[OLD].getblockcount() + 1 >= VAULT_H else PQREADY_BRANCH_ID

    # -- the run -----------------------------------------------------------

    def run_test(self):
        old = self.nodes[OLD]
        self.built = has_bonsai(self.nodes[SAME])
        self.more = []
        print('== node 0, the old rule: %s' % (self.old_binary or 'THIS BUILD without a Bonsai height (YCASHD_BETA6 is not set: no 6.25.0-beta6 binary in this run)'))
        print('   %s' % old.getnetworkinfo()['subversion'])
        print('== nodes 1 and 2: this build %s' % ('with scheme 0x03' if self.built else 'WITHOUT scheme 0x03 (pq::BonsaiBuilt is false): every verdict must equal node 0\'s'))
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

        print('== the whole chain')
        self.same_state('the end')
        sets = [n.gettxoutsetinfo() for n in self.nodes]
        for i in (SAME, ABOVE):
            for field in ('height', 'bestblock', 'transactions', 'txouts', 'hash_serialized', 'total_amount'):
                assert_equal(sets[i][field], sets[OLD][field], 'gettxoutsetinfo.%s of node %d' % (field, i))
        # No price tag that names scheme 3 or 4 counts, in either build.
        for i in range(3):
            for e in self.events:
                if 'tag that names' not in e['label']:
                    continue
                try:
                    tag = self.nodes[i].yed_gettag(str(e['height']))
                except Exception as err:      # the module is off on this network: there is no tag to count
                    tag = {'found': False, 'error': str(err)[:60]}
                assert_equal(tag.get('found', False), False, 'node %d counts the tag of block %d' % (i, e['height']))
        print('   %d blocks given to all three, %d of them refused by the old rule' % (len(self.events), sum(1 for e in self.events if e['verdicts']['old'])))
        print('   accepted by this build and refused by the old rule (each put back): %d' % len(self.more))
        for height, label, why in self.more:
            print('     block %d: %s [%s]' % (height, label, {'spend': 'a spend of scheme 0x03', 'coinbase': 'R2a: an OP_3 coinbase from step 2'}[why]))
        if self.built:
            assert_equal(sorted(set(w for _, _, w in self.more)), ['coinbase', 'spend'])
        else:
            assert_equal(self.more, [])
        # R8, not consensus: how the two builds class the OP_3 coins (printed for the report, not compared).
        for i in range(3):
            pools = self.nodes[i].getblockchaininfo().get('transparentPools')
            print('   node %d transparentPools: %s' % (i, json.dumps(pools, default=str)[:400]))
        path = os.getenv('PQ_BONSAI_HISTORY_RECORD')
        if path:
            with open(path, 'w') as f:
                json.dump({'format': 'ycash-pq-bonsai-history-1', 'old': old.getnetworkinfo()['subversion'], 'built': self.built,
                           'args': {'old': self.node_args(OLD), 'bonsaiAtPQReady': self.node_args(SAME), 'bonsaiAt%d' % LATE: self.node_args(ABOVE)},
                           'blocks': self.events}, f, indent=1)
            print('   written: %s' % path)


if __name__ == '__main__':
    PQBonsaiHistoryTest().main()
