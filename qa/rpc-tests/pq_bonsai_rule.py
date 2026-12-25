#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The Bonsai height (doc/pqready.md; plan beta7, Bonsai section 4.2 and BZ-3 step 4): scheme 0x03 of OP_CHECKPQSIG is
valid in a block from -pqbonsaiheight, relayed and put into templates from -pqfeaturesuseheight, and nowhere else
changes a verdict.

Regtest with -regtestshieldcoinbase. PQREADY at 5, step 1 at 8, Bonsai at 112 (H_B), first use at 118 (H_U),
step 2 at 124, Vault at 128.

- a spend of an OP_3 coin is refused in the mempool and in a block at H_B - 1, valid in a block at H_B, refused
  by the mempool until H_U (pq-bonsai-not-yet, which a build that has the scheme answers below H_B too, before it
  runs the script) and relayed from H_U;
- an OP_3 coinbase output between step 1 and H_B is an ordinary output; its transparent spend below H_B is
  refused with the shielding reason, in the mempool and in a block, and valid in a block at H_B;
- a reorganisation to below H_U only keeps the spend in the mempool, and the template of H_U - 1 leaves it out;
  a reorganisation to below H_B removes it from the mempool;
- from step 2 a coinbase may pay an OP_3 script; a second node whose step 2 is below its Bonsai height refuses
  it in between, bad-cb-pq-only-output-not-pq;
- from Vault a vault-shaped or intent-shaped output with an OP_3 owner is refused, bad-txns-vault-malformed,
  as before; the same outputs made below Vault are ordinary coins.

A build in which pq::BonsaiBuilt() is false has no scheme 0x03: the test then proves that every one of these
spends and blocks is refused at every height with the reasons of 6.25.0-beta6.

    ZCASHD=<ycashd> python qa/rpc-tests/pq_bonsai_rule.py --portseed=<n> --tmpdir=<dir>
"""

import hashlib
import os
import sys
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CTxOut
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, VAULT_BRANCH_ID, assert_equal, nuparams, start_node,
)
from test_framework import pq
from test_framework import vault as v
from test_framework import bonsai_verify as bv
from test_framework.gen_pq_combined_vectors import BonsaiKey, CONTEXT
from test_framework import yellowback_model as ym
from test_framework.yellowback_util import (
    ENFORCING, POOLS, REF_LAG, USER, VAULT_ACTIVATION, YCASH_UPGRADE_ARGS, YellowbackTestFramework, assert_same_statehash,
    build_mint_tx, mine_block_raw, template_coinbase,
)

FEE = 100000
BONSAI = 3
PQ_H = 5
STEP1, H_B, H_U, STEP2, VAULT_H = 8, 112, 118, 124, 128
NOT_PQ = 'bad-cb-pq-only-output-not-pq'
MUST_SHIELD = 'bad-txns-coinbase-spend-has-transparent-outputs'
MALFORMED = 'bad-txns-vault-malformed'
SCHEME = 'OP_CHECKPQSIG scheme unknown or not active'
NOT_YET = 'pq-bonsai-not-yet'
REJECTED = 'rejected'      # submitblock's whole answer when a script of the block fails: the mempool gives the script's reason
EVAL_FALSE = 'Script evaluated without error but finished with a false/empty top stack element'
OLD_BRANCH = 'old-consensus-branch-id'      # the mempool's name for a signature that verifies under the previous branch ID


# ---------------------------------------------------------------------------
# Shared with pq_bonsai_history.py

def bonsai_key(label):
    """A regular Bonsai key of the test's own (the Python signer, checked against the library's vectors)."""
    return BonsaiKey(hashlib.shake_256(b'pq_bonsai_rule ' + label.encode()).digest(60))


def slh_key(label):
    """(secret, scriptPubKey) of an SLH-DSA key: its coinbase coins fund the test under the shielding rule."""
    sk = v.pq_owner_secret(label)
    return sk, pq.pqpkh_script_of(pq.SCHEME_SLH_DSA_SHA2_128S, bytes(sk)[32:64])


def branch_at(height, vault_height=None):
    return VAULT_BRANCH_ID if vault_height is not None and height >= vault_height else PQREADY_BRANCH_ID


def high_bit_sign(key, msg, layer):
    """A signature whose only defect is in one hypertree layer (0 = bottom): the one-time counter is the smallest
    whose hash has digits that add up to 232 and the leading bit SET. The rule wants that bit zero (the 160-bit hash
    is 53 digits of 3 bits after it). Checked here: the reference verifier refuses it, and takes it once the bit is
    not looked at."""
    real = bv.wots_digits

    def any_bit(pk_seed, at, tree, leaf, node, counter):
        data = pk_seed + bv.address(at, tree, 0, leaf) + node + counter
        value = int.from_bytes(hashlib.blake2s(data, person=bv.WOTS_PERSONALIZATION).digest()[:bv.NODE_BYTES], 'big')
        return [(value >> (i * 3)) & 7 for i in reversed(range(bv.WOTS_CHAINS))]

    def set_bit_only(pk_seed, at, tree, leaf, node, counter):
        if at != layer:
            return real(pk_seed, at, tree, leaf, node, counter)
        return None if real(pk_seed, at, tree, leaf, node, counter) is not None else any_bit(pk_seed, at, tree, leaf, node, counter)

    try:
        bv.wots_digits = set_bit_only
        sig = key.sign(msg)
        bv.wots_digits = any_bit
        assert bv.verify(key.pk, msg, sig, CONTEXT), 'the signature has another defect'
    finally:
        bv.wots_digits = real
    assert not bv.verify(key.pk, msg, sig, CONTEXT), 'the reference verifier takes a leading bit that is set'
    return sig


def bonsai_scriptsig(key, tx, n_in, script_code, amount, branch_id, extra=b'', high_bit=None):
    msg = pq.pq_sighash(tx, n_in, script_code, amount, branch_id)
    sig = key.sign(msg) if high_bit is None else high_bit_sign(key, msg, high_bit)
    return pq.pq_scriptsig(key.pk, sig + bytes([pq.SIGHASH_ALL]), extra)


def bonsai_spend(key, coin, outs, branch_id, damage=False, high_bit=None):
    """A transaction that spends `coin` = (txid, n, value) of `key`'s OP_3 script to `outs` = [(value, script)]."""
    tx = v.make_tx([(coin[0], coin[1], v.SEQUENCE_FINAL)], outs)
    sig = bytearray(bonsai_scriptsig(key, tx, 0, key.script, coin[2], branch_id, high_bit=high_bit))
    if damage:
        sig[100] ^= 1      # inside the first signature chunk
    tx.vin[0].scriptSig = bytes(sig)
    tx.rehash()
    return tx


def slh_spend(sk, spk, coin, outs, branch_id):
    tx = v.make_tx([(coin[0], coin[1], v.SEQUENCE_FINAL)], outs)
    tx.vin[0].scriptSig = pq.pq_scriptsig_from_pushes(pq.pq_sign_input(tx, 0, spk, coin[2], branch_id, sk, processes=2))
    tx.rehash()
    return tx


def bonsai_owner(key):
    """The 33 owner bytes scheme || keyHash that a template's owner slot holds."""
    return bytes([BONSAI]) + pq.key_hash(BONSAI, key.pk)


def vault_shaped(key, owner_height=1, app_height=400000):
    """The V skeleton with an OP_3 owner: no template (the registry of owners is schemes 1 and 2)."""
    p = v.VaultParams(b'TST\x00', b'\x51' * 32, b'\x52' * 32, 2, owner_height, app_height, bonsai_owner(key))
    spk = v.vault_script_unchecked(p)
    assert spk.count(bytes([v.OP_3, v.OP_CHECKPQSIG])) == 2, spk.hex()
    return spk


def intent_shaped(key):
    p = v.IntentParams(b'TST\x00', b'\x53' * 32, b'\x54' * 32, 2, b'\x52' * 32, b'\x51' * 32, bonsai_owner(key))
    spk = v.intent_script_unchecked(p)
    assert spk.endswith(bytes([v.OP_3, v.OP_CHECKPQSIG, v.OP_ENDIF, v.OP_ENDIF])), spk.hex()
    return spk


def coinbase_for(node, outs, tag=None):
    """The template's coinbase paying `outs` = [(weight, script)], with `tag` appended to its scriptSig."""
    cb, gbt = template_coinbase(node)
    total = sum(o.nValue for o in cb.vout)
    weight = sum(w for w, _ in outs)
    values = [total * w // weight for w, _ in outs]
    values[0] += total - sum(values)
    cb.vout = [CTxOut(val, bytes(spk)) for val, (_, spk) in zip(values, outs)]
    if tag:
        cb.vin[0].scriptSig = bytes(cb.vin[0].scriptSig) + tag
    cb.rehash()
    return cb, gbt, values


def has_bonsai(node):
    """Whether the build has scheme 0x03 switched on (pq::BonsaiBuilt), read from a node that has a Bonsai height.
    PQ_BONSAI_EXPECT=on|off: the caller of the test says which build this must be, and any other fails. CI sets it
    to "on" with the commit that switches the scheme on, so that a build without it cannot pass as the old rule."""
    built = 'bonsai' in node.getblockchaininfo().get('pqfeatures', {})
    expect = os.getenv('PQ_BONSAI_EXPECT')
    if expect is not None:
        assert expect in ('on', 'off'), 'PQ_BONSAI_EXPECT is %r: on or off' % expect
        assert built == (expect == 'on'), 'PQ_BONSAI_EXPECT=%s, and this build has scheme 0x03 %s' % (expect, 'on' if built else 'off')
    return built


class PQBonsaiRuleTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def node_args(self, i):
        base = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-regtestshieldcoinbase']
        if i == 0:
            return base + [nuparams(VAULT_BRANCH_ID, VAULT_H), '-pqcoinbaseheight=%d' % STEP1, '-pqcoinbaseonlyheight=%d' % STEP2,
                           '-pqbonsaiheight=%d' % H_B, '-pqfeaturesuseheight=%d' % H_U,
                           '-disablesafemode']      # the test invalidates seven blocks, which a node reports as a fork
        # node 1: step 2 (8) below the Bonsai height (12)
        return base + ['-pqcoinbaseheight=6', '-pqcoinbaseonlyheight=8', '-pqbonsaiheight=12']

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i)) for i in range(2)]
        self.is_network_split = False

    def mine_to(self, node, height):
        n = height - node.getblockcount()
        assert n >= 0, (height, node.getblockcount())
        if n:
            node.generate(n)

    def block(self, node, outs=None, txs=None, expect=None, label=''):
        """Submit a block on the tip. expect None: it must become the tip; else the reject reason (a part of it)."""
        best, height = node.getbestblockhash(), node.getblockcount() + 1
        cb, gbt, values = coinbase_for(node, outs or [(1, self.slh_spk)])
        result, bh = mine_block_raw(node, [v.tx_hex(t) for t in (txs or [])], coinbase=cb, gbt=gbt)
        if expect is None:
            assert_equal(result, None, label)
            assert_equal(node.getbestblockhash(), bh)
            print('    ACCEPTED  block %d: %s' % (height, label))
        else:
            assert result is not None and (result == expect if expect == REJECTED else expect in result), '%s: expected %r, got %r' % (label, expect, result)
            assert_equal(node.getbestblockhash(), best)
            print('    refused   block %d: %s: %s' % (height, label, result))
        return '%064x' % cb.sha256, values

    def relay(self, node, tx, expect=None, label=''):
        try:
            txid = node.sendrawtransaction(v.tx_hex(tx))
        except JSONRPCException as e:
            assert expect is not None and expect in e.error['message'], '%s: expected %r, got %r' % (label, expect, e.error['message'])
            print('    refused   mempool, next block %d: %s: %s' % (node.getblockcount() + 1, label, e.error['message'][:120]))
            return None
        assert expect is None, '%s: accepted, expected %r' % (label, expect)
        print('    ACCEPTED  mempool, next block %d: %s' % (node.getblockcount() + 1, label))
        return txid

    def template_txids(self, node):
        return [t['hash'] for t in node.getblocktemplate()['transactions']]

    def run_test(self):
        node, late = self.nodes
        built = has_bonsai(node)
        print('== this build %s scheme 0x03' % ('has' if built else 'does NOT have (pq::BonsaiBuilt is false): every spend must be refused'))
        key = bonsai_key('owner')
        self.slh_sk, self.slh_spk = slh_key('pq-bonsai-rule-funding')
        t_spk = v.p2pkh_script_of_pubkey(v.pubkey_of(v.fixed_secret('pq-bonsai-rule-out')))
        info = node.getblockchaininfo()['pqfeatures']
        if built:
            assert_equal(info['bonsai'], {'height': H_B, 'useheight': H_U, 'nextblock': False})

        print('== coinbases below the Bonsai height: an OP_3 output is an ordinary output')
        self.mine_to(node, PQ_H)
        fund_txid, fund_vals = self.block(node, [(1, self.slh_spk)], label='a coinbase paying the funding key (SLH-DSA)')
        cb_before, vals_before = self.block(node, [(1, key.script)], label='a coinbase paying OP_3, below step 1')
        assert_equal(node.getblockcount(), STEP1 - 1)
        cb_step1, vals_step1 = self.block(node, [(1, key.script)], label='a coinbase paying OP_3, at step 1')
        self.block(node, [(3, self.slh_spk), (1, key.script)], label='a coinbase paying SLH-DSA and OP_3')
        self.slh_coins = []
        for _ in range(2):
            txid, vals = self.block(node, [(1, self.slh_spk)], label='a coinbase paying the funding key')
            self.slh_coins.append((txid, 0, vals[0]))

        print('== ordinary OP_3 outputs, and the two template shapes with an OP_3 owner (Vault not active)')
        self.mine_to(node, PQ_H + 100)
        share = (fund_vals[0] - FEE) // 8
        outs = [(share, key.script)] * 6 + [(share, vault_shaped(key)), (share, intent_shaped(key))]
        fund = slh_spend(self.slh_sk, self.slh_spk, (fund_txid, 0, fund_vals[0]), outs, PQREADY_BRANCH_ID)
        self.block(node, txs=[fund], label='six OP_3 outputs, a vault-shaped and an intent-shaped one')
        assert_equal(node.getblockcount(), PQ_H + 101)
        coins = [(fund.hash, n, share) for n in range(6)]
        assert_equal(node.gettxout(fund.hash, 6)['scriptPubKey']['type'], 'nonstandard')

        print('== H_B - 1 = %d: refused in the mempool and in a block' % (H_B - 1))
        self.mine_to(node, H_B - 2)
        spend_a = bonsai_spend(key, coins[0], [(share - FEE, t_spk)], PQREADY_BRANCH_ID)
        # The relay test of a build that has the scheme answers before the script does.
        self.relay(node, spend_a, NOT_YET if built else SCHEME, 'a spend of an OP_3 coin')
        self.block(node, txs=[spend_a], expect=REJECTED, label='holding that spend')
        cb_spend = bonsai_spend(key, (cb_step1, 0, vals_step1[0]), [(vals_step1[0] - FEE, t_spk)], PQREADY_BRANCH_ID)
        self.relay(node, cb_spend, NOT_YET if built else MUST_SHIELD, 'a transparent spend of the OP_3 coinbase coin of block %d' % STEP1)
        self.block(node, txs=[cb_spend], expect=MUST_SHIELD, label='holding that coinbase spend')

        print('== H_B = %d: valid in a block, not relayed before H_U = %d' % (H_B, H_U))
        self.mine_to(node, H_B - 1)
        bad = bonsai_spend(key, coins[1], [(share - FEE, t_spk)], PQREADY_BRANCH_ID, damage=True)
        if built:
            self.relay(node, spend_a, NOT_YET, 'the same spend')
            self.block(node, txs=[bad], expect=REJECTED, label='a spend with one changed signature bit')
            # The leading zero bit of the one-time digits, in each layer (the library's rows high-bit-*, through a block).
            for layer, name in enumerate(('bottom', 'middle', 'top')):
                high = bonsai_spend(key, coins[1], [(share - FEE, t_spk)], PQREADY_BRANCH_ID, high_bit=layer)
                self.block(node, txs=[high], expect=REJECTED, label='a spend whose %s layer signs a hash with the leading bit set' % name)
            self.block(node, txs=[spend_a, cb_spend], label='holding the spend and the coinbase spend')
            assert_equal(node.gettxout(spend_a.hash, 0)['confirmations'], 1)
            assert_equal(node.gettxout(cb_step1, 0), None)
        else:
            self.relay(node, spend_a, SCHEME, 'the same spend')
            self.block(node, txs=[spend_a], expect=REJECTED, label='holding the spend')
            self.block(node, txs=[cb_spend], expect=MUST_SHIELD, label='holding the coinbase spend')
            self.mine_to(node, H_B)
        fork_low = node.getblockhash(H_B - 1)

        print('== H_U = %d: relayed and in the template' % H_U)
        self.mine_to(node, H_U - 2)
        spend_b = bonsai_spend(key, coins[2], [(share - FEE, t_spk)], PQREADY_BRANCH_ID)
        self.relay(node, spend_b, NOT_YET if built else SCHEME, 'a spend of an OP_3 coin')
        self.mine_to(node, H_U - 1)
        if not built:
            self.relay(node, spend_b, SCHEME, 'the same spend at the first-use height')
            self.block(node, txs=[spend_b], expect=REJECTED, label='holding it')
            self.mine_to(node, STEP2 - 1)
            self.block(node, [(1, key.script)], expect=NOT_PQ, label='a coinbase paying OP_3 at step 2')
            self.block(node, [(1, self.slh_spk)], label='a coinbase paying SLH-DSA at step 2')
            cb_only = bonsai_spend(key, (cb_before, 0, vals_before[0]), [(vals_before[0] - FEE, t_spk)], PQREADY_BRANCH_ID)
            self.relay(node, cb_only, SCHEME, 'a spend of an OP_3 coinbase coin above step 2 (no coin must be shielded)')
            self.block(node, txs=[cb_only], expect=REJECTED, label='holding it')
            self.vault_shapes(node, key, coins, share, t_spk)
            self.late_node(late, key, built)
            return
        assert_equal(node.getblockchaininfo()['pqfeatures']['bonsai']['nextblock'], True)
        txid_b = self.relay(node, spend_b, label='the same spend, next block H_U')
        assert txid_b in self.template_txids(node)

        print('== a reorganisation to below H_U only: kept in the mempool, left out of the template of H_U - 1')
        node.invalidateblock(node.getblockhash(H_U - 1))
        assert_equal(node.getblockcount(), H_U - 2)
        assert txid_b in node.getrawmempool(), 'the mempool dropped a spend that is valid in a block'
        assert_equal(node.getblockchaininfo()['pqfeatures']['bonsai']['nextblock'], False)
        assert txid_b not in self.template_txids(node), 'the template of H_U - 1 holds a Bonsai spend'
        node.generate(1)
        assert_equal(node.getblockcount(), H_U - 1)
        assert_equal(len(node.getblock(node.getbestblockhash())['tx']), 1)
        assert txid_b in node.getrawmempool()
        assert txid_b in self.template_txids(node)
        print('    block %d mined without it; the template of %d holds it' % (H_U - 1, H_U))

        print('== a reorganisation to below H_B: the mempool no longer holds it')
        node.invalidateblock(fork_low)
        assert_equal(node.getblockcount(), H_B - 2)
        pool = node.getrawmempool()
        assert txid_b not in pool and spend_a.hash not in pool and cb_spend.hash not in pool, pool
        assert_equal(self.template_txids(node), [])
        self.relay(node, spend_b, NOT_YET, 'the spend again, next block H_B - 1')
        node.reconsiderblock(fork_low)
        assert_equal(node.getblockcount(), H_U - 1)
        txid_b = self.relay(node, spend_b, label='the spend after the return to the longer chain')
        node.generate(1)
        assert_equal(node.gettxout(txid_b, 0)['confirmations'], 1)
        assert_equal(node.getblockcount(), H_U)

        print('== step 2 = %d: a coinbase may pay OP_3; its coin is spent to a transparent output' % STEP2)
        self.mine_to(node, STEP2 - 1)
        self.block(node, [(1, t_spk)], expect=NOT_PQ, label='a coinbase paying P2PKH at step 2')
        self.block(node, [(1, key.script), (1, self.slh_spk)], label='a coinbase paying OP_3 and SLH-DSA at step 2')
        cb_only = bonsai_spend(key, (cb_before, 0, vals_before[0]), [(vals_before[0] - FEE, t_spk)], PQREADY_BRANCH_ID)
        self.relay(node, cb_only, label='a spend of the OP_3 coinbase coin of block %d' % (PQ_H + 2))
        node.generate(1)
        assert_equal(node.gettxout(cb_before, 0), None)

        self.vault_shapes(node, key, coins, share, t_spk)
        self.late_node(late, key, built)

    def vault_shapes(self, node, key, coins, share, t_spk):
        """From Vault a template shape with an OP_3 owner is malformed, whether or not scheme 0x03 is valid in a spend."""
        built = has_bonsai(node)
        print('== Vault at %d: a vault-shaped or intent-shaped output with an OP_3 owner' % VAULT_H)
        self.mine_to(node, VAULT_H - 2)
        first, second = self.slh_coins
        half = (first[2] - FEE) // 2
        below = slh_spend(self.slh_sk, self.slh_spk, first, [(half, vault_shaped(key, 2)), (half, intent_shaped(key))], PQREADY_BRANCH_ID)
        self.block(node, txs=[below], label='both shapes, the last block before Vault: ordinary outputs')
        assert_equal(node.getblockcount(), VAULT_H - 1)
        state = node.vault_getinfo()['statehash']
        for name, spk in (('a vault-shaped', vault_shaped(key, 3)), ('an intent-shaped', intent_shaped(key))):
            tx = slh_spend(self.slh_sk, self.slh_spk, second, [(second[2] - FEE, spk)], VAULT_BRANCH_ID)
            self.relay(node, tx, MALFORMED, '%s output with an OP_3 owner' % name)
            self.block(node, txs=[tx], expect=MALFORMED, label='creating %s output with an OP_3 owner' % name)
        mixed = slh_spend(self.slh_sk, self.slh_spk, second, [(second[2] - FEE - 1000, t_spk), (1000, vault_shaped(key, 3))], VAULT_BRANCH_ID)
        self.block(node, txs=[mixed], expect=MALFORMED, label='the vault-shaped output beside an ordinary one')
        plain = slh_spend(self.slh_sk, self.slh_spk, second, [(second[2] - FEE, key.script)], VAULT_BRANCH_ID)
        self.block(node, txs=[plain], label='an ordinary OP_3 output from the same coin')
        assert_equal(node.getblockcount(), VAULT_H)
        assert_equal(node.vault_getinfo()['statehash'], state)
        # A spend of scheme 0x03 under the Vault branch ID.
        spend = bonsai_spend(key, (plain.hash, 0, second[2] - FEE), [(second[2] - 2 * FEE, t_spk)], VAULT_BRANCH_ID)
        if built:
            self.relay(node, spend, label='a spend of an OP_3 coin under the Vault branch ID')
            old_branch = bonsai_spend(key, coins[3], [(share - FEE, t_spk)], PQREADY_BRANCH_ID)
            self.relay(node, old_branch, OLD_BRANCH, 'a spend signed for the PQREADY branch ID')
            node.generate(1)
            assert_equal(node.gettxout(spend.hash, 0)['confirmations'], 1)
        else:
            self.relay(node, spend, SCHEME, 'a spend of an OP_3 coin under the Vault branch ID')
            self.block(node, txs=[spend], expect=REJECTED, label='holding it')
        assert_equal(node.vault_getinfo()['statehash'], state)

    def late_node(self, node, key, built):
        """Step 2 (8) below the Bonsai height (12): in between a coinbase that pays OP_3 is refused as before."""
        print('== a node whose step 2 (8) is below its Bonsai height (12)')
        self.slh_sk, self.slh_spk = slh_key('pq-bonsai-rule-funding')
        self.mine_to(node, PQ_H)
        self.block(node, [(1, key.script)], label='a coinbase paying OP_3 at step 1')
        self.block(node, [(1, key.script), (1, self.slh_spk)], label='the same beside SLH-DSA, the last block before step 2')
        for _ in range(4):
            self.block(node, [(1, key.script)], expect=NOT_PQ, label='a coinbase paying OP_3')
            self.block(node, [(1, self.slh_spk)], label='a coinbase paying SLH-DSA')
        assert_equal(node.getblockcount(), 11)
        if built:
            self.block(node, [(1, key.script)], label='a coinbase paying OP_3 at the Bonsai height')
            self.block(node, [(1, key.script), (1, self.slh_spk)], label='the same beside SLH-DSA')
        else:
            self.block(node, [(1, key.script)], expect=NOT_PQ, label='a coinbase paying OP_3 at the Bonsai height')


# ---------------------------------------------------------------------------
# The YED module: no owner and no holder of scheme 3 (plan beta7, Bonsai section 5, R3 and R5; X-10, X-11)

FALCON_H = 200


class PQBonsaiYedTest(YellowbackTestFramework):
    """The standard six nodes, Vault and PQREADY at 103, the Bonsai height there too, Falcon from 200.

    - a MINT whose payload names an owner of scheme 3 is refused, bad-mint-owner-key, with the vault of an SLH-DSA
      owner of the same key hash; with the vault shape of the OP_3 owner the vault rule refuses it first,
      bad-txns-vault-malformed;
    - below the Falcon height a token may sit at any script, an OP_3 script among them, as before; from the
      Falcon height a MINT whose token output is an OP_3 script is refused, bad-yed-holder, in the mempool and
      in a block, while a Falcon holder is admitted;
    - a block whose coinbase carries a version 2 price tag naming scheme 3 (or 4) is valid and yed_gettag finds no
      tag in it; the same tag naming scheme 1 is found."""

    def node_args(self, i, extra=None):
        return super().node_args(i, list(extra or []) + ['-pqfalconheight=%d' % FALCON_H, '-pqbonsaiheight=%d' % VAULT_ACTIVATION])

    def mint_hex(self, node, owner=None, token_script=None, vault_owner=None):
        """A raw MINT. `vault_owner`: the owner the vault output is built for, where it is not the payload's."""
        r = node.yed_getinfo()['height'] - REF_LAG
        coll = node.yed_estimatecollateral(10000, 48)['requiredZat']
        payee = node.yed_getfeepayee(r)['default']['payoutAddress']
        real = ym.yed_vault_script
        if vault_owner is not None:
            ym.yed_vault_script = lambda params, owner33, ref: vault_owner(real, params, ref)
        try:
            return build_mint_tx(node, 10000, 48, r, coll, fee_addr=payee, token_script=token_script,
                                 owner_pubkey=None if owner is None else owner.hex())[0]
        finally:
            ym.yed_vault_script = real

    def refused(self, node, miner, tx_hex, reason, label):
        try:
            node.sendrawtransaction(tx_hex)
            raise AssertionError('%s: accepted by the mempool' % label)
        except JSONRPCException as e:
            assert reason in e.error['message'], '%s: %r' % (label, e.error['message'])
        best = miner.getbestblockhash()
        result, _ = mine_block_raw(miner, [tx_hex])
        assert result is not None and reason in result, '%s: a block holding it: %r' % (label, result)
        assert_equal(miner.getbestblockhash(), best)
        print('    refused   %s: %s' % (label, result))

    def run_test(self):
        user, miner = self.nodes[USER], self.nodes[POOLS[2]]
        key_hash = pq.key_hash(BONSAI, bonsai_key('owner').pk)
        owner3 = bytes([BONSAI]) + key_hash
        op3_script = bytes([0x20]) + key_hash + bytes([v.OP_3, v.OP_CHECKPQSIG])
        self.activate(POOLS, quote_usd=Decimal('4.00'))
        self.mine_round_robin(POOLS, REF_LAG + 1)
        self.sync_all()
        assert user.getblockcount() + 4 < FALCON_H, user.getblockcount()
        print('== this build %s scheme 0x03; the YED rules below are the same in both' % ('has' if has_bonsai(user) else 'does not have'))

        print('== a MINT with an owner of scheme 3')
        slh_vault = lambda real, params, ref: real(params, bytes([pq.SCHEME_SLH_DSA_SHA2_128S]) + key_hash, ref)
        self.refused(user, miner, self.mint_hex(user, owner=owner3, vault_owner=slh_vault), 'bad-mint-owner-key',
                     'the payload names scheme 3, the vault an SLH-DSA owner of the same key hash')

        def shaped(real, params, ref):
            spk = real(params, bytes([pq.SCHEME_SLH_DSA_SHA2_128S]) + key_hash, ref)
            out = spk.replace(bytes([v.OP_1, v.OP_CHECKPQSIG]), bytes([v.OP_3, v.OP_CHECKPQSIG]))
            assert out.count(bytes([v.OP_3, v.OP_CHECKPQSIG])) == 2, out.hex()
            return out
        self.refused(user, miner, self.mint_hex(user, owner=owner3, vault_owner=shaped), MALFORMED,
                     'the payload names scheme 3, the vault output has the OP_3 owner slot')

        print('== a token at an OP_3 script: below the Falcon height any script holds, as before')
        txid = user.sendrawtransaction(self.mint_hex(user, token_script=op3_script))
        self.sync_all()
        self.mine(POOLS[0])
        assert_equal(user.yed_gettxinfo(txid)['verdict'], 'ok')
        assert_equal(user.getrawtransaction(txid, 1)['vout'][1]['scriptPubKey']['hex'], op3_script.hex())

        print('== from the Falcon height %d: Falcon holders only' % FALCON_H)
        self.mine_round_robin(POOLS, FALCON_H - 1 - user.getblockcount())
        assert_equal(user.getblockcount(), FALCON_H - 1)
        self.refused(user, miner, self.mint_hex(user, token_script=op3_script), 'bad-yed-holder', 'a MINT whose token output is an OP_3 script')
        falcon_script = bytes([0x20]) + key_hash + bytes([v.OP_2, v.OP_CHECKPQSIG])
        txid = user.sendrawtransaction(self.mint_hex(user, token_script=falcon_script))
        self.sync_all()
        self.mine(POOLS[0])
        assert_equal(user.yed_gettxinfo(txid)['verdict'], 'ok')
        print('    ACCEPTED  a MINT whose token output is a Falcon script')

        print('== a price tag that names scheme 3 is no tag')
        for scheme, counted in ((BONSAI, False), (4, False), (pq.SCHEME_SLH_DSA_SHA2_128S, True)):
            cb, gbt, _ = coinbase_for(user, [(1, falcon_script)], ym.tag_push_v2(1, 4000000, 1, scheme, key_hash))
            assert b'YED!' not in bytes(cb.vin[0].scriptSig)[:-50], 'the template of the user node carries a tag of its own'
            result, block_hash = mine_block_raw(user, [], coinbase=cb, gbt=gbt)
            assert_equal(result, None)
            self.sync_all()
            height = user.getblockcount()
            for i in ENFORCING:
                assert_equal(self.nodes[i].yed_gettag(str(height))['found'], counted, 'node %d, a tag naming scheme %d' % (i, scheme))
            print('    block %d, a version 2 tag naming scheme %d: valid, %s' % (height, scheme, 'counted' if counted else 'not a tag'))
        assert_same_statehash([self.nodes[i] for i in ENFORCING], 'at the end')


def run_both():
    """The YED part first, in a directory of its own, then the height."""
    argv = list(sys.argv)
    sys.argv = [a + '-yed' if a.startswith('--tmpdir=') else a for a in argv]
    try:
        PQBonsaiYedTest().main()
    except SystemExit as e:
        if e.code:
            raise
    sys.argv = argv
    PQBonsaiRuleTest().main()


if __name__ == '__main__':
    run_both()
