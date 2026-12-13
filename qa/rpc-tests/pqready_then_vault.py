#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
PQREADY, then Vault, one after the other: PQREADY at 200 - gap, Vault at 200 (``--gap``, default 10).

PQREADY (branch ID 50515231) carries the post-quantum transparent signatures: OP_CHECKPQSIG with
both schemes, TX_PQPKH, TX_PQCHANNEL and the post-quantum addresses. Vault keeps the set opcodes,
OP_CHECKSEQUENCEVERIFY and BIP68, the vault templates and the YED module. Between the two heights
the node is in an epoch of its own.

At each boundary the test asserts the branch ID the node names for the next block and the node's
answer to:

- a TX_PQPKH spend (SLH-DSA) signed for the Canopy, the PQREADY and the Vault branch ID: only the
  ID of the next block's epoch is accepted, and a signature for the epoch just left is diagnosed
  as ``old-consensus-branch-id``;
- a TX_PQPKH spend with FN-DSA-512 (Falcon, ``-pqfalconheight``): from max(PQREADY, the Falcon
  height), with no Vault height reached (needs the framework's optional Falcon signer, a C compiler);
- TX_PQCHANNEL spends, the refund path (OP_CHECKLOCKTIMEVERIFY) and the cooperative path: from
  PQREADY;
- a spend of an output that executes OP_CHECKSETDORMANT: a bad opcode until the Vault block;
- OP_CHECKSEQUENCEVERIFY: OP_NOP3 in a block of the PQREADY epoch, enforced from the Vault block;
- a v5 (ZIP-225 version group) transaction in the PQREADY epoch: refused, as a transaction and in a
  block, with ``bad-sapling-tx-version-group-id``. That is the reason a node gives for the v4-only
  rule (R-A3) on every schedule it accepts: NU5 is never scheduled with PQREADY, so the rule that
  names ``bad-vault-tx-version-group-id`` is not reached (``doc/pqready.md``, "The v4-only rule");
- the wallet: ``getnewaddress pq``, a payment to it and ``z_sendmany`` from it, and a Sapling
  payment built in the PQREADY epoch (the Rust builder signs for the new ID).

Four of the refusals are also made as a block, built in Python and given to ``submitblock``, so
that the block rules are asserted and not only the mempool's: a TX_PQPKH spend in the last block
before PQREADY; an OP_CHECKSETDORMANT spend and a spend signed for Vault's ID in a block of the
PQREADY epoch; an OP_CHECKSEQUENCEVERIFY spend with a final nSequence in the Vault block.

Then: the vault suite's set, lock, owner-spend and TX_PQPKH sections after Vault; the chain-history
commitments (ZIP 221, V1 leaves) of the Canopy, PQREADY and Vault epochs recomputed in Python; a
``-reindex`` of the three-epoch chain.

With ``--gap=1`` the PQREADY epoch is one block. The wallet cannot build a transaction for it: it
caps a transaction's expiry below the next activation height and the mempool refuses a transaction
within three blocks of its expiry (``tx-expiring-soon``). Raw transactions with no expiry are not
affected. The test asserts that refusal; two activations must be more than three blocks apart for
wallet-built transactions.

    ZCASHD=<ycashd> python qa/rpc-tests/pqready_then_vault.py --portseed=<n> [--gap=<n>]
"""

import time
from decimal import Decimal
from io import BytesIO

from test_framework.authproxy import JSONRPCException
from test_framework.flyclient import ZcashMMRNode, append, make_root_commitment
from test_framework.mininode import CBlockHeader, ZIP225_VERSION_GROUP_ID
from test_framework.util import (
    PQREADY_BRANCH_ID, VAULT_BRANCH_ID, assert_equal, bytes_to_hex_str, connect_nodes_bi, hex_str_to_bytes,
    nuparams, start_node, stop_node,
)
from test_framework import pq
from test_framework import vault as v
from test_framework import yellowback_model as ym
from test_framework.vault_harness import ACTIVATION, COIN, FEE, OWNER, OWNER_KEY
from test_framework.yellowback_util import YCASH_CANOPY_BRANCH_ID, YCASH_UPGRADE_ARGS, mine_block_raw
from vault_pq import VaultPQTest

CANOPY = YCASH_CANOPY_BRANCH_ID
NAMES = {CANOPY: 'Canopy', PQREADY_BRANCH_ID: 'PQREADY', VAULT_BRANCH_ID: 'Vault'}
PKH = pq.pqpkh_script_of(pq.SCHEME_SLH_DSA_SHA2_128S, bytes(OWNER)[32:64])
SERVER = v.fixed_secret('pqready-channel-server')
# <32 zero bytes> OP_CHECKSETDORMANT OP_DROP OP_1: spendable with an empty scriptSig wherever 0xc1 is an opcode
DORMANT = bytes([0x20]) + bytes(32) + bytes([v.OP_CHECKSETDORMANT, 0x75, 0x51])
# OP_1 OP_CHECKSEQUENCEVERIFY: a one-block relative lock where 0xb2 is BIP112, OP_NOP3 (and a true stack) where it is not
CSV = bytes([0x51, 0xb2])
BAD_OPCODE = 'Opcode missing or not understood'
SCRIPT_FALSE = 'mandatory-script-verify-flag-failed'
# The v4-only rule as a node runs it (main.cpp ContextualCheckTransaction, the `!nu5Active` rule)
V4_ONLY = 'bad-sapling-tx-version-group-id'


def hx(branch):
    return '%08x' % branch


class PQReadyThenVaultTest(VaultPQTest):

    def add_options(self, parser):
        parser.add_option('--gap', dest='gap', default=10, type='int',
                          help='blocks between the PQREADY height and the Vault height (1, or 8 and more)')

    def node_args(self, i):
        gap = self.options.gap
        assert gap == 1 or gap >= 8, 'gap must be 1, or 8 and more'
        self.pq_h = ACTIVATION - gap
        # Falcon four blocks into the PQREADY epoch where the epoch has room, else with PQREADY.
        self.falcon_h = self.pq_h + (4 if gap >= 8 else 0)
        return list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, self.pq_h), nuparams(VAULT_BRANCH_ID, ACTIVATION),
                                           '-pqfalconheight=%d' % self.falcon_h]

    # ------------------------------------------------------------------ helpers

    def consensus(self, nextblock):
        c = self.node.getblockchaininfo()['consensus']
        print('   tip %d: chaintip %s, nextblock %s' % (self.tip(), c['chaintip'], c['nextblock']))
        assert_equal(c['nextblock'], hx(nextblock))
        return c

    def send(self, hex_, label):
        txid = self.node.sendrawtransaction(hex_)
        print('    ACCEPTED  %s' % label)
        return txid

    def refuse(self, hex_, label, expected):
        try:
            self.node.sendrawtransaction(hex_)
        except JSONRPCException as e:
            assert expected in e.error['message'], '%s: expected %r, got %r' % (label, expected, e.error['message'])
            print('    refused   %s: %s' % (label, e.error['message']))
            return
        raise AssertionError('%s: accepted' % label)

    def refuse_block(self, hex_, label, mempool_reason, reason=None):
        """A Python-built block holding only the transaction ``hex_`` (and the template's coinbase)
        on node 0's tip is refused by ``submitblock``, and the tip does not move.

        ``reason`` is the reject reason where the node names one (a contextual transaction rule,
        found when the block is accepted, before it is connected). A script failure is found when the block is connected;
        there ``submitblock`` says only ``rejected`` and the log names no script error (the checks
        run in the script-check queue), so the assertion is: the block is marked invalid, its only
        transaction beside the template's own coinbase is ``hex_``, and the same transaction given to the
        mempool is refused with the script error ``mempool_reason``."""
        self.refuse(hex_, label, mempool_reason)
        tip = self.node.getbestblockhash()
        result, bh = mine_block_raw(self.node, [hex_])
        assert_equal(self.node.getbestblockhash(), tip)
        tips = {t['hash']: t['status'] for t in self.node.getchaintips()}
        if reason is None:
            assert_equal(result, 'rejected', label)
            assert_equal(tips.get(bh), 'invalid', label)
            assert_equal(self.node.getblock(bh)['confirmations'], -1)
        else:
            assert_equal(result, reason, label)
            assert tips.get(bh) in (None, 'invalid'), '%s: %s' % (label, tips[bh])
        print('    refused   block %d holding it: %s' % (self.tip() + 1, result))

    def v5_spend(self, outpoint, branch):
        """A transparent-only v5 transaction (ZIP-225 version group) carrying ``branch``."""
        tx = v.make_tx([(outpoint[0], outpoint[1], v.SEQUENCE_FINAL)], [(COIN - FEE, self.change_spk())])
        tx.nVersion = 5
        tx.nVersionGroupId = ZIP225_VERSION_GROUP_ID
        tx.nConsensusBranchId = branch
        return v.tx_hex(tx), 'v5 transaction carrying %s (%s)' % (NAMES[branch], hx(branch))

    def pay(self, spk, n_out):
        txid = v.node_send(self.node, self.wallet_tx_hex([(COIN, spk)] * n_out))   # locks its inputs
        tx = v.tx_from_hex(self.node.getrawtransaction(txid))
        return [(txid, i) for i, o in enumerate(tx.vout) if o.scriptPubKey == spk]

    def pq_spend(self, outpoint, branch):
        tx = v.make_tx([(outpoint[0], outpoint[1], v.SEQUENCE_FINAL)], [(COIN - FEE, self.change_spk())])
        tx.vin[0].scriptSig = pq.pq_scriptsig_from_pushes(pq.pq_sign_input(tx, 0, PKH, COIN, branch, OWNER))
        return v.tx_hex(tx), 'TX_PQPKH spend (SLH-DSA) signed for %s (%s)' % (NAMES[branch], hx(branch))

    def falcon_spend(self, outpoint, branch):
        tx = v.make_tx([(outpoint[0], outpoint[1], v.SEQUENCE_FINAL)], [(COIN - FEE, self.change_spk())])
        tx.vin[0].scriptSig = pq.pq_scriptsig_from_pushes(
            pq.pq_sign_input(tx, 0, self.falcon_pkh, COIN, branch, self.falcon[1], scheme=pq.SCHEME_FN_DSA_512, pk=self.falcon[0]))
        return v.tx_hex(tx), 'TX_PQPKH spend (FN-DSA-512) signed for %s (%s)' % (NAMES[branch], hx(branch))

    def channel_refund(self, outpoint, branch):
        """The client alone after refundHeight: <client sig, key> OP_0, nLockTime = refundHeight."""
        tx = v.make_tx([(outpoint[0], outpoint[1], v.SEQUENCE_FINAL - 1)], [(COIN - FEE, self.change_spk())], lock_time=self.refund_h)
        tx.vin[0].scriptSig = pq.pq_scriptsig_from_pushes(pq.pq_sign_input(tx, 0, self.chan, COIN, branch, OWNER), extra=bytes([0x00]))
        return v.tx_hex(tx), 'TX_PQCHANNEL refund spend signed for %s (%s)' % (NAMES[branch], hx(branch))

    def channel_coop(self, outpoint, branch):
        """Client and server together: <server sig> <client sig, key> OP_1."""
        tx = v.make_tx([(outpoint[0], outpoint[1], v.SEQUENCE_FINAL)], [(COIN - FEE, self.change_spk())])
        msg = pq.pq_sighash(tx, 0, self.chan, COIN, branch)
        server_sig = v.ecdsa_sign_der(SERVER, msg) + bytes([pq.SIGHASH_ALL])
        client = pq.pq_scriptsig_from_pushes(pq.pq_sign_input(tx, 0, self.chan, COIN, branch, OWNER), extra=bytes([0x51]))
        tx.vin[0].scriptSig = v.push(server_sig) + client
        return v.tx_hex(tx), 'TX_PQCHANNEL cooperative spend signed for %s (%s)' % (NAMES[branch], hx(branch))

    def plain_spend(self, outpoint, label, sequence=v.SEQUENCE_FINAL):
        tx = v.make_tx([(outpoint[0], outpoint[1], sequence)], [(COIN - FEE, self.change_spk())])
        return v.tx_hex(tx), label

    def wait_op(self, opid):
        deadline = time.time() + 300
        while True:
            st = self.node.z_getoperationstatus([opid])[0]
            if st['status'] in ('success', 'failed'):
                break
            assert time.time() < deadline
            time.sleep(1)
        self.node.z_getoperationresult([opid])
        return st

    def sapling_payment(self, label):
        z = self.node.z_getnewaddress('sapling')
        t = [u for u in self.node.listunspent() if not u['generated'] and u['amount'] >= 1][0]['address']
        st = self.wait_op(self.node.z_sendmany(t, [{'address': z, 'amount': Decimal('0.5')}], 1, None, 'AllowFullyTransparent'))
        assert_equal(st['status'], 'success', '%s: %s' % (label, st.get('error')))
        print('    ok        %s: built and sent, txid %s' % (label, st['result']['txid']))
        return st['result']['txid']

    def check_history(self, first, last, branch):
        """ZIP 221: block h + 1 commits to the tree of the epoch's blocks first..h (V1 leaves), for h < last."""
        node = self.node
        root = None
        for h in range(first, last):
            blk = node.getblock(str(h), 2)
            header = CBlockHeader()
            header.deserialize(BytesIO(hex_str_to_bytes(node.getblock(str(h), 0))))
            sapling_txs = sum(1 for t in blk['tx'] if t.get('vShieldedSpend') or t.get('vShieldedOutput'))
            leaf = ZcashMMRNode.from_block(header, h, hex_str_to_bytes(blk['finalsaplingroot'])[::-1], sapling_txs, branch)
            root = leaf if root is None else append(root, leaf)
            assert_equal(node.getblock(str(h + 1))['blockcommitments'],
                         bytes_to_hex_str(make_root_commitment(root)[::-1]), 'block %d' % (h + 1))
        print('    ok        blocks %d..%d commit to the %s epoch tree' % (first + 1, last, NAMES[branch]))

    # ------------------------------------------------------------------ the test

    def run_test(self):
        gap, pq_h = self.options.gap, self.pq_h
        print('PQREADY at %d, Vault at %d (gap %d), Falcon at %d' % (pq_h, ACTIVATION, gap, self.falcon_h))
        bci = self.node.getblockchaininfo()
        assert_equal(bci['upgrades'][hx(PQREADY_BRANCH_ID)]['activationheight'], pq_h)
        assert_equal(bci['upgrades'][hx(VAULT_BRANCH_ID)]['activationheight'], ACTIVATION)
        self.model = v.VaultModel(activation_height=ACTIVATION)
        self.model_hashes = {}

        pq.falcon_set_build_dir(self.options.tmpdir)
        self.falcon = pq.falcon_keygen(bytes(range(48))) if pq.falcon_signer_available() else None
        if self.falcon is None:
            print('SKIP the FN-DSA-512 spends: no C compiler for the optional Falcon signer (pq.falcon_signer_available)')
        else:
            self.falcon_pkh = pq.pqpkh_script(pq.SCHEME_FN_DSA_512, pq.key_hash(pq.SCHEME_FN_DSA_512, self.falcon[0]))
        self.refund_h = pq_h - 3     # final (nLockTime below the block height) from the first probe on
        self.chan = ym.pqchannel_script(OWNER_KEY, v.pubkey_of(SERVER), self.refund_h)

        # Well below PQREADY: the wallet refuses to build a transaction within three blocks of an
        # activation height ("tx-expiring-soon"), so the funding is done early. (Regtest relays
        # non-standard outputs; on a public network these outputs are standard only from PQREADY.)
        self.mine_to(pq_h - 30)
        self.split_coins(40, Decimal('2'))
        pqs = self.pay(PKH, 8)
        self.mine()
        chans = self.pay(self.chan, 4)
        dorm = self.pay(DORMANT, 3)
        csv = self.pay(CSV, 3)
        fal = self.pay(self.falcon_pkh, 4) if self.falcon else []
        self.mine_to(pq_h - 2)

        print('A. before PQREADY (next block %d)' % (self.tip() + 1))
        self.consensus(CANOPY)
        self.refuse(*self.pq_spend(pqs[0], CANOPY), BAD_OPCODE)
        self.refuse(*self.channel_refund(chans[0], CANOPY), BAD_OPCODE)
        self.refuse(*self.channel_coop(chans[1], CANOPY), BAD_OPCODE)
        if fal:
            self.refuse(*self.falcon_spend(fal[0], CANOPY), BAD_OPCODE)
        self.refuse(*self.plain_spend(dorm[0], 'spend of an output that executes OP_CHECKSETDORMANT'), BAD_OPCODE)
        try:
            self.node.getnewaddress('pq')
            raise AssertionError('getnewaddress pq before PQREADY')
        except JSONRPCException as e:
            assert 'post-quantum addresses need the PQREADY upgrade active at the next block' in e.error['message'], e.error['message']
            print('    refused   getnewaddress pq: %s' % e.error['message'])
        assert_equal(self.node.vault_getinfo()['active'], False)
        # The last block before PQREADY cannot hold a TX_PQPKH spend.
        self.refuse_block(*self.pq_spend(pqs[0], CANOPY), BAD_OPCODE)
        self.mine()                                   # tip pq_h - 1

        print('B. the next block is the PQREADY activation block %d' % pq_h)
        self.consensus(PQREADY_BRANCH_ID)
        self.refuse(*self.pq_spend(pqs[0], CANOPY), 'old-consensus-branch-id (Expected %s, found %s)' % (hx(PQREADY_BRANCH_ID), hx(CANOPY)))
        self.refuse(*self.pq_spend(pqs[0], VAULT_BRANCH_ID), SCRIPT_FALSE)
        in_block = [self.send(*self.pq_spend(pqs[0], PQREADY_BRANCH_ID))]
        self.refuse(*self.channel_refund(chans[0], VAULT_BRANCH_ID), SCRIPT_FALSE)
        in_block.append(self.send(*self.channel_refund(chans[0], PQREADY_BRANCH_ID)))
        in_block.append(self.send(*self.channel_coop(chans[1], PQREADY_BRANCH_ID)))
        if fal:
            if self.falcon_h == pq_h:
                self.refuse(*self.falcon_spend(fal[0], VAULT_BRANCH_ID), SCRIPT_FALSE)
                in_block.append(self.send(*self.falcon_spend(fal[0], PQREADY_BRANCH_ID)))
            else:
                self.refuse(*self.falcon_spend(fal[0], PQREADY_BRANCH_ID), 'OP_CHECKPQSIG scheme unknown or not active')
        # The block rules of the PQREADY epoch, without the mempool: the set opcodes are not opcodes
        # yet, and a signature for the next epoch's ID does not verify.
        self.refuse_block(*self.plain_spend(dorm[0], 'spend of an output that executes OP_CHECKSETDORMANT'), BAD_OPCODE)
        self.refuse_block(*self.pq_spend(pqs[1], VAULT_BRANCH_ID), SCRIPT_FALSE)
        # v4 only (R-A3), the reason a node gives: the Sapling-epoch version-group rule.
        for branch in (PQREADY_BRANCH_ID, VAULT_BRANCH_ID):
            self.refuse_block(*self.v5_spend(csv[2], branch), V4_ONLY, reason=V4_ONLY)
        addr = self.node.getnewaddress('pq')
        print('    ok        getnewaddress pq: %s' % addr)
        assert_equal(self.node.vault_getinfo()['active'], False)
        wtx = None
        if gap == 1:
            # A one-block epoch is closed to the wallet (see the module docstring).
            try:
                self.node.sendtoaddress(addr, Decimal('1.5'))
                raise AssertionError('the wallet built a transaction for a one-block epoch')
            except JSONRPCException as e:
                assert 'tx-expiring-soon' in e.error['message'], e.error['message']
                print('    refused   sendtoaddress to the post-quantum address: %s' % e.error['message'])
        else:
            wtx = self.node.sendtoaddress(addr, Decimal('1.5'))
            print('    ok        sendtoaddress to the post-quantum address')
            in_block.append(wtx)
        [bh] = self.mine()                            # tip pq_h
        blk = self.node.getblock(bh)
        for txid in in_block:
            assert txid in blk['tx'], txid
        c = self.consensus(VAULT_BRANCH_ID if gap == 1 else PQREADY_BRANCH_ID)
        assert_equal(c['chaintip'], hx(PQREADY_BRANCH_ID))
        up = self.node.getblockchaininfo()['upgrades']
        assert_equal(up[hx(PQREADY_BRANCH_ID)]['status'], 'active')
        assert_equal(up[hx(VAULT_BRANCH_ID)]['status'], 'pending')
        print('    block %d (%s) holds %d post-quantum transactions' % (pq_h, bh, len(in_block)))

        if gap > 1:
            print('C. inside the PQREADY epoch (next block %d)' % (self.tip() + 1))
            self.consensus(PQREADY_BRANCH_ID)
            self.send(*self.pq_spend(pqs[1], PQREADY_BRANCH_ID))
            self.send(*self.channel_refund(chans[2], PQREADY_BRANCH_ID))
            self.refuse(*self.plain_spend(dorm[0], 'spend of an output that executes OP_CHECKSETDORMANT'), BAD_OPCODE)
            st = self.wait_op(self.node.z_sendmany(addr, [{'address': self.node.getnewaddress(), 'amount': Decimal('1')}],
                                                   1, None, 'AllowFullyTransparent'))
            assert_equal(st['status'], 'success', 'z_sendmany from the post-quantum address: %s' % st.get('error'))
            print('    ok        z_sendmany from the post-quantum address: %s' % st['result']['txid'])
            self.sapling_payment('Sapling in the PQREADY epoch')
            self.mine()
            # OP_CHECKSEQUENCEVERIFY is OP_NOP3 here: a block holding a spend whose nSequence disables
            # relative locks is valid. (The mempool discourages NOPs, so it is mined directly.)
            raw, _ = self.plain_spend(csv[0], 'CSV as NOP3')
            self.refuse(raw, 'mempool: OP_CHECKSEQUENCEVERIFY executed as OP_NOP3', 'NOPx reserved for soft-fork upgrades')
            self.mine_raw([raw], 'a block with OP_CHECKSEQUENCEVERIFY as OP_NOP3')
            assert_equal(self.node.gettxout(csv[0][0], csv[0][1]), None)
            print('    ok        block %d: OP_CHECKSEQUENCEVERIFY is OP_NOP3 in the PQREADY epoch' % self.tip())
            if fal:
                # Falcon follows PQREADY and its own height, not Vault.
                assert self.tip() + 1 < self.falcon_h < ACTIVATION
                self.refuse(*self.falcon_spend(fal[0], PQREADY_BRANCH_ID), 'OP_CHECKPQSIG scheme unknown or not active')
                self.mine_to(self.falcon_h - 1)
                ftx = self.send(*self.falcon_spend(fal[0], PQREADY_BRANCH_ID))
                [fbh] = self.mine()
                assert ftx in self.node.getblock(fbh)['tx']
                print('    ok        block %d (Falcon height, %d below Vault) holds the FN-DSA-512 spend' % (self.tip(), ACTIVATION - self.tip()))
            self.mine_to(ACTIVATION - 1)

        print('D. the next block is the Vault activation block %d' % ACTIVATION)
        assert_equal(self.tip(), ACTIVATION - 1)
        self.consensus(VAULT_BRANCH_ID)
        self.refuse(*self.pq_spend(pqs[2], PQREADY_BRANCH_ID), 'old-consensus-branch-id (Expected %s, found %s)' % (hx(VAULT_BRANCH_ID), hx(PQREADY_BRANCH_ID)))
        self.refuse(*self.pq_spend(pqs[2], CANOPY), SCRIPT_FALSE)
        in_block = [self.send(*self.pq_spend(pqs[2], VAULT_BRANCH_ID))]
        in_block.append(self.send(*self.channel_refund(chans[3], VAULT_BRANCH_ID)))
        if fal:
            self.refuse(*self.falcon_spend(fal[1], PQREADY_BRANCH_ID), 'old-consensus-branch-id')
            in_block.append(self.send(*self.falcon_spend(fal[1], VAULT_BRANCH_ID)))
        in_block.append(self.send(*self.plain_spend(dorm[0], 'spend of an output that executes OP_CHECKSETDORMANT')))
        # OP_CHECKSEQUENCEVERIFY is BIP112 from this block: nSequence must not disable the lock, and the lock must have run.
        self.refuse_block(*self.plain_spend(csv[1], 'OP_CHECKSEQUENCEVERIFY with nSequence final'), 'Locktime requirement not satisfied')
        in_block.append(self.send(*self.plain_spend(csv[1], 'OP_CHECKSEQUENCEVERIFY with a one-block relative lock', sequence=1)))
        if gap > 1:
            self.sapling_payment('Sapling at the Vault activation block')
        [bh] = self.mine()
        blk = self.node.getblock(bh)
        for txid in in_block:
            assert txid in blk['tx'], txid
        assert_equal(self.consensus(VAULT_BRANCH_ID)['chaintip'], hx(VAULT_BRANCH_ID))
        assert_equal(self.node.vault_getinfo()['active'], True)

        print('E. the vault suite after Vault')
        self.mine_to(ACTIVATION + 1)
        self.section_setup()
        self.section_owner()
        self.section_pqpkh()
        self.sync_all()

        print('F. chain-history commitments of the three epochs')
        self.check_history(1, pq_h, CANOPY)
        self.check_history(pq_h, ACTIVATION, PQREADY_BRANCH_ID)
        self.check_history(ACTIVATION, self.tip(), VAULT_BRANCH_ID)

        print('G. -reindex of the three-epoch chain')
        tip = self.tip()
        hashes = [self.node.getblockhash(h) for h in range(tip + 1)]
        utxo = self.node.gettxoutsetinfo()['hash_serialized']
        assert_equal([self.nodes[1].getblockhash(h) for h in range(tip + 1)], hashes)
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, self.node_args(0) + ['-reindex'])
        deadline = time.time() + 600
        while self.nodes[0].getblockcount() < tip:
            assert time.time() < deadline, 'stopped at %d of %d' % (self.nodes[0].getblockcount(), tip)
            time.sleep(0.5)
        assert_equal([self.nodes[0].getblockhash(h) for h in range(tip + 1)], hashes)
        assert_equal(self.nodes[0].gettxoutsetinfo()['hash_serialized'], utxo)
        connect_nodes_bi(self.nodes, 0, 1)
        print('   reindexed to the same tip %d %s' % (tip, hashes[-1]))
        print('pqready_then_vault OK (gap %d)' % gap)


if __name__ == '__main__':
    PQReadyThenVaultTest().main()
