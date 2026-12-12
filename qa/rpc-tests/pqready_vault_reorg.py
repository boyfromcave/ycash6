#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Reorgs across the PQREADY and Vault boundaries of a two-epoch chain, and a vault-shaped output
made in the PQREADY epoch (review S-4, items 1 and 2).

PQREADY at 200 - gap, Vault at 200 (``--gap``, default 10, at least 8), Falcon with PQREADY.
Two nodes; every ``invalidateblock`` / ``reconsiderblock`` is given to both.

A. The Canopy / PQREADY boundary. A TX_PQPKH spend mined in the PQREADY activation block
   re-enters the mempool when that block is disconnected (the next block is still PQREADY's) and
   is evicted one block lower (the next block is Canopy's); the old chain comes back whole.
B. A vault-shaped output (the V template's bytes) created in the PQREADY epoch. There it is a
   plain script, as before Vault on any chain: no template rule, no set state. Its OWNER branch
   (OP_CHECKLOCKTIMEVERIFY, OP_CHECKPQSIG) and its APP branch (OP_CHECKLOCKTIMEVERIFY alone, no
   signature) spend; UNLOCK and OWNER-RELEASED hit a bad opcode (0xc0, 0xc1). An intent-shaped
   output (the I template's bytes) is spent in a block through its RELEASE branch
   (``<delay> OP_CHECKSEQUENCEVERIFY``, OP_NOP3 below Vault) with no signature and a final
   nSequence, as before Vault on any chain; its CANCEL branch hits a bad opcode.
C. The PQREADY / Vault boundary, mempool only, both directions: a spend signed for Vault is
   evicted when the tip drops so that the next block is PQREADY's; a spend of the same coin signed
   for PQREADY is evicted when the tip rises again.
D. The same boundary with mined spends: a chain A through the Vault block, a longer chain B that
   forks below it and mines the same coin's spend in its PQREADY epoch, and the way back to A.
   Tip, UTXO set hash and vault state hash of A are what they were. No transaction of B comes
   back: the way back passes the fork point below the Vault block, where B's Vault-epoch spend
   is evicted by branch ID although it is valid on A; it is accepted when sent again.
E. Vault state: a set and three vaults, then the tip dropped below the Vault block (the vault
   database is wiped, every Vault-epoch transaction leaves the mempool) and raised again.
F. After Vault the outputs of B that were not spent (the intent-shaped one too) are refused in
   every branch (``bad-txns-vault-preactivation``, the S-0 activation floor), in the mempool and
   in a block.
G. ``-reindex``: the same tip, UTXO set hash and vault state hash.

    ZCASHD=<ycashd> python qa/rpc-tests/pqready_vault_reorg.py --portseed=<n> [--gap=<n>]
"""

import time
from decimal import Decimal

from test_framework.util import (
    PQREADY_BRANCH_ID, VAULT_BRANCH_ID, assert_equal, connect_nodes_bi, nuparams, start_node, stop_node, sync_blocks,
    sync_mempools,
)
from test_framework import pq
from test_framework import vault as v
from test_framework.vault_harness import ACTIVATION, COIN, FEE, OWNER, OWNER_KEY
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw
from pqready_then_vault import BAD_OPCODE, CANOPY, NAMES, PKH, SCRIPT_FALSE, PQReadyThenVaultTest, hx

PREACTIVATION = 'bad-txns-vault-preactivation'


class PQReadyVaultReorgTest(PQReadyThenVaultTest):

    def add_options(self, parser):
        parser.add_option('--gap', dest='gap', default=10, type='int',
                          help='blocks between the PQREADY height and the Vault height (8 and more)')

    def node_args(self, i):
        gap = self.options.gap
        assert gap >= 8, 'gap must be 8 and more'
        self.pq_h = ACTIVATION - gap
        self.falcon_h = self.pq_h
        return list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, self.pq_h), nuparams(VAULT_BRANCH_ID, ACTIVATION),
                                           '-pqfalconheight=%d' % self.falcon_h]

    # ------------------------------------------------------------------ helpers

    def invalidate(self, bh):
        # No transaction may be in flight between the nodes when the tips move across an epoch boundary:
        # a spend signed for the epoch node 0 is still in, arriving at a node 1 that has already stepped
        # back, fails its script there (not "old-consensus-branch-id": the ID is a later epoch's), scores
        # DoS 100, and node 1 drops the connection (a local peer is disconnected, not banned). The race is
        # a property of both node lines; ycash-dd, which relays a transaction at once, met it about one
        # run in three without the wait.
        sync_mempools(self.nodes)
        for n in self.nodes:
            n.invalidateblock(bh)
        assert_equal(self.nodes[0].getbestblockhash(), self.nodes[1].getbestblockhash())
        self.sync_model()                      # also: a block template builds on the new tip

    def reconsider(self, bh):
        sync_mempools(self.nodes)              # as invalidate(): nothing in flight across the boundary
        for n in self.nodes:
            n.reconsiderblock(bh)
        sync_blocks(self.nodes)
        self.sync_model()

    def assert_template_is(self, txids):
        """The template for the next block holds exactly ``txids``. getblocktemplate keeps a template
        for five seconds on an unchanged tip, so a template asked for after a send is polled."""
        deadline = time.time() + 20
        while True:
            t = self.node.getblocktemplate()
            assert_equal(t['height'], self.tip() + 1)
            got = set(x['hash'] for x in t['transactions'])
            if got == txids or time.time() > deadline:
                break
            time.sleep(1)
        assert_equal(got, txids)

    def state(self):
        info = self.node.vault_getinfo()
        return (self.node.getbestblockhash(), self.node.gettxoutsetinfo()['hash_serialized'], info['active'], info['statehash'])

    def txid(self, hex_):
        return v.tx_txid(v.tx_from_hex(hex_))

    def vault_spend(self, outpoint, selector, branch, label):
        """One input, the vault-shaped output, by the branch ``selector`` names."""
        oh = self.vp.owner_height
        if selector in (v.SEL_OWNER, v.SEL_OWNER_RELEASED):
            tx = v.build_owner_spend_tx(outpoint, self.vspk, COIN, OWNER, self.change_spk(), selector,
                                        lock_time=oh if selector == v.SEL_OWNER else 0, branch_id=branch)
        elif selector == v.SEL_APP:
            tx = v.make_tx([(outpoint[0], outpoint[1], v.SEQUENCE_FINAL - 1)], [(COIN - FEE, self.change_spk())], lock_time=self.vp.app_height)
            tx.vin[0].scriptSig = v.vault_app_scriptsig()
        else:
            tx = v.make_tx([(outpoint[0], outpoint[1], v.SEQUENCE_FINAL)], [(COIN - FEE, self.change_spk())])
            tx.vin[0].scriptSig = v.vault_unlock_scriptsig([bytes(v.SET_SIG_SIZE)])
        return v.tx_hex(tx), 'vault-shaped output, %s' % label

    def intent_spend(self, outpoint, selector, sequence, label):
        """One input, the intent-shaped output, by RELEASE or CANCEL."""
        tx = v.make_tx([(outpoint[0], outpoint[1], sequence)], [(COIN - FEE, self.change_spk())])
        tx.vin[0].scriptSig = (v.intent_release_scriptsig() if selector == v.SEL_RELEASE
                               else v.intent_cancel_scriptsig([bytes(v.SET_SIG_SIZE)] * 2))
        return v.tx_hex(tx), 'intent-shaped output, %s' % label

    def block_refused(self, hex_, label):
        tip = self.node.getbestblockhash()
        result, _ = mine_block_raw(self.node, [hex_])
        assert result not in (None, 'duplicate'), '%s: the block was accepted' % label
        assert_equal(self.node.getbestblockhash(), tip)
        print('    refused   block: %s: %s' % (label, result))

    # ------------------------------------------------------------------ the test

    def run_test(self):
        pq_h = self.pq_h
        print('PQREADY at %d, Vault at %d, Falcon at %d' % (pq_h, ACTIVATION, self.falcon_h))
        self.model = v.VaultModel(activation_height=ACTIVATION)
        self.model_hashes = {}
        pq.falcon_set_build_dir(self.options.tmpdir)
        self.falcon = pq.falcon_keygen(bytes(range(48))) if pq.falcon_signer_available() else None
        if self.falcon is None:
            print('SKIP the FN-DSA-512 spends: no C compiler for the optional Falcon signer (pq.falcon_signer_available)')

        self.mine_to(pq_h - 30)
        self.split_coins(40, Decimal('2'))
        pqs = self.pay(PKH, 6)
        self.mine()
        fal = []
        if self.falcon:
            self.falcon_pkh = pq.pqpkh_script(pq.SCHEME_FN_DSA_512, pq.key_hash(pq.SCHEME_FN_DSA_512, self.falcon[0]))
            fal = self.pay(self.falcon_pkh, 2)
        self.mine_to(pq_h - 1)

        print('A. the Canopy / PQREADY boundary')
        self.consensus(PQREADY_BRANCH_ID)
        canopy_tip = self.node.getbestblockhash()
        pa = self.send(*self.pq_spend(pqs[0], PQREADY_BRANCH_ID))
        [b_pq] = self.mine()
        assert pa in self.node.getblock(b_pq)['tx']
        before = self.state()
        self.invalidate(b_pq)
        assert_equal(self.tip(), pq_h - 1)
        assert_equal(self.mempool(), {pa})          # the next block is the PQREADY block again: it stays
        self.assert_template_is({pa})
        self.invalidate(canopy_tip)
        assert_equal(self.tip(), pq_h - 2)
        self.consensus(CANOPY)
        assert_equal(self.mempool(), set())         # the next block is Canopy's: evicted
        self.assert_template_is(set())
        self.refuse(*self.pq_spend(pqs[0], PQREADY_BRANCH_ID), BAD_OPCODE)
        self.reconsider(canopy_tip)
        assert_equal(self.state(), before)
        assert_equal(self.mempool(), set())
        assert_equal(self.node.getrawtransaction(pa, 1)['confirmations'], 1)
        print('    ok        the spend mined at %d re-enters at tip %d, is evicted at tip %d, and is mined again' % (pq_h, pq_h - 1, pq_h - 2))

        print('B. a vault-shaped output created in the PQREADY epoch')
        sid = bytes(range(32))                      # names no set
        self.vp = v.VaultParams(b'TEST', sid, sid, 5, pq_h + 3, pq_h + 3, OWNER_KEY)
        self.vspk = v.vault_script(self.vp)
        vs = self.pay(self.vspk, 7)
        self.ip = v.intent_for(self.vp, self.change_spk())
        ins = self.pay(v.intent_script(self.ip), 2)
        self.mine()
        made_at = self.tip()
        assert pq_h <= made_at < ACTIVATION
        self.mine_to(pq_h + 3)                      # nLockTime = ownerHeight is final from the next block
        self.consensus(PQREADY_BRANCH_ID)
        assert_equal(self.node.vault_getinfo()['active'], False)
        assert_equal(self.node.vault_decodescript(self.vspk.hex())['owner'], OWNER_KEY.hex())
        self.refuse(*self.vault_spend(vs[0], v.SEL_UNLOCK, None, 'UNLOCK (OP_CHECKSETSIG)'), BAD_OPCODE)
        self.refuse(*self.vault_spend(vs[0], v.SEL_OWNER_RELEASED, PQREADY_BRANCH_ID, 'OWNER-RELEASED (OP_CHECKSETDORMANT)'), BAD_OPCODE)
        self.refuse(*self.vault_spend(vs[0], v.SEL_OWNER, VAULT_BRANCH_ID, 'OWNER signed for Vault'), SCRIPT_FALSE)
        self.block_refused(self.vault_spend(vs[0], v.SEL_UNLOCK, None, '')[0], 'vault-shaped output, UNLOCK')
        owner = self.send(*self.vault_spend(vs[0], v.SEL_OWNER, PQREADY_BRANCH_ID, 'OWNER signed for PQREADY: a plain CLTV + OP_CHECKPQSIG script'))
        app = self.send(*self.vault_spend(vs[1], v.SEL_APP, None, 'APP: OP_CHECKLOCKTIMEVERIFY alone, no signature'))
        [bh] = self.mine()
        blk = self.node.getblock(bh)
        assert owner in blk['tx'] and app in blk['tx']
        assert_equal(self.node.gettxout(vs[0][0], vs[0][1]), None)
        assert_equal(self.node.gettxout(vs[1][0], vs[1][1]), None)
        print('    ok        block %d holds the OWNER and the APP spend; outputs made at %d' % (self.tip(), made_at))
        # The intent template below Vault: RELEASE is `<delay> OP_NOP3`, so a block may hold a spend with
        # no signature and no relative lock (relay policy refuses it: a discouraged NOP), as before the split.
        raw, label = self.intent_spend(ins[0], v.SEL_RELEASE, v.SEQUENCE_FINAL, 'RELEASE with nSequence final, no signature')
        self.refuse(raw, label + ' (mempool)', 'NOPx reserved for soft-fork upgrades')
        self.refuse(*self.intent_spend(ins[0], v.SEL_CANCEL, v.SEQUENCE_FINAL, 'CANCEL (OP_CHECKSETSIG)'), BAD_OPCODE)
        self.mine_raw([raw], label)
        assert_equal(self.node.gettxout(ins[0][0], ins[0][1]), None)
        print('    ok        block %d holds the intent-shaped output\'s RELEASE spend' % self.tip())

        print('C. the PQREADY / Vault boundary, mempool only')
        self.mine_to(ACTIVATION - 1)
        self.consensus(VAULT_BRANCH_ID)
        tip199 = self.node.getbestblockhash()

        def at_vault():
            txids = {self.send(*self.pq_spend(pqs[1], VAULT_BRANCH_ID))}
            if fal:
                txids.add(self.send(*self.falcon_spend(fal[0], VAULT_BRANCH_ID)))
            return txids

        def at_pqready():
            txids = {self.send(*self.pq_spend(pqs[1], PQREADY_BRANCH_ID))}
            if fal:
                txids.add(self.send(*self.falcon_spend(fal[0], PQREADY_BRANCH_ID)))
            return txids

        for_vault = at_vault()
        assert_equal(self.mempool(), for_vault)
        self.invalidate(tip199)
        self.consensus(PQREADY_BRANCH_ID)
        assert_equal(self.mempool(), set())         # down: signed for Vault, the next block is PQREADY's
        self.assert_template_is(set())
        assert_equal(self.node.vault_getinfo()['active'], False)
        self.refuse(*self.pq_spend(pqs[1], VAULT_BRANCH_ID), SCRIPT_FALSE)
        for_pqready = at_pqready()
        assert not for_pqready & for_vault
        self.assert_template_is(for_pqready)
        self.reconsider(tip199)
        assert_equal(self.node.getbestblockhash(), tip199)
        self.consensus(VAULT_BRANCH_ID)
        assert_equal(self.mempool(), set())         # up: signed for PQREADY, the next block is Vault's
        self.assert_template_is(set())
        self.refuse(*self.pq_spend(pqs[1], PQREADY_BRANCH_ID),
                    'old-consensus-branch-id (Expected %s, found %s)' % (hx(VAULT_BRANCH_ID), hx(PQREADY_BRANCH_ID)))
        print('    ok        evicted by branch ID in both directions')

        print('D. the same boundary with mined spends: chain A, a longer chain B, and back')
        for_vault = at_vault()
        [a200] = self.mine()
        assert for_vault <= set(self.node.getblock(a200)['tx'])
        va2 = self.send(*self.pq_spend(pqs[2], VAULT_BRANCH_ID))
        [a201] = self.mine()
        state_a = self.state()
        assert_equal(state_a[2], True)
        self.invalidate(a200)
        assert_equal(self.tip(), ACTIVATION - 1)
        assert_equal(self.mempool(), for_vault | {va2})     # the next block is the Vault block: they stay
        self.assert_template_is(for_vault | {va2})
        self.invalidate(tip199)
        assert_equal(self.tip(), ACTIVATION - 2)
        assert_equal(self.mempool(), set())
        for_pqready = at_pqready()                  # the coins chain A spends in its Vault block
        # Node 1 fetches chain B only once it has more work than A's tip: until then node 0's best
        # known block is on the chain node 1 holds as invalid. So B is mined past it before the sync.
        [b199] = self.node.generate(1)
        assert for_pqready <= set(self.node.getblock(b199)['tx'])
        self.node.generate(3)
        sync_blocks(self.nodes)
        self.sync_model()
        assert_equal(self.node.vault_getinfo()['active'], True)
        vb = self.send(*self.pq_spend(pqs[3], VAULT_BRANCH_ID))
        [b203] = self.mine()
        assert vb in self.node.getblock(b203)['tx']
        assert_equal(self.tip(), ACTIVATION + 3)
        print('    chain B: %d %s' % (self.tip(), b203))
        for n in self.nodes:
            n.invalidateblock(b199)
        self.reconsider(tip199)
        assert_equal(self.node.getbestblockhash(), a201)
        assert_equal(self.state(), state_a)
        # The way back passes the fork point, where the next block is PQREADY's: there every transaction
        # of B's Vault epoch is evicted by branch ID, so B's Vault-epoch spend does not come back although
        # it is valid on A. B's PQREADY-epoch spends conflict with A's block 200. The spend is sent again.
        assert_equal(self.mempool(), set())
        self.assert_template_is(set())
        for txid in for_vault | {va2}:
            assert self.node.getrawtransaction(txid, 1)['confirmations'] >= 1
        vb = self.send(*self.pq_spend(pqs[3], VAULT_BRANCH_ID))
        [a202] = self.node.generate(1)             # as above: A is mined past B's tip before the sync
        assert vb in self.node.getblock(a202)['tx']
        self.node.generate(2)
        sync_blocks(self.nodes)
        self.sync_model()
        print('    ok        chain A is back: tip, UTXO set hash and vault state hash as before')

        print('E. vault state across the Vault block')
        self.section_setup()
        self.mine(3)
        assert self.tip() > ACTIVATION + 6          # chain A is the longer one, also for -reindex
        state_t = self.state()
        owner_id = OWNER_KEY.hex()
        assert_equal(len(self.node.vault_list({'owner': owner_id})), 3)
        self.invalidate(a200)
        wiped = self.node.vault_getinfo()
        back = self.mempool()
        print('    tip %d: vault_getinfo active %s, statehash %s; %d transactions back in the mempool'
              % (self.tip(), wiped['active'], wiped['statehash'], len(back)))
        assert_equal(self.node.vault_list({'owner': owner_id}), [])
        assert wiped['statehash'] != state_t[3]
        self.invalidate(tip199)
        assert_equal(self.node.vault_getinfo()['active'], False)
        assert_equal(self.mempool(), set())
        self.assert_template_is(set())
        self.reconsider(tip199)
        assert_equal(self.state(), state_t)
        assert_equal(len(self.node.vault_list({'owner': owner_id})), 3)
        print('    ok        the vault database is rebuilt to the same state hash')

        print('F. after Vault: the vault-shaped outputs made in the PQREADY epoch')
        assert_equal(self.node.gettxout(vs[2][0], vs[2][1])['confirmations'], self.tip() - made_at + 1)
        probes = [(v.SEL_OWNER, VAULT_BRANCH_ID, 'OWNER signed for Vault'), (v.SEL_APP, None, 'APP'),
                  (v.SEL_OWNER_RELEASED, VAULT_BRANCH_ID, 'OWNER-RELEASED'), (v.SEL_UNLOCK, None, 'UNLOCK')]
        for sel, branch, label in probes:
            self.refuse(*self.vault_spend(vs[2], sel, branch, label + ' after Vault'), PREACTIVATION)
        self.block_refused(self.vault_spend(vs[2], v.SEL_OWNER, VAULT_BRANCH_ID, '')[0], 'vault-shaped output, OWNER after Vault')
        self.block_refused(self.vault_spend(vs[3], v.SEL_APP, None, '')[0], 'vault-shaped output, APP after Vault')
        raw, label = self.intent_spend(ins[1], v.SEL_RELEASE, self.ip.delay, 'RELEASE after Vault')
        self.refuse(raw, label, PREACTIVATION)
        self.block_refused(raw, label)
        assert self.node.gettxout(vs[2][0], vs[2][1]) is not None
        assert self.node.gettxout(ins[1][0], ins[1][1]) is not None
        self.mine()

        print('G. -reindex')
        tip = self.tip()
        hashes = [self.node.getblockhash(h) for h in range(tip + 1)]
        final = self.state()
        self.sync_all()
        assert_equal([self.nodes[1].getblockhash(h) for h in range(tip + 1)], hashes)
        stop_node(self.nodes[0], 0)
        self.nodes[0] = start_node(0, self.options.tmpdir, self.node_args(0) + ['-reindex'])
        deadline = time.time() + 600
        while self.nodes[0].getblockcount() < tip or self.nodes[0].getbestblockhash() != hashes[-1]:
            assert time.time() < deadline, 'stopped at %d of %d' % (self.nodes[0].getblockcount(), tip)
            time.sleep(0.5)
        assert_equal([self.nodes[0].getblockhash(h) for h in range(tip + 1)], hashes)
        assert_equal(self.state(), final)
        connect_nodes_bi(self.nodes, 0, 1)
        print('   reindexed to the same tip %d %s' % (tip, hashes[-1]))
        print('pqready_vault_reorg OK (gap %d)' % self.options.gap)


if __name__ == '__main__':
    PQReadyVaultReorgTest().main()
