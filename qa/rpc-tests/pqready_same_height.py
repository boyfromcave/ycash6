#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
PQREADY and Vault at the same height: a chain that knows only a Vault height stays valid.

PQREADY (branch ID 50515231) is the upgrade slot directly before Vault that carries the post-quantum
transparent signatures. Where the two share a height the epoch is Vault's from the first block
(``CurrentEpoch`` takes the highest active slot), so the PQREADY branch ID is in force at no height.
That is the schedule of every chain mined before the split, the fast testnet's among them.

1. A chain is mined with ``-nuparams=6d5b7a31:200`` alone: a set, three vaults with an SLH-DSA
   owner, an owner spend, a TX_PQPKH payment and its spend. On this binary that argument implies
   PQREADY at 200 (regtest only); with ``PQREADY_BASE_YCASHD=<a ycashd from before the split>`` the
   chain is mined by that binary instead (the release check: an old chain under the new binary).
2. Both nodes restart with PQREADY and Vault both named, at 200, and ``-reindex``: the same block
   hashes, UTXO set hash, vault and set state; the ID in force is Vault's.
3. New post-quantum and vault transactions signed for the Vault ID are accepted.
4. A post-quantum spend signed for the PQREADY ID is refused, and one signed for Canopy is
   diagnosed as a signature for the previous epoch (the walk passes over the slot that shares
   Vault's height).
5. Schedules the node refuses at start-up.

    ZCASHD=<ycashd> python qa/rpc-tests/pqready_same_height.py --portseed=<n>
"""

import os
import time

from test_framework.authproxy import JSONRPCException
from test_framework.util import (
    PQREADY_BRANCH_ID, VAULT_BRANCH_ID, assert_equal, assert_start_raises_init_error, connect_nodes_bi,
    nuparams, start_node, start_nodes, stop_node,
)
from test_framework import pq
from test_framework import vault as v
from test_framework.vault_harness import ACTIVATION, COIN, FEE, OWNER
from test_framework.yellowback_util import YCASH_CANOPY_BRANCH_ID, YCASH_UPGRADE_ARGS
from vault_pq import VaultPQTest

BASE = os.environ.get('PQREADY_BASE_YCASHD')
PQ, VAULT, CANOPY = '%08x' % PQREADY_BRANCH_ID, '%08x' % VAULT_BRANCH_ID, '%08x' % YCASH_CANOPY_BRANCH_ID
YCASH_NU5_BRANCH_ID = 0xF919A198
YUGEN_BRANCH_ID = 0x59474E30


class PQReadySameHeightTest(VaultPQTest):

    explicit = False

    def node_args(self, i):
        args = list(YCASH_UPGRADE_ARGS) + [nuparams(VAULT_BRANCH_ID, ACTIVATION)]
        if self.explicit:
            args.append(nuparams(PQREADY_BRANCH_ID, ACTIVATION))
        return args

    def setup_network(self, split=False):
        binary = [BASE, BASE] if BASE else None
        self.nodes = start_nodes(2, self.options.tmpdir, extra_args=[self.node_args(i) for i in range(2)], binary=binary)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def refused(self, hex_, expected, label):
        try:
            self.node.sendrawtransaction(hex_)
        except JSONRPCException as e:
            assert expected in e.error['message'], '%s: %s' % (label, e.error['message'])
            print('    ok   %s: %s' % (label, e.error['message']))
            return
        raise AssertionError('%s: accepted' % label)

    def run_test(self):
        print('1. the chain, with a Vault height alone (%d)%s' % (ACTIVATION, ', mined by %s' % BASE if BASE else ''))
        upgrades = self.node.getblockchaininfo()['upgrades']
        if BASE:
            assert PQ not in upgrades, 'PQREADY_BASE_YCASHD must be a binary from before the split'
        else:
            # Regtest: the Vault height implies PQREADY at the same height.
            assert_equal(upgrades[PQ]['activationheight'], ACTIVATION)
            assert_equal(upgrades[PQ]['name'], 'PQReady')
        self.start_vault(coins=30)
        assert_equal(self.node.getblockchaininfo()['consensus'], {'chaintip': VAULT, 'nextblock': VAULT})
        assert_equal(self.node.getblockheader(self.node.getblockhash(ACTIVATION - 1))['height'], ACTIVATION - 1)
        self.section_setup()
        self.section_owner()
        self.section_pqpkh()
        self.sync_all()
        tip = self.tip()
        hashes = [self.node.getblockhash(h) for h in range(tip + 1)]
        vaults = self.node.vault_list({})
        sets = self.node.set_list()
        utxo = self.node.gettxoutsetinfo()['hash_serialized']
        assert len(vaults) >= 2 and len(sets) == 1
        print('   tip %d %s, %d vault(s), %d set(s)' % (tip, hashes[-1], len(vaults), len(sets)))

        print('2. both nodes restarted with PQREADY and Vault both at %d, -reindex' % ACTIVATION)
        for i in (1, 0):
            stop_node(self.nodes[i], i)
        self.explicit = True
        for i in (0, 1):
            self.nodes[i] = start_node(i, self.options.tmpdir, self.node_args(i) + ['-reindex'])
        deadline = time.time() + 600
        for i in (0, 1):
            while self.nodes[i].getblockcount() < tip:
                assert time.time() < deadline, 'node %d stopped at %d of %d' % (i, self.nodes[i].getblockcount(), tip)
                time.sleep(0.5)
            assert_equal([self.nodes[i].getblockhash(h) for h in range(tip + 1)], hashes)
        connect_nodes_bi(self.nodes, 0, 1)
        bci = self.node.getblockchaininfo()
        for b in (PQ, VAULT):
            assert_equal(bci['upgrades'][b]['status'], 'active')
            assert_equal(bci['upgrades'][b]['activationheight'], ACTIVATION)
        assert_equal(bci['consensus'], {'chaintip': VAULT, 'nextblock': VAULT})
        assert_equal(self.node.vault_list({}), vaults)
        assert_equal(self.node.set_list(), sets)
        assert_equal(self.node.gettxoutsetinfo()['hash_serialized'], utxo)
        assert_equal(self.node.vault_getinfo()['branchid'], VAULT)
        print('   reindexed to the same tip, the same UTXO set hash, the same vault and set state')

        print('3. new transactions signed for the Vault branch ID')
        self.section_pqpkh()        # pays a TX_PQPKH and spends it, signed under VAULT_BRANCH_ID
        self.section_app()          # an APP spend of V2 into an intent
        vp = self.vparams(self.sid, owner_height=self.tip() + 400)
        self.lock(vp, COIN, 'lock a new vault')
        self.mine()

        print('4. post-quantum spends signed for the PQREADY and the Canopy branch IDs are refused')
        pk = bytes(OWNER)[32:64]
        pkh = pq.pqpkh_script_of(pq.SCHEME_SLH_DSA_SHA2_128S, pk)
        txid = self.accept(self.wallet_tx_hex([(COIN, pkh)]), 'pay a TX_PQPKH output')
        self.mine()
        n = [i for i, o in enumerate(v.tx_from_hex(self.node.getrawtransaction(txid)).vout) if o.scriptPubKey == pkh][0]

        def spend(branch):
            tx = v.make_tx([(txid, n, v.SEQUENCE_FINAL)], [(COIN - FEE, self.change_spk())])
            tx.vin[0].scriptSig = pq.pq_scriptsig_from_pushes(pq.pq_sign_input(tx, 0, pkh, COIN, branch, OWNER))
            return v.tx_hex(tx)
        # The PQREADY ID names no epoch here, so it is not "the previous epoch": a plain script failure.
        self.refused(spend(PQREADY_BRANCH_ID), 'mandatory-script-verify-flag-failed', 'signed for PQREADY (%s)' % PQ)
        self.refused(spend(YCASH_CANOPY_BRANCH_ID), 'old-consensus-branch-id (Expected %s, found %s)' % (VAULT, CANOPY),
                     'signed for Canopy (%s)' % CANOPY)
        self.accept(spend(VAULT_BRANCH_ID), 'signed for Vault (%s)' % VAULT)
        self.mine()
        self.sync_all()
        assert_equal(self.nodes[0].getbestblockhash(), self.nodes[1].getbestblockhash())

        print('5. schedules refused at start-up')
        stop_node(self.nodes[1], 1)
        ycash = list(YCASH_UPGRADE_ARGS)
        for args, msg in [
                # PQREADY above Vault: Vault requires it at or below its own height.
                (ycash + [nuparams(PQREADY_BRANCH_ID, ACTIVATION + 1), nuparams(VAULT_BRANCH_ID, ACTIVATION)],
                 'The Vault upgrade requires PQREADY active at or below its height'),
                # PQREADY with NU5 (Ycash's ID): refused as Vault with NU5 is.
                (ycash + [nuparams(YCASH_NU5_BRANCH_ID, ACTIVATION - 10), nuparams(PQREADY_BRANCH_ID, ACTIVATION)],
                 'NU5..NU6.2 cannot be scheduled together with the PQREADY upgrade'),
                # PQREADY below Sapling (the harness passes Sapling at 1).
                (ycash + [nuparams(PQREADY_BRANCH_ID, 0)],
                 'The PQREADY upgrade requires Sapling active at or below its height'),
                # Yugen still requires Vault: PQREADY alone is not enough.
                (ycash + [nuparams(PQREADY_BRANCH_ID, ACTIVATION), nuparams(YUGEN_BRANCH_ID, ACTIVATION + 40)],
                 'The Yugen upgrade requires Vault active at or below its height')]:
            assert_start_raises_init_error(1, self.options.tmpdir, args, msg)
            print('    ok   refused: %s' % msg)
        self.nodes[1] = start_node(1, self.options.tmpdir, self.node_args(1))
        connect_nodes_bi(self.nodes, 0, 1)
        self.sync_all()
        print('pqready_same_height OK (tip %d)' % self.tip())


if __name__ == '__main__':
    PQReadySameHeightTest().main()
