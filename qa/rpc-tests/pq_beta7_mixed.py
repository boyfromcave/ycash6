#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
All beta7 forms at once on one chain (beta7 TR-6 steps 1 to 3; docs/plans/beta7/sections/test-and-release.md).

PQREADY, Falcon (and so multisig) and Bonsai at 110, first use H_U = 120, Vault at 125. Node 0 (-par=1) and node 1
(-par=4) are not connected: each block goes to the other by submitblock; the other lines through
pq_shared_cross_line.OtherLines (ycash-dd with YCASH_DD_YCASHD; koganyd with KOGANY_BIN when it reports all three
features, its own template then mining some blocks).

The three forms: a shared group (Falcon), a 2-of-3 Falcon multisig, a Bonsai spend.

  2. below PQREADY each form is REFUSED by both nodes with the same text, as a transaction and in a hand-made block;
     between PQREADY and H_U it is refused for relay by both and accepted in a block by both
  3. a reorganisation from above PQREADY to below it on both nodes: the mempools agree (none of the forms); across
     H_U: the mempools keep the forms, a block made at H_U - 1 holds none of them, the block at H_U holds them all
  1. --seeds (5) times --blocks (500): each block is made by a random node from a random mix of the forms; after each
     block the tip, vault_getinfo.statehash and getblockchaininfo.transparentPools are equal on every line

    ZCASHD=<ycashd> python qa/rpc-tests/pq_beta7_mixed.py --tmpdir=<dir> [--seeds=5] [--blocks=500]
"""

import random

from test_framework import pq
from test_framework import pqshared
from test_framework import vault as v
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import PQREADY_BRANCH_ID, VAULT_BRANCH_ID, assert_equal, nuparams, signing_branch_id, start_node
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, wif_to_secret
from pq_bonsai_rule import bonsai_key, bonsai_spend, has_bonsai
from pq_multisig_policy import Policy
from pq_shared_cross_line import OtherLines

PQ_H, H_U, VAULT_H = 110, 120, 125
FEE = 60000
VALUE = 8000000
FORMS = ('shared', 'multisig', 'bonsai')


class Forms(object):
    """The keys of the three forms, their coins, and a spend of each that pays one coin of a random form."""

    def __init__(self, tmpdir):
        pq.falcon_set_build_dir(tmpdir)
        assert pq.falcon_signer_available(), 'the Falcon signer does not build: this test needs a C compiler'
        self.fpk, self.fsk = pq.falcon_keygen(bytes(range(7, 55)))
        keys = []
        for i in range(3):
            pk, sk = pq.falcon_keygen(bytes([0x70 + i]) * 48)
            keys.append((pk, sk, pq.key_hash(pq.SCHEME_FN_DSA_512, pk)))
        self.policy = Policy(2, keys)
        self.bonsai = bonsai_key('beta7-mixed')
        self.spk = {'shared': pq.pqpkh_script_of(pq.SCHEME_FN_DSA_512, self.fpk), 'multisig': self.policy.spk,
                    'bonsai': self.bonsai.script}
        self.coins = {f: [] for f in FORMS}

    def spend(self, form, branch, to=None, take=None):
        """A spend of `form` (a shared group of 2 or 3 coins for 'shared'); its outputs are added to the pool when
        `to` is a form. `take`: the coins, else taken from the pool."""
        if form == 'shared':
            n = 2 if take is None else len(take)
            coins = take or [self.coins['shared'].pop() for _ in range(n)]
        else:
            coins = take or [self.coins[form].pop()]
        total = sum(c[2] for c in coins)
        out = self.spk[to] if to else self.out
        # a shared group of two pays two coins: the count of coins stays the same
        outs = [(total - FEE, out)] if len(coins) == 1 else [((total - FEE) // 2, out), (total - FEE - (total - FEE) // 2, out)]
        tx = v.make_tx([(c[0], c[1], v.SEQUENCE_FINAL) for c in coins], outs)
        if form == 'shared':
            pqshared.sign_group(tx, [(c[2], self.spk['shared']) for c in coins], self.spk['shared'], pq.SCHEME_FN_DSA_512,
                                self.fpk, self.fsk, branch)
        elif form == 'multisig':
            tx.vin[0].scriptSig = self.policy.script_sig(tx, 0, coins[0][2], branch)
        else:
            tx = bonsai_spend(self.bonsai, coins[0], outs, branch)
        tx.rehash()
        if to:
            self.coins[to] += [(tx.hash, i, o[0]) for i, o in enumerate(outs)]
        return tx

    def available(self, form):
        return len(self.coins[form]) >= (2 if form == 'shared' else 1)


class Beta7MixedTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def add_options(self, parser):
        parser.add_option('--seeds', dest='seeds', default=5, type='int')
        parser.add_option('--blocks', dest='blocks', default=500, type='int')

    def node_args(self, i):
        return list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), nuparams(VAULT_BRANCH_ID, VAULT_H),
                                           '-pqfalconheight=%d' % PQ_H, '-pqbonsaiheight=%d' % PQ_H,
                                           '-pqfeaturesuseheight=%d' % H_U, '-par=%d' % (1 + 3 * i)]

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i)) for i in range(2)]
        self.is_network_split = True

    # -- the same state everywhere

    def state(self, n):
        return (n.getbestblockhash(), n.vault_getinfo()['statehash'], n.getblockchaininfo()['transparentPools'])

    def compare(self):
        n0, n1 = self.nodes
        assert_equal(self.state(n0), self.state(n1))
        self.lines.same_state(n0)
        if self.lines.dd is not None:
            assert_equal(self.lines.dd.vault_getinfo()['statehash'], n0.vault_getinfo()['statehash'])
        self.compared += 1

    def give(self, raw, to, label):
        assert_equal(self.nodes[to].submitblock(raw), None)
        self.lines.block(raw, None, label)

    def mine(self, miner, txs=(), label='block'):
        node = self.nodes[miner]
        ids = [node.sendrawtransaction(v.tx_hex(t)) for t in txs]
        bh = node.generate(1)[0]
        got = node.getblock(bh)['tx']
        assert set(ids) <= set(got), 'the miner left out %r' % (set(ids) - set(got))
        self.give(node.getblock(bh, 0), 1 - miner, label)
        self.compare()

    def hand_block(self, txs, label, expect=None):
        """A block of node 0's template with `txs`, given to both nodes and every line: the same answer."""
        outer = self

        class Feed(object):
            def getblocktemplate(self):
                return outer.nodes[0].getblocktemplate()

            def submitblock(self, raw):
                a = [n.submitblock(raw) for n in outer.nodes]
                script = a[0] is not None and a[0].startswith('mandatory-script-verify-flag-failed')
                assert_equal(a[0], expect)
                assert_equal(a[1], 'rejected' if script else expect)
                outer.lines.block(raw, a[0], label)
                return a[0]
        mine_block_raw(Feed(), [v.tx_hex(t) for t in txs])
        print('    %-9s block %d: %s%s' % ('ACCEPTED' if expect is None else 'refused', self.nodes[0].getblockcount() + (expect is not None),
                                         label, '' if expect is None else ': ' + expect))
        if expect is None:
            self.compare()

    def relay_both(self, tx, label):
        """Both nodes' mempool answers, which must be equal; None for an accept."""
        said = []
        for n in self.nodes:
            try:
                n.sendrawtransaction(v.tx_hex(tx))
                said.append(None)
            except JSONRPCException as e:
                said.append(e.error['message'])
        assert_equal(said[0], said[1])
        print('    mempool   %s: %s' % (label, said[0] or 'ACCEPTED by both'))
        return said[0]

    # -- funding

    def fund(self, count):
        n = self.nodes[0]
        txs = []
        for form in FORMS:
            cb = n.getblock(n.getblockhash(self.next_coinbase), 2)['tx'][0]
            self.next_coinbase += 1
            out = cb['vout'][0]
            amount = int(out['valueZat'])
            assert amount > VALUE * count + FEE, amount
            tx = v.make_tx([(cb['txid'], 0, 0xffffffff)], [(VALUE, self.f.spk[form])] * count +
                           [(amount - VALUE * count - FEE, bytes.fromhex(out['scriptPubKey']['hex']))])
            v.sign_p2pkh_input(tx, 0, wif_to_secret(n.dumpprivkey(out['scriptPubKey']['addresses'][0])), amount, signing_branch_id(n))
            tx.rehash()
            txs.append(tx)
            self.f.coins[form] += [(tx.hash, i, VALUE) for i in range(count)]
        self.mine(0, txs, 'funding')

    def run_test(self):
        assert has_bonsai(self.nodes[0]), 'this build has no Bonsai (pq::BonsaiBuilt)'
        self.compared = 0
        self.lines = OtherLines(self, 'bonsai', 2, self.node_args(0))
        if self.lines.kog:
            have = [all(x in f.rpc.getblockchaininfo().get('pqfeatures', {}) for x in ('sharedsignatures', 'multisig', 'bonsai'))
                    for f in self.mixed.followers]
            self.lines.kog = all(have)
        self.f = Forms(self.options.tmpdir)
        self.f.out = v.node_spk(self.nodes[0])
        self.next_coinbase = 1
        for _ in range(105):
            self.mine(0)
        self.fund(30)

        print('2. below PQREADY (%d): every form refused, the same text on both nodes' % PQ_H)
        while self.nodes[0].getblockcount() < PQ_H - 2:
            self.mine(0)
        early = {form: self.f.spend(form, PQREADY_BRANCH_ID) for form in FORMS}
        for form, tx in early.items():
            assert self.relay_both(tx, 'a %s spend, next block %d' % (form, PQ_H - 1)) is not None
            self.hand_block([tx], 'a %s spend below PQREADY' % form, expect=self.below_text(form))
        self.mine(0)

        print('   between PQREADY and H_U = %d: refused for relay, accepted in a block' % H_U)
        for form, tx in early.items():
            assert self.relay_both(tx, 'a %s spend, next block %d' % (form, self.nodes[0].getblockcount() + 1)) is not None
        self.hand_block(list(early.values()), 'the three forms')

        print('3. a reorganisation from above PQREADY to below it')
        branch = signing_branch_id(self.nodes[0])
        held = [self.f.spend(form, branch) for form in FORMS]
        while self.nodes[0].getblockcount() < H_U - 1:
            self.mine(0)
        for tx in held:
            assert_equal(self.relay_both(tx, 'a spend for block %d' % H_U), None)
        low = self.nodes[0].getblockhash(PQ_H - 1)
        for n in self.nodes:
            n.invalidateblock(low)
        pools = [sorted(n.getrawmempool()) for n in self.nodes]
        assert_equal(pools[0], pools[1])
        assert not set(t.hash for t in held) & set(pools[0]), 'a form stayed in the mempool below PQREADY'
        print('    at %d both mempools agree and hold none of the forms' % self.nodes[0].getblockcount())
        for n in self.nodes:
            n.reconsiderblock(low)
        self.compare()
        print('   across H_U: kept in the mempool, left out of the block at H_U - 1')
        for tx in held:
            self.relay_both(tx, 'again, for block %d' % H_U)
        last = self.nodes[0].getblockhash(H_U - 1)
        for n in self.nodes:
            n.invalidateblock(last)
        ids = set(t.hash for t in held)
        for n in self.nodes:
            assert ids <= set(n.getrawmempool()), 'a reorganisation to below H_U dropped a form'
        bh = self.nodes[0].generate(1)[0]
        assert_equal(self.nodes[0].getblock(bh)['tx'][1:], [])
        self.give(self.nodes[0].getblock(bh, 0), 1, 'block %d after the reorganisation' % (H_U - 1))
        assert_equal(self.nodes[0].getblockcount(), H_U - 1)
        bh = self.nodes[0].generate(1)[0]
        assert_equal(set(self.nodes[0].getblock(bh)['tx'][1:]), ids)
        self.give(self.nodes[0].getblock(bh, 0), 1, 'block %d' % H_U)
        self.compare()
        print('    block %d holds none of the three forms; block %d holds all three' % (H_U - 1, H_U))

        print('1. %d seeds of %d blocks of random forms' % (self.options.seeds, self.options.blocks))
        for seed in range(1, self.options.seeds + 1):
            rnd = random.Random(seed)
            used = {f: 0 for f in FORMS}
            start = self.compared
            for b in range(self.options.blocks):
                branch = signing_branch_id(self.nodes[0])
                txs = []
                for _ in range(rnd.randint(0, 3)):
                    forms = [f for f in FORMS if self.f.available(f)]
                    if not forms:
                        break
                    form = rnd.choice(forms)
                    txs.append(self.f.spend(form, branch, to=rnd.choice(FORMS)))
                    used[form] += 1
                self.mine(rnd.randint(0, 1), txs, 'seed %d block %d' % (seed, b))
            print('    seed %d: %d blocks compared, spends %r, tip %d' % (seed, self.compared - start, used, self.nodes[0].getblockcount()))
            assert self.compared - start >= self.options.blocks

    def below_text(self, form):
        """The block answer below PQREADY: 0xc2 and 0xc3 are no opcodes there."""
        return 'mandatory-script-verify-flag-failed (Opcode missing or not understood)'


if __name__ == '__main__':
    Beta7MixedTest().main()
