#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
A price-tagged coinbase across step 2 of the PQREADY coinbase rule (doc/pqready.md, "The coinbase rule").

The Yellowback price tag is in the coinbase scriptSig, so step 2, a rule on coinbase outputs, does not read
it: a tag of either version is valid on both sides of the height, and a tag makes no output eligible.

The standard six nodes, Vault (and so PQREADY and step 1) at 103, step 2 at 210 (-pqcoinbaseonlyheight):

  POOLS[0]  a P2PKH payout address (tag v1); the wallet's default mining address until step 2
  POOLS[1]  -yellowbackpayoutaddress and -mineraddress, one FN-DSA-512 address (tag v2)
  POOLS[2]  -mineraddress, an SLH-DSA address, and no -yellowbackpayoutaddress: the tag's payout is the
            -mineraddress default (tag v2)

- below 210 each pool's block carries its tag (v1, v2, v2); the two post-quantum pools' coinbases pay their
  post-quantum address, POOLS[0]'s a P2PKH script;
- blocks 209, 210 and 211: a v1-tagged legacy coinbase is the last one valid at 209; at 210 and 211 the v2
  tags are unchanged (yed_gettag: version 2, the scheme, the address) and every coinbase output pays a
  post-quantum script;
- at 212 POOLS[0], with its wallet's P2PKH mining address, builds no template (pq-coinbase-miner-address);
  restarted with a post-quantum -mineraddress and its P2PKH payout address kept, it mines: a v1 tag in a
  coinbase that pays a post-quantum script is valid above step 2;
- a block built by hand above step 2 whose coinbase carries the v2 tag and pays a P2PKH script is refused,
  bad-cb-pq-only-output-not-pq;
- the fee payees listed after step 2 are the three payout addresses, both kinds; the Python model replays
  the chain and agrees with every yed_gettag and the state hash.

    ZCASHD=<ycashd> python qa/rpc-tests/pqready_coinbase_tag.py --portseed=<n> --tmpdir=<dir>
"""

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CTxOut
from test_framework.util import assert_equal
from test_framework.yellowback_util import POOLS, REF_LAG, USER, mine_block_raw, template_coinbase
from test_framework import pq
from test_framework import yellowback_model as ym

from yellowback_tag_v2 import YellowbackTagV2Test

STEP2 = 210
NOT_PQ = 'bad-cb-pq-only-output-not-pq'


class PQReadyCoinbaseTagTest(YellowbackTagV2Test):

    def __init__(self):
        super().__init__()
        self.miner_address = {}        # pool index -> its -mineraddress
        self.payout_default = set()    # pools that name no -yellowbackpayoutaddress (the -mineraddress default)

    def node_args(self, i, extra=None):
        args = super().node_args(i, extra) + ['-pqcoinbaseonlyheight=%d' % STEP2]
        if i in self.payout_default:
            args = [a for a in args if not a.startswith('-yellowbackpayoutaddress=')]
        if i in self.miner_address:
            args += ['-mineraddress=%s' % self.miner_address[i], '-minetolocalwallet=0']
        return args

    def coinbase(self, node, height):
        return node.getblock(node.getblockhash(height), 2)['tx'][0]

    def all_pq(self, cb):
        return all(o['valueZat'] == 0 or pq.parse_pqpkh(bytes.fromhex(o['scriptPubKey']['hex'])) for o in cb['vout'])

    def mine_checked(self, i, version, scheme, address, pq_outputs):
        self.mine(i, blocks_only=True)
        user = self.nodes[USER]
        h = user.getblockcount()
        self.check_tag(user, h, version, scheme, address)
        cb = self.coinbase(user, h)
        assert_equal(self.all_pq(cb), pq_outputs)
        print('    ACCEPTED  block %d by node %d: tag v%d (%s), %s coinbase' % (h, i, version, scheme, 'post-quantum' if pq_outputs else 'legacy'))
        return h

    def run_test(self):
        nodes = self.nodes
        user = nodes[USER]
        v1_pool, fn_pool, slh_pool = POOLS
        p2pkh_addr = self.pool_addresses[0]

        print('two pools take post-quantum addresses: payout and -mineraddress (FN-DSA-512), -mineraddress alone (SLH-DSA)')
        fn_addr = nodes[fn_pool].getnewaddress('pq')
        slh_addr = nodes[slh_pool].getnewaddress('pqslh')
        assert fn_addr.startswith('rqf') and slh_addr.startswith('rqs'), (fn_addr, slh_addr)
        self.pq_payout = {fn_pool: fn_addr}
        self.miner_address = {fn_pool: fn_addr, slh_pool: slh_addr}
        self.payout_default = {slh_pool}
        for i in (fn_pool, slh_pool):
            self.restart(i)
        assert_equal(nodes[slh_pool].getblocktemplate()['pqcoinbase']['step2height'], STEP2)
        self.activate(quote_usd=50)
        assert_equal(nodes[fn_pool].yed_getinfo()['miner']['payoutAddress'], fn_addr)
        assert_equal(nodes[slh_pool].yed_getinfo()['miner']['payoutAddress'], slh_addr)      # the -mineraddress default
        self.mine_round_robin(POOLS, REF_LAG + 1)
        assert user.getblockcount() < STEP2 - 5, user.getblockcount()

        print('below step 2: each pool\'s tag and coinbase')
        expect = {v1_pool: (1, 'p2pkh', p2pkh_addr, False), fn_pool: (2, 'fn-dsa-512', fn_addr, True),
                  slh_pool: (2, 'slh-dsa-sha2-128s', slh_addr, True)}
        for i in POOLS:
            self.mine_checked(i, *expect[i])

        print('across step 2 (%d)' % STEP2)
        while user.getblockcount() < STEP2 - 2:
            self.mine(fn_pool if user.getblockcount() % 2 else slh_pool, blocks_only=True)
        assert_equal(self.mine_checked(v1_pool, *expect[v1_pool]), STEP2 - 1)          # the last legacy coinbase
        assert_equal(nodes[fn_pool].getblocktemplate()['pqcoinbase']['step'], 2)
        assert_equal(self.mine_checked(fn_pool, *expect[fn_pool]), STEP2)
        assert_equal(self.mine_checked(slh_pool, *expect[slh_pool]), STEP2 + 1)

        print('above step 2: a pool with the wallet\'s P2PKH mining address builds no template')
        try:
            nodes[v1_pool].generate(1)
            raise AssertionError('a legacy coinbase was built above step 2')
        except JSONRPCException as e:
            assert 'pq-coinbase-miner-address' in e.error['message'], e.error['message']
            print('    refused   generate on node %d: %s' % (v1_pool, e.error['message'][:140]))
        # the same pool with a post-quantum -mineraddress, its P2PKH payout address kept: a v1 tag above step 2
        self.miner_address[v1_pool] = fn_addr
        self.restart(v1_pool)
        self.mine_checked(v1_pool, 1, 'p2pkh', p2pkh_addr, True)

        print('above step 2: a v2-tagged coinbase paying a P2PKH script, built by hand')
        cb, gbt = template_coinbase(nodes[fn_pool])
        assert bytes(cb.vin[0].scriptSig).find(b'\x31YED!\x02') > 0, bytes(cb.vin[0].scriptSig).hex()
        legacy_spk = bytes.fromhex(user.validateaddress(p2pkh_addr)['scriptPubKey'])
        cb.vout = [CTxOut(sum(o.nValue for o in cb.vout), legacy_spk)]
        cb.rehash()
        best = nodes[fn_pool].getbestblockhash()
        result, _ = mine_block_raw(nodes[fn_pool], [], coinbase=cb, gbt=gbt)
        assert_equal(result, NOT_PQ)
        assert_equal(nodes[fn_pool].getbestblockhash(), best)
        print('    refused   block %d: %s' % (gbt['height'], result))

        print('the fee payees after step 2: both kinds; the model agrees')
        self.mine_round_robin([fn_pool, slh_pool, v1_pool], REF_LAG + 1)
        payee = user.yed_getfeepayee(user.getblockcount())
        assert_equal(set(payee['eligible']), {p2pkh_addr, fn_addr, slh_addr})
        ym.assert_model_matches(user)
        self.checkpoint('tags across step 2')


if __name__ == '__main__':
    PQReadyCoinbaseTagTest().main()
