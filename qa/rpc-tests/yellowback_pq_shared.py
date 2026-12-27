#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Vault and YED spends with shared post-quantum signatures (beta7, docs/plans/beta7/sections/shared-signatures.md SS-5).

From the first-use height (on regtest, PQREADY, which the vault activation implies) the wallet's YED builders and
vault_lock sign the coins of one post-quantum address in a transaction with one signature: the lowest input of the
address carries it, the others are empty (§2.2, §2.8). Every node starts with -pqfalconheight=0, so YED holders are
Falcon keys (TOK-PQ), as on mainnet. A node with -pqsharesigs=0 signs one by one, as before.

  - getblockchaininfo.pqfeatures.sharedsignatures: usable at the next block;
  - a YED transfer of ten Falcon tokens of one address, its fee paid by a plain YEC coin of the same address: one
    signature for the eleven inputs; the module accepts it and the token balances are right; the fee is at least the
    ZIP-317 conventional fee of the signed transaction (the estimate covers the final size). Before it, a plain
    z_sendmany from that address never takes the YED coins (SS-4: a YED coin is never pulled into a plain send);
  - the same transfer with the fee coin at another post-quantum address: two signatures, accepted, balances right;
  - the same transfer on a node with -pqsharesigs=0: a signature on every input, a higher fee;
  - rejected: the shared transfer with one token output's value changed, in a block (the shared message covers every
    output, so its one signature fails for the whole group);
  - an in-term claim whose fees are paid by post-quantum coins of one address: they share one signature beside the
    vault's template input (the APP selector) and the YED input; the claim confirms (CLAIMING);
  - the Python model agrees over the whole chain, equal state hashes.

Nodes: 0 user, 1 stock (the fork binary without Yellowback), 2-4 pools, 5 the holder and claimant (no other coins),
restarted with -pqsharesigs=0 for the one-by-one case.
"""

from decimal import Decimal
from io import BytesIO

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CTransaction
from test_framework.pq_address import decode_pq_address, encode_pq_address
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    bytes_to_hex_str,
    connect_nodes_bi,
    hex_str_to_bytes,
    start_node,
    stop_node,
    sync_blocks,
    wait_and_assert_operationid_status,
    z_sendmany_opid,
)
from test_framework.yellowback_util import (
    COIN,
    POOLS,
    REF_LAG,
    TOKEN_VALUE,
    YellowbackTestFramework,
    assert_best_hash,
    assert_same_statehash,
    conventional_fee,
    mine_block_raw,
    set_quote,
    usd_to_micro,
)
from test_framework.yellowback_attest import ArmedModeMixin

PRICE = Decimal('4.00')
DROP = Decimal('1.60')          # a 300 % class-A vault at $4.00 is at 120 % at $1.60: under theta 125 %
HOLDER = 5
TOKENS = 10                     # tokens of 100 cents each at one Falcon address


def zat(x):
    return int((Decimal(str(x)) * COIN).to_integral_value())


def is_falcon_pqpkh(spk_hex):
    """TX_PQPKH with scheme 2: 20 <keyHash:32> OP_2 OP_CHECKPQSIG, 35 bytes (quantum spec §2.1)."""
    return len(spk_hex) == 70 and spk_hex.startswith('20') and spk_hex.endswith('52c2')


class YellowbackPQSharedTest(ArmedModeMixin, YellowbackTestFramework):

    def node_args(self, i, extra=None):
        extra = list(extra or []) + ['-pqfalconheight=0']
        if i == HOLDER and getattr(self, 'holder_one_by_one', False):
            extra.append('-pqsharesigs=0')
        return super().node_args(i, extra)

    # --- helpers ---------------------------------------------------------------------------------------------------

    def restart_holder(self, one_by_one):
        self.holder_one_by_one = one_by_one
        stop_node(self.nodes[HOLDER], HOLDER)
        self.nodes[HOLDER] = start_node(HOLDER, self.options.tmpdir, self.node_args(HOLDER) + self.clock_args())
        for j in range(self.num_nodes):
            if j != HOLDER:
                connect_nodes_bi(self.nodes, HOLDER, j)
        sync_blocks(self.nodes)
        return self.nodes[HOLDER]

    def price(self, usd):
        for i in POOLS:
            set_quote(self.nodes[i], usd)

    def settle(self, usd, n=34):
        self.price(usd)
        self.mine_round_robin(POOLS, n)
        assert_equal(self.nodes[0].yed_getprice()['pClaim'], usd_to_micro(usd))

    @staticmethod
    def plain(yed_address):
        """The plain YEC address of the key behind a Yellowback (yr…) address: the same scriptPubKey (quantum spec §3.5)."""
        network, _coin, scheme, keyhash = decode_pq_address(yed_address)
        return encode_pq_address(scheme, keyhash, network, 'yec')

    def decoded(self, node, txid):
        return node.decoderawtransaction(node.gettransaction(txid)['hex'])

    def prevout(self, node, vin):
        """The output `vin` spends, from `node`'s wallet or else the user's (a vault the user minted)."""
        for n in (node, self.nodes[0]):
            try:
                return n.decoderawtransaction(n.gettransaction(vin['txid'])['hex'])['vout'][vin['vout']]
            except JSONRPCException:
                continue
        raise AssertionError('no wallet knows %s' % vin['txid'])

    def fee_of(self, node, tx):
        return sum(zat(self.prevout(node, v)['value']) for v in tx['vin']) - sum(zat(o['value']) for o in tx['vout'])

    @staticmethod
    def p2pkh_coins(node):
        return [u for u in node.listunspent(0) if len(u['address']) == 35 and zat(u['amount']) != TOKEN_VALUE]

    def sweep(self, node):
        """Send every P2PKH coin of `node` (the YEC change of its YED sends) away, the fee from the amount, so the coin
        selection of the next case (smallest first) chooses among the coins the case gives it."""
        coins = self.p2pkh_coins(node)
        if coins:
            total = sum(Decimal(str(u['amount'])) for u in coins)
            node.sendtoaddress(self.nodes[0].getnewaddress(), total, '', '', True)
            self.sync_all()
            self.mine(POOLS[0])
        assert_equal(self.p2pkh_coins(node), [])

    def give_tokens(self, address, n=TOKENS):
        """`n` tokens of 100 cents from the user to one address, each in its own transfer."""
        user = self.nodes[0]
        for k in range(n):
            user.yed_send(address, 100)
            self.sync_all()
            self.mine(POOLS[k % len(POOLS)])

    def give_yec(self, address, amounts):
        for a in amounts:
            self.nodes[0].sendtoaddress(address, a)
        self.sync_all()
        self.mine(POOLS[1])

    def tokens_at(self, node, address):
        return sorted((c['txid'], c['vout']) for c in node.yed_listunspent() if c['address'] == address)

    def send_all(self, holder):
        """yed_sendmany of every token the holder has (TOKENS x 100 cents) to TOKENS addresses of the user: the outputs
        carry as much YEC as the token inputs, so a plain YEC coin of the holder pays the fee."""
        user = self.nodes[0]
        assert_equal(holder.yed_getbalance()['confirmedCents'], 100 * TOKENS)
        return holder.yed_sendmany({user.yed_getnewaddress(): 100 for _ in range(TOKENS)})

    def transfer(self, holder, shared, fee_scripts):
        """send_all; checks the signatures and the fee (one fee coin, at `fee_scripts`), mines it and checks the
        balances. Returns the decoded transaction, its fee and its hex."""
        user = self.nodes[0]
        before = user.yed_getbalance()['confirmedCents']
        sent = self.send_all(holder)
        tx = self.decoded(holder, sent['txid'])
        assert_equal(len(tx['vin']), TOKENS + len(fee_scripts))
        fee_spks = [self.prevout(holder, v)['scriptPubKey']['hex'] for v in tx['vin'][TOKENS:]]
        assert_equal(fee_spks, [holder.validateaddress(a)['scriptPubKey'] for a in fee_scripts])
        scripts = [self.prevout(holder, v)['scriptPubKey']['hex'] for v in tx['vin']]
        groups = {}
        for i, spk in enumerate(scripts):
            groups.setdefault(spk, []).append(i)
        empty = [v['scriptSig']['hex'] == '' for v in tx['vin']]
        if shared:
            # each address's lowest input carries the one signature, every other input of it is empty
            for spk, ins in groups.items():
                assert len(ins) == 1 or is_falcon_pqpkh(spk), spk
                assert_equal([empty[i] for i in ins], [False] + [True] * (len(ins) - 1))
            assert_equal(empty.count(False), len(groups))
        else:
            assert_equal(empty.count(False), len(tx['vin']))
        fee = self.fee_of(holder, tx)
        assert fee >= conventional_fee(tx), (fee, conventional_fee(tx))      # the estimate covers the final size
        self.sync_all()
        assert sent['txid'] in self.nodes[POOLS[2]].getrawmempool()          # relayed: standard, fee enough
        hexed = holder.gettransaction(sent['txid'])['hex']
        self.mine(POOLS[2])
        info = self.nodes[3].yed_gettxinfo(sent['txid'])
        assert_equal(info['type'], 'transfer')
        assert_equal(holder.yed_getbalance()['confirmedCents'], 0)
        assert_equal(user.yed_getbalance()['confirmedCents'], before + 100 * TOKENS)
        return tx, fee, hexed

    # --- the test --------------------------------------------------------------------------------------------------

    def run_test(self):
        nodes = self.nodes
        user = nodes[0]
        holder = nodes[HOLDER]

        print('activate at $%s; shared signatures are usable at the next block' % PRICE)
        self.activate(POOLS, quote_usd=PRICE)
        self.mine_round_robin(POOLS, REF_LAG + 1)
        entry = holder.getblockchaininfo()['pqfeatures']['sharedsignatures']
        assert_equal(entry['nextblock'], True)
        for _ in range(2):
            self.mint(user, 10000, 48)                                       # the YED the cases move
        self.sync_all()
        self.mine(POOLS[1])
        self.sweep(holder)
        assert_equal(holder.listunspent(0), [])

        print('ten Falcon tokens and two plain YEC coins at one address of the holder')
        A = holder.yed_getnewaddress()
        assert_equal(holder.yed_validateaddress(A)['pqscheme'], 2)
        plain_a = self.plain(A)
        va = holder.validateaddress(plain_a)              # the same key: the holder's own plain YEC address
        assert_equal((va['isvalid'], va['ismine'], va['pqscheme']), (True, True, 2))
        self.give_tokens(A)
        self.give_yec(plain_a, [Decimal('0.5'), Decimal('0.5')])
        tokens = self.tokens_at(holder, A)
        assert_equal(len(tokens), TOKENS)

        print('SS-4: a plain z_sendmany from the address never takes its YED coins')
        txid = wait_and_assert_operationid_status(holder, z_sendmany_opid(holder, plain_a, [(user.getnewaddress(), Decimal('0.1'))]))
        tx = self.decoded(holder, txid)
        assert not set((v['txid'], v['vout']) for v in tx['vin']) & set(tokens), tx['vin']
        self.sync_all()
        self.mine(POOLS[0])
        assert_equal(self.tokens_at(holder, A), tokens)
        assert_equal(holder.yed_getbalance()['confirmedCents'], 100 * TOKENS)
        # The address now holds two plain YEC coins: the 0.5 the send left alone and the send's change, the smaller one,
        # which pays the next fee (the wallet selects smallest first). Each later case gives the coin its fee needs.
        assert_equal(len(holder.listunspent(1, 9999999, [plain_a])), 2)

        print('a YED transfer of ten tokens, the fee coin at the same address: one signature')
        tx, fee_shared, _ = self.transfer(holder, True, [plain_a])
        assert_equal(len([v for v in tx['vin'] if v['scriptSig']['hex'] != '']), 1)

        print('rejected in a block: the shared transfer with one token output\'s value changed')
        # A fresh shared spend (ten tokens of A, a fee coin of A); its modified copy is offered in a block first.
        self.sweep(holder)
        self.give_tokens(A)
        self.give_yec(plain_a, [Decimal('0.2')])
        sent = self.send_all(holder)
        good = holder.gettransaction(sent['txid'])['hex']
        assert_equal(len([v for v in self.decoded(holder, sent['txid'])['vin'] if v['scriptSig']['hex'] != '']), 1)

        def mutated(pick):
            bad = CTransaction()
            bad.deserialize(BytesIO(hex_str_to_bytes(good)))
            vout = pick(bad)
            bad.vout[vout].nValue -= 1
            return bytes_to_hex_str(bad.serialize())
        tip = nodes[POOLS[0]].getbestblockhash()
        # a token output one zatoshi lower; and the YEC change one zatoshi lower, which no Yellowback rule reads, so
        # only the one shared signature can refuse it
        for what, pick in (('a token output', lambda t: [i for i, o in enumerate(t.vout) if o.nValue == TOKEN_VALUE][0]),
                           ('the YEC change', lambda t: [i for i, o in enumerate(t.vout) if o.nValue > TOKEN_VALUE][0])):
            result, _ = mine_block_raw(nodes[POOLS[0]], [mutated(pick)])
            print('  %s changed: block %s' % (what, result))
            assert result is not None and result != 'duplicate', result
            assert_equal(nodes[POOLS[0]].getbestblockhash(), tip)
        self.sync_all()
        self.mine(POOLS[1])                                                  # the signed original confirms
        assert_equal(self.nodes[3].yed_gettxinfo(sent['txid'])['type'], 'transfer')
        assert_equal(holder.yed_getbalance()['confirmedCents'], 0)

        print('the fee coin at another post-quantum address: two signatures')
        self.sweep(holder)
        self.give_tokens(A)
        other = holder.getnewaddress('', 'pq')
        self.give_yec(other, [Decimal('0.2')])
        tx, fee_two, _ = self.transfer(holder, True, [other])
        assert_equal(len([v for v in tx['vin'] if v['scriptSig']['hex'] != '']), 2)

        print('the same transfer with -pqsharesigs=0: a signature on every input, a higher fee')
        self.sweep(holder)
        holder = self.restart_holder(True)
        self.give_tokens(A)
        self.give_yec(plain_a, [Decimal('1')])           # the 0.5 of A (smaller) pays: eleven full inputs cost more
        tx, fee_each, _ = self.transfer(holder, False, [plain_a])
        assert_equal(len([v for v in tx['vin'] if v['scriptSig']['hex'] != '']), TOKENS + 1)
        assert_greater_than(fee_each, fee_shared)
        self.sweep(holder)
        holder = self.restart_holder(False)

        print('an in-term claim whose fees two or more PQ coins of one address pay: one signature beside the template input')
        self.sweep(holder)
        claimed_vault = self.mint(user, 10000, 48)['txid']              # minted now: still in term after the price drop
        self.sync_all()
        self.mine(POOLS[1])
        C = holder.getnewaddress('', 'pq')
        # the carrier takes the smallest coin (smallest first); the claim then needs more than the carrier's change
        # and one of the others, so at least two coins of C pay its fees
        self.give_yec(C, [Decimal('0.02'), Decimal('0.1'), Decimal('0.1'), Decimal('0.1')])
        c_coins = set((u['txid'], u['vout']) for u in holder.listunspent(1, 9999999, [C]))
        assert_equal(len(c_coins), 4)
        user.yed_send(holder.yed_getnewaddress(), 10000)
        self.sync_all()
        self.mine(POOLS[2])
        self.settle(DROP)
        x = claimed_vault
        vx = user.yed_getvault(x)
        assert_equal(vx['claimable'], True)
        assert_greater_than(vx['lockHeight'], user.getblockcount())        # in term
        claimed = self.claim(holder, x)
        assert_equal(claimed['burnedCents'], 10000)
        tx = self.decoded(holder, claimed['txid'])
        assert_equal(tx['vin'][0]['scriptSig']['hex'], '54')               # OP_4: the V's APP selector
        at_c = [i for i, v in enumerate(tx['vin']) if (v['txid'], v['vout']) in c_coins]
        assert len(at_c) >= 2, (at_c, tx['vin'])
        assert_equal([tx['vin'][i]['scriptSig']['hex'] == '' for i in at_c], [False] + [True] * (len(at_c) - 1))
        others = [i for i in range(len(tx['vin'])) if i not in at_c]
        assert_equal([tx['vin'][i]['scriptSig']['hex'] == '' for i in others], [False] * len(others))
        fee = self.fee_of(holder, tx)
        assert fee >= conventional_fee(tx), (fee, conventional_fee(tx))
        self.sync_all()
        self.mine(POOLS[0])
        for i in (0, 2, 3, 4):
            assert_equal(nodes[i].yed_getvault(x)['status'], 'CLAIMING')
        self.settle(PRICE)

        print('the Python model over the whole chain; equal state hashes')
        self.model_check(nodes[0])
        self.sync_all(blocks_only=True)
        assert_best_hash(self.enforcing_nodes(), 'end')
        assert_same_statehash(self.enforcing_nodes(), 'end')


if __name__ == '__main__':
    YellowbackPQSharedTest().main()
