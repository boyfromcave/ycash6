#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Shared post-quantum signatures in blocks (doc/pqready.md): one signature for all coins of one address.

Two nodes that are not connected get every block by submitblock: node 0 checks scripts in one thread (-par=1), node 1 in
four (-par=4). Both must give the same verdict. The groups are signed by the framework (test_framework/pqshared.py).

Falcon keys and signatures need a C compiler (test_framework/pq.py). Without one the test prints SKIP; CI refuses a SKIP.
"""

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import PQREADY_BRANCH_ID, assert_equal, nuparams, signing_branch_id, start_nodes
from test_framework import pq
from test_framework import pqshared
from test_framework import vault as v
from test_framework.yellowback_util import YCASH_CANOPY_BRANCH_ID, YCASH_UPGRADE_ARGS, mine_block_raw, template_coinbase, wif_to_secret

ACTIVATION = 120
VALUE = 2000000
FEE = 60000
FALCON, SLH = pq.SCHEME_FN_DSA_512, pq.SCHEME_SLH_DSA_SHA2_128S

SCRIPT_FAILED = 'mandatory-script-verify-flag-failed (%s)'
FALSE = SCRIPT_FAILED % 'Script evaluated without error but finished with a false/empty top stack element'
OLD_BRANCH = 'old-consensus-branch-id (Expected %08x, found %08x)' % (PQREADY_BRANCH_ID, YCASH_CANOPY_BRANCH_ID)
GROUP = SCRIPT_FAILED % 'OP_CHECKPQSIG shared signature group not valid'
NOT_PUSH = SCRIPT_FAILED % pqshared.SIG_PUSHONLY
BAD_OPCODE = SCRIPT_FAILED % 'Opcode missing or not understood'


class Key:
    def __init__(self, scheme, seed48):
        self.scheme = scheme
        self.pk, self.sk = pq.keygen(scheme, seed48)
        self.spk = pq.pqpkh_script_of(scheme, self.pk)


class BothNodes:
    """Node 0's template; a block goes to both nodes, which must agree. Only node 0 names the script error: a failure in a
    worker thread is "rejected"."""
    def __init__(self, nodes):
        self.nodes = nodes

    def getblocktemplate(self):
        return self.nodes[0].getblocktemplate()

    def submitblock(self, raw):
        answers = [n.submitblock(raw) for n in self.nodes]
        script = answers[0] is not None and answers[0].startswith(('mandatory-script-verify-flag-failed', 'old-consensus-branch-id'))
        assert_equal(answers[1], 'rejected' if script else answers[0])
        return answers[0]


class PQSharedBlocksTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def setup_network(self, split=False):
        args = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, ACTIVATION), '-pqfalconheight=0']
        self.nodes = start_nodes(2, self.options.tmpdir, extra_args=[args + ['-par=1'], args + ['-par=4']])
        self.is_network_split = True

    # -- blocks

    def generate(self, count):
        """Blocks of node 0's template, given to node 1 too."""
        for _ in range(count):
            bh = self.nodes[0].generate(1)[0]
            assert_equal(self.nodes[1].submitblock(self.nodes[0].getblock(bh, 0)), None)
        assert_equal(self.nodes[0].getbestblockhash(), self.nodes[1].getbestblockhash())

    def verdict(self, txs):
        """The answer of both nodes to a block with `txs`: None if it is the new tip of both. The mempool need not have
        the transactions."""
        height = self.nodes[0].getblockcount()
        answer, _hash = mine_block_raw(BothNodes(self.nodes), [v.tx_hex(tx) for tx in txs])
        for n in self.nodes:
            assert_equal(n.getblockcount(), height + (answer is None))
        return answer

    def relay(self, tx):
        """The mempool's refusal of node 0, None if it takes `tx`."""
        try:
            self.nodes[0].sendrawtransaction(v.tx_hex(tx))
        except JSONRPCException as e:
            return e.error['message']

    # -- coins and transactions

    def fund(self, scripts):
        """One coin of VALUE for each script, in one transaction of the next block."""
        n = self.nodes[0]
        cb = n.getblock(n.getblockhash(self.next_coinbase), 2)['tx'][0]
        self.next_coinbase += 1
        out = cb['vout'][0]
        amount = int(out['valueZat'])
        tx = v.make_tx([(cb['txid'], 0, 0xffffffff)], [(VALUE, s) for s in scripts] +
                       [(amount - VALUE * len(scripts) - FEE, bytes.fromhex(out['scriptPubKey']['hex']))])
        v.sign_p2pkh_input(tx, 0, wif_to_secret(n.dumpprivkey(out['scriptPubKey']['addresses'][0])), amount, signing_branch_id(n))
        assert_equal(self.verdict([tx]), None)
        txid = n.getblock(n.getbestblockhash())['tx'][1]
        return [((txid, i), VALUE, s) for i, s in enumerate(scripts)]

    def spend(self, coins, outputs=None):
        """An unsigned transaction and the (value, script) of its coins."""
        spent = [(value, script) for _outpoint, value, script in coins]
        if outputs is None:
            outputs = [(sum(value for value, _ in spent) - FEE, v.node_spk(self.nodes[0]))]
        return v.make_tx([(txid, i, 0xffffffff) for (txid, i), _value, _script in coins], outputs), spent

    def share(self, tx, spent, key, branch=None):
        pqshared.sign_group(tx, spent, key.spk, key.scheme, key.pk, key.sk, branch or signing_branch_id(self.nodes[0]), processes=4)
        return tx

    def script_sig(self, key, msg, last):
        return pq.pq_scriptsig(key.pk, pq.sign(key.scheme, key.sk, msg, 4) + bytes([last]))

    def sign(self, tx, spent, i, key, last=pq.SIGHASH_ALL):
        """An ordinary signature on input i."""
        msg = pqshared.ordinary_digest(tx, i, key.spk, spent[i][0], signing_branch_id(self.nodes[0]), last)
        tx.vin[i].scriptSig = self.script_sig(key, msg, last)

    def shared_sig(self, tx, spent, key, last=pqshared.SIGHASH_PQ_SHARED):
        """The scriptSig of a signature over the shared message of `key`'s script."""
        return self.script_sig(key, pqshared.shared_digest(tx, spent, key.spk, signing_branch_id(self.nodes[0])), last)

    def shared(self, coins, key, outputs=None):
        tx, spent = self.spend(coins, outputs)
        return self.share(tx, spent, key)

    # -- cases

    def run_test(self):
        pq.falcon_set_build_dir(self.options.tmpdir)
        if not pq.falcon_signer_available():
            print('SKIP: no C compiler for the optional Falcon signer (pq.falcon_signer_available)')
            return
        self.next_coinbase = 1
        self.a, self.b = Key(FALCON, bytes(range(48))), Key(FALCON, bytes(range(1, 49)))
        self.slh = Key(SLH, bytes(range(48)))
        self.generate(ACTIVATION - 12)
        self.below_activation()
        self.leaders_and_members()
        self.last_byte_and_strangers()
        self.malformed_groups()
        self.double_spends()
        self.mixed_and_large()
        self.template_with_unconfirmed_coins()
        self.coinbase_coin()
        self.reorganisation()

    def below_activation(self):
        print('A shared spend is refused below PQREADY and accepted in its first block')
        coins = self.fund([self.a.spk] * 2)
        self.generate(ACTIVATION - 2 - self.nodes[0].getblockcount())
        early = self.shared(coins, self.a)                     # signed for the epoch before
        tx, spent = self.spend(coins)
        self.share(tx, spent, self.a, PQREADY_BRANCH_ID)       # signed for PQREADY
        for t in (early, tx):
            assert_equal(self.verdict([t]), BAD_OPCODE)
            assert_equal(self.relay(t), '64: pq-shared-signature-not-yet')
        self.generate(1)
        assert_equal(signing_branch_id(self.nodes[0]), PQREADY_BRANCH_ID)
        assert_equal(self.verdict([early]), OLD_BRANCH)
        assert_equal(self.verdict([tx]), None)
        assert_equal(self.nodes[0].getblockcount(), ACTIVATION)

    def leaders_and_members(self):
        print('One bad leader with good members is refused, at -par=1 and at -par=4')
        coins = self.fund([self.a.spk] * 20)
        good = self.shared(coins, self.a)
        script = good.vin[0].scriptSig
        for at in (10, 600, len(script) - 5):                  # the signature, its second chunk, the key
            good.vin[0].scriptSig = script[:at] + bytes([script[at] ^ 1]) + script[at + 1:]
            assert_equal(self.verdict([good]), FALSE)
            assert_equal(self.relay(good), '16: ' + FALSE)
        good.vin[0].scriptSig = script

        # The message covers what the signer saw.
        good.vout[0].nValue += 1
        assert_equal(self.verdict([good]), FALSE)
        good.vout[0].nValue -= 1
        good.vin[7].nSequence -= 1
        assert_equal(self.verdict([good]), FALSE)
        good.vin[7].nSequence += 1
        last = good.vin.pop()
        good.vout[0].nValue -= VALUE
        assert_equal(self.verdict([good]), FALSE)
        good.vin.append(last)
        good.vout[0].nValue += VALUE

        # An ordinary signature, whatever byte it ends in, does not lead.
        tx, spent = self.spend(coins[:2])
        self.sign(tx, spent, 0, self.a)
        assert_equal(self.verdict([tx]), FALSE)
        assert_equal(self.relay(tx), '16: ' + FALSE)

        assert_equal(self.verdict([good]), None)
        for n in self.nodes:
            shown = n.getblock(n.getbestblockhash(), 2)['tx'][1]
            assert_equal([i['scriptSig'] for i in shown['vin'][1:]], [{'asm': '', 'hex': ''}] * 19)

    def last_byte_and_strangers(self):
        print('Only the byte 0x11 ends the leader\'s signature, and only a leader signs the shared message')
        near = self.a.spk[:34] + b'\x61'                       # OP_NOP in place of OP_CHECKPQSIG: anyone can spend it
        p2sh = v.p2sh_script(self.a.spk)
        coins = self.fund([self.a.spk, self.b.spk, self.a.spk, near, p2sh, p2sh])
        tx, spent = self.spend(coins[:5])
        self.sign(tx, spent, 1, self.b, pqshared.SIGHASH_PQ_SHARED)
        wrapped = self.script_sig(self.a, pqshared.ordinary_digest(tx, 4, self.a.spk, VALUE, signing_branch_id(self.nodes[0])), pq.SIGHASH_ALL)
        tx.vin[4].scriptSig = wrapped + v.push(self.a.spk)
        self.share(tx, spent, self.a)
        good = [i.scriptSig for i in tx.vin]
        assert_equal([bool(s) for s in good], [True, True, False, False, True])
        for i, script, answer in (
                (0, self.shared_sig(tx, spent, self.a, 0x01), FALSE),
                (0, self.shared_sig(tx, spent, self.a, 0x91), FALSE),
                (0, b'\x51\x61' + good[0], NOT_PUSH),
                (1, self.shared_sig(tx, spent, self.b), FALSE),
                (4, self.shared_sig(tx, spent, self.a) + v.push(self.a.spk), FALSE)):
            tx.vin[i].scriptSig = script
            assert_equal(self.verdict([tx]), answer)
            tx.vin[i].scriptSig = good[i]
        # Two P2SH coins of one script form no group, whatever they wrap.
        two, spent = self.spend(coins[4:])
        msg = pqshared.shared_digest(two, spent, self.a.spk, signing_branch_id(self.nodes[0]))
        two.vin[0].scriptSig = self.script_sig(self.a, msg, pqshared.SIGHASH_PQ_SHARED) + v.push(self.a.spk)
        assert_equal(self.verdict([two]), FALSE)
        # What is not a push stays allowed where nothing is shared.
        tx.vin[1].scriptSig = b'\x51\x61' + good[1]
        assert_equal(self.verdict([tx]), None)

    def malformed_groups(self):
        print('A malformed group is refused')
        coins = self.fund([self.a.spk] * 3 + [self.b.spk])
        tx, _ = self.spend(coins[:2])                          # all inputs empty
        assert_equal(self.verdict([tx]), GROUP)
        assert_equal(self.relay(tx), '16: ' + GROUP)
        tx = self.shared(coins[:2], self.a)                    # the signature on the second input
        tx.vin[0].scriptSig, tx.vin[1].scriptSig = tx.vin[1].scriptSig, tx.vin[0].scriptSig
        assert_equal(self.verdict([tx]), GROUP)
        assert_equal(self.relay(tx), '16: ' + GROUP)
        tx, spent = self.spend(coins[:3])                      # leader, member, then a signed input
        self.share(tx, spent, self.a)
        self.sign(tx, spent, 2, self.a)
        assert_equal(self.verdict([tx]), FALSE)                # no group: the first input is judged as an ordinary one
        tx = self.shared([coins[0], coins[1], coins[3]], self.a)   # a member of another address
        assert_equal(self.verdict([tx]), GROUP)
        assert_equal(self.relay(tx), '16: ' + GROUP)
        assert_equal(self.verdict([self.shared(coins[:3], self.a)]), None)

    def double_spends(self):
        print('A coin is spent once')
        coins = self.fund([self.a.spk] * 4)
        twice = self.shared([coins[0], coins[1], coins[1]], self.a)
        assert_equal(self.verdict([twice]), 'bad-txns-inputs-duplicate')
        assert_equal(self.relay(twice), '16: bad-txns-inputs-duplicate')
        first, second = self.shared(coins[:2], self.a), self.shared(coins[1:3], self.a)
        assert_equal(self.verdict([first, second]), 'bad-txns-inputs-missingorspent')
        assert_equal(self.verdict([first]), None)
        assert_equal(self.verdict([second]), 'bad-txns-inputs-missingorspent')

    def mixed_and_large(self):
        print('Groups of both schemes beside ordinary inputs, and a group of 100')
        n = self.nodes[0]
        address = n.getnewaddress()
        coins = self.fund([self.a.spk, v.node_spk(n, address), self.slh.spk, self.b.spk, self.a.spk, self.slh.spk])
        tx, spent = self.spend(coins)
        v.sign_p2pkh_input(tx, 1, wif_to_secret(n.dumpprivkey(address)), VALUE, signing_branch_id(n))
        self.sign(tx, spent, 3, self.b)
        self.share(tx, spent, self.slh)
        self.share(tx, spent, self.a)
        assert_equal([bool(i.scriptSig) for i in tx.vin], [True, True, True, True, False, False])
        script = tx.vin[2].scriptSig                           # the second group is bad, the first is good
        tx.vin[2].scriptSig = script[:100] + bytes([script[100] ^ 1]) + script[101:]
        assert_equal(self.verdict([tx]), FALSE)
        tx.vin[2].scriptSig = script
        assert_equal(self.verdict([tx]), None)
        coins = self.fund([self.a.spk] * 100)
        tx = self.shared(coins, self.a, [(100 * VALUE - FEE, self.a.spk)])
        assert_equal(len(tx.serialize()), 5752)
        assert_equal(self.verdict([tx]), None)

    def template_with_unconfirmed_coins(self):
        print('A block template keeps a shared spend of unconfirmed coins')
        n = self.nodes[0]
        coins = self.fund([self.b.spk, self.a.spk])
        parent, spent = self.spend(coins[:1], [((VALUE - FEE) // 2, self.a.spk)] * 2)
        self.sign(parent, spent, 0, self.b)
        txid = n.sendrawtransaction(v.tx_hex(parent))
        outputs = [((txid, i), (VALUE - FEE) // 2, self.a.spk) for i in range(2)]
        child = n.sendrawtransaction(v.tx_hex(self.shared([outputs[0], coins[1], outputs[1]], self.a)))
        assert_equal([t['hash'] for t in n.getblocktemplate()['transactions']], [txid, child])
        self.generate(1)
        assert_equal(n.getblock(n.getbestblockhash())['tx'][1:], [txid, child])

    def coinbase_coin(self):
        print('A coinbase output and an ordinary coin of one address are one group')
        n = self.nodes[0]
        coinbase, template = template_coinbase(n)
        coinbase.vout[0].scriptPubKey = self.a.spk
        value = coinbase.vout[0].nValue
        assert_equal(mine_block_raw(BothNodes(self.nodes), [], coinbase=coinbase, gbt=template)[0], None)
        txid = n.getblock(n.getbestblockhash())['tx'][0]
        self.generate(100)
        coins = self.fund([self.a.spk]) + [((txid, 0), value, self.a.spk)]
        for order in (coins, coins[::-1]):
            tx = self.shared(order, self.a)
            assert_equal([bool(i.scriptSig) for i in tx.vin], [True, False])
            if order is coins:
                script = tx.vin[0].scriptSig
                tx.vin[0].scriptSig = b''
                assert_equal(self.verdict([tx]), GROUP)
                tx.vin[0].scriptSig = script
        assert_equal(self.verdict([tx]), None)

    def reorganisation(self):
        print('Below PQREADY the mempool and the template drop a shared spend')
        n = self.nodes[0]
        txid = n.sendrawtransaction(v.tx_hex(self.shared(self.fund([self.a.spk] * 2), self.a)))
        assert_equal([t['hash'] for t in n.getblocktemplate()['transactions']], [txid])
        n.invalidateblock(n.getblockhash(ACTIVATION - 1))
        assert_equal(n.getblockcount(), ACTIVATION - 2)
        assert_equal((n.getrawmempool(), n.getblocktemplate()['transactions']), ([], []))


if __name__ == '__main__':
    PQSharedBlocksTest().main()
