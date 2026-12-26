#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
signrawtransaction with shared post-quantum signatures (docs/plans/beta7/sections/shared-signatures.md, SS-3).

  ALL|PQSHARED   two Falcon coins of one wallet address and a P2PKH coin sign in one call: one signature, the second
                 coin's scriptSig empty, `complete` true; the node takes it into the mempool and a block. The leader's
                 signature is checked again here against the Python reference digest (test_framework/pqshared.py).
                 Three SLH-DSA coins: the same, one signature.
  given back     a shared transaction signed again with the default type, by the wallet or with no key at all (as the
                 x402 checker does), returns the same hex and `complete` true.
  default ALL    an unsigned transaction with two coins of one address is signed one by one, as before.
  rejected       ALL|PQSHARED with a coin whose amount prevtxs leaves out, or with a coin the node does not know:
                 RPC_INVALID_PARAMETER. A shared transaction whose output changed after signing: `complete` false, the
                 error on the leader (the default type does not sign it again); ALL|PQSHARED makes it valid again.

    ZCASHD=<ycashd> python qa/rpc-tests/signrawtransaction_pq_shared.py --portseed=<n> --tmpdir=<dir>
"""

from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, nuparams, signing_branch_id, start_nodes,
)
from test_framework import pq
from test_framework import pqshared
from test_framework import vault as v
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS

PQ = 110
RPC_INVALID_PARAMETER = -8
FEE = Decimal('0.0002')


def assert_raises_rpc(code, substr, fn, *args):
    try:
        fn(*args)
    except JSONRPCException as e:
        assert_equal(e.error['code'], code)
        assert substr in e.error['message'], 'expected %r in %r' % (substr, e.error['message'])
        return
    raise AssertionError('expected an RPC error containing %r' % substr)


class SignRawTransactionPQSharedTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 1
        self.cache_behavior = 'clean'

    def setup_network(self, split=False):
        args = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ), '-pqfalconheight=0']
        self.nodes = start_nodes(1, self.options.tmpdir, extra_args=[args])
        self.is_network_split = False

    def coin(self, address, amount):
        """A confirmed coin of `amount` at `address`: (txid, vout, value in zatoshi, scriptPubKey bytes)."""
        n = self.nodes[0]
        txid = n.sendtoaddress(address, amount)
        n.generate(1)
        tx = n.getrawtransaction(txid, 1)
        for out in tx['vout']:
            if out['scriptPubKey'].get('addresses') == [address]:
                # locked, so that the wallet's next send does not spend it
                n.lockunspent(False, [{'txid': txid, 'vout': out['n']}])
                return (txid, out['n'], int(out['valueZat']), bytes.fromhex(out['scriptPubKey']['hex']))
        raise AssertionError('no output to %s' % address)

    def unsigned(self, coins, extra_fee=Decimal(0)):
        n = self.nodes[0]
        total = sum(Decimal(c[2]) / 100000000 for c in coins)
        dest = n.getnewaddress()
        return n.createrawtransaction([{'txid': c[0], 'vout': c[1]} for c in coins], {dest: total - FEE - extra_fee})

    def check_leader(self, hex_, coins, leader):
        """The leader's signature verifies, in Python, over the reference shared digest, and ends in 0x11."""
        tx = v.tx_from_hex(hex_)
        spent = [(c[2], c[3]) for c in coins]
        script = coins[leader][3]
        assert_equal(pqshared.groups(tx, spent)[script][0], leader)
        values = v.push_values(tx.vin[leader].scriptSig)
        s = values[[i for i, x in enumerate(values) if len(x) == 1][0]][0]
        sig, pks = b''.join(values[:s]), values[s + 1:-1]
        assert_equal(sig[-1], 0x11)
        scheme = script[33] - 0x50
        digest = pqshared.shared_digest(tx, spent, script, signing_branch_id(self.nodes[0]))
        assert pq.verify(scheme, b''.join(pks), sig[:-1], digest), 'the leader does not verify over the reference digest'

    def scriptsigs(self, hex_):
        return [i['scriptSig']['hex'] for i in self.nodes[0].decoderawtransaction(hex_)['vin']]

    def run_test(self):
        n = self.nodes[0]
        n.generate(PQ + 10)
        falcon, slh, ecc = n.getnewaddress('', 'pq'), n.getnewaddress('', 'pqslh'), n.getnewaddress()

        print('ALL|PQSHARED: two Falcon coins and a P2PKH coin, one signature, into the mempool and a block')
        coins = [self.coin(falcon, Decimal('1')), self.coin(ecc, Decimal('2')), self.coin(falcon, Decimal('3'))]
        raw = self.unsigned(coins)
        signed = n.signrawtransaction(raw, None, None, 'ALL|PQSHARED')
        assert_equal(signed['complete'], True)
        assert 'errors' not in signed
        sigs = self.scriptsigs(signed['hex'])
        assert sigs[0] != '' and sigs[1] != '' and sigs[2] == '', sigs
        self.check_leader(signed['hex'], coins, 0)
        assert_equal(pqshared.roles(v.tx_from_hex(signed['hex']), [(c[2], c[3]) for c in coins]),
                     [pqshared.LEADER, pqshared.NONE, pqshared.MEMBER])

        print('Given back with the default type, by the wallet and with no key: the same hex, complete')
        for again in (n.signrawtransaction(signed['hex']),
                      n.signrawtransaction(signed['hex'], None, None, 'ALL'),
                      n.signrawtransaction(signed['hex'], [], [])):
            assert_equal(again['hex'], signed['hex'])
            assert_equal(again['complete'], True)
        assert_equal(n.signrawtransaction(signed['hex'], None, None, 'ALL|PQSHARED')['hex'], signed['hex'])

        print('An output changed after signing: complete false, the error on the leader')
        tx = v.tx_from_hex(signed['hex'])
        tx.vout[0].nValue -= 1000
        changed = v.tx_hex(tx)
        # The wallet signs the P2PKH input again (its message covers the outputs) and leaves the group as it is.
        result = n.signrawtransaction(changed)
        assert_equal(result['complete'], False)
        assert_equal(self.scriptsigs(result['hex'])[0::2], self.scriptsigs(changed)[0::2])
        assert_equal([(e['txid'], e['vout']) for e in result['errors']], [(coins[0][0], coins[0][1])])
        result = n.signrawtransaction(changed, [], [])
        assert_equal(result['complete'], False)
        assert_equal(result['hex'], changed)
        assert_equal([(e['txid'], e['vout']) for e in result['errors']], [(c[0], c[1]) for c in coins[:2]])
        fixed = n.signrawtransaction(changed, None, None, 'ALL|PQSHARED')
        assert_equal(fixed['complete'], True)
        self.check_leader(fixed['hex'], coins, 0)

        txid = n.sendrawtransaction(signed['hex'])
        assert txid in n.getrawmempool()
        n.generate(1)
        assert_equal(n.getrawtransaction(txid, 1)['confirmations'], 1)

        print('Three SLH-DSA coins: one signature')
        coins = [self.coin(slh, Decimal('1')) for _ in range(3)]
        signed = n.signrawtransaction(self.unsigned(coins), None, None, 'ALL|PQSHARED')
        assert_equal(signed['complete'], True)
        sigs = self.scriptsigs(signed['hex'])
        assert sigs[0] != '' and sigs[1:] == ['', ''], sigs
        txid = n.sendrawtransaction(signed['hex'])
        n.generate(1)
        assert_equal(n.getrawtransaction(txid, 1)['confirmations'], 1)

        print('The default type signs two coins of one address one by one, as before')
        coins = [self.coin(falcon, Decimal('1')), self.coin(falcon, Decimal('1'))]
        signed = n.signrawtransaction(self.unsigned(coins))
        assert_equal(signed['complete'], True)
        assert all(s != '' for s in self.scriptsigs(signed['hex']))
        assert_equal(pqshared.groups(v.tx_from_hex(signed['hex']), [(c[2], c[3]) for c in coins]), {})
        txid = n.sendrawtransaction(signed['hex'])
        n.generate(1)
        assert_equal(n.getrawtransaction(txid, 1)['confirmations'], 1)

        print('Rejected: a coin whose amount prevtxs leaves out, a coin the node does not know')
        coins = [self.coin(falcon, Decimal('1')), self.coin(falcon, Decimal('1'))]
        raw = self.unsigned(coins)
        no_amount = [{'txid': coins[1][0], 'vout': coins[1][1], 'scriptPubKey': coins[1][3].hex()}]
        assert_raises_rpc(RPC_INVALID_PARAMETER, 'without one', n.signrawtransaction, raw, no_amount, None, 'ALL|PQSHARED')
        with_amount = [dict(no_amount[0], amount=Decimal(coins[1][2]) / 100000000)]
        assert_equal(n.signrawtransaction(raw, with_amount, None, 'ALL|PQSHARED')['complete'], True)
        unknown = n.createrawtransaction([{'txid': coins[0][0], 'vout': coins[0][1]}, {'txid': 'ab' * 32, 'vout': 0}],
                                         {ecc: Decimal('0.5')})
        assert_raises_rpc(RPC_INVALID_PARAMETER, 'every spent coin', n.signrawtransaction, unknown, None, None, 'ALL|PQSHARED')
        assert_raises_rpc(RPC_INVALID_PARAMETER, 'Invalid sighash', n.signrawtransaction, raw, None, None, 'PQSHARED')


if __name__ == '__main__':
    SignRawTransactionPQSharedTest().main()
