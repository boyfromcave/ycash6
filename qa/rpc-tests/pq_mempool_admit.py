#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Mempool admission time of the largest standard post-quantum transactions (beta7 TR-10; doc/pqready.md "Measurements").

Node 0 holds the wallet and makes the coins and the transactions; node 1 (-acceptnonstdtxn=0, so the standardness rules
apply) is not connected and gets every block by submitblock. Each transaction goes to node 1 by sendrawtransaction,
timed around the call; a one-input P2PKH transaction gives the time of the call itself. The forms, each the most inputs
below the standard size of 100,000 bytes and within the 4,000 standard sigops (20 per OP_CHECKPQSIG):

  12 SLH-DSA inputs, 61 Falcon inputs, 12 Bonsai inputs, and one shared Falcon group of 2,300 coins

--samples transactions of each form (default 5); the table prints the median and the size.

    ZCASHD=<ycashd> python qa/rpc-tests/pq_mempool_admit.py --tmpdir=<dir> [--samples=5]
"""

import statistics
import time
from decimal import Decimal

from test_framework import vault as v
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import PQREADY_BRANCH_ID, assert_equal, nuparams, signing_branch_id, start_node
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, wif_to_secret

PQ_H = 110
COIN = 100000000
VALUE = 1000000
FORMS = (('SLH-DSA', 'pqslh', 12, False), ('Falcon', 'pq', 61, False), ('Bonsai', 'pqbonsai', 12, False),
         ('Falcon, shared', 'pq', 2300, True))
STANDARD_SIZE = 100000
INPUT_BYTES = {'p2pkh': 150, 'pqslh': 7981, 'pq': 1620, 'pqbonsai': 7945}


class MempoolAdmitTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def add_options(self, parser):
        parser.add_option('--samples', dest='samples', default=5, type='int')

    def node_args(self, i):
        a = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalconheight=%d' % PQ_H,
                                        '-pqbonsaiheight=%d' % PQ_H, '-pqfeaturesuseheight=%d' % PQ_H]
        return a + (['-acceptnonstdtxn=0'] if i == 1 else [])

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i)) for i in range(2)]
        self.is_network_split = True

    def generate(self, n):
        for _ in range(n):
            bh = self.nodes[0].generate(1)[0]
            assert_equal(self.nodes[1].submitblock(self.nodes[0].getblock(bh, 0)), None)

    def fund(self, spk, count):
        """`count` coins of VALUE to `spk`, from mature coinbase coins of node 0, at most 900 outputs a transaction."""
        n0 = self.nodes[0]
        coins = []
        while len(coins) < count:
            cb = n0.getblock(n0.getblockhash(self.next_coinbase), 2)['tx'][0]
            self.next_coinbase += 1
            out = cb['vout'][0]
            amount = int(out['valueZat'])
            part = min(900, count - len(coins), amount // VALUE - 2)
            fee = 50 * (100 + 50 * part)
            tx = v.make_tx([(cb['txid'], 0, 0xffffffff)], [(VALUE, spk)] * part +
                           [(amount - VALUE * part - fee, bytes.fromhex(out['scriptPubKey']['hex']))])
            v.sign_p2pkh_input(tx, 0, wif_to_secret(n0.dumpprivkey(out['scriptPubKey']['addresses'][0])), amount,
                               signing_branch_id(n0))
            tx.rehash()
            n0.sendrawtransaction(v.tx_hex(tx))
            coins += [(tx.hash, i) for i in range(part)]
        return coins

    def spend(self, coins, address, shared):
        n0 = self.nodes[0]
        total = VALUE * len(coins)
        size = INPUT_BYTES[self.kind[address]] * (1 if shared else len(coins)) + (41 * (len(coins) - 1) if shared else 0) + 100
        fee = 35 * size + 20000                  # above the ZIP-317 fee, 5,000 zat a 150 bytes of inputs
        raw = n0.createrawtransaction([{'txid': t, 'vout': i} for t, i in coins], {address: Decimal(total - fee) / COIN})
        signed = n0.signrawtransaction(raw, None, None, 'ALL|PQSHARED' if shared else 'ALL')
        assert signed['complete'], signed
        return signed['hex']

    def timed(self, hexes):
        times = []
        for h in hexes:
            t = time.perf_counter()
            self.nodes[1].sendrawtransaction(h, True)
            times.append((time.perf_counter() - t) * 1000)
        return times

    def run_test(self):
        n0, samples = self.nodes[0], self.options.samples
        self.next_coinbase = 1
        self.generate(PQ_H + 60)
        rows = []
        p2pkh = n0.getnewaddress()
        self.kind = {p2pkh: 'p2pkh'}
        floor = self.fund(v.node_spk(n0, p2pkh), samples)
        made = []
        for name, kind, count, shared in FORMS:
            address = n0.getnewaddress(kind)
            self.kind[address] = kind
            spk = v.node_spk(n0, address)
            made.append((name, count, shared, address, [self.fund(spk, count) for _ in range(samples)]))
            self.generate(1)
        self.generate(1)
        hexes = [self.spend([c], p2pkh, False) for c in floor]
        rows.append(('P2PKH, one input (the call itself)', 1, len(hexes[0]) // 2, self.timed(hexes)))
        for name, count, shared, address, sets in made:
            hexes = [self.spend(s, address, shared) for s in sets]
            size = len(hexes[0]) // 2
            assert size < STANDARD_SIZE, (name, size)
            rows.append((name, count, size, self.timed(hexes)))
            assert_equal(len(self.nodes[1].getrawmempool()), sum(len(r[3]) for r in rows))
        print('| Transaction | Inputs | Bytes | Admission, median of %d (ms) | min | max |' % samples)
        print('|---|---:|---:|---:|---:|---:|')
        for name, count, size, times in rows:
            print('| %s | %d | %s | %.1f | %.1f | %.1f |' % (name, count, '{:,}'.format(size), statistics.median(times),
                                                          min(times), max(times)))


if __name__ == '__main__':
    MempoolAdmitTest().main()
