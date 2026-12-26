#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Address, address unspent and spent index after a kill during connect or disconnect, -insightexplorer and
-lightwalletd: after the restart, and after two more blocks, getaddressdeltas, getaddresstxids, getaddressutxos
and getspentinfo answer what the active chain (walked with getblock) holds. Kill points rotate: during generate,
during invalidateblock, with unflushed blocks, after a reorg to unflushed blocks. --rounds=N per mode (default 4).
"""
import random, threading, time
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, bitcoind_processes, initialize_chain_clean, start_node, stop_node, get_rpc_proxy, rpc_url

INSIGHT = ['-txindex', '-experimentalfeatures', '-insightexplorer', '-allowdeprecated=getnewaddress']
LWD = ['-experimentalfeatures', '-lightwalletd', '-allowdeprecated=getnewaddress']
SAT = 100000000


class IndexKillTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.cache_behavior = 'clean'

    def add_options(self, parser):
        parser.add_option('--mode', dest='mode', default='both', help='insight, lwd or both')
        parser.add_option('--rounds', dest='rounds', type='int', default=4)
        parser.add_option('--seed', dest='seed', type='int', default=1)

    def setup_chain(self):
        initialize_chain_clean(self.options.tmpdir, 2)

    def setup_network(self, split=False):
        self.nodes = []

    def kill(self):
        p = bitcoind_processes.pop(self.i)
        p.kill(); p.wait()
        self.nodes = []

    def restart(self):
        self.nodes = [start_node(self.i, self.options.tmpdir, self.args, timewait=300)]
        return self.nodes[0]

    def async_call(self, method, *params):
        def run():
            try:
                getattr(get_rpc_proxy(rpc_url(self.i), self.i, timeout=600), method)(*params)
            except Exception:
                pass
        t = threading.Thread(target=run, daemon=True); t.start(); return t

    def truth(self, n):
        """Expected address index from the active chain."""
        deltas, outs, spent = {}, {}, {}
        for h in range(1, n.getblockcount() + 1):
            b = n.getblock(n.getblockhash(h), 2)
            for tx in b['tx']:
                for j, vin in enumerate(tx['vin']):
                    if 'coinbase' in vin: continue
                    key = (vin['txid'], vin['vout'])
                    a, v = outs.pop(key)
                    deltas.setdefault(a, []).append((tx['txid'], j, -v, h, True))
                    spent[key] = (tx['txid'], j, h)
                for o in tx['vout']:
                    addrs = o['scriptPubKey'].get('addresses')
                    if not addrs: continue
                    v = int(Decimal(str(o['value'])) * SAT)
                    deltas.setdefault(addrs[0], []).append((tx['txid'], o['n'], v, h, False))
                    outs[(tx['txid'], o['n'])] = (addrs[0], v)
        return deltas, outs, spent

    def check(self, n, seen, tag):
        bad = []
        tips = [n.getblockhash(h) for h in range(1, n.getblockcount() + 1)]
        deltas, outs, spent = self.truth(n)
        if self.options.mode == 'insight':
            got = n.getblockhashes(2**31 - 1, 0, {'noOrphans': True})
            if got != tips: bad.append('noOrphans %d vs %d' % (len(got), len(tips)))
            allh = n.getblockhashes(2**31 - 1, 0)  # orphans listed by design
            if not set(tips) <= set(allh): bad.append('getblockhashes misses active blocks')
            for key, (txid, j, h) in list(spent.items())[-40:]:
                try:
                    s = n.getspentinfo({'txid': key[0], 'index': key[1]})
                except Exception as e:
                    bad.append('spentinfo missing for spent %s (spent in %s at %d)' % (key, txid, h)); continue
                if (s['txid'], s['index'], s['height']) != (txid, j, h): bad.append('spentinfo %s %s' % (key, s))
            for key in list(outs)[-40:]:
                try:
                    s = n.getspentinfo({'txid': key[0], 'index': key[1]})
                    if s['height'] != -1: bad.append('spentinfo of unspent %s -> %s' % (key, s))
                except Exception:
                    pass
        for a in sorted(seen | set(deltas)):
            exp = sorted(deltas.get(a, []))
            d = n.getaddressdeltas({'addresses': [a]})
            got = sorted((x['txid'], x['index'], x['satoshis'], x['height'], x['satoshis'] < 0) for x in d)
            if got != exp:
                extra = [g for g in got if g not in exp]; miss = [e for e in exp if e not in got]
                bad.append('deltas %s extra %d miss %d e.g. %s %s' % (a, len(extra), len(miss), extra[:1], miss[:1]))
            txids = n.getaddresstxids({'addresses': [a]})
            et = []
            for e in sorted(exp, key=lambda e: e[3]):
                if e[0] not in et: et.append(e[0])
            if sorted(txids) != sorted(et): bad.append('txids %s got %d exp %d' % (a, len(txids), len(et)))
            u = n.getaddressutxos({'addresses': [a]})
            gu = sorted((x['txid'], x['outputIndex'], x['satoshis'], x['height']) for x in u)
            eu = sorted((k[0], k[1], v, next(e[3] for e in exp if e[0] == k[0] and not e[4])) for k, (aa, v) in outs.items() if aa == a)
            if gu != eu: bad.append('utxos %s got %d exp %d e.g. %s' % (a, len(gu), len(eu), [g for g in gu if g not in eu][:1]))
        print('%s: height %d, %d addresses: %s' % (tag, n.getblockcount(), len(seen | set(deltas)), 'OK' if not bad else 'FINDINGS'))
        for b in bad[:12]: print('   ', b)
        return bad

    def activity(self, n, k):
        for _ in range(k):
            try:
                n.sendtoaddress(n.getnewaddress(), Decimal('0.5') + Decimal(random.randint(1, 99)) / 100)
            except Exception:
                pass
            n.generate(1)

    def addrs_now(self, n, lo):
        s = set()
        for h in range(lo, n.getblockcount() + 1):
            for tx in n.getblock(n.getblockhash(h), 2)['tx']:
                for o in tx['vout']:
                    s |= set(o['scriptPubKey'].get('addresses', []))
        return s

    def run_test(self):
        modes = ['insight', 'lwd'] if self.options.mode == 'both' else [self.options.mode]
        findings = 0
        for k, mode in enumerate(modes):
            self.options.mode, self.i = mode, k
            self.args = INSIGHT if mode == 'insight' else LWD
            findings += self.run_mode()
        assert_equal(findings, 0)

    def run_mode(self):
        print('mode', self.options.mode)
        random.seed(self.options.seed)
        n = self.restart()
        n.generate(105)
        self.activity(n, 5)
        stop_node(n, self.i); n = self.restart()
        seen, findings = set(), 0
        for r in range(self.options.rounds):
            point = ['connect', 'disconnect', 'unflushed', 'reorg'][r % 4]
            h0 = n.getblockcount()
            if point == 'connect':
                self.activity(n, 2)
                seen |= self.addrs_now(n, h0)
                t = self.async_call('generate', 30)
                time.sleep(random.uniform(0.05, 1.5))
            elif point == 'disconnect':
                self.activity(n, 4)
                seen |= self.addrs_now(n, h0)
                t = self.async_call('invalidateblock', n.getblockhash(h0 - 3))
                time.sleep(random.uniform(0.0, 0.3))
            elif point == 'unflushed':
                self.activity(n, 5)  # not flushed: blocks lost in the kill
                seen |= self.addrs_now(n, h0 + 1)
                time.sleep(random.uniform(0.0, 1.0))
            else:
                self.activity(n, 3)
                seen |= self.addrs_now(n, h0)
                n.invalidateblock(n.getblockhash(h0 + 1))
                self.activity(n, 2)  # fork blocks after a disconnect, not flushed
                seen |= self.addrs_now(n, h0)
            self.kill()
            n = self.restart()
            time.sleep(1)
            findings += len(self.check(n, seen, 'round %d %s' % (r + 1, point)))
            self.activity(n, 2)  # new blocks at the lost heights
            findings += len(self.check(n, seen, 'round %d %s +2 blocks' % (r + 1, point)))
        print('%s: %d findings' % (self.options.mode, findings))
        stop_node(n, self.i); self.nodes = []
        return findings


if __name__ == '__main__':
    IndexKillTest().main()
