#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Shared signatures across the node lines, and their measurements (beta7 SS-12, docs/plans/beta7/sections/shared-signatures.md).

Node 0 (ycash6, -pqsharesigs=1, -par=1) and node 1 (ycash6, -pqsharesigs=0, -par=4) are not connected: every block goes
to every line by submitblock and every line must give the same verdict. The other lines, when given:

  YCASH_DD_YCASHD   a ycashd of ycash-dd upgrade/pqready: node 2, fed the same blocks;
  KOGANY_BIN        koganyd followers (test_framework/kogany.py), judged through MixedLine.offer_block, only when kogany's
                    getblockchaininfo.pqfeatures names sharedsignatures;
  YCASHD_BETA6   a 6.25.0-beta6 ycashd: the network split (its refusal, the score it gives the peer, its tip).

A line that is not given, or has not the feature, is SKIPPED with the reason printed; PQ_CROSS_LINE_REQUIRE=1 fails then.

  1. each wallet merges ten coins of one address and another node mines it: one signature from node 0, ten from node 1;
     after each block the same tip and the same gettxoutsetinfo hash on every line
  2. hand-made blocks: a shared group of 1, 10 and 50 coins, a damaged leader, an empty leader, an ordinary signature
     that does not lead, a spend below PQREADY
  3. a reorganisation to below PQREADY: the shared spend leaves the mempool
  4. coinbase, after a restart with -regtestshieldcoinbase: a group of mature post-quantum coinbase coins with a
     transparent output is refused below step 2; z_shieldcoinbase of the address (one signature, no transparent output)
     is accepted; a group with one immature coin is refused, bad-txns-premature-spend-of-coinbase; from step 1, where
     a post-quantum coinbase coin needs no shielding, the mature group with a transparent output is valid
  5. the network split with a beta6 node
  6. measured: size, fee, signing time and the connect time of the block for 1, 10 and 50 coins, both schemes,
     -pqsharesigs=1 and 0; and a block of about 1.9 MB of member inputs against one of P2SH OP_TRUE inputs (43 bytes
     each), at most 10 % slower (--measure-big=0 leaves that out; PQ_SHARED_BOUND_REPORT_ONLY=1, set by CI, prints
     the ratio without asserting it). --table=<file> writes the table (markdown).

    ZCASHD=<ycashd> python qa/rpc-tests/pq_shared_cross_line.py --tmpdir=<dir> [--table=<file>]
"""

import os
import platform
import re
import time
from decimal import Decimal

from test_framework import kogany
from test_framework import pq
from test_framework import pqshared
from test_framework import vault as v
from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CTxOut
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, connect_nodes, initialize_datadir, nuparams, signing_branch_id, start_node,
    stop_node, wait_and_assert_operationid_status, wait_and_assert_operationid_status_result, z_mergetoaddress_call,
)
from test_framework.yellowback_model import hash160
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, template_coinbase, wif_to_secret

PQ_H, STEP1, STEP2 = 120, 700, 720
COIN = 100000000
VALUE = 2000000
FEE = 60000
FALCON, SLH = pq.SCHEME_FN_DSA_512, pq.SCHEME_SLH_DSA_SHA2_128S
SCRIPT_FAILED = 'mandatory-script-verify-flag-failed (%s)'
FALSE = SCRIPT_FAILED % 'Script evaluated without error but finished with a false/empty top stack element'
GROUP = SCRIPT_FAILED % 'OP_CHECKPQSIG shared signature group not valid'
BAD_OPCODE = SCRIPT_FAILED % 'Opcode missing or not understood'
IMMATURE = 'bad-txns-premature-spend-of-coinbase'
MUST_SHIELD = 'bad-txns-coinbase-spend-has-transparent-outputs'
# ycash6-only regtest options: a line that does not know them is started without them.
Y6_ONLY = ('-pqbonsaiheight', '-pqfeaturesuseheight', '-pqfeaturesprotocolversion', '-pqmultisigforms', '-pqsharesigs')


def skip_leg(line, reason):
    print('SKIPPED %s leg: %s' % (line, reason))
    if os.getenv('PQ_CROSS_LINE_REQUIRE') == '1':
        raise AssertionError('PQ_CROSS_LINE_REQUIRE=1 and the %s leg is skipped: %s' % (line, reason))


def strip_args(args, names):
    return [a for a in args if a.split('=')[0] not in names]


class OtherLines(object):
    """ycash-dd (YCASH_DD_YCASHD, a node of its own fed by submitblock) and kogany (the framework's followers), each
    used only if it reports the feature (getblockchaininfo.pqfeatures[feature]). `strict`: the ycash-dd answer must be
    the same text, else the same verdict class."""

    def __init__(self, test, feature, slot, args, dd_has_feature=True, strict=True):
        self.test, self.feature, self.strict, self.dd = test, feature, strict, None
        binary = os.getenv('YCASH_DD_YCASHD')
        if not binary:
            skip_leg('ycash-dd', 'YCASH_DD_YCASHD is not set (a ycashd built from ycash-dd upgrade/pqready)')
        else:
            initialize_datadir(test.options.tmpdir, slot)
            self.dd = start_node(slot, test.options.tmpdir, strip_args(args, Y6_ONLY), binary=binary)
            has = feature in self.dd.getblockchaininfo().get('pqfeatures', {})
            if dd_has_feature and not has:
                stop_node(self.dd, slot)
                self.dd = None
                skip_leg('ycash-dd', 'its getblockchaininfo.pqfeatures has no %s' % feature)
        self.kog = False
        if not test.mixed.active:
            skip_leg('kogany', 'KOGANY_BIN is not set; kogany upgrade/pqready has %s not switched on yet' % feature)
        else:
            have = [feature in f.rpc.getblockchaininfo().get('pqfeatures', {}) for f in test.mixed.followers]
            self.kog = all(have)
            if not self.kog:
                skip_leg('kogany', 'koganyd reports no pqfeatures.%s (not switched on in kogany yet)' % feature)

    def feed(self, y6):
        """Give ycash-dd every block of node `y6` it does not have."""
        if self.dd is None:
            return
        for h in range(self.dd.getblockcount() + 1, y6.getblockcount() + 1):
            assert_equal(self.dd.submitblock(y6.getblock(y6.getblockhash(h), 0)), None)
        self.same_state(y6)

    def same_state(self, y6):
        if self.dd is not None:
            assert_equal(self.dd.getbestblockhash(), y6.getbestblockhash())
            assert_equal(self.dd.gettxoutsetinfo()['hash_serialized'], y6.gettxoutsetinfo()['hash_serialized'])

    def block(self, block_hex, y6_answer, label):
        if self.dd is not None:
            got = self.dd.submitblock(block_hex)
            if self.strict or y6_answer is None:
                assert_equal(got, y6_answer)
            else:
                assert_equal(kogany.classify_cxx_block(got), kogany.classify_cxx_block(y6_answer))
            print('    ycash-dd  %s: %s' % (label, got))
        if self.kog:
            self.test.mixed.offer_block(block_hex, y6_answer, label)


class Key(object):
    def __init__(self, scheme, seed48):
        self.scheme = scheme
        self.pk, self.sk = pq.keygen(scheme, seed48)
        self.spk = pq.pqpkh_script_of(scheme, self.pk)


class SharedCrossLineTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def add_options(self, parser):
        parser.add_option('--table', dest='table', default=None, help='write the measured table here (markdown)')
        parser.add_option('--measure-big', dest='measure_big', default=1, type='int', help='0: no 1.9 MB blocks')

    def node_args(self, i, shield=False):
        a = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalconheight=0',
                                        '-pqcoinbaseheight=%d' % STEP1, '-pqcoinbaseonlyheight=%d' % STEP2,
                                        '-par=1' if i == 0 else '-par=4', '-debug=bench']
        if i == 1:
            a.append('-pqsharesigs=0')
        return a + (['-regtestshieldcoinbase'] if shield else [])

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i)) for i in range(2)]
        self.is_network_split = True

    # -- blocks on every line

    def submit_all(self, block_hex, label, expect=None):
        """`block_hex` to both ycash6 nodes and the other lines; all give `expect` (None: the new tip)."""
        answers = [n.submitblock(block_hex) for n in self.nodes]
        script = expect is not None and expect.startswith('mandatory-script-verify-flag-failed')
        assert_equal(answers[0], expect)
        assert_equal(answers[1], 'rejected' if script else expect)       # -par=4 names no script error
        self.lines.block(block_hex, answers[0], label)
        if expect is None:
            assert_equal(self.nodes[0].getbestblockhash(), self.nodes[1].getbestblockhash())
            self.lines.same_state(self.nodes[0])
        print('    %-9s %s%s' % ('ACCEPTED' if expect is None else 'refused', label, '' if expect is None else ': ' + expect))

    def verdict(self, txs, label, expect=None, coinbase=None, gbt=None):
        class First(object):          # mine_block_raw's node: the template of node 0, the block to every line
            def __init__(s, outer):
                s.outer = outer

            def getblocktemplate(s):
                return self.nodes[0].getblocktemplate()

            def submitblock(s, raw):
                self.submit_all(raw, label, expect)
                return expect
        mine_block_raw(First(self), [t if isinstance(t, str) else v.tx_hex(t) for t in txs], coinbase=coinbase, gbt=gbt)

    def generate(self, n, miner=0):
        for _ in range(n):
            bh = self.nodes[miner].generate(1)[0]
            raw = self.nodes[miner].getblock(bh, 0)
            other = self.nodes[1 - miner]
            assert_equal(other.submitblock(raw), None)
            self.lines.block(raw, None, 'block %d' % self.nodes[0].getblockcount())
        self.lines.same_state(self.nodes[0])

    # -- coins

    def fund(self, scripts, value=VALUE):
        """One coin of `value` for each script, in one block, from a mature coinbase coin of node 0."""
        n = self.nodes[0]
        cb = n.getblock(n.getblockhash(self.next_coinbase), 2)['tx'][0]
        self.next_coinbase += 1
        out = cb['vout'][0]
        amount = int(out['valueZat'])
        assert amount > value * len(scripts) + FEE, 'one coinbase coin does not pay for %d coins' % len(scripts)
        tx = v.make_tx([(cb['txid'], 0, 0xffffffff)], [(value, s) for s in scripts] +
                       [(amount - value * len(scripts) - FEE, bytes.fromhex(out['scriptPubKey']['hex']))])
        v.sign_p2pkh_input(tx, 0, wif_to_secret(n.dumpprivkey(out['scriptPubKey']['addresses'][0])), amount, signing_branch_id(n))
        tx.rehash()
        self.verdict([tx], 'funding %d coins' % len(scripts))
        return [((tx.hash, i), value, s) for i, s in enumerate(scripts)]

    def spend(self, coins, outputs=None):
        spent = [(value, script) for _o, value, script in coins]
        if outputs is None:
            outputs = [(sum(value for value, _ in spent) - FEE, v.node_spk(self.nodes[0]))]
        return v.make_tx([(txid, i, 0xffffffff) for (txid, i), _v, _s in coins], outputs), spent

    def shared(self, coins, key, outputs=None, branch=None):
        tx, spent = self.spend(coins, outputs)
        pqshared.sign_group(tx, spent, key.spk, key.scheme, key.pk, key.sk, branch or signing_branch_id(self.nodes[0]), processes=4)
        return tx

    def relay(self, node, tx):
        try:
            node.sendrawtransaction(v.tx_hex(tx))
        except JSONRPCException as e:
            return e.error['message']

    # -- the test

    def run_test(self):
        pq.falcon_set_build_dir(self.options.tmpdir)
        assert pq.falcon_signer_available(), 'the Falcon signer does not build: this test needs a C compiler'
        self.lines = OtherLines(self, 'sharedsignatures', 2, self.node_args(0))
        self.next_coinbase = 1
        self.a, self.b = Key(FALCON, bytes(range(48))), Key(FALCON, bytes(range(1, 49)))
        self.slh = Key(SLH, bytes(range(2, 50)))
        self.rows = []
        self.generate(PQ_H - 12)
        self.below_and_reorg()
        self.hand_made()
        self.wallets()
        self.measure()
        self.beta6_split()
        self.coinbase()
        self.write_table()
        if getattr(self, 'big', None):
            m, o = self.big['member'][1], self.big['optrue'][1]
            print('    the block of member inputs connects %.1f %% %s than the OP_TRUE block (bound: at most 10 %% slower)' % (
                abs(100.0 * (m - o) / o), 'slower' if m > o else 'faster'))
            if os.getenv('PQ_SHARED_BOUND_REPORT_ONLY') == '1':
                print('    PQ_SHARED_BOUND_REPORT_ONLY=1 (CI, a shared runner): the bound is reported, not asserted')
            else:
                assert m <= 1.10 * o, 'the block of member inputs connects %.0f %% slower than the OP_TRUE block (at most 10 %%): %r' % (
                    100.0 * (m - o) / o, self.big)

    def below_and_reorg(self):
        print('1. below PQREADY refused by every line; a reorganisation to below it empties the mempool')
        coins = self.fund([self.a.spk] * 2)
        self.generate(PQ_H - 2 - self.nodes[0].getblockcount())
        tx = self.shared(coins, self.a, branch=PQREADY_BRANCH_ID)
        self.verdict([tx], 'a shared spend in block %d, below PQREADY' % (PQ_H - 1), BAD_OPCODE)
        self.generate(1)
        assert_equal(self.nodes[0].getblockcount(), PQ_H - 1)
        txid = self.nodes[0].sendrawtransaction(v.tx_hex(tx))
        assert_equal([t['hash'] for t in self.nodes[0].getblocktemplate()['transactions']], [txid])
        low = self.nodes[0].getblockhash(PQ_H - 1)
        self.nodes[0].invalidateblock(low)
        assert_equal(self.nodes[0].getrawmempool(), [])
        print('    the reorganisation to %d drops the shared spend from the mempool and the template' % (PQ_H - 2))
        self.nodes[0].reconsiderblock(low)
        assert_equal(self.nodes[0].getblockcount(), PQ_H - 1)
        self.verdict([tx], 'the same in block %d, the first of PQREADY' % PQ_H)

    def hand_made(self):
        print('2. hand-made blocks, the same verdict on every line')
        for key, count in ((self.a, 2), (self.a, 10), (self.a, 50), (self.slh, 10)):
            self.verdict([self.shared(self.fund([key.spk] * count), key)], 'a shared group of %d %s coins' % (
                count, 'Falcon' if key.scheme == FALCON else 'SLH-DSA'))
        coins = self.fund([self.a.spk] * 10)
        bad = self.shared(coins, self.a)
        script = bad.vin[0].scriptSig
        bad.vin[0].scriptSig = script[:10] + bytes([script[10] ^ 1]) + script[11:]
        self.verdict([bad], 'a damaged leader', FALSE)
        bad.vin[0].scriptSig = b''
        self.verdict([bad], 'an empty leader', GROUP)
        tx, spent = self.spend(coins[:2])
        msg = pqshared.ordinary_digest(tx, 0, self.a.spk, spent[0][0], signing_branch_id(self.nodes[0]))
        tx.vin[0].scriptSig = pq.pq_scriptsig(self.a.pk, pq.falcon_sign(self.a.sk, msg) + bytes([pq.SIGHASH_ALL]))
        self.verdict([tx], 'an ordinary signature does not lead: checked against the shared message', FALSE)
        bad.vin[0].scriptSig = script
        self.verdict([bad], 'the group with its leader restored')

    def wallets(self):
        print('3. each wallet makes the spend, the other node mines it')
        for maker, miner, signatures in ((0, 1, 1), (1, 0, 10)):
            node = self.nodes[maker]
            address = node.getnewaddress('', 'pq')
            spk = bytes.fromhex(node.validateaddress(address)['scriptPubKey'])
            self.fund([spk] * 10)
            res = z_mergetoaddress_call(node, [address], node.getnewaddress('', 'pq'), None, 0)
            txid = wait_and_assert_operationid_status(node, res['opid'], timeout=600)
            hex_ = node.gettransaction(txid)['hex']
            tx = node.decoderawtransaction(hex_)
            assert_equal(sum(1 for i in tx['vin'] if i['scriptSig']['hex']), signatures)
            self.nodes[miner].sendrawtransaction(hex_)
            self.generate(1, miner)
            assert_equal(self.nodes[1 - miner].getrawtransaction(txid, 1)['confirmations'], 1)
            print('    node %d (%d signatures), mined by node %d: same tip and UTXO set' % (maker, signatures, miner))

    # -- 6. measurements

    def connect_ms(self, node, block_hex):
        """The time node 1 takes to connect `block_hex` (submitblock, measured here), in ms."""
        start = time.time()
        assert_equal(node.submitblock(block_hex), None)
        return (time.time() - start) * 1000

    def measure(self):
        print('6. measured on %s, %s' % (platform.machine(), platform.platform()))
        n0, n1 = self.nodes
        for kind, scheme in (('pq', 'Falcon'), ('pqslh', 'SLH-DSA')):
            for count in (1, 10, 50):
                for node, share in ((n0, 1), (n1, 0)):
                    address = node.getnewaddress('', kind)
                    spk = bytes.fromhex(node.validateaddress(address)['scriptPubKey'])
                    self.fund([spk] * count)
                    res = z_mergetoaddress_call(node, [address], node.getnewaddress('', kind), None, 0)
                    op = wait_and_assert_operationid_status_result(node, res['opid'], timeout=1200)
                    txid, sign_ms = op['result']['txid'], op['execution_secs'] * 1000     # building and signing, in the node
                    hex_ = node.gettransaction(txid)['hex']
                    fee = VALUE * count - int(Decimal(str(node.decoderawtransaction(hex_)['vout'][0]['value'])) * COIN)
                    other = n1 if node is n0 else n0
                    node.generate(1)
                    raw = node.getblock(node.getbestblockhash(), 0)
                    ms = self.connect_ms(other, raw)
                    self.lines.block(raw, None, 'a merge of %d %s coins' % (count, scheme))
                    self.rows.append((scheme, count, share, len(hex_) // 2, fee, sign_ms, ms))
                    print('    %s %2d coins -pqsharesigs=%d: %6d bytes, fee %6d, signing %8.1f ms, connect %7.1f ms' %
                          self.rows[-1])
        self.lines.same_state(n0)
        if self.options.measure_big:
            self.big_blocks()

    def bench_connect_ms(self, slot, action):
        """Run `action`, then read the "Connect total" of the block it connected from node `slot`'s -debug=bench log:
        ConnectBlock alone, without the RPC, the block's reading and the mempool."""
        log = os.path.join(self.options.tmpdir, 'node%d' % slot, 'regtest', 'debug.log')
        with open(log, encoding='utf8', errors='replace') as f:
            f.seek(0, 2)
            at = f.tell()
        action()
        time.sleep(0.5)
        with open(log, encoding='utf8', errors='replace') as f:
            f.seek(at)
            found = [float(m.group(1)) for m in re.finditer(r'- Connect total: ([0-9.]+)ms', f.read())]
        assert_equal(len(found), 1)
        return found[0]

    def median_connect_ms(self, node, bh, raw, runs=5):
        """The median of `runs` connects of the tip block `bh` at node 1 (-debug=bench): submitblock, then
        invalidateblock and reconsiderblock again."""
        times = [self.bench_connect_ms(1, lambda: assert_equal(node.submitblock(raw), None))]
        for _ in range(runs - 1):
            node.invalidateblock(bh)
            times.append(self.bench_connect_ms(1, lambda: node.reconsiderblock(bh)))
            assert_equal(node.getbestblockhash(), bh)
        return sorted(times)[len(times) // 2]

    def big_blocks(self):
        """About 1.9 MB of member inputs (41 bytes each) against the same count of P2SH OP_TRUE inputs (43 bytes each)."""
        count = 45000
        n0 = self.nodes[0]
        op_true = bytes([0x51])
        p2sh = bytes([0xa9, 0x14]) + hash160(op_true) + bytes([0x87])
        value = 1000
        made = {}
        for label, script in (('member', self.a.spk), ('optrue', p2sh)):
            coins = []
            for part in range(3):
                n = count // 3
                cb, gbt = template_coinbase(n0)
                total = cb.vout[0].nValue
                cb.vout = [CTxOut(value, script)] * n + [CTxOut(total - value * n, cb.vout[0].scriptPubKey)]
                cb.rehash()
                self.verdict([], '%d %s outputs in one coinbase' % (n, label), coinbase=cb, gbt=gbt)
                coins += [((cb.hash, i), value, script) for i in range(n)]
            made[label] = coins
        self.generate(100)
        out = [(value * count - 10 * COIN // 100, v.node_spk(n0))]
        shared = self.shared(made['member'], self.a, outputs=out)
        plain, _ = self.spend(made['optrue'], out)
        for i in range(len(plain.vin)):
            plain.vin[i].scriptSig = bytes([0x01]) + op_true
        plain.rehash()
        times = {}
        for label, tx in (('member', shared), ('optrue', plain)):
            cb, gbt = template_coinbase(n0)
            res, bh = mine_block_raw(n0, [v.tx_hex(tx)], coinbase=cb, gbt=gbt)
            assert_equal(res, None)
            raw = n0.getblock(bh, 0)
            times[label] = (len(raw) // 2, self.median_connect_ms(self.nodes[1], bh, raw))
            self.lines.block(raw, None, 'the %s block' % label)
            print('    a block of %d %s inputs: %d bytes, connected in %.1f ms (median of 5)' % (count, label, times[label][0], times[label][1]))
        self.big = times         # judged at the end of the test, after the other legs ran

    # -- 5. the network split

    def beta6_split(self):
        binary = os.getenv('YCASHD_BETA6')
        if not binary:
            skip_leg('beta6', 'YCASHD_BETA6 is not set (a 6.25.0-beta6 ycashd)')
            return
        print('5. a 6.25.0-beta6 node beside the new ones')
        slot = 3
        initialize_datadir(self.options.tmpdir, slot)
        old = start_node(slot, self.options.tmpdir, strip_args(self.node_args(0), Y6_ONLY), binary=binary)
        n0 = self.nodes[0]
        refused = None
        for h in range(1, n0.getblockcount() + 1):
            answer = old.submitblock(n0.getblock(n0.getblockhash(h), 0))
            if answer is not None:
                refused = (h, answer)
                break
        assert refused is not None, 'the beta6 node took every block'
        assert_equal(refused[0], PQ_H)                 # block PQ_H holds the first shared spend
        assert_equal(old.getbestblockhash(), n0.getblockhash(PQ_H - 1))
        connect_nodes(old, 0)
        time.sleep(5)
        scores = [(p['addr'], p.get('banscore')) for p in old.getpeerinfo()]
        banned = [b['address'] for b in old.listbanned()]
        print('    beta6 refuses block %d (%s), stays at %d %s; peers and scores %r; banned %r' % (
            refused[0], refused[1], old.getblockcount(), old.getbestblockhash(), scores, banned))
        assert_equal(old.getbestblockhash(), n0.getblockhash(PQ_H - 1))
        self.beta6 = (refused, old.getblockcount(), scores, banned)
        stop_node(old, slot)

    # -- 4. coinbase under the shielding rule

    def coinbase(self):
        print('4. coinbase coins of one address, restarted with -regtestshieldcoinbase')
        for i in range(2):
            stop_node(self.nodes[i], i)
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i, shield=True)) for i in range(2)]
        if self.lines.dd is not None:
            stop_node(self.lines.dd, 2)
            self.lines.dd = start_node(2, self.options.tmpdir, strip_args(self.node_args(0, shield=True), Y6_ONLY),
                                       binary=os.getenv('YCASH_DD_YCASHD'))
        n0 = self.nodes[0]
        assert n0.getblockcount() < STEP1 - 110, n0.getblockcount()
        address = n0.getnewaddress('', 'pq')
        spk = bytes.fromhex(n0.validateaddress(address)['scriptPubKey'])
        coins = []
        for _ in range(4):
            cb, gbt = template_coinbase(n0)
            cb.vout[0].scriptPubKey = spk
            cb.rehash()
            self.verdict([], 'a coinbase to the wallet\'s Falcon address', coinbase=cb, gbt=gbt)
            coins.append(((cb.hash, 0), cb.vout[0].nValue, spk))
        signer = Key(FALCON, bytes(range(48)))
        # The wallet's key is not ours: the hand-made cases use coinbase coins of the test's own key.
        own = []
        for _ in range(2):
            cb, gbt = template_coinbase(n0)
            cb.vout[0].scriptPubKey = signer.spk
            cb.rehash()
            self.verdict([], 'a coinbase to the test\'s Falcon key', coinbase=cb, gbt=gbt)
            own.append(((cb.hash, 0), cb.vout[0].nValue, signer.spk))
        self.generate(100)
        young_cb, gbt = template_coinbase(n0)
        young_cb.vout[0].scriptPubKey = spk
        young_cb.rehash()
        self.verdict([], 'one more coinbase to the wallet\'s address, immature: z_shieldcoinbase leaves it', coinbase=young_cb, gbt=gbt)
        z = n0.z_getnewaddress('sapling')
        res = n0.z_shieldcoinbase(address, z, None, 0)
        txid = wait_and_assert_operationid_status(n0, res['opid'], timeout=600)
        hex_ = n0.gettransaction(txid)['hex']
        tx = n0.decoderawtransaction(hex_)
        assert_equal(len(tx['vout']), 0)
        assert_equal(sum(1 for i in tx['vin'] if i['scriptSig']['hex']), 1)
        assert_equal(len(tx['vin']), 4)
        self.verdict([hex_], 'z_shieldcoinbase of four mature coinbase coins of one address: one signature, no transparent output')
        assert n0.getblockcount() < STEP1 - 3, n0.getblockcount()
        self.verdict([self.shared(own, signer)], 'below step 1: a group of two mature coinbase coins, a transparent output',
                     MUST_SHIELD)
        cb, gbt = template_coinbase(n0)
        cb.vout[0].scriptPubKey = signer.spk
        cb.rehash()
        self.verdict([], 'a coinbase to the test\'s key', coinbase=cb, gbt=gbt)
        young = ((cb.hash, 0), cb.vout[0].nValue, signer.spk)
        self.generate(1)
        # The maturity is asked first, input by input: the young coin is the first input.
        self.verdict([self.shared([young] + own, signer)], 'a group of three coinbase coins, the first too young', IMMATURE)
        self.generate(STEP1 - 1 - n0.getblockcount())
        self.verdict([self.shared(own, signer)], 'from step 1 (%d), where a post-quantum coinbase coin needs no shielding: '
                     'the two mature coins, a transparent output' % STEP1)
        assert_equal(n0.getblockcount(), STEP1)

    def write_table(self):
        lines = ['| Scheme | Coins | -pqsharesigs | Bytes | Fee (zat) | Signing (ms) | Connect (ms) |',
                 '|---|---:|---:|---:|---:|---:|---:|']
        lines += ['| %s | %d | %d | %d | %d | %.1f | %.1f |' % r for r in self.rows]
        if getattr(self, 'big', None):
            m, o = self.big['member'], self.big['optrue']
            lines.append('')
            lines.append('ConnectBlock, the median of 5 (-debug=bench "Connect total"): a block of 45,000 member inputs (%d bytes) in %.1f ms; one of 45,000 P2SH OP_TRUE inputs (%d bytes) '
                         'in %.1f ms: %.1f %%.' % (m[0], m[1], o[0], o[1], 100.0 * m[1] / o[1]))
        lines.append('')
        lines.append('Machine: %s, %s.' % (platform.machine(), platform.platform()))
        text = '\n'.join(lines)
        print(text)
        if self.options.table:
            with open(self.options.table, 'w') as f:
                f.write(text + '\n')


if __name__ == '__main__':
    SharedCrossLineTest().main()
