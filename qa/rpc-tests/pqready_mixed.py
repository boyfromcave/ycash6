#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
PQREADY and Vault on one regtest chain shared by one ycashd and one koganyd (the mixed-line
harness, ``KOGANY_BIN``): PQREADY at 200 - gap, Vault at 200.

    --gap=10   an epoch of ten blocks under 50515231, then Vault
    --gap=1    a one-block PQREADY epoch
    --gap=0    PQREADY and Vault at the same height (both -nuparams given)
    --gap=0 --implied   the Vault height alone (ycashd's regtest implies PQREADY there)

At each boundary both nodes are asked for ``getblockchaininfo`` (``consensus`` and ``upgrades``), and
both are given, each through its own ``sendrawtransaction``:

- a TX_PQPKH spend with SLH-DSA and one with FN-DSA-512 signed for the branch ID of the next block:
  both accept, and the block that holds them (mined by ycashd; inside an epoch also one solved from
  koganyd's ``getblocktemplate``) is accepted by both;
- the same spends signed for the neighbouring epochs' IDs: both refuse, as a transaction and as the
  only transaction of a block.

The script records every answer verbatim (``--record=<file>``, JSON) and fails at the end if the two
nodes gave a different verdict anywhere, named a different branch ID, or ended on different tips.
It needs ``KOGANY_BIN``: the one ycashd has no other peer.

    KOGANY_BIN=<koganyd> KOGANY_PEER=0 ZCASHD=<ycashd> python qa/rpc-tests/pqready_mixed.py \\
        --srcdir=<src> --portseed=<n> --gap=<n> [--implied] --record=<file>
"""

import json
import os
import socket
import time
from decimal import Decimal
from io import BytesIO

from test_framework import kogany
from test_framework import pq
from test_framework import vault as v
from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CBlock, CTransaction
from test_framework.util import (
    PQREADY_BRANCH_ID, VAULT_BRANCH_ID, assert_equal, bytes_to_hex_str, hex_str_to_bytes, nuparams, start_nodes,
)
from test_framework.vault_harness import ACTIVATION
from test_framework.yellowback_util import POOL_WIFS, YCASH_UPGRADE_ARGS, address_of, template_coinbase
from pqready_then_vault import CANOPY, NAMES, PKH, PQReadyThenVaultTest, hx

# koganyd builds a block template only with a miner address (test_framework/kogany.py koganyd_config)
os.environ.setdefault('KOGANY_MINER_ADDRESS', address_of(POOL_WIFS[0]))

ACCEPT, REFUSE = 'accept', 'refuse'
DUPLICATE = ('already in mempool', 'already-in-mempool', 'already in the mempool', 'AlreadyInMempool', 'duplicate',
             'already exists', 'InMempool')


def plain(x):
    return json.loads(json.dumps(x, default=str))


class PQReadyMixedTest(PQReadyThenVaultTest):

    def __init__(self):
        super().__init__()
        self.num_nodes = 1

    def add_options(self, parser):
        parser.add_option('--gap', dest='gap', default=10, type='int', help='0, 1, or 8 and more')
        parser.add_option('--implied', dest='implied', default=False, action='store_true',
                          help='with --gap=0: give the Vault height alone')
        parser.add_option('--record', dest='record', default=None, help='write the answers here (JSON)')

    def node_args(self, i):
        gap = self.options.gap
        assert gap in (0, 1) or gap >= 8
        assert not self.options.implied or gap == 0
        self.pq_h = ACTIVATION - gap
        self.falcon_h = self.pq_h
        heights = [] if self.options.implied else [nuparams(PQREADY_BRANCH_ID, self.pq_h)]
        return list(YCASH_UPGRADE_ARGS) + heights + [nuparams(VAULT_BRANCH_ID, ACTIVATION), '-pqfalconheight=%d' % self.falcon_h]

    def setup_network(self, split=False):
        self.nodes = start_nodes(1, self.options.tmpdir, extra_args=[self.node_args(0)])
        self.is_network_split = False
        self.sync_all()

    # ------------------------------------------------------------------ the two nodes

    @property
    def follower(self):
        m = kogany.current()
        return m.followers[0] if m.active else None

    def ask(self, name, call):
        """``(verdict, text)`` of one sendrawtransaction-like call."""
        try:
            r = call()
            return ACCEPT, plain(r)
        except JSONRPCException as e:
            msg = e.error.get('message') if isinstance(e.error, dict) else str(e.error)
            if any(d in str(msg) for d in DUPLICATE):
                return ACCEPT, 'already known: %s' % msg
            return REFUSE, msg
        except socket.timeout:
            return 'timeout', '%s: no answer' % name

    def note_disagreement(self, what, cxx, kog):
        self.rec['disagreements'].append({'what': what, 'ycashd': cxx, 'koganyd': kog})
        print('    DISAGREEMENT %s: ycashd %r, koganyd %r' % (what, cxx, kog))

    def probe(self, stage, hex_, label, expected, kogany_first=False):
        """Give ``hex_`` to both nodes; record both answers."""
        f = self.follower
        row = {'stage': stage, 'what': label, 'expected': expected}
        order = ['koganyd', 'ycashd'] if kogany_first else ['ycashd', 'koganyd']
        for name in order:
            if name == 'koganyd':
                if f is None:
                    continue
                row[name] = self.ask(name, lambda: f.rpc.with_timeout(45).sendrawtransaction(hex_))
            else:
                row[name] = self.ask(name, lambda: self.node.sendrawtransaction(hex_))
        self.rec['probes'].append(row)
        print('    %-7s %s' % (expected, label))
        for name in ('ycashd', 'koganyd'):
            if name in row:
                print('            %-8s %s: %s' % (name, row[name][0], row[name][1]))
                if row[name][0] != expected:
                    self.note_disagreement('%s: %s (expected %s)' % (stage, label, expected), row.get('ycashd'), row.get('koganyd'))

    def block_probe(self, stage, hexes, label):
        """A block of exactly ``hexes`` on the tip, to both nodes; both must refuse it."""
        f = self.follower
        cb, gbt = template_coinbase(self.node)
        block = CBlock()
        block.nVersion = gbt['version']
        block.hashPrevBlock = int(gbt['previousblockhash'], 16)
        block.hashBlockCommitments = int(gbt['finalsaplingroothash'], 16)
        block.nTime = gbt['curtime']
        block.nBits = int(gbt['bits'], 16)
        block.vtx = [cb]
        for h in hexes:
            tx = CTransaction()
            tx.deserialize(BytesIO(hex_str_to_bytes(h)))
            block.vtx.append(tx)
        block.hashMerkleRoot = block.calc_merkle_root()
        block.solve()
        block_hex = bytes_to_hex_str(block.serialize())
        tip = self.node.getbestblockhash()
        row = {'stage': stage, 'what': 'block: ' + label, 'expected': REFUSE}
        r = self.node.submitblock(block_hex)
        row['ycashd'] = (ACCEPT if r in (None, 'duplicate') else REFUSE, plain(r))
        if f is not None:
            try:
                prop = f.rpc.getblocktemplate({'mode': 'proposal', 'data': block_hex})
            except (OSError, JSONRPCException) as e:
                prop = 'proposal error: %s' % e
            try:
                r = f.rpc.submitblock(block_hex)
            except JSONRPCException as e:
                r = 'error: %s' % (e.error,)
            time.sleep(1)
            moved = f.rpc.getbestblockhash() != tip
            row['koganyd'] = (ACCEPT if moved else REFUSE, 'submitblock: %s; proposal: %s' % (plain(r), plain(prop)))
        self.rec['probes'].append(row)
        print('    refuse  block: %s' % label)
        for name in ('ycashd', 'koganyd'):
            if name in row:
                print('            %-8s %s: %s' % (name, row[name][0], row[name][1]))
                if row[name][0] != REFUSE:
                    self.note_disagreement('%s: block: %s' % (stage, label), row.get('ycashd'), row.get('koganyd'))
        assert_equal(self.node.getbestblockhash(), tip)

    def snapshot(self, stage):
        f = self.follower
        info = self.node.getblockchaininfo()
        snap = {'stage': stage,
                'ycashd': {'blocks': info['blocks'], 'bestblockhash': info['bestblockhash'],
                           'consensus': plain(info['consensus']), 'upgrades': plain(info['upgrades'])}}
        if f is not None:
            k = f.rpc.getblockchaininfo()
            snap['koganyd'] = {'blocks': k['blocks'], 'bestblockhash': k['bestblockhash'],
                               'consensus': plain(k.get('consensus')), 'upgrades': plain(k.get('upgrades'))}
            for key in ('blocks', 'bestblockhash', 'consensus'):
                if snap['ycashd'][key] != snap['koganyd'][key]:
                    self.note_disagreement('%s: getblockchaininfo.%s' % (stage, key), snap['ycashd'][key], snap['koganyd'][key])
            snap['upgrades_equal'] = snap['ycashd']['upgrades'] == snap['koganyd']['upgrades']
        self.rec['snapshots'].append(snap)
        print('  [%s] tip %d %s' % (stage, info['blocks'], info['bestblockhash']))
        for name in ('ycashd', 'koganyd'):
            if name in snap:
                s = snap[name]
                ups = ', '.join('%s %s@%s %s' % (b, u.get('name'), u.get('activationheight'), u.get('status'))
                                for b, u in s['upgrades'].items() if b in (hx(PQREADY_BRANCH_ID), hx(VAULT_BRANCH_ID)))
                print('            %-8s consensus %s; %s' % (name, json.dumps(s['consensus'], sort_keys=True), ups))
        return snap

    def spends(self, branch, i):
        """The SLH-DSA and the Falcon spend of the i-th outputs, signed for ``branch``."""
        out = [self.pq_spend(self.pqs[i], branch)]
        if self.fal:
            out.append(self.falcon_spend(self.fal[i], branch))
        return out

    def mine_ycashd(self, stage, txids):
        [bh] = self.mine()                     # sync point: the follower reaches the tip
        blk = self.node.getblock(bh)
        for t in txids:
            assert t in blk['tx'], 'ycashd block %s lacks %s' % (bh, t)
        self.rec['blocks'].append({'stage': stage, 'miner': 'ycashd', 'height': blk['height'], 'hash': bh, 'txs': len(blk['tx'])})
        print('    block %d %s mined by ycashd (%d tx)' % (blk['height'], bh, len(blk['tx'])))
        return bh

    def mine_koganyd(self, stage, txids):
        """A block solved from koganyd's own template, submitted to koganyd; ycashd takes it from the wire."""
        f = self.follower
        if f is None:
            return self.mine_ycashd(stage, txids)
        row = {'stage': stage, 'miner': 'koganyd'}
        try:
            deadline = time.time() + 30
            while True:
                t = f.rpc.getblocktemplate()
                have = {x['hash'] for x in t['transactions']}
                if all(x in have for x in txids) or time.time() > deadline:
                    break
                time.sleep(1)
            row['template_txs'] = len(t['transactions'])
            row['template_has_spends'] = all(x in have for x in txids)
            block, bh = kogany.solve_template(t)
            r = f.rpc.submitblock(block)
            row.update({'height': t['height'], 'hash': bh, 'koganyd_submitblock': plain(r)})
            deadline = time.time() + 30
            while self.node.getbestblockhash() != bh and time.time() < deadline:
                time.sleep(0.5)
            row['ycashd_from_wire'] = self.node.getbestblockhash() == bh
            if not row['ycashd_from_wire']:
                row['ycashd_submitblock'] = plain(self.node.submitblock(block))
            row['ycashd_accepted'] = self.node.getbestblockhash() == bh
        except (JSONRPCException, AssertionError, OSError) as e:
            row['error'] = str(getattr(e, 'error', e))
        self.rec['blocks'].append(row)
        print('    koganyd-built block: %s' % json.dumps(row, sort_keys=True))
        if row.get('error') or not row.get('ycashd_accepted'):
            if not row.get('error'):
                self.note_disagreement('%s: the block solved from koganyd\'s template' % stage, row.get('ycashd_submitblock'), row.get('koganyd_submitblock'))
            return self.mine_ycashd(stage + ' (ycashd instead)', [x for x in txids if x in self.node.getrawmempool()])
        from test_framework.util import sync_blocks
        sync_blocks(self.nodes)
        self.sync_model()
        blk = self.node.getblock(bh)
        row['txs'] = len(blk['tx'])
        for x in txids:
            if x not in blk['tx']:
                row.setdefault('missing', []).append(x)
        return bh

    def epoch(self, stage, cur, wrong, i, block_wrong, miner):
        """The next block is in ``cur``'s epoch: the wrong IDs are refused, ``cur``'s spends are mined."""
        self.snapshot(stage)
        for w in wrong:
            for hex_, label in self.spends(w, i):
                self.probe(stage, hex_, label, REFUSE)
                if w in block_wrong:        # SLH-DSA and FN-DSA-512, one block each
                    self.block_probe(stage, [hex_], label)
        txids = []
        for hex_, label in self.spends(cur, i):
            self.probe(stage, hex_, label, ACCEPT, kogany_first=(miner == 'koganyd'))
            txids.append(v.tx_txid(v.tx_from_hex(hex_)))
        # every accepted spend is in both mempools before the block (relay, either way)
        f = self.follower
        deadline = time.time() + 30
        while time.time() < deadline:
            mine = set(self.node.getrawmempool())
            theirs = set(f.rpc.getrawmempool()) if f is not None else mine
            if all(t in mine and t in theirs for t in txids):
                break
            time.sleep(0.5)
        self.rec['mempools'].append({'stage': stage, 'spends': txids, 'ycashd': sorted(self.node.getrawmempool()),
                                     'koganyd': sorted(f.rpc.getrawmempool()) if f is not None else None})
        return (self.mine_koganyd if miner == 'koganyd' else self.mine_ycashd)(stage, txids)

    # ------------------------------------------------------------------ the test

    def run_test(self):
        try:
            self.run_mixed()
        finally:
            if self.options.record:
                with open(self.options.record, 'w', encoding='utf8') as fh:
                    json.dump(self.rec, fh, indent=1, sort_keys=True)

    def run_mixed(self):
        gap, pq_h = self.options.gap, self.pq_h
        f = self.follower
        assert f is not None, 'pqready_mixed.py needs KOGANY_BIN (a koganyd follower)'
        self.rec = {'gap': gap, 'implied': self.options.implied, 'pqready_height': pq_h, 'vault_height': ACTIVATION,
                    'ycashd_args': self.node_args(0), 'mixed': f is not None,
                    'snapshots': [], 'probes': [], 'blocks': [], 'mempools': [], 'disagreements': []}
        if f is not None:
            with open(f.conf, encoding='utf8') as fh:
                self.rec['koganyd_toml'] = fh.read()
        print('PQREADY at %d%s, Vault at %d, Falcon at %d; koganyd follower: %s'
              % (pq_h, ' (implied)' if self.options.implied else '', ACTIVATION, self.falcon_h, f is not None))
        self.model = v.VaultModel(activation_height=ACTIVATION)
        self.model_hashes = {}
        pq.falcon_set_build_dir(self.options.tmpdir)
        self.falcon = pq.falcon_keygen(bytes(range(48))) if pq.falcon_signer_available() else None
        self.fal = []
        self.rec['falcon_signer'] = self.falcon is not None

        self.mine_to(pq_h - 30)
        self.split_coins(40, Decimal('2'))
        self.pqs = self.pay(PKH, 8)
        self.mine()
        if self.falcon:
            self.falcon_pkh = pq.pqpkh_script(pq.SCHEME_FN_DSA_512, pq.key_hash(pq.SCHEME_FN_DSA_512, self.falcon[0]))
            self.fal = self.pay(self.falcon_pkh, 8)
        self.mine_to(pq_h - 2)

        first = PQREADY_BRANCH_ID if gap > 0 else VAULT_BRANCH_ID
        other = VAULT_BRANCH_ID if gap > 0 else PQREADY_BRANCH_ID

        print('A. Canopy epoch, the next block is %d' % (self.tip() + 1))
        self.snapshot('A canopy')
        for hex_, label in self.spends(first, 0) + self.spends(CANOPY, 0):
            self.probe('A canopy', hex_, label, REFUSE)
        self.block_probe('A canopy', [self.spends(first, 0)[0][0]], 'SLH-DSA spend signed for %s' % NAMES[first])
        self.mine()

        print('B. the next block is %d, the %s activation block' % (pq_h, 'PQREADY' if gap else 'PQREADY and Vault'))
        self.epoch('B first-block', first, [CANOPY, other], 0, [CANOPY, other], 'ycashd')
        self.snapshot('B after block %d' % pq_h)

        i = 1
        if gap >= 8:
            print('C. inside the PQREADY epoch, the next block is %d' % (self.tip() + 1))
            self.epoch('C inside-pqready', PQREADY_BRANCH_ID, [VAULT_BRANCH_ID], i, [], 'koganyd')
            i += 1
            self.mine_to(ACTIVATION - 1)
        if gap > 0:
            assert_equal(self.tip(), ACTIVATION - 1)
            print('D. the next block is %d, the Vault activation block' % ACTIVATION)
            self.epoch('D vault-block', VAULT_BRANCH_ID, [PQREADY_BRANCH_ID, CANOPY], i, [PQREADY_BRANCH_ID], 'ycashd')
            i += 1
            self.snapshot('D after block %d' % ACTIVATION)

        print('E. inside the Vault epoch, the next block is %d' % (self.tip() + 1))
        self.epoch('E inside-vault', VAULT_BRANCH_ID, [PQREADY_BRANCH_ID], i, [PQREADY_BRANCH_ID], 'koganyd')
        self.mine(2)
        final = self.snapshot('F final')

        tip = self.tip()
        if f is not None:
            for h in range(tip + 1):
                a, b = self.node.getblockhash(h), f.rpc.getblockhash(h)
                if a != b:
                    self.note_disagreement('block hash at height %d' % h, a, b)
                    break
            self.rec['chain_equal_to'] = tip
            assert_equal(final['ycashd']['bestblockhash'], final['koganyd']['bestblockhash'])
            self.rec['harness_stats'] = plain(kogany.current().stats)
        self.rec['final_tip'] = [tip, self.node.getbestblockhash()]
        assert not self.rec['disagreements'], '%d disagreement(s): %s' % (
            len(self.rec['disagreements']), json.dumps(self.rec['disagreements'], indent=1))
        print('pqready_mixed OK (gap %d%s): tip %d %s' % (gap, ', implied' if self.options.implied else '', tip, self.rec['final_tip'][1]))


if __name__ == '__main__':
    PQReadyMixedTest().main()
