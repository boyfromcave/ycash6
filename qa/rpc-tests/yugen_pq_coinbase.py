#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The Yugen record run under step 2 of the PQREADY coinbase rule (doc/pqready.md, "The coinbase rule";
PQREADY plan PQ-D11): prover pay is coinbase outputs, so from the step 2 height every payee script
of a bundle must be a coinbase-eligible post-quantum script.

TEST-ONLY PROOFS, the harness of yugen_bundle.py: both nodes run with -yugenteststubproofs (regtest
only), the bundles are the helper's `testbundle` (random transfers that decode, a stub proof that
carries the bundle statement), and the pool is funded by one real deposit (yewd-yugen). No System A
or System B proof is made or verified here.

Vault (and so PQREADY and step 1) at 16, Yugen at 32, step 2 at 200 (-pqcoinbaseonlyheight).

  below 200   a bundle with a P2PKH payee is accepted and mined (the record run pays the P2PKH
              script), as before; one with a payee of a post-quantum scheme that is not active
              (FN-DSA-512 here) is refused by the mempool from step 1
              (yugen-bundle-payee-scheme-inactive); the block assembler used below is checked here: a mined block
              whose bundle pays a post-quantum payee is rebuilt by hand around the same bundle with
              a P2PKH payee (the record run's script replaced) and connects
  across 200  node 1 alone takes a P2PKH-payee bundle while its next block is 199; node 0 mines
              199 without it. When block 199 connects on node 1 (the next block is 200) the bundle is
              removed from its mempool, which frees its nullifiers: the corrected bundle over the
              same transfers, with a post-quantum payee, is accepted and mined in block 200
  from 200    a bundle with a post-quantum payee is accepted and mined: every coinbase output of
              value pays a post-quantum script, the last one the payee; a bundle with a P2PKH payee
              is refused by the mempool (yugen-bundle-payee-not-pq); the hand-built block (the same
              assembler, the bundle swapped for its P2PKH-payee twin, the record run's script
              replaced) is refused by consensus with bad-cb-pq-only-output-not-pq; the block the
              node mined reconnects

    ZCASHD=<ycashd> python qa/rpc-tests/yugen_pq_coinbase.py --portseed=<n> --tmpdir=<dir>
"""

import os
import struct
import time
from io import BytesIO

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CBlockHeader
from test_framework.util import (
    assert_equal, connect_nodes_bi, start_node, start_nodes, stop_node, sync_blocks,
)
from test_framework import pq

from yugen_bundle import ARGS, YugenBundleTest, bundle_tx, compact
from yugen_bundle_vb_module import YugenBundleVbModuleTest, dsha, merkle_root, read_compact

STEP2 = 200
PQ_ARGS = list(ARGS) + ['-pqcoinbaseonlyheight=%d' % STEP2]
NOT_PQ = 'bad-cb-pq-only-output-not-pq'
PAYEE_NOT_PQ = 'yugen-bundle-payee-not-pq'
PAYEE_INACTIVE = 'yugen-bundle-payee-scheme-inactive'


def coinbase_outputs(cb):
    """(offset of the output count, [(value, script)], offset after the outputs) of a v4 coinbase."""
    j = 8
    nin, j = read_compact(cb, j)
    assert_equal(nin, 1)
    j += 36
    sl, j = read_compact(cb, j)
    j += sl + 4
    start = j
    nout, j = read_compact(cb, j)
    outs = []
    for _ in range(nout):
        value = struct.unpack('<q', cb[j:j + 8])[0]
        j += 8
        sl, j = read_compact(cb, j)
        outs.append((value, bytes(cb[j:j + sl])))
        j += sl
    return start, outs, j


class YugenPQCoinbaseTest(YugenBundleTest):
    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [PQ_ARGS, PQ_ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def restart_with_miner_address(self, address):
        """Both nodes pay their coinbase to `address` (node 0's): from step 2 no other kind is paid."""
        for i in (0, 1):
            stop_node(self.nodes[i], i)
            self.nodes[i] = start_node(i, self.options.tmpdir,
                                       PQ_ARGS + ['-mineraddress=%s' % address] + (['-minetolocalwallet=0'] if i else []))
        connect_nodes_bi(self.nodes, 0, 1)

    def log(self, i, needle):
        with open(os.path.join(self.options.tmpdir, 'node%d' % i, 'regtest', 'debug.log'), encoding='utf-8', errors='replace') as f:
            return [l for l in f if needle in l]

    def bundle(self, node, seed, payee_spk):
        b, pa, pb = self.make(node, 3, seed, payee_spk.hex())
        return bundle_tx(b), [pa, pb]

    def swap(self, block_hex, good_tx, bad_tx, bad_proofs, old_spk, new_spk):
        """The block `block_hex` (a coinbase and the bundle `good_tx`) with the bundle replaced by `bad_tx` and
        its proofs, and the coinbase's last output, the record run's one output at `old_spk`, paying `new_spk`
        instead (the same value). The merkle root and the proof sidecar redone, the header solved again."""
        raw = bytes.fromhex(block_hex)
        hdr = CBlockHeader()
        hdr.deserialize(BytesIO(raw))
        body = raw[len(hdr.serialize()):]
        ntx, i = read_compact(body, 0)
        assert_equal(ntx, 2)
        good, bad = bytes.fromhex(good_tx), bytes.fromhex(bad_tx)
        rest = body[i:]
        cb = rest[:rest.index(good)]
        start, outs, end = coinbase_outputs(cb)
        assert_equal(outs[-1][1], old_spk)
        assert outs[-1][0] > 0
        outs[-1] = (outs[-1][0], new_spk)
        cb = (cb[:start] + compact(len(outs)) +
              b''.join(struct.pack('<q', val) + compact(len(spk)) + spk for val, spk in outs) + cb[end:])
        hdr.hashMerkleRoot = int.from_bytes(merkle_root([dsha(cb), dsha(bad)]), 'little')
        hdr.sha256 = None
        YugenBundleVbModuleTest.solve(hdr)
        sidecar = compact(1) + dsha(bad)
        sidecar += compact(len(bad_proofs)) + b''.join(compact(len(p)) + p for p in (bytes.fromhex(x) for x in bad_proofs))
        hdr.rehash()
        return (hdr.serialize() + compact(2) + cb + bad + sidecar).hex(), hdr.hash

    def mine_bundle(self, node, tx, proofs, payee_spk, miner_spk=None):
        """Submit, mine, and check the record run: the coinbase's last output pays `payee_spk`."""
        txid = node.submitbundle({'tx': tx, 'proofs': proofs})['txid']
        h = node.generate(1)[0]
        sync_blocks(self.nodes)
        blk = node.getblock(h, 2)
        assert_equal([t['txid'] for t in blk['tx']][1:], [txid])
        outs = blk['tx'][0]['vout']
        assert_equal(outs[-1]['scriptPubKey']['hex'], payee_spk.hex())
        assert outs[-1]['valueZat'] > 0, outs
        if miner_spk is not None:
            assert_equal(outs[0]['scriptPubKey']['hex'], miner_spk.hex())
        return h, blk

    def run_test(self):
        n0, n1 = self.nodes
        self.results = []
        self.reg = self.helper('regroot')
        n0.generate(140)
        sync_blocks(self.nodes)
        self.fund_pool(n0, n1, 5)
        assert n0.yugen_getinfo()['pool_balance_zat'] > 0

        miner_addr = n0.getnewaddress('pqslh')
        miner_spk = bytes.fromhex(n0.validateaddress(miner_addr)['scriptPubKey'])
        pq_payee = bytes.fromhex(n0.validateaddress(n0.getnewaddress('pqslh'))['scriptPubKey'])
        legacy_payee = bytes.fromhex(n0.validateaddress(n0.getnewaddress())['scriptPubKey'])
        assert pq.parse_pqpkh(miner_spk) and pq.parse_pqpkh(pq_payee) and not pq.parse_pqpkh(legacy_payee)
        assert miner_spk != pq_payee
        self.restart_with_miner_address(miner_addr)
        n0, n1 = self.nodes
        assert_equal(n0.getblocktemplate()['pqcoinbase'], {'step': 1, 'step1height': 16, 'step2height': STEP2})

        print('== below step 2: a P2PKH payee is paid, as before')
        tx, proofs = self.bundle(n0, 11, legacy_payee)
        self.mine_bundle(n0, tx, proofs, legacy_payee, miner_spk)
        print('    ACCEPTED  block %d: the record run pays a P2PKH script' % n0.getblockcount())

        # from step 1 (16 here) a coinbase does not pay a post-quantum scheme that is not active (Falcon has no
        # height on this network), so a bundle that names such a payee has no valid block: refused by policy
        falcon_payee = pq.pqpkh_script(pq.SCHEME_FN_DSA_512, bytes(range(32)))
        tx_f, proofs_f = self.bundle(n0, 16, falcon_payee)
        self.refused(n0, tx_f, proofs_f, PAYEE_INACTIVE)
        print('    refused   a bundle with an FN-DSA-512 payee, Falcon not active: %s' % PAYEE_INACTIVE)

        print('== below step 2: the hand-built block (the assembler used at step 2)')
        tx_pq, proofs_pq = self.bundle(n0, 12, pq_payee)
        tx_legacy, proofs_legacy = self.bundle(n0, 12, legacy_payee)     # the same transfers, the other payee
        h, _ = self.mine_bundle(n0, tx_pq, proofs_pq, pq_payee, miner_spk)
        mined = n0.getblock(h, 0)
        block, bhash = self.swap(mined, tx_pq, tx_legacy, proofs_legacy, pq_payee, legacy_payee)
        for n in (n0, n1):          # both leave the mined block for the hand-built one at the same height
            n.invalidateblock(h)
            assert_equal(n.submitblock(block), None)
            assert_equal(n.getbestblockhash(), bhash)
        cb = n0.getblock(bhash, 2)['tx'][0]
        assert_equal(cb['vout'][-1]['scriptPubKey']['hex'], legacy_payee.hex())
        sync_blocks(self.nodes)
        print('    ACCEPTED  block %d, built by hand: the bundle\'s P2PKH-payee twin and a record run paying it' % n0.getblockcount())

        print('== across step 2: a P2PKH-payee bundle in a mempool')
        assert n0.getblockcount() < STEP2 - 2
        n0.generate(STEP2 - 2 - n0.getblockcount())
        sync_blocks(self.nodes)
        # node 1 alone takes it (next block 199); node 0 mines 199 without it
        for peer in n0.getpeerinfo():
            n0.disconnectnode(peer['addr'])
        # disconnectnode only asks: wait until both ends have dropped the link. Otherwise node 1 may still
        # relay the bundle to node 0, and the reconnection below may be skipped (a node does not dial an
        # address it still lists as a peer), which leaves the two apart for good
        wait = time.time() + 30
        while (n0.getpeerinfo() or n1.getpeerinfo()) and time.time() < wait:
            time.sleep(0.2)
        assert not n0.getpeerinfo() and not n1.getpeerinfo()
        tx_x, proofs_x = self.bundle(n1, 13, legacy_payee)
        x = n1.submitbundle({'tx': tx_x, 'proofs': proofs_x})['txid']
        assert x in n1.getrawmempool()
        n0.generate(1)
        assert_equal(n0.getblockcount(), STEP2 - 1)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert x not in n1.getrawmempool(), 'the bundle stayed in node 1\'s mempool when block %d connected' % (STEP2 - 1)
        assert x not in n0.getrawmempool()
        assert_equal(len(self.log(1, 'bundle %s has no valid block at height %d (%s): stale in the mempool' % (x, STEP2, PAYEE_NOT_PQ))), 1)
        print('    removed   from node 1\'s mempool when block %d connected (the next block is %d): %s' % (STEP2 - 1, STEP2, PAYEE_NOT_PQ))
        # its nullifiers are free: the corrected bundle over the same transfers (the same seed) is accepted and mined
        tx_c, proofs_c = self.bundle(n1, 13, pq_payee)
        c = n1.submitbundle({'tx': tx_c, 'proofs': proofs_c})['txid']
        assert c in n1.getrawmempool()
        t = n1.getblocktemplate()
        assert_equal((t['height'], t['pqcoinbase']['step']), (STEP2, 2))
        assert c in [e['hash'] for e in t['transactions']]
        h200 = n1.generate(1)[0]
        sync_blocks(self.nodes)
        assert_equal(n1.getblockcount(), STEP2)
        blk = n1.getblock(h200, 2)
        assert_equal([e['txid'] for e in blk['tx']][1:], [c])
        assert_equal(blk['tx'][0]['vout'][-1]['scriptPubKey']['hex'], pq_payee.hex())
        print('    ACCEPTED  the corrected bundle over the same transfers, with a post-quantum payee, mined in block %d' % STEP2)

        print('== from step 2')
        tx_n, proofs_n = self.bundle(n0, 14, legacy_payee)
        self.refused(n0, tx_n, proofs_n, PAYEE_NOT_PQ)
        print('    refused   a new bundle with a P2PKH payee: %s' % PAYEE_NOT_PQ)
        tx_pq, proofs_pq = self.bundle(n0, 15, pq_payee)
        tx_legacy, proofs_legacy = self.bundle(n0, 15, legacy_payee)
        h, blk = self.mine_bundle(n0, tx_pq, proofs_pq, pq_payee, miner_spk)
        for o in blk['tx'][0]['vout']:
            assert o['valueZat'] == 0 or pq.parse_pqpkh(bytes.fromhex(o['scriptPubKey']['hex'])), o
        assert_equal(len(n0.yugen_getblockdata(blk['height'])['bundles']), 1)
        print('    ACCEPTED  block %d: a bundle with a post-quantum payee; every coinbase output of value is post-quantum' % blk['height'])

        mined = n0.getblock(h, 0)
        block, bhash = self.swap(mined, tx_pq, tx_legacy, proofs_legacy, pq_payee, legacy_payee)
        n0.invalidateblock(h)
        before = n0.getbestblockhash()
        assert_equal(n0.submitblock(block), NOT_PQ)
        assert_equal(n0.getbestblockhash(), before)
        print('    refused   block %d, built by hand, paying the prover at a P2PKH script: %s' % (blk['height'], NOT_PQ))
        n0.reconsiderblock(h)
        assert_equal(n0.getbestblockhash(), h)
        n0.generate(1)
        sync_blocks(self.nodes)
        assert_equal(n0.yugen_getinfo()['root'], n1.yugen_getinfo()['root'])
        print('    the mined block reconnects and both nodes agree at height %d' % n0.getblockcount())


if __name__ == '__main__':
    YugenPQCoinbaseTest().main()
