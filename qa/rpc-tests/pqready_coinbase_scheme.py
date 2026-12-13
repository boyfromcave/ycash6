#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The PQREADY coinbase rule and a registered scheme that is not active (doc/pqready.md, "Cross-line contract"):
from step 1 a coinbase output that carries value may not pay a post-quantum script whose scheme is not active
at the block's height, `bad-cb-pq-scheme-inactive`; before step 1 nothing changes.

Regtest with -regtestshieldcoinbase, PQREADY at 5.

  node 0   step 1 at 20, FN-DSA-512 (Falcon) from 130, step 2 at 150
  node 1   step 1 at 6, step 2 at 8, no Falcon height: the scheme is never active
  node 2   a miner with an FN-DSA-512 -mineraddress (node 0's schedule), and start-up refusals

- before step 1 (node 0, block 6) a coinbase paying a Falcon script is valid, as it was; the node's own
  RPCs do not build one (getcoinbasetemplatefor and a template for an FN-DSA-512 -mineraddress refuse:
  the coin could not be spent until Falcon is active);
- from step 1 a block whose coinbase pays a Falcon script any value is refused, alone or beside a valid
  output; a Falcon output of value zero is not examined; an SLH-DSA coinbase is valid throughout;
- the Falcon coin mined at 6 matures at 106: its spend to a transparent output is refused by the script
  check until Falcon is active, in the mempool and in a block, and is valid in block 130 (the shielding
  exemption is the spend's height and the coin's script; the scheme is the script check's);
- from 130 a Falcon coinbase is valid, getcoinbasetemplatefor pays one, and so through step 2 (150);
- node 1, where Falcon is never active: refused at step 1, and at step 2 the scheme reason is given
  before `bad-cb-pq-only-output-not-pq` whatever the order of the outputs; the wallet's own mining
  address is SLH-DSA; an FN-DSA-512 -mineraddress is refused at start-up.

    ZCASHD=<ycashd> python qa/rpc-tests/pqready_coinbase_scheme.py --portseed=<n> --tmpdir=<dir>
"""

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import CTxOut
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, assert_start_raises_init_error, bitcoind_processes, bytes_to_hex_str,
    hex_str_to_bytes, nuparams, start_node, stop_node,
)
from test_framework import pq
from test_framework import vault as v
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, template_coinbase

FEE = 100000
PQ_H = 5
STEP1, FALCON_H, STEP2 = 20, 130, 150
INACTIVE = 'bad-cb-pq-scheme-inactive'
NOT_PQ = 'bad-cb-pq-only-output-not-pq'
MUST_SHIELD = 'bad-txns-coinbase-spend-has-transparent-outputs'

K1 = v.pq_owner_secret('pqready-coinbase-scheme-k1')
K1_SPK = pq.pqpkh_script_of(pq.SCHEME_SLH_DSA_SHA2_128S, bytes(K1)[32:64])


class PQReadyCoinbaseSchemeTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.cache_behavior = 'clean'

    def node_args(self, i, extra=None):
        base = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-regtestshieldcoinbase']
        if i == 1:
            base += ['-pqcoinbaseheight=6', '-pqcoinbaseonlyheight=8']
        else:
            base += ['-pqcoinbaseheight=%d' % STEP1, '-pqfalconheight=%d' % FALCON_H, '-pqcoinbaseonlyheight=%d' % STEP2]
        return base + list(extra or [])

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i)) for i in range(3)]
        self.is_network_split = False

    def coinbase_block(self, node, outs, txs=None):
        cb, gbt = template_coinbase(node)
        total = sum(o.nValue for o in cb.vout)
        weight = sum(w for w, _ in outs)
        values = [total * w // weight for w, _ in outs]
        values[0] += total - sum(values)
        cb.vout = [CTxOut(val, bytes(spk)) for val, (_, spk) in zip(values, outs)]
        cb.rehash()
        result, bh = mine_block_raw(node, txs or [], coinbase=cb, gbt=gbt)
        return result, bh, '%064x' % cb.sha256, values

    def accept(self, node, outs, label, txs=None):
        height = node.getblockcount() + 1
        result, bh, txid, values = self.coinbase_block(node, outs, txs)
        assert_equal(result, None, label)
        assert_equal(node.getbestblockhash(), bh)
        print('    ACCEPTED  block %d: %s' % (height, label))
        return txid, values

    def refuse(self, node, outs, label, reason):
        best = node.getbestblockhash()
        result, _, _, _ = self.coinbase_block(node, outs)
        assert_equal(result, reason, label)
        assert_equal(node.getbestblockhash(), best)
        print('    refused   block %d: %s: %s' % (node.getblockcount() + 1, label, result))

    def rpc_error(self, fn, expected, label):
        try:
            fn()
        except JSONRPCException as e:
            assert expected in e.error['message'], '%s: expected %r, got %r' % (label, expected, e.error['message'])
            print('    refused   %s: %s' % (label, e.error['message'][:200]))
            return e.error['message']
        raise AssertionError('%s: no error' % label)

    def mine_to(self, node, height):
        n = height - node.getblockcount()
        assert n >= 0, (height, node.getblockcount())
        if n:
            node.generate(n)

    def run_test(self):
        node, never, miner = self.nodes
        tmp = self.options.tmpdir

        # A Falcon key of the test's own where the optional signer builds; else a key hash nothing can spend.
        falcon_key = pq.falcon_keygen(bytes(range(48))) if pq.falcon_signer_available() else None
        if falcon_key:
            falcon_pk, falcon_sk = falcon_key
            falcon_spk = pq.pqpkh_script_of(pq.SCHEME_FN_DSA_512, falcon_pk)
        else:
            print('SKIP the FN-DSA-512 spend: no C compiler for the optional Falcon signer (pq.falcon_signer_available)')
            falcon_spk = pq.pqpkh_script(pq.SCHEME_FN_DSA_512, bytes(range(32)))
        assert_equal(bytes_to_hex_str(falcon_spk)[-4:], '52c2')
        falcon_addr = node.decodescript(bytes_to_hex_str(falcon_spk))['addresses'][0]
        assert falcon_addr.startswith('rqf'), falcon_addr
        t_spk = hex_str_to_bytes(node.validateaddress(node.getnewaddress())['scriptPubKey'])

        def ref(n):
            gbt = n.getblocktemplate()
            return {'previousblockhash': gbt['previousblockhash'], 'txids': [t['hash'] for t in gbt['transactions']]}

        print('== before step 1 (node 0): nothing changes')
        self.mine_to(node, PQ_H)
        coin_txid, vals = self.accept(node, [(1, falcon_spk)], 'a coinbase paying an FN-DSA-512 script, Falcon not active')
        coin = (coin_txid, vals[0])
        self.rpc_error(lambda: node.getcoinbasetemplatefor(falcon_addr, ref(node)),
                       "Address type cannot receive a coinbase at height %d: pq (the address's signature scheme is not active at that height)" % (node.getblockcount() + 1),
                       'getcoinbasetemplatefor an FN-DSA-512 address (policy below step 1)')
        # the node's own miner: a post-quantum -mineraddress is paid from PQREADY, and only an active scheme
        stop_node(miner, 2)
        self.nodes[2] = miner = start_node(2, tmp, self.node_args(0, ['-mineraddress=%s' % falcon_addr, '-minetolocalwallet=0']))
        self.rpc_error(lambda: miner.generate(1), 'pq-coinbase-miner-address: the post-quantum -mineraddress is paid from height %d (the PQREADY upgrade); the next block is 1' % PQ_H,
                       'generate with a post-quantum -mineraddress below PQREADY')
        stop_node(miner, 2)
        self.nodes[2] = miner = start_node(2, tmp, self.node_args(0))
        miner.generate(PQ_H)
        stop_node(miner, 2)
        self.nodes[2] = miner = start_node(2, tmp, self.node_args(0, ['-mineraddress=%s' % falcon_addr, '-minetolocalwallet=0']))
        msg = self.rpc_error(lambda: miner.generate(1), 'pq-coinbase-miner-address: the signature scheme of the post-quantum -mineraddress is not active at height %d' % (PQ_H + 1),
                             'generate with an FN-DSA-512 -mineraddress, Falcon not active')
        assert '`getnewaddress pqslh`' in msg, msg
        self.rpc_error(lambda: miner.getblocktemplate(), 'pq-coinbase-miner-address', 'getblocktemplate, the same node')
        assert_equal(miner.getblockcount(), PQ_H)
        stop_node(miner, 2)
        bitcoind_processes.pop(2, None)

        print('== step 1 (node 0): a coinbase does not pay a scheme that is not active')
        self.mine_to(node, STEP1 - 2)
        self.accept(node, [(1, falcon_spk)], 'the same at %d, the last block before step 1' % (STEP1 - 1))
        assert_equal(node.getblocktemplate()['pqcoinbase']['step'], 1)
        self.refuse(node, [(1, falcon_spk)], 'an FN-DSA-512 coinbase', INACTIVE)
        self.refuse(node, [(1000, K1_SPK), (1, falcon_spk)], 'SLH-DSA miner and a small FN-DSA-512 output', INACTIVE)
        self.refuse(node, [(1, falcon_spk), (1000, K1_SPK)], 'the same, the FN-DSA-512 output first', INACTIVE)
        self.refuse(node, [(1, t_spk), (1, falcon_spk)], 'a P2PKH and an FN-DSA-512 output', INACTIVE)
        self.accept(node, [(1, K1_SPK), (0, falcon_spk)], 'SLH-DSA miner and an FN-DSA-512 output of value zero')
        assert_equal(node.getblockcount(), STEP1)
        self.accept(node, [(1, t_spk)], 'a legacy coinbase (the grace period)')
        self.refuse(node, [(1, falcon_spk)], 'an FN-DSA-512 coinbase', INACTIVE)
        self.rpc_error(lambda: node.getcoinbasetemplatefor(falcon_addr, ref(node)), 'signature scheme is not active',
                       'getcoinbasetemplatefor an FN-DSA-512 address')

        print('== the Falcon coin mined before step 1: spent only once Falcon is active')
        self.mine_to(node, FALCON_H - 3)
        spend = None
        if falcon_key:
            tx = v.make_tx([(coin[0], 0, v.SEQUENCE_FINAL)], [(coin[1] - FEE, t_spk)])
            tx.vin[0].scriptSig = pq.pq_scriptsig_from_pushes(
                pq.pq_sign_input(tx, 0, falcon_spk, coin[1], PQREADY_BRANCH_ID, falcon_sk, scheme=pq.SCHEME_FN_DSA_512, pk=falcon_pk))
            spend = v.tx_hex(tx)
            try:
                node.sendrawtransaction(spend)
                raise AssertionError('a Falcon spend was accepted before Falcon is active')
            except JSONRPCException as e:
                assert MUST_SHIELD not in e.error['message'] and 'script' in e.error['message'].lower(), e.error['message']
                print('    refused   the mature coin (mined at %d) -> transparent, next block %d: %s' % (PQ_H + 1, node.getblockcount() + 1, e.error['message']))
            best = node.getbestblockhash()
            result, _ = mine_block_raw(node, [spend])
            assert result is not None and result != 'duplicate', result
            assert_equal(node.getbestblockhash(), best)
            print('    refused   block %d holding it: %s' % (node.getblockcount() + 1, result))
        self.refuse(node, [(1, falcon_spk)], 'an FN-DSA-512 coinbase at %d' % (FALCON_H - 2), INACTIVE)
        self.mine_to(node, FALCON_H - 1)
        if spend:
            txid = node.sendrawtransaction(spend)
            print('    ACCEPTED  the same spend, next block %d (Falcon active)' % FALCON_H)
        self.accept(node, [(1, falcon_spk)], 'an FN-DSA-512 coinbase, Falcon active' + (', holding the spend' if spend else ''),
                    txs=[spend] if spend else None)
        assert_equal(node.getblockcount(), FALCON_H)
        if spend:
            assert_equal(node.getrawtransaction(txid, 1)['confirmations'], 1)
        res = node.getcoinbasetemplatefor(falcon_addr, ref(node))
        assert_equal(res['addresstype'], 'pq')
        print('    getcoinbasetemplatefor pays the FN-DSA-512 address at %d' % (FALCON_H + 1))

        print('== step 2 (node 0), Falcon active')
        self.mine_to(node, STEP2 - 1)
        self.refuse(node, [(1, t_spk), (1, falcon_spk)], 'a P2PKH and an FN-DSA-512 output', NOT_PQ)
        self.accept(node, [(1, falcon_spk), (1, K1_SPK)], 'FN-DSA-512 and SLH-DSA outputs')
        assert_equal(node.getblockcount(), STEP2)

        print('== a network where Falcon is never active (node 1: step 1 at 6, step 2 at 8)')
        never.generate(PQ_H)
        n_spk = hex_str_to_bytes(never.validateaddress(never.getnewaddress())['scriptPubKey'])
        self.refuse(never, [(1, falcon_spk)], 'an FN-DSA-512 coinbase at step 1', INACTIVE)
        self.accept(never, [(1, K1_SPK)], 'an SLH-DSA coinbase')
        self.accept(never, [(1, n_spk)], 'a legacy coinbase')
        assert_equal(never.getblocktemplate()['pqcoinbase'], {'step': 2, 'step1height': 6, 'step2height': 8})
        # the order of the reasons at step 2: the scheme, over every output, before the output test
        self.refuse(never, [(1, n_spk), (1, falcon_spk)], 'P2PKH first, FN-DSA-512 second', INACTIVE)
        self.refuse(never, [(1, falcon_spk), (1, n_spk)], 'FN-DSA-512 first, P2PKH second', INACTIVE)
        self.refuse(never, [(1, falcon_spk)], 'FN-DSA-512 alone', INACTIVE)
        self.refuse(never, [(1, n_spk)], 'P2PKH alone', NOT_PQ)
        self.refuse(never, [(1, n_spk), (0, falcon_spk)], 'P2PKH, and FN-DSA-512 of value zero', NOT_PQ)
        self.accept(never, [(1, K1_SPK), (0, falcon_spk), (0, n_spk)], 'SLH-DSA, and FN-DSA-512 and P2PKH outputs of value zero')
        never.generate(1)
        own = never.getblock(never.getbestblockhash(), 2)['tx'][0]['vout'][0]['scriptPubKey']
        assert own['addresses'][0].startswith('rqs') and own['hex'].endswith('51c2'), own
        print('    ACCEPTED  block %d: the wallet\'s own mining address is SLH-DSA (%s)' % (never.getblockcount(), own['addresses'][0]))
        assert_start_raises_init_error(2, tmp, self.node_args(1, ['-mineraddress=%s' % falcon_addr, '-minetolocalwallet=0']),
                                       'this network has no height for that signature scheme')
        bitcoind_processes.pop(2, None)
        print('    refused   a start with an FN-DSA-512 -mineraddress on a network with no Falcon height')
        self.nodes = self.nodes[:2]


if __name__ == '__main__':
    PQReadyCoinbaseSchemeTest().main()
