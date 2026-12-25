#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Relay of shared post-quantum signatures (doc/pqready.md, "Shared signatures: relay policy").

  node 0      relay policy enforced (-acceptnonstdtxn=0)
  node 1      regtest's default: standardness is not required
  both        PQREADY at PQ, first use at H (-pqfeaturesuseheight); connected to each other

  below H     a shared spend is refused by both mempools with pq-shared-signature-not-yet, code 64, ban score 0, by RPC
              and from a peer, also with a leader that is not standard; a block that holds one is accepted; a spend signed
              one by one, and a malformed group, get the answers they had before; a shared spend of a disconnected block does
              not return to the mempool
  tip H - 1   the next block is H: the same shared spend is accepted and relayed; 100 coins of one address count 20
              policy sigops; a leader with an extra push and a malformed group are bad-txns-nonstandard-inputs on node 0, and
              refused by the script check behind a P2SH input with an unknown redeem script
  reorganise  back at tip H - 2 the mempools keep the shared spends; the template of block H - 1 holds none of them and
              the one of block H holds them all

The groups are signed by the framework (test_framework/pqshared.py). Falcon keys and signatures need a C compiler
(test_framework/pq.py). Without one the test prints SKIP; CI refuses a SKIP.

    ZCASHD=<ycashd> python qa/rpc-tests/pq_shared_relay.py --portseed=<n> --tmpdir=<dir>
"""

import time

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import NetworkThread, NodeConn, mininode_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, connect_nodes_bi, nuparams, p2p_port, signing_branch_id, start_nodes, sync_blocks,
)
from test_framework import pq
from test_framework import pqshared
from test_framework import vault as v
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, mine_block_raw, wif_to_secret
from tx_expiry_helper import TestNode
from yugen_strip import msg_rawtx

PQ = 116                # PQREADY
H = 124                 # first use
PROTO = 270400
VALUE = 2000000
FEE = 60000
FALCON, SLH = pq.SCHEME_FN_DSA_512, pq.SCHEME_SLH_DSA_SHA2_128S

NOT_YET = 'pq-shared-signature-not-yet'
NONSTANDARD_INPUTS = 'bad-txns-nonstandard-inputs'
GROUP = 'mandatory-script-verify-flag-failed (OP_CHECKPQSIG shared signature group not valid)'
CLEANSTACK = 'non-mandatory-script-verify-flag (unknown error)'
REJECT_INVALID, REJECT_NONSTANDARD = 16, 64
UNKNOWN_REDEEM = bytes([0x51, 0x75, 0x51])      # OP_1 OP_DROP OP_1: no known type, no signature


class Key:
    def __init__(self, scheme, seed48):
        self.scheme = scheme
        self.pk, self.sk = pq.keygen(scheme, seed48)
        self.spk = pq.pqpkh_script_of(scheme, self.pk)


class Probe(TestNode):
    """A peer that keeps every `reject` message it receives."""
    def __init__(self):
        super().__init__()
        self.rejects = []

    def on_reject(self, conn, message):
        self.rejects.append(message)


def wait_for(what, condition, seconds=60):
    deadline = time.time() + seconds
    while not condition():
        assert time.time() < deadline, 'not reached in %d s: %s' % (seconds, what)
        time.sleep(0.2)


class PQSharedRelayTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'

    def setup_network(self, split=False):
        args = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ), '-pqfalconheight=0', '-pqfeaturesuseheight=%d' % H]
        self.nodes = start_nodes(2, self.options.tmpdir, extra_args=[args + ['-acceptnonstdtxn=0'], args])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    # -- blocks

    def mine_to(self, height):
        self.nodes[0].generate(height - self.nodes[0].getblockcount())
        sync_blocks(self.nodes)
        assert_equal(self.nodes[1].getblockcount(), height)

    def block(self, txs):
        """A hand-made block with `txs` on node 0's tip: its verdict, None if both nodes have it as their tip."""
        answer, block_hash = mine_block_raw(self.nodes[0], [v.tx_hex(tx) for tx in txs])
        if answer is None:
            sync_blocks(self.nodes)
            assert_equal(self.nodes[1].getbestblockhash(), block_hash)
        return answer

    def template(self, i=0):
        return [t['hash'] for t in self.nodes[i].getblocktemplate()['transactions']]

    def entry(self, i=0):
        return self.nodes[i].getblockchaininfo()['pqfeatures']['sharedsignatures']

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
        assert_equal(self.block([tx]), None)
        txid = n.getblock(n.getbestblockhash())['tx'][1]
        return [((txid, i), VALUE, s) for i, s in enumerate(scripts)]

    def spend(self, coins):
        """An unsigned transaction and the (value, script) of its coins."""
        spent = [(value, script) for _outpoint, value, script in coins]
        outputs = [(sum(value for value, _ in spent) - FEE, v.node_spk(self.nodes[0]))]
        return v.make_tx([(txid, i, 0xffffffff) for (txid, i), _value, _script in coins], outputs), spent

    def share(self, tx, spent, key):
        pqshared.sign_group(tx, spent, key.spk, key.scheme, key.pk, key.sk, PQREADY_BRANCH_ID, processes=4)
        return tx

    def shared(self, coins, key):
        tx, spent = self.spend(coins)
        return self.share(tx, spent, key)

    def one_by_one(self, coins, key):
        tx, spent = self.spend(coins)
        for i in range(len(coins)):
            msg = pqshared.ordinary_digest(tx, i, key.spk, spent[i][0], PQREADY_BRANCH_ID)
            tx.vin[i].scriptSig = pq.pq_scriptsig(key.pk, pq.sign(key.scheme, key.sk, msg, 4) + bytes([pq.SIGHASH_ALL]))
        return tx

    def extra_push(self, coins, key):
        """A valid group whose leader has one push more than a post-quantum spend has."""
        tx = self.shared(coins, key)
        tx.vin[0].scriptSig = b'\x00' + tx.vin[0].scriptSig
        return tx

    def malformed(self, coins, key):
        """The signature on the second input: no group."""
        tx = self.shared(coins, key)
        tx.vin[0].scriptSig, tx.vin[1].scriptSig = tx.vin[1].scriptSig, tx.vin[0].scriptSig
        return tx

    def behind_p2sh(self, coins, key):
        """A valid group behind an input that spends P2SH(UNKNOWN_REDEEM), coins[0]."""
        tx = self.shared(coins, key)
        tx.vin[0].scriptSig = bytes([len(UNKNOWN_REDEEM)]) + UNKNOWN_REDEEM
        return tx

    # -- the mempool's answers

    def rpc(self, i, tx):
        """The refusal of node i by RPC as (code, reason); the transaction ID if it takes `tx`."""
        try:
            return self.nodes[i].sendrawtransaction(v.tx_hex(tx))
        except JSONRPCException as e:
            code, reason = e.error['message'].split(': ', 1)
            return int(code), reason

    def peer(self, i, tx):
        """The `reject` of node i to a peer that sends `tx` as (code, reason); None if there is none."""
        probe = self.probes[i]
        with mininode_lock:
            before = len(probe.rejects)
        probe.send_message(msg_rawtx(bytes.fromhex(v.tx_hex(tx))))
        probe.sync_with_ping(timeout=60)
        with mininode_lock:
            rejects = probe.rejects[before:]
        assert not probe.conn_closed, 'node %d closed the connection' % i
        assert len(rejects) <= 1, rejects
        return (rejects[0].code, rejects[0].reason.decode()) if rejects else None

    def no_score(self):
        """No peer of either node has a ban score, and nobody is banned."""
        for n in self.nodes:
            assert_equal([p['banscore'] for p in n.getpeerinfo()], [0, 0, 0])   # the other node twice, the probe
            assert_equal(n.listbanned(), [])

    def in_pools(self, txids, present=True):
        for i, n in enumerate(self.nodes):
            wait_for('mempool of node %d %s %r' % (i, 'has' if present else 'lacks', txids),
                     lambda: all((t in n.getrawmempool()) == present for t in txids))

    # -- cases

    def run_test(self):
        pq.falcon_set_build_dir(self.options.tmpdir)
        if not pq.falcon_signer_available():
            print('SKIP: no C compiler for the optional Falcon signer (pq.falcon_signer_available)')
            return
        n0, n1 = self.nodes
        self.next_coinbase = 1
        a, b = Key(FALCON, bytes(range(48))), Key(FALCON, bytes(range(1, 49)))
        slh = Key(SLH, bytes(range(48)))

        self.mine_to(PQ - 8)
        assert 'pqfeatures' in n0.getblockchaininfo()
        assert_equal(self.entry(), {'height': PQ, 'useheight': H, 'nextblock': False})
        c = self.fund([a.spk] * 16 + [b.spk] * 6 + [slh.spk] * 2 + [v.p2sh_script(UNKNOWN_REDEEM)] + [a.spk] * 2)
        hundred = self.fund([a.spk] * 100)
        first, in_block, pushed, bad, second, late, mixed_a, pushed_late = (c[2 * i:2 * i + 2] for i in range(8))
        singly, singly_late, with_b = c[16:18], c[18:20], c[20:22]
        slh_coins, behind = c[22:24], c[24:27]

        self.probes = [Probe(), Probe()]
        for i, probe in enumerate(self.probes):
            probe.add_connection(NodeConn('127.0.0.1', p2p_port(i), self.nodes[i], probe, 'regtest', PROTO))
        NetworkThread().start()
        for probe in self.probes:
            probe.wait_for_verack()

        print('Below PQREADY a shared spend is refused as not yet usable')
        self.mine_to(PQ - 2)
        tx_first = self.shared(first, a)
        for i in (0, 1):
            assert_equal(self.rpc(i, tx_first), (REJECT_NONSTANDARD, NOT_YET))
        self.mine_to(PQ)

        print('From PQREADY and below the first-use height: refused with %s, ban score 0' % NOT_YET)
        assert_equal(self.entry(), {'height': PQ, 'useheight': H, 'nextblock': False})
        tx_pushed, tx_bad = self.extra_push(pushed, a), self.malformed(bad, a)
        for i in (0, 1):
            for tx in (tx_first, tx_pushed):                   # asked before standardness: one answer on both nodes
                assert_equal(self.rpc(i, tx), (REJECT_NONSTANDARD, NOT_YET))
                assert_equal(self.peer(i, tx), (REJECT_NONSTANDARD, NOT_YET))
        self.no_score()
        assert_equal((n0.getrawmempool(), n1.getrawmempool()), ([], []))

        print('What has no group gets the answer it had before')
        assert_equal(self.rpc(0, tx_bad), (REJECT_NONSTANDARD, NONSTANDARD_INPUTS))
        assert_equal(self.rpc(1, tx_bad), (REJECT_INVALID, GROUP))
        tx_singly = self.one_by_one(singly, b)
        txid_singly = self.rpc(0, tx_singly)
        assert_equal(len(txid_singly), 64)
        self.in_pools([txid_singly])
        assert_equal(self.template(), [txid_singly])

        print('A block with a shared spend is valid below the first-use height')
        tx_in_block = self.shared(in_block, a)
        assert_equal(self.block([tx_in_block]), None)
        assert_equal(n0.getblockcount(), PQ + 1)
        assert_equal(len(n1.getblock(n1.getbestblockhash())['tx']), 2)
        assert_equal(n0.getrawmempool(), [txid_singly])

        print('That block disconnected: its shared spend does not return to the mempool')
        tip = n0.getbestblockhash()
        txid_in_block = n0.getblock(tip)['tx'][1]
        for n in self.nodes:
            n.invalidateblock(tip)
            assert_equal(n.getblockcount(), PQ)
            assert_equal(n.getrawmempool(), [txid_singly])
        for i in (0, 1):
            assert_equal(self.rpc(i, tx_in_block), (REJECT_NONSTANDARD, NOT_YET))
        self.no_score()

        print('Tip H - 2: still refused')
        self.mine_to(H - 2)
        assert_equal(n0.getrawmempool(), [])
        assert_equal(self.entry(), {'height': PQ, 'useheight': H, 'nextblock': False})
        for i in (0, 1):
            assert_equal(self.rpc(i, tx_first), (REJECT_NONSTANDARD, NOT_YET))
            assert_equal(self.peer(i, tx_first), (REJECT_NONSTANDARD, NOT_YET))
        self.no_score()

        print('Tip H - 1, one block later: accepted and relayed')
        self.mine_to(H - 1)
        for i in (0, 1):
            assert_equal(self.entry(i), {'height': PQ, 'useheight': H, 'nextblock': True})
        txid_first = self.rpc(0, tx_first)
        assert_equal(len(txid_first), 64)
        self.in_pools([txid_first])                            # node 1 has it from node 0
        tx_second = self.shared(second, a)
        assert_equal(self.peer(1, tx_second), None)            # from a peer of node 1, on to node 0
        tx_slh = self.shared(slh_coins, slh)
        txid_slh = self.rpc(1, tx_slh)
        tx_mixed, spent = self.spend([mixed_a[0], with_b[0], mixed_a[1], with_b[1]])
        txid_mixed = self.rpc(0, self.share(self.share(tx_mixed, spent, a), spent, b))   # two groups
        txid_hundred = self.rpc(0, self.shared(hundred, a))
        tx_second.calc_sha256()
        shared_ids = [txid_first, tx_second.hash, txid_slh, txid_mixed, txid_hundred]
        assert all(len(t) == 64 for t in shared_ids), shared_ids
        self.in_pools(shared_ids)
        assert_equal(len(n0.getrawmempool()), 5)
        txid = self.rpc(1, tx_in_block)                        # the spend of the disconnected block, sent again
        assert_equal(txid, txid_in_block)
        shared_ids.append(txid)
        self.in_pools(shared_ids)

        print('100 coins of one address count 20 policy sigops; two groups 40')
        for i in (0, 1):
            sigops = {t['hash']: t['sigops'] for t in self.nodes[i].getblocktemplate()['transactions']}
            # 20 for each leader, 0 for a member, and 1 for the OP_CHECKSIG of the P2PKH output
            assert_equal(sigops, {txid_first: 21, tx_second.hash: 21, txid_slh: 21, txid_mixed: 41, txid_hundred: 21, txid_in_block: 21})

        print('A leader with an extra push, and a malformed group, are not standard')
        tx_pushed_late = self.extra_push(pushed_late, a)
        for tx in (tx_pushed, tx_pushed_late, tx_bad):
            assert_equal(self.rpc(0, tx), (REJECT_NONSTANDARD, NONSTANDARD_INPUTS))
        assert_equal(self.peer(0, tx_pushed), (REJECT_NONSTANDARD, NONSTANDARD_INPUTS))
        assert_equal(self.rpc(1, tx_bad), (REJECT_INVALID, GROUP))
        self.no_score()

        print('Behind a P2SH input with an unknown redeem script the script check refuses them')
        tx_behind = self.behind_p2sh(behind, a)
        leader = tx_behind.vin[1].scriptSig
        tx_behind.vin[1].scriptSig = b'\x00' + leader
        assert_equal(self.rpc(0, tx_behind), (REJECT_NONSTANDARD, CLEANSTACK))
        tx_behind.vin[1].scriptSig, tx_behind.vin[2].scriptSig = b'', leader
        assert_equal(self.rpc(0, tx_behind), (REJECT_INVALID, GROUP))
        tx_behind.vin[1].scriptSig, tx_behind.vin[2].scriptSig = leader, b''
        txid = self.rpc(0, tx_behind)                          # as signed: accepted
        assert_equal(len(txid), 64)
        shared_ids.append(txid)
        self.in_pools(shared_ids)

        tx_singly_late = self.one_by_one(singly_late, b)
        txid_singly_late = self.rpc(0, tx_singly_late)
        self.in_pools([txid_singly_late])

        print('After a reorganisation to tip H - 2 the mempools keep the shared spends and the template of H - 1 has none')
        tip = n0.getbestblockhash()
        for n in self.nodes:
            n.invalidateblock(tip)
            assert_equal(n.getblockcount(), H - 2)
        for i in (0, 1):
            assert_equal(self.entry(i), {'height': PQ, 'useheight': H, 'nextblock': False})
            assert_equal(sorted(self.nodes[i].getrawmempool()), sorted(shared_ids + [txid_singly_late]))
            assert_equal(self.template(i), [txid_singly_late])
        tx_late = self.shared(late, a)
        for i in (0, 1):
            assert_equal(self.rpc(i, tx_late), (REJECT_NONSTANDARD, NOT_YET))
            assert_equal(self.peer(i, tx_late), (REJECT_NONSTANDARD, NOT_YET))
        self.no_score()

        print('The block at H - 1 holds no shared spend; the template of H holds them all')
        self.mine_to(H - 1)
        assert_equal(n0.getblock(n0.getbestblockhash())['tx'][1:], [txid_singly_late])
        for i in (0, 1):
            assert_equal(self.entry(i)['nextblock'], True)
            assert_equal(sorted(self.nodes[i].getrawmempool()), sorted(shared_ids))
            assert_equal(sorted(self.template(i)), sorted(shared_ids))
        txid_late = self.rpc(1, tx_late)
        self.in_pools([txid_late])
        self.mine_to(H)
        assert_equal(sorted(n1.getblock(n1.getbestblockhash())['tx'][1:]), sorted(shared_ids + [txid_late]))
        assert_equal((n0.getrawmempool(), n1.getrawmempool()), ([], []))
        self.no_score()


if __name__ == '__main__':
    PQSharedRelayTest().main()
