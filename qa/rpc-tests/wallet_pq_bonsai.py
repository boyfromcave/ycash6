#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Bonsai keys in the wallet (plan beta7, Bonsai section 4.3, 4.4 and BZ-4; doc/pq-bonsai.md).

Regtest, PQREADY at 5, Bonsai at 20 (H_B), first use at 30 (H_U). What this checks at every build:

- getnewaddress "pqbonsai" (both argument forms) is REFUSED below H_U, and at and above H_U while
  getblockchaininfo pqfeatures.bonsai.nextblock is false (a build that has not switched Bonsai on: bonsai.md BZ-3);
  and on a second node without a Bonsai height (as on mainnet) at every height;
- "pq" and "pqslh" never give a Bonsai address: their addresses are rqf... / rqs..., scheme 2 / 1;
- the text form of a Bonsai key (3:<mode>:<index>:<seed>) is REFUSED by z_importpqkey while Bonsai is not usable, and
  nothing is added to the wallet;
- an rqb... address is not valid while Bonsai is not usable, and every send call REFUSES to pay it;
- a wallet that holds a Bonsai key ("pqkey2", role 0, a key of the vectors) and its signature counter ("pqsigcount"),
  written into the file by hand (db_dump / db_load, as wallet_pq_records.py), loads with the same balances and next
  receive address as the same wallet without them, keeps both records, and z_exportwallet says what it leaves out
  ("# WARNING: ... Bonsai keys"); with YCASHD_BETA6 (a 6.25.0-beta6 ycashd) beta6 opens the same file with the same
  balances and next receive address and keeps both records.

Where pqfeatures.bonsai.nextblock is true (a build with Bonsai and the wallet hooks of 00-integration.md IN-8), it
also checks: getnewaddress "pqbonsai" gives an rqb... address of scheme 3 in regular mode, validateaddress shows
pqscheme 3, pqschemename "Bonsai" and pqsignatures {used 0, limit 2097152, mode regular, exact true}; and, on node 0
alone, that the coins of one Bonsai address share one signature: z_mergetoaddress of three coins and signrawtransaction
"ALL|PQSHARED" of two make one full input (7,945 bytes) and empty 41-byte members, each transaction is mined, and each
moves the key's count by 1. That branch is reached by a build that switches Bonsai on (BZ-3).

    ZCASHD=<ycashd> [YCASHD_BETA6=<6.25.0-beta6 ycashd>] [DB_UTILS=<dir of db_dump, db_load>] \\
        python qa/rpc-tests/wallet_pq_bonsai.py --portseed=<n> --tmpdir=<dir>
"""

import json
import os
import struct
import time

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
import shutil

from test_framework.util import (
    PQREADY_BRANCH_ID,
    assert_equal,
    connect_nodes_bi,
    initialize_datadir,
    nuparams,
    start_node,
    stop_node,
    wait_and_assert_operationid_status,
    z_mergetoaddress_call,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS
from wallet_pq_records import dump_records, load_records, record_types, ser_str

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))

PQ_H, H_B, H_U = 5, 20, 30
# The vector key "hd-0" of src/test/data/pq_bonsai_vectors.json: its text form and its regtest address.
HD0_TEXT = ('3:0:0:e04b63564201d469ccf1e971527e2893d1d49393f27c91f7b2bc1016093a6afb5efa6af6dced0642c4c628b449871dc2'
            'dfb3b6a000d0dd82e1d1c8e0')
# The input that carries a Bonsai signature (policy PQSpendInputSize(3)); a member input is 41 bytes.
LEADER_BYTES = 7945
HD0_RQB = 'rqb2f56XY1WHfWLDaGk7ros6HMDgMWUmpZMziUinmpqkctgh5Sz2X'


def refused(call, *args):
    """The error message of a call that must fail."""
    try:
        result = call(*args)
    except JSONRPCException as e:
        return e.error['message']
    raise AssertionError('%s%r was accepted: %r' % (call, args, result))


class WalletPQBonsaiTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.cache_behavior = 'clean'
        self.beta6 = os.getenv('YCASHD_BETA6')

    def node_args(self, i):
        base = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ_H), '-pqfalconheight=%d' % PQ_H]
        if i == 0:
            return base + ['-pqbonsaiheight=%d' % H_B, '-pqfeaturesuseheight=%d' % H_U]
        return base   # no Bonsai height, as on mainnet

    def setup_network(self, split=False):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args(i)) for i in range(2)]
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def bonsai_next_block(self, node):
        entry = node.getblockchaininfo().get('pqfeatures', {}).get('bonsai')
        return entry is not None and entry['nextblock']

    def check_refused(self, node, label, has_height=True):
        n = node.getblockcount() + 1
        for args in (('pqbonsai',), ('', 'pqbonsai')):
            msg = refused(node.getnewaddress, *args)
            assert msg.startswith('pqbonsai-not-active'), msg
            print('    refused   getnewaddress%r, next block %d (%s): %s' % (args, n, label, msg[:100]))
        if self.built and has_height:
            # Bonsai switched on (BZ-3), BZ-D9a: with a height the address decodes at every height, a send waits
            # for first use. The key text imports (only getnewaddress waits for H_U, bonsai.md BZ-4).
            got = node.z_importpqkey(HD0_TEXT, False)
            assert_equal((got['scheme'], got['address']), (3, HD0_RQB))
            print('    ACCEPTED  z_importpqkey of a Bonsai key, next block %d (%s)' % (n, label))
            assert_equal(node.validateaddress(HD0_RQB)['isvalid'], True)
            assert_equal(node.z_validateaddress(HD0_RQB)['pqscheme'], 3)
            want = 'pq-bonsai-not-yet'
        else:
            if not self.built:
                msg = refused(node.z_importpqkey, HD0_TEXT, False)
                assert 'pqseed must be' in msg or 'pqbonsai' in msg, msg   # as before beta7 while Bonsai is not built
                print('    refused   z_importpqkey of a Bonsai key, next block %d (%s): %s' % (n, label, msg[:100]))
            assert_equal(node.validateaddress(HD0_RQB)['isvalid'], False)
            assert_equal(node.z_validateaddress(HD0_RQB)['isvalid'], False)
            want = 'nvalid'
        for name, call, args in (('sendtoaddress', node.sendtoaddress, (HD0_RQB, 1)),
                                 ('sendmany', node.sendmany, ('', {HD0_RQB: 1}))):
            msg = refused(call, *args)
            assert want in msg, (name, msg)
            print('    refused   %s to rqb..., next block %d (%s): %s' % (name, n, label, msg[:100]))

    def check_pq_is_not_bonsai(self, node):
        for kind, scheme, prefix in (('pq', 2, 'rqf'), ('pqslh', 1, 'rqs')):
            addr = node.getnewaddress(kind)
            assert addr.startswith(prefix), (kind, addr)
            info = node.validateaddress(addr)
            assert_equal(info['isvalid'], True)
            assert_equal(info.get('pqscheme'), scheme)
            print('    ACCEPTED  getnewaddress %s: %s..., scheme %d' % (kind, addr[:6], scheme))

    def run_test(self):
        node, plain = self.nodes
        node.generate(PQ_H)   # one miner: two chains of equal work would not sync
        self.sync_all()

        # A build that switches Bonsai on decodes rqb... wherever the network has a Bonsai height (BZ-D9a).
        self.built = node.validateaddress(HD0_RQB)['isvalid']
        print('== below the Bonsai height (Bonsai built: %s)' % self.built)
        self.check_refused(node, 'below H_B')
        self.check_pq_is_not_bonsai(node)

        print('== from the Bonsai height to H_U - 1: consensus, not yet first use')
        node.generate(H_B - node.getblockcount())
        assert_equal(self.bonsai_next_block(node), False)
        self.check_refused(node, 'below H_U')

        print('== from H_U')
        node.generate(H_U - 1 - node.getblockcount())
        usable = self.bonsai_next_block(node)
        print('    pqfeatures.bonsai.nextblock: %s' % usable)
        self.sync_all()
        assert_equal(self.bonsai_next_block(plain), False)
        print('== a node without a Bonsai height, at the same tip')
        self.check_refused(plain, 'no Bonsai height', has_height=False)

        if not usable:
            print('== Bonsai is not usable in this build: refused from H_U too')
            self.check_refused(node, 'not switched on')
            self.records_leg()
            return

        print('== Bonsai usable: a new Bonsai address')
        addr = node.getnewaddress('pqbonsai')
        assert addr.startswith('rqb'), addr
        info = node.validateaddress(addr)
        assert_equal(info['pqscheme'], 3)
        assert_equal(info['pqschemename'], 'Bonsai')
        assert_equal(info['pqsignatures'], {'used': 0, 'limit': 2097152, 'mode': 'regular', 'exact': True})
        assert node.getnewaddress('pq').startswith('rqf')
        self.records_leg()
        self.shared_leg(addr)

    # ---- one shared signature for the coins of one Bonsai address (node 0 alone: node 1 has no Bonsai height) ----

    def used(self, addr):
        return self.nodes[0].validateaddress(addr)['pqsignatures']['used']

    def fund(self, addr, count):
        """`count` coins of 1 YEC at addr, confirmed: their outpoints."""
        node = self.nodes[0]
        spk = node.validateaddress(addr)['scriptPubKey']
        coins = []
        for _ in range(count):
            txid = node.sendtoaddress(addr, 1)
            tx = node.decoderawtransaction(node.gettransaction(txid)['hex'])
            coins += [{'txid': txid, 'vout': o['n']} for o in tx['vout'] if o['scriptPubKey']['hex'] == spk]
        node.generate(1)
        assert_equal(len(coins), count)
        return coins

    def mined(self, txid):
        node = self.nodes[0]
        assert txid in node.getrawmempool()
        node.generate(1)
        assert txid in node.getblock(node.getbestblockhash())['tx']

    def check_group(self, hex_, count):
        tx = self.nodes[0].decoderawtransaction(hex_)
        assert_equal(len(tx['vin']), count)
        sigs = [len(i['scriptSig']['hex']) // 2 for i in tx['vin']]
        assert sigs[0] > 7812 and sigs[1:] == [0] * (count - 1), sigs
        # leader: outpoint 36 + scriptSig length (3) + scriptSig + sequence 4; each member 41 bytes
        assert_equal(36 + 3 + sigs[0] + 4, LEADER_BYTES)
        size = len(hex_) // 2
        print('    group of %d: transaction %d bytes, leader input %d bytes, members 41 bytes each' % (count, size, LEADER_BYTES))
        return size

    def shared_leg(self, addr):
        print('== the coins of one Bonsai address share one signature')
        node = self.nodes[0]   # records_leg restarted both nodes unconnected: node 0 mines alone
        node.generate(101)
        dest = node.getnewaddress('pq')

        self.fund(addr, 3)
        before = self.used(addr)
        res = z_mergetoaddress_call(node, [addr], dest, None, 0)
        assert_equal(res['mergingUTXOs'], 3)
        txid = wait_and_assert_operationid_status(node, res['opid'], timeout=600)
        size3 = self.check_group(node.gettransaction(txid)['hex'], 3)
        assert_equal(self.used(addr), before + 1)
        self.mined(txid)
        print('    ACCEPTED  z_mergetoaddress of 3 Bonsai coins: one signature, count %d -> %d, mined' % (before, before + 1))

        coins = self.fund(addr, 2)
        before = self.used(addr)
        raw = node.createrawtransaction(coins, {dest: 1.99})
        signed = node.signrawtransaction(raw, None, None, 'ALL|PQSHARED')
        assert signed['complete'], signed
        size2 = self.check_group(signed['hex'], 2)
        assert_equal(size3, size2 + 41)   # the same shape with one member more
        assert_equal(self.used(addr), before + 1)
        txid = node.sendrawtransaction(signed['hex'])
        self.mined(txid)
        print('    ACCEPTED  signrawtransaction ALL|PQSHARED of 2 Bonsai coins: one signature, count %d -> %d, mined'
              % (before, before + 1))

    # ---- the records of a Bonsai key in a wallet file ----

    def copy_node(self, src, dst):
        initialize_datadir(self.options.tmpdir, dst)
        d = os.path.join(self.options.tmpdir, 'node%d' % dst, 'regtest')
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(os.path.join(self.options.tmpdir, 'node%d' % src, 'regtest'), d)

    def view(self, i, binary=None):
        """(balances, next post-quantum receive address) of node i's wallet; stops the node again."""
        # -maxtipage: the copies start on a tip of the past, and refuse wallet calls while they think they sync
        n = start_node(i, self.options.tmpdir, self.node_args(1) + ['-maxtipage=2000000000'], binary=binary)
        for _ in range(120):   # a node that completes an index at its start refuses wallet calls until it is done
            try:
                tot = n.z_gettotalbalance()
                break
            except JSONRPCException as e:
                if 'reindexing' not in e.error['message']:
                    raise
                time.sleep(0.5)
        bal = (n.getbalance(), tot['transparent'], tot['total'])
        nxt = n.getnewaddress('pq')
        stop_node(n, i)
        return bal, nxt

    def records_leg(self):
        print('== a Bonsai key and its counter in a wallet file, written by hand')
        node, plain = self.nodes
        plain.generate(101)   # a mature coinbase: a balance to compare
        self.sync_all()
        with open(os.path.join(REPO, 'src', 'test', 'data', 'pq_bonsai_vectors.json')) as f:
            row = [k for k in json.load(f)['keys'] if k['name'] == 'hd-0'][0]
        pk, seed, keyhash = bytes.fromhex(row['pk']), bytes.fromhex(row['seed']), bytes.fromhex(row['keyhash'])
        key_id = bytes([3]) + keyhash
        # CPQKey2Record: version 1, role 0 (own), mode 0 (regular), index -1 (imported), pk, seed, time
        pqkey2 = struct.pack('<iBBI', 1, 0, 0, 0xffffffff) + ser_str(pk) + ser_str(seed) + struct.pack('<q', 1700000000)
        pqsigcount = struct.pack('<iQB', 1, 12, 1)   # CPQSigCountRecord: version 1, 12 used, exact
        new_recs = [(ser_str(b'pqkey2') + key_id, pqkey2), (ser_str(b'pqsigcount') + key_id, pqsigcount)]
        for i, n in enumerate(self.nodes):
            stop_node(n, i)   # waits for the process: the copies below need the flushed chain and wallet
        self.nodes = []
        tmp = self.options.tmpdir
        self.copy_node(1, 2)                          # 2: without the records (the reference)
        head, recs = dump_records(tmp, 1)
        load_records(tmp, 1, head, recs + new_recs)   # 1: with them
        self.copy_node(1, 3)                          # 3: with them, for beta6
        types3 = record_types(dump_records(tmp, 3)[1])   # the hand-written records and beta7's own look-ahead keys
        ref = self.view(2)
        got = self.view(1)
        assert_equal(got, ref)
        print('    ACCEPTED  beta7 loads it: balances %s, next receive address as without the records' % (got[0],))
        # Both hand-written records are kept (a build with Bonsai also holds its own look-ahead keys beside them).
        kept = set(k for k, _ in dump_records(tmp, 1)[1])
        assert all(k in kept for k, _ in new_recs), 'a hand-written record is gone'
        # The dump of a node without Bonsai says what it leaves out: never a silently incomplete backup.
        exportdir = os.path.join(tmp, 'export1')
        os.makedirs(exportdir, exist_ok=True)
        n1 = start_node(1, tmp, self.node_args(1) + ['-exportdir=%s' % exportdir])
        path = n1.z_exportwallet('bonsaidump')
        text = open(path, encoding='utf-8').read()
        if self.built:   # BZ-4: the key's line, which z_importwallet reads back
            assert ('pqbonsai=3:0:-1:%s' % seed.hex()) in text, [l for l in text.splitlines() if 'pqbonsai' in l][:5]
            stop_node(n1, 1)
            print('    ACCEPTED  z_exportwallet writes the Bonsai key line')
        else:
            assert '# WARNING: this wallet holds 1 Bonsai keys that this version does not export' in text, text[-600:]
            assert seed.hex() not in text   # the seed is not written in a line that this node cannot read back
            stop_node(n1, 1)
            print('    ACCEPTED  z_exportwallet warns that it leaves the Bonsai key out')
        if self.beta6:
            got6 = self.view(3, binary=self.beta6)
            assert_equal(got6, ref)
            types = record_types(dump_records(tmp, 3)[1])
            assert_equal((types.get('pqkey2'), types.get('pqsigcount')), (types3.get('pqkey2'), types3.get('pqsigcount')))
            kept6 = set(k for k, _ in dump_records(tmp, 3)[1])
            assert all(k in kept6 for k, _ in new_recs), 'beta6 dropped a hand-written record'
            print('    ACCEPTED  6.25.0-beta6 loads it: the same balances and next receive address, both records kept')
        else:
            print('    SKIPPED   the 6.25.0-beta6 leg (set YCASHD_BETA6 to a 6.25.0-beta6 ycashd)')
        self.nodes = [start_node(i, tmp, self.node_args(i)) for i in range(2)]


if __name__ == '__main__':
    WalletPQBonsaiTest().main()
