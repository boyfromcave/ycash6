#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
beta7 IN-8, the wallet hooks (docs/plans/beta7/sections/00-integration.md §2.6 and IN-8 in the workspace repository).

1. Refusals in every send call. With the multisig address forms on (regtest -pqmultisigforms=1) and the first-use
   height H_U above the chain (-pqfeaturesuseheight), an rqk… address decodes and is refused with pq-multisig-not-yet
   by sendtoaddress, sendmany, z_sendmany,
   z_mergetoaddress, claimswap and refundswap. An rqb… address (Bonsai) decodes nowhere on a node without Bonsai and
   is refused as invalid by the same calls; getnewaddress "pqbonsai" is refused with pqbonsai-not-active, and
   z_importpqkey "3:…" as an unknown scheme, as before.
2. The new records in a wallet file. A co-signer key record ("pqkey2", role 1), a policy ("pqmultisig") and a
   signature counter ("pqsigcount") are written into a wallet by hand (db_dump / db_load). beta7 loads the wallet:
   the co-signer key is the wallet's, the next receive address and the balances are those of the same wallet without
   the records. With YCASHD_BETA6 (a 6.25.0-beta6 ycashd) the same file opens in beta6 with the same balances and next
   receive address, and still holds the records afterwards.
3. Encryption. beta7 encrypting the wallet turns "pqkey2" into "cpqkey2". When beta6 encrypts it, the record stays
   in plain text; beta7 then warns at load and encrypts it at the next walletpassphrase.

    ZCASHD=<ycashd> YCASHD_BETA6=<6.25.0-beta6 ycashd> DB_UTILS=<dir of db_dump, db_load> \\
        python -u qa/rpc-tests/wallet_pq_records.py --srcdir=<src> --tmpdir=<dir>

DB_UTILS defaults to zcutil/bin of this tree, where the depends build puts the BDB 6.2 utilities.
"""

import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    VAULT_BRANCH_ID,
    assert_equal,
    bitcoind_processes,
    connect_nodes_bi,
    initialize_datadir,
    nuparams,
    start_node,
    stop_node,
)
from test_framework.pq_address import FN_DSA, decode_pq_address
from test_framework.yellowback_model import base58check_encode

ACTIVATION = 210
RQK = bytes.fromhex('4c5584')   # 00-integration.md §2.6
RQB = bytes.fromhex('4c5477')
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))


def assert_raises_rpc(substr, fn, *args):
    try:
        fn(*args)
    except JSONRPCException as e:
        assert substr in e.error['message'], 'expected %r in %r' % (substr, e.error['message'])
        return e.error['message']
    raise AssertionError('expected an RPC error containing %r' % substr)


# ---- wallet.dat records, as src/wallet/walletdb.h serializes them ----

def compact_size(n):
    if n < 253:
        return bytes([n])
    if n <= 0xffff:
        return b'\xfd' + struct.pack('<H', n)
    return b'\xfe' + struct.pack('<I', n)


def ser_str(b):
    return compact_size(len(b)) + b


def read_compact(b, i):
    n = b[i]
    if n < 253:
        return n, i + 1
    if n == 253:
        return struct.unpack_from('<H', b, i + 1)[0], i + 3
    return struct.unpack_from('<I', b, i + 1)[0], i + 5


def read_vec(b, i):
    n, i = read_compact(b, i)
    return b[i:i + n], i + n


def db_tool(name):
    d = os.getenv('DB_UTILS', os.path.join(REPO, 'zcutil', 'bin'))
    path = os.path.join(d, name)
    assert os.path.exists(path), 'no %s (set DB_UTILS)' % path
    return path


def wallet_path(tmpdir, i):
    return os.path.join(tmpdir, 'node%d' % i, 'regtest', 'wallet.dat')


def dump_records(tmpdir, i):
    """The wallet's records: a list of (key bytes, value bytes), and the dump's header lines."""
    out = subprocess.check_output([db_tool('db_dump'), '-s', 'main', wallet_path(tmpdir, i)]).decode().splitlines()
    head, recs, data = [], [], []
    in_data = False
    for line in out:
        if line == 'HEADER=END':
            head.append(line)
            in_data = True
            continue
        if line == 'DATA=END':
            break
        if in_data:
            data.append(bytes.fromhex(line.strip()))
        else:
            head.append(line)
    assert len(data) % 2 == 0
    for k in range(0, len(data), 2):
        recs.append((data[k], data[k + 1]))
    return head, recs


def record_types(recs):
    types = {}
    for k, _ in recs:
        n, j = read_compact(k, 0)
        t = k[j:j + n].decode('latin-1')
        types[t] = types.get(t, 0) + 1
    return types


def load_records(tmpdir, i, head, recs):
    """Replace node i's wallet.dat with these records (the node is stopped; its BDB log is removed with it)."""
    path = wallet_path(tmpdir, i)
    text = '\n'.join(head) + '\n' + ''.join(' %s\n %s\n' % (k.hex(), v.hex()) for k, v in recs) + 'DATA=END\n'
    os.remove(path)
    shutil.rmtree(os.path.join(tmpdir, 'node%d' % i, 'regtest', 'database'), ignore_errors=True)
    subprocess.run([db_tool('db_load'), '-c', 'database=main', path], input=text.encode(), check=True)   # the wallet's one named database


class WalletPQRecordsTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = False
        self.beta6 = os.getenv('YCASHD_BETA6')

    def node_args(self, i, beta6=False):
        a = [nuparams(VAULT_BRANCH_ID, ACTIVATION), '-pqfalcon', '-experimentalfeatures', '-developerencryptwallet']
        if i == 0 and not beta6:
            a += ['-pqmultisigforms=1', '-atomicswaps', '-pqfeaturesuseheight=1000']   # H_U above the test's chain
        elif i == 1 and not beta6:
            a += ['-pqmultisigforms=0']   # the forms are on by default since MS-3: this node keeps them off
        return a

    def start(self, i):
        """Node i of the network. Node 0's -atomicswaps load warning (no -txindex) goes to its own stderr file,
        not the test's stderr, which the runner judges."""
        err = open(os.path.join(self.options.tmpdir, 'node%d-stderr.log' % i), 'a') if i == 0 else None
        return start_node(i, self.options.tmpdir, self.node_args(i), stderr=err)

    def setup_network(self, split=False):
        self.nodes = [self.start(i) for i in range(self.num_nodes)]
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    def copy_wallet_node(self, src, dst):
        """Node `dst` becomes a copy of stopped node `src` (chain and wallet)."""
        initialize_datadir(self.options.tmpdir, dst)
        d = os.path.join(self.options.tmpdir, 'node%d' % dst, 'regtest')
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(os.path.join(self.options.tmpdir, 'node%d' % src, 'regtest'), d)

    def view(self, i, binary=None, beta6=False):
        """(balances, next post-quantum receive address) of node i's wallet; stops the node again."""
        n = start_node(i, self.options.tmpdir, self.node_args(i, beta6), binary=binary)
        bal = (n.getbalance(), n.z_gettotalbalance()['transparent'], n.z_gettotalbalance()['total'])
        nxt = n.getnewaddress('pq')
        stop_node(n, i)
        return bal, nxt

    def run_test(self):
        n0, n1 = self.nodes
        self.nodes[0].generate(ACTIVATION - n0.getblockcount() + 1)
        self.sync_all()

        print('refusals: rqk… (multisig, forms on) and rqb… (Bonsai, no Bonsai height) in every send call')
        rqk = base58check_encode(RQK + bytes(range(32)))
        rqb = base58check_encode(RQB + bytes(range(32)))
        assert rqk.startswith('rqk') and rqb.startswith('rqb'), (rqk, rqb)
        v = n0.validateaddress(rqk)
        assert v['isvalid'], v
        assert_equal(n1.validateaddress(rqk)['isvalid'], False)   # forms off: no decoder
        assert_equal(n0.validateaddress(rqb)['isvalid'], False)
        # a P2PKH address of node 0 with a mature coin (the cached chain pays its coinbase to such addresses)
        bal = {}
        for u in n0.listunspent(101):
            if u['spendable'] and not u['address'].startswith('rq') and not n0.validateaddress(u['address'])['isscript']:
                bal[u['address']] = bal.get(u['address'], 0) + u['amount']
        t0 = max(bal, key=lambda a: bal[a])
        assert bal[t0] >= 2, bal
        swap = n0.initiateswap(t0, n0.getnewaddress(), 1, n0.getblockcount() + 20)   # node 0 is both sides; the contract is in the mempool, where claimswap finds it
        for to, text in ((rqk, 'pq-multisig-not-yet'), (rqb, 'Invalid')):
            assert_raises_rpc(text, n0.sendtoaddress, to, 1)
            assert_raises_rpc(text, n0.sendmany, '', {to: 1})
            assert_raises_rpc(text if to == rqk else 'nvalid', n0.z_sendmany, t0, [{'address': to, 'amount': 1}], 1, None, 'AllowFullyTransparent')
            assert_raises_rpc(text if to == rqk else 'nvalid', n0.z_mergetoaddress, [t0], to, None, None, None, None, 'NoPrivacy')
            assert_raises_rpc(text if to == rqk else 'nvalid', n0.claimswap, swap['contract'], swap['contractTxid'], swap['contractVout'], swap['secret'], to)
        n0.generate(20)   # the refund's locktime; the unspent contract output is still found
        for to, text in ((rqk, 'pq-multisig-not-yet'), (rqb, 'nvalid')):
            assert_raises_rpc(text, n0.refundswap, swap['contract'], swap['contractTxid'], swap['contractVout'], to)
        assert_raises_rpc('pqbonsai-not-active', n0.getnewaddress, 'pqbonsai')
        assert_raises_rpc('invalid Bonsai key', n0.z_importpqkey, '3:' + '00' * 60)   # scheme 3 is Bonsai since BZ-3
        r = n0.z_importpqkey('3:0:0:' + '00' * 60, False)   # Bonsai's text form is read (BZ-4); no Bonsai height: no address
        assert_equal((r['scheme'], r['address']), (3, ''))
        # a Falcon address is still paid as before
        falcon = n1.getnewaddress('pq')
        assert_equal(decode_pq_address(falcon)[2], FN_DSA)
        n0.sendtoaddress(falcon, Decimal('0.5'))
        n0.generate(1)
        self.sync_all()

        print('a co-signer key, a policy and a counter written into a wallet by hand')
        # node 1's wallet gets the records; the co-signer key is a Falcon key of node 0's wallet, moved to role 1
        cos = n0.getnewaddress('pq')
        cos_hash = decode_pq_address(cos)[3]
        stop_node(n0, 0)
        stop_node(n1, 1)
        _, recs0 = dump_records(self.options.tmpdir, 0)
        key_id = bytes([FN_DSA]) + cos_hash
        pqkey = [v for k, v in recs0 if k == ser_str(b'pqkey') + key_id]
        assert len(pqkey) == 1, 'the co-signer key is not a pqkey record of node 0'
        val = pqkey[0]
        version, index = struct.unpack_from('<iI', val, 0)
        pk, j = read_vec(val, 8)
        secret, j = read_vec(val, j)
        ctime = struct.unpack_from('<q', val, j)[0]
        assert_equal(hashlib.sha256(bytes([FN_DSA]) + pk).digest(), cos_hash)
        pqkey2 = struct.pack('<iBBI', 1, 1, 0, index) + ser_str(pk) + ser_str(secret) + struct.pack('<q', ctime)
        policy = bytes([1, 1]) + cos_hash
        policy_hash = hashlib.sha256(b'YcashPQMultisig1' + bytes([2]) + policy).digest()
        pqmultisig = struct.pack('<i', 1) + ser_str(policy) + ser_str(b'one seat') + struct.pack('<i', 7)
        counter_id = bytes([3]) + bytes(range(32))
        pqsigcount = struct.pack('<iQB', 1, 5, 1)
        new_recs = [(ser_str(b'pqkey2') + key_id, pqkey2),
                    (ser_str(b'pqmultisig') + policy_hash, pqmultisig),
                    (ser_str(b'pqsigcount') + counter_id, pqsigcount)]

        # copies of node 1: 2 = without the records (the reference), 3 = with them (beta7), 4 = with them (beta6)
        self.copy_wallet_node(1, 2)
        head, recs1 = dump_records(self.options.tmpdir, 1)
        load_records(self.options.tmpdir, 1, head, recs1 + new_recs)
        for i in (3, 4, 5, 6):
            self.copy_wallet_node(1, i)
        ref = self.view(2)
        got = self.view(3)
        assert_equal(got, ref)   # same balances, same next receive address
        n3 = start_node(3, self.options.tmpdir, self.node_args(3))
        v = n3.validateaddress(cos)
        assert_equal((v['isvalid'], v['ismine']), (True, True))   # the co-signer key is the wallet's
        stop_node(n3, 3)
        # The three records are kept (with Bonsai and the forms on, beta7 also writes its own look-ahead keys).
        kept = dict(dump_records(self.options.tmpdir, 3)[1])
        assert all(k in kept for k, _ in new_recs), 'a hand-written record is gone'
        assert_equal(record_types([(k, v) for k, v in kept.items()]).get('pqmultisig'), 1)

        if self.beta6:
            print('6.25.0-beta6 opens the same file: same balances and next receive address, records kept')
            got6 = self.view(4, binary=self.beta6, beta6=True)
            assert_equal(got6, ref)
            kept = dict(dump_records(self.options.tmpdir, 4)[1])
            assert all(k in kept for k, _ in new_recs), 'beta6 dropped a record'
            n4 = start_node(4, self.options.tmpdir, self.node_args(4))   # and beta7 again after it
            assert_equal(n4.validateaddress(cos)['ismine'], True)
            stop_node(n4, 4)
        else:
            print('SKIPPED: the 6.25.0-beta6 legs (set YCASHD_BETA6 to a 6.25.0-beta6 ycashd)')

        print('beta7 encrypts the wallet: pqkey2 becomes cpqkey2')
        n5 = start_node(5, self.options.tmpdir, self.node_args(5))
        n5.encryptwallet('pass5')
        bitcoind_processes[5].wait()
        del bitcoind_processes[5]
        recs5 = dump_records(self.options.tmpdir, 5)[1]
        assert_equal(record_types(recs5).get('pqkey2'), None)   # every pqkey2, the look-ahead keys of beta7 included
        assert (ser_str(b'cpqkey2') + key_id) in dict(recs5)
        n5 = start_node(5, self.options.tmpdir, self.node_args(5))
        assert_equal(n5.validateaddress(cos)['ismine'], True)
        n5.walletpassphrase('pass5', 60)
        assert_equal(n5.getnewaddress('pq'), got[1])   # the receive counter is still the ordinary one
        stop_node(n5, 5)

        if self.beta6:
            print('beta6 encrypts the wallet: the record stays plain; beta7 warns and encrypts it at the next unlock')
            n6 = start_node(6, self.options.tmpdir, self.node_args(6, beta6=True), binary=self.beta6)
            n6.encryptwallet('pass6')
            bitcoind_processes[6].wait()
            del bitcoind_processes[6]
            recs6 = dict(dump_records(self.options.tmpdir, 6)[1])
            assert (ser_str(b'pqkey2') + key_id) in recs6 and record_types(list(recs6.items())).get('cpqkey2') is None
            # beta7's load warnings go to the node's stderr: kept out of the test's own stderr, which the runner judges
            with tempfile.SpooledTemporaryFile(max_size=2**16) as err6:
                n6 = start_node(6, self.options.tmpdir, self.node_args(6), stderr=err6)
                log = open(os.path.join(self.options.tmpdir, 'node6', 'regtest', 'debug.log'), encoding='utf-8', errors='replace').read()
                assert 'post-quantum keys in plain text' in log, 'no warning at load'   # the count includes beta7's look-ahead keys
                n6.walletpassphrase('pass6', 60)
                stop_node(n6, 6)
                err6.seek(0)
                assert 'post-quantum keys in plain text' in err6.read().decode('utf-8', 'replace'), 'no warning on stderr'
            recs6 = dict(dump_records(self.options.tmpdir, 6)[1])
            assert record_types(list(recs6.items())).get('pqkey2') is None and (ser_str(b'cpqkey2') + key_id) in recs6
            with tempfile.SpooledTemporaryFile(max_size=2**16) as err6:
                n6 = start_node(6, self.options.tmpdir, self.node_args(6), stderr=err6)
                assert_equal(n6.validateaddress(cos)['ismine'], True)
                stop_node(n6, 6)
                err6.seek(0)
                assert_equal(err6.read(), b'')   # the record is encrypted now: no warning, nothing else

        # the test framework stops self.nodes at the end
        self.nodes = [self.start(i) for i in range(2)]
        # node 0's stderr holds only its -atomicswaps warning, once per start
        warn = ("Warning: -atomicswaps is enabled without -txindex. Local swaps (where this wallet is the initiator or"
                " participant) work fully, but resolving the status of a historical third-party claim/refund may report"
                " 'unknown'. Enable -txindex if you need to audit swaps this wallet is not a party to.")
        with open(os.path.join(self.options.tmpdir, 'node0-stderr.log'), encoding='utf-8', errors='replace') as f:
            lines = f.read().splitlines()
        assert lines and all(l == warn for l in lines), lines


if __name__ == '__main__':
    WalletPQRecordsTest().main()
