#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Free movement out of the Yugen pool and the pool cap schedule on regtest (doc/yugen-node.md N-D11;
yugen-spec 0.6.0 §13.3.6, SPEC-226 to SPEC-228).

TEST-ONLY PROOFS, as yugen_bundle_vb.py (-yugenteststubproofs), and a TEST-ONLY CAP SCHEDULE: both nodes
run with -yugentestvaluecap=<300 YEC>,<200>:<21,000,000 YEC> (regtest's supply cannot reach 1,000,000 YEC).

- the schedule: yugen_getinfo.pool_cap_zat is 300 YEC below the raise height; a bundle whose only deposit
  (400 YEC) would pass the cap is refused by the pool (its deposit would be skipped, S3) while the next
  block is below the raise height, and the same deposit is applied in the block at the raise height;
  pool_cap_zat is then 21,000,000 YEC on both nodes;
- free withdrawal: in the very next block one bundled withdrawal takes the whole pool balance (far above
  the 6.23.0-beta4 per-withdrawal maximum's share of such a pool): no maximum, no wait beyond the anchor
  grid, no lock; B is 0 afterwards;
- the withdrawal's output is an ordinary coin at once: it is spent in the next block, and its value is
  shielded to a Sapling address with a stock z_sendmany;
- a pooled bundle's record outputs do not exist until the bundle is mined (they are created by the block,
  for the applied transfers only), so a spend of one is not accepted while the bundle is pooled; a leaf
  withdrawal's outputs are the transaction's own and can be spent from the pool (yugen_wallet.py step 3
  covers that chain: the Sapling leg behind an unconfirmed leaf withdrawal is accepted);
- chainSupply equals the sum of the value pools throughout (ZIP 209 on);
- a reorganisation across the raise height: the block at the raise height is invalidated and reconsidered;
  below it the cap at the tip is the first entry again (pool_cap_next_zat the raised one), the deposit is
  back in the pool, and the reconnected chain has the same pool state on both nodes;
- a state file of another version (6.23.0-beta4 wrote version 1) was written under other rules: the node
  refuses to start on it (its chain is not replayed silently), and -reindex validates every block again
  and arrives at the same state.
"""

import hashlib
import os
import subprocess
import time
from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.util import (
    assert_equal, assert_start_raises_init_error, bitcoind_processes, connect_nodes_bi, start_node, start_nodes,
    stop_node, sync_blocks,
    wait_and_assert_operationid_status,
)
from test_framework.vault import ecdsa_sign_der

from yugen_bundle import ARGS, YUGEN_BRANCH_ID, bundle_tx
from yugen_bundle_vb import COIN, FEE, YugenBundleVbTest, dep_sighash, push, vout

CAP1, RAISE_H, CAP2 = 300 * COIN, 200, 21000000 * COIN
CAP_ARGS = ARGS + ['-yugentestvaluecap=%d,%d:%d' % (CAP1, RAISE_H, CAP2)]
DEPOSIT = 400 * COIN
CHANGE = COIN // 10


class YugenFreeMovementTest(YugenBundleVbTest):
    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [CAP_ARGS, CAP_ARGS])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def deposit_bundle(self, node, coin, value, change_script, seed):
        txid, n, script, secret = coin
        records = [{'vb': -(value - CHANGE), 'vout': vout([(CHANGE, change_script)]),
                    'vin': [{'txid': bytes.fromhex(txid)[::-1].hex(), 'index': n, 'script_sig': ''}]}]
        _, _, _, hashes = self.make_vb(node, records, seed)
        d = dep_sighash(YUGEN_BRANCH_ID, 2, hashes[0], [(bytes.fromhex(txid)[::-1], n)], 0, value, script)
        records[0]['vin'][0]['script_sig'] = (push(ecdsa_sign_der(secret, d) + b'\x01') + push(self.pubkey(secret))).hex()
        b, pa, pb, _ = self.make_vb(node, records, seed)
        return bundle_tx(b), [pa, pb]

    def submit(self, node, tx, proofs):
        try:
            return node.submitbundle({'tx': tx, 'proofs': proofs})['txid'], None
        except JSONRPCException as e:
            return None, e.error['message']

    def check_supply(self, what):
        for i, node in enumerate(self.nodes):
            info = node.getblockchaininfo()
            pools = {p['id']: p['chainValueZat'] for p in info['valuePools']}
            ok = 'yugen' in pools and sum(pools.values()) == info['chainSupply']['chainValueZat']
            self.check('%s: node %d chainSupply == sum of valuePools (yugen %s)' % (what, i, pools.get('yugen')), ok,
                       '' if ok else str((info['chainSupply'], pools)))

    def run_test(self):
        n0, n1 = self.nodes
        self.results = []
        self.reg = self.helper('regroot')
        n0.generate(170)
        sync_blocks([n0, n1])
        assert n0.getbalance() > 420, n0.getbalance()
        coin = self.coin(n0, DEPOSIT // COIN)
        change = bytes.fromhex(n0.validateaddress(n0.getnewaddress())['scriptPubKey'])
        payee_addr = n0.getnewaddress()
        payee = bytes.fromhex(n0.validateaddress(payee_addr)['scriptPubKey'])
        sync_blocks([n0, n1])
        assert n0.getblockcount() + 1 < RAISE_H

        # The schedule below the raise height.
        info = n0.yugen_getinfo()
        self.check('pool_cap_zat is the first entry below the raise height', info['pool_cap_zat'] == CAP1, str(info))
        tx, proofs = self.deposit_bundle(n0, coin, DEPOSIT, change, 71)
        txid, err = self.submit(n0, tx, proofs)
        self.check('below the raise height a deposit past the cap is not applied (S3): the pool refuses the bundle',
                   txid is None and 'bad-yugen-bundle' in err, str(err or txid))

        # The block at the raise height applies it.
        n0.generate(RAISE_H - 1 - n0.getblockcount())
        sync_blocks([n0, n1])
        g = n0.yugen_getinfo()
        self.check('one block before the raise: pool_cap_zat is the tip\'s cap, pool_cap_next_zat the next block\'s',
                   g['pool_cap_zat'] == CAP1 and g['pool_cap_next_zat'] == CAP2, str(g))
        tx, proofs = self.deposit_bundle(n0, coin, DEPOSIT, change, 72)
        dep, err = self.submit(n0, tx, proofs)
        self.check('the same deposit is accepted for the block at the raise height', dep is not None, str(err))
        tip = n0.generate(1)[0]
        sync_blocks([n0, n1])
        assert_equal(n0.getblockcount(), RAISE_H)
        pool = DEPOSIT - CHANGE - FEE
        for i, node in enumerate((n0, n1)):
            g = node.yugen_getinfo()
            self.check('node %d: the deposit applied at the raise height, pool_cap_zat raised' % i,
                       dep in node.getblock(tip)['tx'] and g['pool_balance_zat'] == pool and g['pool_cap_zat'] == CAP2, str(g))
        self.check_supply('after the deposit')

        # A reorganisation across the raise height: the raise block leaves the chain and comes back.
        want = n0.yugen_getinfo()
        n0.invalidateblock(tip)
        g = n0.yugen_getinfo()
        self.check('the raise block disconnected: B = 0, the tip\'s cap is the first entry, the deposit is pooled again',
                   g['pool_balance_zat'] == 0 and g['pool_cap_zat'] == CAP1 and g['pool_cap_next_zat'] == CAP2 and
                   dep in n0.getrawmempool() and n0.gettxout(coin[0], coin[1], False) is not None, str(g))
        n0.reconsiderblock(tip)
        g = n0.yugen_getinfo()
        self.check('the raise block reconnected: the same pool state as before and as node 1',
                   n0.getbestblockhash() == tip and g == want and
                   all(g[k] == n1.yugen_getinfo()[k] for k in ('pool_balance_zat', 'root', 'tree_size', 'pool_cap_zat')), str(g))
        self.check_supply('after the reorganisation across the raise height')

        # The whole pool leaves in one bundled withdrawal, in the next block.
        amount = pool - FEE
        records = [{'vb': amount, 'vout': vout([(amount, payee)])}]
        b, pa, pb, _ = self.make_vb(n0, records, 73)
        wd, err = self.submit(n0, bundle_tx(b), [pa, pb])
        self.check('a withdrawal of the whole pool balance is accepted right after the deposit', wd is not None, str(err))
        # A pooled bundle's record outputs are created by its block, not before.
        dest = n0.getnewaddress()
        raw = n0.createrawtransaction([{'txid': wd, 'vout': 0}], {dest: Decimal(amount - 10000) / COIN})
        signed = n0.signrawtransaction(raw, [{'txid': wd, 'vout': 0, 'scriptPubKey': payee.hex(), 'amount': Decimal(amount) / COIN}])
        assert signed['complete'], signed
        try:
            n0.sendrawtransaction(signed['hex'])
            msg = 'accepted'
        except JSONRPCException as e:
            msg = e.error['message']
        self.check('a spend of a pooled bundle\'s record output waits for the bundle\'s block', msg != 'accepted', msg)
        tip = n0.generate(1)[0]
        sync_blocks([n0, n1])
        for i, node in enumerate((n0, n1)):
            g = node.yugen_getinfo()
            out = node.gettxout(wd, 0)
            self.check('node %d: the withdrawal is mined one block after the deposit, B = 0' % i,
                       wd in node.getblock(tip)['tx'] and g['pool_balance_zat'] == 0 and out is not None and
                       out['scriptPubKey']['hex'] == payee.hex(), str((g, out)))
        self.check_supply('after the withdrawal')

        # The output is an ordinary coin at once: spent in the next block, then shielded to Sapling.
        spend = n0.sendrawtransaction(signed['hex'])
        n0.generate(1)
        sync_blocks([n0, n1])
        self.check('the withdrawal output is spent in the next block', n1.gettxout(wd, 0) is None and
                   n1.getrawtransaction(spend, 1)['confirmations'] == 1)
        z = n0.z_getnewaddress('sapling')
        shielded = Decimal(amount - COIN) / COIN   # the rest is the fee and transparent change
        op = n0.z_sendmany(dest, [{'address': z, 'amount': shielded}], 1, None, 'AllowFullyTransparent')
        wait_and_assert_operationid_status(n0, op)
        n0.generate(1)
        sync_blocks([n0, n1])
        self.check('the value is in the Sapling pool', n0.z_getbalance(z) == shielded, str(n0.z_getbalance(z)))
        self.check_supply('after the Sapling leg')

        # A state file of another version was written under other Yugen rules: the node does not start on it
        # (a replay verifies nothing), and -reindex validates the chain again.
        want = n1.yugen_getinfo()
        height = n1.getblockcount()
        stop_node(n1, 1)
        path = os.path.join(self.options.tmpdir, 'node1', 'regtest', 'yugen', 'state.dat')
        with open(path, 'rb') as f:
            body = f.read()[:-32]
        assert_equal(int.from_bytes(body[4:8], 'little'), 8)
        stale = body[:4] + (1).to_bytes(4, 'little') + body[8:]   # as 6.23.0-beta4 wrote it, checksum redone
        with open(path, 'wb') as f:
            f.write(stale + hashlib.sha256(hashlib.sha256(stale).digest()).digest())
        assert_start_raises_init_error(1, self.options.tmpdir, CAP_ARGS, 'was written under other Yugen rules')
        self.check('a version 1 state file: the node refuses to start', True)
        with open(path, 'wb') as f:                               # the builds before rule B1b wrote 7
            f.write(body[:4] + (7).to_bytes(4, 'little') + body[8:] + bytes(32))
        assert_start_raises_init_error(1, self.options.tmpdir, CAP_ARGS, 'is damaged')
        self.check('a state file whose format number and checksum are both off: refused as damaged', True)
        # A second process started with -reindex on a data directory in use is refused at the lock and sets
        # nothing aside (the set-aside comes after the lock and the reindex record).
        with open(path, 'wb') as f:
            f.write(body + hashlib.sha256(hashlib.sha256(body).digest()).digest())
        self.nodes[1] = n1 = start_node(1, self.options.tmpdir, CAP_ARGS)
        with open(path, 'wb') as f:
            f.write(stale + hashlib.sha256(hashlib.sha256(stale).digest()).digest())
        # (Run directly: start_node would find the running node's RPC port and take it for the new process.)
        second = subprocess.run([os.getenv('ZCASHD', 'ycashd'), '-datadir=' + os.path.join(self.options.tmpdir, 'node1')] +
                                CAP_ARGS + ['-reindex'], capture_output=True, text=True, timeout=120)
        assert second.returncode != 0 and 'Cannot obtain a lock' in second.stderr, (second.returncode, second.stderr)
        self.check('-reindex refused at the lock: the stale file is not set aside',
                   os.path.exists(path) and not os.path.exists(path + '.stale'))
        stop_node(n1, 1)
        with open(path, 'wb') as f:
            f.write(stale + hashlib.sha256(hashlib.sha256(stale).digest()).digest())
        # -reindex is accepted and the file set aside at once: the reindex, killed before it wrote a state file
        # of its own and resumed without the option, is not refused on it.
        self.nodes[1] = n1 = start_node(1, self.options.tmpdir, CAP_ARGS + ['-reindex'])
        self.check('-reindex: the stale file is set aside (state.dat.stale)', os.path.exists(path + '.stale'))
        bitcoind_processes[1].kill()
        bitcoind_processes[1].wait()
        del bitcoind_processes[1]
        self.check('killed during the reindex: no stale state file is left in place',
                   not os.path.exists(path) or int.from_bytes(open(path, 'rb').read()[4:8], 'little') == 8)
        self.nodes[1] = n1 = start_node(1, self.options.tmpdir, CAP_ARGS)
        self.check('the resumed start (without -reindex) is not refused', True)
        for _ in range(240):
            if n1.getblockcount() >= height:
                break
            time.sleep(0.5)
        got = n1.yugen_getinfo()
        self.check('-reindex validates the chain again and arrives at the same state',
                   n1.getblockcount() == height and
                   all(got[k] == want[k] for k in ('pool_balance_zat', 'root', 'tree_size', 'pool_cap_zat')), str((want, got)))
        stop_node(n1, 1)
        with open(path, 'rb') as f:
            self.check('the state file is written again in this release\'s format', int.from_bytes(f.read()[4:8], 'little') == 8)
        self.nodes[1] = n1 = start_node(1, self.options.tmpdir, CAP_ARGS)
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks([n0, n1])

        bad = [n for n, ok in self.results if not ok]
        assert not bad, bad


if __name__ == '__main__':
    YugenFreeMovementTest().main()
