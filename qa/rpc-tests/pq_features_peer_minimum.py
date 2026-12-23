#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
The first-use height of the post-quantum features of 6.25.0-beta7, their peer protocol version and
getblockchaininfo.pqfeatures (doc/pqready.md, "The post-quantum features of 6.25.0-beta7").

  start-up    refused: each regtest option on mainnet and on testnet; a first-use height or a Bonsai height
              below the PQREADY height, or with no PQREADY; a value that is not a number
  node 0      PQREADY 16, first use at H = 30, peer version 270400
  node 1      the same chain rules, advertising 270300 (-pqfeaturesprotocolversion)
  peers       the minimum is asked for the next block, so from tip H - 1. At tip H - 2 node 1 and mininodes of
              270200 to 270400 are connected; at tip H - 1 those below 270400 are disconnected as obsolete, a new
              connection below it is refused with "Version must be 270400 or greater", and one of 270400 is
              accepted; back at H - 2 after a reorganisation the lower version is accepted again, and at H - 1 it
              is disconnected again. Blocks do not depend on H: node 1 takes node 0's by hand
  node 2, 3   the same with the version 270300: a peer of 270200 leaves at tip H - 1, one of 270300 stays
  no height   with -pqfeaturesprotocolversion alone the version is advertised and asked of nobody

    ZCASHD=<ycashd> python qa/rpc-tests/pq_features_peer_minimum.py --portseed=<n> --tmpdir=<dir>
"""

import os
import subprocess
import threading
import time

from test_framework.mininode import NodeConn, NodeConnCB, asyncore, mininode_socket_map, msg_ping
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    PQREADY_BRANCH_ID, assert_equal, assert_start_raises_init_error, connect_nodes, initialize_chain_clean, nuparams,
    p2p_port, start_node, stop_node, sync_blocks, zcashd_binary,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS

PQ = 16
H = 30
PQREADY = list(YCASH_UPGRADE_ARGS) + [nuparams(PQREADY_BRANCH_ID, PQ)]
NORMAL = PQREADY + ['-pqfeaturesuseheight=%d' % H, '-pqfeaturesprotocolversion=270400', '-debug=net']
OVERRIDE = PQREADY + ['-pqfeaturesprotocolversion=270300', '-debug=net']
OPTIONS = ('-pqbonsaiheight', '-pqfeaturesuseheight', '-pqfeaturesprotocolversion')
USE_REFUSED = 'The first-use height of the post-quantum features requires PQREADY active at or below it'
BONSAI_REFUSED = 'The Bonsai height requires PQREADY active at or below it'


def wait_for(what, condition, seconds=30):
    for _ in range(seconds * 5):
        if condition():
            return
        time.sleep(0.2)
    raise AssertionError('not reached in %d s: %s' % (seconds, what))


class Network(threading.Thread):
    """Serves every mininode of this test, until the process ends."""

    # Held while a connection is made: Linux reports a socket polled before connect() as hung up, and mininode closes it.
    lock = threading.Lock()

    def run(self):
        while True:
            with Network.lock:
                for conn in list(mininode_socket_map.values()):
                    if conn.disconnect:
                        conn.handle_close()
                asyncore.loop(0.1, use_poll=True, map=mininode_socket_map, count=1)
            time.sleep(0.01)   # lets a waiting Peer take the lock


class Peer(NodeConnCB):
    """A mininode that advertises one protocol version, and what the node said and did to it."""

    network = None

    def __init__(self, node, index, version):
        NodeConnCB.__init__(self)
        self.create_callback_map()
        self.rejects, self.closed, self.ready = [], False, False
        if Peer.network is None:
            Peer.network = Network(daemon=True)
            Peer.network.start()
        with Network.lock:
            self.conn = NodeConn('127.0.0.1', p2p_port(index), node, self, 'regtest', version)

    def on_verack(self, conn, message):
        self.ready = True

    def on_reject(self, conn, message):
        self.rejects.append(message.reason.decode() if isinstance(message.reason, bytes) else str(message.reason))

    def on_close(self, conn):
        self.closed = True

    def ping(self, nonce):
        if not self.closed:
            self.conn.send_message(msg_ping(nonce))


class PQFeaturesPeerMinimum(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 4
        self.setup_clean_chain = True

    def setup_chain(self):
        initialize_chain_clean(self.options.tmpdir, self.num_nodes)

    def setup_network(self):
        self.nodes = []   # each part starts and stops its own
        self.is_network_split = False

    def start(self, i, args):
        node = start_node(i, self.options.tmpdir, args)
        self.nodes.append(node)
        return node

    def stop(self, node, i):
        self.nodes.remove(node)
        stop_node(node, i)

    def refused_off_regtest(self):
        """The options are for regtest: a public network refuses to start with one."""
        for chain, args in [('main', [])] + [(p, ['-testnet=1', '-testnetprofile=' + p]) for p in ('fast', 'slow', 'legacy')]:
            for option in OPTIONS:
                datadir = os.path.join(self.options.tmpdir, 'public-%s%s' % (chain, option))
                os.makedirs(datadir)
                open(os.path.join(datadir, 'ycash.conf'), 'w').close()
                # Offline whatever happens: no peers, no listening port, no RPC.
                run = subprocess.run([zcashd_binary(), '-datadir=' + datadir, '-connect=0', '-listen=0', '-server=0',
                                      '-disablewallet', '%s=600000' % option] + args,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
                assert run.returncode != 0, (chain, option)
                assert '%s may only be used on regtest.' % option in run.stdout.decode(), (chain, run.stdout)

    def refused_schedules(self):
        for args, text in (
                (PQREADY + ['-pqfeaturesuseheight=%d' % (PQ - 1)], USE_REFUSED),
                (PQREADY + ['-pqfeaturesuseheight=1'], USE_REFUSED),
                (list(YCASH_UPGRADE_ARGS) + ['-pqfeaturesuseheight=%d' % H], USE_REFUSED),
                (PQREADY + ['-pqbonsaiheight=%d' % (PQ - 1)], BONSAI_REFUSED),
                (PQREADY + ['-pqbonsaiheight=0'], BONSAI_REFUSED),
                (list(YCASH_UPGRADE_ARGS) + ['-pqbonsaiheight=%d' % H], BONSAI_REFUSED),
                (PQREADY + ['-pqfeaturesuseheight=soon'], '-pqfeaturesuseheight must be a block height (>= 0).'),
                (PQREADY + ['-pqbonsaiheight=-1'], '-pqbonsaiheight must be a block height (>= 0).'),
                (PQREADY + ['-pqfeaturesprotocolversion=x'], '-pqfeaturesprotocolversion must be a protocol version (>= 0).')):
            assert_start_raises_init_error(3, self.options.tmpdir, args, text)

    def object_shape(self, node, peerminimum):
        """getblockchaininfo.pqfeatures: the peer minimum, and an entry only for a feature this build has."""
        info = node.getblockchaininfo()
        got = info['pqfeatures']
        assert_equal(got.pop('peerminimum'), peerminimum)
        for name, entry in got.items():
            assert name in ('sharedsignatures', 'multisig', 'bonsai'), name
            assert_equal(set(entry), {'height', 'useheight', 'nextblock'} | ({'maxk', 'maxn'} if name == 'multisig' else set()))
            assert_equal(entry['nextblock'], info['blocks'] + 1 >= entry['useheight'])

    def versions(self, node):
        return sorted(p['version'] for p in node.getpeerinfo())

    def step(self, node, index, height, minimum, other, other_index, other_version):
        """The step to `minimum` when the tip of `node` reaches `height` (the first-use height minus 1): `other` is a
        real node that advertises other_version."""
        assert_equal(node.getblockcount(), height - 1)
        low, high = Peer(node, index, minimum - 100), Peer(node, index, minimum)
        just_below = Peer(node, index, minimum - 1)
        peers = [low, just_below, high]
        wait_for('three handshakes', lambda: all(p.ready for p in peers))
        # At height - 1 everyone stays, however much is said.
        for n in range(3):
            for p in peers:
                p.ping(n)
            time.sleep(0.5)
        want = sorted([minimum - 100, minimum - 1, minimum, other_version])
        assert_equal(self.versions(node), want)
        assert not any(p.closed or p.rejects for p in peers)

        # At height, those below the minimum are disconnected as obsolete, the other stays.
        node.generate(1)
        assert_equal(node.getblockcount(), height)
        for p in peers:
            p.ping(100)
        wait_for('the peers below %d leave' % minimum, lambda: self.versions(node) == [minimum], 150)
        text = 'Version must be %d or greater' % minimum
        for p in (low, just_below):
            wait_for('closed', lambda: p.closed)
            assert text in p.rejects, p.rejects
        assert not high.closed and not high.rejects

        # A new connection below the minimum is refused at the version message; one at it is accepted.
        for version in (minimum - 100, minimum - 1):
            p = Peer(node, index, version)
            wait_for('refused', lambda: p.closed)
            assert text in p.rejects, p.rejects
            assert not p.ready
        late = Peer(node, index, minimum)
        wait_for('accepted', lambda: late.ready)
        assert_equal(self.versions(node), [minimum, minimum])
        # The real node too, in both directions.
        other.addnode('127.0.0.1:%d' % p2p_port(index), 'onetry')
        node.addnode('127.0.0.1:%d' % p2p_port(other_index), 'onetry')
        time.sleep(3)
        assert_equal(self.versions(node), [minimum, minimum])
        wait_for('the real node has no peer', lambda: other.getpeerinfo() == [])
        self.log_has(index, 'using obsolete version %d; disconnecting' % other_version)
        for p in (high, late):
            p.conn.disconnect_node()

    def log_has(self, index, text):
        path = os.path.join(self.options.tmpdir, 'node%d' % index, 'regtest', 'debug.log')
        with open(path, encoding='utf-8', errors='replace') as f:
            assert text in f.read(), text

    def run_test(self):
        self.refused_off_regtest()
        self.refused_schedules()

        # Without PQREADY there is no object; with it and no first-use height there is no peer minimum.
        plain = self.start(3, list(YCASH_UPGRADE_ARGS))
        assert 'pqfeatures' not in plain.getblockchaininfo()
        assert_equal(plain.getnetworkinfo()['protocolversion'], 270200)
        self.stop(plain, 3)

        # 270400 at H, node 1 as a peer that advertises 270300.
        n0 = self.start(0, NORMAL)
        n1 = self.start(1, OVERRIDE)
        assert_equal(n0.getnetworkinfo()['protocolversion'], 270400)
        assert_equal(n1.getnetworkinfo()['protocolversion'], 270300)
        self.object_shape(n0, 270400)
        self.object_shape(n1, 0)
        n0.generate(H - 2)
        connect_nodes(n1, 0)
        sync_blocks([n0, n1])
        self.step(n0, 0, H - 1, 270400, n1, 1, 270300)
        self.object_shape(n0, 270400)

        # The first-use height is no part of a block's verdict: node 1, which has none, takes the blocks from H on.
        n0.generate(4)
        for h in range(n1.getblockcount() + 1, n0.getblockcount() + 1):
            assert_equal(n1.submitblock(n0.getblock(n0.getblockhash(h), 0)), None)
        assert_equal(n1.getbestblockhash(), n0.getbestblockhash())

        # Back at H - 2, the lower version is a peer again, until the tip is at H - 1 again.
        n0.invalidateblock(n0.getblockhash(H - 1))
        assert_equal(n0.getblockcount(), H - 2)
        back = Peer(n0, 0, 270300)
        wait_for('accepted at H - 2', lambda: back.ready)
        back.ping(1)
        time.sleep(1)
        assert_equal(self.versions(n0), [270300])
        n0.generate(1)
        assert_equal(n0.getblockcount(), H - 1)
        back.ping(2)
        wait_for('disconnected again', lambda: back.closed)
        assert 'Version must be 270400 or greater' in back.rejects, back.rejects

        # The step to 270300 with the same rule: a peer of 270200 (a node with no option) leaves.
        self.stop(n0, 0)
        self.stop(n1, 1)
        n2 = self.start(2, PQREADY + [
            '-pqfeaturesuseheight=%d' % H, '-pqfeaturesprotocolversion=270300', '-debug=net'])
        n3 = self.start(3, PQREADY + ['-debug=net'])
        assert_equal(n3.getnetworkinfo()['protocolversion'], 270200)
        n2.generate(H - 2)
        connect_nodes(n3, 2)
        sync_blocks([n2, n3])
        self.step(n2, 2, H - 1, 270300, n3, 3, 270200)

        # First-use height 0: no first-use height, no peer minimum. The version is advertised and asked of nobody.
        self.stop(n2, 2)
        n2 = self.start(2, PQREADY + ['-pqfeaturesprotocolversion=270400'])
        assert_equal(n2.getblockcount(), H - 1)
        n2.generate(2)
        self.object_shape(n2, 0)
        old = Peer(n2, 2, 270200)
        wait_for('accepted with no first-use height', lambda: old.ready)
        old.ping(1)
        time.sleep(1)
        assert_equal(self.versions(n2), [270200])
        old.conn.disconnect_node()


if __name__ == '__main__':
    PQFeaturesPeerMinimum().main()
