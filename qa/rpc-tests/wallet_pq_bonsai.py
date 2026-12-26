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
- an rqb... address is not valid while Bonsai is not usable, and every send call REFUSES to pay it.

Where pqfeatures.bonsai.nextblock is true (a build with Bonsai and the wallet hooks of 00-integration.md IN-8), it
also checks: getnewaddress "pqbonsai" gives an rqb... address of scheme 3 in regular mode, validateaddress shows
pqscheme 3, pqschemename "Bonsai" and pqsignatures {used 0, limit 2097152, mode regular, exact true}. That branch
is not reached by this tree (doc/pq-bonsai.md, "Not verified").

    ZCASHD=<ycashd> python qa/rpc-tests/wallet_pq_bonsai.py --portseed=<n> --tmpdir=<dir>
"""

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import PQREADY_BRANCH_ID, assert_equal, connect_nodes_bi, nuparams, start_node
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS

PQ_H, H_B, H_U = 5, 20, 30
# The vector key "hd-0" of src/test/data/pq_bonsai_vectors.json: its text form and its regtest address.
HD0_TEXT = ('3:0:0:e04b63564201d469ccf1e971527e2893d1d49393f27c91f7b2bc1016093a6afb5efa6af6dced0642c4c628b449871dc2'
            'dfb3b6a000d0dd82e1d1c8e0')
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

    def check_refused(self, node, label):
        n = node.getblockcount() + 1
        for args in (('pqbonsai',), ('', 'pqbonsai')):
            msg = refused(node.getnewaddress, *args)
            print('    refused   getnewaddress%r, next block %d (%s): %s' % (args, n, label, msg[:100]))
        msg = refused(node.z_importpqkey, HD0_TEXT, False)
        print('    refused   z_importpqkey of a Bonsai key, next block %d (%s): %s' % (n, label, msg[:100]))
        assert_equal(node.validateaddress(HD0_RQB)['isvalid'], False)
        assert_equal(node.z_validateaddress(HD0_RQB)['isvalid'], False)
        for name, call, args in (('sendtoaddress', node.sendtoaddress, (HD0_RQB, 1)),
                                 ('sendmany', node.sendmany, ('', {HD0_RQB: 1}))):
            msg = refused(call, *args)
            assert 'nvalid' in msg, (name, msg)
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
        node.generate(PQ_H)
        plain.generate(PQ_H)
        self.sync_all()

        print('== below the Bonsai height')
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
        self.check_refused(plain, 'no Bonsai height')

        if not usable:
            print('== Bonsai is not usable in this build: refused from H_U too')
            self.check_refused(node, 'not switched on')
            return

        # Not reached by this tree: needs pq::BonsaiBuilt() and the wallet hooks (IN-8).
        print('== Bonsai usable: a new Bonsai address')
        addr = node.getnewaddress('pqbonsai')
        assert addr.startswith('rqb'), addr
        info = node.validateaddress(addr)
        assert_equal(info['pqscheme'], 3)
        assert_equal(info['pqschemename'], 'Bonsai')
        assert_equal(info['pqsignatures'], {'used': 0, 'limit': 2097152, 'mode': 'regular', 'exact': True})
        assert node.getnewaddress('pq').startswith('rqf')


if __name__ == '__main__':
    WalletPQBonsaiTest().main()
