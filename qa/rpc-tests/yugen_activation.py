#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
Yugen activation on regtest (doc/yugen-node.md: activation).

- -nuparams=59474e30:<h> without a Vault height at or below h is refused at startup.
- With Vault at 16 and Yugen at 32: yugen_getinfo reports the tree's rpcversion (the RPC contract's), branch id 0x59474e30 and
  "active" for the next block from height 31; getblockchaininfo shows Yugen pending, then active,
  and the chain tip's consensus branch is 59474e30 from height 32.
- The chain history tree stays V1 (ZIP 221, no Orchard fields) in the Vault and Yugen epochs, since
  neither activates NU5: hashBlockCommitments of blocks 17..35 equals the V1 root computed here.
"""


from io import BytesIO

from test_framework.flyclient import ZcashMMRNode, append, make_root_commitment
from test_framework.mininode import CBlockHeader
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    VAULT_BRANCH_ID,
    assert_equal,
    assert_start_raises_init_error,
    bytes_to_hex_str,
    hex_str_to_bytes,
    nuparams,
    start_nodes,
    stop_nodes,
    wait_bitcoinds,
)
from test_framework.yellowback_util import YCASH_UPGRADE_ARGS, YELLOWBACK_RPC_VERSION
from test_framework.yugen_util import yugen_helper

YUGEN_BRANCH_ID = 0x59474E30
VAULT_H = 16
YUGEN_H = 32
# yugen-leafverify as the build installs it in src/; override with YUGEN_LEAFVERIFY.
VERIFIER = '-yugenverifier=' + yugen_helper('YUGEN_LEAFVERIFY', 'yugen-leafverify')


class YugenActivationTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_network(self, split=False):
        self.args = list(YCASH_UPGRADE_ARGS) + ['-regtestenablezip209', nuparams(VAULT_BRANCH_ID, VAULT_H), nuparams(YUGEN_BRANCH_ID, YUGEN_H), VERIFIER]
        self.nodes = start_nodes(1, self.options.tmpdir, [self.args])
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        info = node.yugen_getinfo()
        assert_equal(info["rpcversion"], YELLOWBACK_RPC_VERSION)
        assert_equal(info['branch_id'], YUGEN_BRANCH_ID)
        assert_equal(info['activation_height'], YUGEN_H)
        assert_equal(info['network'], 2)
        assert_equal(info['active'], False)

        bci = node.getblockchaininfo()
        assert_equal(bci['upgrades']['59474e30']['name'], 'Yugen')
        assert_equal(bci['upgrades']['59474e30']['status'], 'pending')

        node.generate(YUGEN_H - 2)
        assert_equal(node.yugen_getinfo()['active'], False)
        assert_equal(node.getblockchaininfo()['consensus']['nextblock'], '6d5b7a31')
        node.generate(1)
        assert_equal(node.yugen_getinfo()['active'], True)
        assert_equal(node.getblockchaininfo()['consensus']['nextblock'], '59474e30')
        node.generate(1)
        bci = node.getblockchaininfo()
        assert_equal(bci['blocks'], YUGEN_H)
        assert_equal(bci['consensus']['chaintip'], '59474e30')
        assert_equal(bci['upgrades']['59474e30']['status'], 'active')
        # The tree holds cm* alone from the activation block (spec §13.2); the root is the helper's.
        info = node.yugen_getinfo()
        assert_equal(info['tree_size'], 1)
        assert_equal(node.yugen_getanchor(YUGEN_H)['root'], info['root'])
        assert_equal(node.yugen_getblockdata(YUGEN_H)['transfers'], [])

        # Chain history (ZIP 221): V1 leaves in both epochs. Block 32 commits to the Vault epoch's
        # tree (blocks 16..31); block 33 to the one-leaf Yugen tree, 34 and 35 to two and three leaves.
        node.generate(3)
        def leaf(h, branch):
            blk = node.getblock(str(h))
            assert_equal(len(blk['tx']), 1)
            header = CBlockHeader()
            header.deserialize(BytesIO(hex_str_to_bytes(node.getblock(str(h), 0))))
            sapling_root = hex_str_to_bytes(blk['finalsaplingroot'])[::-1]
            return ZcashMMRNode.from_block(header, h, sapling_root, 0, branch)
        def check_epoch(first, last, branch):
            root = None
            for h in range(first, last):
                root = leaf(h, branch) if root is None else append(root, leaf(h, branch))
                assert_equal(node.getblock(str(h + 1))['blockcommitments'],
                             bytes_to_hex_str(make_root_commitment(root)[::-1]), 'block %d' % (h + 1))
        check_epoch(VAULT_H, YUGEN_H, VAULT_BRANCH_ID)
        check_epoch(YUGEN_H, YUGEN_H + 3, YUGEN_BRANCH_ID)

        # Yugen without Vault at or below it is refused.
        stop_nodes(self.nodes)
        wait_bitcoinds()
        self.nodes = []
        assert_start_raises_init_error(0, self.options.tmpdir,
            list(YCASH_UPGRADE_ARGS) + [nuparams(YUGEN_BRANCH_ID, YUGEN_H), VERIFIER],
            "The Yugen upgrade requires Vault active at or below its height")
        assert_start_raises_init_error(0, self.options.tmpdir,
            list(YCASH_UPGRADE_ARGS) + [nuparams(VAULT_BRANCH_ID, 40), nuparams(YUGEN_BRANCH_ID, YUGEN_H), VERIFIER],
            "The Yugen upgrade requires Vault active at or below its height")


if __name__ == '__main__':
    YugenActivationTest().main()
