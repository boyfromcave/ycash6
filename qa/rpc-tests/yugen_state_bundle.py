#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""
A state bundle restores a node that re-connects and serves its Yugen blocks offline (beta6.1;
ycash-state/4, ycash-infra bundles/state/FORMAT.md; contrib/bootstrap/ycash-bootstrap).

A Yugen bundle's proofs are sidecar data outside the block files, so a datadir copied without
<network>/yugen/proofs/ holds blocks it cannot connect again (-reindex) nor serve whole. TEST-ONLY PROOFS
(-yugenteststubproofs), as yugen_bundle.py.

- node 0 mines a bundle, node 1 takes it by relay and the block is buried past MAX_REORG_LENGTH: only the
  block's stored sidecar holds its proofs on node 1;
- node 1's datadir at its tip H, stopped, is packed as ycash-state/4 (blocks, chainstate, vaults,
  yellowback, yugen/proofs; never yugen/state.dat) with a statement node 1 computed at H;
- ycash-bootstrap restores it into node 2's empty datadir; its offline node agrees with the statement;
- with nodes 0 and 1 stopped, node 2 starts offline at H with node 1's Yugen root, and again with
  -reindex; node 3, empty, syncs from node 2 alone and takes the bundle block with its proofs.
"""

import importlib.machinery
import importlib.util
import inspect
import json
import os
import subprocess
import sys
import time

import test_framework.util as util
from test_framework.util import (
    assert_equal, connect_nodes_bi, rpc_port, start_node, start_nodes, stop_node, sync_blocks,
)
from yugen_bundle import ARGS
from yugen_proof_store_reindex import MAX_REORG_LENGTH, YugenProofStoreReindexTest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BOOTSTRAP_DIR = os.path.join(REPO, "contrib", "bootstrap")
BOOTSTRAP = os.path.join(BOOTSTRAP_DIR, "ycash-bootstrap")
TOPS = ("blocks", "chainstate", "vaults", "yellowback")


def bootstrap_tests():
    """contrib/bootstrap/test_ycash_bootstrap.py: its FORMAT.md tar writer and bundle writer."""
    sys.path.insert(0, BOOTSTRAP_DIR)
    path = os.path.join(BOOTSTRAP_DIR, "test_ycash_bootstrap.py")
    loader = importlib.machinery.SourceFileLoader("test_ycash_bootstrap", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def framework_args():
    """What start_node adds on this line (as qa/rpc-tests/ycash_bootstrap.py)."""
    extra = ["-nuparams=5ba81b19:1", "-nuparams=76b809bb:1"]
    flag = "-i-am-aware-zcashd-will-be-replaced-by-zebrad-and-zallet-in-2025"
    return extra + ([flag] if flag in inspect.getsource(util.start_node) else [])


class Cli:
    """ycash-bootstrap's node interface (cli(*args, check=True) -> text or None) over a running test node."""

    def __init__(self, tmpdir, i):
        binary = os.getenv("ZCASHD") or os.getenv("BITCOIND")
        self.base = [os.path.join(os.path.dirname(binary), "ycash-cli"), "-regtest",
                     "-datadir=" + os.path.join(tmpdir, "node%d" % i), "-rpcport=%d" % rpc_port(i)]

    def cli(self, *args, check=True):
        r = subprocess.run(self.base + [str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if r.returncode != 0:
            if check:
                raise AssertionError("ycash-cli %s: %s" % (args, r.stderr))
            return None
        return r.stdout.strip()


class YugenStateBundleTest(YugenProofStoreReindexTest):
    def __init__(self):
        super().__init__()
        self.num_nodes = 4

    def setup_network(self, split=False):
        self.nodes = start_nodes(2, self.options.tmpdir, [ARGS] * 2) + [None, None]
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def pack(self, tbt, yb, statement):
        """node 1's datadir (stopped) as a ycash-state/4 bundle: FORMAT.md's entries, yugen/proofs only."""
        net = os.path.join(self.options.tmpdir, "node1", "regtest")
        files = {}
        for top in TOPS + (os.path.join("yugen", "proofs"),):
            for dirpath, _, names in os.walk(os.path.join(net, top)):
                for n in names:
                    rel = "regtest/" + os.path.relpath(os.path.join(dirpath, n), net).replace(os.sep, "/")
                    if yb.STATE_LEFT_OUT.search(rel) or rel == "regtest/yellowback/carriers.dat":
                        continue
                    with open(os.path.join(dirpath, n), "rb") as f:
                        files[rel] = f.read()
        assert any(n.startswith("regtest/yugen/proofs/blk-") for n in files), sorted(files)
        out = os.path.join(self.options.tmpdir, "bundle")
        tbt.write_state_bundle(out, files, "regtest", statement["height"], statement["blockhash"], {},
                               fmt="ycash-state/4", statement=statement, signed=False)
        return out

    def run_test(self):
        tmp = self.options.tmpdir
        n0, n1 = self.nodes[0], self.nodes[1]
        blk, txid = self.mine_buried_bundle(n0, n1)
        tip, height, root = n1.getbestblockhash(), n1.getblockcount(), n1.yugen_getinfo()['root']
        bundle_height = n1.getblock(blk)['height']

        tbt = bootstrap_tests()
        yb = tbt.yb
        statement = yb.state_statement(Cli(tmp, 1), height, yb.V2_STATEMENT_FIELDS)
        statement["network"] = "regtest"
        stop_node(n0, 0)
        stop_node(n1, 1)
        out = self.pack(tbt, yb, statement)

        node2 = os.path.join(tmp, "node2")
        node_args = ["--node-arg=%s" % a for a in framework_args() + list(ARGS)]
        binary = os.getenv("ZCASHD") or os.getenv("BITCOIND")
        r = subprocess.run([sys.executable, "-I", BOOTSTRAP, "--network", "regtest", "--state", "--source", out,
                            "--datadir", node2, "--conf", os.path.join(node2, "ycash.conf"),
                            "--ycashd", binary, "--cli", os.path.join(os.path.dirname(binary), "ycash-cli"),
                            "--poll", "0.5"] + node_args,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=900)
        assert r.returncode == 0, (r.returncode, r.stderr[-3000:])
        with open(os.path.join(node2, "regtest", "bootstrap.json")) as f:
            record = json.load(f)
        assert_equal(record["format"], "ycash-state/4")
        proofs = os.listdir(os.path.join(node2, "regtest", "yugen", "proofs"))
        assert 'blk-%s.bin' % blk in proofs and txid + '.bin' not in proofs, proofs

        # Offline: the restored node at H with node 1's root, then -reindex from its own files.
        for extra in ([], ['-reindex']):
            self.nodes[2] = n2 = start_node(2, tmp, list(ARGS) + extra)
            deadline = time.time() + 300
            while n2.getblockcount() < height and time.time() < deadline:
                time.sleep(0.5)
            assert_equal(n2.getpeerinfo(), [])
            assert_equal(n2.getbestblockhash(), tip)
            assert_equal(n2.yugen_getinfo()['root'], root)
            if extra:
                break
            stop_node(n2, 2)

        # Serving: node 3, empty, syncs from node 2 alone and takes the bundle block with its proofs.
        self.nodes[3] = n3 = start_node(3, tmp, list(ARGS))
        connect_nodes_bi(self.nodes, 2, 3)
        sync_blocks([n2, n3], timeout=120)
        assert_equal(n3.getbestblockhash(), tip)
        assert_equal(n3.yugen_getinfo()['root'], root)
        assert_equal(len(n3.yugen_getblockdata(bundle_height)['bundles']), 1)

        # For the framework's shutdown.
        self.nodes[0] = start_node(0, tmp, list(ARGS))
        self.nodes[1] = start_node(1, tmp, list(ARGS))


if __name__ == '__main__':
    YugenStateBundleTest().main()
