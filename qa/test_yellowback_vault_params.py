#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("vp", os.path.join(HERE, "yellowback-vault-params.py"))
vp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vp)

PARAMS_H = "int pqFalconHeight = NetworkUpgrade::NO_ACTIVATION_HEIGHT;\nuint32_t nVaultMinSetMaturity = 16128;\n"
VERSION_H = "static const int PROTOCOL_VERSION = 270013;\nstatic const int MIN_PEER_PROTO_VERSION = 170002;\n"
PARAMS_CPP = """
const Params& MainParams()
{
    static Params p = [] { Params m; m.attestorSetId = uint256S("%s"); return m; }();
    return p;
}
const Params& TestParams()
{
    static Params p = [] { Params t; return t; }();
    return p;
}
const Params& TestFastParams()
{
    static Params p = [] { Params f; return f; }();
    return p;
}
"""


def klass(cls, height, extra=""):
    return """class %s : public CChainParams {
public:
    %s() {
        consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight =
            Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nProtocolVersion = 270013;
        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight =
            %s;
%s    }
    void Setter(int height) {
        consensus.pqFalconHeight = height;
    }
};
static %s %s;
""" % (cls, cls, height, extra, cls, cls.lower())


UPGRADES_H = """static const uint32_t SLOW_SHADOW_BRANCH_ID = 0x57a24d5d;
static const uint32_t SLOW_VAULT_BRANCH_ID = 0xe1f1cc08;
static const uint32_t SLOW_PQREADY_BRANCH_ID = 0xca64035f;
static const uint32_t LEGACY_SHADOW_BRANCH_ID = 0x35706728;
"""
UPGRADES_CPP = """const struct NUInfo NetworkUpgradeInfo[Consensus::MAX_NETWORK_UPGRADES] = {
    {
        .nBranchId = 0xc8e71055,
        .strName = "NU6",
    },
    {
        // testnet-yb-slow's
        .nBranchId = SLOW_SHADOW_BRANCH_ID,
        .strName = "Shadow",
    },
    {
        .nBranchId = 0x50515231,
        .strName = "PQReady",
    },
    {
        .nBranchId = 0x6d5b7a31,
        .strName = "Vault",
    },
};
"""


SPLIT_HASH = "000005030be4763e433447000ef6b98c7ce310a8b0b7bb50f1a6aca3d31e4bef"


def testnet(fast="Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT", slow="Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT",
            legacy="Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT", base_extra="", fast_extra="",
            split="Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT", slow_extra=None, legacy_extra=None, shadow_extra=""):
    """CTestNetParams and testnet-yb-fast (testnet plan Revision 3); CTestNetShadowParams, the mainnet-valued
    base of testnet-yb-slow and testnet-legacy (the shadow-fork plan), and those two."""
    if slow_extra is None:
        slow_extra = ("        consensus.vUpgrades[Consensus::UPGRADE_SHADOW].nBranchId = SLOW_SHADOW_BRANCH_ID;\n"
                      "        consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nBranchId = SLOW_PQREADY_BRANCH_ID;\n"
                      "        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nBranchId = SLOW_VAULT_BRANCH_ID;\n")
    if legacy_extra is None:
        legacy_extra = "        consensus.vUpgrades[Consensus::UPGRADE_SHADOW].nBranchId = LEGACY_SHADOW_BRANCH_ID;\n"
    out = """static const int TESTNET_SHADOW_SPLIT_HEIGHT = %s;
class CTestNetParams : public CChainParams {
protected:
    CTestNetParams() {
        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nProtocolVersion = 270013;
%s    }
};
class CTestNetFastParams : public CTestNetParams {
public:
    CTestNetFastParams() {
        consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight =
            %s;
        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight =
            %s;
%s    }
};
class CTestNetShadowParams : public CMainParams {
protected:
    CTestNetShadowParams() {
        SetShadowSplitHeight(TESTNET_SHADOW_SPLIT_HEIGHT);
%s    }
    void SetShadowSplitHeight(int nSplitHeight) {
        consensus.vUpgrades[Consensus::UPGRADE_SHADOW].nActivationHeight = nSplitHeight + 1;
    }
};
""" % (split, base_extra, fast, fast, fast_extra, shadow_extra)
    for cls, height, extra in (("CTestNetSlowParams", slow, slow_extra), ("CTestNetLegacyParams", legacy, legacy_extra)):
        out += """class %s : public CTestNetShadowParams {
public:
    %s() {
        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight =
            %s;
%s    }
};
""" % (cls, cls, height, extra)
    return out


def reader(chainparams, att="ab" * 32, params_h=PARAMS_H, version_h=VERSION_H):
    files = {"src/chainparams.cpp": chainparams, "src/consensus/params.h": params_h,
             "src/version.h": version_h, "src/yellowback/params.cpp": PARAMS_CPP % att,
             "src/consensus/upgrades.h": UPGRADES_H, "src/consensus/upgrades.cpp": UPGRADES_CPP}
    return files.__getitem__


NO = "Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT"


class VaultParams(unittest.TestCase):
    def test_testnet_before_mainnet_is_not_a_first_match(self):
        cp = testnet(fast="11") + klass("CMainParams", NO) + klass("CRegTestParams", NO, "        consensus.nVaultMinSetMaturity = 2;\n")
        r = vp.extract(reader(cp))
        self.assertEqual(r["main"]["vault_activation_height"], "NO_ACTIVATION_HEIGHT")
        self.assertEqual(r["test"]["fast"]["vault_activation_height"], 11)
        self.assertEqual(r["test"]["slow"]["vault_activation_height"], "NO_ACTIVATION_HEIGHT")
        self.assertEqual(r["test"]["fast"]["vault_protocol_version"], 270013)   # from the shared base
        self.assertEqual(r["regtest"]["vault_min_set_maturity"], 2)
        self.assertEqual(r["main"]["vault_min_set_maturity"], 16128)

    def test_continuation_line_height(self):
        cp = klass("CMainParams", "3300000") + testnet() + klass("CRegTestParams", NO)
        self.assertEqual(vp.extract(reader(cp))["main"]["vault_activation_height"], 3300000)

    def test_regtest_setter_outside_constructor_is_ignored(self):
        cp = klass("CMainParams", NO) + testnet() + klass("CRegTestParams", NO)
        self.assertEqual(vp.extract(reader(cp))["regtest"]["pq_falcon_height"], "NO_ACTIVATION_HEIGHT")

    def test_duplicate_assignment_fails_closed(self):
        dup = "        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nProtocolVersion = 1;\n"
        cp = klass("CMainParams", NO, dup) + testnet() + klass("CRegTestParams", NO)
        with self.assertRaises(vp.ParseError):
            vp.extract(reader(cp))

    def test_missing_class_fails_closed(self):
        with self.assertRaises(vp.ParseError):
            vp.extract(reader(klass("CMainParams", NO)))
        no_slow = testnet().replace("CTestNetSlowParams", "CTestNetMediumParams")
        with self.assertRaises(vp.ParseError):
            vp.extract(reader(klass("CMainParams", NO) + no_slow + klass("CRegTestParams", NO)))

    def test_testnet_profile_reads_base_and_subclass_once(self):
        # A profile value in the subclass, maturity from params.h when neither body assigns it.
        mat = "        consensus.nVaultMinSetMaturity = 48;\n"
        cp = klass("CMainParams", NO) + testnet(fast="510400", fast_extra=mat) + klass("CRegTestParams", NO)
        r = vp.extract(reader(cp))
        self.assertEqual(r["test"]["fast"]["vault_min_set_maturity"], 48)
        self.assertEqual(r["test"]["legacy"]["vault_min_set_maturity"], 16128)
        # The same parameter in the base and a subclass is ambiguous: fail closed.
        cp = klass("CMainParams", NO) + testnet(base_extra=mat, fast_extra=mat) + klass("CRegTestParams", NO)
        with self.assertRaises(vp.ParseError):
            vp.extract(reader(cp))
        height = "        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight = 1;\n"
        cp = klass("CMainParams", NO) + testnet(base_extra=height) + klass("CRegTestParams", NO)
        with self.assertRaises(vp.ParseError):
            vp.extract(reader(cp))

    def test_compare_names_the_field(self):
        base = klass("CMainParams", NO) + testnet() + klass("CRegTestParams", NO)
        a = vp.extract(reader(base))
        b = vp.extract(reader(base.replace("= 270013;", "= 270200;", 1)))
        self.assertEqual(vp.compare(a, a), [])
        # Mainnet's value, which the shadow forks (slow, legacy) inherit.
        self.assertEqual(len(vp.compare(a, b)), 3)
        self.assertIn("main.vault_protocol_version", vp.compare(a, b)[0])
        self.assertIn("test.legacy.vault_protocol_version", vp.compare(a, b)[1])
        self.assertIn("test.slow.vault_protocol_version", vp.compare(a, b)[2])
        d = vp.extract(reader(base.replace("SLOW_VAULT_BRANCH_ID;", "0x6d5b7a31;")))
        self.assertEqual(vp.compare(a, d), ["test.slow.vault_branch_id: 'e1f1cc08' != '6d5b7a31'"])
        c = vp.extract(reader(base, att="cd" * 32))
        self.assertTrue(any("yellowback_params.main_attestor_set_id" in x for x in vp.compare(a, c)))

    def test_min_peer_difference_is_not_compared(self):
        base = klass("CMainParams", NO) + testnet() + klass("CRegTestParams", NO)
        a = vp.extract(reader(base))
        b = dict(a, version=dict(a["version"], MIN_PEER_PROTO_VERSION=270013))
        self.assertEqual(vp.compare(a, b), [])

    def test_line_optional_no_deposit_height(self):
        # W is extracted only from a tree whose params.h declares it, and compare skips it when one side has
        # none (ycash-dd has no Sapling no-deposit); two trees that both carry it still compare it.
        base = klass("CMainParams", NO) + testnet() + klass("CRegTestParams", NO)
        without = vp.extract(reader(base))
        self.assertNotIn("sapling_no_deposit_height", without["main"])
        self.assertNotIn("sapling_no_deposit_height", without["test"]["fast"])
        w_h = PARAMS_H + "int nSaplingNoDepositHeight = NetworkUpgrade::NO_ACTIVATION_HEIGHT;\n"
        fast_w = "        consensus.nSaplingNoDepositHeight = 536224;\n"
        with_w = vp.extract(reader(klass("CMainParams", NO) + testnet(fast_extra=fast_w) + klass("CRegTestParams", NO),
                                   params_h=w_h))
        self.assertEqual(with_w["test"]["fast"]["sapling_no_deposit_height"], 536224)
        self.assertEqual(with_w["main"]["sapling_no_deposit_height"], "NO_ACTIVATION_HEIGHT")
        self.assertEqual(vp.compare(with_w, without), [])
        self.assertEqual(vp.compare(without, with_w), [])
        # Left out, and said so: never silently.
        self.assertEqual(vp.skipped_lines(with_w, without), ["skipped: only one line has sapling_no_deposit_height"])
        self.assertEqual(vp.skipped_lines(without, with_w), vp.skipped_lines(with_w, without))
        # A tree that has the key on some network has it on all: one network without it is a difference.
        partial = json.loads(json.dumps(with_w))
        del partial["main"]["sapling_no_deposit_height"]
        self.assertEqual(vp.compare(with_w, partial), ["main.sapling_no_deposit_height: 'NO_ACTIVATION_HEIGHT' != None"])
        unset = vp.extract(reader(base, params_h=w_h))
        self.assertEqual(vp.skipped_lines(with_w, unset), [])
        self.assertEqual(vp.compare(with_w, unset),
                         ["test.fast.sapling_no_deposit_height: 536224 != 'NO_ACTIVATION_HEIGHT'"])
        # The skip is W's alone: a coinbase step height still differs when one side sets it.
        step = "        consensus.nPQCoinbaseHeight = 527008;\n"
        stepped = vp.extract(reader(klass("CMainParams", NO) + testnet(fast_extra=step) + klass("CRegTestParams", NO)))
        self.assertEqual(vp.compare(stepped, without),
                         ["test.fast.pq_coinbase_step1_height: 527008 != 'NO_ACTIVATION_HEIGHT'"])

    def test_pq_features_keys(self):
        # The first-use height and its peer version are read on every line (0 without the field), Bonsai's
        # height only from a tree that declares it (ycash-dd does not).
        base = klass("CMainParams", NO) + testnet() + klass("CRegTestParams", NO)
        without = vp.extract(reader(base))
        for net in (without["main"], without["test"]["fast"]):
            self.assertEqual((net["pq_features_use_height"], net["pq_features_protocol_version"]), (0, 0))
            self.assertNotIn("pq_bonsai_height", net)
        fields = PARAMS_H + ("int pqBonsaiHeight = NetworkUpgrade::NO_ACTIVATION_HEIGHT;\n"
                             "int nPQFeaturesUseHeight = 0;\nint nPQFeaturesProtocolVersion = 0;\n")
        fast = ("        consensus.pqBonsaiHeight = 510400;\n        consensus.nPQFeaturesUseHeight = 540000;\n"
                "        consensus.nPQFeaturesProtocolVersion = 270400;\n")
        tree = klass("CMainParams", NO) + testnet(fast_extra=fast) + klass("CRegTestParams", NO)
        with_all = vp.extract(reader(tree, params_h=fields))
        got = with_all["test"]["fast"]
        self.assertEqual((got["pq_bonsai_height"], got["pq_features_use_height"], got["pq_features_protocol_version"]),
                         (510400, 540000, 270400))
        self.assertEqual(with_all["main"]["pq_bonsai_height"], "NO_ACTIVATION_HEIGHT")
        # Bonsai is skipped, by name, against a line without it; the other two never are.
        self.assertEqual(vp.skipped_lines(with_all, without), ["skipped: only one line has pq_bonsai_height"])
        self.assertEqual(vp.compare(with_all, without),
                         ["test.fast.pq_features_protocol_version: 270400 != 0",
                          "test.fast.pq_features_use_height: 540000 != 0"])
        unset = vp.extract(reader(base, params_h=fields))
        self.assertIn("test.fast.pq_bonsai_height: 510400 != 'NO_ACTIVATION_HEIGHT'", vp.compare(with_all, unset))

    def test_missing_field_is_a_parse_failure(self):
        # A params.h that lost (or renamed) a field its line must have never reads as "not set" or "not on this line".
        base = klass("CMainParams", NO) + testnet() + klass("CRegTestParams", NO)

        def params_h(fields, marker=""):
            return PARAMS_H + marker + "".join("int %s = 0;\n" % f for f in fields)

        yugen = "enum UpgradeIndex : uint32_t {\n    UPGRADE_YUGEN,\n};\n"
        vp.extract(reader(base, params_h=params_h(vp.YCASH6_FIELDS, yugen)))
        self.assertIn("nSaplingNoDepositHeight", vp.YCASH6_FIELDS)
        for field in vp.YCASH6_FIELDS:
            rest = [f for f in vp.YCASH6_FIELDS if f != field]
            with self.assertRaisesRegex(vp.ParseError, "a tree with UPGRADE_YUGEN must declare %s$" % field):
                vp.extract(reader(base, params_h=params_h(rest, yugen)))
            vp.extract(reader(base, params_h=params_h(rest)))
        # The marker in a comment is no marker.
        vp.extract(reader(base, params_h=PARAMS_H + "// UPGRADE_YUGEN is ycash6's\n"))
        # The other line: the two common fields, once version.h has their version.
        version_h = VERSION_H + "static const int PQ_FEATURES_PROTOCOL_VERSION = 270400;\n"
        vp.extract(reader(base, params_h=params_h(vp.PQ_FEATURES_FIELDS), version_h=version_h))
        for field in vp.PQ_FEATURES_FIELDS:
            rest = [f for f in vp.PQ_FEATURES_FIELDS if f != field]
            with self.assertRaisesRegex(vp.ParseError, "must declare %s$" % field):
                vp.extract(reader(base, params_h=params_h(rest), version_h=version_h))

    def test_command_line_names_skipped_keys_and_fails_on_a_missing_field(self):
        tool = os.path.join(HERE, "yellowback-vault-params.py")
        base = klass("CMainParams", NO) + testnet() + klass("CRegTestParams", NO)
        optional = PARAMS_H + "".join("int %s = NetworkUpgrade::NO_ACTIVATION_HEIGHT;\n" % f for f in vp.LINE_OPTIONAL.values())
        docs = [vp.extract(reader(base, params_h=optional)), vp.extract(reader(base))]
        with tempfile.TemporaryDirectory() as tmp:
            paths = [os.path.join(tmp, n) for n in ("a.json", "b.json")]
            for path, doc in zip(paths, docs):
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(doc, fh)
            for pair, want in ((paths, ["skipped: only one line has pq_bonsai_height",
                                        "skipped: only one line has sapling_no_deposit_height",
                                        "Vault chain parameters identical on both lines, apart from the 2 skipped above"]),
                               ((paths[0], paths[0]), ["Vault chain parameters identical on both lines"])):
                got = subprocess.run([sys.executable, tool, "compare", *pair], capture_output=True, text=True)
                self.assertEqual((got.returncode, got.stdout.splitlines()), (0, want), got.stderr)
            read = reader(base, params_h=PARAMS_H + "enum UpgradeIndex : uint32_t {\n    UPGRADE_YUGEN,\n};\n")
            for path in vp.FILES:
                full = os.path.join(tmp, path)
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w", encoding="utf-8") as fh:
                    fh.write(read(path))
            got = subprocess.run([sys.executable, tool, "extract", "--root", tmp], capture_output=True, text=True)
            self.assertEqual((got.returncode, got.stdout), (2, ""))
            self.assertIn("must declare nPQCoinbaseHeight, nPQCoinbaseOnlyHeight", got.stderr)

    def test_release_rule_r12_pq_features(self):
        def problems(use, version=270400):
            return vp.pq_features_problems({"fast": {"pq_features_use_height": use, "pq_features_protocol_version": version}})

        for use in (0, None, "NO_ACTIVATION_HEIGHT", 510400, 536224):
            self.assertEqual(len(problems(use)), 1, use)
        self.assertEqual(problems(536225), [])
        self.assertEqual(problems(540000), [])
        # The peer version is exactly 270400: not unset, not the coinbase rule's (which would keep beta6 peers), not more.
        for version in (0, None, 270300, 270399, 270401, 999999):
            self.assertEqual(problems(540000, version),
                             ["R12: testnet-yb-fast's peer protocol version of the post-quantum features "
                              "(nPQFeaturesProtocolVersion) must be 270400 (got %r)" % version])
        # No other public network names any of the three.
        good = {"pq_features_use_height": 540000, "pq_features_protocol_version": 270400, "pq_bonsai_height": 510400}
        clean = {"pq_features_use_height": 0, "pq_features_protocol_version": 0, "pq_bonsai_height": "NO_ACTIVATION_HEIGHT"}
        self.assertEqual(vp.pq_features_problems({"fast": good, "slow": clean, "legacy": clean}, clean), [])
        for key, value in good.items():
            bad = dict(clean, **{key: value})
            for test, main, name in (({"fast": good}, bad, "mainnet"), ({"fast": good, "slow": bad}, clean, "testnet-yb-slow"),
                                     ({"fast": good, "legacy": bad}, clean, "testnet-legacy")):
                self.assertEqual(vp.pq_features_problems(test, main), ["R12: %s must not name %s (got %r)" % (name, key, value)])
        for version, bound in (("6.25.0-beta6", False), ("6.25.0-beta7", True), ("6.25.0-beta10", True), ("6.25.0-rc1", True),
                               ("6.25.0", True), ("6.25.0-1", True), ("6.25.1-beta1", True), ("6.24.9", False),
                               ("6.22.0-rc3", False), ("6.26.0-beta1", True)):
            self.assertEqual(vp.r12_applies(None, version, {}), bound, version)
        # No version: bound when the tree carries the features' protocol version.
        self.assertFalse(vp.r12_applies("final", None, {"fast": {}}))
        self.assertTrue(vp.r12_applies("beta", None, {"fast": {"pq_features_protocol_version": 270400}}))

    def test_real_tree(self):
        root = os.path.join(HERE, "..")

        def read(p):
            with open(os.path.join(root, p), encoding="utf-8") as f:
                return f.read()

        r = vp.extract(read)
        nets = [r["main"], r["regtest"]] + [r["test"][p] for p in ("fast", "slow", "legacy")]
        for net in nets:
            self.assertEqual(net["vault_protocol_version"], r["version"]["PROTOCOL_VERSION"])
        # Testnet plan T-8: the Vault-era protocol version is taken with rc1, above the live floor,
        # and the peer floor stays at or below it (R3-R5 hold on this tree).
        self.assertGreater(r["version"]["PROTOCOL_VERSION"], vp.LIVE_NETWORK_PROTOCOL_VERSION)
        self.assertLessEqual(r["version"]["MIN_PEER_PROTO_VERSION"], vp.LIVE_NETWORK_PROTOCOL_VERSION)
        self.assertEqual([p for p in vp.release_problems(r, "rc") if p.split(":")[0] in ("R3", "R4", "R5", "R6")], [])
        # testnet plan Revision 3: fast 510,400 / 48, slow unset until its first rc / 16,128, legacy never.
        self.assertEqual(r["test"]["fast"]["vault_activation_height"], 510400)
        self.assertEqual(r["test"]["fast"]["vault_min_set_maturity"], 48)
        self.assertEqual(r["test"]["slow"]["vault_min_set_maturity"], 16128)
        self.assertEqual(r["test"]["legacy"]["vault_activation_height"], "NO_ACTIVATION_HEIGHT")
        for p in ("fast", "slow", "legacy"):
            self.assertEqual(r["test"][p]["pq_falcon_height"], 0)
        self.assertEqual(r["main"]["pq_falcon_height"], 0)
        self.assertEqual(r["regtest"]["vault_min_set_maturity"], 2)
        self.assertEqual(r["main"]["vault_min_set_maturity"], 16128)
        # pqready plan RC-3: the fast testnet asks peers for the PQ coinbase protocol version from step 1; no other
        # network has a peer minimum of its own.
        self.assertEqual(r["test"]["fast"]["pq_peer_min_protocol_version_height"],
                         r["test"]["fast"]["pq_coinbase_step1_height"])
        self.assertGreater(r["test"]["fast"]["pq_peer_min_protocol_version"], r["version"]["PROTOCOL_VERSION"])
        for net in (r["main"], r["regtest"], r["test"]["slow"], r["test"]["legacy"]):
            self.assertEqual(net["pq_peer_min_protocol_version"], 0)
            self.assertEqual(net["pq_peer_min_protocol_version_height"], "NO_ACTIVATION_HEIGHT")
        # The post-quantum features (doc/pqready.md): a peer version, and later a first-use height, on the fast
        # testnet alone; the height is unset until the release cut (R12) or above the bound. Bonsai's height:
        # a line that has it names none outside the fast testnet, where it is PQREADY's or not set yet.
        self.assertEqual(r["test"]["fast"]["pq_features_protocol_version"], 270400)
        use = r["test"]["fast"]["pq_features_use_height"]
        self.assertTrue(use == 0 or use > vp.PQ_FEATURES_USE_HEIGHT_ABOVE, use)
        self.assertEqual("pq_bonsai_height" in r["main"], "pqBonsaiHeight" in read("src/consensus/params.h"))
        self.assertIn(r["test"]["fast"].get("pq_bonsai_height", "NO_ACTIVATION_HEIGHT"), ("NO_ACTIVATION_HEIGHT", 510400))
        for net in (r["main"], r["regtest"], r["test"]["slow"], r["test"]["legacy"]):
            self.assertEqual((net["pq_features_use_height"], net["pq_features_protocol_version"]), (0, 0))
            self.assertEqual(net.get("pq_bonsai_height", "NO_ACTIVATION_HEIGHT"), "NO_ACTIVATION_HEIGHT")
        # The shadow-fork plan: each network's own branch IDs; mainnet's, fast's and regtest's are global.
        for net in (r["main"], r["regtest"], r["test"]["fast"], r["test"]["legacy"]):
            self.assertEqual(net["vault_branch_id"], "6d5b7a31")
        self.assertEqual(r["test"]["slow"]["vault_branch_id"], "e1f1cc08")
        self.assertEqual(r["test"]["slow"]["shadow_branch_id"], "57a24d5d")
        self.assertEqual(r["test"]["legacy"]["shadow_branch_id"], "35706728")
        # PQREADY (doc/pqready.md): a height only where Vault has one (fast, the same height), its own IDs.
        for net in (r["main"], r["regtest"], r["test"]["slow"], r["test"]["legacy"]):
            self.assertEqual(net["pqready_activation_height"], "NO_ACTIVATION_HEIGHT")
        self.assertEqual(r["test"]["fast"]["pqready_activation_height"], r["test"]["fast"]["vault_activation_height"])
        for net in (r["main"], r["regtest"], r["test"]["fast"], r["test"]["legacy"]):
            self.assertEqual(net["pqready_branch_id"], "50515231")
        self.assertEqual(r["test"]["slow"]["pqready_branch_id"], "ca64035f")
        self.assertEqual(r["test"]["slow"]["shadow_split_height"], r["test"]["legacy"]["shadow_split_height"])
        self.assertNotIn("shadow_split_height", r["test"]["fast"])
        self.assertNotIn("shadow_split_height", r["main"])
        # beta3 item 5: the YDF mandate's end on every network (the fast value is the release-cut one, R9).
        self.assertEqual(r["main"]["ydf_mandate_end_height"], 2275000)
        self.assertEqual(r["regtest"]["ydf_mandate_end_height"], 5)
        for p in ("slow", "legacy"):
            self.assertEqual(r["test"][p]["ydf_mandate_end_height"], 2275000)
        fast_ydf = r["test"]["fast"]["ydf_mandate_end_height"]
        self.assertTrue(r["test"]["fast"]["vault_activation_height"] < fast_ydf < 900000)
        # PQ-D29: the coinbase step heights are compiled for the fast testnet only, on both lines.
        fast = r["test"]["fast"]
        others = (r["main"], r["regtest"], r["test"]["slow"], r["test"]["legacy"])
        self.assertEqual((fast["pq_coinbase_step1_height"], fast["pq_coinbase_step2_height"]), (527008, 535072))
        for net in others:
            for key in ("pq_coinbase_step1_height", "pq_coinbase_step2_height"):
                self.assertEqual(net[key], "NO_ACTIVATION_HEIGHT", key)
        # The Sapling no-deposit height W (LINE_OPTIONAL): fast only on a line that carries the rule
        # (ycash6), no key on any network of a line that does not (ycash-dd).
        with open(os.path.join(HERE, "..", "src", "consensus", "params.h"), encoding="utf-8") as f:
            has_w = "nSaplingNoDepositHeight" in f.read()
        for net in (fast,) + others:
            self.assertEqual("sapling_no_deposit_height" in net, has_w)
        if has_w:
            # A line that carries W (ycash6) sets it on the fast testnet, 536224; a line without the field
            # (ycash-dd) has has_w false and skips this.
            self.assertEqual(fast["sapling_no_deposit_height"], 536224)
            for net in others:
                self.assertEqual(net["sapling_no_deposit_height"], "NO_ACTIVATION_HEIGHT")

    def test_shadow_profiles_read_mainnet_then_their_own(self):
        # slow and legacy are CMainParams, then CTestNetShadowParams, then their own body; a later body overrides.
        main_extra = "        consensus.pqFalconHeight = 0;\n"
        cp = klass("CMainParams", "3300000", main_extra) + testnet(split="3100000") + klass("CRegTestParams", NO)
        r = vp.extract(reader(cp))
        for p in ("slow", "legacy"):
            self.assertEqual(r["test"][p]["vault_activation_height"], "NO_ACTIVATION_HEIGHT")   # overrides mainnet's
            self.assertEqual(r["test"][p]["vault_protocol_version"], 270013)                   # mainnet's
            self.assertEqual(r["test"][p]["pq_falcon_height"], 0)                              # mainnet's
            self.assertEqual(r["test"][p]["shadow_split_height"], 3100000)
        self.assertEqual(r["main"]["vault_activation_height"], 3300000)
        # A literal split height in the base, and the table's shadow ID when a profile names none.
        cp = (klass("CMainParams", NO) + testnet(legacy_extra="").replace(
            "SetShadowSplitHeight(TESTNET_SHADOW_SPLIT_HEIGHT)", "SetShadowSplitHeight(3200000)") + klass("CRegTestParams", NO))
        r = vp.extract(reader(cp))
        self.assertEqual(r["test"]["legacy"]["shadow_split_height"], 3200000)
        self.assertEqual(r["test"]["legacy"]["shadow_branch_id"], "57a24d5d")
        # Twice in one body is ambiguous: fail closed.
        dup = ("        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nBranchId = SLOW_VAULT_BRANCH_ID;\n" * 2)
        with self.assertRaises(vp.ParseError):
            vp.extract(reader(klass("CMainParams", NO) + testnet(slow_extra=dup) + klass("CRegTestParams", NO)))
        # An unknown branch-ID constant, or no split height at all: fail closed.
        bad = "        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nBranchId = NO_SUCH_BRANCH_ID;\n"
        with self.assertRaises(vp.ParseError):
            vp.extract(reader(klass("CMainParams", NO) + testnet(slow_extra=bad) + klass("CRegTestParams", NO)))
        nosplit = testnet().replace("        SetShadowSplitHeight(TESTNET_SHADOW_SPLIT_HEIGHT);\n", "")
        with self.assertRaises(vp.ParseError):
            vp.extract(reader(klass("CMainParams", NO) + nosplit + klass("CRegTestParams", NO)))

    def test_release_rules_r1_through_r7(self):
        att = "ab" * 32
        doc = {
            "version": {"PROTOCOL_VERSION": 270200, "MIN_PEER_PROTO_VERSION": 170002},
            "main": {"vault_protocol_version": 270200, "vault_activation_height": 3300000,
                     "pq_falcon_height": 0, "vault_min_set_maturity": 16128},
            "test": {p: {"vault_protocol_version": 270200, "vault_activation_height": "NO_ACTIVATION_HEIGHT",
                         "pq_falcon_height": 0, "vault_min_set_maturity": 16128} for p in ("fast", "slow", "legacy")},
            "yellowback_params": {"main_attestor_set_id": att, "test_attestor_set_id": None,
                                  "testfast_attestor_set_id": None},
        }
        # The shadow forks are ready (R8; test_release_rule_r8_shadow_fork).
        doc["main"]["vault_branch_id"] = "6d5b7a31"
        doc["test"]["slow"].update(vault_branch_id="e1f1cc08", shadow_branch_id="57a24d5d", shadow_split_height=3100000, shadow_split_hash=SPLIT_HASH)
        doc["test"]["legacy"].update(vault_branch_id="6d5b7a31", shadow_branch_id="35706728", shadow_split_height=3100000, shadow_split_hash=SPLIT_HASH)
        doc["test"]["fast"]["ydf_mandate_end_height"] = 511752   # R9 (test_release_rules_by_stage)
        self.assertEqual(vp.release_problems(doc), [])
        doc["main"]["vault_activation_height"] = "NO_ACTIVATION_HEIGHT"
        self.assertTrue(any(p.startswith("R1:") for p in vp.release_problems(doc)))
        doc["main"]["vault_activation_height"] = 3300000
        doc["yellowback_params"]["main_attestor_set_id"] = "0" * 64
        self.assertTrue(any(p.startswith("R2:") for p in vp.release_problems(doc)))
        doc["yellowback_params"]["main_attestor_set_id"] = att
        doc["main"]["vault_protocol_version"] = 270013
        self.assertTrue(any(p.startswith("R3:") for p in vp.release_problems(doc)))
        doc["main"]["vault_protocol_version"] = 270200
        doc["version"]["PROTOCOL_VERSION"] = 270013
        self.assertTrue(any(p.startswith("R4:") for p in vp.release_problems(doc)))
        doc["version"]["PROTOCOL_VERSION"] = 270200
        doc["version"]["MIN_PEER_PROTO_VERSION"] = 270200
        self.assertTrue(any(p.startswith("R5:") for p in vp.release_problems(doc)))
        doc["version"]["MIN_PEER_PROTO_VERSION"] = 270013
        doc["main"]["pq_falcon_height"] = 1
        self.assertTrue(any(p.startswith("R6:") for p in vp.release_problems(doc)))
        doc["main"]["pq_falcon_height"] = 0
        # R7 per testnet profile: a Vault height comes with that network's own YED set; legacy never has one.
        doc["test"]["fast"]["vault_activation_height"] = 100
        self.assertTrue(any(p.startswith("R7: testnet-yb-fast") for p in vp.release_problems(doc)))
        doc["yellowback_params"]["test_attestor_set_id"] = att   # slow's set does not serve fast
        self.assertTrue(any(p.startswith("R7: testnet-yb-fast") for p in vp.release_problems(doc)))
        self.assertTrue(any(p.startswith("R7: testnet-yb-slow") for p in vp.release_problems(doc)))
        doc["yellowback_params"]["testfast_attestor_set_id"] = att
        doc["test"]["slow"]["vault_activation_height"] = 200
        self.assertEqual(vp.release_problems(doc), [])
        doc["test"]["legacy"]["vault_activation_height"] = 300
        self.assertTrue(any(p.startswith("R7: testnet-legacy") for p in vp.release_problems(doc)))
        doc["test"]["legacy"]["vault_activation_height"] = "NO_ACTIVATION_HEIGHT"
        self.assertEqual(vp.release_problems(doc), [])

    def test_release_rule_r11_pqready_order(self):
        # R11 (doc/pqready.md): a Vault height needs a PQREADY height at or below it, on every network and at
        # every stage. The node refuses the same schedules at start-up; regtest cannot reach the first one.
        def doc(main_vault, main_pq, fast_vault="NO_ACTIVATION_HEIGHT", fast_pq="NO_ACTIVATION_HEIGHT"):
            return {"main": {"vault_activation_height": main_vault, "pqready_activation_height": main_pq},
                    "test": {"fast": {"vault_activation_height": fast_vault, "pqready_activation_height": fast_pq},
                             "slow": {"vault_activation_height": "NO_ACTIVATION_HEIGHT",
                                      "pqready_activation_height": "NO_ACTIVATION_HEIGHT"},
                             "legacy": {"vault_activation_height": "NO_ACTIVATION_HEIGHT",
                                        "pqready_activation_height": "NO_ACTIVATION_HEIGHT"}}}
        NONE = "NO_ACTIVATION_HEIGHT"

        def r11(d):
            return vp.pqready_order_problems(d["main"], d["test"])
        self.assertEqual(r11(doc(NONE, NONE)), [])
        self.assertEqual(r11(doc(NONE, 100)), [])             # PQREADY alone is a schedule
        self.assertEqual(r11(doc(3300000, 3300000)), [])      # the same height is a schedule
        self.assertEqual(r11(doc(3300000, 3200000)), [])
        self.assertEqual(r11(doc(3300000, NONE)),
                         ["R11: mainnet names an UPGRADE_VAULT height (3300000) and no UPGRADE_PQREADY height"])
        self.assertEqual(r11(doc(3300000, 3300001)),
                         ["R11: mainnet activates UPGRADE_PQREADY (3300001) above UPGRADE_VAULT (3300000)"])
        self.assertEqual(r11(doc(NONE, NONE, 510400, 510400)), [])
        self.assertEqual(r11(doc(NONE, NONE, 510400, NONE)),
                         ["R11: testnet-yb-fast names an UPGRADE_VAULT height (510400) and no UPGRADE_PQREADY height"])
        # A document from before the slot (no PQREADY height at all) has no such rule.
        old = doc(3300000, NONE)
        del old["main"]["pqready_activation_height"]
        self.assertEqual(r11(old), [])
        # It is part of the release rules at every stage, the beta's invariants included.
        for stage in vp.STAGES:
            self.assertTrue(any(p.startswith("R11:") for p in vp.release_problems(doc(3300000, NONE), stage)), stage)
            self.assertFalse(any(p.startswith("R11:") for p in vp.release_problems(doc(3300000, 3300000), stage)), stage)
        # From source: mainnet with a Vault height and the PQREADY line left at no height.
        r = vp.extract(reader(klass("CMainParams", "3300000") + testnet() + klass("CRegTestParams", NO)))
        self.assertEqual(r["main"]["pqready_activation_height"], "NO_ACTIVATION_HEIGHT")
        self.assertTrue(any(p.startswith("R11: mainnet") for p in vp.release_problems(r, "beta")))
        # The tree itself passes.
        def read(p):
            with open(os.path.join(HERE, "..", p), encoding="utf-8") as f:
                return f.read()
        real = vp.extract(read)
        self.assertEqual(vp.pqready_order_problems(real["main"], real["test"]), [])

    def test_release_rule_r8_shadow_fork(self):
        att = "ab" * 32
        net = {"vault_protocol_version": 270200, "vault_activation_height": "NO_ACTIVATION_HEIGHT",
               "pq_falcon_height": 0, "vault_min_set_maturity": 16128, "vault_branch_id": "6d5b7a31"}
        doc = {
            "version": {"PROTOCOL_VERSION": 270200, "MIN_PEER_PROTO_VERSION": 170002},
            "main": dict(net, vault_activation_height=3300000),
            "test": {"fast": dict(net, ydf_mandate_end_height=511752),
                     "slow": dict(net, vault_branch_id="e1f1cc08", shadow_branch_id="57a24d5d",
                                  shadow_split_height=3100000, shadow_split_hash=SPLIT_HASH),
                     "legacy": dict(net, shadow_branch_id="35706728", shadow_split_height=3100000, shadow_split_hash=SPLIT_HASH)},
            "yellowback_params": {"main_attestor_set_id": att, "test_attestor_set_id": None,
                                  "testfast_attestor_set_id": None},
        }
        self.assertEqual(vp.release_problems(doc), [])
        # An unset H_S is "shadow fork not ready", for an rc too.
        doc["test"]["slow"]["shadow_split_height"] = "NO_ACTIVATION_HEIGHT"
        doc["test"]["legacy"]["shadow_split_height"] = "NO_ACTIVATION_HEIGHT"
        problems = vp.release_problems(doc)
        self.assertIn("R8: testnet-yb-slow shadow fork not ready: the split height H_S (TESTNET_SHADOW_SPLIT_HEIGHT) is unset",
                      problems)
        self.assertIn("R8: testnet-legacy shadow fork not ready: the split height H_S (TESTNET_SHADOW_SPLIT_HEIGHT) is unset",
                      problems)
        # H_S is an rc and final rule: a beta ships before the harvest fixes it.
        self.assertEqual(vp.release_problems(doc, "beta"), [])
        self.assertEqual([p.split(":")[0] for p in vp.release_problems(doc, "rc") if p.startswith("R8")], ["R8", "R8"])
        doc["test"]["slow"]["shadow_split_height"] = doc["test"]["legacy"]["shadow_split_height"] = 3100000
        # H_S set without the checkpoint at H_S: refused too.
        doc["test"]["legacy"]["shadow_split_hash"] = None
        self.assertIn("R8: testnet-legacy shadow fork not ready: the checkpoint at H_S (TESTNET_SHADOW_SPLIT_HASH) is unset",
                      vp.release_problems(doc, "rc"))
        doc["test"]["legacy"]["shadow_split_hash"] = SPLIT_HASH
        # slow's Vault under mainnet's ID, or slow and legacy sharing a shadow ID: refused.
        doc["test"]["slow"]["vault_branch_id"] = "6d5b7a31"
        for stage in vp.STAGES:   # the branch IDs are an invariant at every stage, a beta's too
            self.assertIn("R8: testnet-yb-slow must activate Vault under a branch ID of its own, not mainnet's",
                          vp.release_problems(doc, stage))
        doc["test"]["slow"]["vault_branch_id"] = "e1f1cc08"
        doc["test"]["legacy"]["shadow_branch_id"] = "57a24d5d"
        self.assertIn("R8: testnet-yb-slow and testnet-legacy must not share a shadow branch ID", vp.release_problems(doc))
        doc["test"]["legacy"]["shadow_branch_id"] = "35706728"
        del doc["test"]["legacy"]["shadow_branch_id"]
        self.assertIn("R8: testnet-legacy must sign after H_S under a branch ID of its own", vp.release_problems(doc))
    def test_stage_of(self):
        self.assertEqual(vp.stage_of("6.22.0-beta1"), ("6.22", "beta"))
        self.assertEqual(vp.stage_of("6.22.0-rc12"), ("6.22", "rc"))
        self.assertEqual(vp.stage_of("6.22.0"), ("6.22", "final"))
        self.assertEqual(vp.stage_of("6.22.1-3"), ("6.22", "final"))   # BUILD > 50: a later build of a release
        self.assertEqual(vp.stage_of("6.21.4-rc1"), ("6.21", "rc"))
        for bad in ("", None, "6.22", "v6.22.0", "6.22.0-rc0", "6.22.0-rc", "6.22.0-alpha1", "6.22.0-rc1 ", "6.22.0-0"):
            self.assertIsNone(vp.stage_of(bad), bad)

    def test_release_rules_by_stage(self):
        """Testnet plan §5.1 (T-8): beta, rc and final tags carry different rule sets."""
        att = "ab" * 32
        no = "NO_ACTIVATION_HEIGHT"

        def doc(proto=270200, main_height=no, main_att=None, fast=510400, fast_att=att, slow=no, slow_att=None,
                legacy=no, fast_ydf=512400):
            net = {"vault_protocol_version": proto, "pq_falcon_height": 0, "vault_min_set_maturity": 16128,
                   "vault_branch_id": "6d5b7a31"}
            return {
                "version": {"PROTOCOL_VERSION": proto, "MIN_PEER_PROTO_VERSION": 270013},
                "main": dict(net, vault_activation_height=main_height),
                "test": {"fast": dict(net, vault_activation_height=fast, ydf_mandate_end_height=fast_ydf),
                         "slow": dict(net, vault_activation_height=slow, vault_branch_id="e1f1cc08",
                                      shadow_branch_id="57a24d5d", shadow_split_height=3099999, shadow_split_hash=SPLIT_HASH),
                         "legacy": dict(net, vault_activation_height=legacy, shadow_branch_id="35706728",
                                        shadow_split_height=3099999, shadow_split_hash=SPLIT_HASH)},
                "yellowback_params": {"main_attestor_set_id": main_att, "test_attestor_set_id": slow_att,
                                      "testfast_attestor_set_id": fast_att},
            }

        def rules(d, stage):
            return sorted(p.split(":")[0] for p in vp.release_problems(d, stage))

        rc1 = doc()
        self.assertEqual(rules(rc1, "rc"), [])
        self.assertEqual(rules(rc1, "final"), ["R1", "R2"])
        self.assertEqual(rules(rc1, "beta"), [])
        # A beta carries no heights, sets or protocol version; an rc needs the bump (R3) and fast's set.
        beta = doc(proto=270013, fast_att=None)
        self.assertEqual(rules(beta, "beta"), [])
        self.assertEqual(rules(beta, "rc"), ["R3", "R7 (rc)"])
        # Legacy never activates, at every stage.
        for stage in vp.STAGES:
            self.assertIn("R7", rules(doc(legacy=600000), stage))
        # testnet-yb-slow: a height alone is its pending activation on an rc, not on a final release.
        pending = doc(slow=520000)
        self.assertEqual(rules(pending, "rc"), [])
        self.assertEqual(rules(pending, "final"), ["R1", "R2", "R7"])
        self.assertEqual(rules(doc(slow_att=att), "rc"), ["R7 (rc)"])
        self.assertEqual(rules(doc(slow=520000, slow_att=att), "rc"), [])
        # Mainnet on an rc: unset, or both set by the owner; never one of the two.
        self.assertEqual(rules(doc(main_height=3300000), "rc"), ["R1/R2 (rc)"])
        self.assertEqual(rules(doc(main_att=att), "rc"), ["R1/R2 (rc)"])
        final = doc(main_height=3300000, main_att=att, slow=520000, slow_att=att)
        self.assertEqual(rules(final, "rc"), [])
        self.assertEqual(rules(final, "final"), [])
        with self.assertRaises(ValueError):
            vp.release_problems(final, "gamma")
        # R9 (beta3 item 5): fast's YDF mandate end must be set, and not the provisional value, on an rc
        # or a final tag, and on a beta from 6.22.0-beta3 on (the beta3 cut); the beta1 and beta2 tags
        # stay valid, and a beta named by no version gets the strictest reading.
        provisional = vp.PROVISIONAL_FAST_YDF_MANDATE_END_HEIGHT
        for version in ("6.22.0-beta1", "6.22.0-beta2"):
            self.assertEqual(sorted(p.split(":")[0] for p in vp.release_problems(doc(fast_ydf=provisional), "beta", version)), [])
        for version in ("6.22.0-beta3", "6.22.0-beta10", "6.22.1-beta1", "6.23.0-beta1", None, "6.22.0"):
            self.assertEqual(sorted(p.split(":")[0] for p in vp.release_problems(doc(fast_ydf=provisional), "beta", version)),
                             ["R9"], version)
            self.assertEqual(sorted(p.split(":")[0] for p in vp.release_problems(doc(fast_ydf=None), "beta", version)),
                             ["R9"], version)
            self.assertEqual(vp.release_problems(doc(fast_ydf=511752), "beta", version), [], version)
        self.assertFalse(vp.r9_applies("beta", "6.22.0-beta2"))
        self.assertTrue(vp.r9_applies("beta", "6.22.0-beta3"))
        self.assertTrue(vp.r9_applies("rc", "6.22.0-rc1"))
        self.assertEqual(rules(doc(fast_ydf=provisional), "beta"), ["R9"])
        self.assertEqual(rules(doc(fast_ydf=provisional), "rc"), ["R9"])
        self.assertIn("R9", rules(doc(fast_ydf=provisional, main_height=3300000, main_att=att), "final"))
        self.assertEqual(rules(doc(fast_ydf=None), "rc"), ["R9"])
        self.assertEqual(rules(doc(fast_ydf=511752), "rc"), [])

    def test_ydf_mandate_end_height(self):
        """beta3 item 5: nYdfMandateEndHeight per network; fast overrides its base through the named constant."""
        def tree(fast_extra, const="600000"):
            return ("static const int TESTNET_FAST_YDF_MANDATE_END_HEIGHT = %s;\n" % const
                    + klass("CMainParams", NO, "        nYdfMandateEndHeight = 2275000;\n")
                    + testnet(base_extra="        nYdfMandateEndHeight = 900000;\n", fast_extra=fast_extra)
                    + klass("CRegTestParams", NO, "        nYdfMandateEndHeight = 5;\n"))
        own = "        nYdfMandateEndHeight = TESTNET_FAST_YDF_MANDATE_END_HEIGHT;\n"
        r = vp.extract(reader(tree(own)))
        self.assertEqual(r["main"]["ydf_mandate_end_height"], 2275000)
        self.assertEqual(r["regtest"]["ydf_mandate_end_height"], 5)
        self.assertEqual(r["test"]["fast"]["ydf_mandate_end_height"], 600000)
        for p in ("slow", "legacy"):   # mainnet's, through CMainParams
            self.assertEqual(r["test"][p]["ydf_mandate_end_height"], 2275000)
        # Without the override the fast profile reads its base's value.
        self.assertEqual(vp.extract(reader(tree("")))["test"]["fast"]["ydf_mandate_end_height"], 900000)
        # A different constant on the other line is a cross-line difference.
        other = vp.extract(reader(tree(own, const="511752")))
        self.assertEqual(vp.compare(r, other), ["test.fast.ydf_mandate_end_height: 600000 != 511752"])
        # The constant named but not defined: fail closed.
        with self.assertRaises(vp.ParseError):
            vp.extract(reader(tree(own).replace("static const int TESTNET_FAST_YDF_MANDATE_END_HEIGHT = 600000;\n", "")))

    def test_release_notes_r10(self):
        """R10 (the beta3 cut): the notes a tag publishes exist and hold no placeholder."""
        def files(d):
            def read(path):
                if path not in d:
                    raise OSError(path)
                return d[path]
            return read
        v = "6.22.0-beta3"
        own = "doc/release-notes/release-notes-%s.md" % v
        self.assertEqual(vp.notes_problems(files({own: "ycashd v%s\n\nThe end is 512,300.\n" % v}), v), [])
        for marker in vp.NOTES_PLACEHOLDERS:
            got = vp.notes_problems(files({own: "title\n\nline %s here\n" % marker}), v)
            self.assertEqual(got, ["R10: %s line 3 still holds the placeholder %r" % (own, marker)])
        self.assertEqual(vp.notes_problems(files({own: " \n"}), v), ["R10: the release notes %s are empty" % own])
        self.assertTrue(vp.notes_problems(files({}), v)[0].startswith("R10: no release notes for 6.22.0-beta3"))
        # ycash-dd: the tag's section of the running notes, up to the next `Changes in` heading only.
        head = vp.NOTES_SECTION % (v, v)
        older = vp.NOTES_SECTION % ("6.22.0-beta2", "6.22.0-beta2")
        running = "x\n\n%s\n%s\n\nok\n\n%s\n%s\n\nTBD long ago\n" % (head, "-" * len(head), older, "-" * len(older))
        where, text, first = vp.release_notes(files({"doc/release-notes.md": running}), v)
        self.assertEqual((where, first), ("doc/release-notes.md (section %r)" % head, 3))
        self.assertNotIn("TBD", text)
        self.assertEqual(vp.notes_problems(files({"doc/release-notes.md": running}), v), [])
        bad = running.replace("\nok\n", "\n<H_END>\n")
        self.assertEqual(vp.notes_problems(files({"doc/release-notes.md": bad}), v),
                         ["R10: doc/release-notes.md (section %r) line 6 still holds the placeholder '<H_END>'" % head])
        # A heading without its underline is not the section; the file wins over the section.
        self.assertTrue(vp.notes_problems(files({"doc/release-notes.md": head + "\nok\n"}), v)[0].startswith("R10: no release"))
        self.assertEqual(vp.release_notes(files({own: "a\n", "doc/release-notes.md": bad}), v)[0], own)


if __name__ == "__main__":
    unittest.main()
