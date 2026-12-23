#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""Unit tests for qa/yellowback-release-heights.sh. No tags are pushed."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SCRIPT = os.path.join(HERE, "yellowback-release-heights.sh")
EXTRACT = os.path.join(HERE, "yellowback-vault-params.py")
NO = "Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT"
ATT = "ab" * 32

PARAMS_H = (
    "int pqFalconHeight = NetworkUpgrade::NO_ACTIVATION_HEIGHT;\n"
    "uint32_t nVaultMinSetMaturity = 16128;\n"
)
PARAMS_CPP = """
const Params& MainParams()
{
    static Params p = [] { Params m; m.attestorSetId = uint256S("%s"); return m; }();
    return p;
}
const Params& TestParams()
{
    static Params p = [] { Params t;%s return t; }();
    return p;
}
const Params& TestFastParams()
{
    static Params p = [] { Params f;%s return f; }();
    return p;
}
"""


def set_id(var, att):
    return "" if att is None else ' %s.attestorSetId = uint256S("%s");' % (var, att)
VERSION_H = "static const int PROTOCOL_VERSION = 270200;\nstatic const int MIN_PEER_PROTO_VERSION = 170002;\n"


def klass(cls, height, extra="", proto=270200, pqready=None):
    """A network class. PQREADY is at Vault's height unless `pqready` names another (R11: a Vault height
    needs PQREADY at or below it)."""
    return """class %s : public CChainParams {
public:
    %s() {
        consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight =
            %s;
        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nProtocolVersion = %s;
        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight =
            %s;
%s    }
    void Setter(int height) {
        consensus.pqFalconHeight = height;
    }
};
static %s %s;
""" % (cls, cls, height if pqready is None else pqready, proto, height, extra, cls, cls.lower())


UPGRADES_H = """static const uint32_t SLOW_SHADOW_BRANCH_ID = 0x57a24d5d;
static const uint32_t SLOW_PQREADY_BRANCH_ID = 0xca64035f;
static const uint32_t SLOW_VAULT_BRANCH_ID = 0xe1f1cc08;
static const uint32_t LEGACY_SHADOW_BRANCH_ID = 0x35706728;
"""
UPGRADES_CPP = """    { .nBranchId = SLOW_SHADOW_BRANCH_ID, .strName = "Shadow", },
    { .nBranchId = 0x50515231, .strName = "PQReady", },
    { .nBranchId = 0x6d5b7a31, .strName = "Vault", },
"""

SPLIT_HASH = "000005030be4763e433447000ef6b98c7ce310a8b0b7bb50f1a6aca3d31e4bef"


def testnet(fast=NO, proto=270200, slow=NO, split="3100000", fast_ydf="511752"):
    """CTestNetParams and testnet-yb-fast (testnet plan Revision 3); the shadow-fork base on mainnet and
    testnet-yb-slow and testnet-legacy (the shadow-fork plan), legacy's Vault unset, split height `split`."""
    out = """static const int TESTNET_FAST_YDF_MANDATE_END_HEIGHT = %s;
static const int TESTNET_SHADOW_SPLIT_HEIGHT = %s;
static const char* const TESTNET_SHADOW_SPLIT_HASH = "%s";
class CTestNetParams : public CChainParams {
protected:
    CTestNetParams() {
        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nProtocolVersion = %s;
    }
};
class CTestNetFastParams : public CTestNetParams {
public:
    CTestNetFastParams() {
        consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight =
            %s;
        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight =
            %s;
        nYdfMandateEndHeight = TESTNET_FAST_YDF_MANDATE_END_HEIGHT;
    }
};
class CTestNetShadowParams : public CMainParams {
protected:
    CTestNetShadowParams() {
        SetShadowSplitHeight(TESTNET_SHADOW_SPLIT_HEIGHT);
    }
};
""" % (fast_ydf, split, "" if split == NO else SPLIT_HASH, proto, fast, fast)
    for cls, height, extra in (("CTestNetSlowParams", slow,
                                "        consensus.vUpgrades[Consensus::UPGRADE_SHADOW].nBranchId = SLOW_SHADOW_BRANCH_ID;\n"
                                "        consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nBranchId = SLOW_PQREADY_BRANCH_ID;\n"
                                "        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nBranchId = SLOW_VAULT_BRANCH_ID;\n"),
                               ("CTestNetLegacyParams", NO,
                                "        consensus.vUpgrades[Consensus::UPGRADE_SHADOW].nBranchId = LEGACY_SHADOW_BRANCH_ID;\n")):
        out += """class %s : public CTestNetShadowParams {
public:
    %s() {
        consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight =
            %s;
        consensus.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight =
            %s;
%s    }
};
""" % (cls, cls, height, height, extra)
    return out


NOTES_VERSIONS = ("6.22.0-beta1", "6.22.0-beta2", "6.22.0-beta3", "6.22.0-rc1", "6.22.0-rc2", "6.22.0-rc3",
                  "6.22.0", "6.22.1", "6.22.1-beta1")


def write_tree(root, main_height="3300000", main_extra="        consensus.pqFalconHeight = 0;\n",
               test_height=NO, reg_extra="        consensus.nVaultMinSetMaturity = 2;\n",
               att=ATT, params_h=PARAMS_H, slow_height=NO, fast_att=None, slow_att=None, proto=270200,
               version_h=VERSION_H, split="3100000", fast_ydf="511752", notes=True, main_pqready=None):
    chain = (klass("CMainParams", main_height, main_extra, proto, main_pqready)
             + testnet(test_height, proto, slow_height, split, fast_ydf)
             + klass("CRegTestParams", NO, reg_extra, proto))
    files = {
        "src/chainparams.cpp": chain,
        "src/consensus/params.h": params_h,
        "src/version.h": version_h,
        "src/yellowback/params.cpp": PARAMS_CPP % (att, set_id("t", slow_att), set_id("f", fast_att)),
        "src/consensus/upgrades.h": UPGRADES_H,
        "src/consensus/upgrades.cpp": UPGRADES_CPP,
    }
    if notes:  # R10: every version a test tags has finished release notes
        for version in NOTES_VERSIONS:
            files["doc/release-notes/release-notes-%s.md" % version] = "ycashd v%s\n\nThe changes.\n" % version
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)


def vp_provisional():
    """PROVISIONAL_FAST_YDF_MANDATE_END_HEIGHT, read from the extractor so the test follows it."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("vp", os.path.join(REPO, "qa", "yellowback-vault-params.py"))
    vp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vp)
    return vp.PROVISIONAL_FAST_YDF_MANDATE_END_HEIGHT


def run(args, cwd=REPO):
    proc = subprocess.run(["bash", SCRIPT] + args, cwd=cwd, capture_output=True, text=True)
    return proc.returncode, proc.stdout + proc.stderr


class ReleaseHeights(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="yb-release-heights-")
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_vault_height_without_pqready_fails(self):
        # R11 (doc/pqready.md): the schedule the node refuses at start-up is refused at release time too.
        for name, pq, text in (("none", NO, "R11: mainnet names an UPGRADE_VAULT height (3300000) and no UPGRADE_PQREADY height"),
                               ("above", "3300001", "R11: mainnet activates UPGRADE_PQREADY (3300001) above UPGRADE_VAULT (3300000)")):
            root = os.path.join(self.tmp, "pqready-" + name)
            write_tree(root, main_pqready=pq)
            code, out = run(["--root", root])
            self.assertEqual(code, 1, out)
            self.assertIn(text, out)
        root = os.path.join(self.tmp, "pqready-below")
        write_tree(root, main_pqready="3200000")
        code, out = run(["--root", root])
        self.assertEqual(code, 0, out)

    def test_ready_tree_passes(self):
        root = os.path.join(self.tmp, "ready")
        write_tree(root)
        code, out = run(["--root", root])
        self.assertEqual(code, 0, out)
        self.assertIn("release heights: ok", out)
        self.assertIn("pqFalconHeight 0", out)
        self.assertIn("nVaultMinSetMaturity 16128", out)

    def test_unset_activation_height_is_refused(self):
        root = os.path.join(self.tmp, "noheight")
        write_tree(root, main_height=NO)
        code, out = run(["--root", root])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: R1: the mainnet UPGRADE_VAULT activation height is unset", out)
        self.assertIn("refusing to release", out)
        warn, warned = run(["--warn", "--root", root])
        self.assertEqual(warn, 0, warned)
        self.assertIn("warning: not a release: continuing", warned)

    def test_unset_falcon_height_is_refused(self):
        root = os.path.join(self.tmp, "nofalcon")
        write_tree(root, main_extra="")
        code, out = run(["--root", root])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: R6: the mainnet pqFalconHeight is unset", out)

    def test_zero_maturity_is_refused(self):
        root = os.path.join(self.tmp, "zeromat")
        write_tree(root, main_extra="        consensus.pqFalconHeight = 0;\n        consensus.nVaultMinSetMaturity = 0;\n")
        code, out = run(["--root", root])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: the mainnet nVaultMinSetMaturity is unset", out)

    def test_missing_maturity_default_fails_closed(self):
        root = os.path.join(self.tmp, "badparse")
        write_tree(root, params_h="int pqFalconHeight = 0;\n")
        code, out = run(["--warn", "--root", root])
        self.assertEqual(code, 2, out)
        self.assertIn("could not extract Vault parameters", out)

    def test_unset_shadow_split_height_is_refused(self):
        # The shadow-fork plan: an rc with slow and legacy is refused while H_S is unset.
        root = os.path.join(self.tmp, "nosplit")
        write_tree(root, split=NO)
        code, out = run(["--root", root])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: R8: testnet-yb-slow shadow fork not ready", out)
        self.assertIn("problem: R8: testnet-legacy shadow fork not ready", out)
        warn, warned = run(["--warn", "--root", root])
        self.assertEqual(warn, 0, warned)

    def test_shadow_split_height_by_stage(self):
        # WP-1 with the stages (testnet plan §5.1): H_S is an rc and final rule; a beta ships without it.
        root = self.rc_tree("rc-nosplit", split=NO)
        code, out = run(["--root", root, "--release-version", "6.22.0-rc1"])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: R8: testnet-yb-slow shadow fork not ready", out)
        code, out = run(["--root", root, "--release-version", "6.22.0-beta1"])
        self.assertEqual(code, 0, out)
        self.assertIn("release stage: beta", out)

    def test_provisional_fast_ydf_mandate_end_by_stage(self):
        # beta3 item 5 (R9): an rc or final tag is refused while the fast profile's YDF mandate end is the
        # provisional value, and so is a beta from 6.22.0-beta3 on (the beta3 cut); the beta1 and beta2
        # tags, which predate the fast profile's own value, still pass.
        root = self.rc_tree("rc-provisional-ydf", fast_ydf=str(vp_provisional()))
        for version in ("6.22.0-rc1", "6.22.0-beta3", "6.22.1-beta1"):
            code, out = run(["--root", root, "--release-version", version])
            self.assertEqual(code, 1, version + ": " + out)
            self.assertIn("problem: R9: testnet-yb-fast's YDF mandate end", out)
            self.assertIn("YDF mandate end %d" % vp_provisional(), out)
        for version in ("6.22.0-beta1", "6.22.0-beta2"):
            code, out = run(["--root", root, "--release-version", version])
            self.assertEqual(code, 0, version + ": " + out)
        code, out = run(["--root", root, "--stage", "beta"])
        self.assertEqual(code, 1, out)
        warn, warned = run(["--warn", "--root", root, "--release-version", "6.22.0-beta3"])
        self.assertEqual(warn, 0, warned)
        self.assertIn("problem: R9", warned)
        # The value set at the cut passes a beta3 tag.
        root = self.rc_tree("rc-cut-ydf", fast_ydf="511752")
        code, out = run(["--root", root, "--release-version", "6.22.0-beta3"])
        self.assertEqual(code, 0, out)

    def test_pq_features_use_height_r12(self):
        # From 6.25.0-beta7 on a tag is refused while testnet-yb-fast's nPQFeaturesUseHeight is unset or not
        # above 536,224; an older version is not bound by it.
        fields = ("int nPQFeaturesUseHeight = 0;\nint nPQFeaturesProtocolVersion = 0;\n"
                  "enum UpgradeIndex : uint32_t {\n    UPGRADE_PQREADY,\n};\n")
        root = os.path.join(self.tmp, "r12")
        write_tree(root, main_height=NO, att="0" * 64, test_height="510400", fast_att=ATT, params_h=PARAMS_H + fields,
                   version_h=VERSION_H + "static const int PQ_COINBASE_PROTOCOL_VERSION = 270300;\n")
        os.makedirs(os.path.join(root, "src", "yugen"))
        for version in ("6.25.0-beta6", "6.25.0-beta7"):
            with open(os.path.join(root, "doc/release-notes/release-notes-%s.md" % version), "w", encoding="utf-8") as fh:
                fh.write("ycashd v%s\n\nThe changes.\n" % version)
        chain = os.path.join(root, "src", "chainparams.cpp")
        with open(chain, encoding="utf-8") as fh:
            plain = fh.read()

        def set_fast(use, version="270400"):
            anchor = "        nYdfMandateEndHeight = TESTNET_FAST_YDF_MANDATE_END_HEIGHT;\n"
            self.assertEqual(plain.count(anchor), 1)
            lines = "        consensus.nPQFeaturesProtocolVersion = %s;\n" % version
            if use is not None:
                lines += "        consensus.nPQFeaturesUseHeight = %d;\n" % use
            with open(chain, "w", encoding="utf-8") as fh:
                fh.write(plain.replace(anchor, lines + anchor))

        for use, text in ((None, "is unset"), (536224, "must be above 536224 (got 536224)")):
            set_fast(use)
            code, out = run(["--root", root, "--release-version", "6.25.0-beta7"])
            self.assertEqual(code, 1, out)
            self.assertIn("problem: R12: testnet-yb-fast's first-use height", out)
            self.assertIn(text, out)
            self.assertIn("refusing to release", out)
            code, out = run(["--root", root, "--release-version", "6.25.0-beta6"])
            self.assertEqual(code, 0, out)
        for version, got in (("PQ_COINBASE_PROTOCOL_VERSION", 270300), ("999999", 999999)):
            set_fast(540000, version)
            code, out = run(["--root", root, "--release-version", "6.25.0-beta7"])
            self.assertEqual(code, 1, out)
            self.assertIn("(nPQFeaturesProtocolVersion) must be 270400 (got %d)" % got, out)
        set_fast(540000)
        code, out = run(["--root", root, "--release-version", "6.25.0-beta7"])
        self.assertEqual(code, 0, out)
        self.assertIn("post-quantum features' first use at height 540000, peer protocol version 270400 from the tip below it", out)

    def test_release_notes_r10(self):
        # The beta3 cut: a tag R9 binds is refused while its release notes are missing or still hold a
        # placeholder; the beta1 and beta2 tags, which predate the rule, pass without notes.
        root = self.rc_tree("notes", fast_ydf="511752")
        notes = os.path.join(root, "doc/release-notes/release-notes-6.22.0-beta3.md")
        code, out = run(["--root", root, "--release-version", "6.22.0-beta3"])
        self.assertEqual(code, 0, out)
        self.assertIn("release notes: doc/release-notes/release-notes-6.22.0-beta3.md", out)
        for marker in ("**(set at the release candidate)**", "<HEIGHT, set at the cut>", "<YEW COMMIT>", "<H_END>",
                       "TO CONFIRM", "placeholder", "TBD"):
            with open(notes, "w", encoding="utf-8") as fh:
                fh.write("ycashd v6.22.0-beta3\n\nThe mandate ends at %s.\n" % marker)
            code, out = run(["--root", root, "--release-version", "6.22.0-beta3"])
            self.assertEqual(code, 1, marker + ": " + out)
            self.assertIn("problem: R10: doc/release-notes/release-notes-6.22.0-beta3.md line 3 still holds the placeholder", out)
            self.assertIn("refusing to release", out)
            warn, warned = run(["--warn", "--root", root, "--release-version", "6.22.0-beta3"])
            self.assertEqual(warn, 0, warned)
            self.assertIn("problem: R10", warned)
        for version in ("6.22.0-beta3", "6.22.0-rc1", "6.22.0"):
            os.remove(os.path.join(root, "doc/release-notes/release-notes-%s.md" % version))
            code, out = run(["--root", root, "--release-version", version])
            self.assertEqual(code, 1, version + ": " + out)
            self.assertIn("problem: R10: no release notes for %s" % version, out)
        # ycash-dd's layout: the tag's section of doc/release-notes.md, up to the next release's heading.
        running = os.path.join(root, "doc/release-notes.md")
        head = "Changes in 6.22.0-beta3 (ycash-dd tag `vault-params/v6.22.0-beta3`)"
        older = "Changes in 6.22.0-beta2 (ycash-dd tag `vault-params/v6.22.0-beta2`)"
        with open(running, "w", encoding="utf-8") as fh:
            fh.write("Notable changes\n===============\n\n%s\n%s\n\nAt 512,300.\n\n%s\n%s\n\n(TBD in beta2's past)\n"
                     % (head, "-" * len(head), older, "-" * len(older)))
        code, out = run(["--root", root, "--release-version", "6.22.0-beta3"])
        self.assertEqual(code, 0, out)
        self.assertIn("release notes: doc/release-notes.md (section", out)
        with open(running, encoding="utf-8") as fh:
            text = fh.read()
        with open(running, "w", encoding="utf-8") as fh:
            fh.write(text.replace("At 512,300.", "At **(set at the release candidate)**."))
        code, out = run(["--root", root, "--release-version", "6.22.0-beta3"])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: R10: doc/release-notes.md (section %r) line 7 still holds" % head, out)
        # Before the rule: beta1 and beta2 need no notes; without a version nothing is looked up.
        empty = os.path.join(self.tmp, "no-notes")
        write_tree(empty, main_height=NO, att="0" * 64, notes=False)
        for version in ("6.22.0-beta1", "6.22.0-beta2"):
            code, out = run(["--root", empty, "--release-version", version])
            self.assertEqual(code, 0, version + ": " + out)
            self.assertNotIn("R10", out)
        code, out = run(["--root", empty, "--stage", "beta"])
        self.assertNotIn("R10", out)

    def test_unset_attestor_set_is_still_refused(self):
        root = os.path.join(self.tmp, "noset")
        write_tree(root, att="0" * 64)
        code, out = run(["--root", root])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: R2: the mainnet YED attestor set", out)

    def test_divergence_of_each_guarded_field(self):
        left = os.path.join(self.tmp, "left")
        right = os.path.join(self.tmp, "right")
        write_tree(left)
        write_tree(right, main_height="3300001",
                   main_extra="        consensus.pqFalconHeight = 1;\n",
                   reg_extra="        consensus.nVaultMinSetMaturity = 3;\n")
        other = os.path.join(self.tmp, "right.json")
        ext = subprocess.run(["python3", EXTRACT, "extract", "--root", right],
                             check=True, capture_output=True, text=True)
        with open(other, "w", encoding="utf-8") as fh:
            fh.write(ext.stdout)
        code, out = run(["--root", left, "--other-json", other])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: divergent main.vault_activation_height: 3300000 != 3300001", out)
        self.assertIn("problem: divergent main.pq_falcon_height: 0 != 1", out)
        self.assertIn("problem: divergent regtest.vault_min_set_maturity: 2 != 3", out)

    def test_key_of_one_line_is_named_as_skipped(self):
        root, other_root = os.path.join(self.tmp, "with"), os.path.join(self.tmp, "without")
        write_tree(root, params_h=PARAMS_H + "int pqBonsaiHeight = NetworkUpgrade::NO_ACTIVATION_HEIGHT;\n")
        write_tree(other_root)
        ext = subprocess.run(["python3", EXTRACT, "extract", "--root", other_root], check=True, capture_output=True, text=True)
        other = os.path.join(self.tmp, "without.json")
        with open(other, "w", encoding="utf-8") as fh:
            fh.write(ext.stdout)
        code, out = run(["--root", root, "--other-json", other, "--release-version", "6.22.1"])
        self.assertEqual(code, 0, out)
        self.assertIn("skipped: only one line has pq_bonsai_height\n", out)

    def test_matching_other_line_passes(self):
        root = os.path.join(self.tmp, "same")
        write_tree(root)
        ext = subprocess.run(["python3", EXTRACT, "extract", "--root", root],
                             check=True, capture_output=True, text=True)
        other = os.path.join(self.tmp, "same.json")
        with open(other, "w", encoding="utf-8") as fh:
            fh.write(ext.stdout)
        code, out = run(["--root", root, "--other-json", other, "--release-version", "6.22.1"])
        self.assertEqual(code, 0, out)
        self.assertIn("release heights: ok", out)

    def test_off_line_version_is_refused_even_when_warning(self):
        code, out = run(["--warn", "--release-version", "6.21.4-rc1"])
        self.assertEqual(code, 1, out)
        # REPO's own line: 6.25.x on the PQREADY line (src/yugen/ and UPGRADE_PQREADY), 6.24.x on the Yugen
        # line (src/yugen/), else 6.22.x.
        want = "not 6.22.x"
        if os.path.isdir(os.path.join(REPO, "src", "yugen")):
            with open(os.path.join(REPO, "src", "consensus", "params.h"), encoding="utf-8") as fh:
                want = "not 6.25.x" if "UPGRADE_PQREADY," in fh.read() else "not 6.24.x"
        self.assertIn(want, out)

    def test_yugen_tree_releases_6_24(self):
        root = os.path.join(self.tmp, "yugen")
        write_tree(root)
        os.makedirs(os.path.join(root, "src", "yugen"))
        code, out = run(["--warn", "--root", root, "--release-version", "6.22.0-beta4"])
        self.assertEqual(code, 1, out)
        self.assertIn("not 6.24.x (the Yugen release line)", out)
        code, out = run(["--warn", "--root", root, "--release-version", "6.24.0-beta6"])
        self.assertEqual(code, 0, out)

    def test_pqready_tree_releases_6_25(self):
        root = os.path.join(self.tmp, "pqready")
        write_tree(root, params_h=PARAMS_H + "enum UpgradeIndex : uint32_t {\n    UPGRADE_PQREADY,\n};\n")
        os.makedirs(os.path.join(root, "src", "yugen"))
        code, out = run(["--warn", "--root", root, "--release-version", "6.24.1-beta6"])
        self.assertEqual(code, 1, out)
        self.assertIn("not 6.25.x (the PQREADY release line)", out)
        code, out = run(["--warn", "--root", root, "--release-version", "6.25.0-beta6"])
        self.assertEqual(code, 0, out)

    def rc_tree(self, name, **kw):
        """An rc-shaped tree: mainnet unset, testnet-yb-fast launched and named, the Vault-era protocol."""
        root = os.path.join(self.tmp, name)
        args = dict(main_height=NO, att="0" * 64, test_height="510400", fast_att=ATT)
        args.update(kw)
        write_tree(root, **args)
        return root

    def test_rc_tag_needs_no_mainnet_height_or_set(self):
        # Testnet plan §5.1 (T-8): an rc carries the testnet's height and set, mainnet's stay unset.
        root = self.rc_tree("rc")
        code, out = run(["--root", root, "--release-version", "6.22.0-rc1"])
        self.assertEqual(code, 0, out)
        self.assertIn("release stage: rc", out)
        self.assertIn("release heights: ok", out)
        # The same tree is not a final release: R1 and R2 refuse it.
        code, out = run(["--root", root, "--release-version", "6.22.0"])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: R1:", out)
        self.assertIn("problem: R2:", out)
        # No version and no stage is the strictest reading (final).
        code, out = run(["--root", root])
        self.assertEqual(code, 1, out)
        self.assertIn("release stage: final", out)

    def test_rc_tag_needs_the_fast_set(self):
        root = self.rc_tree("rc-noset", fast_att=None)
        code, out = run(["--root", root, "--release-version", "6.22.0-rc1"])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: R7 (rc): testnet-yb-fast needs its activation height and testfast_attestor_set_id", out)

    def test_rc_tag_with_slow_activation_pending(self):
        # T-15: testnet-yb-slow's first rc sets its height; its set is created after the activation.
        root = self.rc_tree("rc-slow", slow_height="520000")
        code, out = run(["--root", root, "--release-version", "6.22.0-rc2"])
        self.assertEqual(code, 0, out)
        self.assertIn("testnet-yb-slow: UPGRADE_VAULT height 520000", out)
        # A set named for slow before it has a height is refused.
        root = self.rc_tree("rc-slow-set", slow_att="cd" * 32)
        code, out = run(["--root", root, "--release-version", "6.22.0-rc2"])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: R7 (rc): testnet-yb-slow names test_attestor_set_id without an activation height", out)

    def test_rc_tag_needs_the_protocol_bump(self):
        old = VERSION_H.replace("270200", "270013")
        root = self.rc_tree("rc-proto", proto=270013, version_h=old)
        code, out = run(["--root", root, "--release-version", "6.22.0-rc1"])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: R3:", out)

    def test_rc_tag_with_only_one_of_mainnet_height_and_set(self):
        root = self.rc_tree("rc-main", main_height="3300000")
        code, out = run(["--root", root, "--release-version", "6.22.0-rc3"])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: R1/R2 (rc):", out)
        root = self.rc_tree("rc-main-both", main_height="3300000", att=ATT)
        code, out = run(["--root", root, "--release-version", "6.22.0-rc3"])
        self.assertEqual(code, 0, out)

    def test_beta_tag_needs_no_heights_sets_or_protocol(self):
        old = VERSION_H.replace("270200", "270013")
        root = os.path.join(self.tmp, "beta")
        write_tree(root, main_height=NO, att="0" * 64, test_height="510400", proto=270013, version_h=old)
        code, out = run(["--root", root, "--release-version", "6.22.0-beta2"])
        self.assertEqual(code, 0, out)
        self.assertIn("release stage: beta", out)
        # The maturity and parity still hold on a beta.
        write_tree(root, main_height=NO, att="0" * 64,
                   main_extra="        consensus.pqFalconHeight = 0;\n        consensus.nVaultMinSetMaturity = 0;\n")
        code, out = run(["--root", root, "--release-version", "6.22.0-beta2"])
        self.assertEqual(code, 1, out)
        self.assertIn("problem: the mainnet nVaultMinSetMaturity is unset", out)

    def test_version_and_stage_must_agree(self):
        root = self.rc_tree("agree")
        code, out = run(["--root", root, "--release-version", "6.22.0-rc1", "--stage", "final"])
        self.assertEqual(code, 1, out)
        self.assertIn("is a rc", out)
        code, out = run(["--root", root, "--stage", "rc"])
        self.assertEqual(code, 0, out)
        for bad in ("6.22.0-rc0", "6.22", "v6.22.0-rc1", "6.22.0-RC1", "6.22.0-rc1-x"):
            code, out = run(["--warn", "--root", root, "--release-version", bad])
            self.assertEqual(code, 1, bad + ": " + out)
            self.assertIn("refusing to release", out)
        code, out = run(["--root", root, "--stage", "gamma"])
        self.assertEqual(code, 1, out)

    def test_current_tree_warns_and_strict_follows_the_height(self):
        warn, warned = run(["--warn"])
        self.assertEqual(warn, 0, warned)
        self.assertNotIn("problem: the mainnet pqFalconHeight is unset", warned)
        self.assertNotIn("problem: the mainnet nVaultMinSetMaturity is unset", warned)
        strict, refused = run([])
        if "R1: the mainnet UPGRADE_VAULT activation height is unset" in warned:
            self.assertEqual(strict, 1, refused)
            self.assertIn("refusing to release", refused)
        else:
            self.assertEqual(strict, 0, refused)
        # A copy of this tree does not diverge from itself.
        mine = os.path.join(self.tmp, "mine.json")
        ext = subprocess.run(["python3", EXTRACT, "extract", "--root", REPO],
                             check=True, capture_output=True, text=True)
        with open(mine, "w", encoding="utf-8") as fh:
            fh.write(ext.stdout)
        code, out = run(["--warn", "--other-json", mine])
        self.assertEqual(code, 0, out)
        self.assertNotIn("divergent", out)
        parsed = json.loads(ext.stdout)
        self.assertEqual(parsed["main"]["pq_falcon_height"], 0)
        self.assertEqual(parsed["main"]["vault_min_set_maturity"], 16128)


if __name__ == "__main__":
    unittest.main()
