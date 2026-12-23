#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""Extract and compare the Vault chain parameters of the two Yellowback node lines.

  yellowback-vault-params.py extract [--root DIR | --git-ref REF [--git-dir DIR]]
  yellowback-vault-params.py compare A.json B.json [--release main [--release-version VER | --stage beta|rc|final]]
  yellowback-vault-params.py stage VERSION
  yellowback-vault-params.py notes VERSION [--root DIR]

Both node lines must activate the vault upgrade with the same parameters (upgrade plan P8; audit
W3-P-1). The extractor reads every parameter from the constructor body of each network class (never
the first match in the file) and fails closed (exit 2) on any shape it does not expect. The testnet
has three compiled-in profiles (testnet plan Revision 3, T-14). testnet-yb-fast is a subclass of
CTestNetParams, read as the base constructor's body plus its own, where every parameter is assigned
exactly once. testnet-yb-slow and testnet-legacy are shadow forks of mainnet
(docs/plans/yellowback-testnet-shadow-fork-plan.md): subclasses of CTestNetShadowParams, itself a
subclass of CMainParams, read as the three constructor bodies in construction order, where each body
assigns a parameter at most once and a later body overrides an earlier one (C++ constructor order:
mainnet's values, then the testnet's). Their split height H_S (TESTNET_SHADOW_SPLIT_HEIGHT) and every
network's Vault and shadow branch IDs (NetworkUpgradeInfo, or a network's own nBranchId) are read too.
`compare --release main` applies the release rules to A (the tag guard) for the stage the tag names
(testnet plan §5.1, T-8): a beta needs only the invariants (testnet-legacy never activates Vault;
slow and legacy have branch IDs of their own) and, from 6.22.0-beta3 on, R9; an rc needs R3-R6, the testnet's R7 (fast named, slow
pending or named, legacy never), R8 (H_S set) and R9 (fast's YDF mandate end set, not provisional), and mainnet's height and set only together if the
owner sets them; a final release needs R1-R9. Part D, raising PROTOCOL_VERSION, is taken with rc1
(T-8): UPGRADE_VAULT.nProtocolVersion and PROTOCOL_VERSION move together, MIN_PEER_PROTO_VERSION
stays at or below the live floor. `stage VERSION` prints the stage of a release version. `notes
VERSION` applies R10 (qa/yellowback-release-heights.sh does so for every tag R9 binds): the notes the
tag publishes (doc/release-notes/release-notes-VERSION.md on ycash6, the `Changes in VERSION (ycash-dd
tag ...)` section of doc/release-notes.md on ycash-dd) exist and hold no placeholder. A rule only one
line has (LINE_OPTIONAL: the Sapling no-deposit height W, which ycash-dd, the v4.5.0 line, does not
carry) is extracted only from a tree that declares its field, and `compare` skips such a key when one
line has none, and says so: the two lines still compare equal on every field both carry. The Bonsai height
is the other such key. A field a tree must have and does not declare is a parse failure (required_fields),
so a renamed or lost field is never read as "this line has none". R12 binds a tag from 6.25.0-beta7 on: testnet-yb-fast names the first-use height of the
post-quantum features (nPQFeaturesUseHeight) and their peer protocol version. This file is
byte-identical on ycash-dd and ycash6. Python 3 standard library only.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

FILES = ("src/chainparams.cpp", "src/consensus/params.h", "src/version.h", "src/yellowback/params.cpp",
         "src/consensus/upgrades.h", "src/consensus/upgrades.cpp")
NETWORKS = (("main", "CMainParams"), ("regtest", "CRegTestParams"))
TESTNET_BASE = "CTestNetParams"
# The testnet shadow fork: slow and legacy are CMainParams, then CTestNetShadowParams, then their own body.
SHADOW_CHAIN = ("CMainParams", "CTestNetShadowParams")
TESTNET_PROFILES = (("fast", "CTestNetFastParams"), ("slow", "CTestNetSlowParams"), ("legacy", "CTestNetLegacyParams"))
SHADOW_PROFILES = ("slow", "legacy")
SHADOW_SPLIT_CONSTANT = "TESTNET_SHADOW_SPLIT_HEIGHT"
SHADOW_HASH_CONSTANT = "TESTNET_SHADOW_SPLIT_HASH"
# testnet-yb-fast's own end of the YDF mandate (beta3 item 5, B3-D4). The tree carries the provisional
# value until the release-candidate cut sets the fast-testnet tip plus 400 blocks; R9 refuses an rc or
# final tag that still carries it, and a beta tag from R9_BETA_FROM on (the beta3 cut: a beta is what
# the fast testnet runs, so a beta that kept the provisional value would never end the mandate there).
# The 6.22.0-beta1 and -beta2 tags predate the fast profile's own value and stay valid history.
FAST_YDF_END_CONSTANT = "TESTNET_FAST_YDF_MANDATE_END_HEIGHT"
PROVISIONAL_FAST_YDF_MANDATE_END_HEIGHT = 600000
R9_BETA_FROM = (6, 22, 0, 3)
PROFILE_NAMES = {"fast": "testnet-yb-fast", "slow": "testnet-yb-slow", "legacy": "testnet-legacy"}
# The YED columns: MainParams (main), TestParams (testnet-yb-slow; testnet-legacy, inert), TestFastParams.
YB_COLUMNS = ("MainParams", "TestParams", "TestFastParams")
VERSION_CONSTANTS = ("PROTOCOL_VERSION", "MIN_PEER_PROTO_VERSION", "MIN_TESTNET_PEER_PROTO_VERSION")
# MIN_PEER_PROTO_VERSION differs between the lines today (audit W3-P-1, part D): reported, not compared.
VERSION_COMPARED = ("PROTOCOL_VERSION",)
# Live peer floor: the protocol version every Ycash node on the network speaks today (Canopy era,
# ycashd v4.5.0 and Yolk). R3 requires the Vault epoch above it, R5 keeps MIN_PEER_PROTO_VERSION at or
# below it. Cited by audit W3-P-1. A constant of the live network, not of this tree: it does not move
# when this tree raises PROTOCOL_VERSION (testnet plan T-8, taken with rc1).
LIVE_NETWORK_PROTOCOL_VERSION = 270013
# R6. A release that deliberately names another height changes this constant in the same change.
EXPECTED_PQ_FALCON_HEIGHT = 0
# Release stages (testnet plan §5.1): the tag's suffix names one. configure.ac renders BUILD < 25 as
# -beta<N>, 25..49 as -rc<N>, 50 as the release and above 50 as -<N> (a later build of a release).
STAGES = ("beta", "rc", "final")
# Rules one line carries and the other does not (the field is absent from the other line's params.h): the
# per-network key is extracted only where params.h declares the field, and `compare` skips a key present
# on one side only. The Sapling no-deposit height W (PQ-D8, PQ-D13): ycash6 and kogany carry it, ycash-dd
# (no Sapling no-deposit, the lead architect 2026-12-13) does not.
# Bonsai's height (quantum spec 2.1a) likewise: ycash-dd never has Bonsai. compare names each skipped key.
LINE_OPTIONAL = {"sapling_no_deposit_height": "nSaplingNoDepositHeight", "pq_bonsai_height": "pqBonsaiHeight"}
# The fields src/consensus/params.h must declare. ycash6 is the tree that has UPGRADE_YUGEN: it carries every
# field, those of LINE_OPTIONAL included. A tree of either line whose src/version.h has
# PQ_FEATURES_PROTOCOL_VERSION carries the two common fields of the post-quantum features.
YCASH6_MARKER = r"\bUPGRADE_YUGEN\b"
PQ_FEATURES_FIELDS = ("nPQFeaturesUseHeight", "nPQFeaturesProtocolVersion")
YCASH6_FIELDS = ("nPQCoinbaseHeight", "nPQCoinbaseOnlyHeight", "nPQCoinbaseProtocolVersion",
                 "nSaplingNoDepositHeight", "pqBonsaiHeight") + PQ_FEATURES_FIELDS
# R12. The first release line with the post-quantum features' first-use height, (major, minor, patch, build)
# with build as configure.ac counts it (betaN: N; rcN: 25 + N; a release: 50), and the height it must be above:
# the last scheduled rule height of the fast testnet (the Sapling no-deposit height W), stated here because
# ycash-dd does not carry W.
R12_FROM = (6, 25, 0, 7)
PQ_FEATURES_USE_HEIGHT_ABOVE = 536224
PQ_FEATURES_PROTOCOL_VERSION = 270400
RELEASE_VERSION = re.compile(r"^(?P<line>\d+\.\d+)\.\d+(?:-(?P<pre>beta|rc)[1-9]\d*|-[1-9]\d*)?\Z")  # \Z: no trailing newline


class ParseError(Exception):
    pass


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def one(pattern, text, what):
    found = re.findall(pattern, text, flags=re.S)
    if len(found) != 1:
        raise ParseError("%s: expected exactly one match, found %d" % (what, len(found)))
    return found[0]


def optional(pattern, text, what):
    found = re.findall(pattern, text, flags=re.S)
    if len(found) > 1:
        raise ParseError("%s: expected at most one match, found %d" % (what, len(found)))
    return found[0] if found else None


def number(token):
    return int(token, 0)


def height(token):
    if token.split("::")[-1] == "NO_ACTIVATION_HEIGHT":
        return "NO_ACTIVATION_HEIGHT"
    return number(token)


def required_fields(params_h, version_h):
    """Fails on a params.h that lacks a field its line must have (YCASH6_FIELDS, PQ_FEATURES_FIELDS)."""
    if re.search(YCASH6_MARKER, params_h):
        fields, why = YCASH6_FIELDS, "a tree with UPGRADE_YUGEN"
    elif re.search(r"\bPQ_FEATURES_PROTOCOL_VERSION\b", version_h):
        fields, why = PQ_FEATURES_FIELDS, "a tree with PQ_FEATURES_PROTOCOL_VERSION"
    else:
        return
    missing = [f for f in fields if not re.search(r"\bint\s+%s\s*=" % f, params_h)]
    if missing:
        raise ParseError("src/consensus/params.h: %s must declare %s" % (why, ", ".join(missing)))


def constructor_body(chainparams, cls):
    m = re.search(r"^    %s\(\) \{\n(.*?)^    \}$" % cls, chainparams, flags=re.S | re.M)
    if not m:
        raise ParseError("src/chainparams.cpp: constructor of %s not found" % cls)
    return m.group(1)


def brace_body(text, signature):
    start = text.find(signature)
    if start < 0:
        raise ParseError("src/yellowback/params.cpp: %s not found" % signature)
    open_at = text.index("{", start)
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_at:i + 1]
    raise ParseError("src/yellowback/params.cpp: unbalanced braces in %s" % signature)


def branch_id(token, upgrades_h, what):
    """A branch ID token: a hex literal, or a constant defined in src/consensus/upgrades.h."""
    token = token.strip()
    if re.fullmatch(r"0x[0-9a-fA-F]{1,8}", token):
        return "%08x" % int(token, 16)
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", token):
        value = one(r"static const uint32_t %s\s*=\s*(0x[0-9a-fA-F]{1,8})\s*;" % token, upgrades_h,
                    "src/consensus/upgrades.h " + token)
        return "%08x" % int(value, 16)
    raise ParseError("%s: unexpected branch ID %r" % (what, token))


def table_branch_id(upgrades_cpp, upgrades_h, name):
    """NetworkUpgradeInfo's branch ID for the upgrade named `name` (its .strName)."""
    tok = one(r"\.nBranchId\s*=\s*([^,]+?)\s*,\s*\.strName\s*=\s*\"%s\"" % re.escape(name), upgrades_cpp,
              "src/consensus/upgrades.cpp NetworkUpgradeInfo %s" % name)
    return branch_id(tok, upgrades_h, "NetworkUpgradeInfo " + name)


def network_params(chainparams, params_h, cls, name, base=None, chain=None, upgrades=None, version_h=""):
    """One network's Vault parameters. `base`: one extra body, each parameter assigned once across both.
    `chain`: bodies in construction order, each assigning a parameter at most once, the last one wins."""
    where = "%s (%s)" % (cls, name)
    if chain is not None:
        bodies = [strip_comments(constructor_body(chainparams, c)) for c in tuple(chain) + (cls,)]

        def find(pattern, what, required):
            found = None
            for b in bodies:
                v = optional(pattern, b, what)
                if v is not None:
                    found = v
            if found is None and required:
                raise ParseError("%s: expected a match, found none" % what)
            return found
    else:
        own_body = strip_comments(constructor_body(chainparams, cls))
        body = own_body
        if base is not None:
            body = strip_comments(constructor_body(chainparams, base)) + "\n" + body

        def find(pattern, what, required):
            return one(pattern, body, what) if required else optional(pattern, body, what)
    # The YDF mandate's end (nYdfMandateEndHeight; unassigned: None). A subclass may override its base's
    # value (testnet-yb-fast, beta3 item 5), so the own body is read first; a shadow chain's last body wins.
    ydf_pattern = r"\bnYdfMandateEndHeight\s*=\s*([^;]+?)\s*;"
    if chain is None and base is not None:
        ydf = optional(ydf_pattern, own_body, where + " nYdfMandateEndHeight")
        if ydf is None:
            ydf = optional(ydf_pattern, strip_comments(constructor_body(chainparams, base)), where + " nYdfMandateEndHeight")
    else:
        ydf = find(ydf_pattern, where + " nYdfMandateEndHeight", False)
    if ydf == FAST_YDF_END_CONSTANT:
        ydf = one(r"static const int %s\s*=\s*([^;]+?)\s*;" % FAST_YDF_END_CONSTANT,
                  strip_comments(chainparams), "src/chainparams.cpp " + FAST_YDF_END_CONSTANT)
    vault = r"vUpgrades\[Consensus::UPGRADE_VAULT\]\.%s\s*=\s*([^;]+?)\s*;"
    pqready = r"vUpgrades\[Consensus::UPGRADE_PQREADY\]\.%s\s*=\s*([^;]+?)\s*;"
    falcon = find(r"\bconsensus\.pqFalconHeight\s*=\s*([^;]+?)\s*;", where + " pqFalconHeight", False)
    maturity = find(r"\bconsensus\.nVaultMinSetMaturity\s*=\s*([^;]+?)\s*;", where + " nVaultMinSetMaturity", False)
    if falcon is None:
        falcon = one(r"\bint\s+pqFalconHeight\s*=\s*([^;]+?)\s*;", params_h, "src/consensus/params.h pqFalconHeight")
    if maturity is None:
        maturity = one(r"\buint32_t\s+nVaultMinSetMaturity\s*=\s*([^;]+?)\s*;", params_h,
                       "src/consensus/params.h nVaultMinSetMaturity")
    # The PQREADY coinbase rule's two heights (doc/pqready.md) and the Sapling no-deposit height W
    # (doc/yugen-node.md, "Sapling no-deposit"): the network's own assignment, else the params.h
    # default. A line without the coinbase rule has no field for it, which reads as unset: the rule is inert
    # there exactly as with its height unset, so the two lines compare equal until a height is set. W is
    # LINE_OPTIONAL: a tree whose params.h does not declare it (ycash-dd) gets no key, and compare skips it.
    pq_coinbase = {}
    for key, field in (("pq_coinbase_step1_height", "nPQCoinbaseHeight"),
                       ("pq_coinbase_step2_height", "nPQCoinbaseOnlyHeight"),
                       ("sapling_no_deposit_height", "nSaplingNoDepositHeight")):
        default = optional(r"\bint\s+%s\s*=\s*([^;]+?)\s*;" % field, params_h, "src/consensus/params.h " + field)
        if key in LINE_OPTIONAL and default is None:
            continue
        tok = find(r"\bconsensus\.%s\s*=\s*([^;]+?)\s*;" % field, where + " " + field, False)
        if tok is None:
            tok = default
        pq_coinbase[key] = "NO_ACTIVATION_HEIGHT" if tok is None else height(tok)
    # Bonsai's consensus height, LINE_OPTIONAL as W.
    bonsai = optional(r"\bint\s+pqBonsaiHeight\s*=\s*([^;]+?)\s*;", params_h, "src/consensus/params.h pqBonsaiHeight")
    if bonsai is not None:
        own = find(r"\bconsensus\.pqBonsaiHeight\s*=\s*([^;]+?)\s*;", where + " pqBonsaiHeight", False)
        bonsai = height(bonsai if own is None else own)
    out = {
        "vault_protocol_version": number(find(vault % "nProtocolVersion", where + " nProtocolVersion", True)),
        "vault_activation_height": height(find(vault % "nActivationHeight", where + " nActivationHeight", True)),
        # PQREADY, the slot below Vault (doc/pqready.md): the height the compiled parameters name. Nothing is
        # implied here: only regtest's -nuparams path puts an unnamed PQREADY at Vault's height.
        "pqready_activation_height": height(find(pqready % "nActivationHeight", where + " PQREADY nActivationHeight", True)),
        "pq_falcon_height": height(falcon),
        "pq_coinbase_step1_height": pq_coinbase["pq_coinbase_step1_height"],
        "pq_coinbase_step2_height": pq_coinbase["pq_coinbase_step2_height"],
        "vault_min_set_maturity": number(maturity),
        "ydf_mandate_end_height": None if ydf is None else height(ydf),
    }
    if "sapling_no_deposit_height" in pq_coinbase:
        out["sapling_no_deposit_height"] = pq_coinbase["sapling_no_deposit_height"]
    if bonsai is not None:
        out["pq_bonsai_height"] = bonsai
    # The PQ coinbase peer minimum (pqready plan RC-3, PQ-D26): nPQCoinbaseProtocolVersion, which a network
    # that sets it advertises and asks of every peer from its step 1 height on. Unset or 0 (or a line without
    # the field): 0 and no height. A named constant resolves through src/version.h.
    def plain_int(field):
        tok = find(r"\bconsensus\.%s\s*=\s*([^;]+?)\s*;" % field, where + " " + field, False)
        if tok is None:
            tok = optional(r"\bint\s+%s\s*=\s*([^;]+?)\s*;" % field, params_h, "src/consensus/params.h " + field)
        if tok is not None and not re.fullmatch(r"(0[xX])?[0-9a-fA-F]+", tok):
            tok = one(r"static const int %s\s*=\s*([^;]+?)\s*;" % re.escape(tok), version_h, "src/version.h " + tok)
        return 0 if tok is None else number(tok)
    peer_min = plain_int("nPQCoinbaseProtocolVersion")
    out["pq_peer_min_protocol_version"] = peer_min
    out["pq_peer_min_protocol_version_height"] = (pq_coinbase["pq_coinbase_step1_height"] if peer_min
                                                  else "NO_ACTIVATION_HEIGHT")
    # The post-quantum features of 6.25.0-beta7 (doc/pqready.md): their common first-use height (0: none of
    # its own, and no peer minimum yet) and the peer protocol version it brings. Policy, compared on every line.
    out["pq_features_use_height"] = plain_int("nPQFeaturesUseHeight")
    out["pq_features_protocol_version"] = plain_int("nPQFeaturesProtocolVersion")
    if upgrades is not None:
        upgrades_h, upgrades_cpp = upgrades
        own = find(vault % "nBranchId", where + " Vault nBranchId", False)
        out["vault_branch_id"] = (branch_id(own, upgrades_h, where + " Vault nBranchId") if own is not None
                                  else table_branch_id(upgrades_cpp, upgrades_h, "Vault"))
        own = find(pqready % "nBranchId", where + " PQReady nBranchId", False)
        out["pqready_branch_id"] = (branch_id(own, upgrades_h, where + " PQReady nBranchId") if own is not None
                                    else table_branch_id(upgrades_cpp, upgrades_h, "PQReady"))
        if chain is not None:
            shadow = r"vUpgrades\[Consensus::UPGRADE_SHADOW\]\.nBranchId\s*=\s*([^;]+?)\s*;"
            own = find(shadow, where + " Shadow nBranchId", False)
            out["shadow_branch_id"] = (branch_id(own, upgrades_h, where + " Shadow nBranchId") if own is not None
                                       else table_branch_id(upgrades_cpp, upgrades_h, "Shadow"))
            split = find(r"\bSetShadowSplitHeight\(\s*([^)]+?)\s*\)\s*;", where + " SetShadowSplitHeight", True)
            if split == SHADOW_SPLIT_CONSTANT:
                split = one(r"static const int %s\s*=\s*([^;]+?)\s*;" % SHADOW_SPLIT_CONSTANT,
                            strip_comments(chainparams), "src/chainparams.cpp " + SHADOW_SPLIT_CONSTANT)
            out["shadow_split_height"] = height(split)
            # The checkpoint at H_S: the hash of the last copied mainnet block (absent or empty: unset).
            m = re.search(r'static const char\s*\*\s*const\s+%s\s*=\s*"([^"]*)"\s*;' % SHADOW_HASH_CONSTANT,
                          strip_comments(chainparams))
            out["shadow_split_hash"] = m.group(1) if m and m.group(1) else None
    return out


def extract(read):
    chainparams = read("src/chainparams.cpp")
    params_h = strip_comments(read("src/consensus/params.h"))
    version_h = strip_comments(read("src/version.h"))
    required_fields(params_h, version_h)
    params_cpp = strip_comments(read("src/yellowback/params.cpp"))
    upgrades = (strip_comments(read("src/consensus/upgrades.h")), strip_comments(read("src/consensus/upgrades.cpp")))
    out = {"version": {}}
    for const in VERSION_CONSTANTS:
        tok = optional(r"static const int %s\s*=\s*([^;]+?)\s*;" % const, version_h, "src/version.h " + const)
        out["version"][const] = None if tok is None else number(tok)
    for name, cls in NETWORKS:
        out[name] = network_params(chainparams, params_h, cls, name, upgrades=upgrades, version_h=version_h)
    out["test"] = {}
    for profile, cls in TESTNET_PROFILES:
        if profile in SHADOW_PROFILES:
            out["test"][profile] = network_params(chainparams, params_h, cls, "test " + profile,
                                                  chain=SHADOW_CHAIN, upgrades=upgrades, version_h=version_h)
        else:
            out["test"][profile] = network_params(chainparams, params_h, cls, "test " + profile, base=TESTNET_BASE,
                                                  upgrades=upgrades, version_h=version_h)
    yb = {}
    for fn in YB_COLUMNS:
        body = brace_body(params_cpp, "const Params& %s()" % fn)
        yb[fn] = hashlib.sha256(re.sub(r"\s+", "", body).encode()).hexdigest()
        att = optional(r'attestorSetId\s*=\s*uint256S\(\s*"([0-9a-fA-F]+)"\s*\)', body, fn + " attestorSetId")
        yb[fn.replace("Params", "").lower() + "_attestor_set_id"] = att
    out["yellowback_params"] = yb
    return out


def flatten(d, prefix=""):
    for k, v in d.items():
        if isinstance(v, dict):
            yield from flatten(v, prefix + k + ".")
        else:
            yield prefix + k, v


def _height_set(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _attestor_set(value):
    return isinstance(value, str) and bool(value) and not set(value) <= set("0")


def stage_of(version):
    """(line, stage) of a release version such as 6.22.0-rc1, or None when it is not one."""
    m = RELEASE_VERSION.match(version or "")
    if not m:
        return None
    return m.group("line"), m.group("pre") or "final"


def r9_applies(stage, version=None):
    """Whether R9 binds a tag at STAGE named VERSION: always on an rc or a final release; on a beta from
    R9_BETA_FROM on, and on a beta whose version is not given or not of the betaM shape (the strictest
    reading: only a version that is a beta and older than R9_BETA_FROM is exempt)."""
    if stage != "beta":
        return True
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)-beta([1-9]\d*)\Z", version or "")
    if not m:
        return True
    return tuple(int(g) for g in m.groups()) >= R9_BETA_FROM


def fast_ydf_problems(test):
    """R9 (beta3 item 5, B3-D4): the fast profile's YDF mandate end is the value chosen at the
    release-candidate cut, never the provisional one the tree carries until then."""
    fast_ydf = test.get("fast", {}).get("ydf_mandate_end_height")
    if not _height_set(fast_ydf):
        return ["R9: testnet-yb-fast's YDF mandate end (%s) is unset" % FAST_YDF_END_CONSTANT]
    if fast_ydf == PROVISIONAL_FAST_YDF_MANDATE_END_HEIGHT:
        return ["R9: testnet-yb-fast's YDF mandate end (%s) is still the provisional %d; set it at the "
                "release-candidate cut (the fast-testnet tip plus 400 blocks)"
                % (FAST_YDF_END_CONSTANT, PROVISIONAL_FAST_YDF_MANDATE_END_HEIGHT)]
    return []


def r12_applies(stage, version, test):
    """Whether R12 binds a tag at STAGE named VERSION: from R12_FROM on. A tree named by no version (or by one
    not of the release shape) is bound when it carries the features' protocol version."""
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:-(beta|rc)?([1-9]\d*))?\Z", version or "")
    if not m:
        return bool(test.get("fast", {}).get("pq_features_protocol_version"))
    pre, n = m.group(4), int(m.group(5) or 0)
    build = n if pre == "beta" else 25 + n if pre == "rc" else 50 + n
    return tuple(int(g) for g in m.groups()[:3]) + (build,) >= R12_FROM


def pq_features_problems(test, main=None):
    """R12: testnet-yb-fast's first-use height of the post-quantum features is the one chosen at the cut. Unset,
    the release would relay and mine them at once and would keep peers that refuse them. No other public
    network names a first-use height, a peer version or a Bonsai height."""
    fast = test.get("fast", {})
    use, version = fast.get("pq_features_use_height"), fast.get("pq_features_protocol_version")
    problems = []
    if not _height_set(use):
        problems.append("R12: testnet-yb-fast's first-use height of the post-quantum features (nPQFeaturesUseHeight) "
                        "is unset; set it at the release cut")
    elif use <= PQ_FEATURES_USE_HEIGHT_ABOVE:
        problems.append("R12: testnet-yb-fast's first-use height of the post-quantum features (nPQFeaturesUseHeight) "
                        "must be above %d (got %d)" % (PQ_FEATURES_USE_HEIGHT_ABOVE, use))
    if version != PQ_FEATURES_PROTOCOL_VERSION:
        problems.append("R12: testnet-yb-fast's peer protocol version of the post-quantum features "
                        "(nPQFeaturesProtocolVersion) must be %d (got %r)" % (PQ_FEATURES_PROTOCOL_VERSION, version))
    for name, net in [("mainnet", main or {})] + [(PROFILE_NAMES[p], test.get(p, {})) for p in SHADOW_PROFILES]:
        for key, unset in (("pq_features_use_height", 0), ("pq_features_protocol_version", 0),
                           ("pq_bonsai_height", "NO_ACTIVATION_HEIGHT")):
            if net.get(key, unset) != unset:
                problems.append("R12: %s must not name %s (got %r)" % (name, key, net[key]))
    return problems


# R10 (the beta3 cut): the release notes a tag publishes exist and carry no placeholder. The release job
# creates the GitHub release from them as they are, and nothing else reads them before it does. ycash6
# publishes doc/release-notes/release-notes-<version>.md; ycash-dd (no binary release) keeps the section
# headed NOTES_SECTION in doc/release-notes.md. Version-gated like R9: the beta1 and beta2 tags predate it.
NOTES_FILE = "doc/release-notes/release-notes-%s.md"
NOTES_RUNNING = "doc/release-notes.md"
NOTES_SECTION = "Changes in %s (ycash-dd tag `vault-params/v%s`)"
NOTES_PLACEHOLDERS = ("set at the release candidate", "<HEIGHT", "<YEW COMMIT", "<H_END>", "TO CONFIRM",
                      "placeholder", "TBD")


def _underline(line):
    line = line.strip()
    return len(line) >= 3 and set(line) == {"-"}


def release_notes(read, version):
    """(where, text, first line number) of the notes a tag of VERSION publishes: NOTES_FILE when it
    exists, else NOTES_SECTION of NOTES_RUNNING up to the next `Changes in …` heading; (None, None, 0)
    when neither exists. READ(path) returns a file's text or raises OSError (or CalledProcessError)."""
    path = NOTES_FILE % version
    try:
        return path, read(path), 1
    except (OSError, subprocess.CalledProcessError):
        pass
    try:
        running = read(NOTES_RUNNING)
    except (OSError, subprocess.CalledProcessError):
        return None, None, 0
    lines = running.splitlines(True)
    heading = NOTES_SECTION % (version, version)
    for i, line in enumerate(lines):
        if line.rstrip("\n") == heading and i + 1 < len(lines) and _underline(lines[i + 1]):
            j = i + 2
            while j < len(lines) and not (lines[j].startswith("Changes in ") and j + 1 < len(lines)
                                          and _underline(lines[j + 1])):
                j += 1
            return "%s (section %r)" % (NOTES_RUNNING, heading), "".join(lines[i:j]), i + 1
    return None, None, 0


def notes_problems(read, version):
    """R10 for a tag of VERSION (only where r9_applies: from 6.22.0-beta3 on, every rc and final)."""
    where, text, first = release_notes(read, version)
    if text is None:
        return ["R10: no release notes for %s: neither %s nor a section %r in %s"
                % (version, NOTES_FILE % version, NOTES_SECTION % (version, version), NOTES_RUNNING)]
    if not text.strip():
        return ["R10: the release notes %s are empty" % where]
    problems = []
    for n, line in enumerate(text.splitlines(), first):
        for marker in NOTES_PLACEHOLDERS:
            if marker in line:
                problems.append("R10: %s line %d still holds the placeholder %r" % (where, n, marker))
    return problems


def shadow_id_problems(main, test):
    """R8's branch-ID half (docs/plans/yellowback-testnet-shadow-fork-plan.md), an invariant at every
    stage: slow and legacy sign after H_S under branch IDs of their own, distinct from each other and
    from mainnet's, slow's Vault included."""
    problems = []
    main_vault = main.get("vault_branch_id")
    shadow_ids = {}
    for profile in SHADOW_PROFILES:
        sid = test.get(profile, {}).get("shadow_branch_id")
        if not isinstance(sid, str) or sid == main_vault:
            problems.append("R8: %s must sign after H_S under a branch ID of its own" % PROFILE_NAMES[profile])
        shadow_ids[profile] = sid
    if shadow_ids.get("slow") is not None and shadow_ids.get("slow") == shadow_ids.get("legacy"):
        problems.append("R8: testnet-yb-slow and testnet-legacy must not share a shadow branch ID")
    slow_vault = test.get("slow", {}).get("vault_branch_id")
    if not isinstance(slow_vault, str) or slow_vault == main_vault or slow_vault in shadow_ids.values():
        problems.append("R8: testnet-yb-slow must activate Vault under a branch ID of its own, not mainnet's")
    return problems


def pqready_order_problems(main, test):
    """R11 (doc/pqready.md), an invariant at every stage: a network that names a Vault height names a PQREADY
    height at or below it. The node refuses any other compiled schedule at start-up (src/init.cpp); this is
    the same rule at release time, before a binary runs. A document with no PQREADY height at all (a tree
    from before the slot) has no such rule."""
    problems = []
    nets = [("mainnet", main)] + [(PROFILE_NAMES[p], test.get(p, {})) for p, _ in TESTNET_PROFILES]
    for name, net in nets:
        if "pqready_activation_height" not in net:
            continue
        vault, pq = net.get("vault_activation_height"), net["pqready_activation_height"]
        if not isinstance(vault, int) or isinstance(vault, bool):
            continue
        if not isinstance(pq, int) or isinstance(pq, bool):
            problems.append("R11: %s names an UPGRADE_VAULT height (%d) and no UPGRADE_PQREADY height" % (name, vault))
        elif pq > vault:
            problems.append("R11: %s activates UPGRADE_PQREADY (%d) above UPGRADE_VAULT (%d)" % (name, pq, vault))
    return problems


def release_problems(doc, stage="final", release_version=None):
    """The release rules for a tag of this tree at STAGE, named RELEASE_VERSION when known (audit W3-P-1 part C;
    testnet plan §5.1).

    beta   only the invariants: testnet-legacy never activates Vault, and testnet-yb-slow and
           testnet-legacy have branch IDs of their own (R8's ID half; parity, maturity and the
           version line are the caller's); and R9 from 6.22.0-beta3 on (r9_applies).
    rc     R3-R6; R7 for the testnet: testnet-yb-fast has its height and its set, testnet-yb-slow
           names a set only with a height (a height alone is its pending activation, T-15),
           testnet-legacy never; mainnet's height and set stay unset unless the owner sets both;
           R8: the shadow-fork split height H_S is set; R9: testnet-yb-fast's YDF mandate end is set and
           is not the provisional value.
    final  R1-R9: mainnet's height and set, per testnet profile both or neither, H_S, and R9.
    Every stage also has R11: a Vault height comes with a PQREADY height at or below it (pqready_order_problems);
    and, from 6.25.0-beta7 on (r12_applies), R12: testnet-yb-fast's first-use height of the post-quantum features.
    A parse failure never reaches here."""
    if stage not in STAGES:
        raise ValueError("unknown release stage %r" % (stage,))
    problems = []
    main = doc.get("main", {})
    version = doc.get("version", {})
    yb = doc.get("yellowback_params", {})
    main_height = _height_set(main.get("vault_activation_height"))
    main_att = _attestor_set(yb.get("main_attestor_set_id"))
    if stage == "final":
        if not main_height:
            problems.append("R1: the mainnet UPGRADE_VAULT activation height is unset")
        if not main_att:
            problems.append("R2: the mainnet YED attestor set (MainParams attestorSetId) is unset")
    elif stage == "rc" and main_height != main_att:
        problems.append("R1/R2 (rc): the mainnet UPGRADE_VAULT activation height and attestor set must both be set or both be unset")
    test = doc.get("test", {})
    if test.get("legacy", {}).get("vault_activation_height") != "NO_ACTIVATION_HEIGHT":
        problems.append("R7: testnet-legacy must never set an UPGRADE_VAULT activation height")
    problems.extend(shadow_id_problems(main, test))
    problems.extend(pqready_order_problems(main, test))
    if r12_applies(stage, release_version, test):
        problems.extend(pq_features_problems(test, main))
    if stage == "beta":
        if r9_applies(stage, release_version):
            problems.extend(fast_ydf_problems(test))
        return problems
    vault_v = main.get("vault_protocol_version")
    if not isinstance(vault_v, int) or isinstance(vault_v, bool) or vault_v <= LIVE_NETWORK_PROTOCOL_VERSION:
        problems.append("R3: main.vault_protocol_version must be greater than %d" % LIVE_NETWORK_PROTOCOL_VERSION)
    proto = version.get("PROTOCOL_VERSION")
    if not isinstance(proto, int) or isinstance(proto, bool) or not isinstance(vault_v, int) or proto < vault_v:
        problems.append("R4: PROTOCOL_VERSION must be >= main.vault_protocol_version")
    floor = version.get("MIN_PEER_PROTO_VERSION")
    if not isinstance(floor, int) or isinstance(floor, bool) or floor > LIVE_NETWORK_PROTOCOL_VERSION:
        problems.append("R5: MIN_PEER_PROTO_VERSION must be <= %d" % LIVE_NETWORK_PROTOCOL_VERSION)
    falcon = main.get("pq_falcon_height")
    if falcon != EXPECTED_PQ_FALCON_HEIGHT:
        if falcon in (None, "NO_ACTIVATION_HEIGHT"):
            problems.append("R6: the mainnet pqFalconHeight is unset")
        else:
            problems.append("R6: main.pq_falcon_height must be %s (got %r)" % (EXPECTED_PQ_FALCON_HEIGHT, falcon))
    # R7 per testnet profile (testnet plan Revision 3): a Vault height comes with that network's YED set.
    for profile, key in (("fast", "testfast_attestor_set_id"), ("slow", "test_attestor_set_id")):
        test_height = _height_set(test.get(profile, {}).get("vault_activation_height"))
        test_att = _attestor_set(yb.get(key))
        if stage == "final" and test_height != test_att:
            problems.append("R7: testnet-yb-%s activation height and %s must both be set or both be unset" % (profile, key))
        elif stage == "rc" and profile == "fast" and not (test_height and test_att):
            problems.append("R7 (rc): testnet-yb-fast needs its activation height and %s (its launch ceremony names the set)" % key)
        elif stage == "rc" and profile == "slow" and test_att and not test_height:
            problems.append("R7 (rc): testnet-yb-slow names %s without an activation height" % key)
    # R8 (rc and final; docs/plans/yellowback-testnet-shadow-fork-plan.md): slow and legacy ship only
    # with their split height H_S and the checkpoint at H_S set. Their own branch IDs are checked above, at every stage.
    for profile in SHADOW_PROFILES:
        if not _height_set(test.get(profile, {}).get("shadow_split_height")):
            problems.append("R8: %s shadow fork not ready: the split height H_S (%s) is unset"
                            % (PROFILE_NAMES[profile], SHADOW_SPLIT_CONSTANT))
        elif not re.fullmatch(r"[0-9a-f]{64}", test.get(profile, {}).get("shadow_split_hash") or ""):
            problems.append("R8: %s shadow fork not ready: the checkpoint at H_S (%s) is unset"
                            % (PROFILE_NAMES[profile], SHADOW_HASH_CONSTANT))
    # R9 (rc and final; a beta above, from 6.22.0-beta3 on).
    problems.extend(fast_ydf_problems(test))
    return problems


def skipped(a, b):
    """The LINE_OPTIONAL keys only one of the two documents has, on any network: what compare leaves out."""
    names_a, names_b = ({key.rsplit(".", 1)[-1] for key, _ in flatten(d)} for d in (a, b))
    return sorted(k for k in LINE_OPTIONAL if (k in names_a) != (k in names_b))


def skipped_lines(a, b):
    return ["skipped: only one line has %s" % key for key in skipped(a, b)]


def compare(a, b):
    fa, fb = dict(flatten(a)), dict(flatten(b))
    leave_out = skipped(a, b)
    bad = []
    for key in sorted(set(fa) | set(fb)):
        if key.startswith("version.") and key[len("version."):] not in VERSION_COMPARED:
            continue
        if key.rsplit(".", 1)[-1] in leave_out:
            continue  # a rule only one line carries (LINE_OPTIONAL): nothing to compare it with; skipped() names it
        if fa.get(key) != fb.get(key):
            bad.append("%s: %r != %r" % (key, fa.get(key), fb.get(key)))
    return bad


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    ex = sub.add_parser("extract")
    ex.add_argument("--root", default=None)
    ex.add_argument("--git-ref", default=None)
    ex.add_argument("--git-dir", default=".")
    cp = sub.add_parser("compare")
    cp.add_argument("a")
    cp.add_argument("b")
    cp.add_argument("--release", choices=("main",), default=None)
    cp.add_argument("--stage", choices=STAGES, default=None, help="the release stage --release applies (default final)")
    cp.add_argument("--release-version", default=None,
                    help="the release version the tag names: its stage, and whether R9 binds a beta")
    st = sub.add_parser("stage")
    st.add_argument("version")
    nt = sub.add_parser("notes", help="R10: the release notes of VERSION exist and hold no placeholder")
    nt.add_argument("version")
    nt.add_argument("--root", default=".")
    args = ap.parse_args(argv)

    if args.cmd == "notes":
        def read_notes(path):
            with open(os.path.join(args.root, path), encoding="utf-8") as f:
                return f.read()
        problems = notes_problems(read_notes, args.version)
        for line in problems:
            print("problem: " + line)
        if not problems:
            print("release notes: ok (%s)" % release_notes(read_notes, args.version)[0])
        return 1 if problems else 0

    if args.cmd == "stage":
        found = stage_of(args.version)
        if found is None:
            print("yellowback-vault-params: %r is not a release version (6.22.N, 6.22.N-rcM, 6.22.N-betaM)" % args.version,
                  file=sys.stderr)
            return 1
        print("%s %s" % found)
        return 0

    if args.cmd == "extract":
        if args.git_ref:
            def read(path):
                return subprocess.run(["git", "-C", args.git_dir, "show", "%s:%s" % (args.git_ref, path)],
                                      check=True, capture_output=True, text=True).stdout
        else:
            root = args.root or "."

            def read(path):
                with open("%s/%s" % (root, path), encoding="utf-8") as f:
                    return f.read()
        try:
            result = extract(read)
        except (ParseError, OSError, subprocess.CalledProcessError, ValueError) as e:
            print("yellowback-vault-params: %s" % e, file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    stage = args.stage
    if args.release_version is not None:
        found = stage_of(args.release_version)
        if found is None or (stage is not None and stage != found[1]):
            print("yellowback-vault-params: %r is not a release version of stage %s" % (args.release_version, stage or "any"),
                  file=sys.stderr)
            return 1
        stage = found[1]
    with open(args.a, encoding="utf-8") as fa, open(args.b, encoding="utf-8") as fb:
        loaded_a, loaded_b = json.load(fa), json.load(fb)
    bad = compare(loaded_a, loaded_b)
    if args.release == "main":
        bad.extend(release_problems(loaded_a, stage or "final", args.release_version))
    left_out = skipped_lines(loaded_a, loaded_b)
    for line in left_out:
        print(line)
    for line in bad:
        print("DIFFERENT %s" % line)
    if bad:
        return 1
    print("Vault chain parameters identical on both lines" +
          (", apart from the %d skipped above" % len(left_out) if left_out else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
