#!/usr/bin/env python3
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .
"""Release guard of the Yugen line (doc/yugen-release.md, "Version guard").

Yugen activates on the fast testnet only (6.23.0-beta5): CTestNetFastParams, the testnet-yb-fast
profile, may give UPGRADE_YUGEN a positive integer activation height. Every other chain-parameter
class of src/chainparams.cpp that assigns the height must assign NO_ACTIVATION_HEIGHT, and the main,
testnet and regtest classes must each assign it (a class that inherits, such as the other testnet
profiles, takes its parent's). Regtest and devnets activate Yugen with -nuparams=59474e30:<h> only.
(K-1, the earlier reason for refusing every height, is closed by the 2026-11-30 free-movement ruling.)
Usage: qa/yugen/release-activation.py [<root>]
"""
import os
import re
import sys

root = sys.argv[1] if len(sys.argv) > 1 else "."
path = os.path.join(root, "src", "chainparams.cpp")
with open(path, encoding="utf-8") as fh:
    text = fh.read()

classes = [(m.start(), m.group(1)) for m in re.finditer(r"^class (C\w+Params)\b", text, re.M)]
assign = re.compile(r"vUpgrades\[Consensus::UPGRADE_YUGEN\]\.nActivationHeight\s*=\s*([^;]+);")
ALLOWED = "CTestNetFastParams"   # the one class that may carry a Yugen height
problems, seen, fast = [], set(), None
for m in assign.finditer(text):
    owner = None
    for start, name in classes:
        if start < m.start():
            owner = name
    value = " ".join(m.group(1).split())
    seen.add(owner)
    if owner == ALLOWED and value != "Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT":
        if not re.fullmatch(r"[1-9][0-9]*", value):
            problems.append("%s sets UPGRADE_YUGEN's activation height to %s (expected a literal height)" % (owner, value))
        fast = value
        continue
    if value != "Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT":
        problems.append("%s sets UPGRADE_YUGEN's activation height to %s" % (owner, value))
for required in ("CMainParams", "CTestNetParams", "CRegTestParams"):
    if required not in seen:
        problems.append("%s does not set UPGRADE_YUGEN's activation height (expected NO_ACTIVATION_HEIGHT)" % required)
for p in problems:
    print("refusing to release: " + p + " (doc/yugen-release.md, Version guard)")
if problems:
    sys.exit(1)
print("Yugen: no activation height in %s (%s) except %s (%s); regtest and devnets by -nuparams=59474e30:<h> only"
      % (path, ", ".join(sorted(x for x in seen if x != ALLOWED)), ALLOWED, fast or "none"))
