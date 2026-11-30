// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2020-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_WARNINGS_H
#define BITCOIN_WARNINGS_H

#include <stdlib.h>
#include <string>

void SetMiscWarning(const std::string& strWarning, int64_t timestamp);
/** Yugen: a block this node could not check (a node fault, never a verdict) and does not request until
 *  `until` (yugen::NodeFault); shown by GetWarnings until then. An empty string clears it. */
void SetYugenFaultWarning(const std::string& strWarning, int64_t until);
std::pair<std::string, int64_t> GetMiscWarning();
//! A wallet restore from a recovery phrase waits for a restart after the sync (getinfo errors).
void SetWalletRestorePending(bool flag);
void SetfLargeWorkForkFound(bool flag);
bool GetfLargeWorkForkFound();
void SetfLargeWorkInvalidChainFound(bool flag);
bool GetfLargeWorkInvalidChainFound();
std::pair<std::string, int64_t> GetWarnings(const std::string& strFor);

static const bool DEFAULT_TESTSAFEMODE = false;

#endif //  BITCOIN_WARNINGS_H
