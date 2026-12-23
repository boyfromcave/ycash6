// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Relay policy of shared post-quantum signatures (script/pqshared.h). Never consensus.

#ifndef YCASH_POLICY_PQSHAREDPOLICY_H
#define YCASH_POLICY_PQSHAREDPOLICY_H

#include <vector>

class CTransaction;
class CTxOut;

/** `tx` has a shared signature group. A test of the form only, no height. False while !PQSharedBuilt(). */
bool HasPQSharedGroup(const CTransaction& tx, const std::vector<CTxOut>& spent);

#endif // YCASH_POLICY_PQSHAREDPOLICY_H
