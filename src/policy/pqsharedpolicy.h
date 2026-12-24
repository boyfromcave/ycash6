// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Relay policy of shared post-quantum signatures (script/pqshared.h). Never consensus.

#ifndef YCASH_POLICY_PQSHAREDPOLICY_H
#define YCASH_POLICY_PQSHAREDPOLICY_H

#include <vector>

class CTransaction;
class CTxOut;

/**
 * `tx` has a shared signature group. No height is asked. False while !PQSharedBuilt().
 * It asks ComputePQShared, as consensus does, so no spend can hide a group: only a coin whose own script is TX_PQPKH has a
 * role, a P2SH coin never.
 */
bool HasPQSharedGroup(const CTransaction& tx, const std::vector<CTxOut>& spent);

#endif // YCASH_POLICY_PQSHAREDPOLICY_H
