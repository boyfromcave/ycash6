// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Relay policy of shared post-quantum signatures (script/pqshared.h). Never consensus.

#ifndef YCASH_POLICY_PQSHAREDPOLICY_H
#define YCASH_POLICY_PQSHAREDPOLICY_H

#include "script/pqshared.h"

#include <vector>

class CCoinsViewCache;
class CTransaction;
class CTxOut;

/**
 * `tx` has a shared signature group. No height is asked. False while !PQSharedBuilt().
 * It asks ComputePQShared, as consensus does, so no spend can hide a group: only a coin whose own script is TX_PQPKH has a
 * role, a P2SH coin never.
 */
bool HasPQSharedGroup(const CTransaction& tx, const std::vector<CTxOut>& spent);

/**
 * The call of AreInputsStandard and GetPQSigOpCount(tx, view) in policy/policy.cpp: the role of each input of `tx`,
 * in input order. Both skip an input whose role is MEMBER; an input past the end of the answer has no role.
 * `mapInputs` has the coin of every input. The answer is ComputePQShared's, the consensus function, for the coins that
 * `mapInputs` holds at this call: a caller must read each input's coin from the same view, unchanged since. Empty if `tx` has no group
 * or a coin is missing. No height is asked: the mempool refuses a group before its first use (PQFeatureRelayRefusal).
 */
std::vector<PQShareRole> PQSharedPolicyRoles(const CTransaction& tx, const CCoinsViewCache& mapInputs);

#endif // YCASH_POLICY_PQSHAREDPOLICY_H
