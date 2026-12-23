// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Shared post-quantum signatures (consensus): one signature, the leader's, for all inputs of a transaction that spend
// the same TX_PQPKH script. The other inputs of the group, the members, have an empty scriptSig.

#ifndef YCASH_SCRIPT_PQSHARED_H
#define YCASH_SCRIPT_PQSHARED_H

#include "script/script.h"
#include "script/script_error.h"
#include "uint256.h"

#include <optional>
#include <stdint.h>
#include <vector>

class CTransaction;
class CTxOut;
struct PrecomputedTransactionData;

/** The byte after a leader's signature, where an ordinary signature has its hash type. */
static const unsigned char SIGHASH_PQ_SHARED = 0x11;

enum class PQShareRole { NONE, LEADER, MEMBER };

enum class PQPrecheck { CONTINUE, ACCEPT, REFUSE };   // REFUSE sets *serror

/** The role of each input, and the hash of every spent coin. Holds nothing that depends on the branch ID. */
struct PQSharedData {
    std::vector<PQShareRole> roles;
    uint256 hashSpentCoins;
};

/** True when this node has shared signatures. */
bool PQSharedBuilt();

/** Nothing if `tx` has no group. `spent` has the coin of each input, in input order. */
std::optional<PQSharedData> ComputePQShared(const CTransaction& tx, const std::vector<CTxOut>& spent);

/**
 * The first step of VerifyScript, before any script runs. ACCEPT is valid only if every input of the transaction is
 * checked: a member says nothing about its leader.
 */
PQPrecheck PQSharedPrecheck(const CScript& scriptSig, const CScript& scriptPubKey, unsigned int flags, PQShareRole role, ScriptError* serror);

/** The message a leader signs. Throws std::logic_error if `txdata` has no group. */
uint256 PQSharedDigest(const CTransaction& tx, const PrecomputedTransactionData& txdata, const CScript& groupScript, uint32_t consensusBranchId);

#endif // YCASH_SCRIPT_PQSHARED_H
