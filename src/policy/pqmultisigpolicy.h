// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Relay policy of Falcon multisig (script/pqmultisig.h). Never consensus.

#ifndef YCASH_POLICY_PQMULTISIGPOLICY_H
#define YCASH_POLICY_PQMULTISIGPOLICY_H

#include <vector>

class CTransaction;
class CTxOut;

/**
 * An input of `tx` runs a script that holds OP_CHECKPQMULTISIG, executed or not (AnyInputOpcode, policy/pqfeatures.h).
 * No height is asked. False while !PQMultisigBuilt(). `spent` has the coin of each input, in input order.
 */
bool HasPQMultisigInput(const CTransaction& tx, const std::vector<CTxOut>& spent);

#endif // YCASH_POLICY_PQMULTISIGPOLICY_H
