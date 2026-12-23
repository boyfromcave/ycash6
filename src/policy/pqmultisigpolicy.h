// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Relay policy of Falcon multisig (script/pqmultisig.h). Never consensus.

#ifndef YCASH_POLICY_PQMULTISIGPOLICY_H
#define YCASH_POLICY_PQMULTISIGPOLICY_H

#include <vector>

class CTxOut;

/** One of these coins is a multisig coin. A test of the form only, no height. False while !PQMultisigBuilt(). */
bool HasPQMultisigInput(const std::vector<CTxOut>& spent);

#endif // YCASH_POLICY_PQMULTISIGPOLICY_H
