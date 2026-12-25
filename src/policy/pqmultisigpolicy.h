// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Relay policy of Falcon multisig (script/pqmultisig.h). Never consensus.

#ifndef YCASH_POLICY_PQMULTISIGPOLICY_H
#define YCASH_POLICY_PQMULTISIGPOLICY_H

#include <stddef.h>
#include <vector>

class CScript;
class CTransaction;
class CTxOut;

/**
 * An input of `tx` runs a script that holds OP_CHECKPQMULTISIG, executed or not (AnyInputOpcode, policy/pqfeatures.h).
 * No height is asked. False while !PQMultisigBuilt(). `spent` has the coin of each input, in input order.
 */
bool HasPQMultisigInput(const CTransaction& tx, const std::vector<CTxOut>& spent);

// The calls of policy/policy.cpp for a TX_PQMULTISIG coin. Solver gives that type only where PQMultisigFormsBuilt()
// (script/pqmultisig.h), so until then only PQMultisigOpcodeSigOps is reached.

/** AreInputsStandard: `stack` is the pushes of the scriptSig that spends a TX_PQMULTISIG coin. Not filled yet: false. */
bool IsStandardPQMultisigInput(const std::vector<std::vector<unsigned char>>& stack);

/** GetPQDustThreshold: the serialized size of the input that every TX_PQMULTISIG output is priced with. Not filled yet: 0. */
size_t PQMultisigDustInputSize();

/** GetPQSigOpCount(script): the policy sigops of one OP_CHECKPQMULTISIG in any script. Not filled yet: 0, as before. */
unsigned int PQMultisigOpcodeSigOps();

/**
 * GetPQSigOpCount(tx, view): the policy sigops of an input that spends a TX_PQMULTISIG coin, in place of the count of
 * the coin's script. The scriptSig may have any form. Not filled yet: PQMultisigOpcodeSigOps().
 */
unsigned int PQMultisigInputSigOps(const CScript& scriptSig);

#endif // YCASH_POLICY_PQMULTISIGPOLICY_H
