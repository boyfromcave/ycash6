// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Relay policy of Falcon multisig (script/pqmultisig.h). Never consensus.
// Rules: section 3.6 of docs/plans/yellowback-pq-multisig-spec.md in the workspace repository.

#ifndef YCASH_POLICY_PQMULTISIGPOLICY_H
#define YCASH_POLICY_PQMULTISIGPOLICY_H

#include <stddef.h>
#include <vector>

class CScript;
class CTransaction;
class CTxOut;

/** The largest k a wallet makes and relay prices. A spend with k = 6 is above MAX_STANDARD_PQ_SCRIPTSIG for every n. */
static const size_t MAX_STANDARD_PQ_MULTISIG_K = 5;

/**
 * An input of `tx` runs a script that holds OP_CHECKPQMULTISIG, executed or not (AnyInputOpcode, policy/pqfeatures.h).
 * No height is asked. False while !PQMultisigBuilt(). `spent` has the coin of each input, in input order.
 */
bool HasPQMultisigInput(const CTransaction& tx, const std::vector<CTxOut>& spent);

/**
 * The serialized size of the input that spends a k-of-n TX_PQMULTISIG coin: outpoint, sequence, the scriptSig's
 * length and the scriptSig (k signers of 1,575 bytes, then the policy). 0 unless 1 <= k <= n <= MAX_PQ_MULTISIG_KEYS.
 */
size_t PQMultisigSpendInputSize(size_t k, size_t n);

// The calls of policy/policy.cpp for a TX_PQMULTISIG coin. Solver gives that type only where PQMultisigFormsBuilt()
// (script/pqmultisig.h). Until then each of the four answers 0 or false, as before it was filled.

/**
 * AreInputsStandard: `stack` is the pushes of the scriptSig that spends a TX_PQMULTISIG coin. True if the last push
 * is a well-formed policy and there are exactly 4k + 1 pushes. The scriptSig's size is the caller's test.
 * Not asked for an input after a P2SH input whose redeem script Solver does not know: AreInputsStandard stops there.
 */
bool IsStandardPQMultisigInput(const std::vector<std::vector<unsigned char>>& stack);

/** GetPQDustThreshold: the size of the input that every TX_PQMULTISIG output is priced with, the largest standard spend. */
size_t PQMultisigDustInputSize();

/** GetPQSigOpCount(script): the policy sigops of one OP_CHECKPQMULTISIG in any script, 20 for each of MAX_PQ_MULTISIG_KEYS. */
unsigned int PQMultisigOpcodeSigOps();

/**
 * GetPQSigOpCount(tx, view): the policy sigops of an input that spends a TX_PQMULTISIG coin, in place of the count of
 * the coin's script: 20k if the scriptSig has only pushes and its last push is a well-formed policy, else
 * PQMultisigOpcodeSigOps(). The scriptSig may have any form.
 */
unsigned int PQMultisigInputSigOps(const CScript& scriptSig);

#endif // YCASH_POLICY_PQMULTISIGPOLICY_H
