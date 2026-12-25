// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// OP_CHECKPQMULTISIG (0xc3), the Falcon k-of-n multisig opcode (consensus).
// Rules: section 3 of docs/plans/yellowback-pq-multisig-spec.md in the workspace repository. Output: 20 <policyHash:32> 52 c3.

#ifndef YCASH_SCRIPT_PQMULTISIG_H
#define YCASH_SCRIPT_PQMULTISIG_H

#include "script/script.h"
#include "script/script_error.h"
#include "uint256.h"

#include <optional>
#include <stdint.h>
#include <vector>

class BaseSignatureChecker;

static const size_t MAX_PQ_MULTISIG_KEYS = 16;

/** True when this node has Falcon multisig. While false 0xc3 is SCRIPT_ERR_BAD_OPCODE. */
bool PQMultisigBuilt();

/**
 * True when this node also has what is not consensus for Falcon multisig: TX_PQMULTISIG in Solver, the address, the
 * address index type, the value pool and the relay rules. While false such an output is an unknown script everywhere
 * outside the interpreter, and the relay refusal of policy/pqfeatures.h stays as it is.
 */
bool PQMultisigFormsBuilt();
/** Tests and regtest's -pqmultisigforms only (init.cpp): PQMultisigFormsBuilt()'s answer from now on. */
void SetPQMultisigFormsBuiltForTest(bool built);

/** A well-formed policy, k || n || keyHash_1 .. keyHash_n: 1 <= k <= n <= MAX_PQ_MULTISIG_KEYS, hashes strictly ascending. */
struct PQMultisigPolicy {
    size_t k;
    std::vector<uint256> keyHashes;   // n of them, each pq::KeyHash of a Falcon key
};

/** Nothing if `policy` is not well formed. */
std::optional<PQMultisigPolicy> ParsePQMultisigPolicy(const std::vector<unsigned char>& policy);

/** SHA256("YcashPQMultisig1" || 0x02 || policy), the hash in the output. Does not test the policy. */
uint256 PQMultisigPolicyHash(const std::vector<unsigned char>& policy);

/**
 * Evaluate an executed OP_CHECKPQMULTISIG. The interpreter has tested SCRIPT_VERIFY_PQ and counted the opcode.
 * `script` is the script being evaluated, the scriptCode of every signature. On false *serror is set: the opcode
 * never pushes false.
 */
bool EvalPQMultisig(std::vector<std::vector<unsigned char>>& stack, const CScript& script, unsigned int flags,
                    const BaseSignatureChecker& checker, uint32_t consensusBranchId, ScriptError* serror);

#endif // YCASH_SCRIPT_PQMULTISIG_H
