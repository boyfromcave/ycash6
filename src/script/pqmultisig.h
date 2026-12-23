// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// OP_CHECKPQMULTISIG (0xc3), the Falcon k-of-n multisig opcode (consensus).

#ifndef YCASH_SCRIPT_PQMULTISIG_H
#define YCASH_SCRIPT_PQMULTISIG_H

#include "script/script.h"
#include "script/script_error.h"

#include <stdint.h>
#include <vector>

class BaseSignatureChecker;

/** True when this node has Falcon multisig. While false 0xc3 is SCRIPT_ERR_BAD_OPCODE. */
bool PQMultisigBuilt();

/**
 * Evaluate an executed OP_CHECKPQMULTISIG. The interpreter has tested SCRIPT_VERIFY_PQ and counted the opcode.
 * `script` is the script being evaluated, the scriptCode of every signature. On false *serror is set.
 */
bool EvalPQMultisig(std::vector<std::vector<unsigned char>>& stack, const CScript& script, unsigned int flags,
                    const BaseSignatureChecker& checker, uint32_t consensusBranchId, ScriptError* serror);

#endif // YCASH_SCRIPT_PQMULTISIG_H
