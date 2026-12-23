// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Falcon multisig is not implemented yet: the opcode is a bad opcode.

#include "script/pqmultisig.h"

bool PQMultisigBuilt() { return false; }

bool EvalPQMultisig(std::vector<std::vector<unsigned char>>&, const CScript&, unsigned int,
                    const BaseSignatureChecker&, uint32_t, ScriptError* serror)
{
    if (serror) *serror = SCRIPT_ERR_BAD_OPCODE;
    return false;
}
