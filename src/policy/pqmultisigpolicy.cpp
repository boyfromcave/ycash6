// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "policy/pqmultisigpolicy.h"

#include "policy/pqfeatures.h"
#include "script/pqmultisig.h"

bool HasPQMultisigInput(const CTransaction& tx, const std::vector<CTxOut>& spent)
{
    return PQMultisigBuilt() && AnyInputOpcode(tx, spent, [](opcodetype op, opcodetype) { return op == OP_CHECKPQMULTISIG; });
}
