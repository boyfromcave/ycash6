// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Falcon multisig is not implemented yet: no coin is one.

#include "policy/pqmultisigpolicy.h"

#include "primitives/transaction.h"

bool HasPQMultisigInput(const std::vector<CTxOut>&) { return false; }
