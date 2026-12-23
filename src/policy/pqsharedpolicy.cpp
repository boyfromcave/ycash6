// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Shared signatures are not implemented yet: no transaction has a group.

#include "policy/pqsharedpolicy.h"

#include "primitives/transaction.h"

bool HasPQSharedGroup(const CTransaction&, const std::vector<CTxOut>&) { return false; }
