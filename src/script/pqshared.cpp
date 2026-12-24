// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Shared signatures are not implemented yet: no transaction has a group.

#include "script/pqshared.h"

#include "primitives/transaction.h"

#include <stdexcept>

bool PQSharedBuilt() { return false; }

std::optional<PQSharedData> ComputePQShared(const CTransaction&, const std::vector<CTxOut>&) { return std::nullopt; }

PQPrecheck PQSharedPrecheck(const CScript&, const CScript&, unsigned int, PQShareRole, ScriptError*) { return PQPrecheck::CONTINUE; }

uint256 PQSharedDigest(const CTransaction&, const PrecomputedTransactionData&, const CScript&, uint32_t)
{
    throw std::logic_error("no shared signature group");
}
