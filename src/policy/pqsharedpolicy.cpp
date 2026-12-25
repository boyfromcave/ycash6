// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "policy/pqsharedpolicy.h"

#include "primitives/transaction.h"
#include "script/pqshared.h"

bool HasPQSharedGroup(const CTransaction& tx, const std::vector<CTxOut>& spent) { return PQSharedBuilt() && ComputePQShared(tx, spent); }

std::vector<PQShareRole> PQSharedPolicyRoles(const CTransaction&, const CCoinsViewCache&) { return {}; }
