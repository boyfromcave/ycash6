// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "policy/pqsharedpolicy.h"

#include "coins.h"
#include "primitives/transaction.h"
#include "script/pqshared.h"

bool HasPQSharedGroup(const CTransaction& tx, const std::vector<CTxOut>& spent) { return PQSharedBuilt() && ComputePQShared(tx, spent); }

std::vector<PQShareRole> PQSharedPolicyRoles(const CTransaction& tx, const CCoinsViewCache& mapInputs)
{
    if (!PQSharedBuilt()) return {};
    // No empty scriptSig, no group (ComputePQShared): the usual transaction costs no coin lookup here.
    bool anyEmpty = false;
    for (const CTxIn& in : tx.vin) anyEmpty |= in.scriptSig.empty();
    if (!anyEmpty) return {};

    // The coins the caller reads next from the same view (GetOutputFor). A role is never kept between calls.
    std::vector<CTxOut> spent;
    spent.reserve(tx.vin.size());
    for (const CTxIn& in : tx.vin) {
        const CCoins* coins = mapInputs.AccessCoins(in.prevout.hash);
        if (!coins || !coins->IsAvailable(in.prevout.n)) return {};
        spent.push_back(coins->vout[in.prevout.n]);
    }
    const std::optional<PQSharedData> shared = ComputePQShared(tx, spent);
    return shared ? shared->roles : std::vector<PQShareRole>();
}
