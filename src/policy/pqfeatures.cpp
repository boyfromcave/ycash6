// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "policy/pqfeatures.h"

#include "coins.h"
#include "crypto/pq/bonsai.h"
#include "main.h"
#include "policy/pqmultisigpolicy.h"
#include "policy/pqsharedpolicy.h"
#include "primitives/transaction.h"

bool HasPQBonsaiInput(const std::vector<CTxOut>& spent)
{
    if (!pq::BonsaiBuilt()) return false;
    for (const CTxOut& out : spent) {
        const CScript& s = out.scriptPubKey;
        if (s.size() == 35 && s[0] == 0x20 && s[33] == OP_3 && s[34] == OP_CHECKPQSIG) return true;
    }
    return false;
}

std::optional<std::string> PQFeatureRelayRefusal(const CTransaction& tx, const std::vector<CTxOut>& spent, const Consensus::Params& params, int nNextHeight)
{
    if (HasPQSharedGroup(tx, spent) && !IsPQFeatureUsable(params, PQFeature::SHARED, nNextHeight)) return "pq-shared-signature-not-yet";
    if (HasPQMultisigInput(spent) && !IsPQFeatureUsable(params, PQFeature::MULTISIG, nNextHeight)) return "pq-multisig-not-yet";
    if (HasPQBonsaiInput(spent) && !IsPQFeatureUsable(params, PQFeature::BONSAI, nNextHeight)) return "pq-bonsai-not-yet";
    return std::nullopt;
}

std::optional<std::string> PQFeatureRelayRefusal(const CTransaction& tx, const CCoinsView& view, const Consensus::Params& params, int nNextHeight)
{
    bool wait = false;
    for (const PQFeature f : {PQFeature::SHARED, PQFeature::MULTISIG, PQFeature::BONSAI})
        wait |= IsPQFeatureBuilt(f) && !IsPQFeatureUsable(params, f, nNextHeight);
    if (!wait) return std::nullopt;
    std::vector<CTxOut> spent;
    for (const CTxIn& in : tx.vin) {
        CCoins coins;
        const bool found = view.GetCoins(in.prevout.hash, coins) && coins.IsAvailable(in.prevout.n);
        spent.push_back(found ? coins.vout[in.prevout.n] : CTxOut());
    }
    return PQFeatureRelayRefusal(tx, spent, params, nNextHeight);
}
