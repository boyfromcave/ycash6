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
#include "txmempool.h"

#include <algorithm>
#include <map>

/** One script of AnyInputOpcode. `last`, if given, gets the data of the script's last push. */
static bool AnyOpcode(const CScript& script, bool (*hit)(opcodetype, opcodetype), CScript* last)
{
    opcodetype op, prev = OP_INVALIDOPCODE;
    std::vector<unsigned char> data;
    for (CScript::const_iterator pc = script.begin(); pc < script.end(); prev = op) {
        const CScript::const_iterator rest = pc;
        if (!script.GetOp(pc, op, data))
            return std::any_of(rest, script.end(), [](unsigned char c) { return c == OP_CHECKPQSIG || c == OP_CHECKPQMULTISIG; });
        if (hit(op, prev)) return true;
    }
    if (last) *last = CScript(data.begin(), data.end());
    return false;
}

bool AnyInputOpcode(const CTransaction& tx, const std::vector<CTxOut>& spent, bool (*hit)(opcodetype op, opcodetype prev))
{
    for (size_t i = 0; i < tx.vin.size() && i < spent.size(); i++) {
        CScript redeem;
        if (AnyOpcode(tx.vin[i].scriptSig, hit, &redeem) || AnyOpcode(spent[i].scriptPubKey, hit, nullptr)) return true;
        if (spent[i].scriptPubKey.IsPayToScriptHash() && AnyOpcode(redeem, hit, nullptr)) return true;
    }
    return false;
}

bool HasPQBonsaiInput(const CTransaction& tx, const std::vector<CTxOut>& spent)
{
    return pq::BonsaiBuilt() && AnyInputOpcode(tx, spent, [](opcodetype op, opcodetype prev) { return op == OP_CHECKPQSIG && prev != OP_1 && prev != OP_2; });
}

std::optional<std::string> PQFeatureRelayRefusal(const CTransaction& tx, const std::vector<CTxOut>& spent, const Consensus::Params& params, int nNextHeight)
{
    if (HasPQSharedGroup(tx, spent) && !IsPQFeatureUsable(params, PQFeature::SHARED, nNextHeight)) return "pq-shared-signature-not-yet";
    if (HasPQMultisigInput(tx, spent) && !IsPQFeatureUsable(params, PQFeature::MULTISIG, nNextHeight)) return "pq-multisig-not-yet";
    if (HasPQBonsaiInput(tx, spent) && !IsPQFeatureUsable(params, PQFeature::BONSAI, nNextHeight)) return "pq-bonsai-not-yet";
    return std::nullopt;
}

/** A feature of this node is not usable at nNextHeight: only then can a transaction be refused. */
static bool AnyPQFeatureWaits(const Consensus::Params& params, int nNextHeight)
{
    bool wait = false;
    for (const PQFeature f : {PQFeature::SHARED, PQFeature::MULTISIG, PQFeature::BONSAI})
        wait |= IsPQFeatureBuilt(f) && !IsPQFeatureUsable(params, f, nNextHeight);
    return wait;
}

std::optional<std::string> PQFeatureRelayRefusal(const CTransaction& tx, const CCoinsView& view, const Consensus::Params& params, int nNextHeight)
{
    if (!AnyPQFeatureWaits(params, nNextHeight)) return std::nullopt;
    std::vector<CTxOut> spent;
    std::map<uint256, CCoins> read;   // GetCoins copies every output of a transaction: once is enough
    for (const CTxIn& in : tx.vin) {
        const auto [it, isNew] = read.try_emplace(in.prevout.hash);
        CCoins& coins = it->second;
        if (isNew && !view.GetCoins(in.prevout.hash, coins)) coins.Clear();
        spent.push_back(coins.IsAvailable(in.prevout.n) ? coins.vout[in.prevout.n] : CTxOut());
    }
    return PQFeatureRelayRefusal(tx, spent, params, nNextHeight);
}

std::optional<std::string> PQFeatureRelayRefusal(const CTransaction& tx, const CCoinsViewCache& tip, const CTxMemPool& pool, const Consensus::Params& params, int nNextHeight)
{
    if (!AnyPQFeatureWaits(params, nNextHeight)) return std::nullopt;
    std::vector<CTxOut> spent;
    spent.reserve(tx.vin.size());
    for (const CTxIn& in : tx.vin) {
        // As CCoinsViewMemPool::GetCoins: the pool's transaction first, with its unspendable outputs cleared (CCoins).
        if (const std::shared_ptr<const CTransaction> parent = pool.get(in.prevout.hash)) {
            const bool have = in.prevout.n < parent->vout.size() && !parent->vout[in.prevout.n].scriptPubKey.IsUnspendable();
            spent.push_back(have ? parent->vout[in.prevout.n] : CTxOut());
        } else {
            const CCoins* coins = tip.AccessCoins(in.prevout.hash);
            spent.push_back(coins && coins->IsAvailable(in.prevout.n) ? coins->vout[in.prevout.n] : CTxOut());
        }
    }
    return PQFeatureRelayRefusal(tx, spent, params, nNextHeight);
}
