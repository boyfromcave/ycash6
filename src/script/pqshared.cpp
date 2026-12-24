// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "script/pqshared.h"

#include "crypto/pq/scheme.h"
#include "hash.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "version.h"

#include <algorithm>
#include <map>
#include <stdexcept>
#include <string.h>

static const unsigned char SPENT_COINS_PERSONALIZATION[blake2b::PERSONALBYTES] =
    {'Y','c','a','s','h','P','Q','S','p','e','n','t','C','o','i','n'};
static const unsigned char YUGEN_TX_PERSONALIZATION[blake2b::PERSONALBYTES] =   // as in SignatureHash
    {'Z','c','a','s','h','Y','u','g','e','n','T','x','H','a','s','h'};

bool PQSharedBuilt() { return true; }

/** TX_PQPKH, `0x20 <keyHash:32> OP_n OP_CHECKPQSIG`: the only script that can be in a group, whether its scheme is active or not. */
static bool IsPQCoin(const CScript& script)
{
    return script.size() == 35 && script[0] == pq::KEYHASH_SIZE && script[33] >= OP_1 &&
           pq::IsPlainScheme(script[33] - OP_1 + 1) && script[34] == OP_CHECKPQSIG;
}

static bool HasEmptyScriptSig(const CTxIn& in) { return in.scriptSig.empty(); }

std::optional<PQSharedData> ComputePQShared(const CTransaction& tx, const std::vector<CTxOut>& spent)
{
    if (std::none_of(tx.vin.begin(), tx.vin.end(), HasEmptyScriptSig)) return std::nullopt;
    if (tx.IsCoinBase() || !tx.fOverwintered || tx.nVersion != SAPLING_TX_VERSION) return std::nullopt;
    if (tx.nVersionGroupId != SAPLING_VERSION_GROUP_ID && tx.nVersionGroupId != YUGEN_VERSION_GROUP_ID) return std::nullopt;
    if (spent.size() != tx.vin.size()) return std::nullopt;
    // A caller without a coin leaves a null output in its place.
    if (std::any_of(spent.begin(), spent.end(), [](const CTxOut& coin) { return coin.IsNull(); })) return std::nullopt;

    // The inputs of each script: the lowest, how many, and how many of them have an empty scriptSig.
    struct Inputs { size_t first, count, empty; };
    std::map<CScript, Inputs> byScript;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        if (!IsPQCoin(spent[i].scriptPubKey)) continue;
        Inputs& s = byScript.try_emplace(spent[i].scriptPubKey, Inputs{i, 0, 0}).first->second;
        s.count++;
        if (HasEmptyScriptSig(tx.vin[i])) s.empty++;
    }

    PQSharedData data;
    data.roles.assign(tx.vin.size(), PQShareRole::NONE);
    bool any = false;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        const auto it = byScript.find(spent[i].scriptPubKey);
        if (it == byScript.end()) continue;
        const Inputs& s = it->second;
        if (s.empty == 0 || s.empty != s.count - 1 || HasEmptyScriptSig(tx.vin[s.first])) continue;
        data.roles[i] = i == s.first ? PQShareRole::LEADER : PQShareRole::MEMBER;
        any = true;
    }
    if (!any) return std::nullopt;

    CBLAKE2bWriter ss(SER_GETHASH, 0, SPENT_COINS_PERSONALIZATION);
    for (const CTxOut& coin : spent) ss << coin;
    data.hashSpentCoins = ss.GetHash();
    return data;
}

PQPrecheck PQSharedPrecheck(const CScript& scriptSig, const CScript& scriptPubKey, unsigned int flags, PQShareRole role, ScriptError* serror)
{
    const auto refuse = [&](ScriptError err) {
        if (serror) *serror = err;
        return PQPrecheck::REFUSE;
    };
    if (!(flags & SCRIPT_VERIFY_PQ)) return PQPrecheck::CONTINUE;
    // While a wallet signs, scriptSig is newer than the transaction the role was computed from: a member that has one
    // is checked as an ordinary input.
    if (scriptSig.empty()) {
        if (!IsPQCoin(scriptPubKey)) return PQPrecheck::CONTINUE;
        return role == PQShareRole::MEMBER ? PQPrecheck::ACCEPT : refuse(SCRIPT_ERR_PQ_SHARED);
    }
    if (role == PQShareRole::LEADER && !scriptSig.IsPushOnly()) return refuse(SCRIPT_ERR_SIG_PUSHONLY);
    return PQPrecheck::CONTINUE;
}

uint256 PQSharedDigest(const CTransaction& tx, const PrecomputedTransactionData& txdata, const CScript& groupScript, uint32_t consensusBranchId)
{
    if (!txdata.pqShared) throw std::logic_error("no shared signature group");

    const uint32_t leConsensusBranchId = htole32(consensusBranchId);
    unsigned char personalization[blake2b::PERSONALBYTES] = {};
    memcpy(personalization, "YcashPQShare", 12);
    memcpy(personalization + 12, &leConsensusBranchId, 4);

    CBLAKE2bWriter ss(SER_GETHASH, 0, personalization);
    ss << tx.GetHeader() << tx.nVersionGroupId;
    ss << txdata.hashPrevouts << txdata.pqShared->hashSpentCoins << txdata.hashSequence << txdata.hashOutputs;
    ss << (tx.vJoinSplit.empty() ? uint256() : txdata.hashJoinSplits);
    ss << (tx.GetSaplingSpendsCount() > 0 ? txdata.hashShieldedSpends : uint256());
    ss << (tx.GetSaplingOutputsCount() > 0 ? txdata.hashShieldedOutputs : uint256());
    ss << tx.nLockTime << tx.nExpiryHeight << tx.GetValueBalanceSapling();
    if (tx.nVersionGroupId == YUGEN_VERSION_GROUP_ID) {
        CBLAKE2bWriter hy(SER_GETHASH, 0, YUGEN_TX_PERSONALIZATION);
        hy.write((const char*)tx.yugen.transfer.data(), tx.yugen.transfer.size());
        ss << hy.GetHash();
    }
    ss << (uint32_t)SIGHASH_PQ_SHARED;
    ss << static_cast<const CScriptBase&>(groupScript);
    return ss.GetHash();
}
