// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "wallet/pqbonsai.h"

#include "crypto/pq/scheme.h"
#include "script/script.h"
#include "util/strencodings.h"
#include "util/system.h"

#include <algorithm>

uint64_t PQBonsaiSignatureLimit(pq::BonsaiMode mode)
{
    return mode == pq::BonsaiMode::CUSTODY ? PQ_BONSAI_LIMIT_CUSTODY : PQ_BONSAI_LIMIT_REGULAR;
}

std::string PQBonsaiModeName(pq::BonsaiMode mode)
{
    return mode == pq::BonsaiMode::CUSTODY ? "custody" : "regular";
}

CPQBonsaiCounters::CPQBonsaiCounters(Writer writerIn, uint64_t limitForTestsIn) :
    writer(std::move(writerIn)), limitForTests(limitForTestsIn) {}

uint64_t CPQBonsaiCounters::Limit(pq::BonsaiMode mode) const
{
    return limitForTests ? limitForTests : PQBonsaiSignatureLimit(mode);
}

void CPQBonsaiCounters::Load(const CPQKeyID& id, const CPQSigCountRecord& rec)
{
    LOCK(cs);
    auto it = counts.find(id);
    if (it == counts.end()) {
        counts[id] = rec;
        return;
    }
    it->second.used = std::max(it->second.used, rec.used);
    it->second.exact = it->second.exact && rec.exact;
}

bool CPQBonsaiCounters::Store(const CPQKeyID& id, const CPQSigCountRecord& rec)
{
    AssertLockHeld(cs);
    if (!writer || !writer(id, rec)) return false;
    counts[id] = rec;
    return true;
}

bool CPQBonsaiCounters::AddNewKey(const CPQKey& key)
{
    if (!key.IsValid() || key.Scheme() != pq::SCHEME_BONSAI) return false;
    LOCK(cs);
    if (counts.count(key.GetID())) return true;
    return Store(key.GetID(), CPQSigCountRecord());
}

bool CPQBonsaiCounters::Restore(const CPQKey& key, uint64_t chainSignatures)
{
    if (!key.IsValid() || key.Scheme() != pq::SCHEME_BONSAI) return false;
    LOCK(cs);
    CPQSigCountRecord rec;
    rec.used = chainSignatures + PQ_BONSAI_RESTORE_MARGIN;
    rec.exact = false;
    auto it = counts.find(key.GetID());
    if (it != counts.end()) {
        if (it->second.used >= rec.used) return true;   // never lower
    }
    return Store(key.GetID(), rec);
}

std::optional<CPQSigCountRecord> CPQBonsaiCounters::Get(const CPQKeyID& id) const
{
    LOCK(cs);
    auto it = counts.find(id);
    if (it == counts.end()) return std::nullopt;
    return it->second;
}

bool CPQBonsaiCounters::Reserve(const CPQKey& key, std::string& error)
{
    if (!key.IsValid() || key.Scheme() != pq::SCHEME_BONSAI) {
        error = "pqbonsai-signer-fault";
        return false;
    }
    const CPQKeyID id = key.GetID();
    const std::string name = HexStr(id.hash.begin(), id.hash.end());
    LOCK(cs);
    auto it = counts.find(id);
    if (it == counts.end()) {
        LogPrintf("Bonsai: key %s has no signature counter; it signs nothing\n", name);
        error = "pqbonsai-signer-fault";
        return false;
    }
    const uint64_t limit = Limit(key.Mode());
    if (it->second.used >= limit) {
        LogPrintf("Bonsai: key %s has made all %u of its signatures; it signs nothing more\n", name, limit);
        error = "pqbonsai-signature-limit";
        return false;
    }
    CPQSigCountRecord next = it->second;
    next.used++;
    if (!Store(id, next)) {
        LogPrintf("Bonsai: the signature counter of key %s could not be written; nothing signed\n", name);
        error = "pqbonsai-signer-fault";
        return false;
    }
    if (next.used == limit / 2) {
        LogPrintf("Bonsai: warning: key %s has made %u of its %u signatures. Move its coins to a new key.\n",
                  name, next.used, limit);
    }
    error.clear();
    return true;
}

std::optional<std::string> PQBonsaiNewKeyRefusal(const Consensus::Params& params, int nNextHeight,
                                                 bool (*built)(PQFeature))
{
    if (!IsPQFeatureUsable(params, PQFeature::BONSAI, nNextHeight, built)) return std::string("pqbonsai-not-active");
    return std::nullopt;
}

pq::BonsaiMode PQBonsaiNewKeyMode()
{
    return GetBoolArg("-pqbonsaicustody", DEFAULT_PQ_BONSAI_CUSTODY) ? pq::BonsaiMode::CUSTODY : pq::BonsaiMode::REGULAR;
}

bool DerivePQBonsaiKey(const unsigned char* hdSeed, size_t hdSeedLen, uint32_t index, pq::BonsaiMode mode, CPQKey& key)
{
    if (index == CPQKey::PQ_INDEX_NONE) return false;
    return key.SetBonsai(DerivePQSeed(hdSeed, hdSeedLen, pq::SCHEME_BONSAI, index), index, mode);
}

uint64_t CountPQBonsaiSignatures(const CTransaction& tx, const std::vector<unsigned char>& pk)
{
    if (pk.size() != pq::PubKeySize(pq::SCHEME_BONSAI)) return 0;
    // The tail of a Bonsai scriptSig: the 40-byte push of pk (0x28 <pk>), then OP_1.
    std::vector<unsigned char> tail(1, (unsigned char)pk.size());
    tail.insert(tail.end(), pk.begin(), pk.end());
    tail.push_back(OP_1);
    uint64_t n = 0;
    for (const CTxIn& in : tx.vin) {
        const CScript& s = in.scriptSig;
        if (s.size() > tail.size() && std::equal(tail.begin(), tail.end(), s.end() - tail.size())) n++;
    }
    return n;
}

UniValue PQBonsaiSignaturesJSON(const CPQSigCountRecord& rec, pq::BonsaiMode mode, uint64_t limit)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("used", (int64_t)rec.used);
    o.pushKV("limit", (int64_t)limit);
    o.pushKV("mode", PQBonsaiModeName(mode));
    o.pushKV("exact", rec.exact);
    return o;
}
