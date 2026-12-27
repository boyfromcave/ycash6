// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "wallet/pqbonsai.h"

#include "chainparams.h"
#include "crypto/pq/scheme.h"
#include "key_io.h"
#include "script/script.h"
#include "support/cleanse.h"
#include "util/strencodings.h"
#include "util/system.h"
#include "util/time.h"
#include "wallet/wallet.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <set>
#include <sstream>
#include <vector>

namespace {
std::atomic<bool> g_bonsai_wallet_built_for_tests{false};

std::string KeyName(const CPQKeyID& id) { return HexStr(id.hash.begin(), id.hash.end()); }

bool IsBonsaiMode(uint8_t mode) { return mode == PQKEY2_MODE_REGULAR || mode == PQKEY2_MODE_CUSTODY; }

/** An own Bonsai key of the wallet, with its meta. */
bool OwnBonsaiMeta(const CWallet& wallet, const CPQKeyID& id, CPQKey2Meta& meta)
{
    return id.scheme == pq::SCHEME_BONSAI && wallet.GetPQKey2Meta(id, meta) && meta.role == PQKEY2_ROLE_OWN &&
           IsBonsaiMode(meta.mode);
}

/** One past the highest index of the wallet's own Bonsai keys of its seed that are in use (have a counter). */
uint32_t BonsaiIssued(const CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    uint32_t next = 0;
    for (const CPQKeyID& id : wallet.GetPQKey2s(PQKEY2_ROLE_OWN)) {
        CPQKey2Meta meta;
        if (!OwnBonsaiMeta(wallet, id, meta) || meta.index == CPQKey::PQ_INDEX_NONE || !wallet.mapPQSigCount.count(id))
            continue;
        if (meta.index + 1 > next) next = meta.index + 1;
    }
    return next;
}

/** The own Bonsai key of the wallet at (index, mode), if it holds one. */
std::optional<CPQKeyID> HeldBonsaiKey(const CWallet& wallet, uint32_t index, uint8_t mode)
{
    for (const CPQKeyID& id : wallet.GetPQKey2s(PQKEY2_ROLE_OWN)) {
        CPQKey2Meta meta;
        if (OwnBonsaiMeta(wallet, id, meta) && meta.index == index && meta.mode == mode) return id;
    }
    return std::nullopt;
}

CPQKey2Meta MetaOf(const CPQKey& key)
{
    CPQKey2Meta meta;
    meta.role = PQKEY2_ROLE_OWN;
    meta.mode = (uint8_t)key.Mode();
    meta.index = key.Index();
    meta.pk = key.PubKey();
    return meta;
}

/** scheme || hash in hex, as the dump's pqseed lines write owner=. */
std::string OwnerHex(const CPQKeyID& id)
{
    std::vector<unsigned char> raw(1, id.scheme);
    raw.insert(raw.end(), id.hash.begin(), id.hash.end());
    return HexStr(raw.begin(), raw.end());
}

std::string AddressOf(const CPQKeyID& id)
{
    // Encoded where this build shows Bonsai addresses and the network has a Bonsai height; else "".
    return KeyIO(Params()).EncodeDestination(id);
}

// The dump's time, "%Y-%m-%dT%H:%M:%SZ" (rpcdump.cpp's form); nothing for anything else.
std::optional<int64_t> ParseDumpTime(const std::string& s)
{
    int y, mo, d, h, mi, se;
    char z = 0;
    if (s.size() != 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' ||
        sscanf(s.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d%c", &y, &mo, &d, &h, &mi, &se, &z) != 7 || z != 'Z')
        return std::nullopt;
    for (size_t i : {0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18})
        if (s[i] < '0' || s[i] > '9') return std::nullopt;
    if (y < 1970 || mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 60) return std::nullopt;
    // days from the civil date (Howard Hinnant's algorithm)
    const int yy = y - (mo <= 2);
    const int era = yy / 400;
    const int yoe = yy - era * 400;
    const int doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const int64_t days = (int64_t)era * 146097 + doe - 719468;
    return days * 86400 + h * 3600 + mi * 60 + se;
}

bool ParseU64(const std::string& s, uint64_t& out)
{
    if (s.empty() || s.size() > 20 || (s.size() > 1 && s[0] == '0')) return false;
    uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        const uint64_t digit = (uint64_t)(c - '0');
        if (v > (UINT64_MAX - digit) / 10) return false;
        v = v * 10 + digit;
    }
    out = v;
    return true;
}

void CleanseWords(std::vector<std::string>& words)
{
    for (std::string& w : words)
        if (!w.empty()) memory_cleanse(&w[0], w.size());
}
} // namespace

bool PQBonsaiWalletBuilt()
{
    return pq::BonsaiBuilt() || g_bonsai_wallet_built_for_tests.load();
}

void SetPQBonsaiWalletBuiltForTests(bool built)
{
    g_bonsai_wallet_built_for_tests.store(built);
}

uint64_t PQBonsaiSignatureLimit(pq::BonsaiMode mode)
{
    return mode == pq::BonsaiMode::CUSTODY ? PQ_BONSAI_LIMIT_CUSTODY : PQ_BONSAI_LIMIT_REGULAR;
}

std::string PQBonsaiModeName(pq::BonsaiMode mode)
{
    return mode == pq::BonsaiMode::CUSTODY ? "custody" : "regular";
}

std::optional<CPQSigCountRecord> PQBonsaiNextCount(const CPQKeyID& id, const CPQSigCountRecord& cur, uint64_t limit, std::string& error)
{
    if (cur.nUsed >= limit) {
        LogPrintf("Bonsai: key %s has made all %u of its signatures; it signs nothing more\n", KeyName(id), limit);
        error = "pqbonsai-signature-limit";
        return std::nullopt;
    }
    CPQSigCountRecord next = cur;
    next.nVersion = CPQSigCountRecord::CURRENT_VERSION;
    next.nUsed++;
    if (next.nUsed == limit / 2) {
        LogPrintf("Bonsai: warning: key %s has made %u of its %u signatures. Move its coins to a new key.\n",
                  KeyName(id), next.nUsed, limit);
    }
    error.clear();
    return next;
}

// ---- CPQBonsaiCounters: a store of its own ----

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
    it->second.nUsed = std::max(it->second.nUsed, rec.nUsed);
    it->second.fExact = it->second.fExact && rec.fExact;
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
    rec.nUsed = chainSignatures + PQ_BONSAI_RESTORE_MARGIN;
    rec.fExact = false;
    auto it = counts.find(key.GetID());
    if (it != counts.end() && it->second.nUsed >= rec.nUsed) return true;   // never lower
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
    LOCK(cs);
    auto it = counts.find(id);
    if (it == counts.end()) {
        LogPrintf("Bonsai: key %s has no signature counter; it signs nothing\n", KeyName(id));
        error = "pqbonsai-signer-fault";
        return false;
    }
    const std::optional<CPQSigCountRecord> next = PQBonsaiNextCount(id, it->second, Limit(key.Mode()), error);
    if (!next) return false;
    if (!Store(id, *next)) {
        LogPrintf("Bonsai: the signature counter of key %s could not be written; nothing signed\n", KeyName(id));
        error = "pqbonsai-signer-fault";
        return false;
    }
    return true;
}

// ---- CPQWalletBonsaiCounter: the wallet's records ----

CPQWalletBonsaiCounter::CPQWalletBonsaiCounter(CWallet* walletIn, uint64_t limitForTestsIn) :
    wallet(walletIn), limitForTests(limitForTestsIn) {}

uint64_t CPQWalletBonsaiCounter::Limit(pq::BonsaiMode mode) const
{
    return limitForTests ? limitForTests : PQBonsaiSignatureLimit(mode);
}

bool CPQWalletBonsaiCounter::Reserve(const CPQKey& key, std::string& error)
{
    CWallet* w = wallet ? wallet : pwalletMain;
    if (!w || !key.IsValid() || key.Scheme() != pq::SCHEME_BONSAI) {
        error = "pqbonsai-signer-fault";
        return false;
    }
    const CPQKeyID id = key.GetID();
    LOCK(w->cs_wallet);
    CPQKey2Meta meta;
    if (!OwnBonsaiMeta(*w, id, meta) || meta.pk != key.PubKey() || meta.mode != (uint8_t)key.Mode()) {
        LogPrintf("Bonsai: key %s is not a Bonsai key of this wallet; it signs nothing\n", KeyName(id));
        error = "pqbonsai-signer-fault";
        return false;
    }
    auto it = w->mapPQSigCount.find(id);
    if (it == w->mapPQSigCount.end()) {
        LogPrintf("Bonsai: key %s has no signature counter; it signs nothing\n", KeyName(id));
        error = "pqbonsai-signer-fault";
        return false;
    }
    CPQSigCountRecord cur = it->second;
    // Another copy of the seed may have signed: the chain then shows more than this wallet counted.
    const uint64_t onChain = CountPQBonsaiSignaturesInWallet(*w, key.PubKey());
    if (onChain > cur.nUsed) {
        LogPrintf("Bonsai: key %s has %u signatures on the chain, %u counted here: another copy of its seed signs\n",
                  KeyName(id), onChain, cur.nUsed);
        cur.nUsed = onChain + PQ_BONSAI_RESTORE_MARGIN;
        cur.fExact = false;
    }
    const std::optional<CPQSigCountRecord> next = PQBonsaiNextCount(id, cur, Limit(key.Mode()), error);
    if (!next) {
        if (cur.nUsed != it->second.nUsed) w->SetPQSigCount(id, cur);   // keep what was learned
        return false;
    }
    if (!w->SetPQSigCount(id, *next)) {
        LogPrintf("Bonsai: the signature counter of key %s could not be written; nothing signed\n", KeyName(id));
        error = "pqbonsai-signer-fault";
        return false;
    }
    return true;
}

void EnsurePQBonsaiCounter()
{
    if (!GetPQSignatureCounter()) SetPQSignatureCounter(std::make_shared<CPQWalletBonsaiCounter>());
}

// ---- Gating, derivation, counting ----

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

uint64_t CountPQBonsaiSignaturesInWallet(const CWallet& wallet, const std::vector<unsigned char>& pk)
{
    AssertLockHeld(wallet.cs_wallet);
    uint64_t n = 0;
    for (const auto& e : wallet.mapWallet) n += CountPQBonsaiSignatures(e.second, pk);
    return n;
}

UniValue PQBonsaiSignaturesJSON(const CPQSigCountRecord& rec, pq::BonsaiMode mode, uint64_t limit)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("used", (int64_t)rec.nUsed);
    o.pushKV("limit", (int64_t)limit);
    o.pushKV("mode", PQBonsaiModeName(mode));
    o.pushKV("exact", rec.fExact);
    return o;
}

std::optional<UniValue> PQBonsaiSignaturesOf(const CWallet& wallet, const CPQKeyID& id)
{
    if (!PQBonsaiWalletBuilt()) return std::nullopt;
    LOCK(wallet.cs_wallet);
    CPQKey2Meta meta;
    if (!OwnBonsaiMeta(wallet, id, meta)) return std::nullopt;
    auto it = wallet.mapPQSigCount.find(id);
    if (it == wallet.mapPQSigCount.end()) return std::nullopt;
    const pq::BonsaiMode mode = (pq::BonsaiMode)meta.mode;
    return PQBonsaiSignaturesJSON(it->second, mode, PQBonsaiSignatureLimit(mode));
}

bool RestorePQBonsaiCount(CWallet& wallet, const CPQKeyID& id, uint64_t given, uint64_t chainSignatures)
{
    AssertLockHeld(wallet.cs_wallet);
    CPQKey2Meta meta;
    if (!OwnBonsaiMeta(wallet, id, meta)) return false;
    uint64_t base = std::max(given, chainSignatures);
    auto it = wallet.mapPQSigCount.find(id);
    if (it != wallet.mapPQSigCount.end()) base = std::max(base, it->second.nUsed);
    CPQSigCountRecord rec;
    rec.nUsed = base > UINT64_MAX - PQ_BONSAI_RESTORE_MARGIN ? UINT64_MAX : base + PQ_BONSAI_RESTORE_MARGIN;
    rec.fExact = false;
    if (it != wallet.mapPQSigCount.end() && it->second.nUsed >= rec.nUsed) return true;   // never lower
    return wallet.SetPQSigCount(id, rec);
}

std::string PQBonsaiDumpLine(const CPQKey& key, int64_t nCreateTime, const CPQSigCountRecord& rec, const std::string& address)
{
    std::string line = "pqbonsai=" + EncodePQBonsaiKeyText(key) + " " +
                       DateTimeStrFormat("%Y-%m-%dT%H:%M:%SZ", nCreateTime) +
                       strprintf(" pqsigcount=%u:%d # owner=%s", rec.nUsed, rec.fExact ? 1 : 0, OwnerHex(key.GetID()));
    if (!address.empty()) line += " addr=" + address;
    return line;
}

// ---- The wallet's calls ----

bool SetPQBonsaiKey(CPQKey& key, uint8_t mode, const CPQKey::Secret& seed, uint32_t index)
{
    if (!PQBonsaiWalletBuilt() || !IsBonsaiMode(mode)) return false;
    CPQKey made;
    if (!made.SetBonsai(seed, index, (pq::BonsaiMode)mode)) return false;
    // This key may now sign: the process needs a counter (the node wallet's, where none is set).
    EnsurePQBonsaiCounter();
    key = made;
    return true;
}

bool GetNewPQBonsaiKey(CWallet& wallet, uint8_t mode, CPQKeyID& idOut, std::string& error)
{
    if (!PQBonsaiWalletBuilt()) {
        error = "pqbonsai-not-active";
        return false;
    }
    if (!IsBonsaiMode(mode)) {
        error = "unknown Bonsai mode";
        return false;
    }
    LOCK(wallet.cs_wallet);
    if (wallet.IsLocked()) {
        error = "Error: Please enter the wallet passphrase with walletpassphrase first.";
        return false;
    }
    const std::optional<MnemonicSeed> seed = wallet.GetMnemonicSeed();
    if (!seed.has_value()) {
        error = "the wallet has no seed to derive a Bonsai key from";
        return false;
    }
    EnsurePQBonsaiCounter();
    // One index chain for both modes: an index in use in one mode is never handed out in the other.
    const uint32_t index = BonsaiIssued(wallet);
    if (index >= CPQKey::PQ_INDEX_NONE) {
        error = "no Bonsai key index left";
        return false;
    }
    CPQKeyID id;
    if (const std::optional<CPQKeyID> held = HeldBonsaiKey(wallet, index, mode)) {
        id = *held;   // a key of the look-ahead
    } else {
        const RawHDSeed raw = seed.value().RawSeed();
        CPQKey key;
        if (!DerivePQBonsaiKey(raw.data(), raw.size(), index, (pq::BonsaiMode)mode, key)) {
            error = "cannot derive a Bonsai key";
            return false;
        }
        id = key.GetID();
        if (!wallet.AddPQKey2(id, MetaOf(key), key.Seed(), GetTime())) {
            error = "cannot store the Bonsai key";
            return false;
        }
    }
    if (!wallet.mapPQSigCount.count(id)) {
        CPQSigCountRecord zero;   // a key this wallet hands out now: 0, exact
        if (!wallet.SetPQSigCount(id, zero)) {
            error = "cannot write the Bonsai key's signature counter";
            return false;
        }
    }
    TopUpPQBonsaiKeys(wallet);
    idOut = id;
    error.clear();
    return true;
}

void TopUpPQBonsaiKeys(CWallet& wallet)
{
    if (!PQBonsaiWalletBuilt()) return;
    AssertLockHeld(wallet.cs_wallet);
    EnsurePQBonsaiCounter();
    if (wallet.IsLocked()) return;
    const std::optional<MnemonicSeed> seed = wallet.GetMnemonicSeed();
    if (seed.has_value()) {
        const RawHDSeed raw = seed.value().RawSeed();
        const uint8_t mode = (uint8_t)PQBonsaiNewKeyMode();
        const uint32_t issued = BonsaiIssued(wallet);
        const uint32_t end = issued > CPQKey::PQ_INDEX_NONE - PQ_BONSAI_LOOKAHEAD ? CPQKey::PQ_INDEX_NONE : issued + PQ_BONSAI_LOOKAHEAD;
        for (uint32_t index = issued; index < end; index++) {
            if (HeldBonsaiKey(wallet, index, mode)) continue;
            CPQKey key;
            if (!DerivePQBonsaiKey(raw.data(), raw.size(), index, (pq::BonsaiMode)mode, key) ||
                !wallet.AddPQKey2(key.GetID(), MetaOf(key), key.Seed(), GetTime())) {
                LogPrintf("TopUpPQBonsaiKeys: cannot derive Bonsai key %u\n", index);
                break;
            }
            wallet.nKeyLookaheadGrowth++;   // the scan re-checks earlier blocks for the new key
        }
    }
    // The chain's signatures of every own key: a restored key gets its count, a count below the chain is raised.
    for (const CPQKeyID& id : wallet.GetPQKey2s(PQKEY2_ROLE_OWN)) {
        CPQKey2Meta meta;
        if (!OwnBonsaiMeta(wallet, id, meta)) continue;
        const uint64_t onChain = CountPQBonsaiSignaturesInWallet(wallet, meta.pk);
        auto it = wallet.mapPQSigCount.find(id);
        if (onChain == 0 || (it != wallet.mapPQSigCount.end() && it->second.nUsed >= onChain && it->second.fExact)) continue;
        if (it != wallet.mapPQSigCount.end() && !it->second.fExact) {
            // A count that is not exact is the chain's plus the margin, also when the key was counted before its
            // signatures were scanned.
            const uint64_t want = onChain > UINT64_MAX - PQ_BONSAI_RESTORE_MARGIN ? UINT64_MAX : onChain + PQ_BONSAI_RESTORE_MARGIN;
            if (it->second.nUsed >= want) continue;
            CPQSigCountRecord rec;
            rec.nUsed = want;
            rec.fExact = false;
            if (!wallet.SetPQSigCount(id, rec))
                LogPrintf("TopUpPQBonsaiKeys: cannot write the signature counter of Bonsai key %s\n", KeyName(id));
            continue;
        }
        if (!RestorePQBonsaiCount(wallet, id, 0, onChain))
            LogPrintf("TopUpPQBonsaiKeys: cannot write the signature counter of Bonsai key %s\n", KeyName(id));
    }
}

void NotePQBonsaiKeyUsed(CWallet& wallet, const CPQKeyID& id)
{
    if (!PQBonsaiWalletBuilt()) return;
    AssertLockHeld(wallet.cs_wallet);
    CPQKey2Meta meta;
    if (!OwnBonsaiMeta(wallet, id, meta)) return;
    if (!wallet.mapPQSigCount.count(id)) {
        // A key of the look-ahead is paid: its seed was handed out by another copy of this wallet, which may have
        // signed with it. In use from now on, never with an exact count.
        if (!RestorePQBonsaiCount(wallet, id, 0, CountPQBonsaiSignaturesInWallet(wallet, meta.pk))) {
            LogPrintf("NotePQBonsaiKeyUsed: cannot write the signature counter of Bonsai key %s\n", KeyName(id));
            return;
        }
    }
    TopUpPQBonsaiKeys(wallet);
}

bool ExportPQBonsai(const CWallet& wallet, std::ostream& file)
{
    if (!PQBonsaiWalletBuilt()) return false;
    LOCK(wallet.cs_wallet);
    file << "# Bonsai keys (pqbonsai=3:<mode>:<index>:<seed> <time> pqsigcount=<used>:<exact>); a restored count is\n"
            "#   raised by 1,024 and marked not exact. Two copies of one seed count separately: use one at a time.\n";
    // Keys in use (with a counter) and keys of the look-ahead that the wallet cannot rebuild from its seed (imported).
    for (const CPQKeyID& id : wallet.GetPQKey2s(PQKEY2_ROLE_OWN)) {
        CPQKey2Meta meta;
        if (!OwnBonsaiMeta(wallet, id, meta)) continue;
        auto count = wallet.mapPQSigCount.find(id);
        if (count == wallet.mapPQSigCount.end() && meta.index != CPQKey::PQ_INDEX_NONE) continue;   // look-ahead
        CPQKey::Secret seed;
        CPQKey key;
        if (!wallet.GetPQKey2Seed(id, seed) || !key.SetBonsai(seed, meta.index, (pq::BonsaiMode)meta.mode) || key.GetID() != id) {
            file << "# WARNING: Bonsai key " << KeyName(id) << " could not be read and is not in this dump\n";
            continue;
        }
        const int64_t nTime = wallet.mapPQKeyCreateTime.count(id) ? wallet.mapPQKeyCreateTime.at(id) : 0;
        std::string line = PQBonsaiDumpLine(key, nTime, count != wallet.mapPQSigCount.end() ? count->second : CPQSigCountRecord(),
                                            AddressOf(id));
        file << line << "\n";
        memory_cleanse(&line[0], line.size());
    }
    file << "\n";
    return true;
}

std::optional<bool> ImportPQBonsai(CWallet& wallet, const std::string& lineIn, int64_t& nTimeBegin, CPQKeyID* idOut)
{
    if (!PQBonsaiWalletBuilt()) return std::nullopt;
    // The words before the comment, and the comment.
    const size_t hash = lineIn.find('#');
    std::vector<std::string> words;
    {
        std::istringstream ss(hash == std::string::npos ? lineIn : lineIn.substr(0, hash));
        std::string w;
        while (ss >> w) words.push_back(w);
        if (!w.empty()) memory_cleanse(&w[0], w.size());
    }
    const std::string comment = hash == std::string::npos ? std::string() : lineIn.substr(hash + 1);
    if (words.empty()) return std::nullopt;
    size_t skip = 0;
    if (words[0].compare(0, 9, "pqbonsai=") == 0) {
        skip = 9;
    } else if (words[0].compare(0, 2, "3:") != 0) {
        CleanseWords(words);
        return std::nullopt;   // not a Bonsai line
    }
    // The optional words after the key: a time, and a count.
    int64_t nTime = 0;
    std::optional<uint64_t> given;
    bool fWordsOk = true;
    for (size_t i = 1; i < words.size() && fWordsOk; i++) {
        const std::string& w = words[i];
        if (w.compare(0, 11, "pqsigcount=") == 0 && !given) {
            const std::string v = w.substr(11);
            const size_t colon = v.find(':');
            uint64_t used;
            if (colon != std::string::npos && ParseU64(v.substr(0, colon), used) &&
                (v.substr(colon + 1) == "0" || v.substr(colon + 1) == "1")) {
                given = used;
            } else {
                fWordsOk = false;
            }
        } else if (i == 1) {
            const std::optional<int64_t> t = ParseDumpTime(w);
            fWordsOk = t.has_value();
            nTime = t.value_or(0);
        } else {
            fWordsOk = false;
        }
    }
    CPQKey key;
    std::string error;
    std::string text = words[0].substr(skip);
    const bool decoded = fWordsOk && DecodePQBonsaiKeyText(text, key, error);
    memory_cleanse(&text[0], text.size());
    CleanseWords(words);
    if (!fWordsOk) {
        LogPrintf("ImportPQBonsai: a Bonsai line is \"pqbonsai=3:<mode>:<index>:<seed> [<time>] [pqsigcount=<used>:<0|1>] [# ...]\"\n");
        return false;
    }
    if (!decoded) {
        LogPrintf("ImportPQBonsai: %s\n", error);
        return false;
    }
    // A comment's owner= and addr= must name this key (review B-3).
    {
        std::istringstream ss(comment);
        std::string w;
        while (ss >> w) {
            if (w.compare(0, 6, "owner=") == 0 && w.substr(6) != OwnerHex(key.GetID())) {
                LogPrintf("ImportPQBonsai: owner= does not name the key of the line\n");
                return false;
            }
            if (w.compare(0, 5, "addr=") == 0) {
                const std::string addr = AddressOf(key.GetID());
                if (!addr.empty() && w.substr(5) != addr) {
                    LogPrintf("ImportPQBonsai: addr= does not name the key of the line\n");
                    return false;
                }
            }
        }
    }

    AssertLockHeld(wallet.cs_wallet);
    if (wallet.IsLocked()) {
        LogPrintf("ImportPQBonsai: the wallet is locked\n");
        return false;
    }
    EnsurePQBonsaiCounter();
    // Keep the index only where this wallet's own seed makes this key at it (quantum review F-1).
    uint32_t index = CPQKey::PQ_INDEX_NONE;
    if (key.Index() != CPQKey::PQ_INDEX_NONE) {
        const std::optional<MnemonicSeed> seed = wallet.GetMnemonicSeed();
        if (seed.has_value()) {
            const RawHDSeed raw = seed.value().RawSeed();
            const CPQKey::Secret own = DerivePQSeed(raw.data(), raw.size(), pq::SCHEME_BONSAI, key.Index());
            if (own == key.Seed()) index = key.Index();
        }
    }
    CPQKey stored;
    if (!stored.SetBonsai(key.Seed(), index, key.Mode())) return false;
    const CPQKeyID id = stored.GetID();
    CPQKey2Meta held;
    const bool present = wallet.GetPQKey2Meta(id, held);
    if (present && (held.role != PQKEY2_ROLE_OWN || held.mode != (uint8_t)stored.Mode())) return false;
    if (!present) {
        if (!wallet.AddPQKey2(id, MetaOf(stored), stored.Seed(), nTime)) {
            LogPrintf("ImportPQBonsai: cannot store the key\n");
            return false;
        }
        if (index == CPQKey::PQ_INDEX_NONE) wallet.SetHasExternalImports();
    }
    // Its count: what the line says or the wallet had, and the chain, plus the margin; never exact, never lower. A key
    // the wallet already counts, at or above the line and the chain, keeps its count (its own dump read back).
    const uint64_t onChain = CountPQBonsaiSignaturesInWallet(wallet, stored.PubKey());
    auto have = wallet.mapPQSigCount.find(id);
    const bool covered = have != wallet.mapPQSigCount.end() && have->second.nUsed >= given.value_or(0) && have->second.nUsed >= onChain;
    if (!covered && !RestorePQBonsaiCount(wallet, id, given.value_or(0), onChain)) {
        LogPrintf("ImportPQBonsai: cannot write the signature counter\n");
        return false;
    }
    if (nTime && nTime < nTimeBegin) nTimeBegin = nTime;
    if (!present && index != CPQKey::PQ_INDEX_NONE) TopUpPQBonsaiKeys(wallet);
    if (idOut) *idOut = id;
    return true;
}
