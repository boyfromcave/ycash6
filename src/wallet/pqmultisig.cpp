// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Falcon multisig in the wallet: co-signer keys, policies, and their lines in a wallet dump (wallet/pqmultisig.h).

#include "wallet/pqmultisig.h"

#include "chain.h"
#include "chainparams.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "main.h"
#include "pqmultisig_tx.h"
#include "support/cleanse.h"
#include "tinyformat.h"
#include "util/strencodings.h"
#include "util/time.h"
#include "wallet/wallet.h"

#include <algorithm>
#include <cstring>
#include <ctime>
#include <limits>
#include <set>

#include <boost/algorithm/string.hpp>

namespace {

const uint8_t FALCON = pq::SCHEME_FN_DSA_512;

/** The raw seed of the wallet, or nothing (no mnemonic seed, or locked). */
std::optional<RawHDSeed> WalletRawSeed(const CWallet& wallet)
{
    if (wallet.IsLocked()) return std::nullopt;
    const std::optional<MnemonicSeed> seed = wallet.GetMnemonicSeed();
    if (!seed.has_value()) return std::nullopt;
    return seed.value().RawSeed();
}

/** The co-signer key `index` of `raw`. */
bool MakeCosignerKey(const RawHDSeed& raw, uint32_t index, CPQKey& key)
{
    return key.Set(FALCON, DerivePQCosignerSeed(raw.data(), raw.size(), index), index);
}

/** Store co-signer key `key` (role 1, mode 0) unless it is held. */
bool StoreCosignerKey(CWallet& wallet, const CPQKey& key, int64_t nCreateTime)
{
    const CPQKeyID id = key.GetID();
    if (wallet.HavePQKey2(id)) return true;
    CPQKey2Meta meta;
    meta.role = PQKEY2_ROLE_COSIGNER;
    meta.mode = PQKEY2_MODE_REGULAR;
    meta.index = key.Index();
    meta.pk = key.PubKey();
    return wallet.AddPQKey2(id, meta, key.Seed(), nCreateTime);
}

/** The indexes of the co-signer keys of this wallet's own seed that the wallet holds. */
std::set<uint32_t> HeldCosignerIndexes(const CWallet& wallet)
{
    std::set<uint32_t> held;
    for (const CPQKeyID& id : wallet.GetPQKey2s(PQKEY2_ROLE_COSIGNER)) {
        CPQKey2Meta meta;
        if (wallet.GetPQKey2Meta(id, meta) && meta.index != CPQKey::PQ_INDEX_NONE) held.insert(meta.index);
    }
    return held;
}

bool SetCosignerIssued(CWallet& wallet, uint32_t next)
{
    return wallet.SetPQIssued(PQ_COSIGNER_ISSUED, next);
}

/** Raise `next` to index + 1 (never to PQ_INDEX_NONE). */
void NoteHandedOut(CWallet& wallet, uint32_t index)
{
    if (index >= CPQKey::PQ_INDEX_NONE - 1) return;
    if (index + 1 > PQCosignerIssued(wallet)) SetCosignerIssued(wallet, index + 1);
}

std::string EncodeLabel(const std::string& str)
{
    std::string out;
    for (unsigned char c : str) {
        if (c <= 32 || c >= 128 || c == '%') out += strprintf("%%%02x", c);
        else out += (char)c;
    }
    return out;
}

std::optional<std::string> DecodeLabel(const std::string& str)
{
    std::string out;
    for (size_t i = 0; i < str.size(); i++) {
        if (str[i] != '%') {
            out += str[i];
            continue;
        }
        if (i + 2 >= str.size() || !IsHex(str.substr(i + 1, 2))) return std::nullopt;
        out += (char)ParseHex(str.substr(i + 1, 2))[0];
        i += 2;
    }
    return out;
}

std::string EncodeTime(int64_t nTime) { return DateTimeStrFormat("%Y-%m-%dT%H:%M:%SZ", nTime); }

/** The dump time format; 0 for any other text. */
int64_t DecodeTime(const std::string& str)
{
    struct tm t;
    memset(&t, 0, sizeof(t));
    char z = 0;
    if (sscanf(str.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d%c", &t.tm_year, &t.tm_mon, &t.tm_mday, &t.tm_hour, &t.tm_min, &t.tm_sec, &z) != 7 || z != 'Z')
        return 0;
    t.tm_year -= 1900;
    t.tm_mon -= 1;
    const time_t v = timegm(&t);
    return v < 0 ? 0 : (int64_t)v;
}

/** Lower nTimeBegin to the time of the block at `height` (the start when it is past the tip: nothing to rescan). */
void LowerTimeBegin(int nHeight, int64_t& nTimeBegin)
{
    AssertLockHeld(cs_main);
    if (nHeight < 0) nHeight = 0;
    if (nHeight > chainActive.Height()) return;
    const int64_t t = chainActive[nHeight]->GetBlockTime();
    if (t < nTimeBegin) nTimeBegin = t;
}

} // namespace

CPQKey::Secret DerivePQCosignerSeed(const unsigned char* hdSeed, size_t hdSeedLen, uint32_t index)
{
    std::vector<unsigned char> info(PQ_COSIGNER_INFO, PQ_COSIGNER_INFO + strlen(PQ_COSIGNER_INFO));
    info.push_back(FALCON);
    info.push_back((unsigned char)(index >> 24));
    info.push_back((unsigned char)(index >> 16));
    info.push_back((unsigned char)(index >> 8));
    info.push_back((unsigned char)index);
    CPQKey::Secret out(48);
    HKDF_SHA256(nullptr, 0, hdSeed, hdSeedLen, info.data(), info.size(), out.data(), out.size());
    return out;
}

uint32_t PQCosignerIssued(const CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    auto it = wallet.mapPQIssued.find(PQ_COSIGNER_ISSUED);
    if (it != wallet.mapPQIssued.end()) return it->second;
    // No counter yet (a wallet whose co-signer keys came from elsewhere, e.g. a hand-made record): every key of this
    // seed that is in a saved policy counts as handed out.
    uint32_t next = 0;
    for (const auto& [hash, rec] : wallet.mapPQMultisig) {
        const std::optional<PQMultisigPolicy> p = ParsePQMultisigPolicy(rec.policy);
        if (!p) continue;
        for (const uint256& h : p->keyHashes) {
            CPQKey2Meta meta;
            if (wallet.GetPQKey2Meta(CPQKeyID(FALCON, h), meta) && meta.role == PQKEY2_ROLE_COSIGNER &&
                meta.index != CPQKey::PQ_INDEX_NONE && meta.index + 1 > next)
                next = meta.index + 1;
        }
    }
    return next;
}

void TopUpPQCosignerKeys(CWallet& wallet)
{
    LOCK(wallet.cs_wallet);
    if (!PQMultisigFormsBuilt()) return;
    const std::optional<RawHDSeed> raw = WalletRawSeed(wallet);
    if (!raw) return;
    const uint32_t next = PQCosignerIssued(wallet);
    const uint32_t end = next > CPQKey::PQ_INDEX_NONE - PQ_COSIGNER_LOOKAHEAD ? CPQKey::PQ_INDEX_NONE : next + PQ_COSIGNER_LOOKAHEAD;
    const std::set<uint32_t> held = HeldCosignerIndexes(wallet);
    for (uint32_t index = next; index < end; index++) {
        if (held.count(index)) continue;
        CPQKey key;
        if (!MakeCosignerKey(*raw, index, key) || !StoreCosignerKey(wallet, key, GetTime())) {
            LogPrintf("TopUpPQCosignerKeys: cannot derive co-signer key %u\n", index);
            return;
        }
        wallet.nKeyLookaheadGrowth++;   // ScanForWalletTransactions re-checks earlier blocks for the new key
    }
}

void NotePQCosignerKeyUsed(CWallet& wallet, const CPQKeyID& id)
{
    AssertLockHeld(wallet.cs_wallet);
    CPQKey2Meta meta;
    if (!wallet.GetPQKey2Meta(id, meta) || meta.role != PQKEY2_ROLE_COSIGNER || meta.index == CPQKey::PQ_INDEX_NONE) return;
    if (meta.index < PQCosignerIssued(wallet)) return;
    // Only a key of this wallet's own seed moves the counter (as MarkPQKeyUsed, quantum review F-1). A locked wallet
    // trusts the stored index: its co-signer keys come from its own derivation or an import made while unlocked.
    if (!wallet.IsLocked()) {
        const std::optional<RawHDSeed> raw = WalletRawSeed(wallet);
        CPQKey key;
        if (raw && (!MakeCosignerKey(*raw, meta.index, key) || key.GetID() != id) && !wallet.IsLocked()) return;
    }
    NoteHandedOut(wallet, meta.index);
    TopUpPQCosignerKeys(wallet);   // a locked wallet tops up at walletpassphrase
}

bool GetNewPQCosignerKey(CWallet& wallet, CPQKeyID& idOut, uint32_t& indexOut, std::string& error)
{
    AssertLockHeld(wallet.cs_wallet);
    if (wallet.IsLocked()) {
        error = "Error: Please enter the wallet passphrase with walletpassphrase first.";
        return false;
    }
    const std::optional<RawHDSeed> raw = WalletRawSeed(wallet);
    if (!raw) {
        error = "This wallet has no mnemonic seed to derive co-signer keys from";
        return false;
    }
    const uint32_t index = PQCosignerIssued(wallet);
    if (index >= CPQKey::PQ_INDEX_NONE - 1) {
        error = "This wallet has handed out every co-signer key";
        return false;
    }
    CPQKey key;
    if (!MakeCosignerKey(*raw, index, key) || !StoreCosignerKey(wallet, key, GetTime())) {
        error = "Cannot derive or store the co-signer key";
        return false;
    }
    if (!SetCosignerIssued(wallet, index + 1)) {
        error = "Cannot write the co-signer key counter";
        return false;
    }
    TopUpPQCosignerKeys(wallet);
    idOut = key.GetID();
    indexOut = index;
    return true;
}

std::vector<size_t> PQMultisigWalletSeats(const CWallet& wallet, const PQMultisigPolicy& policy)
{
    std::vector<size_t> seats;
    for (size_t j = 0; j < policy.keyHashes.size(); j++) {
        if (wallet.HavePQKey(CPQKeyID(FALCON, policy.keyHashes[j]))) seats.push_back(j);
    }
    return seats;
}

bool SearchPQCosignerSeats(CWallet& wallet, const PQMultisigPolicy& policy, uint32_t count, size_t& found)
{
    AssertLockHeld(wallet.cs_wallet);
    found = 0;
    const std::optional<RawHDSeed> raw = WalletRawSeed(wallet);
    if (!raw) return false;
    const std::set<uint256> wanted(policy.keyHashes.begin(), policy.keyHashes.end());
    const uint32_t next = PQCosignerIssued(wallet);
    const uint64_t end = std::min<uint64_t>((uint64_t)next + count, CPQKey::PQ_INDEX_NONE - 1);
    for (uint64_t index = 0; index < end; index++) {
        CPQKey key;
        if (!MakeCosignerKey(*raw, (uint32_t)index, key)) return false;
        if (!wanted.count(key.GetID().hash)) continue;
        if (!StoreCosignerKey(wallet, key, GetTime())) return false;
        NoteHandedOut(wallet, (uint32_t)index);
        found++;
    }
    TopUpPQCosignerKeys(wallet);
    return true;
}

bool SavePQMultisigPolicy(CWallet& wallet, const std::vector<unsigned char>& policy, const std::string& label, int nBirthHeight)
{
    AssertLockHeld(wallet.cs_wallet);
    if (!ParsePQMultisigPolicy(policy)) return false;
    const uint256 hash = PQMultisigPolicyHash(policy);
    CPQMultisigRecord rec;
    auto it = wallet.mapPQMultisig.find(hash);
    if (it != wallet.mapPQMultisig.end()) {
        rec = it->second;
        if (!label.empty()) rec.label = label;
        if (nBirthHeight < rec.nBirthHeight) rec.nBirthHeight = nBirthHeight;
    } else {
        rec.policy = policy;
        rec.label = label;
        rec.nBirthHeight = nBirthHeight;
    }
    if (!wallet.AddPQMultisigPolicy(rec)) return false;
    const CScript script = pqmultisig::PolicyScript(policy);
    wallet.MarkDirty();
    return wallet.HaveWatchOnly(script) || wallet.AddWatchOnly(script);
}

bool ExportPQMultisig(const CWallet& wallet, std::ostream& file)
{
    AssertLockHeld(wallet.cs_wallet);
    const std::string net = Params().NetworkIDString();
    file << "# Falcon multisig: co-signer keys (pqmultisigkey=2:<index>:<seed>) and policies (pqmultisig=<policy> <birth height>\n";
    file << "# label=<label>). A seed restores only its own keys; the policies are needed to spend (doc/pq-multisig.md)\n";
    file << strprintf("pqmultisignext=%u # co-signer keys handed out\n", PQCosignerIssued(wallet));
    const uint32_t next = PQCosignerIssued(wallet);
    std::set<CPQKeyID> ids = wallet.GetPQKey2s(PQKEY2_ROLE_COSIGNER);
    for (const CPQKeyID& id : ids) {
        CPQKey2Meta meta;
        CPQKey::Secret seed;
        if (!wallet.GetPQKey2Meta(id, meta) || !wallet.GetPQKey2Seed(id, seed)) continue;
        // The look-ahead keys (next and up) are derived again by the wallet that imports the dump; a line for one
        // would count it as handed out there.
        if (meta.index != CPQKey::PQ_INDEX_NONE && meta.index >= next) continue;
        const int64_t nTime = wallet.mapPQKeyCreateTime.count(id) ? wallet.mapPQKeyCreateTime.at(id) : 0;
        const std::string index = meta.index == CPQKey::PQ_INDEX_NONE ? "-" : strprintf("%u", meta.index);
        file << strprintf("pqmultisigkey=%d:%s:%s %s # addr=%s\n", (int)id.scheme, index, HexStr(seed.begin(), seed.end()),
                          EncodeTime(nTime), pqmultisig::KeyAddress(net, id.hash));
    }
    for (const auto& [hash, rec] : wallet.mapPQMultisig) {
        file << strprintf("pqmultisig=%s %d label=%s # addr=%s\n", HexStr(rec.policy.begin(), rec.policy.end()), rec.nBirthHeight,
                          EncodeLabel(rec.label), pqmultisig::PolicyAddress(net, hash));
    }
    file << "\n";
    return true;
}

std::optional<bool> ImportPQMultisig(CWallet& wallet, const std::string& lineIn, int64_t& nTimeBegin)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(wallet.cs_wallet);
    std::vector<std::string> vstr;
    boost::split(vstr, lineIn, boost::is_any_of(" "));
    if (vstr.empty()) return std::nullopt;
    const std::string& head = vstr[0];

    if (boost::algorithm::starts_with(head, "pqmultisignext=")) {
        int64_t next = 0;
        if (!ParseInt64(head.substr(15), &next) || next < 0 || next >= (int64_t)CPQKey::PQ_INDEX_NONE) return false;
        // A counter of another seed says nothing about this one: only the keys of this seed (their lines) move it.
        return true;
    }

    if (boost::algorithm::starts_with(head, "pqmultisigkey=")) {
        if (!PQMultisigFormsBuilt()) return false;
        std::vector<std::string> f;
        boost::split(f, head.substr(14), boost::is_any_of(":"));
        int64_t scheme = 0, index = CPQKey::PQ_INDEX_NONE;
        const bool fIndex = f.size() == 3 && f[1] != "-";
        const bool ok = f.size() == 3 && ParseInt64(f[0], &scheme) && scheme == FALCON &&
                        (!fIndex || (ParseInt64(f[1], &index) && index >= 0 && index < (int64_t)CPQKey::PQ_INDEX_NONE)) &&
                        IsHex(f[2]) && f[2].size() == 2 * pq::SeedSize(FALCON);
        if (!ok) {
            for (std::string& w : f) memory_cleanse(&w[0], w.size());
            return false;
        }
        std::vector<unsigned char> bytes = ParseHex(f[2]);
        const CPQKey::Secret seed(bytes.begin(), bytes.end());
        memory_cleanse(bytes.data(), bytes.size());
        for (std::string& w : f) memory_cleanse(&w[0], w.size());
        // A key of this wallet's own seed keeps its index; any other is stored without one, so it never moves `next`.
        uint32_t keep = CPQKey::PQ_INDEX_NONE;
        if (fIndex) {
            const std::optional<RawHDSeed> raw = WalletRawSeed(wallet);
            if (raw && DerivePQCosignerSeed(raw->data(), raw->size(), (uint32_t)index) == seed) keep = (uint32_t)index;
        }
        CPQKey key;
        if (!key.Set(FALCON, seed, keep)) return false;
        const int64_t nTime = vstr.size() > 1 ? DecodeTime(vstr[1]) : 0;
        if (!wallet.HavePQKey(key.GetID())) {
            if (!StoreCosignerKey(wallet, key, nTime)) return false;
            if (nTime < nTimeBegin) nTimeBegin = nTime;
        }
        if (keep != CPQKey::PQ_INDEX_NONE) {
            NoteHandedOut(wallet, keep);
            TopUpPQCosignerKeys(wallet);
        }
        return true;
    }

    if (boost::algorithm::starts_with(head, "pqmultisig=")) {
        if (!PQMultisigFormsBuilt()) return false;
        const std::string hex = head.substr(11);
        int64_t birth = 0;
        if (!IsHex(hex) || vstr.size() < 3 || !ParseInt64(vstr[1], &birth) || birth < 0 || birth > std::numeric_limits<int>::max() ||
            !boost::algorithm::starts_with(vstr[2], "label="))
            return false;
        const std::vector<unsigned char> policy = ParseHex(hex);
        const std::optional<std::string> label = DecodeLabel(vstr[2].substr(6));
        if (!label || !ParsePQMultisigPolicy(policy)) return false;
        if (!SavePQMultisigPolicy(wallet, policy, *label, (int)birth)) return false;
        LowerTimeBegin((int)birth, nTimeBegin);
        return true;
    }
    return std::nullopt;
}
