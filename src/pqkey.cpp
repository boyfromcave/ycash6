// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "pqkey.h"

#include "crypto/hmac_sha256.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "support/cleanse.h"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <mutex>

namespace {
std::mutex g_pq_counter_mutex;
std::shared_ptr<CPQSignatureCounter> g_pq_counter;
PQBonsaiSigner g_pq_bonsai_signer = nullptr;   // nullptr: pq::BonsaiSign

bool BonsaiPublicKey(const CPQKey::Secret& seedIn, pq::BonsaiMode modeIn, std::vector<unsigned char>& pkOut)
{
    if (seedIn.size() != pq::BONSAI_SEED_SIZE) return false;
    if (modeIn != pq::BonsaiMode::REGULAR && modeIn != pq::BonsaiMode::CUSTODY) return false;
    std::vector<unsigned char> s(seedIn.begin(), seedIn.end());
    const bool ok = pq::BonsaiKeyGen(s, modeIn, pkOut);
    memory_cleanse(s.data(), s.size());
    return ok && pkOut.size() == pq::PubKeySize(pq::SCHEME_BONSAI);
}
} // namespace

void SetPQSignatureCounter(std::shared_ptr<CPQSignatureCounter> counter)
{
    std::lock_guard<std::mutex> lock(g_pq_counter_mutex);
    g_pq_counter = std::move(counter);
}

std::shared_ptr<CPQSignatureCounter> GetPQSignatureCounter()
{
    std::lock_guard<std::mutex> lock(g_pq_counter_mutex);
    return g_pq_counter;
}

void SetPQBonsaiSignerForTests(PQBonsaiSigner signer)
{
    std::lock_guard<std::mutex> lock(g_pq_counter_mutex);
    g_pq_bonsai_signer = signer;
}

bool CPQKey::SetBonsai(const Secret& seedIn, uint32_t indexIn, pq::BonsaiMode modeIn)
{
    std::vector<unsigned char> pkOut;
    if (!BonsaiPublicKey(seedIn, modeIn, pkOut)) return false;
    scheme = pq::SCHEME_BONSAI;
    index = indexIn;
    mode = modeIn;
    seed = seedIn;
    sk.clear();   // the seed is the secret; Secret cleanses what it frees
    pk.swap(pkOut);
    id = CPQKeyID(scheme, pq::KeyHash(scheme, pk));
    return true;
}

bool CPQKey::Set(uint8_t schemeIn, const Secret& seedIn, uint32_t indexIn)
{
    if (!pq::IsKnownScheme(schemeIn) || seedIn.size() != pq::SeedSize(schemeIn)) return false;
    // pq::KeyGen takes plain vectors: copy in and out, and cleanse the copies.
    std::vector<unsigned char> s(seedIn.begin(), seedIn.end()), pkOut, skOut;
    const bool ok = pq::KeyGen(schemeIn, s, pkOut, skOut);
    memory_cleanse(s.data(), s.size());
    if (!ok) {
        if (!skOut.empty()) memory_cleanse(skOut.data(), skOut.size());
        return false;
    }
    scheme = schemeIn;
    index = indexIn;
    mode = pq::BonsaiMode::REGULAR;
    seed = seedIn;
    sk.assign(skOut.begin(), skOut.end());
    memory_cleanse(skOut.data(), skOut.size());
    pk.swap(pkOut);
    id = CPQKeyID(scheme, pq::KeyHash(scheme, pk));
    return true;
}

bool CPQKey::Sign(const uint256& hash, std::vector<unsigned char>& sigOut, std::string& error) const
{
    error.clear();
    if (!IsValid()) return false;
    if (scheme == pq::SCHEME_BONSAI) {
        std::shared_ptr<CPQSignatureCounter> counter;
        PQBonsaiSigner signer;
        {
            std::lock_guard<std::mutex> lock(g_pq_counter_mutex);
            counter = g_pq_counter;
            signer = g_pq_bonsai_signer ? g_pq_bonsai_signer : pq::BonsaiSign;
        }
        // First the count, on disk; then the signature. A signature that fails later has still used its count.
        if (!counter) {
            error = "pqbonsai-signer-fault";
            return false;
        }
        if (!counter->Reserve(*this, error)) {
            if (error.empty()) error = "pqbonsai-signer-fault";
            return false;
        }
        std::vector<unsigned char> s(seed.begin(), seed.end()), out;
        const bool ok = signer(s, mode, hash, out, error);
        memory_cleanse(s.data(), s.size());
        if (!ok || out.size() != pq::SigSize(pq::SCHEME_BONSAI)) {
            if (!out.empty()) memory_cleanse(out.data(), out.size());
            if (error.empty()) error = "pqbonsai-signer-fault";
            return false;
        }
        sigOut.swap(out);
        return true;
    }
    std::vector<unsigned char> s(sk.begin(), sk.end());
    const bool ok = pq::Sign(scheme, s, hash, sigOut);
    memory_cleanse(s.data(), s.size());
    return ok;
}

bool CPQKey::Sign(const uint256& hash, std::vector<unsigned char>& sigOut) const
{
    std::string error;
    return Sign(hash, sigOut, error);
}

bool PQKeyMaySignShared(uint8_t scheme)
{
    return scheme == pq::SCHEME_SLH_DSA_SHA2_128S || scheme == pq::SCHEME_FN_DSA_512;
}

bool CPQKey::SignShared(const uint256& sharedDigest, std::vector<unsigned char>& sigOut, std::string& error) const
{
    error.clear();
    if (!IsValid()) return false;
    if (!PQKeyMaySignShared(scheme)) {
        error = scheme == pq::SCHEME_BONSAI ? "pqbonsai-no-shared-signature" : "no shared signature for this scheme";
        return false;
    }
    return Sign(sharedDigest, sigOut, error);
}

namespace {
const char HEX_DIGITS[] = "0123456789abcdef";

int HexValue(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// A decimal number without sign or leading zero (except "0"), at most max.
bool ParseDecimal(const std::string& s, uint64_t max, uint64_t& out)
{
    if (s.empty() || s.size() > 10 || (s.size() > 1 && s[0] == '0')) return false;
    uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + (uint64_t)(c - '0');
    }
    if (v > max) return false;
    out = v;
    return true;
}
} // namespace

std::string EncodePQBonsaiKeyText(const CPQKey& key)
{
    if (!key.IsValid() || key.Scheme() != pq::SCHEME_BONSAI) return "";
    std::string out = "3:";
    out += key.Mode() == pq::BonsaiMode::CUSTODY ? "1" : "0";
    out += ":";
    out += key.Index() == CPQKey::PQ_INDEX_NONE ? std::string("-1") : std::to_string(key.Index());
    out += ":";
    for (unsigned char c : key.Seed()) {
        out += HEX_DIGITS[c >> 4];
        out += HEX_DIGITS[c & 15];
    }
    return out;
}

bool DecodePQBonsaiKeyText(const std::string& text, CPQKey& key, std::string& error)
{
    // "3:<mode>:<index>:<hex>": three colons, in this order.
    const size_t a = text.find(':');
    const size_t b = a == std::string::npos ? a : text.find(':', a + 1);
    const size_t c = b == std::string::npos ? b : text.find(':', b + 1);
    if (c == std::string::npos || text.find(':', c + 1) != std::string::npos) {
        error = "a Bonsai key must be \"3:<mode>:<index>:<seed hex>\"";
        return false;
    }
    if (text.compare(0, a, "3") != 0) {
        error = "not a Bonsai key: the scheme must be 3";
        return false;
    }
    const std::string modeText = text.substr(a + 1, b - a - 1), indexText = text.substr(b + 1, c - b - 1);
    pq::BonsaiMode mode;
    if (modeText == "0") {
        mode = pq::BonsaiMode::REGULAR;
    } else if (modeText == "1") {
        mode = pq::BonsaiMode::CUSTODY;
    } else {
        error = "the Bonsai mode must be 0 (regular) or 1 (custody)";
        return false;
    }
    uint64_t index = CPQKey::PQ_INDEX_NONE;
    if (indexText != "-1" && !ParseDecimal(indexText, CPQKey::PQ_INDEX_NONE - 1, index)) {
        error = "the Bonsai key index must be -1 or a number from 0 to 4294967294";
        return false;
    }
    const size_t hexStart = c + 1;
    if (text.size() - hexStart != 2 * pq::BONSAI_SEED_SIZE) {
        error = "the Bonsai seed must be 60 bytes of hex";
        return false;
    }
    CPQKey::Secret seed(pq::BONSAI_SEED_SIZE);
    for (size_t i = 0; i < seed.size(); i++) {
        const int hi = HexValue(text[hexStart + 2 * i]), lo = HexValue(text[hexStart + 2 * i + 1]);
        if (hi < 0 || lo < 0) {
            memory_cleanse(seed.data(), seed.size());
            error = "the Bonsai seed must be 60 bytes of hex";
            return false;
        }
        seed[i] = (unsigned char)(hi << 4 | lo);
    }
    CPQKey made;
    if (!made.SetBonsai(seed, (uint32_t)index, mode)) {
        error = "this node cannot make Bonsai keys";
        return false;
    }
    key = made;
    error.clear();
    return true;
}

void HKDF_SHA256(const unsigned char* salt, size_t saltLen, const unsigned char* ikm, size_t ikmLen,
                 const unsigned char* info, size_t infoLen, unsigned char* out, size_t outLen)
{
    assert(outLen <= 255 * CHMAC_SHA256::OUTPUT_SIZE);
    static const unsigned char zeros[CHMAC_SHA256::OUTPUT_SIZE] = {0};
    if (saltLen == 0) {
        salt = zeros;
        saltLen = sizeof(zeros);
    }
    unsigned char prk[CHMAC_SHA256::OUTPUT_SIZE];
    CHMAC_SHA256(salt, saltLen).Write(ikm, ikmLen).Finalize(prk);
    unsigned char t[CHMAC_SHA256::OUTPUT_SIZE];
    size_t tLen = 0, done = 0;
    for (unsigned char counter = 1; done < outLen; counter++) {
        CHMAC_SHA256 h(prk, sizeof(prk));
        h.Write(t, tLen).Write(info, infoLen).Write(&counter, 1).Finalize(t);
        tLen = sizeof(t);
        const size_t n = std::min(outLen - done, sizeof(t));
        memcpy(out + done, t, n);
        done += n;
    }
    memory_cleanse(prk, sizeof(prk));
    memory_cleanse(t, sizeof(t));
}

CPQKey::Secret DerivePQSeed(const unsigned char* hdSeed, size_t hdSeedLen, uint8_t scheme, uint32_t index)
{
    std::vector<unsigned char> info(PQ_SEED_INFO, PQ_SEED_INFO + strlen(PQ_SEED_INFO));
    info.push_back(scheme);
    info.push_back((unsigned char)(index >> 24));
    info.push_back((unsigned char)(index >> 16));
    info.push_back((unsigned char)(index >> 8));
    info.push_back((unsigned char)index);
    CPQKey::Secret out(scheme == pq::SCHEME_BONSAI ? pq::BONSAI_SEED_SIZE : 48);
    HKDF_SHA256(nullptr, 0, hdSeed, hdSeedLen, info.data(), info.size(), out.data(), out.size());
    return out;
}
