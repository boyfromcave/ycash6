// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "wallet/yugentags.h"

#include "crypto/common.h"
#include "support/cleanse.h"

extern "C" {
#include "crypto/pq/falcon/fips202.h"
}

namespace yugenwallet {

namespace {
// Specification §3.2: domain numbers and, for `expand`, the key it makes.
const uint8_t D_MASTER = 0x01, D_ACCT = 0x02, D_EXPAND = 0x03, D_CM = 0x14, D_OTAG = 0x30, D_REQ = 0x32, D_ITAG = 0x33, D_NONCE = 0x36;
const uint8_t EXPAND_OVK_VIEW = 0x02, EXPAND_IVK_REQ = 0x04;
const uint8_t KIND_REQUEST = 1;

class Hasher {
public:
    explicit Hasher(uint8_t domain)
    {
        shake256_inc_init(&c);
        const uint8_t prefix[4] = {'Y', 'g', 0x00, domain};
        shake256_inc_absorb(&c, prefix, 4);
    }
    ~Hasher() { memory_cleanse(&c, sizeof(c)); }
    template <typename T> Hasher& Add(const T& b) { shake256_inc_absorb(&c, b.data(), b.size()); return *this; }
    template <size_t N> std::array<uint8_t, N> Get()
    {
        std::array<uint8_t, N> out;
        shake256_inc_finalize(&c);
        shake256_inc_squeeze(out.data(), N, &c);
        return out;
    }
private:
    shake256incctx c;
};

std::array<uint8_t, 4> Le32(uint32_t v) { std::array<uint8_t, 4> b; WriteLE32(b.data(), v); return b; }
std::array<uint8_t, 8> Le64(uint64_t v) { std::array<uint8_t, 8> b; WriteLE64(b.data(), v); return b; }
} // namespace

TagKeys::TagKeys(const CKeyingMaterial& seed, uint8_t network)
{
    Hash32 master = Hasher(D_MASTER).Add(Le64(seed.size())).Add(seed).Get<32>();
    Hash32 account = Hasher(D_ACCT).Add(master).Add(std::array<uint8_t, 5>{network, 0, 0, 0, 0}).Get<32>();
    ovk = Hasher(D_EXPAND).Add(account).Add(std::array<uint8_t, 1>{EXPAND_OVK_VIEW}).Get<32>();
    ivk = Hasher(D_EXPAND).Add(account).Add(std::array<uint8_t, 1>{EXPAND_IVK_REQ}).Get<32>();
    memory_cleanse(master.data(), master.size());
    memory_cleanse(account.data(), account.size());
}

TagKeys::~TagKeys()
{
    memory_cleanse(ovk.data(), ovk.size());
    memory_cleanse(ivk.data(), ivk.size());
}

std::array<uint8_t, 8> OutgoingTag(const Hash32& ovk, uint32_t period, uint32_t c)
{
    return Hasher(D_OTAG).Add(ovk).Add(Le32(period)).Add(Le32(c)).Get<8>();
}

Hash32 RequestKey(const Hash32& ivk, uint32_t day, uint16_t c)
{
    std::array<uint8_t, 7> d;
    d[0] = KIND_REQUEST;
    WriteLE32(&d[1], day);
    WriteLE16(&d[5], c);
    return Hasher(D_REQ).Add(ivk).Add(d).Get<32>();
}

std::array<uint8_t, 8> OutputNonce(const Hash32& nf1, uint8_t j)
{
    return Hasher(D_NONCE).Add(nf1).Add(std::array<uint8_t, 1>{j}).Get<8>();
}

std::array<uint8_t, 6> RequestTag(const Hash32& key, const std::array<uint8_t, 8>& nonce)
{
    return Hasher(D_ITAG).Add(key).Add(Le32(0)).Add(nonce).Get<6>();   // asset 0: YEC
}

std::vector<unsigned char> NoteCommitment(uint64_t v, const std::vector<unsigned char>& auth, const std::vector<unsigned char>& nkc,
                                          const std::vector<unsigned char>& rho, const std::vector<unsigned char>& rcm)
{
    if (auth.size() != 32 || nkc.size() != 48 || rho.size() != 48 || rcm.size() != 32) return {};
    const auto cm = Hasher(D_CM).Add(Le32(0)).Add(Le64(v)).Add(auth).Add(nkc).Add(rho).Add(rcm).Get<48>();
    return std::vector<unsigned char>(cm.begin(), cm.end());
}

} // namespace yugenwallet
