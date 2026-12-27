// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef YCASH_PQKEY_H
#define YCASH_PQKEY_H

#include "crypto/pq/bonsai.h"
#include "script/standard.h"
#include "support/allocators/secure.h"
#include "uint256.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

/**
 * A wallet's post-quantum key (docs/plans/yellowback-quantum-plan.md §4.6, quantum spec §2.4):
 * a registered scheme (pq::SCHEME_SLH_DSA_SHA2_128S or pq::SCHEME_FN_DSA_512), the 48-byte
 * keygen seed it was derived from, the public key and the secret key pq::KeyGen makes from the
 * seed. The seed and the secret key live in secure (locked, cleansed) memory. The seed is what the
 * wallet stores (encrypted like every other secret when the wallet is); the secret key is
 * recomputed from it on load. index is the HD derivation index (DerivePQSeed) or
 * PQ_INDEX_NONE for a key that was not derived from this wallet's seed.
 *
 * No public derivation exists for either scheme, so there is no xpub and no watch-only PQ key.
 *
 * Bonsai (pq::SCHEME_BONSAI, beta7 BZ-4; doc/pq-bonsai.md) is a plain scheme (pq::IsPlainScheme), not a
 * registered one: it may pay and spend TX_PQPKH, never own a vault or a tag. Its seed is 60 bytes (secret 40,
 * public seed 20), its mode (pq::BonsaiMode) is part of the key, and there is no separate secret key: the seed is
 * the secret, so SecretKey() is empty. A Bonsai key can make only a limited number of signatures, so Sign asks the
 * signature counter (SetPQSignatureCounter) to count and store each one first. A node without Bonsai
 * (pq::BonsaiKeyGen answers false) cannot Set a Bonsai key at all.
 */
class CPQKey
{
public:
    typedef std::vector<unsigned char, secure_allocator<unsigned char>> Secret;

private:
    uint8_t scheme = 0;
    uint32_t index = 0;
    pq::BonsaiMode mode = pq::BonsaiMode::REGULAR;
    Secret seed;
    Secret sk;
    std::vector<unsigned char> pk;
    CPQKeyID id;

public:
    static const uint32_t PQ_INDEX_NONE = 0xffffffff;

    CPQKey() {}

    //! Generate the key pair from seed (pq::SeedSize(scheme) bytes). False for an unknown scheme
    //! or a seed of the wrong length. Bonsai is not a registered scheme: Set refuses it, so no caller that stores keys
    //! of schemes 1 and 2 (the "pqkey" record, which 6.25.0-beta6 reads) can get one by mistake.
    bool Set(uint8_t schemeIn, const Secret& seedIn, uint32_t indexIn = PQ_INDEX_NONE);
    //! A Bonsai key from its 60-byte seed (pq::BONSAI_SEED_SIZE) in mode. False for another length or mode, and on
    //! a node that cannot make Bonsai keys (pq::BonsaiKeyGen false, as on ycash-dd).
    bool SetBonsai(const Secret& seedIn, uint32_t indexIn, pq::BonsaiMode modeIn);

    bool IsValid() const { return !pk.empty(); }
    uint8_t Scheme() const { return scheme; }
    uint32_t Index() const { return index; }
    //! REGULAR for schemes 1 and 2.
    pq::BonsaiMode Mode() const { return mode; }
    const Secret& Seed() const { return seed; }
    const Secret& SecretKey() const { return sk; }
    const std::vector<unsigned char>& PubKey() const { return pk; }

    //! scheme + SHA256(scheme || pk), the TX_PQPKH / vault owner commitment.
    CPQKeyID GetID() const { return id; }

    //! Sign the 32 bytes of hash (memory order, as pq::Verify reads them). The result has no
    //! hashtype byte. SLH-DSA is deterministic, Falcon randomized.
    //! Bonsai, deterministic: first the signature counter counts and stores the signature, then the signer signs
    //! twice, compares and checks the result (pq::BonsaiSign); nothing is released on any failure, and a count once
    //! stored is never given back. error: "pqbonsai-signature-limit", "pqbonsai-signer-fault", or empty.
    bool Sign(const uint256& hash, std::vector<unsigned char>& sigOut, std::string& error) const;
    bool Sign(const uint256& hash, std::vector<unsigned char>& sigOut) const;
    //! A shared signature: the one signature of a group of inputs, over the group's shared digest (the leader's,
    //! script/pqsharedsign.h). Only for a scheme that PQKeyMaySignShared admits. A Bonsai key never makes one: refused
    //! with "pqbonsai-no-shared-signature" before its counter is asked, so nothing is counted or signed.
    bool SignShared(const uint256& sharedDigest, std::vector<unsigned char>& sigOut, std::string& error) const;

    friend bool operator==(const CPQKey& a, const CPQKey& b)
    {
        return a.scheme == b.scheme && a.mode == b.mode && a.seed == b.seed && a.pk == b.pk;
    }
};

/**
 * Whether a key of this scheme may take part in a shared signature (a group of inputs of one address signed once,
 * "ALL|PQSHARED"): SLH-DSA and Falcon, never Bonsai. A Bonsai key signs each of its inputs on its own, so each of its
 * signatures is one count of its counter and one scriptSig on the chain (doc/pq-bonsai.md). Signers that build groups
 * (SignPQSharedGroups, the wallet's sends) leave its inputs out of every group and sign them one by one. Wallet rule,
 * not consensus: the script rule still accepts a valid group of any plain scheme.
 */
bool PQKeyMaySignShared(uint8_t scheme);

/**
 * What CPQKey::Sign asks before every Bonsai signature (wallet/pqbonsai.h, CPQBonsaiCounters).
 * Reserve counts one more signature of key and stores the new count durably (written and flushed) before it returns
 * true. On false no signature may be made, and error says why.
 */
class CPQSignatureCounter
{
public:
    virtual ~CPQSignatureCounter() {}
    virtual bool Reserve(const CPQKey& key, std::string& error) = 0;
};

/** The counter of this process. While none is set, no Bonsai signature is made ("pqbonsai-signer-fault"). */
void SetPQSignatureCounter(std::shared_ptr<CPQSignatureCounter> counter);
std::shared_ptr<CPQSignatureCounter> GetPQSignatureCounter();

/**
 * The function that makes a Bonsai signature: pq::BonsaiSign, or a test's stand-in (SetPQBonsaiSignerForTests;
 * nullptr restores pq::BonsaiSign).
 */
typedef bool (*PQBonsaiSigner)(const std::vector<unsigned char>& seed, pq::BonsaiMode mode, const uint256& msg,
                               std::vector<unsigned char>& sig, std::string& error);
void SetPQBonsaiSignerForTests(PQBonsaiSigner signer);

/**
 * The text form of a Bonsai key (wallet exports, z_importpqkey; bonsai.md §4.3): "3:<mode>:<index>:<120 hex>",
 * mode 0 regular or 1 custody, index the HD index or -1 for a key not derived from this wallet's seed
 * (PQ_INDEX_NONE). Encode returns "" for a key that is not Bonsai.
 */
std::string EncodePQBonsaiKeyText(const CPQKey& key);
/**
 * Parse the text form and Set the key. False with error for a malformed text, and where this node cannot make a
 * Bonsai key. The index is what the text claims: whether it is this wallet's own derivation is the importer's
 * question (quantum review F-1). The text is cleansed from the copies this makes; the caller cleanses its own.
 */
bool DecodePQBonsaiKeyText(const std::string& text, CPQKey& key, std::string& error);

/** The info string of the PQ seed derivation (DerivePQSeed). */
static const char PQ_SEED_INFO[] = "Ycash PQ key";

/**
 * The keygen seed of the wallet's index-th PQ key of scheme (quantum spec ruling A-12; the same
 * bytes on both node lines, from each line's wallet seed):
 *
 *   seed = HKDF-SHA256(IKM = the wallet's raw HD seed,
 *                      salt = "" (RFC 5869: 32 zero bytes),
 *                      info = "Ycash PQ key" (12 ASCII bytes) || scheme (1 byte) || index (4 bytes, big-endian),
 *                      L = 48, or 60 for Bonsai, scheme 3)
 *
 * i.e. PRK = HMAC-SHA256(32 zero bytes, IKM); T1 = HMAC-SHA256(PRK, info || 0x01);
 * T2 = HMAC-SHA256(PRK, T1 || info || 0x02); seed = T1 || T2[0..16).
 * 48 bytes for schemes 1 and 2 (SLH-DSA: SK.seed || SK.prf || PK.seed; Falcon: the PQClean keygen
 * DRBG seed, ruling C-8). Bonsai: 60 bytes, T1 || T2[0..28) (bonsai.md §4.3): bytes 0..39 the
 * secret, 40..59 the public seed.
 */
CPQKey::Secret DerivePQSeed(const unsigned char* hdSeed, size_t hdSeedLen, uint8_t scheme, uint32_t index);

/** RFC 5869 HKDF-SHA256 (extract then expand), L <= 255 * 32. */
void HKDF_SHA256(const unsigned char* salt, size_t saltLen, const unsigned char* ikm, size_t ikmLen,
                 const unsigned char* info, size_t infoLen, unsigned char* out, size_t outLen);

#endif // YCASH_PQKEY_H
