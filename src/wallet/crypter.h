// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2016-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_WALLET_CRYPTER_H
#define BITCOIN_WALLET_CRYPTER_H

#include "keystore.h"
#include "serialize.h"
#include "streams.h"
#include "support/allocators/secure.h"
#include "zcash/Address.hpp"

class uint256;

#include <atomic>
#include <optional>

const unsigned int WALLET_CRYPTO_KEY_SIZE = 32;
const unsigned int WALLET_CRYPTO_SALT_SIZE = 8;
const unsigned int WALLET_CRYPTO_IV_SIZE = 16;

/**
 * Private key encryption is done based on a CMasterKey,
 * which holds a salt and random encryption key.
 *
 * CMasterKeys are encrypted using AES-256-CBC using a key
 * derived using derivation method nDerivationMethod
 * (0 == EVP_sha512()) and derivation iterations nDeriveIterations.
 * vchOtherDerivationParameters is provided for alternative algorithms
 * which may require more parameters (such as scrypt).
 *
 * Wallet Private Keys are then encrypted using AES-256-CBC
 * with the double-sha256 of the public key as the IV, and the
 * master key's key as the encryption key (see keystore.[ch]).
 */

/** Master key for wallet encryption */
class CMasterKey
{
public:
    std::vector<unsigned char> vchCryptedKey;
    std::vector<unsigned char> vchSalt;
    //! 0 = EVP_sha512()
    //! 1 = scrypt()
    unsigned int nDerivationMethod;
    unsigned int nDeriveIterations;
    //! Use this for more parameters to key derivation,
    //! such as the various parameters to scrypt
    std::vector<unsigned char> vchOtherDerivationParameters;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(vchCryptedKey);
        READWRITE(vchSalt);
        READWRITE(nDerivationMethod);
        READWRITE(nDeriveIterations);
        READWRITE(vchOtherDerivationParameters);
    }

    CMasterKey()
    {
        // 25000 rounds is just under 0.1 seconds on a 1.86 GHz Pentium M
        // ie slightly lower than the lowest hardware we need bother supporting
        nDeriveIterations = 25000;
        nDerivationMethod = 0;
        vchOtherDerivationParameters = std::vector<unsigned char>(0);
    }
};

typedef std::vector<unsigned char, secure_allocator<unsigned char> > CKeyingMaterial;

class CSecureDataStream : public CBaseDataStream<CKeyingMaterial>
{
public:
    explicit CSecureDataStream(int nTypeIn, int nVersionIn) : CBaseDataStream(nTypeIn, nVersionIn) { }

    CSecureDataStream(const_iterator pbegin, const_iterator pend, int nTypeIn, int nVersionIn) :
            CBaseDataStream(pbegin, pend, nTypeIn, nVersionIn) { }

    CSecureDataStream(const vector_type& vchIn, int nTypeIn, int nVersionIn) :
            CBaseDataStream(vchIn, nTypeIn, nVersionIn) { }
};

namespace wallet_crypto
{
    class TestCrypter;
}

/** Encryption/decryption context with key information */
class CCrypter
{
friend class wallet_crypto::TestCrypter; // for test access to chKey/chIV
private:
    std::vector<unsigned char, secure_allocator<unsigned char>> vchKey;
    std::vector<unsigned char, secure_allocator<unsigned char>> vchIV;
    bool fKeySet;

    int BytesToKeySHA512AES(const std::vector<unsigned char>& chSalt, const SecureString& strKeyData, int count, unsigned char *key,unsigned char *iv) const;

public:
    bool SetKeyFromPassphrase(const SecureString &strKeyData, const std::vector<unsigned char>& chSalt, const unsigned int nRounds, const unsigned int nDerivationMethod);
    bool Encrypt(const CKeyingMaterial& vchPlaintext, std::vector<unsigned char> &vchCiphertext) const;
    bool Decrypt(const std::vector<unsigned char>& vchCiphertext, CKeyingMaterial& vchPlaintext) const;
    bool SetKey(const CKeyingMaterial& chNewKey, const std::vector<unsigned char>& chNewIV);

    void CleanKey()
    {
        memory_cleanse(vchKey.data(), vchKey.size());
        memory_cleanse(vchIV.data(), vchIV.size());
        fKeySet = false;
    }

    CCrypter()
    {
        fKeySet = false;
        vchKey.resize(WALLET_CRYPTO_KEY_SIZE);
        vchIV.resize(WALLET_CRYPTO_IV_SIZE);
    }

    ~CCrypter()
    {
        CleanKey();
    }
};

/** The role of a post-quantum key held in a "pqkey2" / "cpqkey2" record (beta7 00-integration.md §2.6). */
static const uint8_t PQKEY2_ROLE_OWN = 0;        //!< a key of this wallet's own: a Bonsai key
static const uint8_t PQKEY2_ROLE_COSIGNER = 1;   //!< a co-signer key of a Falcon multisig policy (falcon-multisig.md §4.1)
/** The mode of such a key (bonsai.md §4.3). Part of the key: one seed gives a different key in each mode. */
static const uint8_t PQKEY2_MODE_REGULAR = 0;
static const uint8_t PQKEY2_MODE_CUSTODY = 1;

/**
 * What a "pqkey2" / "cpqkey2" record says about its key, besides the secret (00-integration.md §2.6). These keys are
 * the ones a 6.25.0-beta6 wallet must not read as ordinary "pqkey" records: Bonsai keys (scheme 3, role 0) and the
 * co-signer keys of multisig policies (scheme 2, role 1). They are kept apart from the ordinary post-quantum keys:
 * GetPQKeys() and the receive counters of the wallet (NotePQIndex, SeedPQIssued, PQIssued, the look-ahead,
 * MarkPQKeyUsed) never see them. HavePQKey() and GetPQKey() do, so their coins are the wallet's and can be signed.
 */
struct CPQKey2Meta
{
    uint8_t role = PQKEY2_ROLE_OWN;
    uint8_t mode = PQKEY2_MODE_REGULAR;
    uint32_t index = CPQKey::PQ_INDEX_NONE;   //!< the derivation index of its own chain, or PQ_INDEX_NONE (imported)
    std::vector<unsigned char> pk;

    friend bool operator==(const CPQKey2Meta& a, const CPQKey2Meta& b)
    {
        return a.role == b.role && a.mode == b.mode && a.index == b.index && a.pk == b.pk;
    }
};

/**
 * True when this node understands a key of this scheme, role and mode: a co-signer key is FN-DSA-512 in mode 0; an own
 * key is Bonsai (scheme 3) in mode 0 or 1. Any other record is kept in the file and not loaded (a later version's).
 */
bool IsKnownPQKey2(uint8_t scheme, const CPQKey2Meta& meta);

/**
 * Rebuild the signing key of a pqkey2 entry from its seed, and check it against the id and the stored public key.
 * Falcon co-signer keys with CPQKey::Set; Bonsai keys through SetPQBonsaiKey (wallet/pqbonsai.h), which is false
 * while this node has no Bonsai signer.
 */
bool MakePQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const CPQKey::Secret& seed, CPQKey& keyOut);

/** The seed makes the key of `id` and `meta`: its public key is the stored one, whose hash is the id (no signer needed). */
bool CheckPQKey2Seed(const CPQKeyID& id, const CPQKey2Meta& meta, const CPQKey::Secret& seed);

/** Keystore which keeps the private keys encrypted.
 * It derives from the basic key store, which is used if no encryption is active.
 */
class CCryptoKeyStore : public CBasicKeyStore
{
private:
    std::pair<uint256, std::vector<unsigned char>> cryptedMnemonicSeed;
    //! The Yugen account seed (doc/yugen-node.md, N-A5): plain in an unencrypted wallet,
    //! encrypted under the master key (IV = its fingerprint) in an encrypted one, as the mnemonic seed.
    std::optional<CKeyingMaterial> yugenSeed;
    std::optional<std::pair<uint256, std::vector<unsigned char>>> cryptedYugenSeed;
    std::optional<std::pair<uint256, std::vector<unsigned char>>> cryptedLegacySeed;
    CryptedKeyMap mapCryptedKeys;
    CryptedPQKeyMap mapCryptedPQKeys;
    //! Decrypted PQ keys of this unlock: rebuilding a key from its seed is a full pq::KeyGen (~90 ms per
    //! SLH-DSA-SHA2-128s key, ~12 ms per Falcon-512), so GetPQKey fills this lazily and later calls are
    //! served from it. The keys' seed and sk live in secure_allocator vectors (wiped when freed). Cleared by
    //! Lock(), the only path that clears vMasterKey, so no cached key outlives the master key (audit 02/PQ-4).
    mutable PQKeyMap mapDecryptedPQKeys;
    //! Number of PQ key decryptions (each one a pq::KeyGen) since construction; a test accessor.
    mutable uint64_t nPQKeyDecrypts = 0;
    CryptedSproutSpendingKeyMap mapCryptedSproutSpendingKeys;
    CryptedSaplingSpendingKeyMap mapCryptedSaplingSpendingKeys;
    //! The pqkey2 / cpqkey2 keys (CPQKey2Meta). An entry is plain (seed) or encrypted (cryptedSeed, IV = the key
    //! id's hash, as a cpqkey secret). Both may be in an encrypted store: a 6.25.0-beta6 node that encrypts the
    //! wallet leaves the pqkey2 records it does not know in plain text; EncryptPlainPQKey2s encrypts them.
    struct PQKey2Entry {
        CPQKey2Meta meta;
        bool fCrypted = false;
        CPQKey::Secret seed;
        std::vector<unsigned char> cryptedSeed;
    };
    std::map<CPQKeyID, PQKey2Entry> mapPQKey2;

    CKeyingMaterial vMasterKey;

    //! if fUseCrypto is true, mapKeys, mapSproutSpendingKeys, and mapSaplingSpendingKeys must be empty
    //! if fUseCrypto is false, vMasterKey must be empty
    std::atomic<bool> fUseCrypto;

    //! keeps track of whether Unlock has run a thorough check before
    bool fDecryptionThoroughlyChecked;

protected:
    bool SetCrypted();

    //! will encrypt previously unencrypted keys
    bool EncryptKeys(CKeyingMaterial& vMasterKeyIn);

    bool Unlock(const CKeyingMaterial& vMasterKeyIn);

public:
    CCryptoKeyStore() : fUseCrypto(false), fDecryptionThoroughlyChecked(false)
    {
    }

    bool IsCrypted() const
    {
        LOCK(cs_KeyStore);
        return fUseCrypto;
    }

    bool IsLocked() const
    {
        LOCK(cs_KeyStore);
        return fUseCrypto && vMasterKey.empty();
    }

    bool Lock();

    bool SetMnemonicSeed(const MnemonicSeed& seed);
    virtual bool SetCryptedMnemonicSeed(const uint256& seedFp, const std::vector<unsigned char> &vchCryptedSecret);
    bool HaveMnemonicSeed() const;
    std::optional<MnemonicSeed> GetMnemonicSeed() const;

    //! The Yugen account seed (N-A5). Set refuses while an encrypted wallet is locked and when the
    //! wallet already holds one; Get is nullopt while locked or when none is held.
    bool SetYugenSeed(const CKeyingMaterial& seed);
    virtual bool SetCryptedYugenSeed(const uint256& seedFp, const std::vector<unsigned char>& vchCryptedSecret);
    bool HaveYugenSeed() const;
    //! The encrypted Yugen seed record as held in memory (fingerprint, ciphertext); nullopt in a plain wallet.
    std::optional<std::pair<uint256, std::vector<unsigned char>>> CryptedYugenSeedRecord() const
    {
        LOCK(cs_KeyStore);
        return cryptedYugenSeed;
    }
    std::optional<CKeyingMaterial> GetYugenSeed() const;
    //! Forgets the Yugen seed (memory only; CWallet::DropYugenSeed erases the record).
    void ClearYugenSeed();
    //! BLAKE2b-256, personalisation "Ycash_YugenSd_FP" (the engine's seed_fingerprint), as a uint256.
    static uint256 YugenSeedFingerprint(const CKeyingMaterial& seed);

    bool SetLegacyHDSeed(const HDSeed& seed);
    virtual bool SetCryptedLegacyHDSeed(const uint256& seedFp, const std::vector<unsigned char> &vchCryptedSecret);
    std::optional<HDSeed> GetLegacyHDSeed() const;

    virtual bool AddCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret);
    bool AddKeyPubKey(const CKey& key, const CPubKey &pubkey);
    bool HaveKey(const CKeyID &address) const
    {
        LOCK(cs_KeyStore);
        if (!fUseCrypto)
            return CBasicKeyStore::HaveKey(address);
        return mapCryptedKeys.count(address) > 0;
    }
    bool GetKey(const CKeyID &address, CKey& keyOut) const;
    bool GetPubKey(const CKeyID &address, CPubKey& vchPubKeyOut) const;
    //! The stored encrypted secret of a key of an encrypted keystore (readable while locked).
    bool GetCryptedKey(const CKeyID &address, std::vector<unsigned char>& vchCryptedSecretOut) const
    {
        LOCK(cs_KeyStore);
        auto mi = mapCryptedKeys.find(address);
        if (!fUseCrypto || mi == mapCryptedKeys.end())
            return false;
        vchCryptedSecretOut = mi->second.second;
        return true;
    }
    std::set<CKeyID> GetKeys() const
    {
        LOCK(cs_KeyStore);
        if (!fUseCrypto)
        {
            return CBasicKeyStore::GetKeys();
        }
        std::set<CKeyID> set_address;
        for (const auto& mi : mapCryptedKeys) {
            set_address.insert(mi.first);
        }
        return set_address;
    }
    //! Post-quantum keys (quantum plan §4.6): the keygen seed is the encrypted secret.
    virtual bool AddCryptedPQKey(const CPQKeyID& id, const CCryptedPQKey& crypted);
    bool AddPQKey(const CPQKey& key);
    bool HavePQKey(const CPQKeyID& id) const
    {
        LOCK(cs_KeyStore);
        if (mapPQKey2.count(id))   // a pqkey2 key (Bonsai, co-signer): its coins are the wallet's
            return true;
        if (!fUseCrypto)
            return CBasicKeyStore::HavePQKey(id);
        return mapCryptedPQKeys.count(id) > 0;
    }
    bool GetPQKey(const CPQKeyID& id, CPQKey& keyOut) const;
    //! Test accessors for the per-unlock PQ key cache (mapDecryptedPQKeys).
    size_t DecryptedPQKeyCount() const
    {
        LOCK(cs_KeyStore);
        return mapDecryptedPQKeys.size();
    }
    uint64_t PQKeyDecryptCount() const
    {
        LOCK(cs_KeyStore);
        return nPQKeyDecrypts;
    }
    std::set<CPQKeyID> GetPQKeys() const
    {
        LOCK(cs_KeyStore);
        if (!fUseCrypto)
            return CBasicKeyStore::GetPQKeys();
        std::set<CPQKeyID> ids;
        for (const auto& mi : mapCryptedPQKeys) ids.insert(mi.first);
        return ids;
    }
    bool GetPQPubKey(const CPQKeyID& id, std::vector<unsigned char>& pkOut) const
    {
        uint32_t index;
        if (GetPQKeyInfo(id, pkOut, index))
            return true;
        CPQKey2Meta meta;
        if (!GetPQKey2Meta(id, meta))
            return false;
        pkOut = meta.pk;
        return true;
    }
    //! The stored public key and HD index of an ordinary PQ key ("pqkey" / "cpqkey"), readable while the wallet is
    //! locked. False for a pqkey2 key: its index belongs to another chain and never moves the receive counters.
    bool GetPQKeyInfo(const CPQKeyID& id, std::vector<unsigned char>& pkOut, uint32_t& indexOut) const;

    //! pqkey2 / cpqkey2 keys (00-integration.md §2.6). AddPQKey2 stores a key given by its seed: plain in a plain
    //! store, encrypted (through AddCryptedPQKey2, which CWallet writes) in an unlocked encrypted one; false while
    //! locked or for a key IsKnownPQKey2 refuses. Never added to the ordinary maps of GetPQKeys().
    bool AddPQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const CPQKey::Secret& seed);
    virtual bool AddCryptedPQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const std::vector<unsigned char>& cryptedSeed);
    //! Load paths: a record as it is in the file. A plain one is kept plain also in an encrypted store.
    bool LoadPlainPQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const CPQKey::Secret& seed);
    bool LoadCryptedPQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const std::vector<unsigned char>& cryptedSeed);
    bool HavePQKey2(const CPQKeyID& id) const
    {
        LOCK(cs_KeyStore);
        return mapPQKey2.count(id) > 0;
    }
    bool GetPQKey2Meta(const CPQKeyID& id, CPQKey2Meta& metaOut) const;
    //! The seed of a pqkey2 key: false while it is encrypted and the store is locked.
    bool GetPQKey2Seed(const CPQKeyID& id, CPQKey::Secret& seedOut) const;
    //! The ids of the pqkey2 keys, all of them or those of one role.
    std::set<CPQKeyID> GetPQKey2s(std::optional<uint8_t> role = std::nullopt) const;
    //! The pqkey2 keys held in plain text in an encrypted store (see mapPQKey2).
    std::set<CPQKeyID> PlainPQKey2sInCryptedStore() const;
    //! Encrypt those (unlocked store only), each through AddCryptedPQKey2. False if one could not be encrypted.
    bool EncryptPlainPQKey2s();

    virtual bool AddCryptedSproutSpendingKey(
        const libzcash::SproutPaymentAddress &address,
        const libzcash::ReceivingKey &rk,
        const std::vector<unsigned char> &vchCryptedSecret);
    bool AddSproutSpendingKey(const libzcash::SproutSpendingKey &sk);
    bool HaveSproutSpendingKey(const libzcash::SproutPaymentAddress &address) const
    {
        LOCK(cs_KeyStore);
        if (!fUseCrypto)
            return CBasicKeyStore::HaveSproutSpendingKey(address);
        return mapCryptedSproutSpendingKeys.count(address) > 0;
    }
    bool GetSproutSpendingKey(const libzcash::SproutPaymentAddress &address, libzcash::SproutSpendingKey &skOut) const;
    void GetSproutPaymentAddresses(std::set<libzcash::SproutPaymentAddress> &setAddress) const
    {
        LOCK(cs_KeyStore);
        if (!fUseCrypto)
        {
            CBasicKeyStore::GetSproutPaymentAddresses(setAddress);
            return;
        }
        setAddress.clear();
        CryptedSproutSpendingKeyMap::const_iterator mi = mapCryptedSproutSpendingKeys.begin();
        while (mi != mapCryptedSproutSpendingKeys.end())
        {
            setAddress.insert((*mi).first);
            mi++;
        }
    }
    //! Sapling
    virtual bool AddCryptedSaplingSpendingKey(
        const libzcash::SaplingExtendedFullViewingKey &extfvk,
        const std::vector<unsigned char> &vchCryptedSecret);
    bool AddSaplingSpendingKey(const libzcash::SaplingExtendedSpendingKey &sk);
    bool HaveSaplingSpendingKey(const libzcash::SaplingExtendedFullViewingKey &extfvk) const
    {
        LOCK(cs_KeyStore);
        if (!fUseCrypto)
            return CBasicKeyStore::HaveSaplingSpendingKey(extfvk);
        for (auto entry : mapCryptedSaplingSpendingKeys) {
            if (entry.first == extfvk) {
                return true;
            }
        }
        return false;
    }
    bool GetSaplingSpendingKey(
        const libzcash::SaplingExtendedFullViewingKey &extfvk,
        libzcash::SaplingExtendedSpendingKey &skOut) const;


    /**
     * Wallet status (encrypted, locked) changed.
     * Note: Called without locks held.
     */
    boost::signals2::signal<void (CCryptoKeyStore* wallet)> NotifyStatusChanged;
};

#endif // BITCOIN_WALLET_CRYPTER_H
