// Copyright (c) 2009-2013 The Bitcoin Core developers
// Copyright (c) 2016-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "crypter.h"

#include "crypto/aes.h"
#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "crypto/sha512.h"
#include "hash.h"
#include "script/script.h"
#include "script/standard.h"
#include "streams.h"
#include "util/system.h"
#include "wallet/pqbonsai.h"

#include <string>
#include <vector>

int CCrypter::BytesToKeySHA512AES(const std::vector<unsigned char>& chSalt, const SecureString& strKeyData, int count, unsigned char *key,unsigned char *iv) const
{
    // This mimics the behavior of openssl's EVP_BytesToKey with an aes256cbc
    // cipher and sha512 message digest. Because sha512's output size (64b) is
    // greater than the aes256 block size (16b) + aes256 key size (32b),
    // there's no need to process more than once (D_0).

    if(!count || !key || !iv)
        return 0;

    unsigned char buf[CSHA512::OUTPUT_SIZE];
    CSHA512 di;

    di.Write((const unsigned char*)strKeyData.c_str(), strKeyData.size());
    if(chSalt.size())
        di.Write(&chSalt[0], chSalt.size());
    di.Finalize(buf);

    for(int i = 0; i != count - 1; i++)
        di.Reset().Write(buf, sizeof(buf)).Finalize(buf);

    memcpy(key, buf, WALLET_CRYPTO_KEY_SIZE);
    memcpy(iv, buf + WALLET_CRYPTO_KEY_SIZE, WALLET_CRYPTO_IV_SIZE);
    memory_cleanse(buf, sizeof(buf));
    return WALLET_CRYPTO_KEY_SIZE;
}

bool CCrypter::SetKeyFromPassphrase(const SecureString& strKeyData, const std::vector<unsigned char>& chSalt, const unsigned int nRounds, const unsigned int nDerivationMethod)
{
    if (nRounds < 1 || chSalt.size() != WALLET_CRYPTO_SALT_SIZE)
        return false;

    int i = 0;
    if (nDerivationMethod == 0)
        i = BytesToKeySHA512AES(chSalt, strKeyData, nRounds, vchKey.data(), vchIV.data());

    if (i != (int)WALLET_CRYPTO_KEY_SIZE)
    {
        memory_cleanse(vchKey.data(), vchKey.size());
        memory_cleanse(vchIV.data(), vchIV.size());
        return false;
    }

    fKeySet = true;
    return true;
}

bool CCrypter::SetKey(const CKeyingMaterial& chNewKey, const std::vector<unsigned char>& chNewIV)
{
    if (chNewKey.size() != WALLET_CRYPTO_KEY_SIZE || chNewIV.size() != WALLET_CRYPTO_IV_SIZE)
        return false;

    memcpy(vchKey.data(), chNewKey.data(), chNewKey.size());
    memcpy(vchIV.data(), chNewIV.data(), chNewIV.size());

    fKeySet = true;
    return true;
}

bool CCrypter::Encrypt(const CKeyingMaterial& vchPlaintext, std::vector<unsigned char> &vchCiphertext) const
{
    if (!fKeySet)
        return false;

    // max ciphertext len for a n bytes of plaintext is
    // n + AES_BLOCKSIZE bytes
    vchCiphertext.resize(vchPlaintext.size() + AES_BLOCKSIZE);

    AES256CBCEncrypt enc(vchKey.data(), vchIV.data(), true);
    size_t nLen = enc.Encrypt(&vchPlaintext[0], vchPlaintext.size(), &vchCiphertext[0]);
    if(nLen < vchPlaintext.size())
        return false;
    vchCiphertext.resize(nLen);

    return true;
}

bool CCrypter::Decrypt(const std::vector<unsigned char>& vchCiphertext, CKeyingMaterial& vchPlaintext) const
{
    if (!fKeySet)
        return false;

    // plaintext will always be equal to or lesser than length of ciphertext
    int nLen = vchCiphertext.size();

    vchPlaintext.resize(nLen);

    AES256CBCDecrypt dec(vchKey.data(), vchIV.data(), true);
    nLen = dec.Decrypt(&vchCiphertext[0], vchCiphertext.size(), &vchPlaintext[0]);
    if(nLen == 0)
        return false;
    vchPlaintext.resize(nLen);
    return true;
}


static bool EncryptSecret(const CKeyingMaterial& vMasterKey, const CKeyingMaterial &vchPlaintext, const uint256& nIV, std::vector<unsigned char> &vchCiphertext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(WALLET_CRYPTO_IV_SIZE);
    memcpy(&chIV[0], &nIV, WALLET_CRYPTO_IV_SIZE);
    if (!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Encrypt(*((const CKeyingMaterial*)&vchPlaintext), vchCiphertext);
}

static bool DecryptSecret(const CKeyingMaterial& vMasterKey, const std::vector<unsigned char>& vchCiphertext, const uint256& nIV, CKeyingMaterial& vchPlaintext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(WALLET_CRYPTO_IV_SIZE);
    memcpy(&chIV[0], &nIV, WALLET_CRYPTO_IV_SIZE);
    if (!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Decrypt(vchCiphertext, *((CKeyingMaterial*)&vchPlaintext));
}

static CKeyingMaterial EncryptMnemonicSeed(const MnemonicSeed& seed)
{
    CSecureDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << seed;
    CKeyingMaterial vchSecret(ss.begin(), ss.end());

    return vchSecret;
}

static std::optional<MnemonicSeed> DecryptMnemonicSeed(
    const CKeyingMaterial& vMasterKey,
    const std::vector<unsigned char>& vchCryptedSecret,
    const uint256& seedFp)
{
    CKeyingMaterial vchSecret;

    // Use seed's fingerprint as IV
    // TODO: Handle IV properly when we make encryption a supported feature
    if (DecryptSecret(vMasterKey, vchCryptedSecret, seedFp, vchSecret)) {
        CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
        auto seed = MnemonicSeed::Read(ss);
        if (seed.Fingerprint() == seedFp) {
            return seed;
        }
    }
    return std::nullopt;
}

static std::optional<HDSeed> DecryptLegacyHDSeed(
    const CKeyingMaterial& vMasterKey,
    const std::vector<unsigned char>& vchCryptedSecret,
    const uint256& seedFp)
{
    CKeyingMaterial vchSecret;

    // Use seed's fingerprint as IV
    // TODO: Handle IV properly when we make encryption a supported feature
    if (DecryptSecret(vMasterKey, vchCryptedSecret, seedFp, vchSecret)) {
        auto seed = HDSeed(vchSecret);
        if (seed.Fingerprint() == seedFp) {
            return seed;
        }
    }
    return std::nullopt;
}

static bool DecryptKey(const CKeyingMaterial& vMasterKey, const std::vector<unsigned char>& vchCryptedSecret, const CPubKey& vchPubKey, CKey& key)
{
    CKeyingMaterial vchSecret;
    if (!DecryptSecret(vMasterKey, vchCryptedSecret, vchPubKey.GetHash(), vchSecret))
        return false;

    if (vchSecret.size() != 32)
        return false;

    key.Set(vchSecret.begin(), vchSecret.end(), vchPubKey.IsCompressed());
    return key.VerifyPubKey(vchPubKey);
}

static bool DecryptPQKey(const CKeyingMaterial& vMasterKey, const CPQKeyID& id, const CCryptedPQKey& crypted, CPQKey& key)
{
    CKeyingMaterial vchSecret;
    if (!DecryptSecret(vMasterKey, crypted.cryptedSeed, id.hash, vchSecret))
        return false;
    CPQKey k;
    if (!k.Set(id.scheme, CPQKey::Secret(vchSecret.begin(), vchSecret.end()), crypted.index))
        return false;
    if (k.GetID() != id || k.PubKey() != crypted.pk)
        return false;
    key = k;
    return true;
}

// ---- pqkey2 / cpqkey2 keys (beta7 00-integration.md §2.6) ----

bool IsKnownPQKey2(uint8_t scheme, const CPQKey2Meta& meta)
{
    if (meta.role == PQKEY2_ROLE_COSIGNER)
        return scheme == pq::SCHEME_FN_DSA_512 && meta.mode == PQKEY2_MODE_REGULAR;
    if (meta.role == PQKEY2_ROLE_OWN)
        return scheme == pq::SCHEME_BONSAI && (meta.mode == PQKEY2_MODE_REGULAR || meta.mode == PQKEY2_MODE_CUSTODY);
    return false;
}

bool CheckPQKey2Seed(const CPQKeyID& id, const CPQKey2Meta& meta, const CPQKey::Secret& seed)
{
    if (!IsKnownPQKey2(id.scheme, meta) || meta.pk.size() != pq::PubKeySize(id.scheme) ||
        pq::KeyHash(id.scheme, meta.pk) != id.hash)
        return false;
    if (id.scheme == pq::SCHEME_BONSAI) {
        std::vector<unsigned char> pk;
        std::vector<unsigned char> s(seed.begin(), seed.end());
        const bool ok = pq::BonsaiKeyGen(s, (pq::BonsaiMode)meta.mode, pk) && pk == meta.pk;
        memory_cleanse(s.data(), s.size());
        return ok;
    }
    CPQKey key;
    return key.Set(id.scheme, seed, meta.index) && key.GetID() == id && key.PubKey() == meta.pk;
}

bool MakePQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const CPQKey::Secret& seed, CPQKey& keyOut)
{
    if (!IsKnownPQKey2(id.scheme, meta))
        return false;
    CPQKey key;
    if (id.scheme == pq::SCHEME_BONSAI) {
        if (!SetPQBonsaiKey(key, meta.mode, seed, meta.index))
            return false;
    } else if (!key.Set(id.scheme, seed, meta.index)) {
        return false;
    }
    if (key.GetID() != id || key.PubKey() != meta.pk)
        return false;
    keyOut = key;
    return true;
}

static bool DecryptPQKey2Seed(const CKeyingMaterial& vMasterKey, const CPQKeyID& id, const std::vector<unsigned char>& crypted, CPQKey::Secret& seedOut)
{
    CKeyingMaterial vchSecret;
    if (!DecryptSecret(vMasterKey, crypted, id.hash, vchSecret))
        return false;
    const size_t want = id.scheme == pq::SCHEME_BONSAI ? pq::BONSAI_SEED_SIZE : pq::SeedSize(id.scheme);
    if (want == 0 || vchSecret.size() != want)
        return false;
    seedOut.assign(vchSecret.begin(), vchSecret.end());
    return true;
}

static bool DecryptSproutSpendingKey(const CKeyingMaterial& vMasterKey,
                               const std::vector<unsigned char>& vchCryptedSecret,
                               const libzcash::SproutPaymentAddress& address,
                               libzcash::SproutSpendingKey& sk)
{
    CKeyingMaterial vchSecret;
    if (!DecryptSecret(vMasterKey, vchCryptedSecret, address.GetHash(), vchSecret))
        return false;

    if (vchSecret.size() != libzcash::SerializedSproutSpendingKeySize)
        return false;

    CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
    ss >> sk;
    return sk.address() == address;
}

static bool DecryptSaplingSpendingKey(const CKeyingMaterial& vMasterKey,
                               const std::vector<unsigned char>& vchCryptedSecret,
                               const libzcash::SaplingExtendedFullViewingKey& extfvk,
                               libzcash::SaplingExtendedSpendingKey& sk)
{
    CKeyingMaterial vchSecret;
    if (!DecryptSecret(vMasterKey, vchCryptedSecret, extfvk.fvk.GetFingerprint(), vchSecret))
        return false;

    if (vchSecret.size() != ZIP32_XSK_SIZE)
        return false;

    CSecureDataStream ss(vchSecret, SER_NETWORK, PROTOCOL_VERSION);
    ss >> sk;
    return sk.expsk.full_viewing_key() == extfvk.fvk;
}

// cs_KeyStore lock must be held by caller
bool CCryptoKeyStore::SetCrypted()
{
    if (fUseCrypto)
        return true;
    if (!(mapKeys.empty() && mapPQKeys.empty() && mapSproutSpendingKeys.empty() && mapSaplingSpendingKeys.empty()))
        return false;
    fUseCrypto = true;
    return true;
}

bool CCryptoKeyStore::Lock()
{
    {
        LOCK(cs_KeyStore);
        if (!SetCrypted())
            return false;
        vMasterKey.clear();
        mapDecryptedPQKeys.clear();
    }

    NotifyStatusChanged(this);
    return true;
}

bool CCryptoKeyStore::Unlock(const CKeyingMaterial& vMasterKeyIn)
{
    {
        LOCK(cs_KeyStore);
        if (!SetCrypted())
            return false;

        bool keyPass = false;
        bool keyFail = false;
        PQKeyMap decryptedPQKeys; // the PQ keys this check decrypts, cached if the unlock succeeds
        if (!cryptedMnemonicSeed.first.IsNull()) {
            // Check that we can successfully decrypt the mnemonic seed, if present
            auto seed = DecryptMnemonicSeed(vMasterKeyIn, cryptedMnemonicSeed.second, cryptedMnemonicSeed.first);
            if (!seed.has_value()) {
                keyFail = true;
            } else {
                keyPass = true;
            }
        }
        if (cryptedLegacySeed.has_value()) {
            // Check that we can successfully decrypt the legacy seed, if present
            auto seed = DecryptLegacyHDSeed(vMasterKeyIn,
                                            cryptedLegacySeed.value().second,
                                            cryptedLegacySeed.value().first);
            if (!seed.has_value()) {
                keyFail = true;
            } else {
                keyPass = true;
            }
        }
        CryptedKeyMap::const_iterator mi = mapCryptedKeys.begin();
        for (; mi != mapCryptedKeys.end(); ++mi)
        {
            const CPubKey &vchPubKey = (*mi).second.first;
            const std::vector<unsigned char> &vchCryptedSecret = (*mi).second.second;
            CKey key;
            if (!DecryptKey(vMasterKeyIn, vchCryptedSecret, vchPubKey, key))
            {
                keyFail = true;
                break;
            }
            keyPass = true;
            if (fDecryptionThoroughlyChecked)
                break;
        }
        for (const auto& mi : mapCryptedPQKeys)
        {
            CPQKey key;
            ++nPQKeyDecrypts;
            if (!DecryptPQKey(vMasterKeyIn, mi.first, mi.second, key))
            {
                keyFail = true;
                break;
            }
            decryptedPQKeys[mi.first] = key;
            keyPass = true;
            if (fDecryptionThoroughlyChecked)
                break;
        }
        for (const auto& mi : mapPQKey2)
        {
            if (!mi.second.fCrypted)
                continue;
            CPQKey::Secret seed;
            if (!DecryptPQKey2Seed(vMasterKeyIn, mi.first, mi.second.cryptedSeed, seed))
            {
                keyFail = true;
                break;
            }
            keyPass = true;
            if (fDecryptionThoroughlyChecked)
                break;
        }
        CryptedSproutSpendingKeyMap::const_iterator miSprout = mapCryptedSproutSpendingKeys.begin();
        for (; miSprout != mapCryptedSproutSpendingKeys.end(); ++miSprout)
        {
            const libzcash::SproutPaymentAddress &address = (*miSprout).first;
            const std::vector<unsigned char> &vchCryptedSecret = (*miSprout).second;
            libzcash::SproutSpendingKey sk;
            if (!DecryptSproutSpendingKey(vMasterKeyIn, vchCryptedSecret, address, sk))
            {
                keyFail = true;
                break;
            }
            keyPass = true;
            if (fDecryptionThoroughlyChecked)
                break;
        }
        CryptedSaplingSpendingKeyMap::const_iterator miSapling = mapCryptedSaplingSpendingKeys.begin();
        for (; miSapling != mapCryptedSaplingSpendingKeys.end(); ++miSapling)
        {
            const libzcash::SaplingExtendedFullViewingKey &extfvk = (*miSapling).first;
            const std::vector<unsigned char> &vchCryptedSecret = (*miSapling).second;
            libzcash::SaplingExtendedSpendingKey sk;
            if (!DecryptSaplingSpendingKey(vMasterKeyIn, vchCryptedSecret, extfvk, sk))
            {
                keyFail = true;
                break;
            }
            keyPass = true;
            if (fDecryptionThoroughlyChecked)
                break;
        }
        if (keyPass && keyFail)
        {
            LogPrintf("The wallet is probably corrupted: Some keys decrypt but not all.\n");
            assert(false);
        }
        if (keyFail || !keyPass)
            return false;
        vMasterKey = vMasterKeyIn;
        fDecryptionThoroughlyChecked = true;
        // The keys the check above already rebuilt are kept (free hits for GetPQKey).
        for (auto& entry : decryptedPQKeys)
            mapDecryptedPQKeys[entry.first] = entry.second;
    }
    NotifyStatusChanged(this);
    return true;
}

//
// Mnemonic HD seeds
//

bool CCryptoKeyStore::SetMnemonicSeed(const MnemonicSeed& seed)
{
    {
        LOCK(cs_KeyStore);
        if (!fUseCrypto) {
            return CBasicKeyStore::SetMnemonicSeed(seed);
        }

        if (IsLocked())
            return false;

        // Use seed's fingerprint as IV
        // TODO: Handle this properly when we make encryption a supported feature
        auto seedFp = seed.Fingerprint();
        CKeyingMaterial vchSecret = EncryptMnemonicSeed(seed);

        std::vector<unsigned char> vchCryptedSecret;
        if (!EncryptSecret(vMasterKey, vchSecret, seedFp, vchCryptedSecret))
            return false;

        // This will call into CWallet to store the crypted seed to disk
        if (!SetCryptedMnemonicSeed(seedFp, vchCryptedSecret))
            return false;
    }
    return true;
}

bool CCryptoKeyStore::SetCryptedMnemonicSeed(
    const uint256& seedFp,
    const std::vector<unsigned char>& vchCryptedSecret)
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto || !cryptedMnemonicSeed.first.IsNull()) {
        // Either wallet encryption is disabled, or the wallet already has an
        // existing mnemonic. In either case, don't allow a new mnemonic.
        return false;
    } else {
        cryptedMnemonicSeed = std::make_pair(seedFp, vchCryptedSecret);
        return true;
    }
}

bool CCryptoKeyStore::HaveMnemonicSeed() const
{
    LOCK(cs_KeyStore);
    if (fUseCrypto) {
        return !cryptedMnemonicSeed.second.empty();
    } else {
        return CBasicKeyStore::HaveMnemonicSeed();
    }
}

std::optional<MnemonicSeed> CCryptoKeyStore::GetMnemonicSeed() const
{
    LOCK(cs_KeyStore);
    if (fUseCrypto) {
        if (cryptedMnemonicSeed.second.empty()) {
            return std::nullopt;
        } else {
            return DecryptMnemonicSeed(vMasterKey, cryptedMnemonicSeed.second, cryptedMnemonicSeed.first);
        }
    } else {
        return CBasicKeyStore::GetMnemonicSeed();
    }
}

//
// The Yugen account seed (doc/yugen-node.md, N-A5)
//

uint256 CCryptoKeyStore::YugenSeedFingerprint(const CKeyingMaterial& seed)
{
    CBLAKE2bWriter w(SER_GETHASH, 0, (const unsigned char*)"Ycash_YugenSd_FP");
    w.write((const char*)seed.data(), seed.size());
    return w.GetHash();
}

bool CCryptoKeyStore::SetYugenSeed(const CKeyingMaterial& seed)
{
    LOCK(cs_KeyStore);
    if (HaveYugenSeed()) return false;
    if (!fUseCrypto) {
        yugenSeed = seed;
        return true;
    }
    if (IsLocked()) return false;
    const uint256 fp = YugenSeedFingerprint(seed);
    std::vector<unsigned char> vchCryptedSecret;
    if (!EncryptSecret(vMasterKey, seed, fp, vchCryptedSecret)) return false;
    // This will call into CWallet to store the crypted seed to disk
    return SetCryptedYugenSeed(fp, vchCryptedSecret);
}

bool CCryptoKeyStore::SetCryptedYugenSeed(const uint256& seedFp, const std::vector<unsigned char>& vchCryptedSecret)
{
    LOCK(cs_KeyStore);
    // a wallet loading its records may meet this one before any other crypted record
    if (!SetCrypted() || cryptedYugenSeed.has_value()) return false;
    cryptedYugenSeed = std::make_pair(seedFp, vchCryptedSecret);
    return true;
}

void CCryptoKeyStore::ClearYugenSeed()
{
    LOCK(cs_KeyStore);
    yugenSeed = std::nullopt;
    cryptedYugenSeed = std::nullopt;
}

bool CCryptoKeyStore::HaveYugenSeed() const
{
    LOCK(cs_KeyStore);
    return fUseCrypto ? cryptedYugenSeed.has_value() : yugenSeed.has_value();
}

std::optional<CKeyingMaterial> CCryptoKeyStore::GetYugenSeed() const
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto) return yugenSeed;
    if (!cryptedYugenSeed.has_value() || vMasterKey.empty()) return std::nullopt;
    CKeyingMaterial seed;
    if (!DecryptSecret(vMasterKey, cryptedYugenSeed->second, cryptedYugenSeed->first, seed)) return std::nullopt;
    if (YugenSeedFingerprint(seed) != cryptedYugenSeed->first) return std::nullopt;
    return seed;
}

//
// Legacy HD seeds
//

bool CCryptoKeyStore::SetLegacyHDSeed(const HDSeed& seed)
{
    {
        LOCK(cs_KeyStore);
        if (!fUseCrypto) {
            return CBasicKeyStore::SetLegacyHDSeed(seed);
        }

        if (IsLocked())
            return false;

        // Use seed's fingerprint as IV
        // TODO: Handle this properly when we make encryption a supported feature
        auto seedFp = seed.Fingerprint();
        std::vector<unsigned char> vchCryptedSecret;
        if (!EncryptSecret(vMasterKey, seed.RawSeed(), seedFp, vchCryptedSecret))
            return false;

        // This will call into CWallet to store the crypted seed to disk
        if (!SetCryptedLegacyHDSeed(seedFp, vchCryptedSecret))
            return false;
    }
    return true;
}

bool CCryptoKeyStore::SetCryptedLegacyHDSeed(
    const uint256& seedFp,
    const std::vector<unsigned char>& vchCryptedSecret)
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto || cryptedLegacySeed.has_value()) {
        // Either wallet encryption is disabled, or the wallet already has an
        // existing legacy seed. In either case, don't allow a new seed.
        return false;
    } else {
        cryptedLegacySeed = std::make_pair(seedFp, vchCryptedSecret);
        return true;
    }
}

std::optional<HDSeed> CCryptoKeyStore::GetLegacyHDSeed() const {
    LOCK(cs_KeyStore);
    if (fUseCrypto) {
        if (cryptedLegacySeed.has_value()) {
            const auto cryptedPair = cryptedLegacySeed.value();
            return DecryptLegacyHDSeed(vMasterKey, cryptedPair.second, cryptedPair.first);
        } else {
            return std::nullopt;
        }
    } else {
        return CBasicKeyStore::GetLegacyHDSeed();
    }
}

//
// Transparent public keys
//

bool CCryptoKeyStore::AddKeyPubKey(const CKey& key, const CPubKey &pubkey)
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto)
        return CBasicKeyStore::AddKeyPubKey(key, pubkey);

    if (IsLocked())
        return false;

    std::vector<unsigned char> vchCryptedSecret;
    CKeyingMaterial vchSecret(key.begin(), key.end());
    if (!EncryptSecret(vMasterKey, vchSecret, pubkey.GetHash(), vchCryptedSecret))
        return false;

    return AddCryptedKey(pubkey, vchCryptedSecret);
}


bool CCryptoKeyStore::AddCryptedKey(const CPubKey &vchPubKey, const std::vector<unsigned char> &vchCryptedSecret)
{
    LOCK(cs_KeyStore);
    if (!SetCrypted())
        return false;

    mapCryptedKeys[vchPubKey.GetID()] = make_pair(vchPubKey, vchCryptedSecret);
    return true;
}

bool CCryptoKeyStore::GetKey(const CKeyID &address, CKey& keyOut) const
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto)
        return CBasicKeyStore::GetKey(address, keyOut);

    CryptedKeyMap::const_iterator mi = mapCryptedKeys.find(address);
    if (mi != mapCryptedKeys.end())
    {
        const CPubKey &vchPubKey = (*mi).second.first;
        const std::vector<unsigned char> &vchCryptedSecret = (*mi).second.second;
        return DecryptKey(vMasterKey, vchCryptedSecret, vchPubKey, keyOut);
    }
    return false;
}

bool CCryptoKeyStore::GetPubKey(const CKeyID &address, CPubKey& vchPubKeyOut) const
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto)
        return CBasicKeyStore::GetPubKey(address, vchPubKeyOut);

    CryptedKeyMap::const_iterator mi = mapCryptedKeys.find(address);
    if (mi != mapCryptedKeys.end())
    {
        vchPubKeyOut = (*mi).second.first;
        return true;
    }
    // Check for watch-only pubkeys
    return CBasicKeyStore::GetPubKey(address, vchPubKeyOut);
}

bool CCryptoKeyStore::AddPQKey(const CPQKey& key)
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto)
        return CBasicKeyStore::AddPQKey(key);

    if (IsLocked() || !key.IsValid())
        return false;

    CCryptedPQKey crypted;
    crypted.index = key.Index();
    crypted.pk = key.PubKey();
    CKeyingMaterial vchSecret(key.Seed().begin(), key.Seed().end());
    if (!EncryptSecret(vMasterKey, vchSecret, key.GetID().hash, crypted.cryptedSeed))
        return false;

    return AddCryptedPQKey(key.GetID(), crypted);
}

bool CCryptoKeyStore::AddCryptedPQKey(const CPQKeyID& id, const CCryptedPQKey& crypted)
{
    LOCK(cs_KeyStore);
    if (!SetCrypted())
        return false;

    mapCryptedPQKeys[id] = crypted;
    // A re-added record replaces the key: never serve a stale decrypted copy.
    mapDecryptedPQKeys.erase(id);
    return true;
}

bool CCryptoKeyStore::GetPQKey(const CPQKeyID& id, CPQKey& keyOut) const
{
    LOCK(cs_KeyStore);
    auto k2 = mapPQKey2.find(id);
    if (k2 != mapPQKey2.end()) {
        PQKeyMap::const_iterator ci = mapDecryptedPQKeys.find(id);
        if (ci != mapDecryptedPQKeys.end()) {
            keyOut = ci->second;
            return true;
        }
        CPQKey::Secret seed;
        if (k2->second.fCrypted) {
            if (vMasterKey.empty() || !DecryptPQKey2Seed(vMasterKey, id, k2->second.cryptedSeed, seed))
                return false;
        } else {
            seed = k2->second.seed;
        }
        ++nPQKeyDecrypts;
        CPQKey key;
        if (!MakePQKey2(id, k2->second.meta, seed, key))
            return false;
        // Cached only while the store can be locked again (Lock() clears the cache); a plain store rebuilds each time.
        if (fUseCrypto)
            mapDecryptedPQKeys[id] = key;
        keyOut = key;
        return true;
    }
    if (!fUseCrypto)
        return CBasicKeyStore::GetPQKey(id, keyOut);

    CryptedPQKeyMap::const_iterator mi = mapCryptedPQKeys.find(id);
    if (mi == mapCryptedPQKeys.end())
        return false;
    if (vMasterKey.empty())
        return false;
    PQKeyMap::const_iterator ci = mapDecryptedPQKeys.find(id);
    if (ci != mapDecryptedPQKeys.end()) {
        keyOut = ci->second;
        return true;
    }
    ++nPQKeyDecrypts;
    CPQKey key;
    if (!DecryptPQKey(vMasterKey, id, mi->second, key))
        return false;
    mapDecryptedPQKeys[id] = key;
    keyOut = key;
    return true;
}

bool CCryptoKeyStore::GetPQKeyInfo(const CPQKeyID& id, std::vector<unsigned char>& pkOut, uint32_t& indexOut) const
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto) {
        PQKeyMap::const_iterator mi = mapPQKeys.find(id);
        if (mi == mapPQKeys.end())
            return false;
        pkOut = mi->second.PubKey();
        indexOut = mi->second.Index();
        return true;
    }
    CryptedPQKeyMap::const_iterator mi = mapCryptedPQKeys.find(id);
    if (mi == mapCryptedPQKeys.end())
        return false;
    pkOut = mi->second.pk;
    indexOut = mi->second.index;
    return true;
}

bool CCryptoKeyStore::AddPQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const CPQKey::Secret& seed)
{
    LOCK(cs_KeyStore);
    if (!CheckPQKey2Seed(id, meta, seed))
        return false;
    if (!fUseCrypto)
        return LoadPlainPQKey2(id, meta, seed);
    if (IsLocked())
        return false;
    std::vector<unsigned char> crypted;
    CKeyingMaterial vchSecret(seed.begin(), seed.end());
    if (!EncryptSecret(vMasterKey, vchSecret, id.hash, crypted))
        return false;
    return AddCryptedPQKey2(id, meta, crypted);
}

bool CCryptoKeyStore::AddCryptedPQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const std::vector<unsigned char>& cryptedSeed)
{
    return LoadCryptedPQKey2(id, meta, cryptedSeed);
}

bool CCryptoKeyStore::LoadPlainPQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const CPQKey::Secret& seed)
{
    LOCK(cs_KeyStore);
    if (!IsKnownPQKey2(id.scheme, meta))
        return false;
    PQKey2Entry& e = mapPQKey2[id];
    e.meta = meta;
    e.fCrypted = false;
    e.seed = seed;
    e.cryptedSeed.clear();
    mapDecryptedPQKeys.erase(id);
    return true;
}

bool CCryptoKeyStore::LoadCryptedPQKey2(const CPQKeyID& id, const CPQKey2Meta& meta, const std::vector<unsigned char>& cryptedSeed)
{
    LOCK(cs_KeyStore);
    if (!IsKnownPQKey2(id.scheme, meta) || !SetCrypted())
        return false;
    PQKey2Entry& e = mapPQKey2[id];
    e.meta = meta;
    e.fCrypted = true;
    e.seed.clear();   // secure allocator: wiped
    e.cryptedSeed = cryptedSeed;
    mapDecryptedPQKeys.erase(id);
    return true;
}

bool CCryptoKeyStore::GetPQKey2Meta(const CPQKeyID& id, CPQKey2Meta& metaOut) const
{
    LOCK(cs_KeyStore);
    auto it = mapPQKey2.find(id);
    if (it == mapPQKey2.end())
        return false;
    metaOut = it->second.meta;
    return true;
}

bool CCryptoKeyStore::GetPQKey2Seed(const CPQKeyID& id, CPQKey::Secret& seedOut) const
{
    LOCK(cs_KeyStore);
    auto it = mapPQKey2.find(id);
    if (it == mapPQKey2.end())
        return false;
    if (!it->second.fCrypted) {
        seedOut = it->second.seed;
        return true;
    }
    return !vMasterKey.empty() && DecryptPQKey2Seed(vMasterKey, id, it->second.cryptedSeed, seedOut);
}

std::set<CPQKeyID> CCryptoKeyStore::GetPQKey2s(std::optional<uint8_t> role) const
{
    LOCK(cs_KeyStore);
    std::set<CPQKeyID> ids;
    for (const auto& e : mapPQKey2)
        if (!role.has_value() || e.second.meta.role == role.value())
            ids.insert(e.first);
    return ids;
}

std::set<CPQKeyID> CCryptoKeyStore::PlainPQKey2sInCryptedStore() const
{
    LOCK(cs_KeyStore);
    std::set<CPQKeyID> ids;
    if (!fUseCrypto)
        return ids;
    for (const auto& e : mapPQKey2)
        if (!e.second.fCrypted)
            ids.insert(e.first);
    return ids;
}

bool CCryptoKeyStore::EncryptPlainPQKey2s()
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto || vMasterKey.empty())
        return false;
    bool ok = true;
    for (const CPQKeyID& id : PlainPQKey2sInCryptedStore()) {
        const PQKey2Entry e = mapPQKey2[id];   // a copy: AddCryptedPQKey2 replaces the entry
        std::vector<unsigned char> crypted;
        CKeyingMaterial vchSecret(e.seed.begin(), e.seed.end());
        if (!EncryptSecret(vMasterKey, vchSecret, id.hash, crypted) || !AddCryptedPQKey2(id, e.meta, crypted))
            ok = false;
    }
    return ok;
}

//
// Sprout & Sapling keys
//

bool CCryptoKeyStore::AddSproutSpendingKey(const libzcash::SproutSpendingKey &sk)
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto)
        return CBasicKeyStore::AddSproutSpendingKey(sk);

    if (IsLocked())
        return false;

    std::vector<unsigned char> vchCryptedSecret;
    CSecureDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << sk;
    CKeyingMaterial vchSecret(ss.begin(), ss.end());
    auto address = sk.address();
    if (!EncryptSecret(vMasterKey, vchSecret, address.GetHash(), vchCryptedSecret))
        return false;

    return AddCryptedSproutSpendingKey(address, sk.receiving_key(), vchCryptedSecret);
}

bool CCryptoKeyStore::AddSaplingSpendingKey(
    const libzcash::SaplingExtendedSpendingKey &sk)
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto) {
        return CBasicKeyStore::AddSaplingSpendingKey(sk);
    }

    if (IsLocked()) {
        return false;
    }

    std::vector<unsigned char> vchCryptedSecret;
    CSecureDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << sk;
    CKeyingMaterial vchSecret(ss.begin(), ss.end());
    auto extfvk = sk.ToXFVK();
    if (!EncryptSecret(vMasterKey, vchSecret, extfvk.fvk.GetFingerprint(), vchCryptedSecret)) {
        return false;
    }

    return AddCryptedSaplingSpendingKey(extfvk, vchCryptedSecret);
}

bool CCryptoKeyStore::AddCryptedSproutSpendingKey(
    const libzcash::SproutPaymentAddress &address,
    const libzcash::ReceivingKey &rk,
    const std::vector<unsigned char> &vchCryptedSecret)
{
    LOCK(cs_KeyStore);
    if (!SetCrypted())
        return false;

    mapCryptedSproutSpendingKeys[address] = vchCryptedSecret;
    mapNoteDecryptors.insert(std::make_pair(address, ZCNoteDecryption(rk)));
    return true;
}

bool CCryptoKeyStore::AddCryptedSaplingSpendingKey(
    const libzcash::SaplingExtendedFullViewingKey &extfvk,
    const std::vector<unsigned char> &vchCryptedSecret)
{
    LOCK(cs_KeyStore);
    if (!SetCrypted()) {
        return false;
    }

    // if extfvk is not in SaplingFullViewingKeyMap, add it
    if (!CBasicKeyStore::AddSaplingFullViewingKey(extfvk)) {
        return false;
    }

    mapCryptedSaplingSpendingKeys[extfvk] = vchCryptedSecret;
    return true;
}

bool CCryptoKeyStore::GetSproutSpendingKey(const libzcash::SproutPaymentAddress &address, libzcash::SproutSpendingKey &skOut) const
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto)
        return CBasicKeyStore::GetSproutSpendingKey(address, skOut);

    CryptedSproutSpendingKeyMap::const_iterator mi = mapCryptedSproutSpendingKeys.find(address);
    if (mi != mapCryptedSproutSpendingKeys.end())
    {
        const std::vector<unsigned char> &vchCryptedSecret = (*mi).second;
        return DecryptSproutSpendingKey(vMasterKey, vchCryptedSecret, address, skOut);
    }
    return false;
}

bool CCryptoKeyStore::GetSaplingSpendingKey(
    const libzcash::SaplingExtendedFullViewingKey &extfvk,
    libzcash::SaplingExtendedSpendingKey &skOut) const
{
    LOCK(cs_KeyStore);
    if (!fUseCrypto)
        return CBasicKeyStore::GetSaplingSpendingKey(extfvk, skOut);

    for (auto entry : mapCryptedSaplingSpendingKeys) {
        if (entry.first == extfvk) {
            const std::vector<unsigned char> &vchCryptedSecret = entry.second;
            return DecryptSaplingSpendingKey(vMasterKey, vchCryptedSecret, entry.first, skOut);
        }
    }
    return false;
}

bool CCryptoKeyStore::EncryptKeys(CKeyingMaterial& vMasterKeyIn)
{
    {
        LOCK(cs_KeyStore);
        if (!mapCryptedKeys.empty() || fUseCrypto)
            return false;
        // A plain store has never cached a decrypted PQ key (only an unlocked crypted store does).
        assert(mapDecryptedPQKeys.empty());

        fUseCrypto = true;
        if (mnemonicSeed.has_value()) {
            {
                std::vector<unsigned char> vchCryptedSecret;
                // Use seed's fingerprint as IV
                // TODO: Handle this properly when we make encryption a supported feature
                auto seedFp = mnemonicSeed.value().Fingerprint();
                auto seedData = EncryptMnemonicSeed(mnemonicSeed.value());
                if (!EncryptSecret(vMasterKeyIn, seedData, seedFp, vchCryptedSecret)) {
                    return false;
                }
                // This will call into CWallet to store the crypted seed to disk
                if (!SetCryptedMnemonicSeed(seedFp, vchCryptedSecret)) {
                    return false;
                }
            }
            mnemonicSeed = std::nullopt;
        }
        if (yugenSeed.has_value()) {
            const uint256 fp = YugenSeedFingerprint(yugenSeed.value());
            std::vector<unsigned char> vchCryptedSecret;
            if (!EncryptSecret(vMasterKeyIn, yugenSeed.value(), fp, vchCryptedSecret)) {
                return false;
            }
            // This will call into CWallet to store the crypted seed to disk (and erase the plain record)
            if (!SetCryptedYugenSeed(fp, vchCryptedSecret)) {
                return false;
            }
            yugenSeed = std::nullopt;  // CKeyingMaterial: the secure allocator wipes it
        }
        if (legacySeed.has_value()) {
            {
                std::vector<unsigned char> vchCryptedSecret;
                // Use seed's fingerprint as IV
                // TODO: Handle this properly when we make encryption a supported feature
                auto seedFp = legacySeed.value().Fingerprint();
                if (!EncryptSecret(vMasterKeyIn, legacySeed.value().RawSeed(), seedFp, vchCryptedSecret)) {
                    return false;
                }
                // This will call into CWallet to store the crypted seed to disk
                if (!SetCryptedLegacyHDSeed(seedFp, vchCryptedSecret)) {
                    return false;
                }
            }
            legacySeed = std::nullopt;
        }
        for (KeyMap::value_type& mKey : mapKeys)
        {
            const CKey &key = mKey.second;
            CPubKey vchPubKey = key.GetPubKey();
            CKeyingMaterial vchSecret(key.begin(), key.end());
            std::vector<unsigned char> vchCryptedSecret;
            if (!EncryptSecret(vMasterKeyIn, vchSecret, vchPubKey.GetHash(), vchCryptedSecret)) {
                return false;
            }
            if (!AddCryptedKey(vchPubKey, vchCryptedSecret)) {
                return false;
            }
        }
        mapKeys.clear();
        for (const PQKeyMap::value_type& mPQKey : mapPQKeys)
        {
            const CPQKey& key = mPQKey.second;
            CCryptedPQKey crypted;
            crypted.index = key.Index();
            crypted.pk = key.PubKey();
            CKeyingMaterial vchSecret(key.Seed().begin(), key.Seed().end());
            if (!EncryptSecret(vMasterKeyIn, vchSecret, key.GetID().hash, crypted.cryptedSeed)) {
                return false;
            }
            if (!AddCryptedPQKey(key.GetID(), crypted)) {
                return false;
            }
        }
        mapPQKeys.clear();
        // The pqkey2 keys (00-integration.md §2.6), each through AddCryptedPQKey2 (CWallet writes "cpqkey2").
        for (const auto& k2 : std::map<CPQKeyID, PQKey2Entry>(mapPQKey2))
        {
            if (k2.second.fCrypted)
                continue;
            std::vector<unsigned char> crypted;
            CKeyingMaterial vchSecret(k2.second.seed.begin(), k2.second.seed.end());
            if (!EncryptSecret(vMasterKeyIn, vchSecret, k2.first.hash, crypted)) {
                return false;
            }
            if (!AddCryptedPQKey2(k2.first, k2.second.meta, crypted)) {
                return false;
            }
        }
        for (SproutSpendingKeyMap::value_type& mSproutSpendingKey : mapSproutSpendingKeys)
        {
            const libzcash::SproutSpendingKey &sk = mSproutSpendingKey.second;
            CSecureDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
            ss << sk;
            CKeyingMaterial vchSecret(ss.begin(), ss.end());
            libzcash::SproutPaymentAddress address = sk.address();
            std::vector<unsigned char> vchCryptedSecret;
            if (!EncryptSecret(vMasterKeyIn, vchSecret, address.GetHash(), vchCryptedSecret)) {
                return false;
            }
            if (!AddCryptedSproutSpendingKey(address, sk.receiving_key(), vchCryptedSecret)) {
                return false;
            }
        }
        mapSproutSpendingKeys.clear();
        //! Sapling key support
        for (SaplingSpendingKeyMap::value_type& mSaplingSpendingKey : mapSaplingSpendingKeys)
        {
            const auto &sk = mSaplingSpendingKey.second;
            CSecureDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
            ss << sk;
            CKeyingMaterial vchSecret(ss.begin(), ss.end());
            auto extfvk = sk.ToXFVK();
            std::vector<unsigned char> vchCryptedSecret;
            if (!EncryptSecret(vMasterKeyIn, vchSecret, extfvk.fvk.GetFingerprint(), vchCryptedSecret)) {
                return false;
            }
            if (!AddCryptedSaplingSpendingKey(extfvk, vchCryptedSecret)) {
                return false;
            }
        }
        mapSaplingSpendingKeys.clear();
    }
    return true;
}
