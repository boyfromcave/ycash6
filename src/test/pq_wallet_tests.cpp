// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The node wallet's post-quantum keys (docs/plans/yellowback-quantum-plan.md §4.5-§4.6, Q5;
// docs/plans/yellowback-quantum-spec.md §1.5, §2.1, §2.4, ruling A-12): HKDF-SHA256 seed
// derivation, CPQKey, the keystores (plain and encrypted), the walletdb records, GetNewPQKey,
// TX_PQPKH signing through ProduceSignature, size estimation, and the vault owner signer.

#include "base58.h"
#include "chainparams.h"
#include "consensus/upgrades.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "key_io.h"
#include "keystore.h"
#include "main.h"
#include "mempool_limit.h"
#include "policy/policy.h"
#include "pqkey.h"
#include "script/interpreter.h"
#include "script/pqshared.h"
#include "script/ismine.h"
#include "script/sign.h"
#include "script/standard.h"
#include "test/data/pq_wallet_vectors.json.h"
#include "test/test_bitcoin.h"
#include "util/strencodings.h"
#include "util/time.h"
#include "vault/template.h"
#include "wallet/asyncrpcoperation_common.h"
#include "wallet/crypter.h"
#include "wallet/db.h"
#include "wallet/wallet.h"
#include "wallet/walletdb.h"
#include "zcash/address/mnemonic.h"
#include "zcash/address/zip32.h"
#include "zip317.h"

#include <boost/test/unit_test.hpp>

#include <stdexcept>

#include "univalue.h"

typedef std::vector<unsigned char> valtype;

namespace {

/** The test HD seed: bytes 0x00..0x1f. */
RawHDSeed TestRawSeed()
{
    RawHDSeed s;
    for (int i = 0; i < 32; i++) s.push_back((unsigned char)i);
    return s;
}

CPQKey::Secret Sec(const std::string& hex)
{
    const valtype b = ParseHex(hex);
    return CPQKey::Secret(b.begin(), b.end());
}

std::string Hex(const CPQKey::Secret& s) { return HexStr(s.begin(), s.end()); }

// The A-12 golden vector, src/test/data/pq_wallet_vectors.json: written by the workspace-independent
// Python (qa/rpc-tests/test_framework/gen_pq_wallet_vectors.py: hmac/hashlib HKDF and PBKDF2, pq.py
// slh_keygen), byte-identical on both node lines and copied by clients (YEW core/tests/vectors/).
UniValue ReadWalletVectors()
{
    UniValue doc;
    const std::string text(json_tests::pq_wallet_vectors, json_tests::pq_wallet_vectors + sizeof(json_tests::pq_wallet_vectors));
    if (!doc.read(text))
        throw std::runtime_error("src/test/data/pq_wallet_vectors.json does not parse");
    return doc;
}

const UniValue& WalletVectors()
{
    static const UniValue doc = ReadWalletVectors();
    return doc;
}

/** The derived 48-byte seed of (scheme, index) in a section of the vector ("hdSeed" or "mnemonic"). */
std::string VectorSeed(const std::string& section, uint8_t scheme, uint32_t index)
{
    for (const UniValue& d : WalletVectors()[section]["derive"].getValues())
        if (d["scheme"].get_int() == scheme && d["index"].get_int() == (int)index)
            return d["seed"].get_str();
    throw std::runtime_error("pq_wallet_vectors.json: no derive entry");
}

/** The HD-seed vector (the seed 0x00..0x1f): derived seeds and the SLH-DSA key at index 0. */
const std::string SEED_1_0 = VectorSeed("hdSeed", 1, 0);
const std::string SEED_1_1 = VectorSeed("hdSeed", 1, 1);
const std::string SEED_2_0 = VectorSeed("hdSeed", 2, 0);
const std::string PK_1_0 = WalletVectors()["hdSeed"]["slh"]["pk"].get_str();
const std::string KEYHASH_1_0 = WalletVectors()["hdSeed"]["slh"]["keyhash"].get_str();

CPQKey DerivedFrom(const RawHDSeed& raw, uint8_t scheme, uint32_t index)
{
    CPQKey k;
    BOOST_REQUIRE(k.Set(scheme, DerivePQSeed(raw.data(), raw.size(), scheme, index), index));
    return k;
}

/** 6.20.0: the wallet's seed is a BIP39 MnemonicSeed; the test wallet's is the one with entropy 0x00..0x1f,
 *  and its IKM is that mnemonic's 64-byte raw seed (quantum spec, Q5 as implemented). */
MnemonicSeed TestMnemonicSeed()
{
    std::optional<MnemonicSeed> m = MnemonicSeed::FromEntropy(TestRawSeed(), Params().BIP44CoinType());
    BOOST_REQUIRE(m.has_value());
    return m.value();
}

CPQKey WalletDerived(uint8_t scheme, uint32_t index)
{
    return DerivedFrom(TestMnemonicSeed().RawSeed(), scheme, index);
}

CPQKey Derived(uint8_t scheme, uint32_t index)
{
    const RawHDSeed raw = TestRawSeed();
    CPQKey k;
    BOOST_REQUIRE(k.Set(scheme, DerivePQSeed(raw.data(), raw.size(), scheme, index), index));
    return k;
}

/** A crypto keystore whose encryption entry points the tests can call. */
class TestCryptoKeyStore : public CCryptoKeyStore
{
public:
    bool EncryptKeys(CKeyingMaterial& k) { return CCryptoKeyStore::EncryptKeys(k); }
    bool Unlock(const CKeyingMaterial& k) { return CCryptoKeyStore::Unlock(k); }
};

CKeyingMaterial MasterKey(unsigned char b) { return CKeyingMaterial(32, b); }

CMutableTransaction SpendTx(const CScript& to, CAmount value)
{
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0x77"), 0), CScript(), CTxIn::SEQUENCE_FINAL));
    mtx.vout.push_back(CTxOut(value, to));
    return mtx;
}

/** 6.20.0: precomputed data for a one-input v4 spend of `spk` (signers and checkers take it on this line). */
PrecomputedTransactionData TxData6(const CMutableTransaction& mtx, CAmount amount, const CScript& spk)
{
    return PrecomputedTransactionData(CTransaction(mtx), std::vector<CTxOut>(mtx.vin.size(), CTxOut(amount, spk)));
}

const unsigned int VAULT_FLAGS = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_VAULT | SCRIPT_VERIFY_PQ;

uint32_t VaultBranch() { return NetworkUpgradeInfo[Consensus::UPGRADE_VAULT].nBranchId; }

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_wallet_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(hkdf_rfc5869)
{
    // RFC 5869 A.1 (salt and info) and A.3 (empty salt and info), SHA-256.
    const valtype ikm(22, 0x0b);
    valtype salt, info, out(42);
    for (int i = 0; i <= 0x0c; i++) salt.push_back((unsigned char)i);
    for (int i = 0xf0; i <= 0xf9; i++) info.push_back((unsigned char)i);
    HKDF_SHA256(salt.data(), salt.size(), ikm.data(), ikm.size(), info.data(), info.size(), out.data(), out.size());
    BOOST_CHECK_EQUAL(HexStr(out), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    HKDF_SHA256(nullptr, 0, ikm.data(), ikm.size(), nullptr, 0, out.data(), out.size());
    BOOST_CHECK_EQUAL(HexStr(out), "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
}

BOOST_AUTO_TEST_CASE(wallet_vectors_json)
{
    // Every section of pq_wallet_vectors.json: the IKM's derived seeds, and the SLH-DSA key at index 0
    // (pk and key hash). "hdSeed" is this line's wallet IKM (the 32-byte HD seed); "mnemonic" is the
    // 64-byte BIP39 seed the 6.20.0 line and YEW use, whose HKDF part this line reproduces from the IKM bytes.
    const UniValue& doc = WalletVectors();
    BOOST_CHECK_EQUAL(doc["format"].get_str(), "ycash-pq-wallet-vectors-1");
    BOOST_CHECK_EQUAL(doc["info"].get_str(), std::string(PQ_SEED_INFO));
    BOOST_CHECK_EQUAL(ParseHex(doc["hdSeed"]["ikm"].get_str()).size(), 32U);
    const RawHDSeed raw = TestRawSeed();
    BOOST_CHECK(ParseHex(doc["hdSeed"]["ikm"].get_str()) == valtype(raw.begin(), raw.end()));
    BOOST_CHECK_EQUAL(ParseHex(doc["mnemonic"]["ikm"].get_str()).size(), 64U);
    // 6.20.0: this line's wallet IKM is the mnemonic one. The test wallet's seed (entropy 0x00..0x1f) is
    // the vector's phrase, and its raw seed the vector's IKM; so a 24-word English phrase without a
    // passphrase derives the same PQ keys here as in YEW (which replays the same section).
    BOOST_CHECK_EQUAL(doc["mnemonic"]["entropy"].get_str(), HexStr(raw.begin(), raw.end()));
    const MnemonicSeed ms = TestMnemonicSeed();
    BOOST_CHECK_EQUAL(std::string(ms.GetMnemonic().begin(), ms.GetMnemonic().end()), doc["mnemonic"]["phrase"].get_str());
    const RawHDSeed msRaw = ms.RawSeed();
    BOOST_CHECK_EQUAL(HexStr(msRaw.begin(), msRaw.end()), doc["mnemonic"]["ikm"].get_str());
    BOOST_CHECK(WalletDerived(1, 0).GetID() == CPQKeyID(1, uint256(ParseHex(doc["mnemonic"]["slh"]["keyhash"].get_str()))));
    int n = 0;
    for (const std::string section : {"hdSeed", "mnemonic"}) {
        const UniValue& s = doc[section];
        const valtype ikm = ParseHex(s["ikm"].get_str());
        for (const UniValue& d : s["derive"].getValues()) {
            const uint8_t scheme = (uint8_t)d["scheme"].get_int();
            const uint32_t index = (uint32_t)d["index"].get_int();
            BOOST_CHECK_EQUAL(Hex(DerivePQSeed(ikm.data(), ikm.size(), scheme, index)), d["seed"].get_str());
            CPQKey k;
            BOOST_CHECK(k.Set(scheme, Sec(d["seed"].get_str()), index));
            n++;
        }
        CPQKey slh;
        BOOST_REQUIRE(slh.Set(1, DerivePQSeed(ikm.data(), ikm.size(), 1, s["slh"]["index"].get_int()), 0));
        BOOST_CHECK_EQUAL(HexStr(slh.PubKey()), s["slh"]["pk"].get_str());
        BOOST_CHECK(slh.GetID() == CPQKeyID(1, uint256(ParseHex(s["slh"]["keyhash"].get_str()))));
    }
    BOOST_CHECK_EQUAL(n, 8);   // a silently shrunk file fails
}

BOOST_AUTO_TEST_CASE(derivation_vector)
{
    // A-12: HKDF-SHA256(IKM = HD seed, salt = "", info = "Ycash PQ key" || scheme || index_be32, L = 48).
    const RawHDSeed raw = TestRawSeed();
    BOOST_CHECK_EQUAL(Hex(DerivePQSeed(raw.data(), raw.size(), 1, 0)), SEED_1_0);
    BOOST_CHECK_EQUAL(Hex(DerivePQSeed(raw.data(), raw.size(), 1, 1)), SEED_1_1);
    BOOST_CHECK_EQUAL(Hex(DerivePQSeed(raw.data(), raw.size(), 2, 0)), SEED_2_0);
    BOOST_CHECK_EQUAL(DerivePQSeed(raw.data(), raw.size(), 1, 0).size(), 48U);

    const CPQKey k = Derived(pq::SCHEME_SLH_DSA_SHA2_128S, 0);
    BOOST_CHECK_EQUAL(HexStr(k.PubKey()), PK_1_0);
    BOOST_CHECK(k.GetID() == CPQKeyID(1, uint256(ParseHex(KEYHASH_1_0))));
    BOOST_CHECK_EQUAL(k.SecretKey().size(), pq::SecretKeySize(1));
    BOOST_CHECK_EQUAL(k.Index(), 0U);
    // deterministic: the same seed gives the same key, another index another key
    BOOST_CHECK(Derived(1, 0) == k);
    BOOST_CHECK(Derived(1, 1).GetID() != k.GetID());

    const CPQKey f = Derived(pq::SCHEME_FN_DSA_512, 0);
    BOOST_CHECK_EQUAL(f.PubKey().size(), 897U);
    BOOST_CHECK_EQUAL(f.SecretKey().size(), pq::SecretKeySize(2));
    BOOST_CHECK(f.GetID() == CPQKeyID(2, pq::KeyHash(2, f.PubKey())));
    BOOST_CHECK(Derived(2, 0).GetID() == f.GetID());   // Falcon keygen from the seed is deterministic here

    // both schemes sign and verify
    const uint256 msg = uint256S("0x1234");
    for (const CPQKey* key : {&k, &f}) {
        valtype sig;
        BOOST_REQUIRE(key->Sign(msg, sig));
        BOOST_CHECK_EQUAL(sig.size(), pq::SigSize(key->Scheme()));
        BOOST_CHECK(pq::Verify(key->Scheme(), key->PubKey(), sig, msg));
    }

    // refused: an unknown scheme, a short seed
    CPQKey bad;
    BOOST_CHECK(!bad.Set(3, Sec(SEED_1_0)));
    BOOST_CHECK(!bad.Set(1, Sec("00")));
    BOOST_CHECK(!bad.IsValid());
}

BOOST_AUTO_TEST_CASE(basic_keystore)
{
    CBasicKeyStore ks;
    const CPQKey a = Derived(1, 0), b = Derived(2, 0);
    BOOST_CHECK(!ks.HavePQKey(a.GetID()));
    BOOST_CHECK(!ks.AddPQKey(CPQKey()));
    BOOST_CHECK(ks.AddPQKey(a));
    BOOST_CHECK(ks.AddPQKey(b));
    BOOST_CHECK(ks.HavePQKey(a.GetID()) && ks.HavePQKey(b.GetID()));
    BOOST_CHECK_EQUAL(ks.GetPQKeys().size(), 2U);
    CPQKey out;
    BOOST_CHECK(ks.GetPQKey(b.GetID(), out) && out == b);
    valtype pk;
    BOOST_CHECK(ks.GetPQPubKey(a.GetID(), pk) && pk == a.PubKey());
    // the same hash under the other scheme is another key
    BOOST_CHECK(!ks.HavePQKey(CPQKeyID(2, a.GetID().hash)));
    // IsMine: TX_PQPKH of a held key is spendable, of another key not
    BOOST_CHECK_EQUAL(IsMine(ks, GetScriptForDestination(a.GetID())), ISMINE_SPENDABLE);
    BOOST_CHECK_EQUAL(IsMine(ks, GetScriptForDestination(CTxDestination(a.GetID()))), ISMINE_SPENDABLE);
    BOOST_CHECK_EQUAL(IsMine(ks, GetScriptForDestination(Derived(1, 1).GetID())), ISMINE_NO);
    // A V whose owner the keystore holds stays out of IsMine (spent through the vault RPCs only).
    vault::VaultParams vp;
    vp.tag = {'T', 'E', 'S', 'T'};
    vp.setId = vp.cancelSetId = uint256S("0x80");
    vp.delay = 5;
    vp.ownerHeight = 1000;
    vp.owner = a.GetID();
    const CScript v = vault::BuildVault(vp);
    BOOST_REQUIRE(!v.empty());
    BOOST_CHECK_EQUAL(IsMine(ks, v), ISMINE_NO);
}

BOOST_AUTO_TEST_CASE(crypto_keystore)
{
    TestCryptoKeyStore ks;
    const CPQKey a = Derived(1, 0), b = Derived(1, 1);
    BOOST_REQUIRE(ks.AddPQKey(a));
    CKeyingMaterial mk = MasterKey(0x42);
    BOOST_REQUIRE(ks.EncryptKeys(mk));
    BOOST_CHECK(ks.IsCrypted());
    BOOST_CHECK(ks.HavePQKey(a.GetID()));
    BOOST_CHECK_EQUAL(ks.GetPQKeys().size(), 1U);
    BOOST_REQUIRE(ks.Unlock(mk));
    CPQKey out;
    BOOST_CHECK(ks.GetPQKey(a.GetID(), out) && out == a);
    // a key added while encrypted and unlocked is stored encrypted
    BOOST_CHECK(ks.AddPQKey(b));
    BOOST_CHECK(ks.GetPQKey(b.GetID(), out) && out == b);
    valtype pk;
    uint32_t index = 0;
    BOOST_CHECK(ks.GetPQKeyInfo(b.GetID(), pk, index) && pk == b.PubKey() && index == 1);
    // locked: the public part stays readable, the secret does not, and no key can be added
    BOOST_REQUIRE(ks.Lock());
    BOOST_CHECK(ks.HavePQKey(b.GetID()));
    BOOST_CHECK(ks.GetPQPubKey(b.GetID(), pk) && pk == b.PubKey());
    BOOST_CHECK(!ks.GetPQKey(b.GetID(), out));
    BOOST_CHECK(!ks.AddPQKey(Derived(1, 2)));
    // a wrong master key does not unlock
    BOOST_CHECK(!ks.Unlock(MasterKey(0x43)));
    BOOST_CHECK(ks.Unlock(mk));
    BOOST_CHECK(ks.GetPQKey(a.GetID(), out) && out == a);
}

BOOST_AUTO_TEST_CASE(crypto_keystore_decrypt_cache)
{
    // Audit 02/PQ-4: an encrypted, unlocked store rebuilds a PQ key (pq::KeyGen) once per unlock, then
    // serves it from mapDecryptedPQKeys; Lock() clears the cache; a re-added record is never served stale.
    TestCryptoKeyStore ks;
    const CPQKey a = Derived(1, 0), b = Derived(2, 0), c = Derived(2, 1);
    BOOST_REQUIRE(ks.AddPQKey(a) && ks.AddPQKey(b) && ks.AddPQKey(c));
    CKeyingMaterial mk = MasterKey(0x42);
    BOOST_REQUIRE(ks.EncryptKeys(mk));
    BOOST_CHECK_EQUAL(ks.DecryptedPQKeyCount(), 0U);
    // the first unlock checks every key and keeps the keys it rebuilt
    BOOST_REQUIRE(ks.Unlock(mk));
    BOOST_CHECK_EQUAL(ks.DecryptedPQKeyCount(), 3U);
    BOOST_CHECK_EQUAL(ks.PQKeyDecryptCount(), 3U);
    // (b) locked: the cache is empty and no secret is served
    BOOST_REQUIRE(ks.Lock());
    BOOST_CHECK_EQUAL(ks.DecryptedPQKeyCount(), 0U);
    CPQKey out;
    BOOST_CHECK(!ks.GetPQKey(a.GetID(), out));
    BOOST_CHECK(!ks.GetPQKey(b.GetID(), out));
    // (c) a wrong master key leaves the cache empty
    BOOST_CHECK(!ks.Unlock(MasterKey(0x43)));
    BOOST_CHECK_EQUAL(ks.DecryptedPQKeyCount(), 0U);
    // a thoroughly-checked unlock rebuilds one key, which it keeps
    BOOST_REQUIRE(ks.Unlock(mk));
    BOOST_CHECK_EQUAL(ks.DecryptedPQKeyCount(), 1U);
    const uint64_t before = ks.PQKeyDecryptCount();
    // (a) the first GetPQKey of each key rebuilds it (two of three: one came with the unlock), the second
    // is served from the cache: equal keys, no further decryption
    for (const CPQKey* k : {&a, &b, &c}) {
        CPQKey first, second;
        BOOST_CHECK(ks.GetPQKey(k->GetID(), first) && first == *k);
        BOOST_CHECK(ks.GetPQKey(k->GetID(), second) && second == *k && first == second);
    }
    BOOST_CHECK_EQUAL(ks.DecryptedPQKeyCount(), 3U);
    BOOST_CHECK_EQUAL(ks.PQKeyDecryptCount(), before + 2);
    const int64_t t0 = GetTimeMicros();
    BOOST_CHECK(ks.GetPQKey(a.GetID(), out) && out == a);
    BOOST_TEST_MESSAGE("cached GetPQKey (SLH-DSA): " << (GetTimeMicros() - t0) << " us");
    BOOST_CHECK_EQUAL(ks.PQKeyDecryptCount(), before + 2);
    // (d) a key added while unlocked is served; re-adding a record drops its cached copy
    const CPQKey d = Derived(2, 2);
    BOOST_REQUIRE(ks.AddPQKey(d));
    BOOST_CHECK(ks.GetPQKey(d.GetID(), out) && out == d);
    BOOST_CHECK_EQUAL(ks.PQKeyDecryptCount(), before + 3);
    BOOST_REQUIRE(ks.AddPQKey(b));
    BOOST_CHECK_EQUAL(ks.DecryptedPQKeyCount(), 3U);
    BOOST_CHECK(ks.GetPQKey(b.GetID(), out) && out == b);
    BOOST_CHECK_EQUAL(ks.PQKeyDecryptCount(), before + 4);
    BOOST_CHECK_EQUAL(ks.DecryptedPQKeyCount(), 4U);
    BOOST_REQUIRE(ks.Lock());
    BOOST_CHECK_EQUAL(ks.DecryptedPQKeyCount(), 0U);
    BOOST_CHECK(!ks.GetPQKey(d.GetID(), out));
}

BOOST_AUTO_TEST_CASE(pqpkh_sign_and_size)
{
    // TX_PQPKH through ProduceSignature/SignSignature: the pushes of spec §2.1, verified under the vault
    // flags; STANDARD flags alone make OP_CHECKPQSIG a bad opcode (spec §5.2).
    const uint32_t branch = VaultBranch();
    const CAmount amount = 3 * COIN;
    for (uint8_t scheme : {pq::SCHEME_SLH_DSA_SHA2_128S, pq::SCHEME_FN_DSA_512}) {
        CBasicKeyStore ks;
        const CPQKey key = Derived(scheme, 7);
        BOOST_REQUIRE(ks.AddPQKey(key));
        const CScript spk = GetScriptForDestination(key.GetID());
        BOOST_CHECK_EQUAL(spk.size(), 35U);
        const unsigned int flags = VAULT_FLAGS | (scheme == pq::SCHEME_FN_DSA_512 ? SCRIPT_VERIFY_PQ_FALCON : 0);
        const size_t expected = scheme == pq::SCHEME_SLH_DSA_SHA2_128S ? 7938 : 1577;   // spec §2.1

        CMutableTransaction mtx = SpendTx(CScript() << OP_TRUE, amount - 1000);
        BOOST_CHECK(!SignSignature(ks, spk, mtx, TxData6(mtx, amount, spk), 0, amount, SIGHASH_ALL, branch));   // STANDARD only: bad opcode
        BOOST_CHECK(SignSignature(ks, spk, mtx, TxData6(mtx, amount, spk), 0, amount, SIGHASH_ALL, branch, flags));
        BOOST_CHECK_EQUAL(mtx.vin[0].scriptSig.size(), expected);
        BOOST_CHECK(mtx.vin[0].scriptSig.IsPushOnly());
        const CTransaction tx(mtx);
        ScriptError err;
        BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, spk, flags, TransactionSignatureChecker(&tx, TxData6(mtx, amount, spk), 0, amount), branch, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
        BOOST_CHECK(IsPQInputScript(spk));

        // size estimation: the dummy creator makes a scriptSig of exactly the signed size
        SignatureData dummy;
        BOOST_CHECK(ProduceSignature(DummySignatureCreator(&ks), spk, dummy, branch, flags));
        BOOST_CHECK_EQUAL(dummy.scriptSig.size(), expected);
        // a PQ key the keystore does not hold cannot be dummy-signed or signed
        CBasicKeyStore empty;
        BOOST_CHECK(!ProduceSignature(DummySignatureCreator(&empty), spk, dummy, branch, flags));
        CMutableTransaction m2 = SpendTx(CScript() << OP_TRUE, amount - 1000);
        BOOST_CHECK(!SignSignature(empty, spk, m2, TxData6(m2, amount, spk), 0, amount, SIGHASH_ALL, branch, flags));
    }
    // Falcon without SCRIPT_VERIFY_PQ_FALCON does not pass the signer's own check
    CBasicKeyStore ks;
    const CPQKey f = Derived(2, 0);
    BOOST_REQUIRE(ks.AddPQKey(f));
    CMutableTransaction mtx = SpendTx(CScript() << OP_TRUE, 1000);
    BOOST_CHECK(!SignSignature(ks, GetScriptForDestination(f.GetID()), mtx, TxData6(mtx, 2000, GetScriptForDestination(f.GetID())), 0, 2000, SIGHASH_ALL, VaultBranch(), VAULT_FLAGS));
    BOOST_CHECK(!IsPQInputScript(GetScriptForDestination(CKeyID())));
}

BOOST_AUTO_TEST_CASE(vault_owner_signer)
{
    // SignPQOwnerSpend: selector 2 of a V with a wallet SLH-DSA owner (7,939 bytes, spec §1.5), and the
    // refusals: a key the keystore lacks, a selector other than 2 / 3, nLockTime below ownerHeight.
    const uint32_t branch = VaultBranch();
    const CAmount amount = 5 * COIN;
    for (uint8_t scheme : {pq::SCHEME_SLH_DSA_SHA2_128S, pq::SCHEME_FN_DSA_512}) {
        CBasicKeyStore ks;
        const CPQKey key = Derived(scheme, 3);
        BOOST_REQUIRE(ks.AddPQKey(key));
        vault::VaultParams vp;
        vp.tag = {'T', 'E', 'S', 'T'};
        vp.setId = vp.cancelSetId = uint256S("0x80");
        vp.delay = 5;
        vp.ownerHeight = 1000;
        vp.owner = key.GetID();
        const CScript v = vault::BuildVault(vp);
        BOOST_REQUIRE(!v.empty());
        const unsigned int flags = VAULT_FLAGS | (scheme == pq::SCHEME_FN_DSA_512 ? SCRIPT_VERIFY_PQ_FALCON : 0);

        CMutableTransaction mtx = SpendTx(GetScriptForDestination(CKeyID()), amount - 10000);
        mtx.vin[0].nSequence = CTxIn::SEQUENCE_FINAL - 1;
        mtx.nLockTime = (uint32_t)vp.ownerHeight;
        ScriptError err;
        BOOST_CHECK(SignPQOwnerSpend(ks, key.GetID(), v, mtx, 0, amount, 2, branch, flags, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(mtx.vin[0].scriptSig.size(), scheme == pq::SCHEME_SLH_DSA_SHA2_128S ? 7939U : 1578U);
        auto sel = vault::ParseSelector(mtx.vin[0].scriptSig);
        BOOST_CHECK(sel && *sel == vault::SEL_OWNER);
        const CTransaction tx(mtx);
        BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, v, flags, TransactionSignatureChecker(&tx, TxData6(mtx, amount, v), 0, amount), branch, &err));

        BOOST_CHECK(!SignPQOwnerSpend(ks, key.GetID(), v, mtx, 0, amount, 1, branch, flags, &err));
        BOOST_CHECK(!SignPQOwnerSpend(ks, Derived(scheme, 4).GetID(), v, mtx, 0, amount, 2, branch, flags, &err));
        CMutableTransaction early = mtx;
        early.nLockTime = (uint32_t)vp.ownerHeight - 1;
        BOOST_CHECK(!SignPQOwnerSpend(ks, key.GetID(), v, early, 0, amount, 2, branch, flags, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_UNSATISFIED_LOCKTIME);
        // without the vault flags the signer's check fails (OP_CHECKPQSIG is a bad opcode)
        BOOST_CHECK(!SignPQOwnerSpend(ks, key.GetID(), v, mtx, 0, amount, 2, branch, STANDARD_SCRIPT_VERIFY_FLAGS, &err));
    }
}

BOOST_AUTO_TEST_CASE(pq_size_fee)
{
    // max(floor, -pqfeerate x size) (quantum plan §4.5); the default rate is 1x the 100 zat/kB relay floor.
    const CFeeRate saved = pqFeeRate;
    SetAttestedFeePrice(std::nullopt);                                  // D-Q-23 (b): no attested price, the -pqfeerate fallback
    pqFeeRate = CFeeRate(100);
    BOOST_CHECK_EQUAL(PQSizeFee(LEGACY_DEFAULT_FEE, 8100), LEGACY_DEFAULT_FEE);     // 810 < 1,000 (C-5)
    pqFeeRate = CFeeRate(1000);
    BOOST_CHECK_EQUAL(PQSizeFee(LEGACY_DEFAULT_FEE, 8100), 8100);
    BOOST_CHECK_EQUAL(PQSizeFee(10000, 8100), 10000);
    pqFeeRate = saved;
}

BOOST_AUTO_TEST_CASE(pq_zip317_low_fee_penalty)
{
    // Audit 04/N-1: a post-quantum spend paying less than its ZIP-317 conventional fee (ycash-dd's former wallet fee,
    // 1,000 zat) carries LOW_FEE_PENALTY in its ZIP-401 eviction weight, so the limiter ranks it first for eviction
    // under -mempooltxcostlimit pressure; at the conventional fee it carries none.
    for (uint8_t scheme : {pq::SCHEME_SLH_DSA_SHA2_128S, pq::SCHEME_FN_DSA_512}) {
        CMutableTransaction mtx;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
        mtx.vin[0].scriptSig = PQScriptSig(valtype(pq::SigSize(scheme) + 1, 0), valtype(pq::PubKeySize(scheme), 0));
        mtx.vout.push_back(CTxOut(1000, GetScriptForDestination(CKeyID())));
        const CTransaction tx(mtx);
        const CAmount conventional = tx.GetConventionalFee();
        BOOST_CHECK_EQUAL(conventional, 500 * (CAmount)((PQSpendInputSize(scheme) + 149) / 150));
        BOOST_CHECK_GT(conventional, 1000);
        const auto low = MempoolCostAndEvictionWeight(tx, 1000);
        const auto paid = MempoolCostAndEvictionWeight(tx, conventional);
        BOOST_CHECK_EQUAL(low.first, paid.first);
        BOOST_CHECK_EQUAL(low.second, low.first + LOW_FEE_PENALTY);
        BOOST_CHECK_EQUAL(paid.second, paid.first);
    }
}

// Beta7 (shared-signatures.md SS-4): the wallet's pricing of shared signature groups.
BOOST_AUTO_TEST_CASE(pq_shared_members_and_prices)
{
    CPQKey a, b;
    BOOST_REQUIRE(a.Set(pq::SCHEME_FN_DSA_512, CPQKey::Secret(pq::SeedSize(pq::SCHEME_FN_DSA_512), 1), 0));
    BOOST_REQUIRE(b.Set(pq::SCHEME_SLH_DSA_SHA2_128S, CPQKey::Secret(pq::SeedSize(pq::SCHEME_SLH_DSA_SHA2_128S), 2), 0));
    const CScript sa = GetScriptForDestination(CTxDestination(a.GetID())), sb = GetScriptForDestination(CTxDestination(b.GetID()));
    const CScript p2pkh = GetScriptForDestination(CKeyID());
    BOOST_CHECK(PQSharedMembers({}).empty());
    BOOST_CHECK(PQSharedMembers({sa, sb, sa, p2pkh, p2pkh, sa, sb}) ==
                (std::vector<bool>{false, false, true, false, false, true, true}));

    // A further coin is priced at 41 bytes: one ZIP-317 action at most, far below a full input.
    for (uint8_t scheme : {pq::SCHEME_SLH_DSA_SHA2_128S, pq::SCHEME_FN_DSA_512}) {
        const CAmount further = PQInputMarginalFee(scheme, true);
        BOOST_CHECK_EQUAL(further, std::max(PlainPQFeeRate().GetFee(PQ_SHARED_MEMBER_INPUT_SIZE), MARGINAL_FEE));
        BOOST_CHECK_LT(further, PQInputMarginalFee(scheme));
        BOOST_CHECK_EQUAL(PQInputMarginalFee(scheme), PQInputMarginalFee(scheme, false));
    }

    // PolicySigOps: a member counts no sigop; the same coins signed one by one count 20 each.
    CMutableTransaction m;
    m.fOverwintered = true;
    m.nVersion = SAPLING_TX_VERSION;
    m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    m.vout.push_back(CTxOut(1000, p2pkh));
    const CScript fullA = PQScriptSig(valtype(pq::SigSize(pq::SCHEME_FN_DSA_512) + 1, 0), valtype(pq::PubKeySize(pq::SCHEME_FN_DSA_512), 0));
    const std::vector<CScript> prev = {sa, sa, sa, p2pkh};
    for (size_t i = 0; i < prev.size(); i++) m.vin.push_back(CTxIn(COutPoint(uint256S("05"), i), fullA));
    m.vin[3].scriptSig = CScript() << OP_1;
    BOOST_CHECK_EQUAL(PolicySigOps(CTransaction(m), prev), 3 * pq::SIGOP_COST + 1);
    m.vin[1].scriptSig.clear();
    m.vin[2].scriptSig.clear();
    BOOST_CHECK_EQUAL(PolicySigOps(CTransaction(m), prev), pq::SIGOP_COST + 1);
    // A malformed group (an empty first input) has no members: nothing is discounted.
    std::swap(m.vin[0].scriptSig, m.vin[1].scriptSig);
    BOOST_CHECK_EQUAL(PolicySigOps(CTransaction(m), prev), 3 * pq::SIGOP_COST + 1);
}

BOOST_AUTO_TEST_CASE(pq_share_sigs_switch)
{
    const int NEVER = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
    // Mainnet: PQREADY has no height, so the wallet never shares.
    BOOST_CHECK(!PQShareSigs(1));
    BOOST_CHECK(!PQShareSigs(10000000));
    SelectParams(CBaseChainParams::REGTEST);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 10);
    BOOST_CHECK(!PQShareSigs(9));
    BOOST_CHECK(PQShareSigs(10));
    UpdateRegtestPQFeatures(NEVER, 20, 0);          // -pqfeaturesuseheight=20
    BOOST_CHECK(!PQShareSigs(19));
    BOOST_CHECK(PQShareSigs(20));
    mapArgs["-pqsharesigs"] = "0";
    BOOST_CHECK(!PQShareSigs(20));
    mapArgs.erase("-pqsharesigs");
    BOOST_CHECK(PQShareSigs(20));
    UpdateRegtestPQFeatures(NEVER, 0, 0);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, NEVER);
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(pq_wallet_db_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(wallet_derivation_and_walletdb)
{
    // GetNewPQKey derives from the wallet's HD seed (index 0, 1, ...), writes "pqkey", and a reloaded
    // wallet holds the same keys and continues at the next index; after EncryptWallet the records are
    // "cpqkey", a reloaded encrypted wallet holds them, and a locked wallet cannot derive or sign.
    bitdb.MakeMock();
    const std::string file = "pq_wallet_test.dat";
    CPQKeyID k0, k1, k2, f0;
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        CPQKeyID none;
        BOOST_CHECK(!w.GetNewPQKey(1, none));                 // no HD seed yet
        BOOST_REQUIRE(w.SetMnemonicSeed(TestMnemonicSeed()));   // 6.20.0: the mnemonic seed
        BOOST_CHECK(!w.GetNewPQKey(3, none));                 // unknown scheme
        BOOST_REQUIRE(w.GetNewPQKey(1, k0));
        BOOST_REQUIRE(w.GetNewPQKey(1, k1));
        BOOST_REQUIRE(w.GetNewPQKey(2, f0));
        BOOST_CHECK(k0 == WalletDerived(1, 0).GetID());   // 6.20.0: IKM = the mnemonic raw seed (the HD-seed vector is ycash-dd's)
        BOOST_CHECK(k1 == WalletDerived(1, 1).GetID());
        BOOST_CHECK(f0 == WalletDerived(2, 0).GetID());
        // 6.20.0 (review B I-2): the issued keys and PQ_KEY_LOOKAHEAD more per scheme
        BOOST_CHECK_EQUAL(w.mapPQIssued[1], 2U);
        BOOST_CHECK_EQUAL(w.mapPQIssued[2], 1U);
        BOOST_CHECK_EQUAL(w.GetPQKeys().size(), 2U + PQ_KEY_LOOKAHEAD + 1U + PQ_KEY_LOOKAHEAD);
        BOOST_CHECK(w.mapPQKeyCreateTime.count(k0));
    }
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        BOOST_CHECK(w.HavePQKey(k0) && w.HavePQKey(k1) && w.HavePQKey(f0));
        CPQKey key;
        BOOST_CHECK(w.GetPQKey(k1, key) && key == WalletDerived(1, 1) && key.Index() == 1);
        BOOST_REQUIRE(w.GetNewPQKey(1, k2));
        BOOST_CHECK(k2 == WalletDerived(1, 2).GetID());             // continues after the stored indices
        BOOST_REQUIRE(w.EncryptWallet(SecureString("pq-pass")));
        BOOST_CHECK(w.IsCrypted() && w.IsLocked());
        BOOST_CHECK(w.HavePQKey(k2));
        BOOST_CHECK(!w.GetPQKey(k2, key));
        CPQKeyID none;
        BOOST_CHECK(!w.GetNewPQKey(1, none));                 // locked
    }
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        BOOST_CHECK(w.IsCrypted() && w.IsLocked());
        BOOST_CHECK(w.HavePQKey(k0) && w.HavePQKey(k1) && w.HavePQKey(k2) && w.HavePQKey(f0));
        CPQKey key;
        BOOST_CHECK(!w.GetPQKey(k0, key));
        BOOST_REQUIRE(w.Unlock(SecureString("pq-pass")));
        BOOST_CHECK(w.GetPQKey(k0, key) && key == WalletDerived(1, 0));
        BOOST_CHECK(w.GetPQKey(f0, key) && key == WalletDerived(2, 0));
        CPQKeyID k3;
        BOOST_REQUIRE(w.GetNewPQKey(1, k3));                  // unlocked: derives from the encrypted seed
        BOOST_CHECK(k3 == WalletDerived(1, 3).GetID());
    }
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        BOOST_CHECK_EQUAL(w.GetPQKeys().size(), 4U + PQ_KEY_LOOKAHEAD + 1U + PQ_KEY_LOOKAHEAD);   // 6.20.0: + lookahead
        BOOST_CHECK_EQUAL(w.mapPQIssued[1], 4U);                                                  // "pqissued" reloaded
        BOOST_REQUIRE(w.Unlock(SecureString("pq-pass")));
        CPQKey key;
        BOOST_CHECK(w.GetPQKey(WalletDerived(1, 3).GetID(), key));
    }
    bitdb.Flush(true);
    bitdb.Reset();
    // EncryptWallet's CDB::Rewrite writes the file beside the mock environment (the working directory)
    boost::system::error_code ec;
    fs::remove(fs::current_path() / file, ec);
}

BOOST_AUTO_TEST_CASE(pq_key_lookahead_restore)
{
    // 6.20.0 (review B I-2): wallet B, restored from wallet A's seed alone, holds A's issued PQ keys through the
    // lookahead, marks them used when it sees them on chain (a TX_PQPKH holder, a vault owner), moves the
    // lookahead past them and never issues them again.
    CWallet a(Params()), b(Params());
    LOCK2(a.cs_wallet, b.cs_wallet);
    BOOST_REQUIRE(a.SetMnemonicSeed(TestMnemonicSeed()));
    CPQKeyID o0, o1, o2, h0;
    BOOST_REQUIRE(a.GetNewPQKey(1, o0) && a.GetNewPQKey(1, o1) && a.GetNewPQKey(1, o2) && a.GetNewPQKey(2, h0));
    BOOST_REQUIRE(b.SetMnemonicSeed(TestMnemonicSeed()));
    BOOST_CHECK(!b.HavePQKey(o0));
    b.TopUpPQKeys();
    BOOST_CHECK(b.HavePQKey(o0) && b.HavePQKey(o1) && b.HavePQKey(o2) && b.HavePQKey(h0));
    BOOST_CHECK_EQUAL(b.mapPQIssued[1], 0U);
    BOOST_CHECK_EQUAL(b.GetPQKeys().size(), 2U * PQ_KEY_LOOKAHEAD);
    const CPQKeyID beyond = WalletDerived(1, PQ_KEY_LOOKAHEAD).GetID();
    BOOST_CHECK(!b.HavePQKey(beyond));
    BOOST_CHECK(IsMine(b, GetScriptForDestination(o2)) == ISMINE_SPENDABLE);

    // B sees a TX_PQPKH output to o2: index 2 is used, the next issued is 3, the lookahead reaches index 22.
    b.NotePQKeysUsed(CTransaction(SpendTx(GetScriptForDestination(o2), 1000)));
    BOOST_CHECK_EQUAL(b.mapPQIssued[1], 3U);
    BOOST_CHECK(b.HavePQKey(beyond));
    BOOST_CHECK(!b.HavePQKey(WalletDerived(1, PQ_KEY_LOOKAHEAD + 3).GetID()));
    // and a vault V whose owner is the Falcon key h0 (index 0 of scheme 2)
    vault::VaultParams vp;
    vp.tag = {'T', 'E', 'S', 'T'};
    vp.setId = vp.cancelSetId = uint256S("0x80");
    vp.delay = 5;
    vp.ownerHeight = 1000;
    vp.owner = h0;
    const CScript v = vault::BuildVault(vp);
    BOOST_REQUIRE(!v.empty());
    b.NotePQKeysUsed(CTransaction(SpendTx(v, 1000)));
    BOOST_CHECK_EQUAL(b.mapPQIssued[2], 1U);
    // a key below the issued index changes nothing; an output to a key B does not hold changes nothing
    b.NotePQKeysUsed(CTransaction(SpendTx(GetScriptForDestination(o0), 1000)));
    b.NotePQKeysUsed(CTransaction(SpendTx(GetScriptForDestination(CPQKeyID(1, uint256S("0x99"))), 1000)));
    BOOST_CHECK_EQUAL(b.mapPQIssued[1], 3U);
    // Quantum review F-1 (ycash-dd 90f175ca1): a key of another seed stored with its foreign index (1000;
    // 0xfffffffe, one below PQ_INDEX_NONE) never moves B's index: not by MarkPQKeyUsed, not when seen on chain.
    for (uint32_t foreignIndex : {1000U, 0xfffffffeU}) {
        CPQKey foreign;
        std::vector<unsigned char> other(48, 0x5a);
        other[0] = (unsigned char)(foreignIndex & 0xff);
        BOOST_REQUIRE(foreign.Set(1, CPQKey::Secret(other.begin(), other.end()), foreignIndex));
        BOOST_CHECK(!b.IsOwnPQKey(foreign));
        BOOST_REQUIRE(b.AddPQKey(foreign));
        b.MarkPQKeyUsed(foreign.GetID());
        b.NotePQKeysUsed(CTransaction(SpendTx(GetScriptForDestination(foreign.GetID()), 1000)));
        BOOST_CHECK_EQUAL(b.mapPQIssued[1], 3U);
    }
    // even an own key at 0xfffffffe cannot push the index to PQ_INDEX_NONE (GetNewPQKey would fail for good)
    const CPQKey ownTop = WalletDerived(1, 0xfffffffeU);
    BOOST_CHECK(b.IsOwnPQKey(ownTop));
    BOOST_REQUIRE(b.AddPQKey(ownTop));
    b.MarkPQKeyUsed(ownTop.GetID());
    BOOST_CHECK_EQUAL(b.mapPQIssued[1], 3U);

    CPQKeyID next, nextF;
    BOOST_REQUIRE(b.GetNewPQKey(1, next) && b.GetNewPQKey(2, nextF));
    BOOST_CHECK(next == WalletDerived(1, 3).GetID());
    BOOST_CHECK(nextF == WalletDerived(2, 1).GetID());
    // A issues the same next keys (the two wallets agree)
    CPQKeyID an;
    BOOST_REQUIRE(a.GetNewPQKey(1, an));
    BOOST_CHECK(an == next);

    // A wallet without the "pqissued" record (one that predates the lookahead) continues one past its highest
    // own-seed key (quantum review F-1; 6.20.0 started such a wallet at 0 before it).
    CWallet c(Params());
    LOCK(c.cs_wallet);
    BOOST_REQUIRE(c.SetMnemonicSeed(TestMnemonicSeed()));
    BOOST_REQUIRE(c.LoadPQKey(WalletDerived(1, 0), 0) && c.LoadPQKey(WalletDerived(1, 1), 0));
    CPQKey legacyForeign;                                    // a foreign key a wallet stored with its index before F-1
    const std::vector<unsigned char> lf(48, 0x6b);
    BOOST_REQUIRE(legacyForeign.Set(1, CPQKey::Secret(lf.begin(), lf.end()), 500));
    BOOST_REQUIRE(c.LoadPQKey(legacyForeign, 0));
    CPQKeyID cn;
    BOOST_REQUIRE(c.GetNewPQKey(1, cn));
    BOOST_CHECK(cn == WalletDerived(1, 2).GetID());        // one past the highest own index, not 0, not 501
    BOOST_CHECK_EQUAL(c.mapPQIssued[1], 3U);
}

/** A wallet the timer of walletpassphrase locks just before the nth key or seed read (the timer takes no cs_wallet). */
class LocksAtRead : public CWallet
{
public:
    using CWallet::CWallet;
    mutable int nReads = 0;
    void Step() const
    {
        if (nReads > 0 && --nReads == 0)
            const_cast<LocksAtRead*>(this)->Lock();
    }
    bool GetPQKey(const CPQKeyID& id, CPQKey& keyOut) const override
    {
        Step();
        return CWallet::GetPQKey(id, keyOut);
    }
    std::optional<MnemonicSeed> GetMnemonicSeed() const override
    {
        Step();
        return CWallet::GetMnemonicSeed();
    }
};

BOOST_AUTO_TEST_CASE(pq_key_index_while_the_wallet_locks)
{
    // MarkPQKeyUsed when the wallet locks at one of its reads. The index and, after the next unlock, the
    // lookahead are those of a wallet that did not lock.
    bitdb.MakeMock();
    const fs::path cwd = fs::current_path();
    fs::current_path(GetArg("-datadir", ""));   // EncryptWallet rewrites the file in the working directory
    for (int nRead : {1, 2, 3}) {               // the key; the seed it is checked against; the seed of the top-up
        LocksAtRead w(Params(), strprintf("pq-lock-%d.dat", nRead));
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK2(cs_main, w.cs_wallet);
        BOOST_REQUIRE(w.SetMnemonicSeed(TestMnemonicSeed()));
        w.TopUpPQKeys();
        BOOST_REQUIRE(w.EncryptWallet("pass"));
        BOOST_REQUIRE(w.Unlock("pass"));
        const CPQKeyID paid = WalletDerived(1, 2).GetID(), last = WalletDerived(1, 2 + PQ_KEY_LOOKAHEAD).GetID();
        BOOST_REQUIRE(w.HavePQKey(paid) && !w.HavePQKey(last));

        w.nReads = nRead;
        w.NotePQKeysUsed(CTransaction(SpendTx(GetScriptForDestination(paid), 1000)));
        BOOST_CHECK_EQUAL(w.nReads, 0);
        BOOST_CHECK(w.IsLocked());
        BOOST_CHECK_EQUAL(w.mapPQIssued[1], 3U);

        BOOST_REQUIRE(w.Unlock("pass"));
        BOOST_CHECK(w.HavePQKey(last));
        CPQKeyID next;
        BOOST_REQUIRE(w.GetNewPQKey(1, next));
        BOOST_CHECK(next == WalletDerived(1, 3).GetID());

        // SeedPQIssued in a wallet without the "pqissued" record that locks after two of its keys were read: the next
        // unlock writes the record.
        w.mapPQIssued.erase(1);
        w.nReads = 5;
        w.SeedPQIssued(1);
        BOOST_CHECK(w.IsLocked());
        BOOST_CHECK_EQUAL(w.mapPQIssued.count(1), 0U);
        BOOST_REQUIRE(w.Unlock("pass"));
        BOOST_CHECK_EQUAL(w.mapPQIssued[1], 4U + PQ_KEY_LOOKAHEAD);
        w.Lock();
    }
    bitdb.Flush(true);
    bitdb.Reset();
    fs::current_path(cwd);
}

BOOST_AUTO_TEST_CASE(pre_d9_address_book_records_rewritten_at_load)
{
    // D-9 (quantum spec §4.1): a wallet written before D-9 keys its post-quantum address-book records by the
    // 2-byte-version string. The load keeps their labels, rewrites them under the current string in one
    // transaction, and a label deleted afterwards stays deleted across a restart.
    bitdb.MakeMock();
    const std::string file = "pq_d9_book_test.dat";
    const std::string net = Params().NetworkIDString();
    const std::vector<unsigned char> oldVer = net == "main" ? std::vector<unsigned char>{0x4D, 0xD9}
                                            : net == "test" ? std::vector<unsigned char>{0x4F, 0x61}
                                                            : std::vector<unsigned char>{0x4C, 0x51};
    auto oldForm = [&](const CPQKeyID& id) {   // the pre-D-9 encoder: version || scheme || keyHash
        std::vector<unsigned char> d = oldVer;
        d.push_back(id.scheme);
        d.insert(d.end(), id.hash.begin(), id.hash.end());
        return EncodeBase58Check(d);
    };
    KeyIO keyIO(Params());
    const CPQKeyID a(1, uint256S("a1")), b(2, uint256S("b2")), c(1, uint256S("c3"));
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        CWalletDB db(file);
        BOOST_REQUIRE(db.WriteName(oldForm(a), "alpha") && db.WritePurpose(oldForm(a), "receive"));
        BOOST_REQUIRE(db.WriteName(oldForm(b), "beta") && db.WritePurpose(oldForm(b), "send"));
        BOOST_REQUIRE(db.WriteName(oldForm(c), "stale"));                   // both forms: the current one wins
        BOOST_REQUIRE(db.WriteName(keyIO.EncodeDestination(c), "fresh"));
        BOOST_CHECK(!IsValidDestination(keyIO.DecodeDestination(oldForm(a))));   // no RPC takes the old form
    }
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        BOOST_CHECK_EQUAL(w.mapAddressBook[a].name, "alpha");
        BOOST_CHECK_EQUAL(w.mapAddressBook[a].purpose, "receive");
        BOOST_CHECK_EQUAL(w.mapAddressBook[b].name, "beta");
        BOOST_CHECK_EQUAL(w.mapAddressBook[c].name, "fresh");
        BOOST_CHECK_EQUAL(w.mapAddressBook.count(CNoDestination()), 0U);
        BOOST_REQUIRE(w.DelAddressBook(b));
    }
    for (int round = 0; round < 2; round++) {   // twice: the rewrite is idempotent
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        BOOST_CHECK_EQUAL(w.mapAddressBook[a].name, "alpha");
        BOOST_CHECK_EQUAL(w.mapAddressBook[a].purpose, "receive");
        BOOST_CHECK_EQUAL(w.mapAddressBook.count(b), 0U);                     // deleted stays deleted
        BOOST_CHECK_EQUAL(w.mapAddressBook[c].name, "fresh");
        BOOST_CHECK_EQUAL(w.mapAddressBook.count(CNoDestination()), 0U);
    }
    // reset the mock environment, as wallet_derivation_and_walletdb does: left initialised, a later MakeMock throws
    bitdb.Flush(true);
    bitdb.Reset();
}

BOOST_AUTO_TEST_SUITE_END()
