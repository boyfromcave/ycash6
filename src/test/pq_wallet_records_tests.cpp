// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The wallet hooks of beta7 IN-8 (docs/plans/beta7/sections/00-integration.md §2.6 and IN-8 in the workspace
// repository): the "pqkey2" / "cpqkey2", "pqmultisig" and "pqsigcount" records, the role field that keeps co-signer
// and Bonsai keys out of the ordinary post-quantum counters, their encryption (also of a record a version without
// them left in plain text), and PQRecipientRefusal.

#include "chainparams.h"
#include "consensus/upgrades.h"
#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "fs.h"
#include "main.h"
#include "pqkey.h"
#include "script/pqmultisig.h"
#include "script/standard.h"
#include "test/test_bitcoin.h"
#include "util/strencodings.h"
#include "wallet/crypter.h"
#include "wallet/db.h"
#include "wallet/pqrecipient.h"
#include "wallet/wallet.h"
#include "wallet/walletdb.h"
#include "zcash/address/mnemonic.h"

#include <boost/test/unit_test.hpp>

#include <algorithm>

typedef std::vector<unsigned char> valtype;

namespace {

const int NEVER = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;

MnemonicSeed TestMnemonicSeed()
{
    RawHDSeed s;
    for (int i = 0; i < 32; i++) s.push_back((unsigned char)i);
    std::optional<MnemonicSeed> m = MnemonicSeed::FromEntropy(s, Params().BIP44CoinType());
    BOOST_REQUIRE(m.has_value());
    return m.value();
}

/** A test seed of `size` bytes: HKDF of a label, so every test key differs. */
CPQKey::Secret TestSeed(const std::string& label, size_t size)
{
    std::vector<unsigned char> out(size);
    const std::string ikm = "ycash beta7 IN-8 test seed";
    HKDF_SHA256(nullptr, 0, (const unsigned char*)ikm.data(), ikm.size(), (const unsigned char*)label.data(), label.size(), out.data(), out.size());
    return CPQKey::Secret(out.begin(), out.end());
}

/** A Falcon co-signer key (role 1) at `index`, as MS-6a stores it. */
struct Key2 {
    CPQKeyID id;
    CPQKey2Meta meta;
    CPQKey::Secret seed;
};

Key2 Cosigner(uint32_t index)
{
    Key2 k;
    k.seed = TestSeed("cosigner " + std::to_string(index), pq::SeedSize(pq::SCHEME_FN_DSA_512));
    CPQKey key;
    BOOST_REQUIRE(key.Set(pq::SCHEME_FN_DSA_512, k.seed, index));
    k.id = key.GetID();
    k.meta.role = PQKEY2_ROLE_COSIGNER;
    k.meta.mode = PQKEY2_MODE_REGULAR;
    k.meta.index = index;
    k.meta.pk = key.PubKey();
    return k;
}

/** A Bonsai key (role 0) of `mode` at `index`, its public key made by pq::BonsaiKeyGen. */
Key2 Bonsai(uint32_t index, uint8_t mode)
{
    Key2 k;
    k.seed = TestSeed("bonsai " + std::to_string(index), pq::BONSAI_SEED_SIZE);
    const valtype s(k.seed.begin(), k.seed.end());
    BOOST_REQUIRE(pq::BonsaiKeyGen(s, (pq::BonsaiMode)mode, k.meta.pk));
    k.id = CPQKeyID(pq::SCHEME_BONSAI, pq::KeyHash(pq::SCHEME_BONSAI, k.meta.pk));
    k.meta.role = PQKEY2_ROLE_OWN;
    k.meta.mode = mode;
    k.meta.index = index;
    return k;
}

/** A 1-of-1 or 1-of-2 policy over key hashes, in ascending order (falcon-multisig.md §3.2). */
std::vector<unsigned char> Policy(std::vector<uint256> hashes)
{
    std::sort(hashes.begin(), hashes.end(), [](const uint256& a, const uint256& b) {
        return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end());
    });
    std::vector<unsigned char> p{1, (unsigned char)hashes.size()};
    for (const uint256& h : hashes) p.insert(p.end(), h.begin(), h.end());
    return p;
}

class TestCryptoKeyStore : public CCryptoKeyStore
{
public:
    bool EncryptKeys(CKeyingMaterial& k) { return CCryptoKeyStore::EncryptKeys(k); }
    bool Unlock(const CKeyingMaterial& k) { return CCryptoKeyStore::Unlock(k); }
};

/** The wallet file's records, read directly. */
class RawWalletDB : public CWalletDB
{
public:
    explicit RawWalletDB(const std::string& file) : CWalletDB(file) {}
    bool HasRecord(const std::string& type, const CPQKeyID& id) { return Exists(std::make_pair(type, id)); }
    bool ReadKey2(const std::string& type, const CPQKeyID& id, CPQKey2Record& rec) { return Read(std::make_pair(type, id), rec); }
};

void Cleanup(const std::string& file)
{
    bitdb.Flush(true);
    bitdb.Reset();
    boost::system::error_code ec;
    fs::remove(fs::current_path() / file, ec);   // EncryptWallet's CDB::Rewrite writes beside the mock environment
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_wallet_records_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(known_pqkey2)
{
    CPQKey2Meta m;
    m.role = PQKEY2_ROLE_COSIGNER;
    BOOST_CHECK(IsKnownPQKey2(pq::SCHEME_FN_DSA_512, m));
    BOOST_CHECK(!IsKnownPQKey2(pq::SCHEME_SLH_DSA_SHA2_128S, m));   // co-signer keys are Falcon only
    BOOST_CHECK(!IsKnownPQKey2(pq::SCHEME_BONSAI, m));
    m.mode = PQKEY2_MODE_CUSTODY;
    BOOST_CHECK(!IsKnownPQKey2(pq::SCHEME_FN_DSA_512, m));          // no custody mode for Falcon
    m.role = PQKEY2_ROLE_OWN;
    BOOST_CHECK(IsKnownPQKey2(pq::SCHEME_BONSAI, m));
    m.mode = PQKEY2_MODE_REGULAR;
    BOOST_CHECK(IsKnownPQKey2(pq::SCHEME_BONSAI, m));
    BOOST_CHECK(!IsKnownPQKey2(pq::SCHEME_FN_DSA_512, m));           // an own Falcon key is an ordinary "pqkey"
    m.mode = 2;
    BOOST_CHECK(!IsKnownPQKey2(pq::SCHEME_BONSAI, m));
    m.mode = 0;
    m.role = 2;
    BOOST_CHECK(!IsKnownPQKey2(pq::SCHEME_BONSAI, m));
}

BOOST_AUTO_TEST_CASE(keystore_keeps_pqkey2_apart)
{
    TestCryptoKeyStore ks;
    const Key2 c = Cosigner(0), b = Bonsai(0, PQKEY2_MODE_REGULAR), bc = Bonsai(1, PQKEY2_MODE_CUSTODY);
    BOOST_REQUIRE(ks.AddPQKey2(c.id, c.meta, c.seed));
    BOOST_REQUIRE(ks.AddPQKey2(b.id, b.meta, b.seed));
    BOOST_REQUIRE(ks.AddPQKey2(bc.id, bc.meta, bc.seed));
    // a seed that is not the key's, a mode that is not the key's, an unknown role: refused
    BOOST_CHECK(!ks.AddPQKey2(c.id, c.meta, Cosigner(1).seed));
    CPQKey2Meta wrongMode = b.meta;
    wrongMode.mode = PQKEY2_MODE_CUSTODY;
    BOOST_CHECK(!ks.AddPQKey2(b.id, wrongMode, b.seed));
    CPQKey2Meta badRole = c.meta;
    badRole.role = 7;
    BOOST_CHECK(!ks.AddPQKey2(c.id, badRole, c.seed));

    // the wallet's: HavePQKey and the public key; never an ordinary key
    BOOST_CHECK(ks.HavePQKey(c.id) && ks.HavePQKey(b.id) && ks.HavePQKey2(bc.id));
    BOOST_CHECK(ks.GetPQKeys().empty());
    valtype pk;
    uint32_t index = 0;
    BOOST_CHECK(!ks.GetPQKeyInfo(c.id, pk, index));
    BOOST_CHECK(ks.GetPQPubKey(c.id, pk) && pk == c.meta.pk);
    BOOST_CHECK_EQUAL(ks.GetPQKey2s().size(), 3U);
    BOOST_CHECK_EQUAL(ks.GetPQKey2s(PQKEY2_ROLE_COSIGNER).size(), 1U);
    BOOST_CHECK_EQUAL(ks.GetPQKey2s(PQKEY2_ROLE_OWN).size(), 2U);
    // the co-signer key signs; a Bonsai key has a signer where Bonsai is built (pq::BonsaiBuilt(), true in this node)
    CPQKey key;
    BOOST_CHECK(ks.GetPQKey(c.id, key) && key.GetID() == c.id && key.Index() == 0);
    BOOST_CHECK_EQUAL(ks.GetPQKey(b.id, key), pq::BonsaiBuilt());

    // encrypted: the seeds are not readable while locked, and come back after an unlock
    CKeyingMaterial mk(32, 0x42);
    BOOST_REQUIRE(ks.EncryptKeys(mk));
    BOOST_CHECK(ks.PlainPQKey2sInCryptedStore().empty());
    BOOST_REQUIRE(ks.Lock());
    CPQKey::Secret seed;
    BOOST_CHECK(ks.HavePQKey(c.id));
    BOOST_CHECK(!ks.GetPQKey2Seed(c.id, seed));
    BOOST_CHECK(!ks.GetPQKey(c.id, key));
    BOOST_CHECK(!ks.AddPQKey2(Cosigner(2).id, Cosigner(2).meta, Cosigner(2).seed));   // locked
    BOOST_CHECK(!ks.Unlock(CKeyingMaterial(32, 0x43)));
    BOOST_REQUIRE(ks.Unlock(mk));
    BOOST_CHECK(ks.GetPQKey2Seed(c.id, seed) && seed == c.seed);
    BOOST_CHECK(ks.GetPQKey2Seed(bc.id, seed) && seed == bc.seed);
    BOOST_CHECK(ks.GetPQKey(c.id, key) && key.GetID() == c.id);
    CPQKey2Meta meta;
    BOOST_CHECK(ks.GetPQKey2Meta(bc.id, meta) && meta == bc.meta);
}

BOOST_AUTO_TEST_CASE(pq_recipient_refusal)
{
    SelectParams(CBaseChainParams::REGTEST);
    const CPQKeyID slh(pq::SCHEME_SLH_DSA_SHA2_128S, uint256S("0x11"));
    const CPQKeyID bonsai(pq::SCHEME_BONSAI, uint256S("0x22"));
    const CPQMultisigID ms(pq::SCHEME_FN_DSA_512, uint256S("0x33"));
    const CTxDestination ecc = CKeyID(uint160(ParseHex("4444444444444444444444444444444444444444")));

    // before PQREADY: today's refusal for every TX_PQPKH scheme; multisig waits for its feature
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, NEVER);
    auto r = PQRecipientRefusal(slh, std::nullopt, 100);
    BOOST_REQUIRE(r.has_value());
    BOOST_CHECK(r->kind == PQRefusal::Kind::NOT_PAYABLE);
    BOOST_CHECK(r->text.find("PQREADY") != std::string::npos);
    BOOST_CHECK(PQRecipientRefusal(bonsai, std::nullopt, 100)->text.find("PQREADY") != std::string::npos);
    BOOST_CHECK(!PQRecipientRefusal(ecc, CAmount(1), 100).has_value());

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 10);
    // A Bonsai height, and H_U = 1000 (nPQFeaturesUseHeight): below it neither form is usable. (Bonsai is built;
    // Falcon multisig's consensus switch is on too, and it is not usable before Falcon's height, also never here.)
    UpdateRegtestPQFeatures(10, 1000, 0);
    BOOST_CHECK(!PQRecipientRefusal(slh, std::nullopt, 100).has_value());
    r = PQRecipientRefusal(bonsai, CAmount(COIN), 100);
    BOOST_REQUIRE(r.has_value());
    BOOST_CHECK(r->kind == PQRefusal::Kind::NOT_PAYABLE);
    BOOST_CHECK_EQUAL(r->text.rfind("pq-bonsai-not-yet", 0), 0U);
    r = PQRecipientRefusal(ms, CAmount(COIN), 100);
    BOOST_REQUIRE(r.has_value());
    BOOST_CHECK(r->kind == PQRefusal::Kind::NOT_PAYABLE);
    BOOST_CHECK_EQUAL(r->text.rfind("pq-multisig-not-yet", 0), 0U);
    // the dust check prices the real spend of the output
    r = PQRecipientRefusal(slh, CAmount(1), 100);
    BOOST_REQUIRE(r.has_value());
    BOOST_CHECK(r->kind == PQRefusal::Kind::DUST);
    BOOST_CHECK(!PQRecipientRefusal(slh, CAmount(COIN), 100).has_value());
    BOOST_CHECK(PQAmountDustRefusal(slh, CAmount(1)).has_value());
    BOOST_CHECK(!PQAmountDustRefusal(ecc, CAmount(1)).has_value());
    BOOST_CHECK(IsPQRecipientDestination(ms) && IsPQRecipientDestination(bonsai) && !IsPQRecipientDestination(ecc));

    // the wallet's schemes: 1 and 2, and 3 only where this node has Bonsai
    const std::vector<uint8_t> schemes = WalletPQSchemes();
    BOOST_CHECK_EQUAL(schemes.size(), pq::BonsaiBuilt() ? 3U : 2U);
    BOOST_CHECK(schemes[0] == 1 && schemes[1] == 2);

    UpdateRegtestPQFeatures(NEVER, 0, 0);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, NEVER);
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(pq_wallet_records_db_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(records_load_write_and_counters)
{
    bitdb.MakeMock();
    const std::string file = "pq_wallet_records_test.dat";
    const Key2 c0 = Cosigner(0), c5 = Cosigner(5), b7 = Bonsai(7, PQKEY2_MODE_REGULAR);
    CPQKeyID k0, k1;
    uint256 policyHash;
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        BOOST_REQUIRE(w.SetMnemonicSeed(TestMnemonicSeed()));
        BOOST_REQUIRE(w.GetNewPQKey(pq::SCHEME_FN_DSA_512, k0));
        const uint32_t issued = w.PQIssued(pq::SCHEME_FN_DSA_512);
        const size_t ordinary = w.GetPQKeys().size();
        BOOST_REQUIRE(w.AddPQKey2(c0.id, c0.meta, c0.seed, 1000));
        BOOST_REQUIRE(w.AddPQKey2(c5.id, c5.meta, c5.seed, 1000));
        BOOST_REQUIRE(w.AddPQKey2(b7.id, b7.meta, b7.seed, 1000));
        BOOST_CHECK(!w.AddPQKey2(c0.id, c0.meta, c5.seed, 1000));
        // the co-signer and Bonsai keys never reach the ordinary counter or key list (IN-8 step 3)
        BOOST_CHECK_EQUAL(w.PQIssued(pq::SCHEME_FN_DSA_512), issued);
        BOOST_CHECK_EQUAL(w.GetPQKeys().size(), ordinary);
        w.MarkPQKeyUsed(c5.id);
        w.MarkPQKeyUsed(b7.id);
        BOOST_CHECK_EQUAL(w.PQIssued(pq::SCHEME_FN_DSA_512), issued);
        BOOST_CHECK_EQUAL(w.PQCosignerNext(), 6U);
        // a policy and a counter
        CPQMultisigRecord pol;
        pol.policy = Policy({c0.id.hash, c5.id.hash});
        pol.label = "two seats";
        pol.nBirthHeight = 42;
        BOOST_REQUIRE(w.AddPQMultisigPolicy(pol));
        policyHash = PQMultisigPolicyHash(pol.policy);
        CPQMultisigRecord bad;
        bad.policy = {3, 2};   // k > n, no hashes
        BOOST_CHECK(!w.AddPQMultisigPolicy(bad));
        // the wallet's own reading of a policy agrees with the consensus one (ParsePQMultisigPolicy)
        std::vector<unsigned char> desc = Policy({c0.id.hash, c5.id.hash});
        std::rotate(desc.begin() + 2, desc.begin() + 34, desc.end());   // the two hashes swapped: descending
        std::vector<unsigned char> dup{1, 2};
        dup.insert(dup.end(), c0.id.hash.begin(), c0.id.hash.end());
        dup.insert(dup.end(), c0.id.hash.begin(), c0.id.hash.end());
        std::vector<unsigned char> k0n1 = Policy({c0.id.hash});
        k0n1[0] = 0;
        std::vector<unsigned char> n17{1, 17};
        for (int i = 0; i < 17; i++) { uint256 h; h.begin()[0] = (unsigned char)i; n17.insert(n17.end(), h.begin(), h.end()); }
        std::vector<unsigned char> trailing = Policy({c0.id.hash});
        trailing.push_back(0);
        BOOST_CHECK(ParsePQMultisigPolicy(pol.policy).has_value());
        for (const std::vector<unsigned char>& p : {Policy({c0.id.hash}), desc, dup, k0n1, n17, trailing, bad.policy}) {
            CPQMultisigRecord r;
            r.policy = p;
            BOOST_CHECK_EQUAL(w.AddPQMultisigPolicy(r), ParsePQMultisigPolicy(p).has_value());
        }
        BOOST_CHECK_EQUAL(w.mapPQMultisig.size(), 2U);
        w.mapPQMultisig.erase(PQMultisigPolicyHash(Policy({c0.id.hash})));
        BOOST_REQUIRE(CWalletDB(file).ErasePQMultisig(PQMultisigPolicyHash(Policy({c0.id.hash}))));
        CPQSigCountRecord count;
        count.nUsed = 17;
        count.fExact = false;
        BOOST_REQUIRE(w.SetPQSigCount(b7.id, count));
    }
    {
        RawWalletDB db(file);
        BOOST_CHECK(db.HasRecord("pqkey2", c0.id) && db.HasRecord("pqkey2", b7.id));
        BOOST_CHECK(!db.HasRecord("pqkey", c0.id) && !db.HasRecord("pqkey", b7.id));   // never as "pqkey"
        CPQKey2Record rec;
        BOOST_REQUIRE(db.ReadKey2("pqkey2", c5.id, rec));
        BOOST_CHECK_EQUAL(rec.role, PQKEY2_ROLE_COSIGNER);
        BOOST_CHECK_EQUAL(rec.index, 5U);
        BOOST_CHECK(rec.secret == c5.seed);
        BOOST_CHECK_EQUAL(rec.nCreateTime, 1000);
    }
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        BOOST_CHECK(w.HavePQKey2(c0.id) && w.HavePQKey2(c5.id) && w.HavePQKey2(b7.id));
        CPQKey2Meta meta;
        BOOST_CHECK(w.GetPQKey2Meta(b7.id, meta) && meta == b7.meta);
        BOOST_CHECK_EQUAL(w.PQCosignerNext(), 6U);
        BOOST_CHECK_EQUAL(w.mapPQMultisig.count(policyHash), 1U);
        BOOST_CHECK_EQUAL(w.mapPQMultisig[policyHash].label, "two seats");
        BOOST_CHECK_EQUAL(w.mapPQMultisig[policyHash].nBirthHeight, 42);
        BOOST_CHECK_EQUAL(w.mapPQSigCount[b7.id].nUsed, 17U);
        BOOST_CHECK(!w.mapPQSigCount[b7.id].fExact);
        // the next receive key follows the ordinary keys only (index 1), not the co-signer index 5 or the Bonsai 7
        BOOST_REQUIRE(w.GetNewPQKey(pq::SCHEME_FN_DSA_512, k1));
        CPQKey key;
        BOOST_REQUIRE(w.GetPQKey(k1, key));
        BOOST_CHECK_EQUAL(key.Index(), 1U);
        // encrypt: the pqkey2 records become cpqkey2, as the ordinary ones become cpqkey
        BOOST_REQUIRE(w.EncryptWallet(SecureString("records-pass")));
        BOOST_CHECK(w.IsLocked());
        CPQKey::Secret seed;
        BOOST_CHECK(!w.GetPQKey2Seed(c0.id, seed));
    }
    {
        RawWalletDB db(file);
        BOOST_CHECK(db.HasRecord("cpqkey2", c0.id) && db.HasRecord("cpqkey2", c5.id) && db.HasRecord("cpqkey2", b7.id));
        BOOST_CHECK(!db.HasRecord("pqkey2", c0.id) && !db.HasRecord("pqkey2", b7.id));
        BOOST_CHECK(!db.HasRecord("cpqkey", c0.id) && !db.HasRecord("cpqkey", b7.id));
        CPQKey2Record rec;
        BOOST_REQUIRE(db.ReadKey2("cpqkey2", b7.id, rec));
        BOOST_CHECK(rec.secret != b7.seed);
        BOOST_CHECK_EQUAL(rec.role, PQKEY2_ROLE_OWN);
        BOOST_CHECK_EQUAL(rec.index, 7U);
        BOOST_CHECK_EQUAL(rec.nCreateTime, 1000);
    }
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        BOOST_CHECK(w.IsCrypted() && w.IsLocked());
        BOOST_CHECK(w.HavePQKey(c0.id) && w.HavePQKey2(b7.id));
        BOOST_CHECK(w.PlainPQKey2sInCryptedStore().empty());
        CPQKey::Secret seed;
        BOOST_CHECK(!w.GetPQKey2Seed(b7.id, seed));
        BOOST_REQUIRE(w.Unlock(SecureString("records-pass")));
        BOOST_CHECK(w.GetPQKey2Seed(b7.id, seed) && seed == b7.seed);
        BOOST_CHECK(w.GetPQKey2Seed(c5.id, seed) && seed == c5.seed);
        CPQKey key;
        BOOST_CHECK(w.GetPQKey(c5.id, key) && key.GetID() == c5.id);
        BOOST_CHECK_EQUAL(w.PQIssued(pq::SCHEME_FN_DSA_512), 2U);
        // a key added to the unlocked encrypted wallet is written as cpqkey2
        const Key2 c9 = Cosigner(9);
        BOOST_REQUIRE(w.AddPQKey2(c9.id, c9.meta, c9.seed, 2000));
        RawWalletDB db(file);
        BOOST_CHECK(db.HasRecord("cpqkey2", c9.id) && !db.HasRecord("pqkey2", c9.id));
    }
    Cleanup(file);
}

BOOST_AUTO_TEST_CASE(plain_record_in_encrypted_wallet)
{
    // A 6.25.0-beta6 node encrypts a wallet that holds pqkey2 records: it does not know them, so they stay in plain
    // text. beta7 warns at load and encrypts them at the next unlock (IN-8 step 5).
    bitdb.MakeMock();
    const std::string file = "pq_wallet_records_plain.dat";
    const Key2 c = Cosigner(3), b = Bonsai(4, PQKEY2_MODE_CUSTODY);
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        BOOST_REQUIRE(w.SetMnemonicSeed(TestMnemonicSeed()));
        BOOST_REQUIRE(w.EncryptWallet(SecureString("old-pass")));
    }
    {
        // the records beta6 left as they were
        CWalletDB db(file);
        for (const Key2* k : {&c, &b}) {
            CPQKey2Record rec;
            rec.role = k->meta.role;
            rec.mode = k->meta.mode;
            rec.index = k->meta.index;
            rec.pk = k->meta.pk;
            rec.secret = k->seed;
            rec.nCreateTime = 5;
            BOOST_REQUIRE(db.WritePQKey2(k->id, rec));
        }
    }
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        BOOST_CHECK(w.IsCrypted() && w.IsLocked());
        BOOST_CHECK_EQUAL(w.PlainPQKey2sInCryptedStore().size(), 2U);
        BOOST_CHECK(w.HavePQKey(c.id) && w.HavePQKey(b.id));
        BOOST_REQUIRE(w.Unlock(SecureString("old-pass")));
        BOOST_CHECK(w.PlainPQKey2sInCryptedStore().empty());
        CPQKey::Secret seed;
        BOOST_CHECK(w.GetPQKey2Seed(b.id, seed) && seed == b.seed);
    }
    {
        RawWalletDB db(file);
        BOOST_CHECK(db.HasRecord("cpqkey2", c.id) && db.HasRecord("cpqkey2", b.id));
        BOOST_CHECK(!db.HasRecord("pqkey2", c.id) && !db.HasRecord("pqkey2", b.id));
        CPQKey2Record rec;
        BOOST_REQUIRE(db.ReadKey2("cpqkey2", b.id, rec));
        BOOST_CHECK_EQUAL(rec.mode, PQKEY2_MODE_CUSTODY);
        BOOST_CHECK_EQUAL(rec.nCreateTime, 5);
    }
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        BOOST_CHECK(w.PlainPQKey2sInCryptedStore().empty());
        CPQKey::Secret seed;
        BOOST_CHECK(!w.GetPQKey2Seed(c.id, seed));   // locked: now really encrypted
        BOOST_REQUIRE(w.Unlock(SecureString("old-pass")));
        BOOST_CHECK(w.GetPQKey2Seed(c.id, seed) && seed == c.seed);
    }
    Cleanup(file);
}

BOOST_AUTO_TEST_CASE(unknown_and_corrupt_records)
{
    bitdb.MakeMock();
    const std::string file = "pq_wallet_records_bad.dat";
    const Key2 c = Cosigner(1), later = Cosigner(2);
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
    }
    {
        CWalletDB db(file);
        // a later version's record and an unknown role: kept in the file, not loaded, no error
        CPQKey2Record v2;
        v2.nVersion = CPQKey2Record::CURRENT_VERSION + 1;
        v2.role = PQKEY2_ROLE_COSIGNER;
        v2.pk = later.meta.pk;
        v2.secret = later.seed;
        BOOST_REQUIRE(db.WritePQKey2(later.id, v2));
        CPQKey2Record role9;
        role9.role = 9;
        role9.pk = c.meta.pk;
        role9.secret = c.seed;
        BOOST_REQUIRE(db.WritePQKey2(c.id, role9));
        CPQMultisigRecord pv2;
        pv2.nVersion = 2;
        BOOST_REQUIRE(db.WritePQMultisig(uint256S("0x99"), pv2));
    }
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_REQUIRE_EQUAL(w.LoadWallet(fFirstRun), DB_LOAD_OK);
        LOCK(w.cs_wallet);
        BOOST_CHECK(!w.HavePQKey(later.id) && !w.HavePQKey(c.id));
        BOOST_CHECK(w.mapPQMultisig.empty());
        RawWalletDB db(file);
        BOOST_CHECK(db.HasRecord("pqkey2", later.id) && db.HasRecord("pqkey2", c.id));
    }
    {
        // a policy that does not hash to its key: refused, a non-critical error (the record is not a key)
        CWalletDB db(file);
        CPQMultisigRecord wrong;
        wrong.policy = Policy({c.id.hash});
        BOOST_REQUIRE(db.WritePQMultisig(uint256S("0x1234"), wrong));
    }
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_CHECK_EQUAL(w.LoadWallet(fFirstRun), DB_NONCRITICAL_ERROR);
        LOCK(w.cs_wallet);
        BOOST_CHECK(w.mapPQMultisig.empty());
    }
    {
        CWalletDB db(file);
        BOOST_REQUIRE(db.ErasePQMultisig(uint256S("0x1234")));
        // a key record whose seed is not its key: a corrupt wallet, as for "pqkey"
        const Key2 c3 = Cosigner(3);
        CPQKey2Record bad;
        bad.role = PQKEY2_ROLE_COSIGNER;
        bad.index = 3;
        bad.pk = c3.meta.pk;
        bad.secret = later.seed;
        BOOST_REQUIRE(db.WritePQKey2(c3.id, bad));
    }
    {
        CWallet w(Params(), file);
        bool fFirstRun;
        BOOST_CHECK_EQUAL(w.LoadWallet(fFirstRun), DB_CORRUPT);
    }
    Cleanup(file);
}

BOOST_AUTO_TEST_SUITE_END()
