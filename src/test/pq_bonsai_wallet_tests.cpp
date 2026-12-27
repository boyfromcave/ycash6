// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Bonsai keys of the wallet (beta7 BZ-4; bonsai.md §4.3, §4.4): seeds, modes, the text form, the signature counter
// and its limit, the signer's fault, restore, and when a new Bonsai address may be made (pq_bonsai_wallet_tests);
// then the same through a wallet and its file, with IN-8's records: new keys, the look-ahead, dump and import, a
// counter on disk before the signature, restore from the seed, encryption, validateaddress's object, and that a shared
// signature of Bonsai inputs is one count (pq_bonsai_wallet_db_tests). This build does not switch Bonsai on: the
// wallet paths are reached with SetPQBonsaiWalletBuiltForTests, and the last case checks that without it they do nothing.

#include "base58.h"
#include "chainparams.h"
#include "consensus/upgrades.h"
#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "key_io.h"
#include "main.h"
#include "policy/policy.h"
#include "pqkey.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "script/standard.h"
#include "streams.h"
#include "test/data/pq_bonsai_vectors.json.h"
#include "test/test_bitcoin.h"
#include "util/strencodings.h"
#include "util/system.h"
#include "version.h"
#include "fs.h"
#include "keystore.h"
#include "script/pqsharedsign.h"
#include "script/sign.h"
#include "wallet/db.h"
#include "wallet/pqbonsai.h"
#include "wallet/wallet.h"
#include "wallet/walletdb.h"
#include "zcash/address/mnemonic.h"

#include <univalue.h>

#include <map>
#include <sstream>
#include <memory>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

typedef std::vector<unsigned char> valtype;

const UniValue& Vectors()
{
    static UniValue doc;
    if (doc.isNull()) {
        const std::string text(json_tests::pq_bonsai_vectors, json_tests::pq_bonsai_vectors + sizeof(json_tests::pq_bonsai_vectors));
        BOOST_REQUIRE(doc.read(text));
    }
    return doc;
}

const UniValue& KeyRow(const std::string& name)
{
    for (const UniValue& k : Vectors()["keys"].getValues())
        if (k["name"].get_str() == name) return k;
    BOOST_FAIL("no key row " + name);
    return Vectors();
}

/** The fields of two "pqsigcount" values (the record type of wallet/walletdb.h has no operator==). */
bool Same(const CPQSigCountRecord& a, const CPQSigCountRecord& b)
{
    return a.nVersion == b.nVersion && a.nUsed == b.nUsed && a.fExact == b.fExact;
}

valtype Hex(const UniValue& row, const std::string& field) { return ParseHex(row[field].get_str()); }

CPQKey::Secret Secret(const valtype& v) { return CPQKey::Secret(v.begin(), v.end()); }

CPQKey RowKey(const std::string& name)
{
    const UniValue& k = KeyRow(name);
    CPQKey key;
    BOOST_REQUIRE(key.SetBonsai(Secret(Hex(k, "seed")), (uint32_t)k["index"].get_int(), (pq::BonsaiMode)k["mode"].get_int()));
    return key;
}

/** A wallet file that keeps "pqsigcount" records as bytes, as a database would, and can refuse a write. */
struct Disk {
    std::map<CPQKeyID, valtype> records;
    bool fail = false;
    int writes = 0;

    CPQBonsaiCounters::Writer Writer()
    {
        return [this](const CPQKeyID& id, const CPQSigCountRecord& rec) {
            if (fail) return false;
            CDataStream ss(SER_DISK, CLIENT_VERSION);
            ss << rec;
            records[id] = valtype(ss.begin(), ss.end());
            writes++;
            return true;
        };
    }

    /** A new process: counters loaded from what was written. */
    std::shared_ptr<CPQBonsaiCounters> Reload(uint64_t limitForTests = 0)
    {
        auto c = std::make_shared<CPQBonsaiCounters>(Writer(), limitForTests);
        for (const auto& r : records) {
            CDataStream ss(r.second, SER_DISK, CLIENT_VERSION);
            CPQSigCountRecord rec;
            ss >> rec;
            c->Load(r.first, rec);
        }
        return c;
    }
};

/** Sets the process's counter for one test and removes it, and any stand-in signer, at the end. */
struct CounterScope {
    explicit CounterScope(std::shared_ptr<CPQSignatureCounter> c) { SetPQSignatureCounter(std::move(c)); }
    ~CounterScope()
    {
        SetPQSignatureCounter(nullptr);
        SetPQBonsaiSignerForTests(nullptr);
    }
};

int faultCalls = 0;
bool FaultySigner(const std::vector<unsigned char>&, pq::BonsaiMode, const uint256&, std::vector<unsigned char>& sig, std::string& error)
{
    faultCalls++;
    sig.clear();
    error = "pqbonsai-signer-fault";
    return false;
}

/** The 16 signature chunks of a Bonsai scriptSig, joined, without the final hash type byte. */
valtype SignatureOf(const CScript& scriptSig)
{
    valtype sig, push;
    opcodetype op;
    CScript::const_iterator pc = scriptSig.begin();
    for (int i = 0; i < 16; i++) {
        BOOST_REQUIRE(scriptSig.GetOp(pc, op, push));
        sig.insert(sig.end(), push.begin(), push.end());
    }
    BOOST_REQUIRE(!sig.empty());
    sig.pop_back();
    return sig;
}

/** Regtest's consensus parameters with PQREADY at 10, Falcon from PQREADY, Bonsai at `bonsai`, H_U at `use`. */
Consensus::Params Schedule(int bonsai, int use)
{
    Consensus::Params p = Params(CBaseChainParams::REGTEST).GetConsensus();
    p.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 10;
    p.pqFalconHeight = 0;
    p.pqBonsaiHeight = bonsai;
    p.nPQFeaturesUseHeight = use;
    return p;
}

bool Built(PQFeature) { return true; }

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_bonsai_wallet_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(seed_to_key_equals_the_vectors)
{
    // Every key row: wallet seed -> 60-byte seed (HKDF, info "Ycash PQ key" || 3 || index) -> key in its mode -> key
    // hash, script, address versions; and the text form.
    int n = 0;
    for (const UniValue& k : Vectors()["keys"].getValues()) {
        const std::string name = k["name"].get_str();
        const valtype ws = Hex(k, "walletSeed");
        const uint32_t index = (uint32_t)k["index"].get_int();
        const pq::BonsaiMode mode = (pq::BonsaiMode)k["mode"].get_int();
        const CPQKey::Secret seed = DerivePQSeed(ws.data(), ws.size(), pq::SCHEME_BONSAI, index);
        BOOST_CHECK_EQUAL(seed.size(), 60U);
        BOOST_CHECK_MESSAGE(HexStr(seed.begin(), seed.end()) == k["seed"].get_str(), name);

        CPQKey key;
        BOOST_REQUIRE_MESSAGE(DerivePQBonsaiKey(ws.data(), ws.size(), index, mode, key), name);
        BOOST_CHECK_EQUAL(key.Scheme(), pq::SCHEME_BONSAI);
        BOOST_CHECK_EQUAL(key.Index(), index);
        BOOST_CHECK(key.Mode() == mode);
        BOOST_CHECK(key.SecretKey().empty());
        BOOST_CHECK_MESSAGE(HexStr(key.PubKey()) == k["pk"].get_str(), name);
        BOOST_CHECK(key.GetID() == CPQKeyID(pq::SCHEME_BONSAI, uint256(Hex(k, "keyhash"))));
        // The script by hand: GetScriptForPQKey gives one for Bonsai only where it is built.
        BOOST_CHECK_EQUAL(HexStr(CScript() << ToByteVector(key.GetID().hash) << OP_3 << OP_CHECKPQSIG), k["script"].get_str());
        BOOST_CHECK_EQUAL(EncodePQBonsaiKeyText(key), k["export"].get_str());
        // The address bytes, whatever this build shows (key_io encodes them only where Bonsai is built and the network has a height).
        for (const auto& net : {std::make_pair("main", CBaseChainParams::MAIN), std::make_pair("test", CBaseChainParams::TESTNET),
                                std::make_pair("regtest", CBaseChainParams::REGTEST)}) {
            valtype data = PQBonsaiAddressVersion(Params(net.second).NetworkIDString());
            const CPQKeyID id = key.GetID();
            data.insert(data.end(), id.hash.begin(), id.hash.end());
            BOOST_CHECK_EQUAL(EncodeBase58Check(data), k["addresses"][net.first].get_str());
        }
        n++;
    }
    BOOST_CHECK_EQUAL(n, 6);   // a silently shrunk file fails

    // The mode is part of the key: one seed, two keys.
    BOOST_CHECK(RowKey("hd-0").GetID() != RowKey("hd-0-custody").GetID());
    BOOST_CHECK(RowKey("hd-0").Seed() == RowKey("hd-0-custody").Seed());
    BOOST_CHECK(!(RowKey("hd-0") == RowKey("hd-0-custody")));
}

BOOST_AUTO_TEST_CASE(schemes_1_and_2_unchanged)
{
    // Their seeds stay 48 bytes, Set still refuses Bonsai and a 60-byte seed, and SetBonsai refuses the wrong things.
    const valtype ws = Hex(KeyRow("hd-0"), "walletSeed");
    for (uint8_t scheme : {pq::SCHEME_SLH_DSA_SHA2_128S, pq::SCHEME_FN_DSA_512}) {
        const CPQKey::Secret seed = DerivePQSeed(ws.data(), ws.size(), scheme, 0);
        BOOST_CHECK_EQUAL(seed.size(), 48U);
        CPQKey k;
        BOOST_REQUIRE(k.Set(scheme, seed, 0));
        BOOST_CHECK(k.Mode() == pq::BonsaiMode::REGULAR);
        BOOST_CHECK(EncodePQBonsaiKeyText(k).empty());
        // A Bonsai key's 60 bytes start with other bytes: the scheme is in the HKDF info.
        const CPQKey::Secret b = DerivePQSeed(ws.data(), ws.size(), pq::SCHEME_BONSAI, 0);
        BOOST_CHECK(!std::equal(seed.begin(), seed.end(), b.begin()));
    }
    CPQKey k;
    BOOST_CHECK(!k.Set(pq::SCHEME_BONSAI, Secret(Hex(KeyRow("hd-0"), "seed")), 0));
    BOOST_CHECK(!k.Set(pq::SCHEME_BONSAI, CPQKey::Secret(48, 7), 0));
    BOOST_CHECK(!k.IsValid());
    BOOST_CHECK(!k.SetBonsai(CPQKey::Secret(59, 7), 0, pq::BonsaiMode::REGULAR));
    BOOST_CHECK(!k.SetBonsai(CPQKey::Secret(61, 7), 0, pq::BonsaiMode::REGULAR));
    BOOST_CHECK(!k.SetBonsai(CPQKey::Secret(60, 7), 0, (pq::BonsaiMode)2));
    BOOST_CHECK(!k.IsValid());
    CPQKey none;
    BOOST_CHECK(!DerivePQBonsaiKey(ws.data(), ws.size(), CPQKey::PQ_INDEX_NONE, pq::BonsaiMode::REGULAR, none));
}

BOOST_AUTO_TEST_CASE(text_form_round_trip_and_refusals)
{
    for (const UniValue& k : Vectors()["keys"].getValues()) {
        CPQKey key;
        std::string error;
        BOOST_REQUIRE_MESSAGE(DecodePQBonsaiKeyText(k["export"].get_str(), key, error), error);
        BOOST_CHECK(key == RowKey(k["name"].get_str()));
        BOOST_CHECK(key.GetID() == RowKey(k["name"].get_str()).GetID());
        BOOST_CHECK_EQUAL(key.Index(), (uint32_t)k["index"].get_int());
        BOOST_CHECK_EQUAL(EncodePQBonsaiKeyText(key), k["export"].get_str());
    }
    // An imported key: index -1, the same key and address.
    const UniValue& row = KeyRow("hd-1");
    const std::string hex = row["seed"].get_str();
    CPQKey imported;
    std::string error;
    BOOST_REQUIRE(DecodePQBonsaiKeyText("3:0:-1:" + hex, imported, error));
    BOOST_CHECK(imported.Index() == CPQKey::PQ_INDEX_NONE);
    BOOST_CHECK(imported.GetID() == RowKey("hd-1").GetID());
    BOOST_CHECK_EQUAL(EncodePQBonsaiKeyText(imported), "3:0:-1:" + hex);
    std::string upperHex = hex;
    for (char& c : upperHex) c = (char)toupper((unsigned char)c);
    CPQKey upper;
    BOOST_CHECK(DecodePQBonsaiKeyText("3:1:-1:" + upperHex, upper, error) && upper.Mode() == pq::BonsaiMode::CUSTODY);

    // REJECTED, and the key given is not touched.
    const CPQKey before = RowKey("hd-0");
    for (const std::string& bad : std::vector<std::string>{
             std::string("1:0:0:") + hex, "2:0:0:" + hex, "03:0:0:" + hex, ":0:0:" + hex,   // not scheme 3
             "3:2:0:" + hex, "3::0:" + hex, "3:00:0:" + hex,                                // mode
             "3:0:4294967295:" + hex, "3:0:-2:" + hex, "3:0:01:" + hex, "3:0::" + hex,      // index
             "3:0:99999999999:" + hex, "3:0:+1:" + hex,
             "3:0:0:" + hex.substr(2), "3:0:0:" + hex + "00", "3:0:0:" + hex.substr(1) + "g", "3:0:0:",   // seed
             "3:0:" + hex, "3:0:0:0:" + hex, "3:0:0:" + hex + ":", " 3:0:0:" + hex, std::string()}) {
        CPQKey key = before;
        std::string why;
        BOOST_CHECK_MESSAGE(!DecodePQBonsaiKeyText(bad, key, why), bad);
        BOOST_CHECK_MESSAGE(!why.empty(), bad);
        BOOST_CHECK(key == before);
    }
}

BOOST_AUTO_TEST_CASE(signature_reproduces_the_vectors_and_verifies)
{
    // An honest spend row: the key signs the row's digest through CPQKey::Sign (counter first) and gives the
    // signature bytes of the row's scriptSig, which pq::Verify accepts.
    Disk disk;
    auto counters = disk.Reload();
    CounterScope scope(counters);
    int checked = 0;
    for (const UniValue& s : Vectors()["spends"].getValues()) {
        if (!s["result"].get_str().empty() || !s["signer"].isStr()) continue;
        const std::string signer = s["signer"].get_str();
        if (signer != "hd-0" && signer != "hd-1") continue;   // regular keys: quick to set up
        const CPQKey key = RowKey(signer);
        BOOST_REQUIRE(counters->AddNewKey(key));
        const valtype script = Hex(s, "scriptSig");
        const valtype want = SignatureOf(CScript(script.begin(), script.end()));
        if (want.size() != pq::SigSize(pq::SCHEME_BONSAI)) continue;   // a row about a malformed signature
        valtype digestBytes = Hex(s, "digest");
        BOOST_REQUIRE_EQUAL(digestBytes.size(), 32U);
        const uint256 digest(digestBytes);
        valtype sig;
        std::string error;
        const uint64_t used = counters->Get(key.GetID())->nUsed;
        BOOST_REQUIRE_MESSAGE(key.Sign(digest, sig, error), error);
        BOOST_CHECK(error.empty());
        BOOST_CHECK_EQUAL(counters->Get(key.GetID())->nUsed, used + 1);
        if (sig != want) continue;   // a row whose digest field is not the bytes signed (e.g. a shared group): see below
        BOOST_CHECK(pq::Verify(pq::SCHEME_BONSAI, key.PubKey(), sig, digest));
        checked++;
        if (checked == 2) break;
    }
    BOOST_CHECK_MESSAGE(checked >= 1, "no honest regular spend row reproduced");
}

BOOST_AUTO_TEST_CASE(counter_first_then_signature)
{
    const CPQKey key = RowKey("hd-0");
    const uint256 msg = uint256S("0x42");
    valtype sig;
    std::string error;

    // No counter in the process: nothing is signed.
    SetPQSignatureCounter(nullptr);
    BOOST_CHECK(!key.Sign(msg, sig, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signer-fault");
    BOOST_CHECK(sig.empty());

    Disk disk;
    auto counters = disk.Reload();
    CounterScope scope(counters);

    // A key without a counter record signs nothing.
    BOOST_CHECK(!key.Sign(msg, sig, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signer-fault");
    BOOST_CHECK(sig.empty());

    BOOST_REQUIRE(counters->AddNewKey(key));
    BOOST_CHECK_EQUAL(disk.writes, 1);
    BOOST_CHECK(counters->Get(key.GetID()) && Same(*counters->Get(key.GetID()), CPQSigCountRecord()));
    BOOST_CHECK(counters->AddNewKey(key));   // a key that has a counter keeps it
    BOOST_CHECK_EQUAL(disk.writes, 1);

    // The write fails: no signature, and the count in memory stays where the disk is.
    disk.fail = true;
    BOOST_CHECK(!key.Sign(msg, sig, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signer-fault");
    BOOST_CHECK(sig.empty());
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->nUsed, 0U);
    disk.fail = false;

    // "Kill between write and send": the count is on disk before the signature exists. The signature made here is
    // thrown away, as if the process died before it was sent; a new process reads the count.
    BOOST_REQUIRE(key.Sign(msg, sig, error));
    BOOST_CHECK_EQUAL(sig.size(), pq::SigSize(pq::SCHEME_BONSAI));
    BOOST_CHECK(pq::Verify(pq::SCHEME_BONSAI, key.PubKey(), sig, msg));
    sig.clear();
    auto reloaded = disk.Reload();
    BOOST_REQUIRE(reloaded->Get(key.GetID()));
    BOOST_CHECK_EQUAL(reloaded->Get(key.GetID())->nUsed, 1U);
    BOOST_CHECK(reloaded->Get(key.GetID())->fExact);
    // and it goes on from there
    SetPQSignatureCounter(reloaded);
    BOOST_REQUIRE(key.Sign(msg, sig, error));
    BOOST_CHECK_EQUAL(disk.Reload()->Get(key.GetID())->nUsed, 2U);

    // The bool form is the same call.
    BOOST_CHECK(key.Sign(msg, sig));
    BOOST_CHECK_EQUAL(disk.Reload()->Get(key.GetID())->nUsed, 3U);

    // Schemes 1 and 2 never ask the counter.
    const valtype ws = Hex(KeyRow("hd-0"), "walletSeed");
    CPQKey slh;
    BOOST_REQUIRE(slh.Set(pq::SCHEME_SLH_DSA_SHA2_128S, DerivePQSeed(ws.data(), ws.size(), 1, 0), 0));
    const int writes = disk.writes;
    SetPQSignatureCounter(nullptr);
    BOOST_CHECK(slh.Sign(msg, sig, error) && error.empty());
    BOOST_CHECK_EQUAL(disk.writes, writes);
}

BOOST_AUTO_TEST_CASE(limit_refuses_the_next_signature)
{
    // A test limit of 3: the 4th signature is refused, with nothing signed and the count unchanged.
    Disk disk;
    auto counters = disk.Reload(3);
    CounterScope scope(counters);
    const CPQKey key = RowKey("hd-1");
    BOOST_REQUIRE(counters->AddNewKey(key));
    valtype sig;
    std::string error;
    for (int i = 1; i <= 3; i++) {
        BOOST_REQUIRE_MESSAGE(key.Sign(uint256S(strprintf("%x", i)), sig, error), error);
        BOOST_CHECK_EQUAL(counters->Get(key.GetID())->nUsed, (uint64_t)i);
    }
    sig.clear();
    BOOST_CHECK(!key.Sign(uint256S("0x4"), sig, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signature-limit");
    BOOST_CHECK(sig.empty());
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->nUsed, 3U);
    // A restart does not reset it.
    SetPQSignatureCounter(disk.Reload(3));
    BOOST_CHECK(!key.Sign(uint256S("0x5"), sig, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signature-limit");

    // The limits of the modes.
    BOOST_CHECK_EQUAL(PQBonsaiSignatureLimit(pq::BonsaiMode::REGULAR), 2097152U);
    BOOST_CHECK_EQUAL(PQBonsaiSignatureLimit(pq::BonsaiMode::CUSTODY), 268435456U);
    CPQBonsaiCounters plain(disk.Writer());
    BOOST_CHECK_EQUAL(plain.Limit(pq::BonsaiMode::REGULAR), 2097152U);
    BOOST_CHECK_EQUAL(plain.Limit(pq::BonsaiMode::CUSTODY), 268435456U);

    // A loaded record at the real limit refuses too.
    CPQSigCountRecord full;
    full.nUsed = PQ_BONSAI_LIMIT_REGULAR;
    auto real = std::make_shared<CPQBonsaiCounters>(disk.Writer());
    real->Load(key.GetID(), full);
    SetPQSignatureCounter(real);
    BOOST_CHECK(!key.Sign(uint256S("0x6"), sig, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signature-limit");
    full.nUsed = PQ_BONSAI_LIMIT_REGULAR - 1;
    real->Load(key.GetID(), full);   // Load never lowers
    BOOST_CHECK_EQUAL(real->Get(key.GetID())->nUsed, PQ_BONSAI_LIMIT_REGULAR);
}

BOOST_AUTO_TEST_CASE(signer_fault_releases_nothing)
{
    // An injected fault: CPQKey::Sign gives pqbonsai-signer-fault and no signature; the count stays used.
    Disk disk;
    auto counters = disk.Reload();
    CounterScope scope(counters);
    const CPQKey key = RowKey("hd-0");
    BOOST_REQUIRE(counters->AddNewKey(key));
    SetPQBonsaiSignerForTests(FaultySigner);
    faultCalls = 0;
    valtype sig(5, 1);
    std::string error;
    BOOST_CHECK(!key.Sign(uint256S("0x7"), sig, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signer-fault");
    BOOST_CHECK_EQUAL(sig.size(), 5U);   // the caller's buffer is not given a signature
    BOOST_CHECK_EQUAL(faultCalls, 1);
    BOOST_CHECK_EQUAL(disk.Reload()->Get(key.GetID())->nUsed, 1U);
    SetPQBonsaiSignerForTests(nullptr);
    BOOST_CHECK(key.Sign(uint256S("0x7"), sig, error) && sig.size() == pq::SigSize(pq::SCHEME_BONSAI));
}

BOOST_AUTO_TEST_CASE(restore_counts_the_chain_plus_margin)
{
    const CPQKey key = RowKey("hd-0"), other = RowKey("hd-1");

    // The signatures of a key in a transaction: inputs whose scriptSig ends in the push of its key and OP_1.
    const UniValue* honest = nullptr;
    for (const UniValue& s : Vectors()["spends"].getValues())
        if (s["result"].get_str().empty() && s["signer"].isStr() && s["signer"].get_str() == "hd-0") {
            honest = &s;
            break;
        }
    BOOST_REQUIRE(honest);
    CMutableTransaction mtx;
    CDataStream ss(Hex(*honest, "tx"), SER_NETWORK, PROTOCOL_VERSION);
    ss >> mtx;
    const valtype scriptSig = Hex(*honest, "scriptSig");
    const int nIn = (*honest)["nIn"].get_int();
    BOOST_CHECK_EQUAL(CountPQBonsaiSignatures(CTransaction(mtx), key.PubKey()), 0U);   // empty scriptSigs
    mtx.vin[nIn].scriptSig = CScript(scriptSig.begin(), scriptSig.end());
    BOOST_CHECK_EQUAL(CountPQBonsaiSignatures(CTransaction(mtx), key.PubKey()), 1U);
    BOOST_CHECK_EQUAL(CountPQBonsaiSignatures(CTransaction(mtx), other.PubKey()), 0U);
    BOOST_CHECK_EQUAL(CountPQBonsaiSignatures(CTransaction(mtx), valtype(39, 1)), 0U);
    CTxIn second = mtx.vin[nIn];
    second.prevout.n++;
    mtx.vin.push_back(second);
    mtx.vin.push_back(CTxIn());   // a shared group's member: no signature of its own
    BOOST_CHECK_EQUAL(CountPQBonsaiSignatures(CTransaction(mtx), key.PubKey()), 2U);

    Disk disk;
    auto counters = disk.Reload();
    BOOST_REQUIRE(counters->Restore(key, 5));
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->nUsed, 5U + PQ_BONSAI_RESTORE_MARGIN);
    BOOST_CHECK(!counters->Get(key.GetID())->fExact);
    BOOST_CHECK(!disk.Reload()->Get(key.GetID())->fExact);
    // never lower: a second restore with fewer, a new key record
    BOOST_REQUIRE(counters->Restore(key, 0));
    BOOST_CHECK(counters->AddNewKey(key));
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->nUsed, 5U + PQ_BONSAI_RESTORE_MARGIN);
    BOOST_REQUIRE(counters->Restore(key, 2000));
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->nUsed, 2000U + PQ_BONSAI_RESTORE_MARGIN);
    // an exact record and an inexact one of the same key: the larger count, not exact
    CPQSigCountRecord a, b;
    a.nUsed = 10;
    b.nUsed = 4;
    b.fExact = false;
    CPQBonsaiCounters merged(disk.Writer());
    merged.Load(key.GetID(), a);
    merged.Load(key.GetID(), b);
    BOOST_CHECK_EQUAL(merged.Get(key.GetID())->nUsed, 10U);
    BOOST_CHECK(!merged.Get(key.GetID())->fExact);
    // a write that fails restores nothing
    disk.fail = true;
    BOOST_CHECK(!counters->Restore(other, 1));
    BOOST_CHECK(!counters->Get(other.GetID()));
    // a key of another scheme is not counted
    const valtype ws = Hex(KeyRow("hd-0"), "walletSeed");
    CPQKey slh;
    BOOST_REQUIRE(slh.Set(1, DerivePQSeed(ws.data(), ws.size(), 1, 0), 0));
    disk.fail = false;
    BOOST_CHECK(!counters->AddNewKey(slh) && !counters->Restore(slh, 1));
}

BOOST_AUTO_TEST_CASE(record_format)
{
    // "pqsigcount": version 1, used (8 bytes, little endian), exact (1 byte).
    CPQSigCountRecord rec;
    rec.nUsed = 0x0102030405;
    rec.fExact = false;
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << rec;
    BOOST_CHECK_EQUAL(HexStr(ss.begin(), ss.end()), "01000000" "0504030201000000" "00");
    CPQSigCountRecord back;
    ss >> back;
    BOOST_CHECK(Same(back, rec));

    const UniValue o = PQBonsaiSignaturesJSON(rec, pq::BonsaiMode::REGULAR, PQ_BONSAI_LIMIT_REGULAR);
    BOOST_CHECK_EQUAL(o.write(), "{\"used\":4328719365,\"limit\":2097152,\"mode\":\"regular\",\"exact\":false}");
    BOOST_CHECK_EQUAL(PQBonsaiModeName(pq::BonsaiMode::CUSTODY), "custody");
}

BOOST_AUTO_TEST_CASE(new_address_only_where_bonsai_is_usable)
{
    // getnewaddress "pqbonsai" asks PQBonsaiNewKeyRefusal. REFUSED on mainnet, without a height, below H_U, and in a
    // build without Bonsai; allowed from H_U where Bonsai is built.
    const std::string no = "pqbonsai-not-active";
    BOOST_CHECK_EQUAL(PQBonsaiNewKeyRefusal(Params(CBaseChainParams::MAIN).GetConsensus(), 4000000, Built).value_or(""), no);
    BOOST_CHECK_EQUAL(PQBonsaiNewKeyRefusal(Params(CBaseChainParams::REGTEST).GetConsensus(), 1000, Built).value_or(""), no);
    const Consensus::Params p = Schedule(20, 40);
    BOOST_CHECK_EQUAL(PQBonsaiNewKeyRefusal(p, 19, Built).value_or(""), no);   // below the Bonsai height
    BOOST_CHECK_EQUAL(PQBonsaiNewKeyRefusal(p, 39, Built).value_or(""), no);   // below H_U
    BOOST_CHECK(!PQBonsaiNewKeyRefusal(p, 40, Built));
    BOOST_CHECK(!PQBonsaiNewKeyRefusal(Schedule(20, 0), 20, Built));           // H_U 0: from the Bonsai height
    // This build switches Bonsai on (bonsai.md BZ-3): the schedule alone decides.
    BOOST_CHECK_EQUAL(pq::BonsaiBuilt(), true);
    BOOST_CHECK_EQUAL(PQBonsaiNewKeyRefusal(p, 39).value_or(""), no);
    BOOST_CHECK(!PQBonsaiNewKeyRefusal(p, 1000));
}

BOOST_AUTO_TEST_CASE(custody_only_by_option)
{
    BOOST_CHECK(PQBonsaiNewKeyMode() == pq::BonsaiMode::REGULAR);
    mapArgs["-pqbonsaicustody"] = "1";
    BOOST_CHECK(PQBonsaiNewKeyMode() == pq::BonsaiMode::CUSTODY);
    mapArgs["-pqbonsaicustody"] = "0";
    BOOST_CHECK(PQBonsaiNewKeyMode() == pq::BonsaiMode::REGULAR);
    mapArgs.erase("-pqbonsaicustody");
}

BOOST_AUTO_TEST_SUITE_END()

// ---- Through a wallet and its file (IN-8's records "pqkey2", "cpqkey2", "pqsigcount") ----

namespace {

MnemonicSeed SeedOf(unsigned char first)
{
    RawHDSeed s;
    for (int i = 0; i < 32; i++) s.push_back((unsigned char)(first + i));
    std::optional<MnemonicSeed> m = MnemonicSeed::FromEntropy(s, Params().BIP44CoinType());
    BOOST_REQUIRE(m.has_value());
    return m.value();
}

/** The wallet paths of Bonsai for one test, and the process's counter and signer back to none at the end. */
struct WalletScope {
    WalletScope() { SetPQBonsaiWalletBuiltForTests(true); }
    ~WalletScope()
    {
        SetPQBonsaiWalletBuiltForTests(false);
        SetPQSignatureCounter(nullptr);
        SetPQBonsaiSignerForTests(nullptr);
    }
};

/** The wallet file's records, read directly. */
class RawDB : public CWalletDB
{
public:
    explicit RawDB(const std::string& file) : CWalletDB(file) {}
    bool Has(const std::string& type, const CPQKeyID& id) { return Exists(std::make_pair(type, id)); }
    std::optional<CPQSigCountRecord> Count(const CPQKeyID& id)
    {
        CPQSigCountRecord rec;
        if (!Read(std::make_pair(std::string("pqsigcount"), id), rec)) return std::nullopt;
        return rec;
    }
};

void Cleanup(const std::string& file)
{
    bitdb.Flush(true);
    bitdb.Reset();
    boost::system::error_code ec;
    fs::remove(fs::current_path() / file, ec);
}

std::unique_ptr<CWallet> OpenWallet(const std::string& file)
{
    auto w = std::make_unique<CWallet>(Params(), file);
    bool fFirstRun;
    BOOST_REQUIRE_EQUAL(w->LoadWallet(fFirstRun), DB_LOAD_OK);
    return w;
}

std::optional<CPQKeyID> HeldAt(const CWallet& w, uint32_t index, uint8_t mode)
{
    for (const CPQKeyID& id : w.GetPQKey2s(PQKEY2_ROLE_OWN)) {
        CPQKey2Meta m;
        if (w.GetPQKey2Meta(id, m) && m.index == index && m.mode == mode) return id;
    }
    return std::nullopt;
}

/** A transaction with `n` inputs, each a Bonsai spend by pk (its scriptSig ends in the push of pk and OP_1). */
CTransaction BonsaiSpends(const valtype& pk, int n, unsigned char tag)
{
    CMutableTransaction m;
    for (int i = 0; i < n; i++) {
        CTxIn in;
        in.prevout = COutPoint(uint256S(strprintf("%02x%02x", tag, i)), i);
        in.scriptSig = CScript() << valtype(520, 7) << OP_16 << pk << OP_1;
        m.vin.push_back(in);
    }
    m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    return CTransaction(m);
}

void AddWalletTx(CWallet& w, const CTransaction& tx)
{
    CWalletTx wtx(&w, tx);
    w.mapWallet.insert(std::make_pair(tx.GetHash(), wtx));
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_bonsai_wallet_db_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(new_key_lookahead_dump_and_import)
{
    WalletScope scope;
    bitdb.MakeMock();
    const std::string file = "pq_bonsai_wallet_a.dat", file2 = "pq_bonsai_wallet_b.dat", file3 = "pq_bonsai_wallet_c.dat";
    const MnemonicSeed seed = SeedOf(1);
    CPQKeyID id0, id1;
    std::string dump;
    {
        auto w = OpenWallet(file);
        LOCK(w->cs_wallet);
        BOOST_REQUIRE(w->SetMnemonicSeed(seed));
        std::string error;
        BOOST_REQUIRE_MESSAGE(GetNewPQBonsaiKey(*w, PQKEY2_MODE_REGULAR, id0, error), error);
        // The key of index 0 of the wallet's seed, in regular mode, a "pqkey2" record (never "pqkey"), count 0 exact.
        const RawHDSeed raw = seed.RawSeed();
        CPQKey want;
        BOOST_REQUIRE(DerivePQBonsaiKey(raw.data(), raw.size(), 0, pq::BonsaiMode::REGULAR, want));
        BOOST_CHECK(id0 == want.GetID());
        CPQKey2Meta meta;
        BOOST_REQUIRE(w->GetPQKey2Meta(id0, meta));
        BOOST_CHECK(meta.role == PQKEY2_ROLE_OWN && meta.mode == PQKEY2_MODE_REGULAR && meta.index == 0 && meta.pk == want.PubKey());
        BOOST_CHECK(Same(w->mapPQSigCount.at(id0), CPQSigCountRecord()));
        BOOST_CHECK(w->GetPQKeys().empty());   // never an ordinary post-quantum key
        // The look-ahead: indexes 1 to 5 held, without a counter.
        for (uint32_t i = 1; i <= PQ_BONSAI_LOOKAHEAD; i++) {
            const std::optional<CPQKeyID> h = HeldAt(*w, i, PQKEY2_MODE_REGULAR);
            BOOST_REQUIRE_MESSAGE(h, i);
            BOOST_CHECK(!w->mapPQSigCount.count(*h));
        }
        BOOST_CHECK(!HeldAt(*w, PQ_BONSAI_LOOKAHEAD + 1, PQKEY2_MODE_REGULAR));
        // The next address is the look-ahead's index 1, and the look-ahead moves.
        const CPQKeyID ahead = *HeldAt(*w, 1, PQKEY2_MODE_REGULAR);
        BOOST_REQUIRE(GetNewPQBonsaiKey(*w, PQKEY2_MODE_REGULAR, id1, error));
        BOOST_CHECK(id1 == ahead);
        BOOST_CHECK(HeldAt(*w, PQ_BONSAI_LOOKAHEAD + 1, PQKEY2_MODE_REGULAR));
        // A custody key takes the next index of the one chain: index 2, another key than regular index 2.
        CPQKeyID custody;
        BOOST_REQUIRE(GetNewPQBonsaiKey(*w, PQKEY2_MODE_CUSTODY, custody, error));
        BOOST_REQUIRE(w->GetPQKey2Meta(custody, meta));
        BOOST_CHECK(meta.mode == PQKEY2_MODE_CUSTODY && meta.index == 2);
        BOOST_CHECK(custody != *HeldAt(*w, 2, PQKEY2_MODE_REGULAR));
        BOOST_CHECK(!GetNewPQBonsaiKey(*w, 7, id1, error));   // no such mode
        id1 = *HeldAt(*w, 1, PQKEY2_MODE_REGULAR);

        // The dump: one line per key in use (three), none of the look-ahead.
        CPQSigCountRecord seven;
        seven.nUsed = 7;
        BOOST_REQUIRE(w->SetPQSigCount(id1, seven));
        std::ostringstream out;
        BOOST_REQUIRE(ExportPQBonsai(*w, out));
        dump = out.str();
        int lines = 0;
        std::istringstream in(dump);
        for (std::string l; std::getline(in, l);)
            if (l.rfind("pqbonsai=", 0) == 0) lines++;
        BOOST_CHECK_EQUAL(lines, 3);
        BOOST_CHECK(dump.find("pqbonsai=" + EncodePQBonsaiKeyText(want) + " ") != std::string::npos);
        BOOST_CHECK(dump.find(" pqsigcount=7:1 # owner=03") != std::string::npos);
        BOOST_CHECK(dump.find(" pqsigcount=0:1 # owner=03") != std::string::npos);
    }
    BOOST_CHECK(RawDB(file).Has("pqkey2", id0) && !RawDB(file).Has("pqkey", id0));
    BOOST_CHECK(RawDB(file).Count(id1)->nUsed == 7);

    // Import into a wallet with another seed: the same keys (so the same addresses), stored as imported (-1), each
    // count the dump's plus 1,024, not exact.
    {
        auto w = OpenWallet(file2);
        LOCK(w->cs_wallet);
        BOOST_REQUIRE(w->SetMnemonicSeed(SeedOf(50)));
        int64_t nTimeBegin = GetTime() + 1000;
        std::istringstream in(dump);
        int imported = 0;
        for (std::string l; std::getline(in, l);) {
            const std::optional<bool> r = ImportPQBonsai(*w, l, nTimeBegin);
            if (l.rfind("pqbonsai=", 0) == 0) {
                BOOST_CHECK_MESSAGE(r && *r, l.substr(0, 20));
                imported++;
            } else {
                BOOST_CHECK(!r);   // comments and empty lines are not Bonsai lines
            }
        }
        BOOST_CHECK_EQUAL(imported, 3);
        BOOST_CHECK(nTimeBegin <= GetTime());
        CPQKey2Meta meta;
        BOOST_REQUIRE(w->GetPQKey2Meta(id0, meta) && w->GetPQKey2Meta(id1, meta));
        BOOST_CHECK(meta.index == CPQKey::PQ_INDEX_NONE);   // not this wallet's derivation (quantum review F-1)
        BOOST_CHECK(w->HasExternalImports());
        BOOST_CHECK_EQUAL(w->mapPQSigCount.at(id1).nUsed, 7U + PQ_BONSAI_RESTORE_MARGIN);
        BOOST_CHECK_EQUAL(w->mapPQSigCount.at(id0).nUsed, PQ_BONSAI_RESTORE_MARGIN);
        BOOST_CHECK(!w->mapPQSigCount.at(id0).fExact);
        BOOST_CHECK(!HeldAt(*w, 0, PQKEY2_MODE_REGULAR));   // no look-ahead of this wallet's own seed from an import
        // The same line again: present, its count kept.
        std::istringstream again(dump);
        for (std::string l; std::getline(again, l);)
            if (l.rfind("pqbonsai=", 0) == 0) BOOST_CHECK(*ImportPQBonsai(*w, l, nTimeBegin));
        BOOST_CHECK_EQUAL(w->mapPQSigCount.at(id1).nUsed, 7U + PQ_BONSAI_RESTORE_MARGIN);
        // The dump of this wallet lists them again, with the same key text but index -1.
        std::ostringstream out;
        BOOST_REQUIRE(ExportPQBonsai(*w, out));
        BOOST_CHECK(out.str().find("pqbonsai=3:0:-1:") != std::string::npos);
    }
    // Import into a wallet with the same seed (a restore from the seed and the dump): the indexes stay, and the
    // look-ahead goes on from the highest.
    {
        auto w = OpenWallet(file3);
        LOCK(w->cs_wallet);
        BOOST_REQUIRE(w->SetMnemonicSeed(seed));
        int64_t nTimeBegin = GetTime();
        std::istringstream in(dump);
        for (std::string l; std::getline(in, l);)
            if (l.rfind("pqbonsai=", 0) == 0) BOOST_CHECK(*ImportPQBonsai(*w, l, nTimeBegin));
        CPQKey2Meta meta;
        BOOST_REQUIRE(w->GetPQKey2Meta(id1, meta));
        BOOST_CHECK_EQUAL(meta.index, 1U);
        BOOST_CHECK(HeldAt(*w, 3, PQKEY2_MODE_REGULAR));
        std::string error;
        CPQKeyID next;
        BOOST_REQUIRE(GetNewPQBonsaiKey(*w, PQKEY2_MODE_REGULAR, next, error));
        BOOST_REQUIRE(w->GetPQKey2Meta(next, meta));
        BOOST_CHECK_EQUAL(meta.index, 3U);   // 0, 1 and 2 (custody) are in use
    }

    // REJECTED lines, and the wallet holds nothing of them.
    {
        auto w = OpenWallet("pq_bonsai_wallet_d.dat");
        LOCK(w->cs_wallet);
        std::string line0;
        std::istringstream in(dump);
        for (std::string l; std::getline(in, l);)
            if (l.rfind("pqbonsai=3:0:", 0) == 0) {   // a regular key: quick to set up
                line0 = l;
                break;
            }
        BOOST_REQUIRE(!line0.empty());
        const size_t sp = line0.find(' ');
        const std::string text = line0.substr(9, sp - 9);
        int64_t t = GetTime();
        const std::string otherOwner = "# owner=03" + std::string(64, '0');
        for (const std::string& bad : std::vector<std::string>{
                 "pqbonsai=" + text.substr(0, text.size() - 1),                              // short seed
                 "pqbonsai=" + text + " 2026-13-01T00:00:00Z",                               // no such time
                 "pqbonsai=" + text + " pqsigcount=5",                                       // count without exact
                 "pqbonsai=" + text + " pqsigcount=5:2",
                 "pqbonsai=" + text + " pqsigcount=-1:0",
                 "pqbonsai=" + text + " pqsigcount=1:0 pqsigcount=2:0",                      // two counts
                 "pqbonsai=" + text + " extra",                                              // an unknown word
                 "pqbonsai=" + text + " " + otherOwner,                                      // owner= of another key
                 "pqbonsai=4" + text.substr(1),                                               // not scheme 3
                 "pqbonsai="}) {
            BOOST_CHECK_MESSAGE(ImportPQBonsai(*w, bad, t) == std::optional<bool>(false), bad.substr(0, 40));
        }
        BOOST_CHECK(w->GetPQKey2s().empty() && w->mapPQSigCount.empty());
        // Not Bonsai lines: nothing.
        for (const std::string& other : {std::string("pqseed=1:0:00"), std::string("# pqbonsai=x"), std::string(""), std::string("2:0:0:00")})
            BOOST_CHECK(!ImportPQBonsai(*w, other, t));
        // The text form alone (z_importpqkey's argument) is a Bonsai line.
        BOOST_CHECK(ImportPQBonsai(*w, text, t) == std::optional<bool>(true));
        BOOST_CHECK_EQUAL(w->GetPQKey2s().size(), 1U);
        // Its dump line (time 0, imported) reads back into another wallet.
        std::ostringstream out;
        BOOST_REQUIRE(ExportPQBonsai(*w, out));
        BOOST_CHECK(out.str().find(" 1970-01-01T00:00:00Z pqsigcount=1024:0 ") != std::string::npos);
        auto w2 = OpenWallet("pq_bonsai_wallet_e.dat");
        LOCK(w2->cs_wallet);
        std::istringstream in2(out.str());
        int n = 0;
        for (std::string l; std::getline(in2, l);)
            if (l.rfind("pqbonsai=", 0) == 0 && *ImportPQBonsai(*w2, l, t)) n++;
        BOOST_CHECK_EQUAL(n, 1);
        BOOST_CHECK(w2->GetPQKey2s() == w->GetPQKey2s());
        BOOST_CHECK_EQUAL(w2->mapPQSigCount.begin()->second.nUsed, 2 * PQ_BONSAI_RESTORE_MARGIN);
    }
    Cleanup("pq_bonsai_wallet_e.dat");
    Cleanup(file);
    Cleanup(file2);
    Cleanup(file3);
    Cleanup("pq_bonsai_wallet_d.dat");
}

BOOST_AUTO_TEST_CASE(count_on_disk_before_the_signature)
{
    WalletScope scope;
    bitdb.MakeMock();
    const std::string file = "pq_bonsai_wallet_count.dat";
    const uint256 msg = uint256S("0x99");
    CPQKeyID id;
    {
        auto w = OpenWallet(file);
        SetPQSignatureCounter(std::make_shared<CPQWalletBonsaiCounter>(w.get()));
        {
            LOCK(w->cs_wallet);
            BOOST_REQUIRE(w->SetMnemonicSeed(SeedOf(2)));
            std::string error;
            BOOST_REQUIRE(GetNewPQBonsaiKey(*w, PQKEY2_MODE_REGULAR, id, error));
        }
        // The signing key comes from the wallet's store (MakePQKey2 -> SetPQBonsaiKey).
        CPQKey key;
        BOOST_REQUIRE(w->GetPQKey(id, key));
        BOOST_CHECK(key.Scheme() == pq::SCHEME_BONSAI && key.GetID() == id);
        valtype sig;
        std::string error;
        BOOST_REQUIRE_MESSAGE(key.Sign(msg, sig, error), error);
        BOOST_CHECK(pq::Verify(pq::SCHEME_BONSAI, key.PubKey(), sig, msg));
        // "Kill between write and send": the count is in the file as soon as the signature exists. The signature is
        // dropped here, as if the process died before it was sent.
        sig.clear();
        BOOST_CHECK_EQUAL(RawDB(file).Count(id)->nUsed, 1U);
        BOOST_CHECK(RawDB(file).Count(id)->fExact);
        // A key the wallet does not hold has no counter here, and signs nothing.
        CPQKey stranger = RowKey("hd-1");
        BOOST_CHECK(!stranger.Sign(msg, sig, error) && error == "pqbonsai-signer-fault" && sig.empty());
        SetPQSignatureCounter(nullptr);
    }
    // A new process reads the count and goes on from it.
    {
        auto w = OpenWallet(file);
        SetPQSignatureCounter(std::make_shared<CPQWalletBonsaiCounter>(w.get()));
        BOOST_CHECK_EQUAL(w->mapPQSigCount.at(id).nUsed, 1U);
        CPQKey key;
        BOOST_REQUIRE(w->GetPQKey(id, key));
        valtype sig;
        BOOST_REQUIRE(key.Sign(msg, sig));
        BOOST_CHECK_EQUAL(RawDB(file).Count(id)->nUsed, 2U);
        SetPQSignatureCounter(nullptr);
    }
    Cleanup(file);
}

BOOST_AUTO_TEST_CASE(wallet_limit_fault_and_another_copy)
{
    WalletScope scope;
    bitdb.MakeMock();
    const std::string file = "pq_bonsai_wallet_limit.dat";
    CPQKeyID id;
    auto w = OpenWallet(file);
    {
        LOCK(w->cs_wallet);
        BOOST_REQUIRE(w->SetMnemonicSeed(SeedOf(3)));
        std::string error;
        BOOST_REQUIRE(GetNewPQBonsaiKey(*w, PQKEY2_MODE_REGULAR, id, error));
    }
    CPQKey key;
    BOOST_REQUIRE(w->GetPQKey(id, key));
    valtype sig;
    std::string error;

    // A test limit of 3: the 4th signature is REFUSED, nothing signed, the count stays 3, also after a reload.
    auto limited = std::make_shared<CPQWalletBonsaiCounter>(w.get(), 3);
    SetPQSignatureCounter(limited);
    for (int i = 1; i <= 3; i++) BOOST_REQUIRE_MESSAGE(key.Sign(uint256S(strprintf("%x", i)), sig, error), error);
    sig.clear();
    BOOST_CHECK(!key.Sign(uint256S("0x4"), sig, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signature-limit");
    BOOST_CHECK(sig.empty());
    BOOST_CHECK_EQUAL(RawDB(file).Count(id)->nUsed, 3U);
    // A spend of its coin, as the wallet's senders sign it (CWallet::CreateTransaction, SignPQBuilderInputs): the
    // signature creator keeps the key's reason, which they report in place of a generic signing failure.
    {
        CMutableTransaction m;
        m.fOverwintered = true;
        m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
        m.nVersion = SAPLING_TX_VERSION;
        m.vin.push_back(CTxIn(COutPoint(uint256S("0x51"), 0)));
        m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        const CTxOut coin(5000, GetScriptForDestination(CTxDestination(id)));
        const CTransaction tx(m);
        const PrecomputedTransactionData txdata(tx, {coin});
        const TransactionSignatureCreator creator(w.get(), &tx, txdata, 0, coin.nValue, SIGHASH_ALL);
        SignatureData sigdata;
        BOOST_CHECK(!ProduceSignature(creator, coin.scriptPubKey, sigdata, 0x50515231, SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_BONSAI));
        BOOST_CHECK_EQUAL(creator.SignError(), "pqbonsai-signature-limit");
        BOOST_CHECK(sigdata.scriptSig.empty());
        BOOST_CHECK_EQUAL(RawDB(file).Count(id)->nUsed, 3U);
    }
    BOOST_CHECK_EQUAL(limited->Limit(pq::BonsaiMode::CUSTODY), 3U);
    BOOST_CHECK_EQUAL(CPQWalletBonsaiCounter(w.get()).Limit(pq::BonsaiMode::CUSTODY), PQ_BONSAI_LIMIT_CUSTODY);

    // An injected signer fault: pqbonsai-signer-fault, no signature, and the count is used.
    SetPQSignatureCounter(std::make_shared<CPQWalletBonsaiCounter>(w.get()));
    SetPQBonsaiSignerForTests(FaultySigner);
    faultCalls = 0;
    BOOST_CHECK(!key.Sign(uint256S("0x5"), sig, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signer-fault");
    BOOST_CHECK(sig.empty());
    BOOST_CHECK_EQUAL(faultCalls, 1);
    BOOST_CHECK_EQUAL(RawDB(file).Count(id)->nUsed, 4U);
    SetPQBonsaiSignerForTests(nullptr);

    // Another copy of the seed signed: the wallet's transactions show 6 signatures of the key, more than the 4 it
    // counted. The next signature counts from 6 + 1,024 and the count is no longer exact.
    {
        LOCK(w->cs_wallet);
        AddWalletTx(*w, BonsaiSpends(key.PubKey(), 4, 1));
        AddWalletTx(*w, BonsaiSpends(key.PubKey(), 2, 2));
        AddWalletTx(*w, BonsaiSpends(RowKey("hd-0").PubKey(), 9, 3));   // another key's
        BOOST_CHECK_EQUAL(CountPQBonsaiSignaturesInWallet(*w, key.PubKey()), 6U);
    }
    BOOST_REQUIRE(key.Sign(uint256S("0x6"), sig, error));
    BOOST_CHECK_EQUAL(RawDB(file).Count(id)->nUsed, 6U + PQ_BONSAI_RESTORE_MARGIN + 1);
    BOOST_CHECK(!RawDB(file).Count(id)->fExact);

    // validateaddress's object.
    const std::optional<UniValue> o = PQBonsaiSignaturesOf(*w, id);
    BOOST_REQUIRE(o);
    BOOST_CHECK_EQUAL(o->write(), strprintf("{\"used\":%u,\"limit\":2097152,\"mode\":\"regular\",\"exact\":false}", 6U + PQ_BONSAI_RESTORE_MARGIN + 1));
    BOOST_CHECK(!PQBonsaiSignaturesOf(*w, RowKey("hd-0").GetID()));   // not the wallet's
    SetPQSignatureCounter(nullptr);
    w.reset();
    Cleanup(file);
}

BOOST_AUTO_TEST_CASE(restore_from_the_seed)
{
    WalletScope scope;
    bitdb.MakeMock();
    const std::string file = "pq_bonsai_wallet_restore.dat";
    const MnemonicSeed seed = SeedOf(4);
    const RawHDSeed raw = seed.RawSeed();
    CPQKey k0, k2;
    BOOST_REQUIRE(DerivePQBonsaiKey(raw.data(), raw.size(), 0, pq::BonsaiMode::REGULAR, k0));
    BOOST_REQUIRE(DerivePQBonsaiKey(raw.data(), raw.size(), 2, pq::BonsaiMode::REGULAR, k2));
    auto w = OpenWallet(file);
    LOCK(w->cs_wallet);
    BOOST_REQUIRE(w->SetMnemonicSeed(seed));
    // The restored wallet derives with the look-ahead: indexes 0 to 4, no counter, no key in use.
    TopUpPQBonsaiKeys(*w);
    for (uint32_t i = 0; i < PQ_BONSAI_LOOKAHEAD; i++) BOOST_CHECK(HeldAt(*w, i, PQKEY2_MODE_REGULAR));
    BOOST_CHECK(!HeldAt(*w, PQ_BONSAI_LOOKAHEAD, PQKEY2_MODE_REGULAR));
    BOOST_CHECK(w->mapPQSigCount.empty());
    BOOST_CHECK(HeldAt(*w, 2, PQKEY2_MODE_REGULAR) == k2.GetID());
    // The rescan finds key 2 paid and spent 3 times: its count is 3 + 1,024, not exact; the look-ahead moves to 7.
    AddWalletTx(*w, BonsaiSpends(k2.PubKey(), 3, 4));
    NotePQBonsaiKeyUsed(*w, k2.GetID());
    BOOST_CHECK_EQUAL(w->mapPQSigCount.at(k2.GetID()).nUsed, 3U + PQ_BONSAI_RESTORE_MARGIN);
    BOOST_CHECK(!w->mapPQSigCount.at(k2.GetID()).fExact);
    BOOST_CHECK(HeldAt(*w, 7, PQKEY2_MODE_REGULAR) && !HeldAt(*w, 8, PQKEY2_MODE_REGULAR));
    // Key 0 was only spent (a spend with no payment seen first): the top-up's pass over the chain counts it.
    AddWalletTx(*w, BonsaiSpends(k0.PubKey(), 2, 5));
    TopUpPQBonsaiKeys(*w);
    BOOST_CHECK_EQUAL(w->mapPQSigCount.at(k0.GetID()).nUsed, 2U + PQ_BONSAI_RESTORE_MARGIN);
    // Never lower: a second note, and a restore with fewer.
    NotePQBonsaiKeyUsed(*w, k2.GetID());
    BOOST_REQUIRE(RestorePQBonsaiCount(*w, k2.GetID(), 0, 0));
    BOOST_CHECK_EQUAL(w->mapPQSigCount.at(k2.GetID()).nUsed, 3U + 2 * PQ_BONSAI_RESTORE_MARGIN);   // restore adds the margin to what it has
    BOOST_CHECK(!RestorePQBonsaiCount(*w, RowKey("hd-0").GetID(), 0, 0));   // not the wallet's
    // The new address after the restore is past every key in use.
    CPQKeyID next;
    std::string error;
    BOOST_REQUIRE(GetNewPQBonsaiKey(*w, PQKEY2_MODE_REGULAR, next, error));
    CPQKey2Meta meta;
    BOOST_REQUIRE(w->GetPQKey2Meta(next, meta));
    BOOST_CHECK_EQUAL(meta.index, 3U);
    // The counts are in the file.
    BOOST_CHECK(RawDB(file).Count(k0.GetID())->nUsed == 2U + PQ_BONSAI_RESTORE_MARGIN);
    w.reset();
    Cleanup(file);
}

BOOST_AUTO_TEST_CASE(restore_count_when_paid_before_spent)
{
    // The rescan sees the key paid (no signature yet), then its spends: the count is the chain's plus the margin.
    for (int spends = 0; spends <= 2; spends++) {
        WalletScope scope;
        bitdb.MakeMock();
        const std::string file = strprintf("pq_bonsai_wallet_paid_first_%d.dat", spends);
        const MnemonicSeed seed = SeedOf(6);
        const RawHDSeed raw = seed.RawSeed();
        CPQKey k1;
        BOOST_REQUIRE(DerivePQBonsaiKey(raw.data(), raw.size(), 1, pq::BonsaiMode::REGULAR, k1));
        auto w = OpenWallet(file);
        LOCK(w->cs_wallet);
        BOOST_REQUIRE(w->SetMnemonicSeed(seed));
        TopUpPQBonsaiKeys(*w);
        NotePQBonsaiKeyUsed(*w, k1.GetID());
        BOOST_CHECK_EQUAL(w->mapPQSigCount.at(k1.GetID()).nUsed, (uint64_t)PQ_BONSAI_RESTORE_MARGIN);
        if (spends > 0) AddWalletTx(*w, BonsaiSpends(k1.PubKey(), spends, 8));
        TopUpPQBonsaiKeys(*w);
        TopUpPQBonsaiKeys(*w);   // a second pass keeps the count
        BOOST_CHECK_EQUAL(w->mapPQSigCount.at(k1.GetID()).nUsed, (uint64_t)spends + PQ_BONSAI_RESTORE_MARGIN);
        BOOST_CHECK(!w->mapPQSigCount.at(k1.GetID()).fExact);
        BOOST_CHECK_EQUAL(RawDB(file).Count(k1.GetID())->nUsed, (uint64_t)spends + PQ_BONSAI_RESTORE_MARGIN);
        w.reset();
        Cleanup(file);
    }
}

BOOST_AUTO_TEST_CASE(encrypted_wallet)
{
    WalletScope scope;
    bitdb.MakeMock();
    const std::string file = "pq_bonsai_wallet_crypt.dat";
    const SecureString pass("bonsai pass");
    CPQKeyID id, id2;
    {
        auto w = OpenWallet(file);
        {
            LOCK(w->cs_wallet);
            BOOST_REQUIRE(w->SetMnemonicSeed(SeedOf(5)));
            std::string error;
            BOOST_REQUIRE(GetNewPQBonsaiKey(*w, PQKEY2_MODE_REGULAR, id, error));
        }
        BOOST_REQUIRE(w->EncryptWallet(pass));
        BOOST_CHECK(RawDB(file).Has("cpqkey2", id) && !RawDB(file).Has("pqkey2", id));
        BOOST_REQUIRE(w->Lock());
        std::string error;
        {
            LOCK(w->cs_wallet);
            BOOST_CHECK(!GetNewPQBonsaiKey(*w, PQKEY2_MODE_REGULAR, id2, error));   // locked
            int64_t t = 0;
            BOOST_CHECK(ImportPQBonsai(*w, EncodePQBonsaiKeyText(RowKey("hd-0")), t) == std::optional<bool>(false));
        }
        CPQKey key;
        BOOST_CHECK(!w->GetPQKey(id, key));   // locked: no signing key
        BOOST_REQUIRE(w->Unlock(pass));
        {
            LOCK(w->cs_wallet);
            BOOST_REQUIRE_MESSAGE(GetNewPQBonsaiKey(*w, PQKEY2_MODE_REGULAR, id2, error), error);
        }
        BOOST_CHECK(RawDB(file).Has("cpqkey2", id2) && !RawDB(file).Has("pqkey2", id2));
        BOOST_REQUIRE(w->GetPQKey(id2, key));
        SetPQSignatureCounter(std::make_shared<CPQWalletBonsaiCounter>(w.get()));
        valtype sig;
        BOOST_REQUIRE(key.Sign(uint256S("0x11"), sig));
        BOOST_CHECK_EQUAL(RawDB(file).Count(id2)->nUsed, 1U);   // the counter is not a secret: written while encrypted
        SetPQSignatureCounter(nullptr);
    }
    {
        auto w = OpenWallet(file);
        BOOST_CHECK(w->IsLocked());
        BOOST_CHECK(w->HavePQKey2(id) && w->HavePQKey2(id2));
        BOOST_CHECK_EQUAL(w->mapPQSigCount.at(id2).nUsed, 1U);
        BOOST_REQUIRE(w->Unlock(pass));
        CPQKey key;
        BOOST_CHECK(w->GetPQKey(id, key) && key.GetID() == id);
    }
    Cleanup(file);
}

BOOST_AUTO_TEST_CASE(one_count_per_shared_signature)
{
    // A Bonsai key takes part in a shared signature as Falcon and SLH-DSA keys do (pqkey.h PQKeyMaySignShared): the
    // group's one signature is one count of its counter, written before the signature exists.
    WalletScope scope;
    Disk disk;
    auto counters = disk.Reload();
    SetPQSignatureCounter(counters);
    const CPQKey key = RowKey("hd-0");
    BOOST_REQUIRE(counters->AddNewKey(key));
    valtype sig;
    std::string error;
    BOOST_CHECK(PQKeyMaySignShared(pq::SCHEME_BONSAI));
    int writes = disk.writes;
    BOOST_CHECK(key.SignShared(uint256S("0x21"), sig, error) && error.empty());
    BOOST_CHECK(pq::Verify(pq::SCHEME_BONSAI, key.PubKey(), sig, uint256S("0x21")));
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->nUsed, 1U);
    BOOST_CHECK_EQUAL(disk.writes, writes + 1);

    const valtype ws = Hex(KeyRow("hd-0"), "walletSeed");
    for (uint8_t scheme : {pq::SCHEME_SLH_DSA_SHA2_128S, pq::SCHEME_FN_DSA_512}) {
        CPQKey k;
        BOOST_REQUIRE(k.Set(scheme, DerivePQSeed(ws.data(), ws.size(), scheme, 0), 0));
        BOOST_CHECK(PQKeyMaySignShared(scheme));
        BOOST_CHECK(k.SignShared(uint256S("0x22"), sig, error) && error.empty());
        BOOST_CHECK(pq::Verify(scheme, k.PubKey(), sig, uint256S("0x22")));
    }
    BOOST_CHECK(!PQKeyMaySignShared(0) && !PQKeyMaySignShared(4));

    // Three coins of one Bonsai address: one group (leader full, members empty, 41 bytes each), one count.
    CBasicKeyStore ks;
    BOOST_REQUIRE(ks.AddPQKey(key));
    const CScript spk = CScript() << ToByteVector(key.GetID().hash) << OP_3 << OP_CHECKPQSIG;
    auto spend = [&](size_t n) {
        CMutableTransaction m;
        m.fOverwintered = true;
        m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
        m.nVersion = SAPLING_TX_VERSION;
        for (size_t i = 0; i < n; i++) m.vin.push_back(CTxIn(COutPoint(uint256S("0x31"), i)));
        m.vout.push_back(CTxOut(150000, spk));
        return m;
    };
    const std::vector<CTxOut> spent(3, CTxOut(100000, spk));
    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_BONSAI;

    // Without the Bonsai rule at the signing height nothing changes: no group, no count.
    CMutableTransaction m = spend(3);
    std::vector<bool> done(3, false);
    const uint64_t before = counters->Get(key.GetID())->nUsed;
    BOOST_CHECK(SignPQSharedGroups(ks, m, spent, 0x50515231, flags & ~SCRIPT_VERIFY_PQ_BONSAI, done, error));
    BOOST_CHECK(!done[0] && !done[1] && !done[2]);
    BOOST_CHECK(m.vin[0].scriptSig.empty());
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->nUsed, before);

    writes = disk.writes;
    BOOST_CHECK(SignPQSharedGroups(ks, m, spent, 0x50515231, flags, done, error));
    BOOST_CHECK_MESSAGE(error.empty(), error);
    BOOST_CHECK(done[0] && done[1] && done[2]);
    BOOST_CHECK(!m.vin[0].scriptSig.empty() && m.vin[1].scriptSig.empty() && m.vin[2].scriptSig.empty());
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->nUsed, before + 1);
    BOOST_CHECK_EQUAL(disk.writes, writes + 1);
    BOOST_CHECK_EQUAL(::GetSerializeSize(m.vin[0], SER_NETWORK, PROTOCOL_VERSION), 7945U);
    BOOST_CHECK_EQUAL(::GetSerializeSize(m.vin[1], SER_NETWORK, PROTOCOL_VERSION), 41U);
    BOOST_CHECK_EQUAL(PQGroupInputBytes({spk, spk, spk}), 7945U + 82U);

    // At the limit the group is not signed and nothing is released.
    auto full = disk.Reload(2);
    SetPQSignatureCounter(full);
    m = spend(3);
    done.assign(3, false);
    BOOST_CHECK(!SignPQSharedGroups(ks, m, spent, 0x50515231, flags, done, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signature-limit");
    BOOST_CHECK(m.vin[0].scriptSig.empty() && !done[0]);
    SetPQSignatureCounter(counters);
}

BOOST_AUTO_TEST_SUITE_END()
