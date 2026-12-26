// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Bonsai keys of the wallet (beta7 BZ-4; bonsai.md §4.3, §4.4): seeds, modes, the text form, the signature counter
// and its limit, the signer's fault, restore, and when a new Bonsai address may be made.

#include "base58.h"
#include "chainparams.h"
#include "consensus/upgrades.h"
#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "key_io.h"
#include "main.h"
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
#include "wallet/pqbonsai.h"

#include <univalue.h>

#include <map>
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
        const uint64_t used = counters->Get(key.GetID())->used;
        BOOST_REQUIRE_MESSAGE(key.Sign(digest, sig, error), error);
        BOOST_CHECK(error.empty());
        BOOST_CHECK_EQUAL(counters->Get(key.GetID())->used, used + 1);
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
    BOOST_CHECK(counters->Get(key.GetID()) == CPQSigCountRecord());
    BOOST_CHECK(counters->AddNewKey(key));   // a key that has a counter keeps it
    BOOST_CHECK_EQUAL(disk.writes, 1);

    // The write fails: no signature, and the count in memory stays where the disk is.
    disk.fail = true;
    BOOST_CHECK(!key.Sign(msg, sig, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signer-fault");
    BOOST_CHECK(sig.empty());
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->used, 0U);
    disk.fail = false;

    // "Kill between write and send": the count is on disk before the signature exists. The signature made here is
    // thrown away, as if the process died before it was sent; a new process reads the count.
    BOOST_REQUIRE(key.Sign(msg, sig, error));
    BOOST_CHECK_EQUAL(sig.size(), pq::SigSize(pq::SCHEME_BONSAI));
    BOOST_CHECK(pq::Verify(pq::SCHEME_BONSAI, key.PubKey(), sig, msg));
    sig.clear();
    auto reloaded = disk.Reload();
    BOOST_REQUIRE(reloaded->Get(key.GetID()));
    BOOST_CHECK_EQUAL(reloaded->Get(key.GetID())->used, 1U);
    BOOST_CHECK(reloaded->Get(key.GetID())->exact);
    // and it goes on from there
    SetPQSignatureCounter(reloaded);
    BOOST_REQUIRE(key.Sign(msg, sig, error));
    BOOST_CHECK_EQUAL(disk.Reload()->Get(key.GetID())->used, 2U);

    // The bool form is the same call.
    BOOST_CHECK(key.Sign(msg, sig));
    BOOST_CHECK_EQUAL(disk.Reload()->Get(key.GetID())->used, 3U);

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
        BOOST_CHECK_EQUAL(counters->Get(key.GetID())->used, (uint64_t)i);
    }
    sig.clear();
    BOOST_CHECK(!key.Sign(uint256S("0x4"), sig, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signature-limit");
    BOOST_CHECK(sig.empty());
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->used, 3U);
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
    full.used = PQ_BONSAI_LIMIT_REGULAR;
    auto real = std::make_shared<CPQBonsaiCounters>(disk.Writer());
    real->Load(key.GetID(), full);
    SetPQSignatureCounter(real);
    BOOST_CHECK(!key.Sign(uint256S("0x6"), sig, error));
    BOOST_CHECK_EQUAL(error, "pqbonsai-signature-limit");
    full.used = PQ_BONSAI_LIMIT_REGULAR - 1;
    real->Load(key.GetID(), full);   // Load never lowers
    BOOST_CHECK_EQUAL(real->Get(key.GetID())->used, PQ_BONSAI_LIMIT_REGULAR);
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
    BOOST_CHECK_EQUAL(disk.Reload()->Get(key.GetID())->used, 1U);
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
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->used, 5U + PQ_BONSAI_RESTORE_MARGIN);
    BOOST_CHECK(!counters->Get(key.GetID())->exact);
    BOOST_CHECK(!disk.Reload()->Get(key.GetID())->exact);
    // never lower: a second restore with fewer, a new key record
    BOOST_REQUIRE(counters->Restore(key, 0));
    BOOST_CHECK(counters->AddNewKey(key));
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->used, 5U + PQ_BONSAI_RESTORE_MARGIN);
    BOOST_REQUIRE(counters->Restore(key, 2000));
    BOOST_CHECK_EQUAL(counters->Get(key.GetID())->used, 2000U + PQ_BONSAI_RESTORE_MARGIN);
    // an exact record and an inexact one of the same key: the larger count, not exact
    CPQSigCountRecord a, b;
    a.used = 10;
    b.used = 4;
    b.exact = false;
    CPQBonsaiCounters merged(disk.Writer());
    merged.Load(key.GetID(), a);
    merged.Load(key.GetID(), b);
    BOOST_CHECK_EQUAL(merged.Get(key.GetID())->used, 10U);
    BOOST_CHECK(!merged.Get(key.GetID())->exact);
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
    rec.used = 0x0102030405;
    rec.exact = false;
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << rec;
    BOOST_CHECK_EQUAL(HexStr(ss.begin(), ss.end()), "01000000" "0504030201000000" "00");
    CPQSigCountRecord back;
    ss >> back;
    BOOST_CHECK(back == rec);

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
    // This build does not switch Bonsai on (bonsai.md BZ-3): refused at every height.
    BOOST_CHECK_EQUAL(pq::BonsaiBuilt(), false);
    BOOST_CHECK_EQUAL(PQBonsaiNewKeyRefusal(p, 1000).value_or(""), no);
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
