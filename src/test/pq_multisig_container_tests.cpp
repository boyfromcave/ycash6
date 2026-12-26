// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Falcon multisig, the co-signing container, the policy record and pqmultisig_create (pqmultisig_tx.h), against the
// rows of data/pq_multisig_static.json (the reference model's file: containers, large_containers, combines, creates,
// records, policies), then the four stateless RPCs of rpc/pqmultisig.cpp on a chain, and the fuzz corpus.
//
// To write the fuzz corpus again, only when the static file changes:
//   PQ_MULTISIG_CONTAINER_CORPUS_WRITE=src/fuzzing/PQMultisigContainer/input src/test/test_bitcoin --run_test=pq_multisig_container_tests/fuzz_seeds
// fuzz_corpus_files reads src/fuzzing/PQMultisigContainer from the working directory (src/, the top directory or
// src/test/), or from the directory that PQ_MULTISIG_CONTAINER_CORPUS names.

#include "chainparams.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "core_io.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "crypto/sha256.h"
#include "fs.h"
#include "main.h"
#include "policy/policy.h"
#include "policy/pqmultisigpolicy.h"
#include "pqmultisig_tx.h"
#include "random.h"
#include "rpc/server.h"
#include "script/interpreter.h"
#include "script/pqmultisig.h"
#include "streams.h"
#include "util/strencodings.h"
#include "version.h"

#include "fuzzing/PQMultisigContainer/harness.h"
#include "test/data/pq_multisig_static.json.h"
#include "test/test_bitcoin.h"

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <string>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

typedef std::vector<unsigned char> valtype;
using namespace pqmultisig;

namespace {

const uint8_t FALCON = pq::SCHEME_FN_DSA_512;
const uint32_t PQREADY = 0x50515231, VAULT = 0x6d5b7a31;
const unsigned int PQ = SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON;

const UniValue& Static()
{
    static const UniValue doc = [] {
        UniValue d;
        const unsigned char* begin = json_tests::pq_multisig_static;
        BOOST_REQUIRE(d.read(std::string(begin, begin + sizeof(json_tests::pq_multisig_static))));
        BOOST_REQUIRE_EQUAL(d["format"].get_str(), "ycash-pq-multisig-static-1");
        return d;
    }();
    return doc;
}

uint8_t Net(const std::string& name)
{
    uint8_t b = 0xff;
    BOOST_REQUIRE(NetworkByte(name, b));
    return b;
}

/** The code of the pqmultisig::Error that f throws, "" if none. */
std::string Code(const std::function<void()>& f, std::string* what = nullptr)
{
    try {
        f();
    } catch (const Error& e) {
        if (what) *what = e.what();
        return e.code;
    }
    return "";
}

std::string Detail(const std::string& what)
{
    const size_t at = what.find(": ");
    return at == std::string::npos ? "" : what.substr(at + 2);
}

template <typename T> std::string Hex(const T& bytes) { return HexStr(bytes.begin(), bytes.end()); }

/** Switches the multisig forms on (PQMultisigFormsBuilt) for one scope. */
struct Forms {
    bool before;
    explicit Forms(bool on = true) : before(PQMultisigFormsBuilt()) { SetPQMultisigFormsBuiltForTest(on); }
    ~Forms() { SetPQMultisigFormsBuiltForTest(before); }
};

struct Key {
    valtype pk, sk;
    uint256 hash;
};

/** Key i of `keys` in the static file. */
const Key& TestKey(size_t i)
{
    static std::map<size_t, Key> cache;
    if (!cache.count(i)) {
        const UniValue& row = Static()["keys"][i];
        Key k;
        BOOST_REQUIRE(pq::KeyGen(FALCON, ParseHex(row["seed"].get_str()), k.pk, k.sk));
        BOOST_REQUIRE_EQUAL(Hex(k.pk), row["pk"].get_str());
        k.hash = pq::KeyHash(FALCON, k.pk);
        cache[i] = k;
    }
    return cache.at(i);
}

valtype PolicyOf(size_t k, std::vector<uint256> hashes)
{
    std::vector<valtype> sorted;
    for (const uint256& h : hashes) sorted.emplace_back(h.begin(), h.end());
    std::sort(sorted.begin(), sorted.end());
    valtype policy = {(unsigned char)k, (unsigned char)hashes.size()};
    for (const valtype& h : sorted) policy.insert(policy.end(), h.begin(), h.end());
    return policy;
}

/** A record of `key` for every input of `c`, signed now. */
SignerRecord Sign(const Container& c, const Key& key)
{
    SignerRecord s;
    s.pubkey = key.pk;
    const auto at = std::find(c.parsed.keyHashes.begin(), c.parsed.keyHashes.end(), key.hash);
    BOOST_REQUIRE(at != c.parsed.keyHashes.end());
    s.index = at - c.parsed.keyHashes.begin();
    const CTransaction tx(c.tx);
    const std::vector<CTxOut> spent = c.Spent();
    const PrecomputedTransactionData txdata(tx, spent);
    for (size_t i = 0; i < tx.vin.size(); i++) {
        valtype sig;
        BOOST_REQUIRE(pq::Sign(FALCON, key.sk, SignatureHash(spent[i].scriptPubKey, tx, i, SIGHASH_ALL, spent[i].nValue, c.branchId, txdata), sig));
        sig.push_back(SIGHASH_ALL);
        s.sigs.push_back(sig);
    }
    return s;
}

void AddSigner(Container& c, const SignerRecord& s)
{
    c.signers.push_back(s);
    std::sort(c.signers.begin(), c.signers.end(), [](const SignerRecord& a, const SignerRecord& b) { return a.index < b.index; });
}

/** A 2-of-3 of keys 0, 1, 2 that spends `prevouts` (each 1 YEC), with outputs of 0.3 YEC and change. */
Container Fixture(const std::vector<COutPoint>& prevouts, uint8_t network = 2, uint32_t branch = PQREADY, uint32_t expiry = 500)
{
    Container c;
    c.network = network;
    c.branchId = branch;
    c.policy = PolicyOf(2, {TestKey(0).hash, TestKey(1).hash, TestKey(2).hash});
    c.parsed = *ParsePQMultisigPolicy(c.policy);
    c.tx.fOverwintered = true;
    c.tx.nVersion = SAPLING_TX_VERSION;
    c.tx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    c.tx.nExpiryHeight = expiry;
    for (const COutPoint& op : prevouts) {
        c.tx.vin.emplace_back(op);
        c.amounts.push_back(COIN);
    }
    c.tx.vout.emplace_back(30 * COIN / 100, CScript() << OP_DUP << OP_HASH160 << valtype(20, 7) << OP_EQUALVERIFY << OP_CHECKSIG);
    c.tx.vout.emplace_back(prevouts.size() * COIN - 30 * COIN / 100 - 50000, c.Script());
    return c;
}

/** The binary form of `c`, with its checksum. */
valtype Binary(const Container& c)
{
    valtype data = c.Body();
    unsigned char sum[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data.data(), data.size()).Finalize(sum);
    data.insert(data.end(), std::begin(sum), std::end(sum));
    return data;
}

std::string Text(const valtype& binary) { return EncodeBase64(binary.data(), binary.size()); }

/** With the checksum made right again after a change. */
std::string Reseal(valtype binary)
{
    binary.resize(binary.size() - CSHA256::OUTPUT_SIZE);
    unsigned char sum[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(binary.data(), binary.size()).Finalize(sum);
    binary.insert(binary.end(), std::begin(sum), std::end(sum));
    return Text(binary);
}

/** The verdict of running every input of `tx` against the policy's script. */
bool Verifies(const CTransaction& tx, const Container& c, unsigned int flags)
{
    const std::vector<CTxOut> spent = c.Spent();
    const PrecomputedTransactionData txdata(tx, spent);
    for (size_t i = 0; i < tx.vin.size(); i++) {
        ScriptError err;
        if (!VerifyScript(tx.vin[i].scriptSig, spent[i].scriptPubKey, flags, TransactionSignatureChecker(&tx, txdata, i, spent[i].nValue), c.branchId, &err)) {
            BOOST_TEST_MESSAGE("input " << i << ": " << ScriptErrorString(err));
            return false;
        }
    }
    return true;
}

std::string FileName(const std::string& name)
{
    std::string out;
    for (char ch : name) out += (isalnum((unsigned char)ch) ? ch : '_');
    return out;
}

/** The fuzz inputs that the static file's containers make: the bytes where the text is canonical base64, else the text. */
std::map<std::string, valtype> Seeds()
{
    std::map<std::string, valtype> out;
    for (const UniValue& row : Static()["containers"].getValues()) {
        const std::string text = row["container"].get_str();
        bool invalid = false;
        const valtype raw = DecodeBase64(text.c_str(), &invalid);
        const uint8_t net = Net(row["network"].get_str());
        valtype seed;
        if (!invalid && Text(raw) == text) {
            seed.push_back(net);
            seed.insert(seed.end(), raw.begin(), raw.end());
        } else {
            seed.push_back(net | 4);
            seed.insert(seed.end(), text.begin(), text.end());
        }
        out["static_" + FileName(row["name"].get_str()) + ".bin"] = seed;
    }
    return out;
}

fs::path CorpusDir()
{
    if (const char* dir = std::getenv("PQ_MULTISIG_CONTAINER_CORPUS")) return fs::path(dir);
    for (const char* c : {"fuzzing/PQMultisigContainer", "src/fuzzing/PQMultisigContainer", "../fuzzing/PQMultisigContainer"}) {
        if (fs::is_directory(fs::path(c) / "input")) return fs::path(c);
    }
    return fs::path();
}

valtype FileBytes(const fs::path& path)
{
    std::ifstream f(path.string().c_str(), std::ios::binary);
    return valtype((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_multisig_container_tests, BasicTestingSetup)

// Every row of "containers", in the order of the reader's table (the two-fault rows name the earlier error).
BOOST_AUTO_TEST_CASE(container_vectors)
{
    Forms forms;   // for the sigops of the spend
    int read = 0, complete = 0;
    for (const UniValue& row : Static()["containers"].getValues()) {
        const std::string name = row["name"].get_str();
        const std::string text = row["container"].get_str();
        Container c;
        std::string what;
        const std::string error = Code([&] { c = DecodeContainer(text, Net(row["network"].get_str())); }, &what);
        BOOST_CHECK_MESSAGE(error == row["error"].get_str(), name << ": " << what << ", not " << row["error"].get_str());
        if (!error.empty() || !row["error"].get_str().empty()) continue;
        read++;
        BOOST_CHECK_MESSAGE(c.Encode() == text, name << ": encodes to another text");
        const UniValue& d = row["decode"];
        const std::string net = row["network"].get_str();
        BOOST_CHECK_EQUAL(strprintf("%08x", c.branchId), d["branchid"].get_str());
        BOOST_CHECK_EQUAL(PolicyAddress(net, PQMultisigPolicyHash(c.policy)), d["address"].get_str());
        BOOST_CHECK_EQUAL((int)c.parsed.k, d["k"].get_int());
        BOOST_CHECK_EQUAL((int)c.parsed.keyHashes.size(), d["n"].get_int());
        BOOST_REQUIRE_EQUAL(c.tx.vin.size(), d["inputs"].size());
        for (size_t i = 0; i < c.tx.vin.size(); i++) {
            BOOST_CHECK_EQUAL(c.tx.vin[i].prevout.hash.GetHex(), d["inputs"][i]["txid"].get_str());
            BOOST_CHECK_EQUAL((int64_t)c.tx.vin[i].prevout.n, d["inputs"][i]["vout"].get_int64());
            BOOST_CHECK_EQUAL(c.amounts[i], d["inputs"][i]["amount"].get_int64());
        }
        BOOST_REQUIRE_EQUAL(c.tx.vout.size(), d["outputs"].size());
        for (size_t i = 0; i < c.tx.vout.size(); i++) {
            BOOST_CHECK_EQUAL(Hex(c.tx.vout[i].scriptPubKey), d["outputs"][i]["script"].get_str());
            BOOST_CHECK_EQUAL(c.tx.vout[i].nValue, d["outputs"][i]["amount"].get_int64());
        }
        BOOST_CHECK_EQUAL(c.Fee(), d["fee"].get_int64());
        BOOST_CHECK_EQUAL((int64_t)c.tx.nExpiryHeight, d["expiryheight"].get_int64());
        const std::vector<bool> valid = c.Validity();
        BOOST_REQUIRE_EQUAL(c.signers.size(), d["signers"].size());
        for (size_t j = 0; j < c.signers.size(); j++) {
            BOOST_CHECK_EQUAL(KeyAddress(net, c.parsed.keyHashes[c.signers[j].index]), d["signers"][j]["address"].get_str());
            BOOST_CHECK_MESSAGE(valid[j] == d["signers"][j]["valid"].get_bool(), name << ": signer " << j);
        }
        BOOST_CHECK_EQUAL((int)c.Have(), d["have"].get_int());
        BOOST_CHECK_EQUAL((int)c.parsed.k, d["need"].get_int());
        BOOST_CHECK_EQUAL(c.Have() >= c.parsed.k, d["complete"].get_bool());
        // Combining it alone, then finalizing.
        BOOST_CHECK_MESSAGE(Code([&] { Combine({c}); }) == row["combine_error"].get_str(), name << ": combine");
        CMutableTransaction tx;
        const std::string fin = Code([&] { tx = Finalize(c); });
        BOOST_CHECK_MESSAGE(fin == row["finalize_error"].get_str(), name << ": finalize " << fin);
        if (fin.empty()) {
            complete++;
            const CTransaction ctx(tx);
            BOOST_CHECK_EQUAL(EncodeHexTx(ctx), row["hex"].get_str());
            BOOST_CHECK_EQUAL(ctx.GetHash().GetHex(), row["txid"].get_str());
            BOOST_CHECK_MESSAGE(Verifies(ctx, c, STANDARD_SCRIPT_VERIFY_FLAGS | PQ), name << ": the script check");
            // k = 6 is valid in a block and not relayed: its scriptSig is over the relay bound, so check only the sigops.
            for (const CTxIn& in : ctx.vin) BOOST_CHECK_EQUAL(PQMultisigInputSigOps(in.scriptSig), 20 * c.parsed.k);
        }
    }
    BOOST_CHECK_GE(read, 25);
    BOOST_CHECK_GE(complete, 8);
}

// The recipes of "large_containers": the sums that wrap in 64 bits, and the two sides of the size bound.
BOOST_AUTO_TEST_CASE(large_container_vectors)
{
    for (const UniValue& row : Static()["large_containers"].getValues()) {
        Container c;
        c.network = Net(row["network"].get_str());
        c.branchId = std::stoul(row["branchid"].get_str(), nullptr, 16);
        c.policy = ParseHex(row["policy"].get_str());
        c.parsed = *ParsePQMultisigPolicy(c.policy);
        c.tx.fOverwintered = true;
        c.tx.nVersion = SAPLING_TX_VERSION;
        c.tx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
        c.tx.nExpiryHeight = row["expiryheight"].get_int64();
        const uint256 hash(ParseHex(row["inputs"]["hash"].get_str()));
        for (int i = 0; i < row["inputs"]["count"].get_int(); i++) {
            c.tx.vin.emplace_back(COutPoint(hash, i));
            c.amounts.push_back(row["inputs"]["amount"].get_int64());
        }
        const valtype script = ParseHex(row["outputs"]["script"].get_str());
        for (int i = 0; i < row["outputs"]["count"].get_int(); i++) {
            c.tx.vout.emplace_back(row["outputs"]["amount"].get_int64(), CScript(script.begin(), script.end()));
        }
        const valtype bin = Binary(c);
        BOOST_CHECK_EQUAL((int64_t)bin.size(), row["size"].get_int64());
        unsigned char sum[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(bin.data(), bin.size()).Finalize(sum);
        BOOST_CHECK_EQUAL(HexStr(sum, sum + sizeof(sum)), row["sha256"].get_str());
        const std::string text = Text(bin);
        BOOST_CHECK_LE(text.size(), MAX_CONTAINER_TEXT);
        Container read;
        BOOST_CHECK_EQUAL(Code([&] { read = DecodeContainer(text, c.network); }), row["error"].get_str());
        if (row["error"].get_str().empty()) BOOST_CHECK(read.Encode() == text);
    }
}

// Every row of "combines", in every order of its containers: the same error, the same result.
BOOST_AUTO_TEST_CASE(combine_vectors)
{
    for (const UniValue& row : Static()["combines"].getValues()) {
        const std::string name = row["name"].get_str();
        std::vector<Container> all;
        for (const UniValue& text : row["containers"].getValues()) all.push_back(DecodeContainer(text.get_str(), Net(row["network"].get_str())));
        std::vector<size_t> order(all.size());
        for (size_t i = 0; i < order.size(); i++) order[i] = i;
        bool first = true;
        do {
            std::vector<Container> in;
            for (size_t i : order) in.push_back(all[i]);
            Container out;
            std::string what;
            const std::string error = Code([&] { out = Combine(in); }, &what);
            BOOST_CHECK_MESSAGE(error == row["error"].get_str(), name << ": " << error);
            if (first && row.exists("signer")) BOOST_CHECK_EQUAL(Detail(what), row["signer"].get_str());
            if (error.empty() && row.exists("result")) BOOST_CHECK_MESSAGE(out.Encode() == row["result"].get_str(), name << ": another result");
            first = false;
        } while (std::next_permutation(order.begin(), order.end()));
    }
}

// "creates": pqmultisig_create's policy and its errors in order; "policies": the record of each, and create's verdict.
BOOST_AUTO_TEST_CASE(create_vectors)
{
    for (const UniValue& row : Static()["creates"].getValues()) {
        std::vector<std::string> entries;
        for (const UniValue& e : row["entries"].getValues()) entries.push_back(e.get_str());
        valtype policy;
        const std::string error = Code([&] { policy = CreatePolicy(row["network"].get_str(), row["k"].get_int64(), entries); });
        BOOST_CHECK_MESSAGE(error == row["error"].get_str(), row["name"].get_str() << ": " << error);
        if (error.empty()) BOOST_CHECK_EQUAL(PolicyAddress(row["network"].get_str(), PQMultisigPolicyHash(policy)), row["address"].get_str());
    }
    for (const UniValue& row : Static()["policies"].getValues()) {
        const valtype policy = ParseHex(row["policy"].get_str());
        BOOST_CHECK_EQUAL(Hex(PolicyScript(policy)), row["script"].get_str());
        for (const std::string net : {"main", "test", "regtest"}) {
            BOOST_CHECK_EQUAL(PolicyAddress(net, PQMultisigPolicyHash(policy)), row["addresses"][net].get_str());
        }
        std::vector<std::string> entries;
        for (const UniValue& h : row["keyhashes"].getValues()) entries.push_back(KeyAddress("main", uint256(ParseHex(h.get_str()))));
        valtype made;
        const std::string error = Code([&] { made = CreatePolicy("main", row["k"].get_int64(), entries); });
        BOOST_CHECK_MESSAGE(error == row["create_error"].get_str(), row["name"].get_str() << ": " << error);
        if (error.empty()) BOOST_CHECK(made == policy);
        if (row.exists("record")) BOOST_CHECK_EQUAL(MakeRecord("main", policy).write(), row["record"].write());
        BOOST_CHECK_EQUAL((int64_t)PQMultisigSpendInputSize(row["k"].get_int64(), row["n"].get_int64()) - 43, row["scriptsig_size"].get_int64());
    }
}

// "records": what pqmultisig_import reads, errors in the order of spec 4.2.
BOOST_AUTO_TEST_CASE(record_vectors)
{
    for (const UniValue& row : Static()["records"].getValues()) {
        valtype policy;
        const std::string error = Code([&] { policy = ReadRecord(row["network"].get_str(), row["record"]); });
        BOOST_CHECK_MESSAGE(error == row["error"].get_str(), row["name"].get_str() << ": " << error);
        if (error.empty()) BOOST_CHECK_EQUAL(MakeRecord(row["network"].get_str(), policy).write(), row["record"].write());
    }
    // Neither a number with a fraction nor a value of another type is an integer of the record.
    UniValue rec = MakeRecord("regtest", PolicyOf(2, {TestKey(0).hash, TestKey(1).hash, TestKey(2).hash}));
    BOOST_CHECK_EQUAL(Code([&] { ReadRecord("regtest", rec); }), "");
    for (const char* bad : {"2.0", "2e0", "true", "null", "[2]"}) {
        UniValue r = rec;
        UniValue v;
        BOOST_REQUIRE(v.read(std::string("[") + bad + "]"));
        r.pushKV("k", v[0]);
        BOOST_CHECK_MESSAGE(Code([&] { ReadRecord("regtest", r); }) == "pqmultisig-record-mismatch", bad);
    }
    BOOST_CHECK_EQUAL(Code([&] { ReadRecord("regtest", UniValue(UniValue::VARR)); }), "pqmultisig-record-mismatch");
}

// The text bound before decoding, then the decoded bound.
BOOST_AUTO_TEST_CASE(text_and_size_bounds)
{
    BOOST_CHECK_EQUAL(MAX_CONTAINER_TEXT, 4 * ((MAX_CONTAINER_BYTES + 2) / 3));
    // One character over the text bound: refused before anything is decoded, whatever the characters are.
    const std::string over(MAX_CONTAINER_TEXT + 1, 'A');
    BOOST_CHECK_EQUAL(Code([&] { DecodeContainer(over, 2); }), "pqmultisig-container-malformed");
    // At the text bound: 2,097,153 bytes once decoded, one above the decoded bound.
    const std::string at(MAX_CONTAINER_TEXT, 'A');
    BOOST_CHECK_EQUAL(Code([&] { DecodeContainer(at, 2); }), "pqmultisig-container-malformed");
}

// More than 16 records, and the sums that wrap in 64 bits, made here.
BOOST_AUTO_TEST_CASE(records_and_sums)
{
    Container c = Fixture({COutPoint(uint256S("01"), 0)});
    c.signers.clear();
    // 17 records of made-up keys: refused as malformed before any key is hashed (their keys are no keys of the policy).
    for (int j = 0; j < 17; j++) {
        SignerRecord s;
        s.index = j;
        s.pubkey = valtype(FALCON_PUBKEY_BYTES, 0x09);
        s.sigs.assign(1, valtype(FALCON_SIG_BYTES, 1));
        c.signers.push_back(s);
    }
    BOOST_CHECK_EQUAL(Code([&] { DecodeContainer(Text(Binary(c)), 2); }), "pqmultisig-container-malformed");
    // Amounts: one above MAX_MONEY; two that each are in range but whose sum is not; a sum that would wrap.
    for (const std::vector<CAmount>& amounts : std::vector<std::vector<CAmount>>{{MAX_MONEY + 1}, {-1}, {MAX_MONEY, 1}, {MAX_MONEY, MAX_MONEY},
                                                                                  {std::numeric_limits<CAmount>::max(), 2}}) {
        Container d = Fixture(std::vector<COutPoint>(amounts.size() == 1 ? 1 : 2, COutPoint()));
        if (amounts.size() == 2) d.tx.vin[1].prevout = COutPoint(uint256S("02"), 0);
        d.tx.vin[0].prevout = COutPoint(uint256S("01"), 0);
        d.tx.vout.resize(1);
        d.tx.vout[0].nValue = 0;
        d.amounts = amounts;
        BOOST_CHECK_EQUAL(Code([&] { DecodeContainer(Text(Binary(d)), 2); }), "pqmultisig-container-malformed");
    }
    // Outputs: the same, refused as the transaction's shape.
    for (const std::vector<CAmount>& values : std::vector<std::vector<CAmount>>{{MAX_MONEY + 1}, {-1}, {MAX_MONEY, 1}, {std::numeric_limits<CAmount>::max(), 2}}) {
        Container d = Fixture({COutPoint(uint256S("01"), 0)});
        d.tx.vout.resize(values.size(), d.tx.vout[0]);
        for (size_t i = 0; i < values.size(); i++) d.tx.vout[i].nValue = values[i];
        d.amounts = {MAX_MONEY};
        BOOST_CHECK_EQUAL(Code([&] { DecodeContainer(Text(Binary(d)), 2); }), "pqmultisig-container-shape");
    }
}

// Each refusal of row 7 that MS-5 names, made from a valid container.
BOOST_AUTO_TEST_CASE(shape_refusals)
{
    const Container base = Fixture({COutPoint(uint256S("01"), 0), COutPoint(uint256S("02"), 1)});
    BOOST_REQUIRE_EQUAL(Code([&] { DecodeContainer(base.Encode(), 2); }), "");
    const std::vector<std::pair<std::string, std::function<void(Container&)>>> changes = {
        {"lock time 1", [](Container& c) { c.tx.nLockTime = 1; }},
        {"lock time as a date", [](Container& c) { c.tx.nLockTime = 1700000000; }},
        {"sequence 0", [](Container& c) { c.tx.vin[1].nSequence = 0; }},
        {"sequence 0xfffffffe", [](Container& c) { c.tx.vin[0].nSequence = 0xfffffffe; }},
        {"the same outpoint twice", [](Container& c) { c.tx.vin[1].prevout = c.tx.vin[0].prevout; }},
        {"no output", [](Container& c) { c.tx.vout.clear(); }},
        {"expiry 500000000", [](Container& c) { c.tx.nExpiryHeight = TX_EXPIRY_HEIGHT_THRESHOLD; }},
        {"a scriptSig", [](Container& c) { c.tx.vin[0].scriptSig = CScript() << OP_1; }},
        {"no input", [](Container& c) { c.tx.vin.clear(); c.amounts.clear(); }},
        {"an OP_RETURN output", [](Container& c) { c.tx.vout[0].scriptPubKey = CScript() << OP_RETURN; }},
        {"a P2PK output", [](Container& c) { c.tx.vout[0].scriptPubKey = CScript() << valtype(33, 2) << OP_CHECKSIG; }},
        {"an Overwinter transaction", [](Container& c) { c.tx.nVersion = 3; c.tx.nVersionGroupId = OVERWINTER_VERSION_GROUP_ID; }},
        {"the Yugen version group", [](Container& c) { c.tx.nVersionGroupId = YUGEN_VERSION_GROUP_ID; }},
    };
    for (const auto& change : changes) {
        Container c = base;
        change.second(c);
        BOOST_CHECK_MESSAGE(Code([&] { DecodeContainer(Text(Binary(c)), 2); }) == "pqmultisig-container-shape", change.first);
    }
    // Every output kind a reader takes: P2PKH, P2SH, TX_PQPKH of schemes 1 to 3, TX_PQMULTISIG.
    Container c = base;
    c.tx.vout.clear();
    c.tx.vout.emplace_back(1, CScript() << OP_HASH160 << valtype(20, 1) << OP_EQUAL);
    for (opcodetype n : {OP_1, OP_2, OP_3}) c.tx.vout.emplace_back(1, CScript() << valtype(32, 4) << n << OP_CHECKPQSIG);
    c.tx.vout.emplace_back(1, base.Script());
    BOOST_CHECK_EQUAL(Code([&] { DecodeContainer(Text(Binary(c)), 2); }), "");
    c.tx.vout[1].scriptPubKey = CScript() << valtype(32, 4) << OP_4 << OP_CHECKPQSIG;
    BOOST_CHECK_EQUAL(Code([&] { DecodeContainer(Text(Binary(c)), 2); }), "pqmultisig-container-shape");
}

// The rejected cases of MS-5 that are not in the file as such: another transaction, another branch ID, a tampered amount,
// a tampered signature, a Sapling output, trailing bytes; then the k valid records of the lowest index are used.
BOOST_AUTO_TEST_CASE(tampered_containers_and_finalize)
{
    Container c = Fixture({COutPoint(uint256S("01"), 0)});
    AddSigner(c, Sign(c, TestKey(0)));
    Container d = Fixture({COutPoint(uint256S("01"), 0)});
    AddSigner(d, Sign(d, TestKey(1)));
    const std::string ct = c.Encode(), dt = d.Encode();
    BOOST_REQUIRE_EQUAL(Code([&] { DecodeContainer(ct, 2); }), "");

    // Another transaction, another branch ID, another amount: the heads differ.
    Container other = Fixture({COutPoint(uint256S("03"), 0)});
    AddSigner(other, Sign(other, TestKey(1)));
    BOOST_CHECK_EQUAL(Code([&] { Combine({c, other}); }), "pqmultisig-container-mismatch");
    Container vault = Fixture({COutPoint(uint256S("01"), 0)}, 2, VAULT);
    BOOST_CHECK_EQUAL(Code([&] { Combine({c, vault}); }), "pqmultisig-container-mismatch");
    Container amount = d;
    amount.amounts[0] += 1;
    BOOST_CHECK_EQUAL(Code([&] { Combine({c, amount}); }), "pqmultisig-container-mismatch");
    // A tampered amount alone makes every signature worthless.
    BOOST_CHECK_EQUAL(Code([&] { Combine({amount}); }), "pqmultisig-signature-invalid");
    // A tampered signature, through the text and the checksum.
    valtype bin = Binary(d);
    bin[bin.size() - CSHA256::OUTPUT_SIZE - 100] ^= 1;
    Container tampered;
    BOOST_REQUIRE_EQUAL(Code([&] { tampered = DecodeContainer(Reseal(bin), 2); }), "");
    BOOST_CHECK(!tampered.Validity()[0]);
    std::string what;
    BOOST_CHECK_EQUAL(Code([&] { Combine({c, tampered}); }, &what), "pqmultisig-signature-invalid");
    BOOST_CHECK_EQUAL(Detail(what), KeyAddress("regtest", TestKey(1).hash));
    // Without the checksum made right: malformed. With a byte after it: malformed.
    BOOST_CHECK_EQUAL(Code([&] { DecodeContainer(Text(bin), 2); }), "pqmultisig-container-malformed");
    valtype longer = Binary(d);
    longer.push_back(0);
    BOOST_CHECK_EQUAL(Code([&] { DecodeContainer(Text(longer), 2); }), "pqmultisig-container-malformed");
    // A byte after the signers, under a good checksum.
    valtype after = Binary(d);
    after.insert(after.end() - CSHA256::OUTPUT_SIZE, 0);
    BOOST_CHECK_EQUAL(Code([&] { DecodeContainer(Reseal(after), 2); }), "pqmultisig-container-malformed");
    // Another network than the reader's.
    BOOST_CHECK_EQUAL(Code([&] { DecodeContainer(ct, 0); }), "pqmultisig-container-network");

    // Combine: the same bytes whatever the order.
    const Container ab = Combine({c, d}), ba = Combine({d, c});
    BOOST_CHECK(ab.Encode() == ba.Encode());
    BOOST_CHECK_EQUAL(ab.Have(), 2u);

    // Finalize: one signer alone is incomplete; with an invalid record of key 0 and valid ones of 1 and 2, keys 1 and 2
    // sign, and the transaction verifies.
    BOOST_CHECK_EQUAL(Code([&] { Finalize(c); }), "pqmultisig-incomplete");
    Container three = Fixture({COutPoint(uint256S("01"), 0)});
    SignerRecord bad = Sign(three, TestKey(0));
    bad.sigs[0][10] ^= 1;
    AddSigner(three, bad);
    AddSigner(three, Sign(three, TestKey(1)));
    AddSigner(three, Sign(three, TestKey(2)));
    const CTransaction tx(Finalize(three));
    BOOST_CHECK(Verifies(tx, three, STANDARD_SCRIPT_VERIFY_FLAGS | PQ));
    std::vector<const SignerRecord*> twoThree;
    for (const SignerRecord& s : three.signers) {
        if (s.index != bad.index) twoThree.push_back(&s);
    }
    BOOST_CHECK(tx.vin[0].scriptSig == SpendScriptSig(twoThree, 0, three.policy));
    // All three valid: keys 0 and 1, the lowest.
    Container all = Fixture({COutPoint(uint256S("01"), 0)});
    for (size_t i = 0; i < 3; i++) AddSigner(all, Sign(all, TestKey(i)));
    const CTransaction tx2(Finalize(all));
    std::vector<const SignerRecord*> lowest = {&all.signers[0], &all.signers[1]};
    BOOST_CHECK(tx2.vin[0].scriptSig == SpendScriptSig(lowest, 0, all.policy));
    BOOST_CHECK(Verifies(tx2, all, STANDARD_SCRIPT_VERIFY_FLAGS | PQ));
    // Without Falcon the opcode refuses.
    BOOST_CHECK(!Verifies(tx2, all, STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ));
}

BOOST_AUTO_TEST_CASE(fuzz_seeds)
{
    for (const auto& seed : Seeds()) {
        if (const char* dir = std::getenv("PQ_MULTISIG_CONTAINER_CORPUS_WRITE")) {
            std::ofstream((std::string(dir) + "/" + seed.first).c_str(), std::ios::binary).write((const char*)seed.second.data(), seed.second.size());
        }
        int rc = 1;
        BOOST_REQUIRE_NO_THROW(rc = pq_multisig_container_fuzz::Run(seed.second));
        BOOST_CHECK_MESSAGE(rc == 0, seed.first << ": property " << -rc);
    }
}

BOOST_AUTO_TEST_CASE(fuzz_corpus_files)
{
    const fs::path dir = CorpusDir();
    BOOST_REQUIRE_MESSAGE(!dir.empty(), "src/fuzzing/PQMultisigContainer not found from " << fs::current_path().string() << ": set PQ_MULTISIG_CONTAINER_CORPUS");
    const std::map<std::string, valtype> seeds = Seeds();
    std::map<std::string, valtype> found;
    for (const char* sub : {"input", "crashes"}) {
        BOOST_REQUIRE_MESSAGE(fs::is_directory(dir / sub), (dir / sub).string());
        for (fs::directory_iterator it(dir / sub), end; it != end; ++it) {
            const std::string name = it->path().filename().string();
            if (name == ".gitkeep" || !fs::is_regular_file(it->path())) continue;
            const valtype data = FileBytes(it->path());
            int rc = 1;
            BOOST_CHECK_NO_THROW(rc = pq_multisig_container_fuzz::Run(data));
            BOOST_CHECK_MESSAGE(rc == 0, sub << "/" << name << ": property " << -rc);
            if (std::string(sub) == "input" && name.compare(0, 7, "static_") == 0) found[name] = data;
        }
    }
    for (const auto& s : seeds) BOOST_CHECK_MESSAGE(found.count(s.first) && found[s.first] == s.second, "input/" << s.first << " is not the row of Seeds()");
    for (const auto& f : found) BOOST_CHECK_MESSAGE(seeds.count(f.first), "input/" << f.first << " is no row of Seeds()");
}

BOOST_AUTO_TEST_CASE(fuzz_random_changes)
{
    // Valid containers with one to three bytes changed, the checksum made right again half of the time.
    FastRandomContext rng(true);
    std::vector<valtype> bases;
    for (const UniValue& row : Static()["containers"].getValues()) {
        if (!row["error"].get_str().empty()) continue;
        bool invalid = false;
        valtype raw = DecodeBase64(row["container"].get_str().c_str(), &invalid);
        if (raw.size() > 3000) continue;
        raw.resize(raw.size() - CSHA256::OUTPUT_SIZE);
        raw.insert(raw.begin(), Net(row["network"].get_str()) | 8);
        bases.push_back(raw);
    }
    std::map<std::string, int> seen;
    for (int i = 0; i < 400; i++) {
        valtype data = bases[rng.randrange(bases.size())];
        for (int edits = 1 + rng.randrange(3); edits > 0; edits--) data[1 + rng.randrange(data.size() - 1)] ^= 1 << rng.randrange(8);
        if (rng.randrange(2)) data[0] &= ~8;
        std::string error;
        const int rc = pq_multisig_container_fuzz::Run(data, &error);
        BOOST_REQUIRE_MESSAGE(rc == 0, HexStr(data) << ": property " << -rc);
        seen[error]++;
    }
    BOOST_CHECK(seen.count("pqmultisig-container-malformed"));
    BOOST_CHECK(seen.count("pqmultisig-container-shape"));
    BOOST_CHECK(seen.count(""));
}

BOOST_AUTO_TEST_SUITE_END()

// ---- The RPCs on a chain: amounts, branch and expiry, not-active ----

#ifdef ENABLE_MINING

namespace {

UniValue Call(const std::string& method, const UniValue& params)
{
    try {
        return (*tableRPC[method]->actor)(params, false);
    } catch (const UniValue& error) {
        throw std::runtime_error(find_value(error, "message").get_str());
    }
}

/** The text before ": " of the error of the call, "" if it succeeded. */
std::string RpcCode(const std::string& method, const UniValue& params, UniValue* result = nullptr)
{
    try {
        const UniValue r = Call(method, params);
        if (result) *result = r;
    } catch (const std::runtime_error& e) {
        const std::string what = e.what();
        return what.substr(0, what.find(": "));
    }
    return "";
}

UniValue Params1(const UniValue& a)
{
    UniValue p(UniValue::VARR);
    p.push_back(a);
    return p;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_multisig_container_rpc_tests, TestChain100Setup)

BOOST_AUTO_TEST_CASE(stateless_rpcs)
{
    // The next block is 101, of PQREADY, with Falcon (so multisig) active.
    mapArgs["-pqfalcon"] = "1";
    SelectParams(CBaseChainParams::REGTEST);
    const std::vector<Consensus::UpgradeIndex> upgrades = {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_PQREADY};
    for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, 101);
    BOOST_REQUIRE_EQUAL(CurrentEpochBranchId(101, Params().GetConsensus()), PQREADY);

    // A coin of the 2-of-3 in the coin set.
    Container probe = Fixture({COutPoint()});
    CMutableTransaction fund;
    fund.vin.resize(1);
    fund.vout.emplace_back(COIN, probe.Script());
    const CTransaction fundTx(fund);
    {
        LOCK(cs_main);
        pcoinsTip->ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);
    }
    Container c = Fixture({COutPoint(fundTx.GetHash(), 0)}, 2, PQREADY, 300);
    AddSigner(c, Sign(c, TestKey(0)));
    Container d = Fixture({COutPoint(fundTx.GetHash(), 0)}, 2, PQREADY, 300);
    AddSigner(d, Sign(d, TestKey(2)));

    {
        // Not built: every call refuses.
        Forms off(false);
        BOOST_CHECK_EQUAL(RpcCode("pqmultisig_decode", Params1(c.Encode())), "pqmultisig-not-active");
        BOOST_CHECK_EQUAL(RpcCode("pqmultisig_finalize", Params1(c.Encode())), "pqmultisig-not-active");
    }
    Forms on;

    // create: the address, the record and the input size.
    UniValue keys(UniValue::VARR), args(UniValue::VARR), r;
    for (size_t i = 0; i < 3; i++) keys.push_back(KeyAddress("regtest", TestKey(i).hash));
    args.push_back(2);
    args.push_back(keys);
    BOOST_REQUIRE_EQUAL(RpcCode("pqmultisig_create", args, &r), "");
    BOOST_CHECK_EQUAL(r["address"].get_str(), PolicyAddress("regtest", PQMultisigPolicyHash(c.policy)));
    BOOST_CHECK_EQUAL(r["scriptPubKey"].get_str(), Hex(c.Script()));
    BOOST_CHECK_EQUAL(r["spendsize"].get_int(), 3293);
    BOOST_CHECK_EQUAL(r["record"].write(), MakeRecord("regtest", c.policy).write());
    UniValue six(UniValue::VARR);
    six.push_back(6);
    six.push_back(keys);
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_create", six), "pqmultisig-k-out-of-range");
    keys.push_back(KeyAddress("regtest", TestKey(3).hash));
    keys.push_back(KeyAddress("regtest", TestKey(4).hash));
    keys.push_back(KeyAddress("regtest", TestKey(5).hash));
    UniValue sixOfSix(UniValue::VARR);
    sixOfSix.push_back(6);
    sixOfSix.push_back(keys);
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_create", sixOfSix), "pqmultisig-k-not-relayable");

    // decode: checked, with the amount of the coin set.
    BOOST_REQUIRE_EQUAL(RpcCode("pqmultisig_decode", Params1(c.Encode()), &r), "");
    BOOST_CHECK_EQUAL(r["amounts"].get_str(), "checked");
    BOOST_CHECK_EQUAL(r["have"].get_int(), 1);
    BOOST_CHECK_EQUAL(r["need"].get_int(), 2);
    BOOST_CHECK_EQUAL(r["outputs"][1]["ismultisigchange"].get_bool(), true);
    BOOST_CHECK_EQUAL(r["outputs"][0]["ismultisigchange"].get_bool(), false);
    BOOST_CHECK_EQUAL(r["signers"][0]["key"].get_str(), KeyAddress("regtest", TestKey(0).hash));
    BOOST_CHECK_EQUAL(r["fee"].getValStr(), "0.00050000");
    // A false amount: refused. A coin the node does not have: unknown.
    Container lie = c;
    lie.amounts[0] = 2 * COIN;
    lie.tx.vout[1].nValue += COIN;
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_decode", Params1(lie.Encode())), "pqmultisig-amount-mismatch");
    Container unknown = Fixture({COutPoint(uint256S("05"), 0)});
    BOOST_REQUIRE_EQUAL(RpcCode("pqmultisig_decode", Params1(unknown.Encode()), &r), "");
    BOOST_CHECK_EQUAL(r["amounts"].get_str(), "unknown");

    // combine, then finalize.
    UniValue both(UniValue::VARR);
    both.push_back(d.Encode());
    both.push_back(c.Encode());
    BOOST_REQUIRE_EQUAL(RpcCode("pqmultisig_combine", Params1(both), &r), "");
    BOOST_CHECK(r["complete"].get_bool());
    const std::string full = r["container"].get_str();
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_finalize", Params1(c.Encode())), "pqmultisig-incomplete");
    BOOST_REQUIRE_EQUAL(RpcCode("pqmultisig_finalize", Params1(full), &r), "");
    BOOST_CHECK(r["complete"].get_bool());
    BOOST_CHECK(!r["sent"].get_bool());
    BOOST_CHECK_EQUAL((size_t)r["size"].get_int(), r["hex"].get_str().size() / 2);
    // With send, below the first-use height: not active. At it: sent, and in the mempool.
    UniValue sendArgs = Params1(full);
    sendArgs.push_back(true);
    UpdateRegtestPQFeatures(Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT, 102, 270400);
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_finalize", sendArgs), "pqmultisig-not-active");
    UpdateRegtestPQFeatures(Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT, 0, 0);
    BOOST_REQUIRE_EQUAL(RpcCode("pqmultisig_finalize", sendArgs, &r), "");
    BOOST_CHECK(r["sent"].get_bool());
    BOOST_CHECK(mempool.exists(uint256S(r["txid"].get_str())));
    // The coin is spent in the mempool now; decode still reads the container.
    BOOST_REQUIRE_EQUAL(RpcCode("pqmultisig_decode", Params1(full), &r), "");

    // Expired, and another branch ID: refused by finalize, never by decode or combine.
    Container expired = Fixture({COutPoint(fundTx.GetHash(), 0)}, 2, PQREADY, 100);
    AddSigner(expired, Sign(expired, TestKey(0)));
    AddSigner(expired, Sign(expired, TestKey(1)));
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_finalize", Params1(expired.Encode())), "pqmultisig-expired");
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_decode", Params1(expired.Encode())), "");
    Container never = Fixture({COutPoint(fundTx.GetHash(), 0)}, 2, PQREADY, 0);
    AddSigner(never, Sign(never, TestKey(0)));
    AddSigner(never, Sign(never, TestKey(1)));
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_finalize", Params1(never.Encode())), "");
    Container vault = Fixture({COutPoint(fundTx.GetHash(), 0)}, 2, VAULT, 300);
    AddSigner(vault, Sign(vault, TestKey(0)));
    AddSigner(vault, Sign(vault, TestKey(1)));
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_finalize", Params1(vault.Encode())), "pqmultisig-branch-changed");
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_decode", Params1(vault.Encode())), "");
    UniValue pair(UniValue::VARR);
    pair.push_back(vault.Encode());
    pair.push_back(vault.Encode());
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_combine", Params1(pair)), "");
    // A false amount at finalize.
    Container lie2 = never;
    lie2.amounts[0] = 2 * COIN;
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_finalize", Params1(lie2.Encode())), "pqmultisig-amount-mismatch");
    // A container of main on regtest.
    Container main = Fixture({COutPoint(fundTx.GetHash(), 0)}, 0);
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_decode", Params1(main.Encode())), "pqmultisig-container-network");

    // Falcon not admitted at the next block: the records are valid, only finalize's script check refuses.
    mapArgs["-pqfalconheight"] = "500";
    SelectParams(CBaseChainParams::REGTEST);
    for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, 101);
    BOOST_CHECK_EQUAL(RpcCode("pqmultisig_finalize", Params1(never.Encode()), &r), "pqmultisig-signature-invalid");
    mapArgs.erase("-pqfalconheight");

    for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    mapArgs.erase("-pqfalcon");
    SelectParams(CBaseChainParams::REGTEST);
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_MINING
