// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Bonsai, the primitive: the library's known answers, the Ycash vectors, the signer's release rule.
// It is switched on (pq::BonsaiBuilt() is true); a block may hold a Bonsai spend only from the network's Bonsai height.

#include "chainparams.h"
#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "main.h"
#include "policy/pqfeatures.h"
#include "script/interpreter.h"
#include "streams.h"
#include "support/cleanse.h"
#include "test/data/pq_bonsai_kat.json.h"
#include "test/data/pq_bonsai_vectors.json.h"
#include "test/test_bitcoin.h"
#include "univalue.h"
#include "util/strencodings.h"
#include "util/time.h"

#include <rust/bridge.h>

#include <array>
#include <cstdlib>
#include <map>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

// bonsai.cpp a second time, as seam::pq, over a bridge whose signer answers what a test sets. Every header that file
// includes is included above, so here they add nothing.
namespace seam {
uint8_t status, fill;
namespace bonsai {
bool verify(rust::Slice<const uint8_t>, const std::array<uint8_t, 32>&, rust::Slice<const uint8_t>) { return false; }
bool keygen(rust::Slice<const uint8_t>, uint8_t, std::array<uint8_t, 40>&) { return false; }
uint8_t sign(rust::Slice<const uint8_t>, uint8_t, const std::array<uint8_t, 32>&, rust::Slice<uint8_t> out)
{
    memset(out.data(), fill, out.size());
    return status;
}
} // namespace bonsai
namespace pq {
using namespace ::pq;
}
#include "crypto/pq/bonsai.cpp"
} // namespace seam

BOOST_FIXTURE_TEST_SUITE(pq_bonsai_tests, BasicTestingSetup)

typedef std::vector<unsigned char> valtype;

namespace {

UniValue Doc(const unsigned char* begin, size_t size)
{
    UniValue doc;
    BOOST_REQUIRE(doc.read(std::string(begin, begin + size)));
    return doc;
}

rust::Slice<const uint8_t> In(const valtype& v) { return {v.data(), v.size()}; }
rust::Slice<uint8_t> Out(valtype& v) { return {v.data(), v.size()}; }

valtype Hex(const UniValue& row, const std::string& key) { return ParseHex(row[key].get_str()); }

const valtype YCASH{'Y', 'c', 'a', 's', 'h', 'T'};
const valtype ZCASH{'Z', 'c', 'a', 's', 'h', 'T'};
const size_t SIG = 7812;

uint256 Digest(const UniValue& row)
{
    const valtype d = Hex(row, "digest");
    BOOST_REQUIRE_EQUAL(d.size(), 32U);
    return uint256(d);
}

// The key and the signature of a Bonsai scriptSig: 16 chunks, OP_16, the key, OP_1. The hash type is cut off.
bool Split(const CScript& scriptSig, valtype& pk, valtype& sig)
{
    std::vector<valtype> pushes;
    std::vector<opcodetype> ops;
    opcodetype op;
    valtype data;
    for (CScript::const_iterator pc = scriptSig.begin(); pc < scriptSig.end();) {
        if (!scriptSig.GetOp(pc, op, data)) return false;
        ops.push_back(op);
        pushes.push_back(data);
    }
    if (ops.size() != 19 || ops[16] != OP_16 || ops[18] != OP_1) return false;
    sig.clear();
    for (int i = 0; i < 16; i++) sig.insert(sig.end(), pushes[i].begin(), pushes[i].end());
    if (sig.size() != SIG + 1) return false;
    sig.pop_back();
    pk = pushes[17];
    return true;
}

struct Vectors {
    UniValue doc;
    std::map<std::string, UniValue> keys, spends;
    Vectors() : doc(Doc(json_tests::pq_bonsai_vectors, sizeof(json_tests::pq_bonsai_vectors)))
    {
        for (const UniValue& k : doc["keys"].getValues()) keys[k["name"].get_str()] = k;
        for (const UniValue& s : doc["spends"].getValues()) spends[s["name"].get_str()] = s;
    }
    // Key, signature and digest of a spend whose scriptSig has the Bonsai form.
    void Parts(const std::string& name, valtype& pk, valtype& sig, uint256& digest) const
    {
        const UniValue& row = spends.at(name);
        const valtype raw = Hex(row, "scriptSig");
        BOOST_REQUIRE_MESSAGE(Split(CScript(raw.begin(), raw.end()), pk, sig), name);
        digest = Digest(row);
    }
};

} // namespace

BOOST_AUTO_TEST_CASE(registry)
{
    BOOST_CHECK_EQUAL(pq::SCHEME_BONSAI, 0x03);
    BOOST_CHECK_EQUAL(pq::PubKeySize(pq::SCHEME_BONSAI), 40U);
    BOOST_CHECK_EQUAL(pq::SigSize(pq::SCHEME_BONSAI), 7812U);
    for (int s = 0; s < 256; s++) BOOST_CHECK_EQUAL(pq::IsPlainScheme((uint8_t)s), s >= 1 && s <= 3);
    BOOST_CHECK(!pq::IsKnownScheme(pq::SCHEME_BONSAI));   // no vault owner, tag or channel
}

BOOST_AUTO_TEST_CASE(switched_on)
{
    BOOST_CHECK(pq::BonsaiBuilt());   // BZ-3
    const CScript spk = CScript() << valtype(32, 1) << OP_3 << OP_CHECKPQSIG;
    CMutableTransaction m;
    m.vin.resize(1);
    BOOST_CHECK(HasPQBonsaiInput(CTransaction(m), {CTxOut(1, spk)}));
    // With the switch and a height an OP_3 output is a post-quantum coinbase script, usable from that height.
    Consensus::Params p = Params(CBaseChainParams::REGTEST).GetConsensus();
    p.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 10;
    p.pqBonsaiHeight = 10;
    BOOST_CHECK(IsPQBonsaiActive(p, 10));
    BOOST_CHECK(IsPQCoinbaseScript(p, 10, spk));
    BOOST_CHECK(!IsPQCoinbaseSchemeUnusable(p, 10, spk));
}

BOOST_AUTO_TEST_CASE(refused_without_the_flag)
{
    const unsigned int pq = SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON | SCRIPT_VERIFY_VAULT;
    // A well-formed check of the scheme fails the script; it does not push false for the OP_NOT.
    CScript s;
    for (int i = 0; i < 15; i++) s << valtype(520, 1);
    s << valtype(13, 1) << OP_16 << valtype(40, 1) << OP_1 << valtype(32, 1) << OP_3 << OP_CHECKPQSIG << OP_NOT;
    // So does a spend that the primitive accepts.
    const Vectors v;
    const UniValue& row = v.spends.at("all-regular");
    const valtype sig = Hex(row, "scriptSig"), spk = Hex(row["spent"][0], "script");
    CScript good(sig.begin(), sig.end());
    good += CScript(spk.begin(), spk.end());
    for (const CScript& script : {s, good}) {
        {
            std::vector<valtype> stack;
            ScriptError err = SCRIPT_ERR_OK;
            BOOST_CHECK(!EvalScript(stack, script, pq, BaseSignatureChecker(), 1, &err));
            BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_SCHEME);
        }
        {   // with the Bonsai flag (switched on, BZ-3) the scheme is known: no SCRIPT_ERR_PQ_SCHEME
            std::vector<valtype> stack;
            ScriptError err = SCRIPT_ERR_OK;
            EvalScript(stack, script, pq | SCRIPT_VERIFY_PQ_BONSAI, BaseSignatureChecker(), 1, &err);
            BOOST_CHECK(err != SCRIPT_ERR_PQ_SCHEME);
        }
    }
}

// Every case of the library's own file, each under its own context.
BOOST_AUTO_TEST_CASE(library_known_answers)
{
    const UniValue doc = Doc(json_tests::pq_bonsai_kat, sizeof(json_tests::pq_bonsai_kat));
    BOOST_CHECK_EQUAL(doc["scheme"].get_str(), "ZPQ-B2SB-160");
    BOOST_CHECK_EQUAL(doc["public_key_bytes"].get_int(), 40);
    BOOST_CHECK_EQUAL(doc["signature_bytes"].get_int(), 7812);
    const std::vector<UniValue>& cases = doc["cases"].getValues();
    BOOST_CHECK_EQUAL(cases.size(), 36U);
    int accepted = 0, signedCases = 0, custody = 0;
    for (const UniValue& c : cases) {
        const std::string name = c["name"].get_str();
        const valtype pk = Hex(c, "public_key"), msg = Hex(c, "message"), ctx = Hex(c, "context"), sig = Hex(c, "signature");
        const bool valid = c["valid"].get_bool();
        BOOST_CHECK_MESSAGE(bonsai::test_only_verify(In(pk), In(msg), In(ctx), In(sig)) == valid, name);
        accepted += valid;
        if (!c.exists("secret")) {
            // The only accepted case without a key is the one that no honest signer makes.
            BOOST_CHECK_MESSAGE(!valid || name == "second-counter-in-layer-0", name);
            BOOST_CHECK_MESSAGE(!bonsai::test_only_is_canonical(In(pk), In(msg), In(ctx), In(sig)), name);
            continue;
        }
        BOOST_CHECK_MESSAGE(valid, name);
        BOOST_CHECK_MESSAGE(bonsai::test_only_is_canonical(In(pk), In(msg), In(ctx), In(sig)), name);
        const bool isCustody = c["mode"].get_str() == "custody";
        BOOST_CHECK_MESSAGE(isCustody || c["mode"].get_str() == "regular", name);
        const pq::BonsaiMode mode = isCustody ? pq::BonsaiMode::CUSTODY : pq::BonsaiMode::REGULAR;
        valtype seed = Hex(c, "secret");
        const valtype pkSeed = Hex(c, "pk_seed");
        seed.insert(seed.end(), pkSeed.begin(), pkSeed.end());
        valtype derived;
        BOOST_CHECK_MESSAGE(pq::BonsaiKeyGen(seed, mode, derived) && derived == pk, name);
        valtype made(SIG);
        BOOST_CHECK_MESSAGE(bonsai::test_only_sign(In(seed), (uint8_t)mode, In(msg), In(ctx), 0, Out(made)) == 0 && made == sig, name);
        signedCases++;
        custody += isCustody;
    }
    BOOST_CHECK_EQUAL(accepted, 11);
    BOOST_CHECK_EQUAL(signedCases, 10);
    BOOST_CHECK_EQUAL(custody, 3);
}

BOOST_AUTO_TEST_CASE(ycash_keys)
{
    const Vectors v;
    BOOST_CHECK_EQUAL(v.doc["format"].get_str(), "ycash-pq-bonsai-vectors-1");
    BOOST_CHECK(Hex(v.doc, "context") == YCASH);
    BOOST_CHECK_EQUAL(v.keys.size(), 6U);
    int custody = 0;
    for (const auto& entry : v.keys) {
        const UniValue& k = entry.second;
        const valtype seed = Hex(k, "seed"), pk = Hex(k, "pk");
        const int mode = k["mode"].get_int();
        BOOST_REQUIRE(mode == 0 || mode == 1);
        custody += mode;
        valtype made, other;
        BOOST_CHECK_MESSAGE(pq::BonsaiKeyGen(seed, (pq::BonsaiMode)mode, made) && made == pk, entry.first);
        BOOST_CHECK(uint256(Hex(k, "keyhash")) == pq::KeyHash(pq::SCHEME_BONSAI, pk));
        if (entry.first != "hd-0" && entry.first != "hd-0-custody") continue;
        // The mode is part of the key: the same seed, the same public seed, another root.
        BOOST_CHECK(pq::BonsaiKeyGen(seed, (pq::BonsaiMode)(1 - mode), other));
        BOOST_CHECK(other.size() == 40 && other != pk && std::equal(pk.begin(), pk.begin() + 20, other.begin()));
        BOOST_CHECK(std::equal(pk.begin(), pk.begin() + 20, seed.begin() + 40));
    }
    BOOST_CHECK_EQUAL(custody, 2);
    BOOST_CHECK(Hex(v.keys.at("hd-0"), "seed") == Hex(v.keys.at("hd-0-custody"), "seed"));
}

// The signer gives the bytes of the vector file, in both modes, and the verifier takes them.
BOOST_AUTO_TEST_CASE(ycash_signatures)
{
    const Vectors v;
    int made = 0, custody = 0;
    for (const auto& entry : v.spends) {
        const UniValue& row = entry.second;
        if (row["signer"].isNull()) continue;
        const UniValue& key = v.keys.at(row["signer"].get_str());
        valtype pk, sig, out{1};
        uint256 digest;
        v.Parts(entry.first, pk, sig, digest);
        BOOST_CHECK(pk == Hex(key, "pk"));
        std::string error = "x";
        BOOST_CHECK_MESSAGE(pq::BonsaiSign(Hex(key, "seed"), (pq::BonsaiMode)key["mode"].get_int(), digest, out, error), entry.first);
        BOOST_CHECK_MESSAGE(out == sig && error.empty(), entry.first);
        BOOST_CHECK_MESSAGE(pq::BonsaiVerify(pk, digest, sig), entry.first);
        BOOST_CHECK(pq::Verify(pq::SCHEME_BONSAI, pk, sig, digest));
        made++;
        custody += key["mode"].get_int();
    }
    BOOST_CHECK_EQUAL(made, 10);
    BOOST_CHECK_EQUAL(custody, 1);
}

BOOST_AUTO_TEST_CASE(verifier_refuses)
{
    const Vectors v;
    valtype pk, sig, pk2, sig2;
    uint256 digest, digest2;
    v.Parts("all-regular", pk, sig, digest);
    BOOST_REQUIRE(pq::BonsaiVerify(pk, digest, sig));

    // One bit of the key or of the signature (first and last), or the digest of another transaction.
    for (const char* name : {"key-bit", "key-bit-committed", "signature-bit-first", "signature-bit-last", "changed-output",
                             "changed-spent-value", "wrong-branch-id",
                             // Only one byte of the root, or one step of one chain, is wrong in these.
                             "root-first-byte", "root-last-byte", "digit-sum-233-layer-2"}) {
        v.Parts(name, pk2, sig2, digest2);
        BOOST_CHECK_MESSAGE(pk2 != pk || sig2 != sig || digest2 != digest, name);
        BOOST_CHECK_MESSAGE(!pq::BonsaiVerify(pk2, digest2, sig2), name);
    }
    uint256 flipped = digest;
    *flipped.begin() ^= 1;
    BOOST_CHECK(!pq::BonsaiVerify(pk, flipped, sig));
    // The key of another mode or of another seed.
    for (const char* name : {"hd-0-custody", "hd-1"}) BOOST_CHECK(!pq::BonsaiVerify(Hex(v.keys.at(name), "pk"), digest, sig));

    // The context is YcashT and nothing else.
    BOOST_CHECK(bonsai::test_only_verify(In(pk), {digest.begin(), 32}, In(YCASH), In(sig)));
    BOOST_CHECK(!bonsai::test_only_verify(In(pk), {digest.begin(), 32}, In(ZCASH), In(sig)));
    BOOST_CHECK(!bonsai::test_only_verify(In(pk), {digest.begin(), 32}, In(valtype()), In(sig)));
    v.Parts("context-empty", pk2, sig2, digest2);
    BOOST_CHECK(!pq::BonsaiVerify(pk2, digest2, sig2));
    BOOST_CHECK(bonsai::test_only_verify(In(pk2), {digest2.begin(), 32}, In(valtype()), In(sig2)));
    v.Parts("context-zcash", pk2, sig2, digest2);
    BOOST_CHECK(!pq::BonsaiVerify(pk2, digest2, sig2));
    BOOST_CHECK(bonsai::test_only_verify(In(pk2), {digest2.begin(), 32}, In(ZCASH), In(sig2)));

    // Every other length, on both sides of the right one.
    for (const size_t n : {(size_t)0, (size_t)20, (size_t)39, (size_t)41, (size_t)80}) {
        valtype key(pk);
        key.resize(n, 0);
        BOOST_CHECK(!pq::BonsaiVerify(key, digest, sig));
    }
    for (const size_t n : {(size_t)0, SIG - 1, SIG + 1, 2 * SIG}) {
        valtype s(sig);
        s.resize(n, 0);
        BOOST_CHECK(!pq::BonsaiVerify(pk, digest, s));
    }
    BOOST_CHECK(!pq::BonsaiVerify(valtype(40), uint256(), valtype(SIG)));
    BOOST_CHECK(!pq::Verify(pq::SCHEME_BONSAI, valtype(40), valtype(SIG), uint256()));
    // A signature of another scheme's size, and this signature under another scheme.
    BOOST_CHECK(!pq::Verify(pq::SCHEME_SLH_DSA_SHA2_128S, pk, sig, digest));
    BOOST_CHECK(!pq::Verify(pq::SCHEME_FN_DSA_512, pk, sig, digest));
}

// Consensus takes a second qualifying counter; our signer never lets one out.
BOOST_AUTO_TEST_CASE(signer_releases_only_what_it_checked)
{
    const Vectors v;
    valtype pk, sig, pk2, second, pk3, sig3;
    uint256 digest, digest2, digest3;
    v.Parts("all-regular", pk, sig, digest);
    v.Parts("second-counter", pk2, second, digest2);
    BOOST_REQUIRE(pk2 == pk && digest2 == digest && second != sig);
    BOOST_CHECK(pq::BonsaiVerify(pk, digest, second));
    BOOST_CHECK(bonsai::test_only_is_canonical(In(pk), {digest.begin(), 32}, In(YCASH), In(sig)));
    BOOST_CHECK(!bonsai::test_only_is_canonical(In(pk), {digest.begin(), 32}, In(YCASH), In(second)));

    const rust::Slice<const uint8_t> msg{digest.begin(), 32};
    valtype out(SIG, 0);
    BOOST_CHECK_EQUAL(bonsai::test_only_release(In(pk), msg, In(sig), In(sig), Out(out)), 0);
    BOOST_CHECK(out == sig);

    const valtype untouched(SIG, 0x5a);
    // Two runs that differ in one bit, either way round.
    valtype faulty(sig);
    faulty[SIG / 2] ^= 0x10;
    out = untouched;
    BOOST_CHECK_EQUAL(bonsai::test_only_release(In(pk), msg, In(sig), In(faulty), Out(out)), 2);
    BOOST_CHECK_EQUAL(bonsai::test_only_release(In(pk), msg, In(faulty), In(sig), Out(out)), 2);
    // Two equal runs whose signature does not verify.
    BOOST_CHECK_EQUAL(bonsai::test_only_release(In(pk), msg, In(faulty), In(faulty), Out(out)), 2);
    // Two equal runs that verify with a counter that is not the smallest, in each layer.
    BOOST_CHECK_EQUAL(bonsai::test_only_release(In(pk), msg, In(second), In(second), Out(out)), 2);
    for (const char* name : {"second-counter-layer-1", "second-counter-layer-2"}) {
        v.Parts(name, pk2, sig3, digest2);
        BOOST_REQUIRE_MESSAGE(pk2 == pk && digest2 == digest && sig3 != sig && sig3 != second, name);
        BOOST_CHECK_MESSAGE(pq::BonsaiVerify(pk, digest, sig3), name);
        BOOST_CHECK_MESSAGE(!bonsai::test_only_is_canonical(In(pk), msg, In(YCASH), In(sig3)), name);
        BOOST_CHECK_EQUAL(bonsai::test_only_release(In(pk), msg, In(sig3), In(sig3), Out(out)), 2);
    }
    // The signer makes both runs: a bit changed in either one stops the signature.
    const valtype seed = Hex(v.keys.at("hd-0"), "seed");
    BOOST_CHECK_EQUAL(bonsai::test_only_sign(In(seed), 0, msg, In(YCASH), 1, Out(out)), 2);
    BOOST_CHECK_EQUAL(bonsai::test_only_sign(In(seed), 0, msg, In(YCASH), 2, Out(out)), 2);
    BOOST_CHECK(out == untouched);
    valtype again(SIG, 0);
    BOOST_CHECK_EQUAL(bonsai::test_only_sign(In(seed), 0, msg, In(YCASH), 0, Out(again)), 0);
    BOOST_CHECK(again == sig);
    out = untouched;
    // A good signature for another key.
    v.Parts("all-custody", pk3, sig3, digest3);
    BOOST_CHECK_EQUAL(bonsai::test_only_release(In(pk3), msg, In(sig), In(sig), Out(out)), 2);
    BOOST_CHECK(out == untouched);
    // An output buffer of another size.
    for (const size_t n : {SIG - 1, SIG + 1}) {
        valtype wrong(n, 0x5a);
        BOOST_CHECK_EQUAL(bonsai::test_only_release(In(pk), msg, In(sig), In(sig), Out(wrong)), 1);
        BOOST_CHECK(wrong == valtype(n, 0x5a));
    }
}

// Only status 0 of the signer is a signature. Any other one leaves no bytes, whatever the signer wrote.
BOOST_AUTO_TEST_CASE(signer_status)
{
    const valtype seed(pq::BONSAI_SEED_SIZE, 7);
    for (int status = 0; status < 256; status++) {
        for (const uint8_t fill : {0x00, 0x5a}) {
            seam::status = status;
            seam::fill = fill;
            valtype sig{1};
            std::string error = "x";
            const bool ok = seam::pq::BonsaiSign(seed, pq::BonsaiMode::REGULAR, uint256(), sig, error);
            BOOST_CHECK_MESSAGE(ok == (status == 0), status);
            if (status == 0) {
                BOOST_CHECK(sig == valtype(SIG, fill) && error.empty());
            } else {
                BOOST_CHECK_MESSAGE(sig.empty() && error == "pqbonsai-signer-fault", status);
            }
        }
    }
    // A seed of another length does not get to the signer.
    seam::status = 0;
    valtype sig{1};
    std::string error;
    BOOST_CHECK(!seam::pq::BonsaiSign(valtype(59, 7), pq::BonsaiMode::REGULAR, uint256(), sig, error));
    BOOST_CHECK(sig.empty() && error == "pqbonsai-signer-fault");
}

BOOST_AUTO_TEST_CASE(bad_keys_and_modes)
{
    const Vectors v;
    const valtype seed = Hex(v.keys.at("hd-0"), "seed");
    BOOST_REQUIRE_EQUAL(seed.size(), pq::BONSAI_SEED_SIZE);
    for (const size_t n : {(size_t)0, (size_t)40, (size_t)59, (size_t)61}) {
        valtype s(seed), out{1}, sig{1};
        s.resize(n, 0);
        std::string error;
        BOOST_CHECK(!pq::BonsaiKeyGen(s, pq::BonsaiMode::REGULAR, out) && out.empty());
        BOOST_CHECK(!pq::BonsaiSign(s, pq::BonsaiMode::REGULAR, uint256(), sig, error));
        BOOST_CHECK(sig.empty());
        BOOST_CHECK_EQUAL(error, "pqbonsai-signer-fault");
    }
    // The bridge refuses the same lengths itself.
    for (const size_t n : {(size_t)0, (size_t)59, (size_t)61}) {
        valtype s(seed), sig(SIG, 0x5a);
        s.resize(n, 0);
        std::array<uint8_t, 40> pk;
        pk.fill(0x5a);
        BOOST_CHECK(!bonsai::keygen(In(s), 0, pk));
        BOOST_CHECK_EQUAL(bonsai::sign(In(s), 0, uint256().GetRawBytes(), Out(sig)), 1);
        BOOST_CHECK(sig == valtype(SIG, 0x5a) && pk[0] == 0x5a && pk[39] == 0x5a);
    }
    for (const int mode : {2, 255}) {
        valtype out{1}, sig{1};
        std::string error;
        BOOST_CHECK(!pq::BonsaiKeyGen(seed, (pq::BonsaiMode)mode, out) && out.empty());
        BOOST_CHECK(!pq::BonsaiSign(seed, (pq::BonsaiMode)mode, uint256(), sig, error));
        BOOST_CHECK(sig.empty());
        BOOST_CHECK_EQUAL(error, "pqbonsai-signer-fault");
    }
    // The signer's own limits: a context of 256 bytes, an output buffer of another size.
    valtype sig(SIG, 0x5a), shortSig(SIG - 1, 0x5a);
    const valtype msg(32, 7);
    BOOST_CHECK_EQUAL(bonsai::test_only_sign(In(seed), 0, In(msg), In(valtype(256, 1)), 0, Out(sig)), 1);
    BOOST_CHECK_EQUAL(bonsai::test_only_sign(In(seed), 0, In(msg), In(YCASH), 0, Out(shortSig)), 1);
    BOOST_CHECK(sig == valtype(SIG, 0x5a) && shortSig == valtype(SIG - 1, 0x5a));
    BOOST_CHECK_EQUAL(bonsai::test_only_sign(In(seed), 0, In(msg), In(valtype(255, 1)), 0, Out(sig)), 0);
    BOOST_CHECK(bonsai::test_only_verify(In(Hex(v.keys.at("hd-0"), "pk")), In(msg), In(valtype(255, 1)), In(sig)));
}

BOOST_AUTO_TEST_CASE(seed_copies_are_wiped)
{
    const Vectors v;
    const valtype seed = Hex(v.keys.at("hd-0"), "seed");
    BOOST_CHECK(bonsai::test_only_seed_wiped(In(seed), 0));
    BOOST_CHECK(bonsai::test_only_seed_wiped(In(seed), 1));
    BOOST_CHECK(bonsai::test_only_seed_wiped(In(seed), 2));   // a mode that is refused
    // The caller's seed is read only.
    valtype mine(seed), pk, sig;
    std::string error;
    BOOST_CHECK(pq::BonsaiKeyGen(mine, pq::BonsaiMode::REGULAR, pk));
    BOOST_CHECK(pq::BonsaiSign(mine, pq::BonsaiMode::REGULAR, uint256(), sig, error));
    BOOST_CHECK(mine == seed);
}

// Prints the cost on this machine with YCASH_BONSAI_TIMINGS=1 and --log_level=message; otherwise it does nothing.
BOOST_AUTO_TEST_CASE(timings)
{
    if (!std::getenv("YCASH_BONSAI_TIMINGS")) return;
    const Vectors v;
    for (const char* name : {"hd-0", "hd-0-custody"}) {
        const UniValue& key = v.keys.at(name);
        const valtype seed = Hex(key, "seed");
        const pq::BonsaiMode mode = (pq::BonsaiMode)key["mode"].get_int();
        const int rounds = mode == pq::BonsaiMode::REGULAR ? 20 : 5;
        valtype pk, sig;
        std::string error;
        int64_t t = GetTimeMicros();
        for (int i = 0; i < rounds; i++) BOOST_REQUIRE(pq::BonsaiKeyGen(seed, mode, pk));
        const int64_t keygen = (GetTimeMicros() - t) / rounds;
        t = GetTimeMicros();
        for (int i = 0; i < rounds; i++) BOOST_REQUIRE(pq::BonsaiSign(seed, mode, uint256S(strprintf("%x", i + 1)), sig, error));
        const int64_t sign = (GetTimeMicros() - t) / rounds;
        const uint256 last = uint256S(strprintf("%x", rounds));
        t = GetTimeMicros();
        for (int i = 0; i < 200; i++) BOOST_REQUIRE(pq::BonsaiVerify(pk, last, sig));
        const int64_t verify = (GetTimeMicros() - t) / 200;
        t = GetTimeMicros();
        for (int i = 0; i < 20; i++) BOOST_REQUIRE(bonsai::test_only_is_canonical(In(pk), {last.begin(), 32}, In(YCASH), In(sig)));
        const int64_t canonical = (GetTimeMicros() - t) / 20;
        BOOST_TEST_MESSAGE(strprintf("bonsai %s: key setup %d us, BonsaiSign %d us (key setup, two signatures, canonical check), "
                                     "verify %d us, is_canonical %d us", name, keygen, sign, verify, canonical));
    }
}

BOOST_AUTO_TEST_SUITE_END()
