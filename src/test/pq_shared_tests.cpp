// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Shared post-quantum signatures, the consensus rule (script/pqshared.h): the vectors of
// test/data/pq_shared_vectors.json, random transactions against a model, and what no vector can hold.

#include "chainparams.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "keystore.h"
#include "main.h"
#include "policy/policy.h"
#include "policy/pqsharedpolicy.h"
#include "pqkey.h"
#include "primitives/transaction.h"
#include "random.h"
#include "script/interpreter.h"
#include "script/pqshared.h"
#include "script/sigcache.h"
#include "script/sign.h"
#include "script/standard.h"
#include "script/zcash_script.h"
#include "streams.h"
#include "util/strencodings.h"
#include "vault/checker.h"
#include "vault/node.h"
#include "version.h"

#include "test/data/pq_shared_vectors.json.h"
#include "test/pq_fuzz_harness.h"
#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

#include <map>
#include <time.h>
#include <univalue.h>

typedef std::vector<unsigned char> valtype;

namespace {

const uint32_t BRANCH = 0x50515231;
const uint8_t SLH = pq::SCHEME_SLH_DSA_SHA2_128S, FALCON = pq::SCHEME_FN_DSA_512;
const unsigned int FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON;
const PQShareRole NONE = PQShareRole::NONE, LEADER = PQShareRole::LEADER, MEMBER = PQShareRole::MEMBER;

typedef std::vector<PQShareRole> Roles;
typedef std::vector<ScriptError> Errors;

const UniValue& Vectors()
{
    static const UniValue doc = [] {
        UniValue d;
        BOOST_REQUIRE(d.read(std::string(json_tests::pq_shared_vectors, json_tests::pq_shared_vectors + sizeof(json_tests::pq_shared_vectors))));
        BOOST_REQUIRE_EQUAL(d["format"].get_str(), "ycash-pq-shared-vectors-1");
        return d;
    }();
    return doc;
}

CScript HexScript(const std::string& hex)
{
    const valtype b = ParseHex(hex);
    return CScript(b.begin(), b.end());
}

CTransaction VectorTx(const UniValue& v)
{
    CDataStream ss(ParseHex(v["tx"].get_str()), SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    ss >> tx;
    BOOST_REQUIRE(ss.empty());
    return tx;
}

std::vector<CTxOut> VectorCoins(const UniValue& v)
{
    std::vector<CTxOut> spent;
    for (const UniValue& s : v["spent"].getValues()) spent.push_back(CTxOut(s["value"].get_int64(), HexScript(s["script"].get_str())));
    return spent;
}

uint32_t VectorBranch(const UniValue& v) { return strtoul(v["branchId"].get_str().c_str(), nullptr, 16); }

unsigned int VectorFlags(const UniValue& v)
{
    static const std::map<std::string, unsigned int> names = {
        {"P2SH", SCRIPT_VERIFY_P2SH}, {"CHECKLOCKTIMEVERIFY", SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY},
        {"CHECKSEQUENCEVERIFY", SCRIPT_VERIFY_CHECKSEQUENCEVERIFY}, {"VAULT", SCRIPT_VERIFY_VAULT}, {"PQ", SCRIPT_VERIFY_PQ},
        {"PQ_FALCON", SCRIPT_VERIFY_PQ_FALCON}, {"STRICTENC", SCRIPT_VERIFY_STRICTENC}};
    unsigned int flags = 0;
    for (const UniValue& f : v["flags"].getValues()) {
        BOOST_REQUIRE_MESSAGE(names.count(f.get_str()), f.get_str());
        flags |= names.at(f.get_str());
    }
    return flags;
}

valtype Bytes(const std::vector<CTxOut>& spent)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << spent;
    return valtype(ss.begin(), ss.end());
}

Roles RolesOf(const std::optional<PQSharedData>& d, size_t inputs) { return d ? d->roles : Roles(inputs, NONE); }

const char* Text(ScriptError err) { return err == SCRIPT_ERR_OK ? "" : ScriptErrorString(err); }

ScriptError VerifyInput(const CScript& scriptSig, const CScript& spk, unsigned int flags, const BaseSignatureChecker& checker, uint32_t branch = BRANCH)
{
    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    BOOST_CHECK_EQUAL(VerifyScript(scriptSig, spk, flags, checker, branch, &err), err == SCRIPT_ERR_OK);
    return err;
}

/** The verdict of every input, with the checker of blocks and the mempool (nothing is stored). */
Errors VerifyAll(const CTransaction& tx, const std::vector<CTxOut>& coins, PrecomputedTransactionData& txdata, unsigned int flags = FLAGS, uint32_t branch = BRANCH)
{
    Errors errors;
    for (size_t i = 0; i < tx.vin.size(); i++)
        errors.push_back(VerifyInput(tx.vin[i].scriptSig, coins[i].scriptPubKey, flags, CachingTransactionSignatureChecker(&tx, txdata, i, coins[i].nValue, false), branch));
    return errors;
}

/** Counts the signature checks that reach the scheme. */
class CountingChecker : public TransactionSignatureChecker
{
public:
    static int calls;
    using TransactionSignatureChecker::TransactionSignatureChecker;
    bool VerifyPQSignature(uint8_t scheme, const valtype& vchSig, const valtype& vchPubKey, const uint256& sighash) const override
    {
        calls++;
        return TransactionSignatureChecker::VerifyPQSignature(scheme, vchSig, vchPubKey, sighash);
    }
};
int CountingChecker::calls = 0;

struct Key {
    CPQKey key;
    CScript spk;
};

const Key& MakeKey(uint8_t scheme, unsigned char seedByte)
{
    static std::map<std::pair<uint8_t, unsigned char>, Key> made;
    Key& k = made[{scheme, seedByte}];
    if (k.spk.empty()) {
        const size_t n = pq::SeedSize(scheme);
        BOOST_REQUIRE(k.key.Set(scheme, CPQKey::Secret(n, seedByte), 0));
        k.spk = GetScriptForDestination(CTxDestination(k.key.GetID()));
    }
    return k;
}

/** A transaction that spends the given scripts, one coin each. */
struct Spend {
    CMutableTransaction m;
    std::vector<CTxOut> coins;

    explicit Spend(const std::vector<CScript>& scripts)
    {
        m.fOverwintered = true;
        m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
        m.nVersion = SAPLING_TX_VERSION;
        m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        for (size_t i = 0; i < scripts.size(); i++) {
            m.vin.push_back(CTxIn(COutPoint(uint256S("77"), i)));
            coins.push_back(CTxOut(1000 + i, scripts[i]));
        }
    }
    CTransaction Tx() const { return CTransaction(m); }
    PrecomputedTransactionData Data() const { return PrecomputedTransactionData(Tx(), coins); }
    Errors Verify(unsigned int flags = FLAGS) const
    {
        const CTransaction tx = Tx();
        PrecomputedTransactionData txdata(tx, coins);
        return VerifyAll(tx, coins, txdata, flags);
    }
    Roles GetRoles() const { return RolesOf(ComputePQShared(Tx(), coins), m.vin.size()); }

    CScript ScriptSig(const Key& k, const uint256& msg, unsigned char last) const
    {
        valtype sig;
        BOOST_REQUIRE(k.key.Sign(msg, sig));
        sig.push_back(last);
        return PQScriptSig(sig, k.key.PubKey());
    }
    /** An ordinary signature on input i. */
    void Sign(const Key& k, size_t i, unsigned char hashType = SIGHASH_ALL)
    {
        const CTransaction tx = Tx();
        const PrecomputedTransactionData txdata(tx, {});
        m.vin[i].scriptSig = ScriptSig(k, SignatureHash(k.spk, tx, i, hashType, coins[i].nValue, BRANCH, txdata), hashType);
    }
    /** One signature for all coins of k. */
    void Share(const Key& k)
    {
        size_t first = m.vin.size();
        for (size_t i = m.vin.size(); i-- > 0;) {
            if (coins[i].scriptPubKey != k.spk) continue;
            m.vin[i].scriptSig = CScript();
            first = i;
        }
        m.vin[first].scriptSig = CScript() << OP_1;   // the group exists only with a leader
        const CTransaction tx = Tx();
        m.vin[first].scriptSig = ScriptSig(k, PQSharedDigest(tx, PrecomputedTransactionData(tx, coins), k.spk, BRANCH), SIGHASH_PQ_SHARED);
    }
};

CScript P2SH(const CScript& redeem) { return GetScriptForDestination(CTxDestination(CScriptID(redeem))); }

const ScriptError OK = SCRIPT_ERR_OK, SHARED = SCRIPT_ERR_PQ_SHARED, FALSE_ = SCRIPT_ERR_EVAL_FALSE;

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_shared_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(digest_vectors)
{
    const UniValue& digests = Vectors()["digests"];
    BOOST_REQUIRE_EQUAL(digests.size(), 15U);
    for (const UniValue& v : digests.getValues()) {
        BOOST_TEST_CONTEXT(v["name"].get_str()) {
            const CTransaction tx = VectorTx(v);
            const std::vector<CTxOut> coins = VectorCoins(v);
            const PrecomputedTransactionData txdata(tx, coins);
            BOOST_REQUIRE(txdata.pqShared);
            BOOST_CHECK_EQUAL(HexStr(txdata.pqShared->hashSpentCoins), v["hashSpentCoins"].get_str());
            BOOST_CHECK_EQUAL(HexStr(PQSharedDigest(tx, txdata, HexScript(v["groupScript"].get_str()), VectorBranch(v))), v["digest"].get_str());
            // The file agrees with itself: the digest is the hash of the preimage it shows.
            BOOST_CHECK_EQUAL(HexStr(pq_fuzz::Blake("YcashPQShare", ParseHex(v["preimage"].get_str()), VectorBranch(v))), v["digest"].get_str());
        }
    }
}

BOOST_AUTO_TEST_CASE(case_vectors)
{
    const std::map<std::string, PQShareRole> names = {{"NONE", NONE}, {"LEADER", LEADER}, {"MEMBER", MEMBER}};
    const UniValue& cases = Vectors()["cases"];
    BOOST_REQUIRE_EQUAL(cases.size(), 207U);
    for (const UniValue& v : cases.getValues()) {
        BOOST_TEST_CONTEXT(v["name"].get_str()) {
            const CTransaction tx = VectorTx(v);
            const std::vector<CTxOut> coins = VectorCoins(v);
            const unsigned int flags = VectorFlags(v);
            Roles roles;
            for (const UniValue& r : v["roles"].getValues()) roles.push_back(names.at(r.get_str()));

            const valtype bytes = Bytes(coins);
            PrecomputedTransactionData fromCoins(tx, coins), fromBytes(tx, bytes.data(), bytes.size());
            for (PrecomputedTransactionData* txdata : {&fromCoins, &fromBytes}) {
                BOOST_CHECK(RolesOf(txdata->pqShared, tx.vin.size()) == roles);
                const Errors errors = VerifyAll(tx, coins, *txdata, flags, VectorBranch(v));
                BOOST_REQUIRE_EQUAL(errors.size(), v["inputs"].size());
                bool valid = true;
                for (size_t i = 0; i < errors.size(); i++) {
                    BOOST_CHECK_EQUAL(Text(errors[i]), v["inputs"][i].get_str());
                    valid &= errors[i] == OK;
                }
                BOOST_CHECK_EQUAL(valid, v["valid"].get_bool());
            }

            // Without the coins: a member and a shared signature are refused, the rest has the same verdict.
            PrecomputedTransactionData noCoins(tx, {});
            BOOST_CHECK(!noCoins.pqShared);
            const Errors errors = VerifyAll(tx, coins, noCoins, flags, VectorBranch(v));
            for (size_t i = 0; i < errors.size(); i++) {
                if (roles[i] == NONE) BOOST_CHECK_EQUAL(Text(errors[i]), v["inputs"][i].get_str());
                else if (roles[i] == LEADER && v["valid"].get_bool()) BOOST_CHECK_EQUAL(errors[i], flags & SCRIPT_VERIFY_STRICTENC ? SCRIPT_ERR_SIG_HASHTYPE : FALSE_);
                if (roles[i] == MEMBER && (flags & SCRIPT_VERIFY_PQ)) BOOST_CHECK_EQUAL(errors[i], SHARED);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(random_transactions)
{
    // The body of the fuzz target. Where no post-quantum coin has an empty scriptSig it also shows that every verdict is
    // that of a node without shared signatures.
    FastRandomContext rand(uint256S("5551"));
    int groups = 0;
    for (int i = 0; i < 12000; i++) {
        valtype data = rand.randbytes(2 + rand.randrange(9));
        if (i % 2) data[0] &= 0x2b;                                           // more plain v4 with PQ
        if (i % 3) for (size_t j = 1; j < data.size(); j++) data[j] &= 0xf9;   // two coins only: more groups
        if (i % 5 == 0) data[1] = (data[1] & 7) | pq_fuzz::SIG_SHARED << 3;
        const int rc = pq_fuzz::RunPQShared(data, &groups);
        BOOST_REQUIRE_MESSAGE(rc == 0, HexStr(data) << ": property " << -rc);
    }
    BOOST_CHECK_GT(groups, 1000);
}

BOOST_AUTO_TEST_CASE(roles)
{
    const CScript &a = MakeKey(FALCON, 1).spk, &b = MakeKey(FALCON, 2).spk;
    const CScript full = CScript() << OP_1, other = CScript() << OP_TRUE;
    const auto roles = [&](const std::vector<CScript>& coins, const std::vector<bool>& empty) {
        Spend s(coins);
        for (size_t i = 0; i < coins.size(); i++) if (!empty[i]) s.m.vin[i].scriptSig = full;
        return s.GetRoles();
    };
    BOOST_CHECK(roles({a, a}, {false, true}) == Roles({LEADER, MEMBER}));
    BOOST_CHECK(roles({other, a, b, a, b, a}, {true, false, false, true, true, true}) == Roles({NONE, LEADER, LEADER, MEMBER, MEMBER, MEMBER}));
    BOOST_CHECK(roles({a, b, b}, {false, false, true}) == Roles({NONE, LEADER, MEMBER}));
    // malformed: no role, and another group is not disturbed
    BOOST_CHECK(roles({a, a}, {true, false}) == Roles(2, NONE));
    BOOST_CHECK(roles({a, a}, {true, true}) == Roles(2, NONE));
    BOOST_CHECK(roles({a}, {true}) == Roles(1, NONE));
    BOOST_CHECK(roles({a, a, a}, {false, true, false}) == Roles(3, NONE));
    BOOST_CHECK(roles({a, a, a}, {true, true, false}) == Roles(3, NONE));
    BOOST_CHECK(roles({b, a, b, a}, {true, false, true, true}) == Roles({NONE, LEADER, NONE, MEMBER}));
    // not one empty scriptSig
    BOOST_CHECK(roles({a, a}, {false, false}) == Roles(2, NONE));

    // Only a coin whose own script is exactly 0x20 <keyHash> OP_1..OP_3 OP_CHECKPQSIG has a role.
    const uint256 h = uint256S("42");
    const valtype kh(h.begin(), h.end());
    const auto two = [&](const CScript& s) { return roles({s, s}, {false, true})[1] == MEMBER; };
    for (int n = 0; n <= 16; n++) BOOST_CHECK_EQUAL(two(CScript() << kh << (int64_t)n << OP_CHECKPQSIG), n >= 1 && n <= 3);
    BOOST_CHECK(!two(CScript() << kh << OP_1NEGATE << OP_CHECKPQSIG));
    BOOST_CHECK(!two(CScript() << kh << OP_NOP << OP_CHECKPQSIG));
    BOOST_CHECK(!two(CScript() << kh << OP_2 << OP_CHECKPQMULTISIG));
    BOOST_CHECK(!two(CScript() << kh << OP_2 << OP_CHECKPQSIG << OP_NOP));
    BOOST_CHECK(!two(CScript() << kh << valtype(1, 2) << OP_CHECKPQSIG));
    BOOST_CHECK(!two(CScript() << valtype(31, 7) << OP_2 << OP_CHECKPQSIG));
    CScript noPush = CScript() << kh << OP_2 << OP_CHECKPQSIG;   // 35 bytes, another first byte
    noPush[0] = 0x1f;
    BOOST_CHECK(!two(noPush));

    // The transaction and its coins.
    Spend s({a, a});
    s.m.vin[0].scriptSig = full;
    const CTransaction tx = s.Tx();
    BOOST_CHECK(ComputePQShared(tx, s.coins));
    BOOST_CHECK(!ComputePQShared(tx, {}));
    BOOST_CHECK(!ComputePQShared(tx, {s.coins[0]}));
    BOOST_CHECK(!ComputePQShared(tx, {s.coins[0], s.coins[1], s.coins[1]}));
    Spend three({a, a, other});
    three.m.vin[0].scriptSig = full;
    BOOST_CHECK(ComputePQShared(three.Tx(), three.coins));
    three.coins[2].SetNull();   // an unknown coin, not of the group
    BOOST_CHECK(!ComputePQShared(three.Tx(), three.coins));
    for (const uint32_t group : {SAPLING_VERSION_GROUP_ID, YUGEN_VERSION_GROUP_ID, OVERWINTER_VERSION_GROUP_ID, ZIP225_VERSION_GROUP_ID}) {
        for (const int version : {3, 4, 5}) {
            for (const bool overwintered : {true, false}) {
                // Three combinations serialize; the others can only be made in memory.
                CTransaction t = tx;
                *const_cast<bool*>(&t.fOverwintered) = overwintered;
                *const_cast<int32_t*>(&t.nVersion) = version;
                *const_cast<uint32_t*>(&t.nVersionGroupId) = group;
                BOOST_CHECK_EQUAL(ComputePQShared(t, s.coins).has_value(),
                                  overwintered && version == 4 && (group == SAPLING_VERSION_GROUP_ID || group == YUGEN_VERSION_GROUP_ID));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(p2sh_coin_has_no_role)
{
    // A P2SH coin whose redeem script is TX_PQPKH: no role, whatever stands beside it (doc: the first-use gate reads no
    // redeem script for this feature).
    const Key& k = MakeKey(FALCON, 1);
    const CScript wrapped = P2SH(k.spk);
    const valtype redeem(k.spk.begin(), k.spk.end());
    for (const std::vector<CScript>& coins : {std::vector<CScript>{wrapped, wrapped}, {k.spk, wrapped}, {wrapped, k.spk}}) {
        Spend s(coins);
        s.m.vin[0].scriptSig = CScript() << OP_1;
        BOOST_CHECK(s.GetRoles() == Roles(2, NONE));
        BOOST_CHECK(!HasPQSharedGroup(s.Tx(), s.coins));
    }
    // Beside a real group it is checked alone: its own signature spends it, an empty scriptSig does not.
    Spend s({wrapped, k.spk, wrapped, k.spk});
    s.Share(k);
    s.Sign(k, 0);
    s.m.vin[0].scriptSig << redeem;
    BOOST_CHECK(s.GetRoles() == Roles({NONE, LEADER, NONE, MEMBER}));
    BOOST_CHECK(HasPQSharedGroup(s.Tx(), s.coins));
    BOOST_CHECK(s.Verify() == Errors({OK, OK, SCRIPT_ERR_INVALID_STACK_OPERATION, OK}));
    // The redeem script alone, or with a shared signature, spends nothing either.
    s.m.vin[2].scriptSig = CScript() << redeem;
    BOOST_CHECK_EQUAL(s.Verify()[2], SCRIPT_ERR_INVALID_STACK_OPERATION);
    s.m.vin[2].scriptSig = CScript(s.m.vin[1].scriptSig) << redeem;
    BOOST_CHECK_EQUAL(s.Verify()[2], FALSE_);
}

BOOST_AUTO_TEST_CASE(precheck)
{
    const CScript pq = MakeKey(FALCON, 1).spk, other = CScript() << OP_TRUE, empty, push = CScript() << OP_1, noPush = CScript() << OP_NOP;
    const auto check = [&](const CScript& sig, const CScript& spk, unsigned int flags, PQShareRole role) {
        ScriptError err = SCRIPT_ERR_OK;
        const PQPrecheck r = PQSharedPrecheck(sig, spk, flags, role, &err);
        BOOST_CHECK(PQSharedPrecheck(sig, spk, flags, role, nullptr) == r);
        BOOST_CHECK_EQUAL(r == PQPrecheck::REFUSE, err != SCRIPT_ERR_OK);
        return std::make_pair(r, err);
    };
    const auto go = std::make_pair(PQPrecheck::CONTINUE, OK), take = std::make_pair(PQPrecheck::ACCEPT, OK);
    for (const PQShareRole role : {NONE, LEADER, MEMBER}) {
        BOOST_CHECK(check(empty, pq, SCRIPT_VERIFY_PQ, role) == (role == MEMBER ? take : std::make_pair(PQPrecheck::REFUSE, SHARED)));
        BOOST_CHECK(check(empty, pq, SCRIPT_VERIFY_PQ_FALCON | SCRIPT_VERIFY_VAULT, role) == go);
        BOOST_CHECK(check(empty, other, SCRIPT_VERIFY_PQ, role) == go);
        BOOST_CHECK(check(push, pq, SCRIPT_VERIFY_PQ, role) == go);
        BOOST_CHECK(check(noPush, pq, SCRIPT_VERIFY_PQ, role) == (role == LEADER ? std::make_pair(PQPrecheck::REFUSE, SCRIPT_ERR_SIG_PUSHONLY) : go));
        BOOST_CHECK(check(noPush, pq, 0, role) == go);
    }
}

BOOST_AUTO_TEST_CASE(checkers_without_coins)
{
    const Key& k = MakeKey(FALCON, 1);
    Spend s({k.spk, k.spk});
    s.Share(k);
    BOOST_CHECK(s.Verify() == Errors({OK, OK}));
    const CTransaction tx = s.Tx();
    const PrecomputedTransactionData none(tx, {});
    BOOST_CHECK_THROW(PQSharedDigest(tx, none, k.spk, BRANCH), std::logic_error);
    BOOST_CHECK_EQUAL(VerifyInput(tx.vin[0].scriptSig, k.spk, FLAGS, TransactionSignatureChecker(&tx, none, 0, s.coins[0].nValue)), FALSE_);
    BOOST_CHECK_EQUAL(VerifyInput(tx.vin[1].scriptSig, k.spk, FLAGS, TransactionSignatureChecker(&tx, none, 1, s.coins[1].nValue)), SHARED);
    BOOST_CHECK_EQUAL(VerifyInput(CScript(), k.spk, FLAGS, BaseSignatureChecker()), SHARED);
    // An index past the inputs has no role (many indexes: the byte after the roles is often zero).
    const PrecomputedTransactionData txdata(tx, s.coins);
    BOOST_CHECK(TransactionSignatureChecker(&tx, txdata, 1, 0).PQShare() == MEMBER);
    for (unsigned int i = 2; i < 4096; i++) BOOST_REQUIRE(TransactionSignatureChecker(&tx, txdata, i, 0).PQShare() == NONE);

    // The library: with the coins a shared spend verifies, without them it is refused.
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << tx;
    const valtype raw(ss.begin(), ss.end()), coins = Bytes(s.coins);
    for (unsigned int i = 0; i < 2; i++) {
        zcash_script_error err;
        BOOST_CHECK_EQUAL(zcash_script_verify_v5(raw.data(), raw.size(), coins.data(), coins.size(), i, FLAGS, BRANCH, &err), 1);
        BOOST_CHECK_EQUAL(err, zcash_script_ERR_OK);
        BOOST_CHECK_EQUAL(zcash_script_verify(&k.spk[0], k.spk.size(), s.coins[i].nValue, raw.data(), raw.size(), i, FLAGS, BRANCH, &err), 0);
        BOOST_CHECK_EQUAL(err, zcash_script_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(one_verification_per_group)
{
    for (const uint8_t scheme : {FALCON, SLH}) {
        const Key& k = MakeKey(scheme, 3);
        Spend s(std::vector<CScript>(50, k.spk));
        s.Share(k);
        const CTransaction tx = s.Tx();
        PrecomputedTransactionData txdata(tx, s.coins);
        CountingChecker::calls = 0;
        for (size_t i = 0; i < 50; i++) BOOST_CHECK_EQUAL(VerifyInput(tx.vin[i].scriptSig, k.spk, FLAGS, CountingChecker(&tx, txdata, i, s.coins[i].nValue)), OK);
        BOOST_CHECK_EQUAL(CountingChecker::calls, 1);
        BOOST_CHECK_EQUAL(PQScriptSig(valtype(pq::SigSize(scheme) + 1), k.key.PubKey()).size(), tx.vin[0].scriptSig.size());

        // The mempool's check stores one entry; a block finds it.
        const uint64_t hits = GetPQSigCacheHits();
        for (const bool store : {true, false}) {
            for (size_t i = 0; i < 50; i++)
                BOOST_CHECK(VerifyScript(tx.vin[i].scriptSig, k.spk, FLAGS, CachingTransactionSignatureChecker(&tx, txdata, i, s.coins[i].nValue, store), BRANCH));
            BOOST_CHECK_EQUAL(GetPQSigCacheHits(), hits + (store ? 0 : 1));
        }
        // The entry serves no other message: another branch ID, and the same bytes as an ordinary signature.
        PrecomputedTransactionData without(tx, {});
        BOOST_CHECK_EQUAL(VerifyInput(tx.vin[0].scriptSig, k.spk, FLAGS, CachingTransactionSignatureChecker(&tx, txdata, 0, s.coins[0].nValue, false), 0x6d5b7a31), FALSE_);
        BOOST_CHECK_EQUAL(VerifyInput(tx.vin[0].scriptSig, k.spk, FLAGS, CachingTransactionSignatureChecker(&tx, without, 0, s.coins[0].nValue, false)), FALSE_);
        BOOST_CHECK_EQUAL(GetPQSigCacheHits(), hits + 1);
    }
}

BOOST_AUTO_TEST_CASE(signing_one_by_one)
{
    // Wallets verify each new scriptSig with the data of a transaction that still has empty ones.
    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON;
    const Key& k = MakeKey(FALCON, 1);
    CBasicKeyStore ks;
    BOOST_REQUIRE(ks.AddPQKey(k.key));
    const auto sign = [&](Spend& s, const CTransaction& tx, size_t i) {
        const PrecomputedTransactionData txdata(tx, s.coins);
        SignatureData d;
        const bool ok = ProduceSignature(TransactionSignatureCreator(&ks, &tx, txdata, i, s.coins[i].nValue, SIGHASH_ALL), k.spk, d, BRANCH, flags);
        if (ok) UpdateTransaction(s.m, i, d);
        return ok;
    };

    // The data of the unsigned transaction for every input, as the wallets do.
    Spend s({k.spk, k.spk, k.spk});
    const CTransaction before = s.Tx();
    for (size_t i = 0; i < 3; i++) BOOST_CHECK(sign(s, before, i));
    BOOST_CHECK(s.Verify(flags) == Errors({OK, OK, OK}));

    // The data of the half signed transaction: the second input has role MEMBER and is checked as an ordinary one.
    Spend half({k.spk, k.spk});
    BOOST_REQUIRE(sign(half, half.Tx(), 0));
    BOOST_CHECK(half.GetRoles() == Roles({LEADER, MEMBER}));
    BOOST_CHECK(sign(half, half.Tx(), 1));
    BOOST_CHECK(half.Verify(flags) == Errors({OK, OK}));

    // Signing the leader of a half filled group again: always checked as shared, so the group is cleared first.
    half.m.vin[1].scriptSig = CScript();
    BOOST_CHECK(!sign(half, half.Tx(), 0));
    half.m.vin[0].scriptSig = CScript();
    BOOST_CHECK(sign(half, half.Tx(), 0));

    // A member that is given a bad signature is not saved by its role.
    const CTransaction halfTx = half.Tx();
    const PrecomputedTransactionData txdata(halfTx, half.coins);
    BOOST_REQUIRE(txdata.pqShared && txdata.pqShared->roles[1] == MEMBER);
    BOOST_CHECK_EQUAL(VerifyInput(halfTx.vin[0].scriptSig, k.spk, flags, TransactionSignatureChecker(&halfTx, txdata, 1, half.coins[1].nValue)), FALSE_);
    BOOST_CHECK_EQUAL(VerifyInput(CScript() << OP_0, k.spk, flags, TransactionSignatureChecker(&halfTx, txdata, 1, half.coins[1].nValue)), SCRIPT_ERR_PQ_CHUNK);
}

BOOST_AUTO_TEST_CASE(work_is_linear)
{
    // Eight times the inputs, all of other addresses or all of one: about eight times the work. A pair loop needs 64 times.
    const auto cost = [](size_t n, bool oneAddress) {
        Spend s(std::vector<CScript>(n, CScript()));
        for (size_t i = 0; i < n; i++) {
            uint256 h = uint256S("42");
            if (!oneAddress) memcpy(h.begin(), &i, sizeof(i));
            s.coins[i].scriptPubKey = CScript() << valtype(h.begin(), h.end()) << OP_2 << OP_CHECKPQSIG;
        }
        s.m.vin[0].scriptSig = CScript() << OP_1;
        const CTransaction tx = s.Tx();
        clock_t best = 0;
        for (int run = 0; run < 5; run++) {
            const clock_t start = clock();
            BOOST_CHECK_EQUAL(ComputePQShared(tx, s.coins).has_value(), oneAddress);
            const clock_t used = clock() - start;
            if (run == 0 || used < best) best = used;
        }
        return std::max<double>(best, 1);
    };
    for (const bool oneAddress : {false, true}) BOOST_CHECK_LT(cost(40000, oneAddress), 28 * cost(5000, oneAddress));
}

BOOST_AUTO_TEST_CASE(recheck_needs_every_coin)
{
    SelectParams(CBaseChainParams::REGTEST);
    const auto heights = [](int sapling, int pqready) {
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, sapling);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, sapling);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, pqready);
    };
    heights(1, 10);
    const Consensus::Params& params = Params().GetConsensus();
    const Key& k = MakeKey(SLH, 3);
    Spend s({k.spk, k.spk, k.spk, CScript() << OP_TRUE});
    CMutableTransaction fund = s.m;
    fund.vin.resize(1);
    fund.vout = s.coins;
    const CTransaction fundTx(fund);
    for (size_t i = 0; i < 4; i++) s.m.vin[i].prevout = COutPoint(fundTx.GetHash(), i);
    s.Share(k);
    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    view.ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);
    for (const bool forTemplate : {false, true}) {
        BOOST_CHECK(!vault::RecheckPQScripts(s.Tx(), view, 10, nullptr, params, forTemplate));
        // below PQREADY the opcode is unknown
        BOOST_CHECK(vault::RecheckPQScripts(s.Tx(), view, 9, nullptr, params, forTemplate) == std::string("input 0: ") + ScriptErrorString(SCRIPT_ERR_BAD_OPCODE));
        // one coin unknown: the leader's, a member's, one of no group
        for (const size_t missing : {0, 2, 3}) {
            CCoinsViewCache less(&view);
            less.ModifyCoins(fundTx.GetHash())->Spend(missing);
            BOOST_CHECK(vault::RecheckPQScripts(s.Tx(), less, 10, nullptr, params, forTemplate) == std::string("a spent coin is unknown"));
        }
    }
    heights(Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_SUITE_END()
