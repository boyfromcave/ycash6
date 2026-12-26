// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Shared post-quantum signatures, signing (script/pqsharedsign.h): SignPQSharedGroups and PQGroupInputBytes.

#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "key.h"
#include "keystore.h"
#include "policy/policy.h"
#include "pqkey.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqshared.h"
#include "script/pqsharedsign.h"
#include "script/sign.h"
#include "script/standard.h"
#include "version.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

#include <map>

namespace {

const uint32_t BRANCH = 0x50515231;
const uint8_t SLH = pq::SCHEME_SLH_DSA_SHA2_128S, FALCON = pq::SCHEME_FN_DSA_512;
const unsigned int FLAGS = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON;
const PQShareRole NONE = PQShareRole::NONE, LEADER = PQShareRole::LEADER, MEMBER = PQShareRole::MEMBER;

struct Key {
    CPQKey key;
    CScript spk;
};

const Key& MakeKey(uint8_t scheme, unsigned char seedByte)
{
    static std::map<std::pair<uint8_t, unsigned char>, Key> made;
    Key& k = made[{scheme, seedByte}];
    if (k.spk.empty()) {
        BOOST_REQUIRE(k.key.Set(scheme, CPQKey::Secret(pq::SeedSize(scheme), seedByte), 0));
        k.spk = GetScriptForDestination(CTxDestination(k.key.GetID()));
    }
    return k;
}

struct Spend {
    CMutableTransaction m;
    std::vector<CTxOut> coins;

    explicit Spend(const std::vector<CScript>& scripts, const CScript& out = CScript() << OP_TRUE)
    {
        m.fOverwintered = true;
        m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
        m.nVersion = SAPLING_TX_VERSION;
        m.vout.push_back(CTxOut(1000, out));
        for (size_t i = 0; i < scripts.size(); i++) {
            m.vin.push_back(CTxIn(COutPoint(uint256S("88"), i)));
            coins.push_back(CTxOut(100000 + i, scripts[i]));
        }
    }
    std::vector<ScriptError> Verify() const
    {
        const CTransaction tx(m);
        const PrecomputedTransactionData txdata(tx, coins);
        std::vector<ScriptError> errors;
        for (size_t i = 0; i < tx.vin.size(); i++) {
            ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
            VerifyScript(tx.vin[i].scriptSig, coins[i].scriptPubKey, FLAGS,
                         TransactionSignatureChecker(&tx, txdata, i, coins[i].nValue), BRANCH, &err);
            errors.push_back(err);
        }
        return errors;
    }
    std::vector<PQShareRole> Roles() const
    {
        const auto d = ComputePQShared(CTransaction(m), coins);
        return d ? d->roles : std::vector<PQShareRole>(m.vin.size(), NONE);
    }
    size_t Size() const { return ::GetSerializeSize(CTransaction(m), SER_NETWORK, PROTOCOL_VERSION); }
};

bool Share(const CKeyStore& ks, Spend& s, std::vector<bool>& done, std::string& error, unsigned int flags = FLAGS)
{
    return SignPQSharedGroups(ks, s.m, s.coins, BRANCH, flags, done, error);
}

std::vector<ScriptError> AllOK(size_t n) { return std::vector<ScriptError>(n, SCRIPT_ERR_OK); }

/** The inputs that carry a scriptSig. */
size_t PQSigCount(const Spend& s)
{
    size_t n = 0;
    for (const CTxIn& in : s.m.vin) n += in.scriptSig.empty() ? 0 : 1;
    return n;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_shared_sign_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(input_bytes)
{
    const Key &a = MakeKey(SLH, 1), &b = MakeKey(SLH, 2), &f = MakeKey(FALCON, 3);
    const CKey ec = CKey::TestOnlyRandomKey(true);
    const CScript p2pkh = GetScriptForDestination(CTxDestination(ec.GetPubKey().GetID()));

    BOOST_CHECK_EQUAL(PQGroupInputBytes({}), 0U);
    BOOST_CHECK_EQUAL(PQGroupInputBytes({a.spk}), PQSpendInputSize(SLH));
    BOOST_CHECK_EQUAL(PQGroupInputBytes({a.spk}), 7981U);
    BOOST_CHECK_EQUAL(PQGroupInputBytes({f.spk}), PQSpendInputSize(FALCON));
    BOOST_CHECK_EQUAL(PQGroupInputBytes({f.spk}), 1620U);
    BOOST_CHECK_EQUAL(PQGroupInputBytes({a.spk, a.spk}), 7981U + 41U);
    BOOST_CHECK_EQUAL(PQGroupInputBytes({a.spk, b.spk}), 2 * 7981U);
    BOOST_CHECK_EQUAL(PQGroupInputBytes({a.spk, p2pkh, a.spk, f.spk, f.spk}), 7981U + 150U + 41U + 1620U + 41U);
    BOOST_CHECK_EQUAL(PQGroupInputBytes({p2pkh, p2pkh}), 300U);   // only PQ coins form groups
    // 100 coins of one address (the wallets' MAX_PQ_INPUTS_PER_TX): one full input and 99 empty ones.
    BOOST_CHECK_EQUAL(PQGroupInputBytes(std::vector<CScript>(100, f.spk)), 1620U + 99 * 41U);
}

// The size table of shared-signatures.md §1: a v4 transaction with one post-quantum output.
BOOST_AUTO_TEST_CASE(size_table)
{
    const std::map<std::pair<uint8_t, size_t>, size_t> table = {
        {{SLH, 1}, 8054}, {{SLH, 2}, 8095}, {{SLH, 10}, 8423},
        {{FALCON, 1}, 1693}, {{FALCON, 2}, 1734}, {{FALCON, 10}, 2062}, {{FALCON, 50}, 3702}, {{FALCON, 100}, 5752}};
    for (const auto& [shape, bytes] : table) {
        const Key& k = MakeKey(shape.first, 9);
        CBasicKeyStore ks;
        ks.AddPQKey(k.key);
        Spend s(std::vector<CScript>(shape.second, k.spk), k.spk);
        std::vector<bool> done;
        std::string error;
        BOOST_REQUIRE_MESSAGE(Share(ks, s, done, error), error);
        if (shape.second == 1) {
            // One coin is never shared: it is left for the ordinary signer.
            BOOST_CHECK(done == std::vector<bool>{false});
            SignatureData sigdata;
            const CTransaction tx(s.m);
            const PrecomputedTransactionData txdata(tx, s.coins);
            BOOST_REQUIRE(ProduceSignature(TransactionSignatureCreator(&ks, &tx, txdata, 0, s.coins[0].nValue, SIGHASH_ALL),
                                           k.spk, sigdata, BRANCH, FLAGS));
            UpdateTransaction(s.m, 0, sigdata);
        } else {
            BOOST_CHECK(done == std::vector<bool>(shape.second, true));
            BOOST_CHECK_EQUAL(PQSigCount(s), 1U);
        }
        BOOST_CHECK_EQUAL(s.Size(), bytes);
        BOOST_CHECK(s.Verify() == AllOK(shape.second));
        BOOST_CHECK_EQUAL(s.Size(), 73 + PQGroupInputBytes(std::vector<CScript>(shape.second, k.spk)));
    }
}

BOOST_AUTO_TEST_CASE(two_pq_coins_and_p2pkh)
{
    for (const uint8_t scheme : {SLH, FALCON}) {
        const Key& k = MakeKey(scheme, 4);
        CBasicKeyStore ks;
        ks.AddPQKey(k.key);
        const CKey ec = CKey::TestOnlyRandomKey(true);
        ks.AddKey(ec);
        const CScript p2pkh = GetScriptForDestination(CTxDestination(ec.GetPubKey().GetID()));

        Spend s({k.spk, p2pkh, k.spk});
        std::vector<bool> done;
        std::string error;
        BOOST_REQUIRE_MESSAGE(Share(ks, s, done, error), error);
        BOOST_CHECK(done == (std::vector<bool>{true, false, true}));
        BOOST_CHECK(s.Roles() == (std::vector<PQShareRole>{LEADER, NONE, MEMBER}));
        BOOST_CHECK(s.m.vin[2].scriptSig.empty());
        BOOST_CHECK(s.m.vin[1].scriptSig.empty());

        // The leader's last signature byte is 0x11: the pushes are <sig chunks> <s> <pk chunks> <p>.
        std::vector<std::vector<unsigned char>> pushes;
        CScript::const_iterator pc = s.m.vin[0].scriptSig.begin();
        opcodetype op;
        std::vector<unsigned char> data;
        while (s.m.vin[0].scriptSig.GetOp(pc, op, data)) pushes.push_back(data);
        const size_t nSig = (pq::SigSize(scheme) + 1 + pq::MAX_CHUNK - 1) / pq::MAX_CHUNK;
        BOOST_REQUIRE(pushes.size() > nSig);
        BOOST_CHECK_EQUAL(pushes[nSig - 1].back(), SIGHASH_PQ_SHARED);

        // The ordinary input is signed afterwards, in any order (the shared message reads no scriptSig).
        {
            const CTransaction tx(s.m);
            const PrecomputedTransactionData txdata(tx, s.coins);
            SignatureData sigdata;
            BOOST_REQUIRE(ProduceSignature(TransactionSignatureCreator(&ks, &tx, txdata, 1, s.coins[1].nValue, SIGHASH_ALL),
                                           p2pkh, sigdata, BRANCH, FLAGS));
            UpdateTransaction(s.m, 1, sigdata);
        }
        BOOST_CHECK(s.Verify() == AllOK(3));

        // Any change after signing breaks the leader, and only the leader.
        Spend changed = s;
        changed.m.vout[0].nValue++;
        BOOST_CHECK(changed.Verify() == (std::vector<ScriptError>{SCRIPT_ERR_EVAL_FALSE, SCRIPT_ERR_EVAL_FALSE, SCRIPT_ERR_OK}));
        Spend value = s;
        value.coins[2].nValue++;
        BOOST_CHECK(value.Verify()[0] == SCRIPT_ERR_EVAL_FALSE);
        // Signed again, it is valid again.
        std::vector<bool> again;
        BOOST_REQUIRE_MESSAGE(Share(ks, changed, again, error), error);
        BOOST_CHECK(changed.Verify()[0] == SCRIPT_ERR_OK);
        BOOST_CHECK(changed.Verify()[2] == SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(several_groups)
{
    const Key &a = MakeKey(FALCON, 5), &b = MakeKey(SLH, 6), &c = MakeKey(FALCON, 7), &other = MakeKey(FALCON, 8);
    CBasicKeyStore ks;
    for (const Key* k : {&a, &b, &c}) ks.AddPQKey(k->key);

    // a: three coins, b: two, c: one (signed one by one), other: two coins of a key this keystore does not hold.
    Spend s({b.spk, a.spk, other.spk, c.spk, a.spk, b.spk, other.spk, a.spk});
    // Whatever the inputs held before is replaced: members end empty.
    s.m.vin[4].scriptSig = CScript() << OP_1;
    std::vector<bool> done;
    std::string error;
    BOOST_REQUIRE_MESSAGE(Share(ks, s, done, error), error);
    BOOST_CHECK(done == (std::vector<bool>{true, true, false, false, true, true, false, true}));
    BOOST_CHECK(s.m.vin[2].scriptSig.empty() && s.m.vin[6].scriptSig.empty() && s.m.vin[3].scriptSig.empty());
    BOOST_CHECK_EQUAL(PQSigCount(s), 2U);

    // c is signed by itself afterwards, from data whose groups are complete.
    {
        const CTransaction tx(s.m);
        const PrecomputedTransactionData txdata(tx, s.coins);
        SignatureData sigdata;
        BOOST_REQUIRE(ProduceSignature(TransactionSignatureCreator(&ks, &tx, txdata, 3, s.coins[3].nValue, SIGHASH_ALL),
                                       c.spk, sigdata, BRANCH, FLAGS));
        UpdateTransaction(s.m, 3, sigdata);
    }
    const std::vector<ScriptError> errors = s.Verify();
    for (size_t i : {0, 1, 3, 4, 5, 7}) BOOST_CHECK_MESSAGE(errors[i] == SCRIPT_ERR_OK, i);
    // The other signer's coins are untouched: empty and without a leader, they fail until that signer shares them.
    BOOST_CHECK(errors[2] == SCRIPT_ERR_PQ_SHARED && errors[6] == SCRIPT_ERR_PQ_SHARED);
    BOOST_CHECK(s.Roles() == (std::vector<PQShareRole>{LEADER, LEADER, NONE, NONE, MEMBER, MEMBER, NONE, MEMBER}));

    // The other signer completes it.
    CBasicKeyStore ks2;
    ks2.AddPQKey(other.key);
    std::vector<bool> done2 = done;
    BOOST_REQUIRE_MESSAGE(Share(ks2, s, done2, error), error);
    BOOST_CHECK(done2 == (std::vector<bool>{true, true, true, false, true, true, true, true}));
    BOOST_CHECK(s.Verify() == AllOK(8));
}

BOOST_AUTO_TEST_CASE(done_addresses_are_left)
{
    const Key& a = MakeKey(FALCON, 10);
    CBasicKeyStore ks;
    ks.AddPQKey(a.key);
    Spend s({a.spk, a.spk, a.spk});
    std::vector<bool> done{false, true, false};
    std::string error;
    BOOST_REQUIRE_MESSAGE(Share(ks, s, done, error), error);
    BOOST_CHECK(done == (std::vector<bool>{false, true, false}));
    BOOST_CHECK_EQUAL(PQSigCount(s), 0U);
}

BOOST_AUTO_TEST_CASE(rejected)
{
    const Key& a = MakeKey(FALCON, 11);
    CBasicKeyStore ks;
    ks.AddPQKey(a.key);
    std::vector<bool> done;
    std::string error;

    {   // a spent coin missing, or null
        Spend s({a.spk, a.spk});
        s.coins.pop_back();
        BOOST_CHECK(!Share(ks, s, done, error));
        BOOST_CHECK(!error.empty());
        Spend t({a.spk, a.spk});
        t.coins[1].SetNull();
        BOOST_CHECK(!Share(ks, t, done, error));
        BOOST_CHECK(!error.empty());
    }
    {   // without the post-quantum rules
        Spend s({a.spk, a.spk});
        BOOST_CHECK(!Share(ks, s, done, error, FLAGS & ~SCRIPT_VERIFY_PQ));
        BOOST_CHECK(!error.empty());
        BOOST_CHECK(s.m.vin[0].scriptSig.empty() && s.m.vin[1].scriptSig.empty());
    }
    {   // Falcon not active: the signature is made, its check fails, nothing is changed
        Spend s({a.spk, a.spk});
        s.m.vin[1].scriptSig = CScript() << OP_1;
        const CMutableTransaction before = s.m;
        BOOST_CHECK(!Share(ks, s, done, error, FLAGS & ~SCRIPT_VERIFY_PQ_FALCON));
        BOOST_CHECK(!error.empty());
        BOOST_CHECK(CTransaction(s.m).GetHash() == CTransaction(before).GetHash());
    }
    {   // a version that cannot carry a group
        Spend s({a.spk, a.spk});
        s.m.nVersion = OVERWINTER_TX_VERSION;
        s.m.nVersionGroupId = OVERWINTER_VERSION_GROUP_ID;
        BOOST_CHECK(!Share(ks, s, done, error));
        BOOST_CHECK(!error.empty());
    }
}

BOOST_AUTO_TEST_SUITE_END()
