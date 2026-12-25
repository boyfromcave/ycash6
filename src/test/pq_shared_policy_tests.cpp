// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Shared post-quantum signatures, relay policy (policy/pqsharedpolicy.h): standard inputs and policy sigops of the
// vectors of test/data/pq_shared_vectors.json, the roles' source, and the first-use refusal.

#include "chainparams.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "main.h"
#include "policy/policy.h"
#include "policy/pqfeatures.h"
#include "policy/pqsharedpolicy.h"
#include "pqkey.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqshared.h"
#include "script/sign.h"
#include "script/standard.h"
#include "streams.h"
#include "util/strencodings.h"
#include "version.h"

#include "test/data/pq_shared_vectors.json.h"
#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <map>
#include <univalue.h>

typedef std::vector<unsigned char> valtype;

namespace {

const uint32_t BRANCH = 0x50515231;
const uint8_t SLH = pq::SCHEME_SLH_DSA_SHA2_128S, FALCON = pq::SCHEME_FN_DSA_512;
const PQShareRole NONE = PQShareRole::NONE, LEADER = PQShareRole::LEADER, MEMBER = PQShareRole::MEMBER;
const int NEVER = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;

typedef std::vector<PQShareRole> Roles;

/** Counts the reads that reach the backend. */
struct CountingView : public CCoinsViewDummy {
    std::map<uint256, CCoins> coins;
    mutable int reads = 0;
    bool GetCoins(const uint256& txid, CCoins& out) const
    {
        reads++;
        const auto it = coins.find(txid);
        if (it == coins.end()) return false;
        out = it->second;
        return true;
    }
};

/** Puts `coin` at `out`, in place of what is there. */
void SetCoin(CCoinsViewCache& view, const COutPoint& out, const CTxOut& coin)
{
    CCoinsModifier coins = view.ModifyCoins(out.hash);
    if (coins->vout.size() <= out.n) coins->vout.resize(out.n + 1);
    coins->vout[out.n] = coin;
    coins->nHeight = 1;
}

void SetCoins(CCoinsViewCache& view, const CTransaction& tx, const std::vector<CTxOut>& spent)
{
    BOOST_REQUIRE_EQUAL(tx.vin.size(), spent.size());
    for (size_t i = 0; i < spent.size(); i++) SetCoin(view, tx.vin[i].prevout, spent[i]);
}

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

CScript P2SH(const CScript& redeem) { return GetScriptForDestination(CTxDestination(CScriptID(redeem))); }

/** A v4 transaction that spends the given scripts, one coin each. */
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

    CScript ScriptSig(const Key& k, const uint256& msg, unsigned char last) const
    {
        valtype sig;
        BOOST_REQUIRE(k.key.Sign(msg, sig));
        sig.push_back(last);
        return PQScriptSig(sig, k.key.PubKey());
    }
    /** An ordinary signature on input i. */
    void Sign(const Key& k, size_t i)
    {
        const CTransaction tx = Tx();
        const PrecomputedTransactionData txdata(tx, {});
        m.vin[i].scriptSig = ScriptSig(k, SignatureHash(k.spk, tx, i, SIGHASH_ALL, coins[i].nValue, BRANCH, txdata), SIGHASH_ALL);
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

/** The three answers of relay policy for `s` with its own coins. */
struct Policy {
    Roles roles;
    bool standard;
    unsigned int sigOps;
};

Policy Ask(const CTransaction& tx, const CCoinsViewCache& view)
{
    return {PQSharedPolicyRoles(tx, view), AreInputsStandard(tx, view, BRANCH), GetPQSigOpCount(tx, view)};
}

Policy Ask(const Spend& s)
{
    CCoinsViewDummy base;
    CCoinsViewCache view(&base);
    SetCoins(view, s.Tx(), s.coins);
    return Ask(s.Tx(), view);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_shared_policy_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(built)
{
    // Consensus has the rule at this base (script/pqshared.cpp): the policy follows it.
    BOOST_CHECK(PQSharedBuilt());
    BOOST_CHECK(IsPQFeatureBuilt(PQFeature::SHARED));
    CMutableTransaction m;
    m.vin.resize(2);
    BOOST_CHECK(!HasPQSharedGroup(CTransaction(m), std::vector<CTxOut>(2)));
}

BOOST_AUTO_TEST_CASE(relay_reads_no_coin_for_a_feature_that_is_not_built)
{
    struct View : public CCoinsViewDummy {
        mutable int reads = 0;
        bool GetCoins(const uint256&, CCoins&) const { reads++; return false; }
    } base;
    CCoinsViewCache view(&base);
    CMutableTransaction m;
    m.vin.resize(1);
    if (!IsPQFeatureBuilt(PQFeature::SHARED) && !IsPQFeatureBuilt(PQFeature::MULTISIG) && !IsPQFeatureBuilt(PQFeature::BONSAI)) {
        BOOST_CHECK(!PQFeatureRelayRefusal(CTransaction(m), view, Params().GetConsensus(), 1));
        BOOST_CHECK_EQUAL(base.reads, 0);
    }
}

// standardInputs and pqSigOps of every vector, and the roles a group has in consensus.
BOOST_AUTO_TEST_CASE(vectors)
{
    UniValue doc;
    BOOST_REQUIRE(doc.read(std::string(json_tests::pq_shared_vectors, json_tests::pq_shared_vectors + sizeof(json_tests::pq_shared_vectors))));
    BOOST_REQUIRE_EQUAL(doc["format"].get_str(), "ycash-pq-shared-vectors-1");
    const std::map<std::string, PQShareRole> names = {{"NONE", NONE}, {"LEADER", LEADER}, {"MEMBER", MEMBER}};
    const UniValue& cases = doc["cases"];
    BOOST_REQUIRE_EQUAL(cases.size(), 207U);
    int standard = 0, members = 0, nonStandardWithMember = 0;
    for (const UniValue& v : cases.getValues()) {
        BOOST_TEST_CONTEXT(v["name"].get_str()) {
            CDataStream ss(ParseHex(v["tx"].get_str()), SER_NETWORK, PROTOCOL_VERSION);
            CTransaction tx;
            ss >> tx;
            std::vector<CTxOut> spent;
            for (const UniValue& s : v["spent"].getValues()) {
                const valtype b = ParseHex(s["script"].get_str());
                spent.push_back(CTxOut(s["value"].get_int64(), CScript(b.begin(), b.end())));
            }
            Roles roles;
            for (const UniValue& r : v["roles"].getValues()) roles.push_back(names.at(r.get_str()));
            const bool anyRole = roles != Roles(roles.size(), NONE);

            CCoinsViewDummy base;
            CCoinsViewCache view(&base);
            SetCoins(view, tx, spent);
            for (size_t i = 0; i < spent.size(); i++) BOOST_REQUIRE(view.GetOutputFor(tx.vin[i]) == spent[i]);   // no outpoint twice

            const uint32_t branch = strtoul(v["branchId"].get_str().c_str(), nullptr, 16);
            BOOST_CHECK(PQSharedPolicyRoles(tx, view) == (anyRole ? roles : Roles()));
            BOOST_CHECK_EQUAL(AreInputsStandard(tx, view, branch), v["standardInputs"].get_bool());
            BOOST_CHECK_EQUAL(GetPQSigOpCount(tx, view), (unsigned int)v["pqSigOps"].get_int());
            BOOST_CHECK_EQUAL(HasPQSharedGroup(tx, spent), anyRole);

            standard += v["standardInputs"].get_bool();
            for (const PQShareRole r : roles) members += r == MEMBER;
            nonStandardWithMember += anyRole && !v["standardInputs"].get_bool();
        }
    }
    // The file holds what the checks above need to mean something.
    BOOST_CHECK_GT(standard, 100);
    BOOST_CHECK_GT(members, 100);
    BOOST_CHECK_GT(nonStandardWithMember, 10);
}

// 100 coins of one address: one signature, 20 policy sigops. Signed one by one: 2,000.
BOOST_AUTO_TEST_CASE(hundred_coins)
{
    for (const uint8_t scheme : {FALCON, SLH}) {
        const Key& k = MakeKey(scheme, 1);
        Spend s(std::vector<CScript>(100, k.spk));
        s.Share(k);
        Policy p = Ask(s);
        BOOST_REQUIRE_EQUAL(p.roles.size(), 100U);
        BOOST_CHECK(p.roles[0] == LEADER && std::count(p.roles.begin(), p.roles.end(), MEMBER) == 99);
        BOOST_CHECK(p.standard);
        BOOST_CHECK_EQUAL(p.sigOps, 20U);
        BOOST_CHECK_EQUAL(GetLegacySigOpCount(s.Tx()), 0U);

        // Each coin with a scriptSig of its own (the same bytes: policy reads no signature).
        for (CTxIn& in : s.m.vin) in.scriptSig = s.m.vin[0].scriptSig;
        p = Ask(s);
        BOOST_CHECK(p.roles.empty());
        BOOST_CHECK(p.standard);
        BOOST_CHECK_EQUAL(p.sigOps, 2000U);
    }
    // Two groups and a coin signed alone: one count each.
    const Key &a = MakeKey(FALCON, 1), &b = MakeKey(SLH, 2), &c = MakeKey(FALCON, 3);
    Spend s({a.spk, b.spk, c.spk, b.spk, a.spk, a.spk});
    s.Share(a);
    s.Share(b);
    s.Sign(c, 2);
    const Policy p = Ask(s);
    BOOST_CHECK(p.roles == Roles({LEADER, LEADER, NONE, MEMBER, MEMBER, MEMBER}));
    BOOST_CHECK(p.standard);
    BOOST_CHECK_EQUAL(p.sigOps, 60U);
}

// A leader has the exact push count of every post-quantum spend; a member is standard only as a member.
BOOST_AUTO_TEST_CASE(leader_and_member_shapes)
{
    for (const uint8_t scheme : {FALCON, SLH}) {
        const Key& k = MakeKey(scheme, 1);
        Spend good({k.spk, k.spk, k.spk});
        good.Share(k);
        BOOST_CHECK(Ask(good).standard);

        Spend s = good;
        s.m.vin[0].scriptSig = CScript() << OP_0;
        s.m.vin[0].scriptSig += good.m.vin[0].scriptSig;      // one push more
        BOOST_CHECK(Ask(s).roles == Roles({LEADER, MEMBER, MEMBER}));
        BOOST_CHECK(!Ask(s).standard);
        BOOST_CHECK_EQUAL(Ask(s).sigOps, 20U);

        s = good;
        s.m.vin[0].scriptSig = CScript() << OP_1;             // too few
        BOOST_CHECK(Ask(s).roles == Roles({LEADER, MEMBER, MEMBER}));
        BOOST_CHECK(!Ask(s).standard);

        s = good;
        s.m.vin[0].scriptSig << valtype(MAX_STANDARD_PQ_SCRIPTSIG, 0);   // too long
        BOOST_CHECK(Ask(s).roles == Roles({LEADER, MEMBER, MEMBER}));
        BOOST_CHECK(!Ask(s).standard);

        // Malformed groups: no input has a role, and each empty scriptSig is non-standard.
        s = good;
        s.m.vin[2].scriptSig = good.m.vin[0].scriptSig;       // leader, member, then a signed input
        BOOST_CHECK(Ask(s).roles.empty());
        BOOST_CHECK(!Ask(s).standard);
        BOOST_CHECK_EQUAL(Ask(s).sigOps, 60U);
        s = good;
        std::swap(s.m.vin[0].scriptSig, s.m.vin[1].scriptSig);   // the first input empty
        BOOST_CHECK(Ask(s).roles.empty());
        BOOST_CHECK(!Ask(s).standard);
        BOOST_CHECK_EQUAL(Ask(s).sigOps, 60U);
        s = good;
        s.m.vin[0].scriptSig = CScript();                     // all empty
        BOOST_CHECK(Ask(s).roles.empty());
        BOOST_CHECK(!Ask(s).standard);
        s = good;
        s.m.vin[1].scriptSig = CScript() << OP_0;             // a member with `01 00` is not empty
        BOOST_CHECK(Ask(s).roles.empty());
        BOOST_CHECK(!Ask(s).standard);

        // A single coin with an empty scriptSig, and a v5 transaction: no group.
        Spend one({k.spk});
        BOOST_CHECK(Ask(one).roles.empty());
        BOOST_CHECK(!Ask(one).standard);
        BOOST_CHECK_EQUAL(Ask(one).sigOps, 20U);
        s = good;
        s.m.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
        s.m.nVersion = ZIP225_TX_VERSION;
        s.m.nConsensusBranchId = BRANCH;
        BOOST_CHECK(Ask(s).roles.empty());
        BOOST_CHECK(!Ask(s).standard);
        BOOST_CHECK_EQUAL(Ask(s).sigOps, 60U);
    }
}

// A P2SH input whose redeem script is no known type ends AreInputsStandard for every input after it (policy.cpp, older than
// shared signatures; doc/pqready.md names it). The roles and the sigops do not depend on it; the script check still refuses.
BOOST_AUTO_TEST_CASE(behind_an_unknown_redeem_script)
{
    const Key& k = MakeKey(FALCON, 1);
    const CScript redeem = CScript() << OP_1 << OP_DROP << OP_1;
    Spend s({P2SH(redeem), k.spk, k.spk});
    s.Share(k);
    s.m.vin[0].scriptSig = CScript() << valtype(redeem.begin(), redeem.end());
    const CScript leader = s.m.vin[1].scriptSig;
    Policy p = Ask(s);
    BOOST_CHECK(p.roles == Roles({NONE, LEADER, MEMBER}));
    BOOST_CHECK(p.standard);
    BOOST_CHECK_EQUAL(p.sigOps, 20U);

    s.m.vin[1].scriptSig = CScript() << OP_0;             // a leader with one push more
    s.m.vin[1].scriptSig += leader;
    p = Ask(s);
    BOOST_CHECK(p.roles == Roles({NONE, LEADER, MEMBER}));
    BOOST_CHECK(p.standard);
    BOOST_CHECK_EQUAL(p.sigOps, 20U);

    s.m.vin[1].scriptSig = CScript();                     // a malformed group: the signature on the second coin
    s.m.vin[2].scriptSig = leader;
    p = Ask(s);
    BOOST_CHECK(p.roles.empty());
    BOOST_CHECK(p.standard);
    BOOST_CHECK_EQUAL(p.sigOps, 40U);

    // In front of that input the same two are not standard.
    std::rotate(s.m.vin.begin(), s.m.vin.begin() + 1, s.m.vin.end());
    std::rotate(s.coins.begin(), s.coins.begin() + 1, s.coins.end());
    BOOST_CHECK(Ask(s).roles.empty());
    BOOST_CHECK(!Ask(s).standard);
    s.m.vin[0].scriptSig = CScript() << OP_0;
    s.m.vin[0].scriptSig += leader;
    s.m.vin[1].scriptSig = CScript();
    BOOST_CHECK(Ask(s).roles == Roles({LEADER, MEMBER, NONE}));
    BOOST_CHECK(!Ask(s).standard);
}

// The trap of the base review. Both callers skip a MEMBER before they read its coin, so a role that is not consensus's for
// the coins the caller reads would leave an input unchecked and uncounted.
BOOST_AUTO_TEST_CASE(a_role_is_of_the_coins_the_caller_reads)
{
    const Key &a = MakeKey(FALCON, 1), &b = MakeKey(FALCON, 2), &slh = MakeKey(SLH, 1);
    // The same key hash under the other scheme: another script, another address.
    CScript otherScheme = a.spk;
    otherScheme[33] = OP_1;
    CScript channel = CScript() << OP_IF << OP_2 << OP_CHECKPQSIG << OP_ELSE << OP_2 << OP_CHECKPQSIG << OP_ENDIF;

    struct Other { CScript script; unsigned int sigOps; };
    const std::vector<Other> others = {
        {b.spk, 20},                                                  // a post-quantum coin of another address
        {otherScheme, 20},
        {slh.spk, 20},
        {P2SH(a.spk), 0},                                             // the group's own script, wrapped
        {GetScriptForDestination(CTxDestination(CKeyID(uint160(valtype(20, 0x11))))), 0},
        {CScript() << OP_TRUE, 0},                                    // non-standard as a coin
        {channel, 40},                                                // not a known template
    };

    // 1. An empty scriptSig beside a real group, on a coin that is not the group's.
    for (const Other& o : others) {
        for (const size_t at : {0, 1, 2}) {
            std::vector<CScript> scripts(2, a.spk);
            scripts.insert(scripts.begin() + at, o.script);
            Spend s(scripts);
            s.Share(a);
            Roles want = {LEADER, MEMBER};
            want.insert(want.begin() + at, NONE);
            const Policy p = Ask(s);
            BOOST_CHECK(p.roles == want);
            BOOST_CHECK(!p.standard);
            BOOST_CHECK_EQUAL(p.sigOps, 20U + o.sigOps);
        }
    }

    // 2. One transaction, one view, the coin of the second input replaced between the calls: each answer is of the coins
    //    then in the view.
    Spend s({a.spk, a.spk});
    s.Share(a);
    const CTransaction tx = s.Tx();
    CCoinsViewDummy base;
    CCoinsViewCache view(&base);
    SetCoins(view, tx, s.coins);
    for (const Other& o : others) {
        Policy p = Ask(tx, view);
        BOOST_CHECK(p.roles == Roles({LEADER, MEMBER}));
        BOOST_CHECK(p.standard);
        BOOST_CHECK_EQUAL(p.sigOps, 20U);

        SetCoin(view, tx.vin[1].prevout, CTxOut(1001, o.script));
        p = Ask(tx, view);
        BOOST_CHECK(p.roles.empty());
        BOOST_CHECK(!p.standard);
        BOOST_CHECK_EQUAL(p.sigOps, 20U + o.sigOps);

        SetCoin(view, tx.vin[1].prevout, s.coins[1]);
    }
    // The other way round: the leader's coin changes, the "member" is a lone empty input.
    SetCoin(view, tx.vin[0].prevout, CTxOut(1000, b.spk));
    BOOST_CHECK(PQSharedPolicyRoles(tx, view).empty());
    BOOST_CHECK(!AreInputsStandard(tx, view, BRANCH));
    BOOST_CHECK_EQUAL(GetPQSigOpCount(tx, view), 40U);

    // 3. Two views with the same outpoints and other coins, asked in turn.
    CCoinsViewCache group(&base), noGroup(&base);
    SetCoins(group, tx, s.coins);
    SetCoins(noGroup, tx, {s.coins[0], CTxOut(1001, b.spk)});
    for (int i = 0; i < 3; i++) {
        BOOST_CHECK(AreInputsStandard(tx, group, BRANCH));
        BOOST_CHECK(!AreInputsStandard(tx, noGroup, BRANCH));
        BOOST_CHECK_EQUAL(GetPQSigOpCount(tx, group), 20U);
        BOOST_CHECK_EQUAL(GetPQSigOpCount(tx, noGroup), 40U);
    }

    // 4. A view on top of another (the mempool's on the tip's): the upper coin counts.
    CCoinsViewCache upper(&group);
    BOOST_CHECK(AreInputsStandard(tx, upper, BRANCH));
    SetCoin(upper, tx.vin[1].prevout, CTxOut(1001, b.spk));
    BOOST_CHECK(!AreInputsStandard(tx, upper, BRANCH));
    BOOST_CHECK_EQUAL(GetPQSigOpCount(tx, upper), 40U);
    BOOST_CHECK(AreInputsStandard(tx, group, BRANCH));

    // 5. A coin that is spent, unknown or at an index its transaction does not have: no role for any input.
    CCoinsViewCache spentView(&base);
    SetCoins(spentView, tx, s.coins);
    BOOST_CHECK(spentView.ModifyCoins(tx.vin[1].prevout.hash)->Spend(tx.vin[1].prevout.n));
    BOOST_CHECK(PQSharedPolicyRoles(tx, spentView).empty());
    for (const uint32_t n : {uint32_t(2), uint32_t(5000000), uint32_t(0xfffffffe)}) {   // the first is one past the last output
        for (const size_t i : {0, 1}) {
            CMutableTransaction far = s.m;
            far.vin[i].prevout.n = n;
            BOOST_CHECK(PQSharedPolicyRoles(CTransaction(far), group).empty());
        }
    }
    CCoinsViewCache emptyView(&base);
    BOOST_CHECK(PQSharedPolicyRoles(tx, emptyView).empty());
}

// The usual transaction, without an empty scriptSig, costs no lookup; one with a group reads each coin once.
BOOST_AUTO_TEST_CASE(lookups)
{
    const Key& k = MakeKey(FALCON, 1);
    Spend s({k.spk, k.spk, k.spk});
    s.Share(k);
    for (size_t i = 0; i < 3; i++) s.m.vin[i].prevout = COutPoint(uint256S(i == 2 ? "78" : "77"), i);
    const CScript full = s.m.vin[0].scriptSig;
    CTransaction group = s.Tx();
    for (CTxIn& in : s.m.vin) in.scriptSig = full;
    const CTransaction oneByOne = s.Tx();

    CountingView base;
    for (size_t i = 0; i < 3; i++) {
        CCoins& coins = base.coins[group.vin[i].prevout.hash];
        coins.vout.resize(3);
        coins.vout[i] = s.coins[i];
        coins.nHeight = 1;
    }
    {
        CCoinsViewCache view(&base);
        BOOST_CHECK(PQSharedPolicyRoles(oneByOne, view).empty());
        BOOST_CHECK_EQUAL(base.reads, 0);
    }
    {
        CCoinsViewCache view(&base);
        BOOST_CHECK(PQSharedPolicyRoles(group, view) == Roles({LEADER, MEMBER, MEMBER}));
        BOOST_CHECK_EQUAL(base.reads, 2);   // two transactions hold the three coins
        BOOST_CHECK(AreInputsStandard(group, view, BRANCH));
        BOOST_CHECK_EQUAL(GetPQSigOpCount(group, view), 20U);
        BOOST_CHECK_EQUAL(base.reads, 2);   // as the mempool: all inputs are in the cache
    }
}

// First use (H_U). Below it every transaction with a group is refused with one string, whatever else it holds; from it
// none is. A transaction without a group is never refused here, so its relay answer is the one of the base.
BOOST_AUTO_TEST_CASE(first_use)
{
    SelectParams(CBaseChainParams::REGTEST);
    for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING}) UpdateNetworkUpgradeParameters(idx, 1);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 50);
    UpdateRegtestPQFeatures(NEVER, 60, 0);
    const Consensus::Params& p = Params().GetConsensus();
    BOOST_CHECK(IsPQFeatureActive(p, PQFeature::SHARED, 50) && !IsPQFeatureActive(p, PQFeature::SHARED, 49));
    BOOST_CHECK(IsPQFeatureUsable(p, PQFeature::SHARED, 60) && !IsPQFeatureUsable(p, PQFeature::SHARED, 59));

    const Key &a = MakeKey(FALCON, 1), &b = MakeKey(FALCON, 2);
    Spend shared({a.spk, b.spk, a.spk});
    shared.Share(a);
    shared.Sign(b, 1);
    Spend extraPush = shared;
    extraPush.m.vin[0].scriptSig = CScript() << OP_0;
    extraPush.m.vin[0].scriptSig += shared.m.vin[0].scriptSig;
    Spend oneByOne = shared;
    oneByOne.m.vin[2].scriptSig = shared.m.vin[0].scriptSig;
    Spend malformed = shared;
    std::swap(malformed.m.vin[0].scriptSig, malformed.m.vin[2].scriptSig);

    const auto refusal = [&](const Spend& s, int h) {
        CCoinsViewDummy base;
        CCoinsViewCache view(&base);
        SetCoins(view, s.Tx(), s.coins);
        const std::string fromView = PQFeatureRelayRefusal(s.Tx(), view, p, h).value_or("");
        BOOST_CHECK_EQUAL(PQFeatureRelayRefusal(s.Tx(), s.coins, p, h).value_or(""), fromView);
        return fromView;
    };
    for (const int h : {1, 49, 50, 59}) {
        BOOST_CHECK_EQUAL(refusal(shared, h), "pq-shared-signature-not-yet");
        BOOST_CHECK_EQUAL(refusal(extraPush, h), "pq-shared-signature-not-yet");   // not bad-txns-nonstandard-inputs: asked first
        BOOST_CHECK_EQUAL(refusal(oneByOne, h), "");
        BOOST_CHECK_EQUAL(refusal(malformed, h), "");
    }
    for (const int h : {60, 61, 1000}) {
        for (const Spend* s : {&shared, &extraPush, &oneByOne, &malformed}) BOOST_CHECK_EQUAL(refusal(*s, h), "");
    }
    // What the mempool asks next, where standardness is required.
    BOOST_CHECK(Ask(shared).standard && !Ask(extraPush).standard && Ask(oneByOne).standard && !Ask(malformed).standard);

    // Without a first-use height the consensus height is the first use.
    UpdateRegtestPQFeatures(NEVER, 0, 0);
    BOOST_CHECK_EQUAL(refusal(shared, 49), "pq-shared-signature-not-yet");
    BOOST_CHECK_EQUAL(refusal(shared, 50), "");

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, NEVER);
    BOOST_CHECK_EQUAL(refusal(shared, 1000), "pq-shared-signature-not-yet");
    for (auto idx : {Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_OVERWINTER}) UpdateNetworkUpgradeParameters(idx, NEVER);
    SelectParams(CBaseChainParams::MAIN);
}

// No limit moved (policy.h).
BOOST_AUTO_TEST_CASE(limits)
{
    BOOST_CHECK_EQUAL(MAX_STANDARD_PQ_SCRIPTSIG, 9000U);
    BOOST_CHECK_EQUAL(MAX_STANDARD_TX_SIGOPS, 4000U);
    BOOST_CHECK_EQUAL(pq::SIGOP_COST, 20U);
}

BOOST_AUTO_TEST_SUITE_END()
