// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Each place where consensus, relay and block templates call into shared signatures, Falcon multisig and Bonsai,
// with all three switched on (test/pq_hooks_forced.cpp). Built as test_pq_hooks.

#include "chainparams.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "main.h"
#include "miner.h"
#include "policy/policy.h"
#include "policy/pqfeatures.h"
#include "policy/pqmultisigpolicy.h"
#include "policy/pqsharedpolicy.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "streams.h"
#include "test/pq_hooks_forced.h"
#include "test/test_bitcoin.h"
#include "txmempool.h"
#include "vault/node.h"
#include "vault/template.h"
#include "yugen/state.h"

#include <boost/test/unit_test.hpp>

#include <memory>
#include <set>

typedef std::vector<unsigned char> valtype;

namespace {

const int NEVER = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
const uint32_t BRANCH = 0x50515231;
const uint8_t FALCON = pq::SCHEME_FN_DSA_512, BONSAI = pq::SCHEME_BONSAI;
const unsigned int PQ = SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON;

CScript PQPKH(uint8_t scheme, const uint256& keyHash = uint256S("42"))
{
    return CScript() << valtype(keyHash.begin(), keyHash.end()) << (int64_t)scheme << OP_CHECKPQSIG;
}

void PushSeq(CScript& s, const valtype& data)
{
    int n = 0;
    for (size_t i = 0; i < data.size(); i += pq::MAX_CHUNK, n++)
        s << valtype(data.begin() + i, data.begin() + std::min(data.size(), i + pq::MAX_CHUNK));
    s << (int64_t)n;
}

CScript ScriptSig(const valtype& sig, const valtype& pk)
{
    CScript s;
    PushSeq(s, sig);
    PushSeq(s, pk);
    return s;
}

CMutableTransaction Tx(size_t inputs, uint32_t lockTime)
{
    CMutableTransaction m;
    m.fOverwintered = true;
    m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    m.nVersion = SAPLING_TX_VERSION;
    m.nLockTime = lockTime;
    for (size_t i = 0; i < inputs; i++) m.vin.push_back(CTxIn(COutPoint(uint256S("77"), i)));
    m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    return m;
}

ScriptError Verify(const CScript& scriptSig, const CScript& spk, unsigned int flags, const BaseSignatureChecker& checker)
{
    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    const bool ok = VerifyScript(scriptSig, spk, flags, checker, BRANCH, &err);
    BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
    return err;
}

ScriptError Eval(const CScript& script, unsigned int flags, std::vector<valtype> stack = {})
{
    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    BOOST_CHECK_EQUAL(EvalScript(stack, script, flags, BaseSignatureChecker(), BRANCH, &err), err == SCRIPT_ERR_OK);
    return err;
}

/** A coin view that counts the coins asked of it. */
class CountingView : public CCoinsViewDummy
{
public:
    mutable int reads = 0;
    bool GetCoins(const uint256&, CCoins& coins) const
    {
        reads++;
        coins.vout.assign(1, CTxOut(7, CScript() << OP_TRUE));
        return true;
    }
};

/** Regtest parameters: PQREADY 10, step 1 at 12, step 2 at 14, Bonsai 16, first use 18. */
Consensus::Params Schedule()
{
    Consensus::Params p = Params(CBaseChainParams::REGTEST).GetConsensus();
    p.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 10;
    p.pqFalconHeight = 0;
    p.nPQCoinbaseHeight = 12;
    p.nPQCoinbaseOnlyHeight = 14;
    p.pqBonsaiHeight = 16;
    p.nPQFeaturesUseHeight = 18;
    return p;
}

struct RegtestSetup : public TestingSetup {
    RegtestSetup() : TestingSetup(CBaseChainParams::REGTEST) {}
};

CScript P2SH(const CScript& redeem) { return GetScriptForDestination(CTxDestination(CScriptID(redeem))); }
valtype Bytes(const CScript& s) { return valtype(s.begin(), s.end()); }

/** The features of `built` alone are built, for one scope. */
struct OnlyBuilt {
    explicit OnlyBuilt(std::set<PQFeature> built)
    {
        forced::sharedBuilt = built.count(PQFeature::SHARED);
        forced::multisigBuilt = built.count(PQFeature::MULTISIG);
        forced::bonsaiBuilt = built.count(PQFeature::BONSAI);
    }
    ~OnlyBuilt() { forced::sharedBuilt = forced::multisigBuilt = forced::bonsaiBuilt = true; }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_hooks_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(every_feature_is_built)
{
    for (const PQFeature f : {PQFeature::SHARED, PQFeature::MULTISIG, PQFeature::BONSAI}) BOOST_CHECK(IsPQFeatureBuilt(f));
}

BOOST_AUTO_TEST_CASE(shared_roles)
{
    // Both constructors keep the groups; the checker answers from them.
    const CTransaction tx(Tx(3, forced::GROUP_LOCKTIME));
    const std::vector<CTxOut> spent(3, CTxOut(5000, PQPKH(FALCON)));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << spent;
    const PrecomputedTransactionData fromCoins(tx, spent), none(tx, {}), noBytes(tx, nullptr, 0);
    const PrecomputedTransactionData fromBytes(tx, reinterpret_cast<const unsigned char*>(ss.data()), ss.size());
    for (const auto* d : {&fromCoins, &fromBytes}) {
        BOOST_REQUIRE(d->pqShared);
        BOOST_CHECK(d->pqShared->hashSpentCoins == SerializeHash(spent));
        const PQShareRole want[] = {PQShareRole::LEADER, PQShareRole::MEMBER, PQShareRole::MEMBER};
        for (unsigned int i = 0; i < 3; i++) BOOST_CHECK(TransactionSignatureChecker(&tx, *d, i, 5000).PQShare() == want[i]);
        BOOST_CHECK(TransactionSignatureChecker(&tx, *d, 3, 5000).PQShare() == PQShareRole::NONE);
        BOOST_CHECK(TransactionSignatureChecker(&tx, *d, NOT_AN_INPUT, 5000).PQShare() == PQShareRole::NONE);
    }
    for (const auto* d : {&none, &noBytes}) {
        BOOST_CHECK(!d->pqShared);
        BOOST_CHECK(TransactionSignatureChecker(&tx, *d, 0, 5000).PQShare() == PQShareRole::NONE);
    }
    BOOST_CHECK(BaseSignatureChecker().PQShare() == PQShareRole::NONE);
}

BOOST_AUTO_TEST_CASE(shared_precheck_is_the_first_step_of_verifyscript)
{
    const CTransaction tx(Tx(2, forced::GROUP_LOCKTIME));
    const CScript spk = PQPKH(FALCON);
    const PrecomputedTransactionData txdata(tx, std::vector<CTxOut>(2, CTxOut(5000, spk)));
    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | PQ;
    forced::prechecks = 0;
    // ACCEPT: a member, whose script would fail on an empty stack.
    BOOST_CHECK_EQUAL(Verify(CScript(), spk, flags, TransactionSignatureChecker(&tx, txdata, 1, 5000)), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(forced::prechecks, 1);
    BOOST_CHECK(forced::precheckRole == PQShareRole::MEMBER);
    BOOST_CHECK_EQUAL(forced::precheckFlags, flags);
    // REFUSE, with the error it set.
    BOOST_CHECK_EQUAL(Verify(CScript(), spk, flags, BaseSignatureChecker()), SCRIPT_ERR_PQ_SHARED);
    BOOST_CHECK(forced::precheckRole == PQShareRole::NONE);
    // CONTINUE: the scripts run.
    BOOST_CHECK_EQUAL(Verify(CScript() << OP_1, spk, flags, BaseSignatureChecker()), SCRIPT_ERR_INVALID_STACK_OPERATION);
    BOOST_CHECK_EQUAL(Verify(CScript(), CScript() << OP_1, 0, BaseSignatureChecker()), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(shared_leader_signs_the_group_message)
{
    valtype pk, sk;
    BOOST_REQUIRE(pq::KeyGen(FALCON, valtype(48, 7), pk, sk));
    const CScript spk = PQPKH(FALCON, pq::KeyHash(FALCON, pk));
    const std::vector<CTxOut> spent(2, CTxOut(5000, spk));
    const CTransaction tx(Tx(2, forced::GROUP_LOCKTIME));
    const PrecomputedTransactionData group(tx, spent), single(tx, {});
    const TransactionSignatureChecker leader(&tx, group, 0, 5000), member(&tx, group, 1, 5000), alone(&tx, single, 0, 5000);
    const auto sign = [&](const uint256& digest, unsigned char hashType) {
        valtype sig;
        BOOST_REQUIRE(pq::Sign(FALCON, sk, digest, sig));
        sig.push_back(hashType);
        return ScriptSig(sig, pk);
    };
    const uint256 shared = PQSharedDigest(tx, group, spk, BRANCH), ordinary = SignatureHash(spk, tx, 0, SIGHASH_ALL, 5000, BRANCH, single);
    for (const unsigned int flags : {PQ, PQ | SCRIPT_VERIFY_STRICTENC}) {
        BOOST_CHECK_EQUAL(Verify(sign(shared, SIGHASH_PQ_SHARED), spk, flags, leader), SCRIPT_ERR_OK);
        // The marker is one whole byte, and it does not make an ordinary signature a shared one.
        for (const unsigned char t : {0x01, 0x10, 0x31, 0x91}) BOOST_CHECK_EQUAL(Verify(sign(shared, t), spk, flags, leader), SCRIPT_ERR_EVAL_FALSE);
        BOOST_CHECK_EQUAL(Verify(sign(ordinary, SIGHASH_ALL), spk, flags, leader), SCRIPT_ERR_EVAL_FALSE);
        BOOST_CHECK_EQUAL(Verify(sign(ordinary, SIGHASH_PQ_SHARED), spk, flags, leader), SCRIPT_ERR_EVAL_FALSE);
        // Without the role nothing changes.
        BOOST_CHECK_EQUAL(Verify(sign(ordinary, SIGHASH_ALL), spk, flags, alone), SCRIPT_ERR_OK);
        const ScriptError undefinedType = (flags & SCRIPT_VERIFY_STRICTENC) ? SCRIPT_ERR_SIG_HASHTYPE : SCRIPT_ERR_EVAL_FALSE;
        for (const auto* c : {&alone, &member}) BOOST_CHECK_EQUAL(Verify(sign(shared, SIGHASH_PQ_SHARED), spk, flags, *c), undefinedType);
    }
    // The branch ID is the evaluation's.
    ScriptError err;
    BOOST_CHECK(!VerifyScript(sign(shared, SIGHASH_PQ_SHARED), spk, PQ, leader, BRANCH + 1, &err));
}

BOOST_AUTO_TEST_CASE(multisig_opcode)
{
    const CScript script = CScript() << OP_5 << OP_CHECKPQMULTISIG;
    forced::multisigCalls = 0;
    forced::multisigError = SCRIPT_ERR_OK;
    BOOST_CHECK_EQUAL(Eval(script, SCRIPT_VERIFY_PQ_FALCON | SCRIPT_VERIFY_VAULT), SCRIPT_ERR_BAD_OPCODE);
    BOOST_CHECK_EQUAL(forced::multisigCalls, 0);
    BOOST_CHECK_EQUAL(Eval(script, PQ), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(forced::multisigCalls, 1);
    BOOST_CHECK_EQUAL(forced::multisigStack, 1U);
    BOOST_CHECK(forced::multisigScript == script);
    BOOST_CHECK_EQUAL(forced::multisigFlags, PQ);
    BOOST_CHECK_EQUAL(forced::multisigBranch, BRANCH);
    forced::multisigError = SCRIPT_ERR_PQ_MULTISIG_KEY;
    BOOST_CHECK_EQUAL(Eval(script, PQ), SCRIPT_ERR_PQ_MULTISIG_KEY);
    forced::multisigError = SCRIPT_ERR_OK;
    // One post-quantum check per script, over both opcodes.
    forced::multisigCalls = 0;
    BOOST_CHECK_EQUAL(Eval(CScript() << OP_CHECKPQMULTISIG << OP_CHECKPQMULTISIG, PQ), SCRIPT_ERR_PQ_COUNT);
    BOOST_CHECK_EQUAL(Eval(CScript() << OP_CHECKPQMULTISIG << OP_CHECKPQSIG, PQ), SCRIPT_ERR_PQ_COUNT);
    BOOST_CHECK_EQUAL(forced::multisigCalls, 2);
    const valtype pk(897, 1), sig(667, 1);
    const CScript single = ScriptSig(sig, pk) << valtype(32, 2) << OP_2 << OP_CHECKPQSIG;
    BOOST_CHECK_EQUAL(Eval(single, PQ), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(Eval(CScript(single) << OP_CHECKPQMULTISIG, PQ), SCRIPT_ERR_PQ_COUNT);
    BOOST_CHECK_EQUAL(forced::multisigCalls, 2);
}

BOOST_AUTO_TEST_CASE(bonsai_scheme)
{
    const valtype pk(40, 3), sig(7813, SIGHASH_ALL);
    const CScript spk = PQPKH(BONSAI, pq::KeyHash(BONSAI, pk));
    const CTransaction tx(Tx(1, 0));
    const PrecomputedTransactionData txdata(tx, {});
    const TransactionSignatureChecker checker(&tx, txdata, 0, 5000);
    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | PQ;
    forced::bonsaiCalls = 0;
    forced::bonsaiOk = true;
    BOOST_CHECK_EQUAL(Verify(ScriptSig(sig, pk), spk, flags, checker), SCRIPT_ERR_PQ_SCHEME);
    BOOST_CHECK_EQUAL(forced::bonsaiCalls, 0);
    BOOST_CHECK_EQUAL(Verify(ScriptSig(sig, pk), spk, flags | SCRIPT_VERIFY_PQ_BONSAI, checker), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(forced::bonsaiCalls, 1);
    forced::bonsaiOk = false;
    BOOST_CHECK_EQUAL(Verify(ScriptSig(sig, pk), spk, flags | SCRIPT_VERIFY_PQ_BONSAI, checker), SCRIPT_ERR_EVAL_FALSE);
    BOOST_CHECK_EQUAL(forced::bonsaiCalls, 2);
    // 16 signature chunks (15 of 520 bytes, one of 13) and one key chunk, sizes before the verifier.
    const auto sized = [&](size_t sigBytes, size_t pkBytes) {
        CScript in;
        PushSeq(in, valtype(sigBytes, 0x21));
        PushSeq(in, valtype(pkBytes, 0x21));
        return Verify(in, spk, flags | SCRIPT_VERIFY_PQ_BONSAI, checker);
    };
    for (const size_t n : {7812, 7814, 8320}) BOOST_CHECK_EQUAL(sized(n, 40), SCRIPT_ERR_PQ_SIZE);
    BOOST_CHECK_EQUAL(sized(8321, 40), SCRIPT_ERR_PQ_CHUNK);
    for (const size_t n : {39, 41}) BOOST_CHECK_EQUAL(sized(7813, n), SCRIPT_ERR_PQ_SIZE);
    // The registry tests the sizes itself.
    forced::bonsaiOk = true;
    BOOST_CHECK(pq::Verify(BONSAI, valtype(40), valtype(7812), uint256()));
    for (const size_t n : {39, 41}) BOOST_CHECK(!pq::Verify(BONSAI, valtype(n), valtype(7812), uint256()));
    for (const size_t n : {7811, 7813}) BOOST_CHECK(!pq::Verify(BONSAI, valtype(40), valtype(n), uint256()));
    BOOST_CHECK_EQUAL(forced::bonsaiCalls, 3);
    // Without the code the scheme is refused, not answered with false.
    OnlyBuilt none({});
    BOOST_CHECK_EQUAL(Verify(ScriptSig(sig, pk), spk, flags | SCRIPT_VERIFY_PQ_BONSAI, checker), SCRIPT_ERR_PQ_SCHEME);
}

BOOST_AUTO_TEST_CASE(bonsai_coinbase_list)
{
    const Consensus::Params p = Schedule();
    const CScript bonsai = PQPKH(BONSAI), falcon = PQPKH(FALCON);
    const uint8_t noScheme[] = {4, 5, 16};
    for (int h = 9; h <= 20; h++) {
        BOOST_CHECK_EQUAL(IsPQCoinbaseScript(p, h, bonsai), h >= 16);
        BOOST_CHECK(IsPQCoinbaseScript(p, h, falcon));
        for (const uint8_t s : noScheme) BOOST_CHECK(!IsPQCoinbaseScript(p, h, PQPKH(s)));
        // Below its height an ordinary output, so never "inactive".
        BOOST_CHECK(!IsPQCoinbaseSchemeInactive(p, h, bonsai));
        BOOST_CHECK_EQUAL(IsPQCoinbaseSchemeInactive(p, h, falcon), h < 10);
        BOOST_CHECK_EQUAL(IsPQCoinbaseSchemeUnusable(p, h, bonsai), h < 18);
        BOOST_CHECK(!IsPQCoinbaseSchemeUnusable(p, h, CScript(bonsai) << OP_NOP));
        BOOST_CHECK_EQUAL(IsPQCoinbaseSchemeUnusable(p, h, falcon), h < 10);
        BOOST_CHECK(!IsPQCoinbaseSchemeUnusable(p, h, CScript() << OP_TRUE));
    }
    Consensus::Params q = p;
    q.nPQCoinbaseOnlyHeight = NEVER;
    for (int h = 9; h <= 20; h++) {
        BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(q, h, bonsai), h >= 16);
        BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(q, h, falcon), h >= 12);
    }
    q.pqBonsaiHeight = NEVER;
    for (int h = 9; h <= 20; h++) BOOST_CHECK(IsPQCoinbaseSchemeUnusable(q, h, bonsai));
}

BOOST_AUTO_TEST_CASE(bonsai_coinbase_in_a_block)
{
    // ContextualCheckTransaction asks with the block's height: consensus reads the Bonsai height, not the first use.
    SelectParams(CBaseChainParams::REGTEST);
    const std::vector<Consensus::UpgradeIndex> upgrades = {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_YCASH,
        Consensus::UPGRADE_BLOSSOM, Consensus::UPGRADE_HEARTWOOD, Consensus::UPGRADE_CANOPY};
    for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, 1);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 10);
    UpdateRegtestPQCoinbaseHeights(12, 14);
    UpdateRegtestPQFeatures(16, 18, 270400);
    for (int h = 11; h <= 20; h++) {
        CMutableTransaction cb = Tx(1, 0);
        cb.vin[0] = CTxIn(COutPoint(), CScript() << h << OP_0);
        cb.vout[0] = CTxOut(5 * COIN, PQPKH(BONSAI));
        CValidationState state;
        const bool ok = ContextualCheckTransaction(CTransaction(cb), state, Params(), h, true);
        BOOST_CHECK_MESSAGE(ok == (h < 14 || h >= 16), h << " " << state.GetRejectReason());
        if (!ok) BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-cb-pq-only-output-not-pq");
    }
    UpdateRegtestPQFeatures(NEVER, 0, 0);
    UpdateRegtestPQCoinbaseHeights(NEVER, NEVER);
    for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, NEVER);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, NEVER);
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(bonsai_payees_wait_for_first_use)
{
    // Templates and relay: a node of an older version refuses a block that pays a Bonsai script from step 2.
    const Consensus::Params p = Schedule();
    const CScript bonsai = PQPKH(BONSAI);
    boost::shared_ptr<CReserveScript> own(new CReserveScript());
    own->reserveScript = bonsai;
    CMutableTransaction m;
    m.fOverwintered = true;
    m.nVersionGroupId = YUGEN_VERSION_GROUP_ID;
    m.nVersion = SAPLING_TX_VERSION;
    m.yugen.transfer = {yugen::BUNDLE_VERSION, 0x01, 0x02};
    m.yugen.transfer.insert(m.yugen.transfer.end(), 128, 0xaa);
    for (const int b : {1, 0, (int)bonsai.size()}) m.yugen.transfer.push_back(b);   // one payee
    m.yugen.transfer.insert(m.yugen.transfer.end(), bonsai.begin(), bonsai.end());
    const CTransaction bundle(m);
    BOOST_REQUIRE(bundle.IsYugenBundle());
    for (int h = 9; h <= 20; h++) {
        const std::string miner = PQCoinbaseMinerAddressRefusal(own, h, p), payee = yugen::PayeePolicyRefusal(bundle, h, p),
                          run = yugen::RecordRunCoinbaseRefusal({{COIN, bonsai}}, h, p);
        const auto has = [](const std::string& s, const char* part) { return s.find(part) != std::string::npos; };
        BOOST_CHECK_MESSAGE(h >= 14 && h < 16 ? has(miner, "pays post-quantum addresses only") : h < 18 ? has(miner, "is not active at height") : miner.empty(), miner);
        BOOST_CHECK_EQUAL(payee, h < 12 ? "" : h < 14 ? "yugen-bundle-payee-scheme-inactive" : h < 16 ? "yugen-bundle-payee-not-pq" : h < 18 ? "yugen-bundle-payee-scheme-inactive" : "");
        BOOST_CHECK_EQUAL(run, h < 12 ? "" : h < 14 ? "pq-coinbase-record-run-scheme-inactive" : h < 16 ? "pq-coinbase-record-run-not-pq" : h < 18 ? "pq-coinbase-record-run-scheme-inactive" : "");
    }
    // A network without a Bonsai height, and without step 2.
    Consensus::Params q = p;
    q.pqBonsaiHeight = q.nPQCoinbaseOnlyHeight = NEVER;
    BOOST_CHECK(PQCoinbaseMinerAddressRefusal(own, 20, q).find("is not active at height") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(relay_refusal)
{
    const Consensus::Params p = Schedule();
    const CTransaction plain(Tx(3, 0)), group(Tx(3, forced::GROUP_LOCKTIME));
    const CTxOut falcon(7, PQPKH(FALCON)), bonsai(7, PQPKH(BONSAI)), multisig(7, CScript() << OP_CHECKPQMULTISIG);
    const auto ask = [&](const CTransaction& tx, const CTxOut& a, const CTxOut& b, int h) { return PQFeatureRelayRefusal(tx, {falcon, a, b}, p, h).value_or(""); };
    for (const int h : {9, 10, 16, 17, 18, 19}) {
        const bool wait = h < 18;
        BOOST_CHECK_EQUAL(ask(plain, falcon, falcon, h), "");
        BOOST_CHECK_EQUAL(ask(plain, falcon, bonsai, h), wait ? "pq-bonsai-not-yet" : "");
        BOOST_CHECK_EQUAL(ask(plain, bonsai, multisig, h), wait ? "pq-multisig-not-yet" : "");
        BOOST_CHECK_EQUAL(ask(group, bonsai, multisig, h), wait ? "pq-shared-signature-not-yet" : "");
    }

    // With the coins of a view: a missing coin is an empty output; no coin is read once every feature is usable.
    CountingView base;
    CCoinsViewCache view(&base);
    CMutableTransaction two = Tx(2, forced::GROUP_LOCKTIME);
    BOOST_CHECK(!PQFeatureRelayRefusal(CTransaction(two), view, p, 18));
    BOOST_CHECK_EQUAL(base.reads, 0);
    forced::relaySpent.clear();
    BOOST_CHECK(PQFeatureRelayRefusal(CTransaction(two), view, p, 17) == std::optional<std::string>("pq-shared-signature-not-yet"));
    BOOST_CHECK(base.reads > 0);
    BOOST_CHECK(forced::relaySpent == (std::vector<CTxOut>{CTxOut(7, CScript() << OP_TRUE), CTxOut()}));

    // A transaction whose outputs are spent more than once is read once: a read copies all its outputs.
    CountingView direct;
    CMutableTransaction many = Tx(3, forced::GROUP_LOCKTIME);
    for (size_t i = 0; i < 3; i++) many.vin[i].prevout = COutPoint(uint256S("aa"), i % 2);
    forced::relaySpent.clear();
    BOOST_CHECK(PQFeatureRelayRefusal(CTransaction(many), direct, p, 17));
    BOOST_CHECK_EQUAL(direct.reads, 1);
    BOOST_CHECK(forced::relaySpent == (std::vector<CTxOut>{CTxOut(7, CScript() << OP_TRUE), CTxOut(), CTxOut(7, CScript() << OP_TRUE)}));

    // Each feature alone makes the coins be read.
    struct Coin : public CCoinsViewDummy {
        CScript spk;
        bool found = true;
        bool GetCoins(const uint256&, CCoins& coins) const { coins.vout.assign(1, CTxOut(7, spk)); return found; }
    } coin;
    const auto alone = [&](PQFeature f, const CScript& spk, uint32_t lockTime) {
        OnlyBuilt one({f});
        coin.spk = spk;
        return PQFeatureRelayRefusal(CTransaction(Tx(1, lockTime)), coin, p, 17).value_or("");
    };
    BOOST_CHECK_EQUAL(alone(PQFeature::SHARED, falcon.scriptPubKey, forced::GROUP_LOCKTIME), "pq-shared-signature-not-yet");
    BOOST_CHECK_EQUAL(alone(PQFeature::MULTISIG, multisig.scriptPubKey, 0), "pq-multisig-not-yet");
    BOOST_CHECK_EQUAL(alone(PQFeature::BONSAI, bonsai.scriptPubKey, 0), "pq-bonsai-not-yet");
    {
        // A real group in a node that has the other two features only.
        OnlyBuilt others({PQFeature::MULTISIG, PQFeature::BONSAI});
        BOOST_CHECK(!HasPQSharedGroup(group, {falcon, falcon, falcon}));
        BOOST_CHECK_EQUAL(ask(group, falcon, falcon, 17), "");
    }
    coin.found = false;   // what a failed read leaves behind is not a coin
    BOOST_CHECK_EQUAL(alone(PQFeature::BONSAI, bonsai.scriptPubKey, 0), "");
}

BOOST_AUTO_TEST_CASE(first_use_reads_every_script_of_an_input)
{
    const valtype h(32, 5);
    const CScript slh = PQPKH(1), falcon = PQPKH(2);
    const auto raw = [](std::initializer_list<unsigned char> b) { const valtype v(b); return CScript(v.begin(), v.end()); };
    const auto ask = [](bool bonsai, const CScript& scriptSig, const CScript& spk) {
        // The second input: an ordinary P2SH spend in front of it changes nothing.
        CMutableTransaction m = Tx(2, 0);
        const CScript benign = CScript() << OP_NOP << OP_1;
        m.vin[0].scriptSig = CScript() << Bytes(benign);
        m.vin[1].scriptSig = scriptSig;
        const std::vector<CTxOut> spent = {CTxOut(7, P2SH(benign)), CTxOut(7, spk)};
        return bonsai ? HasPQBonsaiInput(CTransaction(m), spent) : HasPQMultisigInput(CTransaction(m), spent);
    };
    const auto check = [&](const CScript& s, bool bonsai, bool multisig) {
        for (const bool f : {true, false}) {
            const bool want = f ? bonsai : multisig;
            BOOST_CHECK_MESSAGE(ask(f, CScript(), s) == want, "spent script " << HexStr(s));
            BOOST_CHECK_MESSAGE(ask(f, s, CScript() << OP_1) == want, "scriptSig " << HexStr(s));
            BOOST_CHECK_MESSAGE(ask(f, CScript() << OP_1 << Bytes(s), P2SH(s)) == want, "redeem script " << HexStr(s));
            BOOST_CHECK_MESSAGE(!ask(f, CScript() << Bytes(s), CScript() << OP_1), "a push of a coin that is not P2SH " << HexStr(s));
        }
    };
    // Bonsai: the scheme number is not OP_1 or OP_2 directly before 0xc2.
    check(PQPKH(BONSAI), true, false);
    check(PQPKH(4), true, false);
    check(CScript() << OP_CHECKPQSIG, true, false);
    check(CScript() << h << valtype(1, 1) << OP_CHECKPQSIG, true, false);
    check(CScript() << h << OP_1 << OP_1ADD << OP_1ADD << OP_CHECKPQSIG, true, false);
    check(CScript() << h << OP_2 << OP_NOP << OP_CHECKPQSIG, true, false);
    check(CScript() << OP_0 << OP_IF << h << OP_3 << OP_CHECKPQSIG << OP_ENDIF << OP_1, true, false);
    check(CScript(slh) << OP_DROP << h << OP_3 << OP_CHECKPQSIG, true, false);
    check(CScript() << OP_CHECKPQMULTISIG, false, true);
    check(CScript(falcon) << OP_IF << OP_CHECKPQMULTISIG << OP_ENDIF, false, true);
    check(CScript(PQPKH(BONSAI)) << OP_CHECKPQMULTISIG, true, true);
    // No parse: the bytes from the failing push on.
    check(raw({OP_1, OP_PUSHDATA1, 5, OP_CHECKPQSIG}), true, true);
    check(raw({OP_1, 3, OP_CHECKPQMULTISIG}), true, true);
    check(raw({OP_1, OP_PUSHDATA1, 5, 7}), false, false);
    // Ordinary scripts, among them bytes 0xc2 and 0xc3 in data, a vault, an intent, a bond and a channel.
    for (const CScript& s : {slh, falcon, CScript() << valtype(32, OP_CHECKPQSIG), CScript() << valtype(32, OP_CHECKPQMULTISIG), CScript()}) check(s, false, false);
    CPubKey key(ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
    for (const uint8_t scheme : {1, 2}) {
        CPQKeyID owner;
        owner.scheme = scheme;
        owner.hash = uint256S("c2c3");
        vault::VaultParams v;
        v.tag = {'Y', 'E', 'D', 0};
        v.setId = v.cancelSetId = uint256S("c3c2");
        v.delay = 144;
        v.ownerHeight = 3000000;
        v.appHeight = 4000000;
        v.owner = owner;
        vault::IntentParams i;
        i.tag = v.tag;
        i.recipientHash = i.vaultHash = uint256S("c2");
        i.setId = i.cancelSetId = v.setId;
        i.delay = v.delay;
        i.owner = owner;
        const CScript vaultScript = vault::BuildVault(v), intentScript = vault::BuildIntent(i), channel = GetScriptForPQChannel(owner, key, 3000000);
        vault::VaultParams gotVault;
        vault::IntentParams gotIntent;
        BOOST_CHECK(vault::MatchVault(vaultScript, gotVault) != vault::Shape::NONE && vault::MatchIntent(intentScript, gotIntent) != vault::Shape::NONE);
        for (const CScript& s : {vaultScript, intentScript, channel}) {
            opcodetype op;
            int checks = 0;
            for (CScript::const_iterator pc = s.begin(); pc < s.end() && s.GetOp(pc, op);) checks += op == OP_CHECKPQSIG;
            BOOST_CHECK(checks > 0);
            check(s, false, false);
        }
    }
    check(vault::BuildBondRedeem(3000000, key), false, false);
}

BOOST_FIXTURE_TEST_CASE(mempool_recheck_below_the_bonsai_height, RegtestSetup)
{
    LOCK(cs_main);
    const Consensus::Params p = Schedule();
    CMutableTransaction fund = Tx(1, 1);
    fund.vout[0] = CTxOut(5000, PQPKH(BONSAI));
    const CTransaction fundTx(fund);
    pcoinsTip->ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);
    CMutableTransaction spend = Tx(1, 0);
    spend.vin[0].prevout = COutPoint(fundTx.GetHash(), 0);
    spend.vin[0].scriptSig = CScript() << OP_1;
    const uint256 txid = CTransaction(spend).GetHash();
    TestMemPoolEntryHelper entry;
    mempool.addUnchecked(txid, entry.BranchId(BRANCH).FromTx(spend));
    // Only the step below the height looks at it: the Bonsai height, and Falcon's alone.
    Consensus::Params falcon = p;
    falcon.pqBonsaiHeight = NEVER;
    falcon.pqFalconHeight = 16;
    for (const auto& params : {p, falcon}) {
        if (!mempool.exists(txid)) mempool.addUnchecked(txid, entry.BranchId(BRANCH).FromTx(spend));
        for (const int next : {17, 16, 14, 12}) {
            vault::RecheckMempool(mempool, next, params);
            BOOST_CHECK(mempool.exists(txid));
        }
        vault::RecheckMempool(mempool, 15, params);
        BOOST_CHECK(!mempool.exists(txid));
    }
    mempool.clear();
}

#ifdef ENABLE_MINING
BOOST_FIXTURE_TEST_CASE(mempool_and_template_ask_for_first_use, TestChain100Setup)
{
    // The next block is 101.
    const std::vector<Consensus::UpgradeIndex> upgrades = {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_PQREADY};
    for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, 101);
    CMutableTransaction fund = Tx(1, 1);
    fund.vout[0] = CTxOut(COIN, CScript() << OP_NOP);
    const CTransaction fundTx(fund);
    CMutableTransaction spend = Tx(1, forced::GROUP_LOCKTIME);
    spend.vin[0].prevout = COutPoint(fundTx.GetHash(), 0);
    spend.vin[0].scriptSig = CScript() << OP_1;
    spend.vout[0].nValue = COIN - 100000;
    spend.nExpiryHeight = 0;
    const CTransaction tx(spend);
    {
        LOCK(cs_main);
        pcoinsTip->ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);
        BOOST_CHECK(!Params().RequireStandard());
        UpdateRegtestPQFeatures(NEVER, 102, 270400);
        CValidationState state;
        forced::relaySpent.clear();
        BOOST_CHECK(!AcceptToMemoryPool(Params(), mempool, state, tx, false, NULL, false));
        int dos = -1;
        BOOST_CHECK(state.IsInvalid(dos));
        BOOST_CHECK_EQUAL(dos, 0);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "pq-shared-signature-not-yet");
        BOOST_CHECK_EQUAL(state.GetRejectCode(), REJECT_NONSTANDARD);
        BOOST_CHECK(state.CorruptionPossible());
        BOOST_CHECK(forced::relaySpent == fundTx.vout);
        UpdateRegtestPQFeatures(NEVER, 101, 270400);
        CValidationState accepted;
        BOOST_CHECK_MESSAGE(AcceptToMemoryPool(Params(), mempool, accepted, tx, false, NULL, false), accepted.GetRejectReason());
    }
    // As after a reorganisation to below the first-use height: the pool keeps it, the template leaves it out.
    boost::shared_ptr<CReserveScript> miner(new CReserveScript());
    miner->reserveScript = CScript() << OP_TRUE;
    for (const int use : {102, 101}) {
        UpdateRegtestPQFeatures(NEVER, use, 270400);
        BOOST_CHECK(mempool.exists(tx.GetHash()));
        std::unique_ptr<CBlockTemplate> t(BlockAssembler(Params()).CreateNewBlock(miner));
        BOOST_REQUIRE(t);
        BOOST_CHECK_EQUAL(t->block.vtx.size(), use == 101 ? 2U : 1U);
    }
    mempool.clear();
    UpdateRegtestPQFeatures(NEVER, 0, 0);
    for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, NEVER);
}

BOOST_FIXTURE_TEST_CASE(first_use_through_the_mempool_and_a_template, TestChain100Setup)
{
    // Block 101. Each spend passes at the first-use height, so nothing but the gate holds it back one block below.
    const std::vector<Consensus::UpgradeIndex> upgrades = {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_PQREADY};
    mapArgs["-pqfalcon"] = "1";   // multisig is active with Falcon
    SelectParams(CBaseChainParams::REGTEST);
    for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, 101);
    const valtype pk(40, 3), sig(7813, SIGHASH_ALL);
    const CScript bonsai = PQPKH(BONSAI, pq::KeyHash(BONSAI, pk)), multisig = CScript() << OP_DROP << OP_CHECKPQMULTISIG;
    const CScript p2pkh = GetScriptForDestination(CTxDestination(CKeyID(uint160(valtype(20, 9)))));
    struct Spend { CScript spk, scriptSig, front; const char* why; };   // front: the redeem script of a P2SH coin spent first
    std::vector<Spend> spends;
    for (const CScript& front : {CScript(), CScript() << OP_1 << OP_DROP, CScript() << OP_NOP}) {
        spends.push_back({bonsai, ScriptSig(sig, pk), front, "pq-bonsai-not-yet"});
        spends.push_back({P2SH(bonsai), ScriptSig(sig, pk) << Bytes(bonsai), front, "pq-bonsai-not-yet"});
        spends.push_back({multisig, CScript() << OP_1, front, "pq-multisig-not-yet"});
        spends.push_back({P2SH(multisig), CScript() << OP_1 << Bytes(multisig), front, "pq-multisig-not-yet"});
    }
    forced::bonsaiOk = true;
    forced::multisigError = SCRIPT_ERR_OK;
    boost::shared_ptr<CReserveScript> miner(new CReserveScript());
    miner->reserveScript = CScript() << OP_TRUE;
    const auto accept = [](const CMutableTransaction& m) {
        LOCK(cs_main);
        CValidationState state;
        return AcceptToMemoryPool(Params(), mempool, state, CTransaction(m), false, NULL, false) ? std::string() : state.GetRejectReason();
    };
    uint32_t n = 0;
    for (const bool unconfirmed : {false, true}) {
        for (const Spend& s : spends) {
            // `parent` pays the coins; where it is unconfirmed it spends a coin of `root`.
            CMutableTransaction root = Tx(1, ++n), parent = Tx(1, n), spend = Tx(s.front.empty() ? 1 : 2, 0);
            root.vout[0] = CTxOut(3 * COIN, CScript() << OP_NOP);
            parent.vin[0] = CTxIn(COutPoint(CTransaction(root).GetHash(), 0), CScript() << OP_1);
            parent.vout = {CTxOut(COIN, P2SH(s.front)), CTxOut(COIN, s.spk)};
            const CTransaction confirmed(unconfirmed ? root : parent);
            {
                LOCK(cs_main);
                pcoinsTip->ModifyCoins(confirmed.GetHash())->FromTx(confirmed, 1);
            }
            const uint256 parentId = CTransaction(parent).GetHash();
            spend.vin[0] = CTxIn(COutPoint(parentId, 0), CScript() << OP_1 << Bytes(s.front));
            spend.vin.back() = CTxIn(COutPoint(parentId, 1), s.scriptSig);
            spend.vout[0] = CTxOut(COIN / 2, p2pkh);
            const std::string what = strprintf("%s, spent script %s, front %s, unconfirmed %d", s.why, HexStr(s.spk), HexStr(s.front), unconfirmed);
            UpdateRegtestPQFeatures(101, 102, 270400);
            if (unconfirmed) BOOST_CHECK_MESSAGE(accept(parent).empty(), what);
            BOOST_CHECK_MESSAGE(accept(spend) == s.why, what);
            UpdateRegtestPQFeatures(101, 101, 270400);
            const std::string at = accept(spend);
            BOOST_CHECK_MESSAGE(at.empty(), what << ": " << at);
            for (const int use : {102, 101}) {
                UpdateRegtestPQFeatures(101, use, 270400);
                std::unique_ptr<CBlockTemplate> t(BlockAssembler(Params()).CreateNewBlock(miner));
                BOOST_REQUIRE(t);
                BOOST_CHECK_MESSAGE(t->block.vtx.size() == 1U + unconfirmed + (use == 101), what << ", first use " << use);
            }
            mempool.clear();
        }
    }
    // Asked before standardness: this P2SH spend is a non-standard input.
    mapArgs["-acceptnonstdtxn"] = "0";
    SelectParams(CBaseChainParams::REGTEST);
    BOOST_CHECK(Params().RequireStandard());
    CMutableTransaction fund = Tx(1, ++n), spend = Tx(1, 0);
    fund.vout[0] = CTxOut(COIN, P2SH(bonsai));
    spend.vin[0] = CTxIn(COutPoint(CTransaction(fund).GetHash(), 0), ScriptSig(sig, pk) << Bytes(bonsai));
    spend.vout[0] = CTxOut(COIN / 2, p2pkh);
    {
        LOCK(cs_main);
        pcoinsTip->ModifyCoins(CTransaction(fund).GetHash())->FromTx(CTransaction(fund), 1);
    }
    UpdateRegtestPQFeatures(101, 102, 270400);
    BOOST_CHECK_EQUAL(accept(spend), "pq-bonsai-not-yet");
    UpdateRegtestPQFeatures(101, 101, 270400);
    BOOST_CHECK_EQUAL(accept(spend), "bad-txns-nonstandard-inputs");
    mapArgs["-acceptnonstdtxn"] = "1";
    mapArgs.erase("-pqfalcon");
    SelectParams(CBaseChainParams::REGTEST);
    mapArgs.erase("-acceptnonstdtxn");
    UpdateRegtestPQFeatures(NEVER, 0, 0);
    for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, NEVER);
}
#endif // ENABLE_MINING

BOOST_AUTO_TEST_SUITE_END()
