// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Each place outside consensus that asks for Falcon multisig or Bonsai (script type, destination, address, address
// index, value pool, relay policy), with each switch on and off (test/pq_hooks_forced.cpp).
// Built as part of test_pq_hooks.

#include "base58.h"
#include "chainparams.h"
#include "clientversion.h"
#include "coins.h"
#include "consensus/validation.h"
#include "crypto/pq/scheme.h"
#include "hash.h"
#include "key_io.h"
#include "main.h"
#include "policy/policy.h"
#include "policy/pqfeatures.h"
#include "script/standard.h"
#include "streams.h"
#include "test/pq_hooks_forced.h"
#include "test/test_bitcoin.h"
#include "util/strencodings.h"
#include "valuepools.h"
#include "vault/template.h"
#include "yellowback/address.h"
#include "yellowback/params.h"
#include "yellowback/script.h"
#include "yellowback/tag.h"

#include <boost/test/unit_test.hpp>

#include <set>

typedef std::vector<unsigned char> valtype;

namespace {

const int NEVER = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
const uint8_t SLH = pq::SCHEME_SLH_DSA_SHA2_128S, FALCON = pq::SCHEME_FN_DSA_512, BONSAI = pq::SCHEME_BONSAI;
const uint256 HASH = uint256S("1122334455667788990011223344556677889900112233445566778899001122");

CScript PQPKH(uint8_t scheme) { return CScript() << valtype(HASH.begin(), HASH.end()) << (int64_t)scheme << OP_CHECKPQSIG; }
CScript Multisig() { return CScript() << valtype(HASH.begin(), HASH.end()) << OP_2 << OP_CHECKPQMULTISIG; }

uint160 IndexKey(uint8_t first)
{
    valtype id(1, first);
    id.insert(id.end(), HASH.begin(), HASH.end());
    return Hash160(id);
}

/** The switches of one scope; all on again after it. */
struct Switches {
    Switches(bool forms, bool bonsai)
    {
        forced::multisigFormsBuilt = forms;
        forced::bonsaiBuilt = bonsai;
    }
    ~Switches() { forced::multisigFormsBuilt = forced::bonsaiBuilt = true; }
};

struct RegtestSetup : public TestingSetup {
    RegtestSetup() : TestingSetup(CBaseChainParams::REGTEST)
    {
        mapArgs["-pqfalcon"] = "1";   // Falcon from height 0
        SelectParams(CBaseChainParams::REGTEST);
    }
    ~RegtestSetup()
    {
        UpdateRegtestPQFeatures(NEVER, 0, 0);
        mapArgs.erase("-pqfalcon");
        SelectParams(CBaseChainParams::REGTEST);
    }
};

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

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_hooks_forms_tests, RegtestSetup)

BOOST_AUTO_TEST_CASE(script_type_and_destination)
{
    for (const bool on : {true, false}) {
        Switches s(on, on);
        txnouttype type;
        std::vector<valtype> sol;
        CTxDestination dest;
        uint256 hash;

        // Falcon multisig.
        BOOST_CHECK_EQUAL(MatchPQMultisig(Multisig(), hash), on);
        BOOST_CHECK_EQUAL(Solver(Multisig(), type, sol), on);
        BOOST_CHECK_EQUAL(type, on ? TX_PQMULTISIG : TX_NONSTANDARD);
        BOOST_CHECK_EQUAL(ExtractDestination(Multisig(), dest), on);
        if (on) {
            BOOST_CHECK(hash == HASH);
            BOOST_CHECK(sol == (std::vector<valtype>{{FALCON}, valtype(HASH.begin(), HASH.end())}));
            BOOST_CHECK(dest == CTxDestination(CPQMultisigID(FALCON, HASH)));
            BOOST_CHECK_EQUAL(ScriptSigArgsExpected(type, sol), -1);
            BOOST_CHECK_EQUAL(std::string(GetTxnOutputType(type)), "pqmultisig");
        }
        // The script of the id is the same with the switch off: only a matcher or a decoder gives an id.
        BOOST_CHECK(GetScriptForDestination(CPQMultisigID(FALCON, HASH)) == Multisig());
        for (const uint8_t scheme : {0, 1, 3}) BOOST_CHECK(GetScriptForDestination(CPQMultisigID(scheme, HASH)).empty());
        // Exactly the 35 bytes: no other scheme byte, opcode or length.
        for (const CScript& other : {CScript() << valtype(HASH.begin(), HASH.end()) << OP_1 << OP_CHECKPQMULTISIG,
                                     CScript() << valtype(HASH.begin(), HASH.end()) << OP_3 << OP_CHECKPQMULTISIG,
                                     CScript() << valtype(31, 7) << OP_2 << OP_CHECKPQMULTISIG,
                                     CScript(Multisig()) << OP_NOP, PQPKH(FALCON)})
            BOOST_CHECK(!MatchPQMultisig(other, hash));

        // Bonsai: TX_PQPKH of scheme 3.
        BOOST_CHECK_EQUAL(Solver(PQPKH(BONSAI), type, sol), on);
        BOOST_CHECK_EQUAL(type, on ? TX_PQPKH : TX_NONSTANDARD);
        BOOST_CHECK_EQUAL(ExtractDestination(PQPKH(BONSAI), dest), on);
        if (on) BOOST_CHECK(dest == CTxDestination(CPQKeyID(BONSAI, HASH)));
        BOOST_CHECK(GetScriptForPQKey(CPQKeyID(BONSAI, HASH)) == (on ? PQPKH(BONSAI) : CScript()));
        BOOST_CHECK(GetScriptForDestination(CPQKeyID(BONSAI, HASH)) == (on ? PQPKH(BONSAI) : CScript()));
        BOOST_CHECK(GetScriptForPQKey(CPQKeyID(4, HASH)).empty());
        // Schemes 1 and 2 do not depend on a switch.
        for (const uint8_t scheme : {SLH, FALCON}) {
            BOOST_CHECK(GetScriptForPQKey(CPQKeyID(scheme, HASH)) == PQPKH(scheme));
            BOOST_CHECK(Solver(PQPKH(scheme), type, sol) && type == TX_PQPKH);
        }
    }
}

// The functions that consensus reaches keep schemes 1 and 2 in a node that has Bonsai.
BOOST_AUTO_TEST_CASE(consensus_callers_keep_two_schemes)
{
    const CPubKey server(ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
    for (const bool on : {true, false}) {
        Switches s(on, on);
        // The channel: no script for scheme 3, and a hand-made one is not matched.
        BOOST_CHECK(GetScriptForPQChannel(CPQKeyID(BONSAI, HASH), server, 3000000).empty());
        const CScript falconChannel = GetScriptForPQChannel(CPQKeyID(FALCON, HASH), server, 3000000);
        PQChannelParams cp;
        BOOST_REQUIRE(MatchPQChannel(falconChannel, cp));
        BOOST_CHECK(cp.client == CPQKeyID(FALCON, HASH));
        CScript bonsaiChannel = falconChannel;
        int swapped = 0;
        for (size_t i = 0; i + 1 < bonsaiChannel.size(); i++) {
            if (bonsaiChannel[i] == OP_2 && bonsaiChannel[i + 1] == OP_CHECKPQSIG) {
                bonsaiChannel[i] = OP_3;
                swapped++;
            }
        }
        BOOST_CHECK_EQUAL(swapped, 2);
        BOOST_CHECK(!MatchPQChannel(bonsaiChannel, cp));
        txnouttype type;
        std::vector<valtype> sol;
        BOOST_CHECK(!Solver(bonsaiChannel, type, sol));

        // A price tag's payee, a YED holder and a vault owner: never scheme 3, never a policy hash.
        BOOST_CHECK(!yellowback::Payee::FromScript(PQPKH(BONSAI)));
        BOOST_CHECK(!yellowback::Payee::FromScript(Multisig()));
        BOOST_CHECK(!yellowback::Payee::FromDestination(CPQKeyID(BONSAI, HASH)));
        BOOST_CHECK(!yellowback::Payee::FromDestination(CPQMultisigID(FALCON, HASH)));
        yellowback::Payee payee;
        payee.kind = BONSAI;
        payee.hash = HASH;
        BOOST_CHECK(!payee.IsValid());
        BOOST_CHECK(!yellowback::HolderKey(PQPKH(BONSAI)));
        BOOST_CHECK(!yellowback::HolderKey(Multisig()));
        vault::VaultParams v;
        v.tag = {'Y', 'E', 'D', 0};
        v.setId = v.cancelSetId = uint256S("c3c2");
        v.delay = 144;
        v.ownerHeight = 3000000;
        v.appHeight = 4000000;
        v.owner = CPQKeyID(FALCON, HASH);
        CScript vaultScript = vault::BuildVault(v);
        vault::VaultParams got;
        BOOST_REQUIRE(vault::ParseVault(vaultScript, got));
        swapped = 0;
        for (size_t i = 0; i + 1 < vaultScript.size(); i++) {
            if (vaultScript[i] == OP_2 && vaultScript[i + 1] == OP_CHECKPQSIG) {
                vaultScript[i] = OP_3;
                swapped++;
            }
        }
        BOOST_CHECK(swapped > 0);
        BOOST_CHECK(!vault::ParseVault(vaultScript, got));
    }
}

BOOST_AUTO_TEST_CASE(addresses)
{
    const KeyIO keyIO(Params());
    valtype bonsaiData = {0x4C, 0x54, 0x77}, multisigData = {0x4C, 0x55, 0x84};
    bonsaiData.insert(bonsaiData.end(), HASH.begin(), HASH.end());
    multisigData.insert(multisigData.end(), HASH.begin(), HASH.end());
    const std::string rqb = EncodeBase58Check(bonsaiData), rqk = EncodeBase58Check(multisigData);
    BOOST_CHECK_EQUAL(rqb.substr(0, 3), "rqb");
    BOOST_CHECK_EQUAL(rqk.substr(0, 3), "rqk");
    BOOST_CHECK_EQUAL(rqb.size(), 53U);
    BOOST_CHECK_EQUAL(rqk.size(), 53U);
    const std::pair<const char*, const char*> prefixes[] = {{"main", "sq"}, {"test", "tq"}, {"regtest", "rq"}};
    for (const auto& [network, prefix] : prefixes) {
        valtype b = PQBonsaiAddressVersion(network), k = PQMultisigAddressVersion(network);
        BOOST_REQUIRE(b.size() == 3 && k.size() == 3);
        b.insert(b.end(), HASH.begin(), HASH.end());
        k.insert(k.end(), HASH.begin(), HASH.end());
        BOOST_CHECK_EQUAL(EncodeBase58Check(b).substr(0, 3), std::string(prefix) + "b");
        BOOST_CHECK_EQUAL(EncodeBase58Check(k).substr(0, 3), std::string(prefix) + "k");
    }
    BOOST_CHECK(PQBonsaiAddressVersion("other").empty() && PQMultisigAddressVersion("other").empty());

    for (const bool on : {true, false}) {
        Switches s(on, on);
        // Multisig: with the switch alone.
        BOOST_CHECK_EQUAL(keyIO.EncodeDestination(CPQMultisigID(FALCON, HASH)), on ? rqk : "");
        BOOST_CHECK(keyIO.DecodeDestination(rqk) == (on ? CTxDestination(CPQMultisigID(FALCON, HASH)) : CTxDestination(CNoDestination())));
        BOOST_CHECK_EQUAL(keyIO.EncodeDestination(CPQMultisigID(SLH, HASH)), "");
        BOOST_CHECK(!keyIO.DecodePaymentAddress(rqk).has_value());
        // Bonsai: the node has it and the network has a Bonsai height.
        for (const int height : {NEVER, 300}) {
            UpdateRegtestPQFeatures(height, 0, 0);
            const bool both = on && height != NEVER;
            BOOST_CHECK_EQUAL(keyIO.EncodeDestination(CPQKeyID(BONSAI, HASH)), both ? rqb : "");
            BOOST_CHECK(keyIO.DecodeDestination(rqb) == (both ? CTxDestination(CPQKeyID(BONSAI, HASH)) : CTxDestination(CNoDestination())));
            BOOST_CHECK(!keyIO.DecodePaymentAddress(rqb).has_value());
        }
        // The addresses of schemes 1 and 2 do not change.
        for (const uint8_t scheme : {SLH, FALCON}) {
            const std::string a = keyIO.EncodeDestination(CPQKeyID(scheme, HASH));
            BOOST_CHECK_EQUAL(a.substr(0, 3), scheme == SLH ? "rqs" : "rqf");
            BOOST_CHECK(keyIO.DecodeDestination(a) == CTxDestination(CPQKeyID(scheme, HASH)));
        }
    }
    // A YED address of either form does not exist: no YED version decodes the two payloads.
    const yellowback::Params& yb = yellowback::ParamsForNetwork("regtest");
    CTxDestination dest;
    BOOST_CHECK(!yellowback::DecodeAddress(rqb, yb, dest));
    BOOST_CHECK(!yellowback::DecodeAddress(rqk, yb, dest));
    BOOST_CHECK(yb.pqAddressVersions.count(BONSAI) == 0);
}

BOOST_AUTO_TEST_CASE(address_index_type)
{
    for (const bool on : {true, false}) {
        Switches s(on, on);
        BOOST_CHECK_EQUAL(Multisig().GetType(), on ? CScript::P2PQMULTISIG : CScript::UNKNOWN);
        BOOST_CHECK(Multisig().AddressHash() == (on ? IndexKey(0x02) : uint160()));
        BOOST_CHECK(Multisig().AddressIndexKey() == (on ? std::make_pair(CScript::P2PQMULTISIG, IndexKey(0x02)) : std::make_pair(CScript::UNKNOWN, uint160())));
        BOOST_CHECK_EQUAL(PQPKH(BONSAI).GetType(), on ? CScript::P2PQPKH : CScript::UNKNOWN);
        BOOST_CHECK(PQPKH(BONSAI).AddressHash() == (on ? IndexKey(0x03) : uint160()));
        // A Falcon key and a policy with the same 32 bytes have the same hash under two types.
        BOOST_CHECK_EQUAL(PQPKH(FALCON).GetType(), CScript::P2PQPKH);
        BOOST_CHECK(PQPKH(FALCON).AddressHash() == IndexKey(0x02));
        BOOST_CHECK(PQPKH(SLH).AddressHash() == IndexKey(0x01));
    }
    BOOST_CHECK_EQUAL((int)CScript::P2PQPKH, 4);
    BOOST_CHECK_EQUAL((int)CScript::P2PQMULTISIG, 5);
}

BOOST_AUTO_TEST_CASE(value_pool_class)
{
    using namespace valuepools;
    for (const bool on : {true, false}) {
        Switches s(on, on);
        BOOST_CHECK(ClassifyTransparentScript(Multisig()).cls == (on ? PoolClass::PQ_MULTISIG : PoolClass::TRANSPARENT_ECC));
        const ScriptClass b = ClassifyTransparentScript(PQPKH(BONSAI));
        BOOST_CHECK(b.cls == (on ? PoolClass::TRANSPARENT_PQ : PoolClass::TRANSPARENT_ECC));
        BOOST_CHECK_EQUAL(b.pqScheme, on ? 3 : 0);
        BOOST_CHECK_EQUAL(ClassifyTransparentScript(PQPKH(FALCON)).pqScheme, 2);

        Record r;
        AddOutput(r, CTxOut(5, PQPKH(SLH)), 1);
        AddOutput(r, CTxOut(7, PQPKH(FALCON)), 1);
        AddOutput(r, CTxOut(11, PQPKH(BONSAI)), 1);
        AddOutput(r, CTxOut(13, Multisig()), 1);
        AddOutput(r, CTxOut(17, CScript() << OP_TRUE), 1);
        BOOST_CHECK_EQUAL(r.transparent, 53);
        BOOST_CHECK_EQUAL(r.pq1, 5);
        BOOST_CHECK_EQUAL(r.pq2, 7);
        BOOST_CHECK_EQUAL(r.pq3, on ? 11 : 0);
        BOOST_CHECK_EQUAL(r.multisig, on ? 13 : 0);
        BOOST_CHECK_EQUAL(r.TransparentPQ(), on ? 23 : 12);
        BOOST_CHECK_EQUAL(r.TransparentECC(), on ? 17 : 41);
        BOOST_CHECK(r.IsSane());
        // The record's form follows the amounts, not a switch.
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << r;
        BOOST_CHECK_EQUAL((int)(unsigned char)ss[0], on ? 2 : 1);
        Record back;
        ss >> back;
        BOOST_CHECK(back == r && ss.empty());
        AddOutput(r, CTxOut(11, PQPKH(BONSAI)), -1);
        AddOutput(r, CTxOut(13, Multisig()), -1);
        BOOST_CHECK(r.pq3 == 0 && r.multisig == 0 && r.transparent == 29);
    }
}

BOOST_AUTO_TEST_CASE(standard_outputs)
{
    // The next block is 101 in every case; PQREADY and Falcon are active.
    for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_PQREADY}) UpdateNetworkUpgradeParameters(idx, 50);
    BOOST_REQUIRE(IsPQFalconActive(Params().GetConsensus(), 101));
    const auto reason = [](const CScript& spk, CAmount value) {
        CMutableTransaction m = Tx(1, 0);
        m.vout[0] = CTxOut(value, spk);
        std::string why;
        return IsStandardTx(CTransaction(m), why, Params(), 101) ? std::string() : why;
    };
    struct Case { int bonsaiHeight, useHeight; bool multisig, bonsai; };
    for (const Case& c : {Case{NEVER, 0, true, false}, Case{60, 0, true, true}, Case{60, 101, true, true}, Case{60, 102, false, false},
                          Case{101, 0, true, true}, Case{102, 0, true, false}}) {
        UpdateRegtestPQFeatures(c.bonsaiHeight, c.useHeight, 0);
        BOOST_CHECK_EQUAL(reason(Multisig(), COIN), c.multisig ? "" : "scriptpubkey");
        BOOST_CHECK_EQUAL(reason(PQPKH(BONSAI), COIN), c.bonsai ? "" : "scriptpubkey");
        BOOST_CHECK_EQUAL(reason(PQPKH(FALCON), COIN), "");
        BOOST_CHECK_EQUAL(reason(PQPKH(SLH), COIN), "");
        {
            // A node without the form: an unknown script at every height.
            Switches off(false, false);
            BOOST_CHECK_EQUAL(reason(Multisig(), COIN), "scriptpubkey");
            BOOST_CHECK_EQUAL(reason(PQPKH(BONSAI), COIN), "scriptpubkey");
        }
        {
            // A node without the consensus rule has no usable multisig, whatever the forms switch says.
            forced::multisigBuilt = false;
            BOOST_CHECK_EQUAL(reason(Multisig(), COIN), "scriptpubkey");
            forced::multisigBuilt = true;
        }
    }
    UpdateRegtestPQFeatures(60, 0, 0);

    // Dust: a multisig output is priced with the size the policy file names.
    forced::multisigDustSize = 8435;
    const CTxOut out(0, Multisig());
    BOOST_CHECK_EQUAL(GetSerializeSize(out, SER_DISK, 0), 44U);
    BOOST_CHECK_EQUAL(GetPQDustThreshold(out, CFeeRate(100)), 2541);
    BOOST_CHECK_EQUAL(reason(Multisig(), GetPQDustThreshold(out, CFeeRate(ONE_THIRD_DUST_THRESHOLD_RATE)) - 1), "dust");
    BOOST_CHECK_EQUAL(reason(Multisig(), GetPQDustThreshold(out, CFeeRate(ONE_THIRD_DUST_THRESHOLD_RATE))), "");
    forced::multisigDustSize = 0;
    BOOST_CHECK_EQUAL(GetPQDustThreshold(out, CFeeRate(100)), 3 * 4);
    {
        Switches off(false, false);
        BOOST_CHECK_EQUAL(GetPQDustThreshold(out, CFeeRate(100)), out.GetDustThreshold());
    }
    // A Bonsai output is priced with its own spend.
    BOOST_CHECK(PQSpendInputSize(BONSAI) > 7812 + 40);
    BOOST_CHECK_EQUAL(GetPQDustThreshold(CTxOut(0, PQPKH(BONSAI)), CFeeRate(100)), 3 * CFeeRate(100).GetFee(44 + PQSpendInputSize(BONSAI)));
    {
        Switches off(false, false);
        BOOST_CHECK_EQUAL(PQSpendInputSize(BONSAI), 0U);
    }
    for (const uint8_t scheme : {SLH, FALCON}) BOOST_CHECK(PQSpendInputSize(scheme) > 0);

    BOOST_CHECK(PQScriptScheme(Multisig(), TX_PQMULTISIG) == std::optional<uint8_t>(FALCON));
    BOOST_CHECK(PQScriptScheme(PQPKH(BONSAI), TX_PQPKH) == std::optional<uint8_t>(BONSAI));
    for (auto idx : {Consensus::UPGRADE_PQREADY, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_OVERWINTER}) UpdateNetworkUpgradeParameters(idx, NEVER);
}

BOOST_AUTO_TEST_CASE(standard_inputs_and_sigops)
{
    CCoinsViewDummy base;
    CCoinsViewCache view(&base);
    CMutableTransaction fund = Tx(1, 1);
    fund.vout = {CTxOut(5000, Multisig()), CTxOut(5000, PQPKH(FALCON)), CTxOut(5000, PQPKH(FALCON)), CTxOut(5000, CScript() << OP_CHECKPQMULTISIG << OP_CHECKPQSIG)};
    const CTransaction fundTx(fund);
    view.ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);
    const auto spend = [&](std::vector<uint32_t> outs) {
        CMutableTransaction m = Tx(outs.size(), 0);
        for (size_t i = 0; i < outs.size(); i++) m.vin[i].prevout = COutPoint(fundTx.GetHash(), outs[i]);
        return m;
    };
    const uint32_t branch = 0x50515231;

    // A multisig coin: the policy file is handed the pushes and decides.
    CMutableTransaction ms = spend({0});
    ms.vin[0].scriptSig = CScript() << valtype(3, 1) << valtype(5, 2) << OP_7;
    for (const bool ok : {true, false}) {
        forced::multisigInputOk = ok;
        forced::multisigInputCalls = 0;
        forced::multisigInputStack = 0;
        BOOST_CHECK_EQUAL(AreInputsStandard(CTransaction(ms), view, branch), ok);
        BOOST_CHECK_EQUAL(forced::multisigInputCalls, 1);
        BOOST_CHECK_EQUAL(forced::multisigInputStack, 3U);
    }
    forced::multisigInputOk = true;
    // Its scriptSig may be as large as a post-quantum one, and no larger: 17 pushes of 523 bytes and one of 109 or 110.
    for (const size_t last : {107, 108}) {
        CScript big;
        for (int i = 0; i < 17; i++) big << valtype(520, 1);
        big << valtype(last, 1);
        BOOST_CHECK_EQUAL(big.size(), MAX_STANDARD_PQ_SCRIPTSIG + (last - 107));
        ms.vin[0].scriptSig = big;
        BOOST_CHECK_EQUAL(AreInputsStandard(CTransaction(ms), view, branch), last == 107);
    }
    {
        // Without the form the coin's script is unknown: not standard, and the policy file is not asked.
        Switches off(false, true);
        forced::multisigInputCalls = 0;
        ms.vin[0].scriptSig = CScript() << OP_7;
        BOOST_CHECK(!AreInputsStandard(CTransaction(ms), view, branch));
        BOOST_CHECK_EQUAL(forced::multisigInputCalls, 0);
    }

    // Shared signatures: an input the policy file names a member is skipped, by both functions.
    CMutableTransaction two = spend({1, 2});
    two.vin[0].scriptSig = CScript() << OP_7;   // not the form of a Falcon spend
    forced::policyRoles.clear();
    forced::policyRolesCalls = 0;
    BOOST_CHECK(!AreInputsStandard(CTransaction(two), view, branch));
    BOOST_CHECK_EQUAL(forced::policyRolesCalls, 1);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CTransaction(two), view), 40U);
    BOOST_CHECK_EQUAL(forced::policyRolesCalls, 2);
    forced::policyRoles = {PQShareRole::MEMBER, PQShareRole::MEMBER};
    BOOST_CHECK(AreInputsStandard(CTransaction(two), view, branch));
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CTransaction(two), view), 0U);
    forced::policyRoles = {PQShareRole::LEADER, PQShareRole::MEMBER};
    BOOST_CHECK(!AreInputsStandard(CTransaction(two), view, branch));   // the leader's scriptSig is checked as before
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CTransaction(two), view), 20U);
    forced::policyRoles = {PQShareRole::MEMBER};                        // an answer shorter than the inputs
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CTransaction(two), view), 20U);
    forced::policyRoles = {PQShareRole::NONE, PQShareRole::NONE, PQShareRole::MEMBER};   // and a longer one
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CTransaction(two), view), 40U);
    forced::policyRoles.clear();

    // Sigops: per opcode in any script, and per input for a multisig coin.
    forced::multisigOpcodeSigOps = 320;
    forced::multisigInputSigOps = 60;
    BOOST_CHECK_EQUAL(GetPQSigOpCount(Multisig()), 320U);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CScript() << OP_CHECKPQMULTISIG << OP_CHECKPQSIG << OP_CHECKPQMULTISIG), 660U);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CScript() << valtype(8, OP_CHECKPQMULTISIG)), 0U);
    CMutableTransaction both = spend({0, 3});
    both.vin[0].scriptSig = CScript() << valtype(3, 9);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CTransaction(both), view), 60U + 340U);
    BOOST_CHECK(forced::multisigSigOpsScriptSig == both.vin[0].scriptSig);
    {
        Switches off(false, true);   // without the form: the count of the coin's script
        BOOST_CHECK_EQUAL(GetPQSigOpCount(CTransaction(both), view), 320U + 340U);
    }
    forced::multisigOpcodeSigOps = forced::multisigInputSigOps = 0;
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CTransaction(both), view), 20U);
}

// The coins of a view, inputs from two transactions: each coin is its own input's.
BOOST_AUTO_TEST_CASE(relay_refusal_with_two_parents)
{
    Consensus::Params p = Params().GetConsensus();
    p.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 10;
    p.pqFalconHeight = 0;
    p.pqBonsaiHeight = 16;
    p.nPQFeaturesUseHeight = 18;
    CCoinsViewDummy base;
    CCoinsViewCache view(&base);
    CMutableTransaction a = Tx(1, 1), b = Tx(1, 2);
    a.vout = {CTxOut(1, CScript() << OP_TRUE), CTxOut(2, CScript() << OP_NOP)};
    b.vout = {CTxOut(3, CScript() << OP_DROP), CTxOut(4, PQPKH(BONSAI)), CTxOut(5, CScript() << OP_DUP)};
    const CTransaction txA(a), txB(b);
    view.ModifyCoins(txA.GetHash())->FromTx(txA, 1);
    view.ModifyCoins(txB.GetHash())->FromTx(txB, 1);
    const auto ask = [&](std::vector<COutPoint> outs, uint32_t lockTime, int h) {
        CMutableTransaction m = Tx(outs.size(), lockTime);
        for (size_t i = 0; i < outs.size(); i++) m.vin[i].prevout = outs[i];
        forced::relaySpent.clear();
        return PQFeatureRelayRefusal(CTransaction(m), view, p, h).value_or("");
    };
    const COutPoint a0(txA.GetHash(), 0), a1(txA.GetHash(), 1), b0(txB.GetHash(), 0), b1(txB.GetHash(), 1), b2(txB.GetHash(), 2), b9(txB.GetHash(), 9);
    // The Bonsai coin is found wherever its parent stands among the inputs.
    BOOST_CHECK_EQUAL(ask({a0, b1}, 0, 17), "pq-bonsai-not-yet");
    BOOST_CHECK_EQUAL(ask({b1, a0}, 0, 17), "pq-bonsai-not-yet");
    BOOST_CHECK_EQUAL(ask({a0, b0, a1, b1}, 0, 17), "pq-bonsai-not-yet");
    BOOST_CHECK_EQUAL(ask({a0, b0, a1, b2}, 0, 17), "");
    BOOST_CHECK_EQUAL(ask({a0, b1}, 0, 18), "");
    // The coins handed on are those of the inputs, in input order; an output that does not exist is an empty one.
    BOOST_CHECK_EQUAL(ask({b2, a1, b0, a0, b9}, forced::GROUP_LOCKTIME, 17), "pq-shared-signature-not-yet");
    BOOST_CHECK(forced::relaySpent == (std::vector<CTxOut>{txB.vout[2], txA.vout[1], txB.vout[0], txA.vout[0], CTxOut()}));
}

BOOST_AUTO_TEST_SUITE_END()
