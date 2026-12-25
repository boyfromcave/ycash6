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
#include "addressindex.h"
#include "consensus/validation.h"
#include "crypto/pq/sign.h"
#include "crypto/pq/scheme.h"
#include "experimental_features.h"
#include "hash.h"
#include "key_io.h"
#include "keystore.h"
#include "main.h"
#include "policy/policy.h"
#include "policy/pqfeatures.h"
#include "pqkey.h"
#include "rpc/server.h"
#include "script/ismine.h"
#include "script/sign.h"
#include "spentindex.h"
#include "script/standard.h"
#include "streams.h"
#include "test/pq_hooks_forced.h"
#include "test/test_bitcoin.h"
#include "txdb.h"
#include "undo.h"
#include "txmempool.h"
#include "util/strencodings.h"
#include "valuepools.h"
#include "vault/template.h"
#include "yellowback/address.h"
#include "yellowback/params.h"
#include "yellowback/script.h"
#include "yellowback/tag.h"

#include <boost/test/unit_test.hpp>

#include <set>

#include <univalue.h>

// rpc/rawtransaction.cpp, rpc/blockchain.cpp
CTxDestination SpentInfoDestination(const COutPoint& prevout, CSpentIndexValue& spentInfo, std::map<uint256, CTransaction>* prevTxs);
UniValue blockToDeltasJSON(const CBlock& block, const CBlockIndex* blockindex);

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

std::string MultisigAddress()
{
    valtype data = {0x4C, 0x55, 0x84};
    data.insert(data.end(), HASH.begin(), HASH.end());
    return EncodeBase58Check(data);
}

/** The answer of an RPC, or its error text after "error: ". */
UniValue Call(const std::string& name, const UniValue& params)
{
    try {
        const CRPCCommand* cmd = tableRPC[name];
        BOOST_REQUIRE_MESSAGE(cmd, name);
        return (*cmd->actor)(params, false);
    } catch (const UniValue& e) {
        return UniValue("error: " + find_value(e, "message").get_str());
    }
}

/** The address index key of the multisig output of HASH. */
uint160 MultisigIndexKey()
{
    valtype data = {0x02};
    data.insert(data.end(), HASH.begin(), HASH.end());
    return Hash160(data);
}

UniValue Params1(const UniValue& a)
{
    UniValue params(UniValue::VARR);
    params.push_back(a);
    return params;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_hooks_forms_tests, RegtestSetup)

BOOST_AUTO_TEST_CASE(script_type_and_destination)
{
    // Both switches, neither, and each alone: a form asks its own switch.
    for (const auto& [ms, bz] : {std::pair{true, true}, std::pair{false, false}, std::pair{true, false}, std::pair{false, true}}) {
        Switches s(ms, bz);
        txnouttype type;
        std::vector<valtype> sol;
        CTxDestination dest;
        uint256 hash;

        // Falcon multisig.
        BOOST_CHECK_EQUAL(MatchPQMultisig(Multisig(), hash), ms);
        BOOST_CHECK_EQUAL(Solver(Multisig(), type, sol), ms);
        BOOST_CHECK_EQUAL(type, ms ? TX_PQMULTISIG : TX_NONSTANDARD);
        BOOST_CHECK_EQUAL(ExtractDestination(Multisig(), dest), ms);
        if (ms) {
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
        BOOST_CHECK_EQUAL(Solver(PQPKH(BONSAI), type, sol), bz);
        BOOST_CHECK_EQUAL(type, bz ? TX_PQPKH : TX_NONSTANDARD);
        BOOST_CHECK_EQUAL(ExtractDestination(PQPKH(BONSAI), dest), bz);
        if (bz) BOOST_CHECK(dest == CTxDestination(CPQKeyID(BONSAI, HASH)));
        BOOST_CHECK(GetScriptForPQKey(CPQKeyID(BONSAI, HASH)) == (bz ? PQPKH(BONSAI) : CScript()));
        BOOST_CHECK(GetScriptForDestination(CPQKeyID(BONSAI, HASH)) == (bz ? PQPKH(BONSAI) : CScript()));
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

    // Both switches, neither, and each alone: a form asks its own switch.
    for (const auto& [ms, bz] : {std::pair{true, true}, std::pair{false, false}, std::pair{true, false}, std::pair{false, true}}) {
        Switches s(ms, bz);
        // Multisig: with the switch alone.
        BOOST_CHECK_EQUAL(keyIO.EncodeDestination(CPQMultisigID(FALCON, HASH)), ms ? rqk : "");
        BOOST_CHECK(keyIO.DecodeDestination(rqk) == (ms ? CTxDestination(CPQMultisigID(FALCON, HASH)) : CTxDestination(CNoDestination())));
        BOOST_CHECK_EQUAL(keyIO.EncodeDestination(CPQMultisigID(SLH, HASH)), "");
        BOOST_CHECK(!keyIO.DecodePaymentAddress(rqk).has_value());
        // Bonsai: the node has it and the network has a Bonsai height.
        for (const int height : {NEVER, 300}) {
            UpdateRegtestPQFeatures(height, 0, 0);
            const bool both = bz && height != NEVER;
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
    // Both switches, neither, and each alone: a form asks its own switch.
    for (const auto& [ms, bz] : {std::pair{true, true}, std::pair{false, false}, std::pair{true, false}, std::pair{false, true}}) {
        Switches s(ms, bz);
        BOOST_CHECK_EQUAL(Multisig().GetType(), ms ? CScript::P2PQMULTISIG : CScript::UNKNOWN);
        BOOST_CHECK(Multisig().AddressHash() == (ms ? IndexKey(0x02) : uint160()));
        BOOST_CHECK(Multisig().AddressIndexKey() == (ms ? std::make_pair(CScript::P2PQMULTISIG, IndexKey(0x02)) : std::make_pair(CScript::UNKNOWN, uint160())));
        BOOST_CHECK_EQUAL(PQPKH(BONSAI).GetType(), bz ? CScript::P2PQPKH : CScript::UNKNOWN);
        BOOST_CHECK(PQPKH(BONSAI).AddressHash() == (bz ? IndexKey(0x03) : uint160()));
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
    // Both switches, neither, and each alone: a form asks its own switch.
    for (const auto& [ms, bz] : {std::pair{true, true}, std::pair{false, false}, std::pair{true, false}, std::pair{false, true}}) {
        Switches s(ms, bz);
        BOOST_CHECK(ClassifyTransparentScript(Multisig()).cls == (ms ? PoolClass::PQ_MULTISIG : PoolClass::TRANSPARENT_ECC));
        const ScriptClass b = ClassifyTransparentScript(PQPKH(BONSAI));
        BOOST_CHECK(b.cls == (bz ? PoolClass::TRANSPARENT_PQ : PoolClass::TRANSPARENT_ECC));
        BOOST_CHECK_EQUAL(b.pqScheme, bz ? 3 : 0);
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
        BOOST_CHECK_EQUAL(r.pq3, bz ? 11 : 0);
        BOOST_CHECK_EQUAL(r.multisig, ms ? 13 : 0);
        BOOST_CHECK_EQUAL(r.TransparentPQ(), 12 + (bz ? 11 : 0));
        BOOST_CHECK_EQUAL(r.TransparentECC(), 41 - (bz ? 11 : 0) - (ms ? 13 : 0));
        BOOST_CHECK(r.IsSane());
        // The record's form follows the amounts, not a switch.
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << r;
        BOOST_CHECK_EQUAL((int)(unsigned char)ss[0], ms || bz ? 2 : 1);
        Record back;
        ss >> back;
        BOOST_CHECK(back == r && ss.empty());
        AddOutput(r, CTxOut(11, PQPKH(BONSAI)), -1);
        AddOutput(r, CTxOut(13, Multisig()), -1);
        BOOST_CHECK(r.pq3 == 0 && r.multisig == 0 && r.transparent == 29);
    }
}

// Each new amount is held within [-MAX_MONEY, MAX_MONEY] at every step, like the others: two spends of MAX_MONEY from
// a class that holds nothing stop at the second, not at the end of the block.
BOOST_AUTO_TEST_CASE(value_pool_running_totals_are_bounded)
{
    using namespace valuepools;
    for (const bool on : {true, false}) {
        Switches s(on, on);
        for (const CScript& form : {Multisig(), PQPKH(BONSAI)}) {
            Record parent;
            parent.transparent = MAX_MONEY;
            BOOST_REQUIRE(parent.IsSane());
            CBlock block;
            block.vtx.push_back(CTransaction(Tx(2, 0)));
            CBlockUndo undo;
            undo.vtxundo.resize(1);
            undo.vtxundo[0].vprevout.assign(2, CTxInUndo(CTxOut(MAX_MONEY, form)));
            Record out;
            std::string err;
            BOOST_CHECK(!ApplyBlock(parent, block, undo, out, err));
            // Off, the coins are plain transparent value: the total reaches -MAX_MONEY and the end check refuses.
            const std::string step = "a total leaves its range at transaction", end = "a total leaves its range (transparent";
            BOOST_CHECK_MESSAGE(err.compare(0, on ? step.size() : end.size(), on ? step : end) == 0, err);
        }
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

// The pool's parents are read without a copy for an announcement: the same answer and the same coins as the view gives.
BOOST_AUTO_TEST_CASE(relay_refusal_without_copies)
{
    Consensus::Params p = Params().GetConsensus();
    p.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 10;
    p.pqFalconHeight = 0;
    p.pqBonsaiHeight = 16;
    p.nPQFeaturesUseHeight = 18;
    CCoinsViewDummy base;
    CCoinsViewCache tip(&base);
    CTxMemPool pool(::minRelayTxFee);
    // A in the chain with output 1 spent; B in the pool only; C in both, the chain's copy with output 0 spent.
    CMutableTransaction a = Tx(1, 1), b = Tx(1, 2), c = Tx(1, 3);
    a.vout = {CTxOut(1, PQPKH(BONSAI)), CTxOut(2, PQPKH(BONSAI)), CTxOut(3, CScript() << OP_NOP)};
    b.vout = {CTxOut(4, CScript() << OP_DROP), CTxOut(5, PQPKH(BONSAI)), CTxOut(6, CScript() << OP_RETURN << OP_3 << OP_CHECKPQSIG)};
    c.vout = {CTxOut(7, Multisig()), CTxOut(8, CScript() << OP_DUP)};
    const CTransaction txA(a), txB(b), txC(c);
    tip.ModifyCoins(txA.GetHash())->FromTx(txA, 1);
    tip.ModifyCoins(txA.GetHash())->Spend(1);
    tip.ModifyCoins(txC.GetHash())->FromTx(txC, 1);
    tip.ModifyCoins(txC.GetHash())->Spend(0);
    TestMemPoolEntryHelper entry;
    pool.addUnchecked(txB.GetHash(), entry.FromTx(b));
    pool.addUnchecked(txC.GetHash(), entry.FromTx(c));
    const CCoinsViewMemPool view(&tip, pool);

    const auto out = [](const CTransaction& tx, uint32_t n) { return COutPoint(tx.GetHash(), n); };
    const COutPoint unknown(uint256S("99"), 0);
    struct Case { std::vector<COutPoint> outs; const char* at17; };
    const Case cases[] = {
        {{out(txA, 2)}, ""},
        {{out(txA, 0)}, "pq-bonsai-not-yet"},                 // a coin of the chain
        {{out(txA, 1)}, ""},                                  // spent in the chain
        {{out(txA, 9)}, ""},                                  // no such output
        {{out(txB, 0)}, ""},
        {{out(txB, 1)}, "pq-bonsai-not-yet"},                 // a coin of the pool
        {{out(txB, 2)}, ""},                                  // unspendable: not a coin
        {{out(txB, 9)}, ""},
        {{out(txC, 0)}, "pq-multisig-not-yet"},               // the pool's transaction, not the chain's spent copy
        {{out(txC, 1)}, ""},
        {{unknown}, ""},
        {{out(txA, 2), unknown, out(txB, 0), out(txC, 0)}, "pq-multisig-not-yet"},
        {{out(txC, 1), out(txB, 1), out(txA, 0)}, "pq-bonsai-not-yet"},
    };
    for (const Case& k : cases) {
        for (const int h : {17, 18}) {
            for (const uint32_t lockTime : {0U, forced::GROUP_LOCKTIME}) {
                CMutableTransaction m = Tx(k.outs.size(), lockTime);
                for (size_t i = 0; i < k.outs.size(); i++) m.vin[i].prevout = k.outs[i];
                const CTransaction tx(m);
                forced::relaySpent.clear();
                const std::string copied = PQFeatureRelayRefusal(tx, view, p, h).value_or("");
                const std::vector<CTxOut> copiedSpent = forced::relaySpent;
                forced::relaySpent.clear();
                const std::string direct = PQFeatureRelayRefusal(tx, tip, pool, p, h).value_or("");
                BOOST_CHECK_EQUAL(direct, copied);
                BOOST_CHECK(forced::relaySpent == copiedSpent);
                BOOST_CHECK_EQUAL(forced::relaySpent.size(), h == 17 ? k.outs.size() : 0U);
                if (lockTime == 0) BOOST_CHECK_EQUAL(direct, h == 17 ? k.at17 : "");
                else BOOST_CHECK_EQUAL(direct, h == 17 ? "pq-shared-signature-not-yet" : "");
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(rpc_address_answers)
{
    const std::string rqk = MultisigAddress();
    for (const bool on : {true, false}) {
        Switches s(on, on);
        const UniValue v = Call("validateaddress", Params1(rqk));
        BOOST_REQUIRE(v.isObject());
        BOOST_CHECK_EQUAL(find_value(v, "isvalid").get_bool(), on);
        const UniValue z = Call("z_validateaddress", Params1(rqk));
        BOOST_REQUIRE(z.isObject());
        BOOST_CHECK_EQUAL(find_value(z, "isvalid").get_bool(), on);
        if (!on) {
            BOOST_CHECK_EQUAL(v.size(), 1U);
            BOOST_CHECK_EQUAL(z.size(), 1U);
            continue;
        }
        BOOST_CHECK_EQUAL(find_value(v, "address").get_str(), rqk);
        BOOST_CHECK_EQUAL(find_value(v, "scriptPubKey").get_str(), HexStr(Multisig()));
        if (v.exists("ismine")) BOOST_CHECK_EQUAL(find_value(v, "ismine").get_bool(), false);
        BOOST_CHECK_EQUAL(find_value(v, "isscript").get_bool(), false);
        BOOST_CHECK(find_value(v, "pqkeyhash").isNull());
        BOOST_CHECK_EQUAL(find_value(z, "address").get_str(), rqk);
        BOOST_CHECK_EQUAL(find_value(z, "address_type").get_str(), "pqmultisig");
        BOOST_CHECK_EQUAL(find_value(z, "isscript").get_bool(), false);
        if (z.exists("ismine")) BOOST_CHECK_EQUAL(find_value(z, "ismine").get_bool(), false);
        for (const UniValue* answer : {&v, &z}) {
            BOOST_CHECK_EQUAL(find_value(*answer, "pqscheme").get_int(), 2);
            const UniValue ms = find_value(*answer, "pqmultisig");
            BOOST_REQUIRE(ms.isObject());
            BOOST_CHECK_EQUAL(ms.size(), 3U);
            BOOST_CHECK_EQUAL(find_value(ms, "policyhash").get_str(), HexStr(HASH.begin(), HASH.end()));
            BOOST_CHECK(ms.exists("k") && ms["k"].isNull());
            BOOST_CHECK(ms.exists("n") && ms["n"].isNull());
        }
    }
}

// getaddressutxos: the request's address gives the key of type 5, and the row found under it is named as asked.
BOOST_AUTO_TEST_CASE(rpc_address_index)
{
    const std::string rqk = MultisigAddress();
    const bool before = fExperimentalInsightExplorer, beforeIndex = fAddressIndex;
    fExperimentalInsightExplorer = fAddressIndex = true;
    const uint160 key = MultisigIndexKey();
    {
        Switches s(true, true);
        BOOST_CHECK(Multisig().AddressHash() == key);
    }
    // One row under each type with this hash: only the multisig one is the address's.
    BOOST_REQUIRE(pinsightExplorerDB->UpdateAddressUnspentIndex({
        {CAddressUnspentKey(CScript::P2PQMULTISIG, key, uint256S("51"), 1), CAddressUnspentValue(500, Multisig(), 7)},
        {CAddressUnspentKey(CScript::P2PQPKH, key, uint256S("52"), 2), CAddressUnspentValue(900, PQPKH(FALCON), 8)},
    }));
    UniValue request(UniValue::VOBJ), addresses(UniValue::VARR);
    addresses.push_back(rqk);
    request.pushKV("addresses", addresses);
    for (const bool on : {true, false}) {
        Switches s(on, on);
        const UniValue r = Call("getaddressutxos", Params1(request));
        if (!on) {
            BOOST_CHECK_EQUAL(r.get_str(), "error: Invalid address");
            continue;
        }
        BOOST_REQUIRE_MESSAGE(r.isArray(), r.write());
        BOOST_REQUIRE_EQUAL(r.size(), 1U);
        BOOST_CHECK_EQUAL(find_value(r[0], "address").get_str(), rqk);
        BOOST_CHECK_EQUAL(find_value(r[0], "txid").get_str(), uint256S("51").GetHex());
        BOOST_CHECK_EQUAL(find_value(r[0], "satoshis").get_int64(), 500);
    }
    fExperimentalInsightExplorer = before;
    fAddressIndex = beforeIndex;
}

BOOST_AUTO_TEST_CASE(rpc_spent_and_block_deltas)
{
    const std::string rqk = MultisigAddress();
    const KeyIO keyIO(Params());
    CMutableTransaction parent = Tx(1, 0);
    parent.vout = {CTxOut(500, Multisig()), CTxOut(600, PQPKH(FALCON))};
    const CTransaction parentTx(parent);
    CMutableTransaction cb = parent;
    cb.vin[0].prevout.SetNull();
    CBlock block;
    block.vtx.push_back(CTransaction(cb));
    BOOST_REQUIRE(block.vtx[0].IsCoinBase());
    for (const bool on : {true, false}) {
        Switches s(on, on);
        const uint160 key = MultisigIndexKey();
        // The input of a spend: the index row says type 5 and the key; the address is read from the parent.
        std::map<uint256, CTransaction> prevTxs = {{parentTx.GetHash(), parentTx}};
        CSpentIndexValue info(uint256S("53"), 0, 9, 500, CScript::P2PQMULTISIG, key);
        CTxDestination dest = SpentInfoDestination(COutPoint(parentTx.GetHash(), 0), info, &prevTxs);
        BOOST_CHECK(dest == (on ? CTxDestination(CPQMultisigID(FALCON, HASH)) : CTxDestination(CNoDestination())));
        // A row that does not match the parent's output names nothing: the other output, another key, type 4.
        BOOST_CHECK(!IsValidDestination(SpentInfoDestination(COutPoint(parentTx.GetHash(), 1), info, &prevTxs)));
        CSpentIndexValue otherKey(uint256S("53"), 0, 9, 500, CScript::P2PQMULTISIG, uint160(std::vector<unsigned char>(20, 1)));
        BOOST_CHECK(!IsValidDestination(SpentInfoDestination(COutPoint(parentTx.GetHash(), 0), otherKey, &prevTxs)));
        CSpentIndexValue asKey(uint256S("53"), 0, 9, 500, CScript::P2PQPKH, key);
        BOOST_CHECK(!IsValidDestination(SpentInfoDestination(COutPoint(parentTx.GetHash(), 0), asKey, &prevTxs)));

        // getblockdeltas: the output's address.
        LOCK(cs_main);
        const UniValue deltas = blockToDeltasJSON(block, chainActive.Tip());
        const UniValue outputs = find_value(find_value(deltas, "deltas")[0], "outputs");
        BOOST_REQUIRE_EQUAL(outputs.size(), 2U);
        if (on) BOOST_CHECK_EQUAL(find_value(outputs[0], "address").get_str(), rqk);
        else BOOST_CHECK(!outputs[0].exists("address"));
        BOOST_CHECK_EQUAL(find_value(outputs[0], "satoshis").get_int64(), 500);
        BOOST_CHECK_EQUAL(find_value(outputs[1], "address").get_str(), keyIO.EncodeDestination(CPQKeyID(FALCON, HASH)));
    }
}

BOOST_AUTO_TEST_CASE(rpc_transparent_pools)
{
    const fs::path dir = fs::temp_directory_path() / fs::unique_path("pq-hooks-pools-%%%%-%%%%");
    const auto ids = [](const UniValue& arr, const char* key) {
        std::vector<std::string> v;
        for (size_t i = 0; i < arr.size(); i++) v.push_back(find_value(arr[i], key).getValStr());
        return v;
    };
    const auto zat = [](const UniValue& arr, const char* key, const std::string& id) -> int64_t {
        for (size_t i = 0; i < arr.size(); i++)
            if (find_value(arr[i], key).getValStr() == id) return find_value(arr[i], "chainValueZat").get_int64();
        return -1;
    };
    const std::vector<std::string> pools = {"transparent_ecc", "transparent_pq", "pq_channel", "vault", "vault_intent"};
    for (const bool on : {true, false}) {
        for (const int bonsaiHeight : {300, NEVER}) {
            Switches s(on, on);
            UpdateRegtestPQFeatures(bonsaiHeight, 0, 0);
            valuepools::Open(dir, true);
            BOOST_REQUIRE(valuepools::IsOpen());
            uint256 hGenesis = Params().GenesisBlock().GetHash(), h1 = uint256S("61");
            CBlockIndex iGenesis, i1;
            iGenesis.phashBlock = &hGenesis;
            iGenesis.nHeight = 0;
            i1.phashBlock = &h1;
            i1.pprev = &iGenesis;
            i1.nHeight = 1;
            CMutableTransaction cb = Tx(1, 0);
            cb.vin[0].prevout.SetNull();
            cb.vout = {CTxOut(500, Multisig()), CTxOut(70, PQPKH(BONSAI)), CTxOut(30, PQPKH(FALCON)), CTxOut(9, CScript() << OP_TRUE)};
            CBlock b1;
            b1.vtx.push_back(CTransaction(cb));
            valuepools::BlockConnected(b1, CBlockUndo(), &i1);
            const UniValue j = valuepools::TransparentPoolsToJSON(&i1, true);
            valuepools::Close();
            BOOST_REQUIRE_MESSAGE(find_value(j, "monitored").get_bool(), j.write());

            std::vector<std::string> expectedPools = pools;
            if (on) expectedPools.push_back("pq_multisig");
            BOOST_CHECK(ids(find_value(j, "pools"), "id") == expectedPools);
            std::vector<std::string> expectedSchemes = {"1", "2"};
            if (on && bonsaiHeight != NEVER) expectedSchemes.push_back("3");
            BOOST_CHECK(ids(find_value(j, "pq_by_scheme"), "pqscheme") == expectedSchemes);
            BOOST_CHECK_EQUAL(zat(find_value(j, "pq_by_scheme"), "pqscheme", "2"), 30);
            if (on) {
                BOOST_CHECK_EQUAL(zat(find_value(j, "pools"), "id", "pq_multisig"), 500);
                BOOST_CHECK_EQUAL(zat(find_value(j, "pools"), "id", "transparent_pq"), 100);
                if (bonsaiHeight != NEVER) {
                    BOOST_CHECK_EQUAL(zat(find_value(j, "pq_by_scheme"), "pqscheme", "3"), 70);
                    BOOST_CHECK_EQUAL(find_value(find_value(j, "pq_by_scheme")[2], "pqschemename").get_str(), "Bonsai");
                }
            } else {
                BOOST_CHECK_EQUAL(zat(find_value(j, "pools"), "id", "transparent_pq"), 30);
            }
        }
    }
    fs::remove_all(dir);
}

BOOST_AUTO_TEST_CASE(rpc_coinbase_template_refusal)
{
    UniValue tmpl(UniValue::VOBJ);
    tmpl.pushKV("previousblockhash", uint256S("71").GetHex());
    tmpl.pushKV("txids", UniValue(UniValue::VARR));
    UniValue params(UniValue::VARR);
    params.push_back(MultisigAddress());
    params.push_back(tmpl);
    for (const bool on : {true, false}) {
        Switches s(on, on);
        BOOST_CHECK_EQUAL(Call("getcoinbasetemplatefor", params).getValStr(),
                          on ? "error: a multisig address cannot receive a coinbase" : "error: Invalid address");
    }
}

// The wallet's key store holds a Falcon key whose hash is the policy hash of the output: the output is still not the
// wallet's to select, and the one-key signer does not sign it.
BOOST_AUTO_TEST_CASE(not_mine_and_not_signed_by_one_key)
{
    CPQKey key;
    BOOST_REQUIRE(key.Set(FALCON, CPQKey::Secret(pq::SeedSize(FALCON), 5)));
    const CPQKeyID id = key.GetID();
    BOOST_REQUIRE_EQUAL((int)id.scheme, (int)FALCON);
    CBasicKeyStore keystore;
    BOOST_REQUIRE(keystore.AddPQKey(key));
    const CScript keyScript = GetScriptForPQKey(id);
    const CScript multisig = CScript() << valtype(id.hash.begin(), id.hash.end()) << OP_2 << OP_CHECKPQMULTISIG;
    CMutableTransaction spend = Tx(1, 0);
    const uint32_t branch = 0x50515231;
    for (const bool on : {true, false}) {
        Switches s(on, on);
        BOOST_CHECK_EQUAL(IsMine(keystore, keyScript), ISMINE_SPENDABLE);
        BOOST_CHECK_EQUAL(IsMine(keystore, multisig), ISMINE_NO);
        BOOST_CHECK_EQUAL(IsMine(keystore, CTxDestination(CPQMultisigID(FALCON, id.hash))), ISMINE_NO);

        const PrecomputedTransactionData txdata(spend, {CTxOut(1000, multisig)});
        SignatureData one;
        BOOST_CHECK(!ProduceSignature(MutableTransactionSignatureCreator(&keystore, &spend, txdata, 0, 1000, SIGHASH_ALL), multisig, one, branch));
        BOOST_CHECK(one.scriptSig.empty());

        // Two partly signed copies: the longer one is kept, as for every form one call cannot combine.
        const SignatureData shorter(CScript() << valtype(10, 1)), longer(CScript() << valtype(10, 2) << valtype(20, 3));
        const BaseSignatureChecker checker;
        BOOST_CHECK(CombineSignatures(multisig, checker, shorter, longer, branch).scriptSig == longer.scriptSig);
        BOOST_CHECK(CombineSignatures(multisig, checker, longer, shorter, branch).scriptSig == longer.scriptSig);
    }
}

BOOST_AUTO_TEST_SUITE_END()
