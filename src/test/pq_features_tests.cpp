// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The post-quantum features of 6.25.0-beta7 (doc/pqready.md): their heights, IsPQBonsaiActive and its script
// flag, consensus (IsPQFeatureActive) against first use (IsPQFeatureUsable), the start-up refusals, and
// getblockchaininfo.pqfeatures.

#include "chainparams.h"
#include "chainparamsbase.h"
#include "consensus/upgrades.h"
#include "main.h"
#include "net.h"
#include "rpc/server.h"
#include "script/interpreter.h"
#include "test/test_bitcoin.h"
#include "version.h"

#include <boost/test/unit_test.hpp>
#include <univalue.h>

#include <limits>
#include <optional>
#include <string>

std::optional<UniValue> PQFeaturesToJSON(const Consensus::Params& params, int nTipHeight, bool (*built)(PQFeature));
extern bool (*pqFeatureBuiltForInfo)(PQFeature);

BOOST_FIXTURE_TEST_SUITE(pq_features_tests, BasicTestingSetup)

namespace {
const int NEVER = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
const PQFeature ALL[] = {PQFeature::SHARED, PQFeature::MULTISIG, PQFeature::BONSAI};

bool AllBuilt(PQFeature) { return true; }
bool NoneBuilt(PQFeature) { return false; }
bool NotBonsai(PQFeature f) { return f != PQFeature::BONSAI; }

/** Mainnet's parameters with the given heights (PQREADY, Falcon, Bonsai, first use) and peer version. */
Consensus::Params Schedule(int pq, int falcon, int bonsai, int use, int version)
{
    Consensus::Params p = Params(CBaseChainParams::MAIN).GetConsensus();
    p.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = pq;
    p.pqFalconHeight = falcon;
    p.pqBonsaiHeight = bonsai;
    p.nPQFeaturesUseHeight = use;
    p.nPQFeaturesProtocolVersion = version;
    return p;
}
} // namespace

BOOST_AUTO_TEST_CASE(pq_features_heights)
{
    const Consensus::Params p = Schedule(3200000, 3200010, 3200020, 0, 0);
    BOOST_CHECK(PQFeatureHeight(p, PQFeature::SHARED) == std::optional<int>(3200000));
    BOOST_CHECK(PQFeatureHeight(p, PQFeature::MULTISIG) == std::optional<int>(3200010));
    BOOST_CHECK(PQFeatureHeight(p, PQFeature::BONSAI) == std::optional<int>(3200020));
    // Falcon from height 0, as on the public networks: multisig has PQREADY's height.
    BOOST_CHECK(PQFeatureHeight(Schedule(3200000, 0, NEVER, 0, 0), PQFeature::MULTISIG) == std::optional<int>(3200000));
    BOOST_CHECK(!PQFeatureHeight(Schedule(3200000, 0, NEVER, 0, 0), PQFeature::BONSAI).has_value());
    BOOST_CHECK(!PQFeatureHeight(Schedule(3200000, NEVER, 3200000, 0, 0), PQFeature::MULTISIG).has_value());
    for (const PQFeature f : ALL) BOOST_CHECK(!PQFeatureHeight(Schedule(NEVER, 0, 5, 0, 0), f).has_value());

    // A feature is active exactly from its height where it is built, and nowhere where it is not; the
    // first-use height moves Usable alone.
    for (const int use : {0, 3200015, 3200500}) {
        const Consensus::Params q = Schedule(3200000, 3200010, 3200020, use, 270400);
        for (const PQFeature f : ALL) {
            const int from = PQFeatureHeight(q, f).value();
            for (const int h : {from - 1, from, from + 1, 3200014, 3200015, 3200499, 3200500}) {
                BOOST_CHECK_EQUAL(IsPQFeatureActive(q, f, h, AllBuilt), h >= from);
                BOOST_CHECK_EQUAL(IsPQFeatureUsable(q, f, h, AllBuilt), h >= from && h >= use);
                BOOST_CHECK(!IsPQFeatureActive(q, f, h, NoneBuilt));
                BOOST_CHECK(!IsPQFeatureUsable(q, f, h, NoneBuilt));
                BOOST_CHECK_EQUAL(IsPQFeatureActive(q, f, h), IsPQFeatureBuilt(f) && h >= from);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(pq_features_bonsai_flag)
{
    // Bit 14, from pqBonsaiHeight and never below PQREADY; the first-use height does not move it.
    BOOST_CHECK_EQUAL((unsigned int)SCRIPT_VERIFY_PQ_BONSAI, 1U << 14);
    for (const int use : {0, 3200500}) {
        const Consensus::Params p = Schedule(3200000, 0, 3200020, use, 270400);
        const Consensus::Params none = Schedule(3200000, 0, NEVER, use, 270400);
        for (const int h : {3199999, 3200000, 3200019, 3200020, 3200499, 3200500, 4000000}) {
            BOOST_CHECK_EQUAL(IsPQBonsaiActive(p, h), h >= 3200020);
            BOOST_CHECK_EQUAL(GetVaultScriptFlags(h, p) & SCRIPT_VERIFY_PQ_BONSAI, h >= 3200020 ? 1U << 14 : 0U);
            // Every other bit is what it is without a Bonsai height.
            BOOST_CHECK_EQUAL(GetVaultScriptFlags(h, p) & ~SCRIPT_VERIFY_PQ_BONSAI, GetVaultScriptFlags(h, none));
            BOOST_CHECK(!IsPQBonsaiActive(none, h));
        }
    }
    const Consensus::Params early = Schedule(3200000, 0, 5, 0, 0);
    BOOST_CHECK(!IsPQBonsaiActive(early, 3199999));
    BOOST_CHECK(IsPQBonsaiActive(early, 3200000));
    // No network has a Bonsai height compiled in outside the fast testnet.
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::MAIN).GetConsensus().pqBonsaiHeight, NEVER);
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::REGTEST).GetConsensus().pqBonsaiHeight, NEVER);
    for (const std::string profile : {"slow", "legacy"}) {
        SelectTestnetProfile(profile);
        BOOST_CHECK_EQUAL(Params(CBaseChainParams::TESTNET).GetConsensus().pqBonsaiHeight, NEVER);
    }
    SelectTestnetProfile(CBaseChainParams::TESTNET_FAST);
}

BOOST_AUTO_TEST_CASE(pq_features_json)
{
    // Absent on a network without PQREADY.
    BOOST_CHECK(!PQFeaturesToJSON(Params(CBaseChainParams::MAIN).GetConsensus(), 4000000, AllBuilt).has_value());
    // With no feature built the object has the peer minimum alone.
    const Consensus::Params p = Schedule(510400, 0, 510400, 540000, 270400);
    BOOST_CHECK_EQUAL(PQFeaturesToJSON(p, 539998, NoneBuilt).value().write(), "{\"peerminimum\":270400}");
    // The frozen shapes, at the last tip before first use and at the next.
    const std::string before = "{\"peerminimum\":270400,"
        "\"sharedsignatures\":{\"height\":510400,\"useheight\":540000,\"nextblock\":false},"
        "\"multisig\":{\"height\":510400,\"useheight\":540000,\"nextblock\":false,\"maxk\":5,\"maxn\":16},"
        "\"bonsai\":{\"height\":510400,\"useheight\":540000,\"nextblock\":false}}";
    std::string from = before;
    for (size_t at; (at = from.find("false")) != std::string::npos;) from.replace(at, 5, "true");
    BOOST_CHECK_EQUAL(PQFeaturesToJSON(p, 539998, AllBuilt).value().write(), before);
    BOOST_CHECK_EQUAL(PQFeaturesToJSON(p, 539999, AllBuilt).value().write(), from);
    // No Bonsai: not built, or no height on the network. Either way the entry is absent.
    BOOST_CHECK(!PQFeaturesToJSON(p, 539999, NotBonsai).value().exists("bonsai"));
    BOOST_CHECK(PQFeaturesToJSON(p, 539999, NotBonsai).value().exists("multisig"));
    BOOST_CHECK(!PQFeaturesToJSON(Schedule(510400, 0, NEVER, 540000, 270400), 539999, AllBuilt).value().exists("bonsai"));
    // No first-use height: each feature from its own height, and no peer minimum though the version is set.
    BOOST_CHECK_EQUAL(PQFeaturesToJSON(Schedule(510400, 0, 510500, 0, 270400), 510399, AllBuilt).value().write(),
        "{\"peerminimum\":0,"
        "\"sharedsignatures\":{\"height\":510400,\"useheight\":510400,\"nextblock\":true},"
        "\"multisig\":{\"height\":510400,\"useheight\":510400,\"nextblock\":true,\"maxk\":5,\"maxn\":16},"
        "\"bonsai\":{\"height\":510500,\"useheight\":510500,\"nextblock\":false}}");
    // A feature whose own height is above the first-use height starts at its own.
    BOOST_CHECK_EQUAL(PQFeaturesToJSON(Schedule(510400, 0, 550000, 540000, 270400), 0, AllBuilt).value()["bonsai"]["useheight"].get_int(), 550000);
    // nextblock is IsPQFeatureUsable at the next block.
    for (const PQFeature f : ALL) {
        const std::string name = f == PQFeature::SHARED ? "sharedsignatures" : f == PQFeature::MULTISIG ? "multisig" : "bonsai";
        for (const int tip : {510398, 510399, 539998, 539999})
            BOOST_CHECK_EQUAL(PQFeaturesToJSON(p, tip, AllBuilt).value()[name]["nextblock"].get_bool(), IsPQFeatureUsable(p, f, tip + 1, AllBuilt));
    }
}

BOOST_AUTO_TEST_CASE(pq_features_start_refusals)
{
    const std::string bonsai = "The Bonsai height requires PQREADY active at or below it";
    const std::string use = "The first-use height of the post-quantum features requires PQREADY active at or below it";
    const int pq = 3200000;
    BOOST_CHECK(!PQFeatureParamsError(Schedule(NEVER, 0, NEVER, 0, 0)));
    BOOST_CHECK(!PQFeatureParamsError(Schedule(pq, 0, pq, pq, 270400)));
    BOOST_CHECK(!PQFeatureParamsError(Schedule(pq, 0, pq, 0, 270400)));
    BOOST_CHECK_EQUAL(PQFeatureParamsError(Schedule(pq, 0, pq - 1, 0, 0)).value(), bonsai);
    BOOST_CHECK_EQUAL(PQFeatureParamsError(Schedule(NEVER, 0, pq, 0, 0)).value(), bonsai);
    BOOST_CHECK_EQUAL(PQFeatureParamsError(Schedule(pq, 0, NEVER, pq - 1, 0)).value(), use);
    BOOST_CHECK_EQUAL(PQFeatureParamsError(Schedule(pq, 0, NEVER, 1, 0)).value(), use);
    BOOST_CHECK_EQUAL(PQFeatureParamsError(Schedule(NEVER, 0, NEVER, pq, 0)).value(), use);
    // An epoch that asks more than the node advertises: refused, unless the features' version covers it.
    Consensus::Params p = Schedule(pq, 0, NEVER, 0, 0);
    p.vUpgrades[Consensus::UPGRADE_PQREADY].nProtocolVersion = 270400;
    BOOST_CHECK_EQUAL(PQFeatureParamsError(p).value(),
        "The minimum peer protocol version at height 3200000 (270400) is above the version this node advertises (270200)");
    p.nPQFeaturesProtocolVersion = 270400;
    BOOST_CHECK(!PQFeatureParamsError(p));
}

BOOST_AUTO_TEST_CASE(pq_features_peer_minimum_extremes)
{
    const int max = std::numeric_limits<int>::max();
    const Consensus::Params p = Schedule(3200000, 0, NEVER, max, 270400);
    BOOST_CHECK_EQUAL(MinPeerProtoVersionAt(max - 2, p), 270200);
    BOOST_CHECK_EQUAL(MinPeerProtoVersionAt(max - 1, p), 270400);
    BOOST_CHECK_EQUAL(MinPeerProtoVersionAt(max, p), 270400);
}

// getblockchaininfo passes the tip itself: nextblock is about the block after it.
BOOST_FIXTURE_TEST_CASE(pq_features_getblockchaininfo_tip, TestingSetup)
{
    SelectParams(CBaseChainParams::REGTEST);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 1);
    pqFeatureBuiltForInfo = AllBuilt;
    LOCK(cs_main);
    const int tip = chainActive.Height();
    for (const int use : {tip + 1, tip + 2}) {
        UpdateRegtestPQFeatures(NEVER, use, 270400);
        const UniValue info = tableRPC["getblockchaininfo"]->actor(UniValue(UniValue::VARR), false);
        BOOST_CHECK_EQUAL(info["blocks"].get_int(), tip);
        BOOST_CHECK_EQUAL(info["pqfeatures"]["sharedsignatures"]["useheight"].get_int(), use);
        BOOST_CHECK_EQUAL(info["pqfeatures"]["sharedsignatures"]["nextblock"].get_bool(), use == tip + 1);
    }
    pqFeatureBuiltForInfo = IsPQFeatureBuilt;
    UpdateRegtestPQFeatures(NEVER, 0, 0);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, NEVER);
    SelectParams(CBaseChainParams::MAIN);
}

// The fast testnet's first-use height, set at the 6.25.0-beta7 cut (the lead architect, 2026-12-26): above Sapling
// no-deposit (R12), a valid schedule, and the peer minimum 270400 from the tip below it. No other public network
// has one (testnet_params_tests pq_peer_minimum_by_height).
BOOST_AUTO_TEST_CASE(pq_features_fast_testnet_use_height)
{
    SelectTestnetProfile(CBaseChainParams::TESTNET_FAST);
    const Consensus::Params& fast = Params(CBaseChainParams::TESTNET).GetConsensus();
    BOOST_CHECK_EQUAL(fast.nPQFeaturesUseHeight, 543210);
    BOOST_CHECK_EQUAL(fast.nPQFeaturesProtocolVersion, 270400);
    BOOST_CHECK(fast.nPQFeaturesUseHeight > fast.nSaplingNoDepositHeight);
    BOOST_CHECK(!PQFeatureParamsError(fast));
    BOOST_CHECK_EQUAL(MinPeerProtoVersionAt(543208, fast), 270300);
    BOOST_CHECK_EQUAL(MinPeerProtoVersionAt(543209, fast), 270400);
    BOOST_CHECK_EQUAL(MinPeerProtoVersionAt(543210, fast), 270400);
    BOOST_CHECK(IsPQFeatureUsable(fast, PQFeature::SHARED, 543210, AllBuilt));
    BOOST_CHECK(!IsPQFeatureUsable(fast, PQFeature::SHARED, 543209, AllBuilt));
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::MAIN).GetConsensus().nPQFeaturesUseHeight, 0);
}

BOOST_AUTO_TEST_SUITE_END()
