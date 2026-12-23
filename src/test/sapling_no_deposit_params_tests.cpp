// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Sapling no-deposit (W) chain parameters. This line only: the v4.5.0 line has no nSaplingNoDepositHeight, so
// these cases live outside the byte-identical testnet_params_tests.cpp (qa/yellowback-cross-line.manifest).

#include "chainparams.h"
#include "chainparamsbase.h"
#include "consensus/upgrades.h"
#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

#include <string>
#include <utility>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(sapling_no_deposit_params_tests, BasicTestingSetup)

namespace {
const char* const PROFILES[] = {"fast", "slow", "legacy"};

/** Params(TESTNET) of one profile; the selection goes back to the default (fast) afterwards. */
const CChainParams& TestNet(const std::string& profile)
{
    SelectTestnetProfile(profile);
    const CChainParams& p = Params(CBaseChainParams::TESTNET);
    SelectTestnetProfile(CBaseChainParams::TESTNET_FAST);
    return p;
}
} // namespace

// Sapling no-deposit (PQ-D8, PQ-D13; doc/yugen-node.md): W is compiled for the fast testnet only, at
// 536,224. Mainnet, the slow and legacy profiles and regtest's compiled parameters keep it unset (regtest sets
// it only from -saplingnodepositheight at init). The init.cpp schedule checks hold on the fast testnet.
BOOST_AUTO_TEST_CASE(sapling_no_deposit_height_fast_only)
{
    const int never = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
    const Consensus::Params& fast = TestNet("fast").GetConsensus();
    BOOST_CHECK_EQUAL(fast.nSaplingNoDepositHeight, 536224);
    BOOST_CHECK_EQUAL(fast.nSaplingNoDepositHeight % 16, 0);
    BOOST_CHECK(fast.nPQCoinbaseOnlyHeight != never);
    BOOST_CHECK(fast.nSaplingNoDepositHeight >= fast.nPQCoinbaseOnlyHeight);
    BOOST_CHECK(fast.vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight != never);
    BOOST_CHECK(fast.nSaplingNoDepositHeight >= fast.vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight);
    for (const std::string profile : {"slow", "legacy"}) {
        BOOST_CHECK_EQUAL(TestNet(profile).GetConsensus().nSaplingNoDepositHeight, never);
    }
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::MAIN).GetConsensus().nSaplingNoDepositHeight, never);
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::REGTEST).GetConsensus().nSaplingNoDepositHeight, never);
}

// Cross-line contract rule 1 (doc/yugen-node.md, "Sapling no-deposit"): checkpoints skip transaction
// checks during initial download, so on every network that sets W, the highest checkpoint is below W.
BOOST_AUTO_TEST_CASE(sapling_no_deposit_above_every_checkpoint)
{
    const int never = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
    std::vector<std::pair<std::string, const CChainParams*>> nets = {
        {"main", &Params(CBaseChainParams::MAIN)},
        {"regtest", &Params(CBaseChainParams::REGTEST)},
    };
    for (const char* name : PROFILES) {
        nets.emplace_back("test " + std::string(name), &TestNet(name));
    }
    int withW = 0;
    for (const auto& net : nets) {
        const int w = net.second->GetConsensus().nSaplingNoDepositHeight;
        if (w == never) continue;
        ++withW;
        const auto& cps = net.second->Checkpoints().mapCheckpoints;
        BOOST_REQUIRE(!cps.empty());
        BOOST_CHECK_MESSAGE(cps.rbegin()->first < w,
            net.first << ": highest checkpoint " << cps.rbegin()->first << " is not below W " << w);
    }
    BOOST_CHECK_GE(withW, 1);   // the fast testnet
}

BOOST_AUTO_TEST_SUITE_END()
