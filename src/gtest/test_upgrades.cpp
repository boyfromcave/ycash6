#include <gtest/gtest.h>

#include "chainparams.h"
#include "consensus/upgrades.h"
#include "primitives/transaction.h"

#include <optional>

class UpgradesTest : public ::testing::Test {
protected:
    void SetUp() override {
    }

    void TearDown() override {
        // Revert to default
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    }
};

TEST_F(UpgradesTest, NetworkUpgradeState) {
    SelectParams(CBaseChainParams::REGTEST);
    const Consensus::Params& params = Params().GetConsensus();

    // Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT
    EXPECT_EQ(
        NetworkUpgradeState(0, params, Consensus::UPGRADE_TESTDUMMY),
        UPGRADE_DISABLED);
    EXPECT_EQ(
        NetworkUpgradeState(1000000, params, Consensus::UPGRADE_TESTDUMMY),
        UPGRADE_DISABLED);

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, Consensus::NetworkUpgrade::ALWAYS_ACTIVE);

    EXPECT_EQ(
        NetworkUpgradeState(0, params, Consensus::UPGRADE_TESTDUMMY),
        UPGRADE_ACTIVE);
    EXPECT_EQ(
        NetworkUpgradeState(1000000, params, Consensus::UPGRADE_TESTDUMMY),
        UPGRADE_ACTIVE);

    int nActivationHeight = 100;
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, nActivationHeight);

    EXPECT_EQ(
        NetworkUpgradeState(0, params, Consensus::UPGRADE_TESTDUMMY),
        UPGRADE_PENDING);
    EXPECT_EQ(
        NetworkUpgradeState(nActivationHeight - 1, params, Consensus::UPGRADE_TESTDUMMY),
        UPGRADE_PENDING);
    EXPECT_EQ(
        NetworkUpgradeState(nActivationHeight, params, Consensus::UPGRADE_TESTDUMMY),
        UPGRADE_ACTIVE);
    EXPECT_EQ(
        NetworkUpgradeState(1000000, params, Consensus::UPGRADE_TESTDUMMY),
        UPGRADE_ACTIVE);
}

TEST_F(UpgradesTest, CurrentEpoch) {
    SelectParams(CBaseChainParams::REGTEST);
    const Consensus::Params& params = Params().GetConsensus();
    auto nBranchId = NetworkUpgradeInfo[Consensus::UPGRADE_TESTDUMMY].nBranchId;

    // Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT
    EXPECT_EQ(CurrentEpoch(0, params), Consensus::BASE_SPROUT);
    EXPECT_EQ(CurrentEpochBranchId(0, params), 0);
    EXPECT_EQ(CurrentEpoch(1000000, params), Consensus::BASE_SPROUT);
    EXPECT_EQ(CurrentEpochBranchId(1000000, params), 0);

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, Consensus::NetworkUpgrade::ALWAYS_ACTIVE);

    EXPECT_EQ(CurrentEpoch(0, params), Consensus::UPGRADE_TESTDUMMY);
    EXPECT_EQ(CurrentEpochBranchId(0, params), nBranchId);
    EXPECT_EQ(CurrentEpoch(1000000, params), Consensus::UPGRADE_TESTDUMMY);
    EXPECT_EQ(CurrentEpochBranchId(1000000, params), nBranchId);

    int nActivationHeight = 100;
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, nActivationHeight);

    EXPECT_EQ(CurrentEpoch(0, params), Consensus::BASE_SPROUT);
    EXPECT_EQ(CurrentEpochBranchId(0, params), 0);
    EXPECT_EQ(CurrentEpoch(nActivationHeight - 1, params), Consensus::BASE_SPROUT);
    EXPECT_EQ(CurrentEpochBranchId(nActivationHeight - 1, params), 0);
    EXPECT_EQ(CurrentEpoch(nActivationHeight, params), Consensus::UPGRADE_TESTDUMMY);
    EXPECT_EQ(CurrentEpochBranchId(nActivationHeight, params), nBranchId);
    EXPECT_EQ(CurrentEpoch(1000000, params), Consensus::UPGRADE_TESTDUMMY);
    EXPECT_EQ(CurrentEpochBranchId(1000000, params), nBranchId);
}

TEST_F(UpgradesTest, IsActivationHeight) {
    SelectParams(CBaseChainParams::REGTEST);
    const Consensus::Params& params = Params().GetConsensus();

    // Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT
    EXPECT_FALSE(IsActivationHeight(-1, params, Consensus::UPGRADE_TESTDUMMY));
    EXPECT_FALSE(IsActivationHeight(0, params, Consensus::UPGRADE_TESTDUMMY));
    EXPECT_FALSE(IsActivationHeight(1, params, Consensus::UPGRADE_TESTDUMMY));
    EXPECT_FALSE(IsActivationHeight(1000000, params, Consensus::UPGRADE_TESTDUMMY));

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, Consensus::NetworkUpgrade::ALWAYS_ACTIVE);

    EXPECT_FALSE(IsActivationHeight(-1, params, Consensus::UPGRADE_TESTDUMMY));
    EXPECT_TRUE(IsActivationHeight(0, params, Consensus::UPGRADE_TESTDUMMY));
    EXPECT_FALSE(IsActivationHeight(1, params, Consensus::UPGRADE_TESTDUMMY));
    EXPECT_FALSE(IsActivationHeight(1000000, params, Consensus::UPGRADE_TESTDUMMY));

    int nActivationHeight = 100;
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, nActivationHeight);

    EXPECT_FALSE(IsActivationHeight(-1, params, Consensus::UPGRADE_TESTDUMMY));
    EXPECT_FALSE(IsActivationHeight(0, params, Consensus::UPGRADE_TESTDUMMY));
    EXPECT_FALSE(IsActivationHeight(1, params, Consensus::UPGRADE_TESTDUMMY));
    EXPECT_FALSE(IsActivationHeight(nActivationHeight - 1, params, Consensus::UPGRADE_TESTDUMMY));
    EXPECT_TRUE(IsActivationHeight(nActivationHeight, params, Consensus::UPGRADE_TESTDUMMY));
    EXPECT_FALSE(IsActivationHeight(nActivationHeight + 1, params, Consensus::UPGRADE_TESTDUMMY));
    EXPECT_FALSE(IsActivationHeight(1000000, params, Consensus::UPGRADE_TESTDUMMY));
}

TEST_F(UpgradesTest, IsActivationHeightForAnyUpgrade) {
    SelectParams(CBaseChainParams::REGTEST);
    const Consensus::Params& params = Params().GetConsensus();

    // Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT
    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(-1, params));
    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(0, params));
    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(1, params));
    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(1000000, params));

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, Consensus::NetworkUpgrade::ALWAYS_ACTIVE);

    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(-1, params));
    EXPECT_TRUE(IsActivationHeightForAnyUpgrade(0, params));
    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(1, params));
    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(1000000, params));

    int nActivationHeight = 100;
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, nActivationHeight);

    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(-1, params));
    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(0, params));
    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(1, params));
    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(nActivationHeight - 1, params));
    EXPECT_TRUE(IsActivationHeightForAnyUpgrade(nActivationHeight, params));
    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(nActivationHeight + 1, params));
    EXPECT_FALSE(IsActivationHeightForAnyUpgrade(1000000, params));
}

TEST_F(UpgradesTest, NextEpoch) {
    SelectParams(CBaseChainParams::REGTEST);
    const Consensus::Params& params = Params().GetConsensus();

    // Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT
    EXPECT_EQ(NextEpoch(-1, params), std::nullopt);
    EXPECT_EQ(NextEpoch(0, params), std::nullopt);
    EXPECT_EQ(NextEpoch(1, params), std::nullopt);
    EXPECT_EQ(NextEpoch(1000000, params), std::nullopt);

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, Consensus::NetworkUpgrade::ALWAYS_ACTIVE);

    EXPECT_EQ(NextEpoch(-1, params), std::nullopt);
    EXPECT_EQ(NextEpoch(0, params), std::nullopt);
    EXPECT_EQ(NextEpoch(1, params), std::nullopt);
    EXPECT_EQ(NextEpoch(1000000, params), std::nullopt);

    int nActivationHeight = 100;
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, nActivationHeight);

    EXPECT_EQ(NextEpoch(-1, params), std::nullopt);
    EXPECT_EQ(NextEpoch(0, params), static_cast<int>(Consensus::UPGRADE_TESTDUMMY));
    EXPECT_EQ(NextEpoch(1, params), static_cast<int>(Consensus::UPGRADE_TESTDUMMY));
    EXPECT_EQ(NextEpoch(nActivationHeight - 1, params), static_cast<int>(Consensus::UPGRADE_TESTDUMMY));
    EXPECT_EQ(NextEpoch(nActivationHeight, params), std::nullopt);
    EXPECT_EQ(NextEpoch(nActivationHeight + 1, params), std::nullopt);
    EXPECT_EQ(NextEpoch(1000000, params), std::nullopt);
}

TEST_F(UpgradesTest, NextActivationHeight) {
    SelectParams(CBaseChainParams::REGTEST);
    const Consensus::Params& params = Params().GetConsensus();

    // Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT
    EXPECT_EQ(NextActivationHeight(-1, params), std::nullopt);
    EXPECT_EQ(NextActivationHeight(0, params), std::nullopt);
    EXPECT_EQ(NextActivationHeight(1, params), std::nullopt);
    EXPECT_EQ(NextActivationHeight(1000000, params), std::nullopt);

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, Consensus::NetworkUpgrade::ALWAYS_ACTIVE);

    EXPECT_EQ(NextActivationHeight(-1, params), std::nullopt);
    EXPECT_EQ(NextActivationHeight(0, params), std::nullopt);
    EXPECT_EQ(NextActivationHeight(1, params), std::nullopt);
    EXPECT_EQ(NextActivationHeight(1000000, params), std::nullopt);

    int nActivationHeight = 100;
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_TESTDUMMY, nActivationHeight);

    EXPECT_EQ(NextActivationHeight(-1, params), std::nullopt);
    EXPECT_EQ(NextActivationHeight(0, params), nActivationHeight);
    EXPECT_EQ(NextActivationHeight(1, params), nActivationHeight);
    EXPECT_EQ(NextActivationHeight(nActivationHeight - 1, params), nActivationHeight);
    EXPECT_EQ(NextActivationHeight(nActivationHeight, params), std::nullopt);
    EXPECT_EQ(NextActivationHeight(nActivationHeight + 1, params), std::nullopt);
    EXPECT_EQ(NextActivationHeight(1000000, params), std::nullopt);
}

// Yugen (doc/yugen-node.md, activation): branch id 0x59474e30 after Vault, no height on mainnet, regtest
// or the slow and legacy testnet profiles; the fast testnet only at 513,488 (6.23.0-beta5, #170,
// doc/yugen-release.md). Distinct from every other branch id and from Zcash NU7's 0x77190ad9.
TEST(YugenUpgrade, BranchIdAndNoPublicHeight) {
    EXPECT_EQ(NetworkUpgradeInfo[Consensus::UPGRADE_YUGEN].nBranchId, 0x59474e30u);
    EXPECT_EQ(Consensus::UPGRADE_YUGEN, Consensus::UPGRADE_VAULT + 1);
    for (int idx = Consensus::BASE_SPROUT; idx < Consensus::MAX_NETWORK_UPGRADES; idx++) {
        if (idx != Consensus::UPGRADE_YUGEN) {
            EXPECT_NE(NetworkUpgradeInfo[idx].nBranchId, 0x59474e30u);
        }
    }
    EXPECT_NE(0x59474e30u, 0x77190ad9u);
    for (auto [net, profile] : std::vector<std::pair<std::string, std::string>>{
             {CBaseChainParams::MAIN, ""}, {CBaseChainParams::TESTNET, CBaseChainParams::TESTNET_SLOW},
             {CBaseChainParams::TESTNET, CBaseChainParams::TESTNET_LEGACY}, {CBaseChainParams::REGTEST, ""}}) {
        if (!profile.empty()) SelectTestnetProfile(profile);
        SelectParams(net);
        const auto& params = Params().GetConsensus();
        EXPECT_EQ(params.vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight,
                  Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) << net << " " << profile;
        EXPECT_EQ(NetworkUpgradeState(5000000, params, Consensus::UPGRADE_YUGEN), UPGRADE_DISABLED) << net << " " << profile;
    }
    // The fast testnet: Yugen at 513,488.
    SelectTestnetProfile(CBaseChainParams::TESTNET_FAST);
    SelectParams(CBaseChainParams::TESTNET);
    EXPECT_EQ(Params().GetConsensus().vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight, 513488);
    EXPECT_EQ(NetworkUpgradeState(513487, Params().GetConsensus(), Consensus::UPGRADE_YUGEN), UPGRADE_PENDING);
    EXPECT_EQ(NetworkUpgradeState(513488, Params().GetConsensus(), Consensus::UPGRADE_YUGEN), UPGRADE_ACTIVE);
    // Previous epoch of Yugen is Vault's.
    SelectParams(CBaseChainParams::REGTEST);
    EXPECT_EQ(PrevEpochBranchId(0x59474e30, Params().GetConsensus()), 0x6d5b7a31u);
    EXPECT_NE(YUGEN_VERSION_GROUP_ID, SAPLING_VERSION_GROUP_ID);
    EXPECT_NE(YUGEN_VERSION_GROUP_ID, ZIP225_VERSION_GROUP_ID);
    EXPECT_NE(YUGEN_VERSION_GROUP_ID, 0xD884B698u);   // Zcash v6 (zakura-chain)
}

// PQREADY: the upgrade slot directly before Vault that carries the post-quantum transparent signatures.
TEST(PQReadyUpgrade, SlotOrderAndBranchIds) {
    EXPECT_EQ(Consensus::UPGRADE_PQREADY, Consensus::UPGRADE_SHADOW + 1);
    EXPECT_EQ(Consensus::UPGRADE_VAULT, Consensus::UPGRADE_PQREADY + 1);
    EXPECT_EQ(Consensus::UPGRADE_YUGEN, Consensus::UPGRADE_VAULT + 1);
    EXPECT_EQ(NetworkUpgradeInfo[Consensus::UPGRADE_PQREADY].nBranchId, PQREADY_BRANCH_ID);
    EXPECT_EQ(PQREADY_BRANCH_ID, 0x50515231u);
    EXPECT_EQ(NetworkUpgradeInfo[Consensus::UPGRADE_PQREADY].strName, "PQReady");
    EXPECT_TRUE(IsConsensusBranchId(PQREADY_BRANCH_ID));
    // No other slot, no shadow-fork ID, no Zcash ID for a renumbered upgrade, and neither proposed NU7 value.
    for (uint32_t id : {PQREADY_BRANCH_ID, SLOW_PQREADY_BRANCH_ID}) {
        for (int idx = Consensus::BASE_SPROUT; idx < Consensus::MAX_NETWORK_UPGRADES; idx++) {
            if (idx != Consensus::UPGRADE_PQREADY) {
                EXPECT_NE(NetworkUpgradeInfo[idx].nBranchId, id) << idx;
            }
        }
        for (uint32_t other : {SLOW_SHADOW_BRANCH_ID, SLOW_VAULT_BRANCH_ID, LEGACY_SHADOW_BRANCH_ID,
                               0x2bb40e60u, 0xf5b9230bu, 0xe9ff75a6u, 0xc2d6d0b4u, 0x77190ad8u, 0x77190ad9u}) {
            EXPECT_NE(id, other);
        }
    }
    EXPECT_NE(PQREADY_BRANCH_ID, SLOW_PQREADY_BRANCH_ID);

    // Heights: none on mainnet, regtest, slow or legacy; the fast testnet has the recorded Vault height.
    // slow signs under its own ID.
    for (auto [net, profile] : std::vector<std::pair<std::string, std::string>>{
             {CBaseChainParams::MAIN, ""}, {CBaseChainParams::TESTNET, CBaseChainParams::TESTNET_SLOW},
             {CBaseChainParams::TESTNET, CBaseChainParams::TESTNET_LEGACY}, {CBaseChainParams::REGTEST, ""}}) {
        if (!profile.empty()) SelectTestnetProfile(profile);
        SelectParams(net);
        const auto& params = Params().GetConsensus();
        EXPECT_EQ(params.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight,
                  Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) << net << " " << profile;
        EXPECT_EQ(params.vUpgrades[Consensus::UPGRADE_PQREADY].nProtocolVersion, 270200) << net << " " << profile;
        EXPECT_EQ(NetworkBranchId(Consensus::UPGRADE_PQREADY, params),
                  profile == CBaseChainParams::TESTNET_SLOW ? SLOW_PQREADY_BRANCH_ID : PQREADY_BRANCH_ID) << net << " " << profile;
    }
    SelectTestnetProfile(CBaseChainParams::TESTNET_FAST);
    SelectParams(CBaseChainParams::TESTNET);
    {
        const auto& fast = Params().GetConsensus();
        EXPECT_EQ(fast.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight, 510400);
        EXPECT_EQ(fast.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight, 510400);
        // One height: the epoch is Vault's from the first block, and PQREADY's ID is in force at no height.
        EXPECT_EQ(CurrentEpochBranchId(510399, fast), NetworkUpgradeInfo[Consensus::UPGRADE_CANOPY].nBranchId);
        EXPECT_EQ(CurrentEpochBranchId(510400, fast), 0x6d5b7a31u);
        EXPECT_EQ(CurrentEpochBranchId(513487, fast), 0x6d5b7a31u);
        EXPECT_EQ(CurrentEpochBranchId(513488, fast), 0x59474e30u);
        EXPECT_EQ(PrevEpochBranchId(0x6d5b7a31, fast), NetworkUpgradeInfo[Consensus::UPGRADE_CANOPY].nBranchId);
        EXPECT_TRUE(fast.NetworkUpgradeActive(510400, Consensus::UPGRADE_PQREADY));
        EXPECT_FALSE(fast.NetworkUpgradeActive(510399, Consensus::UPGRADE_PQREADY));
    }
    SelectParams(CBaseChainParams::REGTEST);
}

TEST(PQReadyUpgrade, EpochAndPrevEpochWalk) {
    SelectParams(CBaseChainParams::REGTEST);
    const uint32_t CANOPY = NetworkUpgradeInfo[Consensus::UPGRADE_CANOPY].nBranchId;
    const uint32_t VAULT = 0x6d5b7a31, YUGEN = 0x59474e30;
    auto schedule = [](int pq, int vault, int yugen) {
        Consensus::Params p = Params().GetConsensus();
        for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_YCASH,
                         Consensus::UPGRADE_BLOSSOM, Consensus::UPGRADE_HEARTWOOD, Consensus::UPGRADE_CANOPY}) {
            p.vUpgrades[idx].nActivationHeight = 1;
        }
        p.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = pq;
        p.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight = vault;
        p.vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight = yugen;
        return p;
    };
    const int NONE = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;

    // One after the other, with gaps 1 and 10: each epoch has its own ID, and the previous epoch of each is
    // its neighbour (NU5..NU6.2 and Shadow, which have no height, are passed over).
    for (int gap : {1, 10}) {
        const Consensus::Params p = schedule(100, 100 + gap, 300);
        EXPECT_EQ(CurrentEpochBranchId(99, p), CANOPY);
        EXPECT_EQ(CurrentEpoch(100, p), Consensus::UPGRADE_PQREADY);
        EXPECT_EQ(CurrentEpochBranchId(100, p), PQREADY_BRANCH_ID);
        EXPECT_EQ(CurrentEpochBranchId(100 + gap - 1, p), PQREADY_BRANCH_ID);
        EXPECT_EQ(CurrentEpochBranchId(100 + gap, p), VAULT);
        EXPECT_EQ(CurrentEpochBranchId(299, p), VAULT);
        EXPECT_EQ(CurrentEpochBranchId(300, p), YUGEN);
        EXPECT_EQ(PrevEpochBranchId(PQREADY_BRANCH_ID, p), CANOPY);
        EXPECT_EQ(PrevEpochBranchId(VAULT, p), PQREADY_BRANCH_ID);
        EXPECT_EQ(PrevEpochBranchId(YUGEN, p), VAULT);
        EXPECT_TRUE(IsActivationHeight(100, p, Consensus::UPGRADE_PQREADY));
        EXPECT_EQ(NextActivationHeight(99, p), 100);
        EXPECT_EQ(NextActivationHeight(100, p), 100 + gap);
    }
    // One height for both: the epoch is Vault's, the PQREADY ID is in force at no height, and Vault's
    // previous epoch is Canopy (a Canopy-signed transaction at the boundary is old-consensus-branch-id).
    {
        const Consensus::Params p = schedule(100, 100, 300);
        EXPECT_EQ(CurrentEpochBranchId(99, p), CANOPY);
        EXPECT_EQ(CurrentEpoch(100, p), Consensus::UPGRADE_VAULT);
        for (int h = 0; h < 400; h++) {
            EXPECT_NE(CurrentEpochBranchId(h, p), PQREADY_BRANCH_ID) << h;
        }
        EXPECT_EQ(PrevEpochBranchId(VAULT, p), CANOPY);
        EXPECT_EQ(PrevEpochBranchId(YUGEN, p), VAULT);
        EXPECT_TRUE(p.NetworkUpgradeActive(100, Consensus::UPGRADE_PQREADY));
        EXPECT_TRUE(p.NetworkUpgradeActive(100, Consensus::UPGRADE_VAULT));
    }
    // PQREADY alone.
    {
        const Consensus::Params p = schedule(100, NONE, NONE);
        EXPECT_EQ(CurrentEpochBranchId(1000000, p), PQREADY_BRANCH_ID);
        EXPECT_EQ(PrevEpochBranchId(PQREADY_BRANCH_ID, p), CANOPY);
        EXPECT_FALSE(p.NetworkUpgradeActive(1000000, Consensus::UPGRADE_VAULT));
        EXPECT_EQ(NextActivationHeight(100, p), std::nullopt);
    }
    // A network with its own IDs (testnet-yb-slow): the walk answers in that network's IDs.
    {
        Consensus::Params p = schedule(100, 110, NONE);
        p.vUpgrades[Consensus::UPGRADE_PQREADY].nBranchId = SLOW_PQREADY_BRANCH_ID;
        p.vUpgrades[Consensus::UPGRADE_VAULT].nBranchId = SLOW_VAULT_BRANCH_ID;
        EXPECT_EQ(CurrentEpochBranchId(105, p), SLOW_PQREADY_BRANCH_ID);
        EXPECT_EQ(CurrentEpochBranchId(110, p), SLOW_VAULT_BRANCH_ID);
        EXPECT_EQ(PrevEpochBranchId(SLOW_VAULT_BRANCH_ID, p), SLOW_PQREADY_BRANCH_ID);
        EXPECT_EQ(PrevEpochBranchId(SLOW_PQREADY_BRANCH_ID, p), CANOPY);
        EXPECT_TRUE(IsConsensusBranchId(SLOW_PQREADY_BRANCH_ID, p));
    }
}
