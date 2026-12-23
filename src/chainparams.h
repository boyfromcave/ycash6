// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2016-2025 The Zcash developers
// Copyright (c) 2019-present The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_CHAINPARAMS_H
#define BITCOIN_CHAINPARAMS_H

#include "chainparamsbase.h"
#include "consensus/params.h"
#include "primitives/block.h"
#include "protocol.h"

#include <vector>

#include <rust/bridge.h>

struct CDNSSeedData {
    std::string name, host;
    CDNSSeedData(const std::string &strName, const std::string &strHost) : name(strName), host(strHost) {}
};

struct SeedSpec6 {
    uint8_t addr[16];
    uint16_t port;
};

typedef std::map<int, uint256> MapCheckpoints;

struct CCheckpointData {
    MapCheckpoints mapCheckpoints;
    int64_t nTimeLastCheckpoint;
    int64_t nTransactionsLastCheckpoint;
    double fTransactionsPerDay;
};

/**
 * CChainParams defines various tweakable parameters of a given instance of the
 * Bitcoin system. There are three: the main network on which people trade goods
 * and services, the public test network which gets reset from time to time and
 * a regression test mode which is intended for private networks only. It has
 * minimal difficulty to ensure that blocks can be found instantly.
 */
class CChainParams: public KeyConstants
{
public:
    const Consensus::Params& GetConsensus() const { return consensus; }

    /// Whether a transaction built for `nHeight` should be proved against the fixed
    /// (NU6.2-onward) Orchard circuit rather than the historical (insecure) one.
    ///
    /// On testnet and regtest, it follows NU6.2 activation (on regtest so that tests can
    /// reconstruct pre-NU6.2 Orchard history; on testnet because the emergency soft fork
    /// to disable Orchard will not activate until NU6.2). On mainnet, the fixed Orchard
    /// circuit is used unconditionally: we know that the emergency soft fork has already
    /// activated on mainnet, and this makes it easier to reason about the behaviour during
    /// sync or when eclipsed.
    bool UseFixedCircuitForProving(int nHeight) const {
        return NetworkIDString() == CBaseChainParams::MAIN ||
               GetConsensus().NetworkUpgradeActive(nHeight, Consensus::UPGRADE_NU6_2);
    }
    const rust::Box<consensus::Network> RustNetwork() const {
        return consensus::network(
            NetworkIDString(),
            consensus.vUpgrades[Consensus::UPGRADE_OVERWINTER].nActivationHeight,
            consensus.vUpgrades[Consensus::UPGRADE_SAPLING].nActivationHeight,
            consensus.vUpgrades[Consensus::UPGRADE_YCASH].nActivationHeight,
            consensus.vUpgrades[Consensus::UPGRADE_BLOSSOM].nActivationHeight,
            consensus.vUpgrades[Consensus::UPGRADE_HEARTWOOD].nActivationHeight,
            consensus.vUpgrades[Consensus::UPGRADE_CANOPY].nActivationHeight,
            consensus.vUpgrades[Consensus::UPGRADE_NU5].nActivationHeight,
            consensus.vUpgrades[Consensus::UPGRADE_NU6].nActivationHeight,
            consensus.vUpgrades[Consensus::UPGRADE_NU6_1].nActivationHeight,
            consensus.vUpgrades[Consensus::UPGRADE_NU6_2].nActivationHeight,
            consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight,
            consensus.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight,
            consensus.vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight);
    }
    const CMessageHeader::MessageStartChars& MessageStart() const { return pchMessageStart; }
    int GetDefaultPort() const { return nDefaultPort; }

    CAmount SproutValuePoolCheckpointHeight() const { return nSproutValuePoolCheckpointHeight; }
    CAmount SproutValuePoolCheckpointBalance() const { return nSproutValuePoolCheckpointBalance; }
    uint256 SproutValuePoolCheckpointBlockHash() const { return hashSproutValuePoolCheckpointBlock; }
    int ChainSupplyCheckpointHeight() const { return nChainSupplyCheckpointHeight; }
    CAmount ChainSupplyCheckpointTotalSupply() const { return nChainSupplyCheckpointTotalSupply; }
    CAmount ChainSupplyCheckpointTransparentValue() const { return nChainSupplyCheckpointTransparentValue; }
    CAmount ChainSupplyCheckpointSproutValue() const { return nChainSupplyCheckpointSproutValue; }
    CAmount ChainSupplyCheckpointSaplingValue() const { return nChainSupplyCheckpointSaplingValue; }
    CAmount ChainSupplyCheckpointOrchardValue() const { return nChainSupplyCheckpointOrchardValue; }
    uint256 ChainSupplyCheckpointBlockHash() const { return hashChainSupplyCheckpointBlock; }
    /**
     * When true, the turnstile checks defined by ZIP 209 are enforced in
     * `ConnectBlock`. Always true on mainnet and testnet (these are consensus
     * rules). On regtest, defaults to false (so that regtest tests can
     * construct chains that don't satisfy the turnstile invariants without
     * being rejected) and is enabled only when `-developersetpoolsizezero` is
     * set, allowing turnstile violations to be exercised by tests and developer
     * debugging.
     */
    bool ZIP209Enabled() const { return fZIP209Enabled; }
    /**
     * Regtest-only: when true, the supply consistency check in `ConnectBlock`
     * skips on blocks where chain supply tracking fields (`nChainTotalSupply`,
     * `nChainTransparentValue`) are missing, instead of aborting the node with
     * a "reindex required" message. This is needed only by tests that use the
     * `sprout` regtest cache, which was generated by a zcashd version older
     * than `TRANSPARENT_VALUE_VERSION`. The flag is set via
     * `-regtestallowlegacychainsupplydata` and is rejected outside regtest.
     */
    bool RegTestAllowLegacyChainSupplyData() const { return fRegTestAllowLegacyChainSupplyData; }
    bool RequireWalletBackup() const { return fRequireWalletBackup; }

    const CBlock& GenesisBlock() const { return genesis; }
    /** Make miner wait to have peers to avoid wasting work */
    bool MiningRequiresPeers() const { return fMiningRequiresPeers; }
    /** Default value for -checkmempool and -checkblockindex argument */
    bool DefaultConsistencyChecks() const { return fDefaultConsistencyChecks; }
    /** Policy: Filter transactions that do not match well-defined patterns */
    bool RequireStandard() const { return fRequireStandard; }
    int64_t PruneAfterHeight() const { return nPruneAfterHeight; }
    std::string CurrencyUnits() const { return strCurrencyUnits; }
    /** Make miner stop after a block is found. In RPC, don't return until nGenProcLimit blocks are generated */
    bool MineBlocksOnDemand() const { return fMineBlocksOnDemand; }
    /** In the future use NetworkIDString() for RPC fields */
    bool TestnetToBeDeprecatedFieldRPC() const { return fTestnetToBeDeprecatedFieldRPC; }
    const std::vector<CDNSSeedData>& DNSSeeds() const { return vSeeds; }
    /** Return the BIP70 network string (main, test or regtest) */
    std::string NetworkIDString() const {
        return keyConstants.NetworkIDString();
    }
    /** The testnet profile (fast, slow or legacy; testnet plan T-14) on "test", empty on main and regtest. */
    const std::string& TestnetProfile() const { return strTestnetProfile; }
    /** Return the BIP44 coin type for addresses created by the zcashd embedded wallet. */
    uint32_t BIP44CoinType() const {
        return keyConstants.BIP44CoinType();
    }
    const std::vector<unsigned char>& Base58Prefix(Base58Type type) const {
        return keyConstants.Base58Prefix(type);
    }
    const std::string& Bech32HRP(Bech32Type type) const {
        return keyConstants.Bech32HRP(type);
    }
    const std::string& Bech32mHRP(Bech32mType type) const {
        return keyConstants.Bech32mHRP(type);
    }
    const std::vector<SeedSpec6>& FixedSeeds() const { return vFixedSeeds; }
    const CCheckpointData& Checkpoints() const { return checkpointData; }
    /** Return the founder's reward address and script for a given block height */
    std::string GetFoundersRewardAddressAtHeight(int height) const;
    CScript GetFoundersRewardScriptAtHeight(int height) const;
    std::string GetFoundersRewardAddressAtIndex(int i) const;
    /** Pre-fork (Zcash-era) founders reward address re-encoded under the
     *  Ycash canonical prefixes. */
    std::string GetZcashFoundersRewardAddressAtIndex(int i) const;
    /** Post-fork Ycash Development Fund address (already canonical). */
    std::string GetYcashFoundersRewardAddressAtIndex(int i) const;
    /** Last height at which the YDF (Ycash Development Fund) mandate applies. */
    int GetYdfMandateEndHeight() const { return nYdfMandateEndHeight; }
    /**
     * Return the Equihash (N, K) parameters in effect at the given block
     * height. Walks back from CurrentEpoch(nHeight) through the
     * NetworkUpgradeInfo table to the most recent upgrade that recorded a
     * non-zero override; falls back to the chainparams default (used at
     * genesis) if none is found.
     */
    unsigned int EquihashN(int nHeight) const;
    unsigned int EquihashK(int nHeight) const;
    /** Enforce coinbase consensus rule in regtest mode */
    void SetRegTestCoinbaseMustBeShielded() { consensus.fCoinbaseMustBeShielded = true; }
protected:
    CChainParams() {}

    Consensus::Params consensus;
    CMessageHeader::MessageStartChars pchMessageStart;
    int nDefaultPort = 0;
    uint64_t nPruneAfterHeight = 0;
    std::vector<CDNSSeedData> vSeeds;
    CBaseKeyConstants keyConstants;
    std::string strCurrencyUnits;
    CBlock genesis;
    std::vector<SeedSpec6> vFixedSeeds;
    bool fMiningRequiresPeers = false;
    bool fDefaultConsistencyChecks = false;
    bool fRequireStandard = false;
    bool fMineBlocksOnDemand = false;
    bool fTestnetToBeDeprecatedFieldRPC = false;
    std::string strTestnetProfile;
    CCheckpointData checkpointData;
    std::vector<std::string> vFoundersRewardAddress;
    /** Post-fork Ycash Development Fund addresses, cycled monthly via
     *  modulo of vYcashFoundersRewardAddress.size() once exhausted. */
    std::vector<std::string> vYcashFoundersRewardAddress;
    int nYdfMandateEndHeight = 0;
    /**
     * The key constants vFoundersRewardAddress and vYcashFoundersRewardAddress are written in, when
     * they are not this network's own: the testnet shadow fork keeps mainnet's founders-reward and
     * YDF addresses (its copied mainnet blocks must still validate) while it displays testnet
     * prefixes. Unset on every other network.
     */
    std::optional<CBaseKeyConstants> foundersRewardKeyConstants;
    const KeyConstants& FoundersRewardKeyConstants() const {
        if (foundersRewardKeyConstants) return *foundersRewardKeyConstants;
        return *this;
    }

    CAmount nSproutValuePoolCheckpointHeight = 0;
    CAmount nSproutValuePoolCheckpointBalance = 0;
    uint256 hashSproutValuePoolCheckpointBlock;
    int nChainSupplyCheckpointHeight = 0;
    CAmount nChainSupplyCheckpointTotalSupply = 0;
    CAmount nChainSupplyCheckpointTransparentValue = 0;
    CAmount nChainSupplyCheckpointSproutValue = 0;
    CAmount nChainSupplyCheckpointSaplingValue = 0;
    CAmount nChainSupplyCheckpointOrchardValue = 0;
    uint256 hashChainSupplyCheckpointBlock;
    bool fZIP209Enabled = false;
    bool fRegTestAllowLegacyChainSupplyData = false;
    // Whether the wallet refuses to generate new addresses until the user has
    // confirmed the mnemonic backup via walletconfirmbackup / ycashd-wallet-tool.
    // Ycash defaults this to false on every network: closed-source exchange and
    // explorer software does not implement the backup-acknowledgement step, and
    // an old pre-mnemonic wallet.dat that ends up with an auto-generated phrase
    // it has no reason to back up would otherwise be blocked from issuing
    // deposit addresses. Operators who want strict behavior can pass
    // `-walletrequirebackup=1`. The has_external_imports flag in getwalletinfo
    // still surfaces the partial-backup hazard separately.
    bool fRequireWalletBackup = false;
};

/**
 * Return the currently selected parameters. This won't change after app
 * startup, except for unit tests.
 */
const CChainParams &Params();

/**
 * @returns CChainParams for the given BIP70 chain name; for "test", the selected testnet profile's
 * (SelectTestnetProfile, chainparamsbase.h).
 */
const CChainParams& Params(const std::string& chain);

/**
 * Sets the params returned by Params() to those for the given BIP70 chain name.
 * @throws std::runtime_error when the chain is not supported.
 */
void SelectParams(const std::string& chain);

/**
 * Allows modifying the network upgrade regtest parameters.
 */
void UpdateNetworkUpgradeParameters(Consensus::UpgradeIndex idx, int nActivationHeight);

/**
 * Allows modifying the two heights of the PQREADY coinbase rule on regtest
 * (Consensus::Params::nPQCoinbaseHeight, nPQCoinbaseOnlyHeight; init.cpp reads -pqcoinbaseheight
 * and -pqcoinbaseonlyheight).
 */
void UpdateRegtestPQCoinbaseHeights(int step1Height, int step2Height);

/**
 * Allows modifying the Sapling-no-deposit height on regtest
 * (Consensus::Params::nSaplingNoDepositHeight; init.cpp reads -saplingnodepositheight).
 */
void UpdateRegtestSaplingNoDepositHeight(int height);

/**
 * Allows modifying the beta7 post-quantum feature parameters on regtest (Consensus::Params::pqBonsaiHeight,
 * nPQFeaturesUseHeight, nPQFeaturesProtocolVersion; init.cpp reads -pqbonsaiheight, -pqfeaturesuseheight
 * and -pqfeaturesprotocolversion).
 */
void UpdateRegtestPQFeatures(int bonsaiHeight, int useHeight, int protocolVersion);

/**
 * Yugen's pool cap schedule (Consensus::Params::vYugenPoolCap) from -yugentestvaluecap's form
 * <zat>[,<height>:<zat>...]; false if malformed or not a well-formed schedule (yugen::CapScheduleValid).
 */
bool ParseYugenPoolCap(const std::string& arg, std::vector<std::pair<int, int64_t>>& schedule);
/** Regtest only, for tests: replaces the schedule (the caller passes a well-formed one). */
void UpdateRegtestYugenPoolCap(const std::vector<std::pair<int, int64_t>>& schedule);

void UpdateRegtestPow(
    int64_t nPowMaxAdjustDown,
    int64_t nPowMaxAdjustUp,
    uint256 powLimit,
    bool noRetargeting);

/**
 * Allows modifying the regtest temporary Orchard disabling soft fork height.
 * The soft fork itself never fires on Ycash (NU5 has NO_ACTIVATION_HEIGHT),
 * but the implementation and its regtest test-utility callers (util/test.cpp)
 * are carried from upstream, so the declaration must remain.
 */
void UpdateRegtestTemporaryOrchardDisablingSoftForkHeight(int nHeight);

#endif // BITCOIN_CHAINPARAMS_H
