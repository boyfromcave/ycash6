// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2016-2023 The Zcash developers
// Copyright (c) 2019-present The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include <script/script.h>
#include <amount.h>
#include "uint256.h"
#include "key_constants.h"
#include "primitives/yugen.h"
#include <zcash/address/sapling.hpp>

#include <optional>
#include <variant>

namespace Consensus {

// Early declaration to ensure it is accessible.
struct Params;

/**
 * Index into Params.vUpgrades and NetworkUpgradeInfo
 *
 * Being array indices, these MUST be numbered consecutively.
 *
 * The order of these indices MUST match the order of the upgrades on-chain, as
 * several functions depend on the enum being sorted.
 */
enum UpgradeIndex : uint32_t {
    // Sprout must be first
    BASE_SPROUT,
    UPGRADE_TESTDUMMY,
    UPGRADE_OVERWINTER,
    UPGRADE_SAPLING,
    UPGRADE_YCASH,
    UPGRADE_BLOSSOM,
    UPGRADE_HEARTWOOD,
    UPGRADE_CANOPY,
    UPGRADE_NU5,
    // NU6 / NU6.1 are Zcash funding-stream plumbing (ZIP-1015 / ZIP-2001 /
    // ZIP-2002 lockbox + disbursement). Ycash no longer diverts any portion
    // of the block subsidy to a development fund -- the YDF mandate has
    // ended and miners keep the full subsidy -- so there is no funding
    // pipeline for these upgrades to manage and they will never activate.
    // Entries are kept as NO_ACTIVATION_HEIGHT placeholders to preserve the
    // upgrade enum ordering shared with upstream tooling.
    UPGRADE_NU6,
    UPGRADE_NU6_1,
    UPGRADE_NU6_2,
    // The testnet shadow fork (docs/plans/yellowback-testnet-shadow-fork-plan.md): testnet-yb-slow and
    // testnet-legacy copy mainnet through H_S and activate this at H_S + 1. It changes no rule but the
    // branch ID (each network's own, NetworkUpgrade::nBranchId) and the one-time difficulty reset
    // (pow.cpp). Mainnet and regtest never set a height for it.
    UPGRADE_SHADOW,
    // PQREADY: the post-quantum transparent signatures (OP_CHECKPQSIG, both schemes; TX_PQPKH,
    // TX_PQCHANNEL and their addresses), which rode UPGRADE_VAULT until the split. Directly before
    // Vault: Vault requires it at or below its own height, and where the two share a height the
    // epoch is Vault's (CurrentEpoch() takes the highest active index), so this slot's branch ID
    // is then in force at no height. Like Vault it activates without NU5.
    UPGRADE_PQREADY,
    // Ycash vault primitive (docs/plans/yellowback-upgrade-plan.md §15.1). Activates without NU5,
    // which Ycash never activates; CurrentEpoch() takes the highest active index.
    UPGRADE_VAULT,
    // Yugen, the post-quantum shielded pool (yugen-spec 0.5.1; doc/yugen-node.md, activation). Requires
    // Vault active at or below its height. Regtest/devnet only (-nuparams=59474e30:<h>).
    UPGRADE_YUGEN,
    // Add new network upgrades before this line.
    // NOTE: Also add new upgrades to NetworkUpgradeInfo in upgrades.cpp
    UPGRADE_ZFUTURE,
    MAX_NETWORK_UPGRADES
};

struct NetworkUpgrade {
    /**
     * The first protocol version which will understand the new consensus rules
     */
    int nProtocolVersion = 0;

    /**
     * Height of the first block for which the new consensus rules will be active.
     * A network that does not assign it never activates the upgrade.
     */
    int nActivationHeight = NO_ACTIVATION_HEIGHT;

    /**
     * Special value for nActivationHeight indicating that the upgrade is always active.
     * This is useful for testing, as it means tests don't need to deal with the activation
     * process (namely, faking a chain of somewhat-arbitrary length).
     *
     * New blockchains that want to enable upgrade rules from the beginning can also use
     * this value. However, additional care must be taken to ensure the genesis block
     * satisfies the enabled rules.
     */
    static constexpr int ALWAYS_ACTIVE = 0;

    /**
     * Special value for nActivationHeight indicating that the upgrade will never activate.
     * This is useful when adding upgrade code that has a testnet activation height, but
     * should remain disabled on mainnet.
     */
    static constexpr int NO_ACTIVATION_HEIGHT = -1;

    /**
     * The hash of the block at height nActivationHeight, if known. This is set manually
     * after a network upgrade activates.
     *
     * We use this in IsInitialBlockDownload to detect whether we are potentially being
     * fed a fake alternate chain. We use NU activation blocks for this purpose instead of
     * the checkpoint blocks, because network upgrades (should) have significantly more
     * scrutiny than regular releases. nMinimumChainWork MUST be set to at least the chain
     * work of this block, otherwise this detection will have false positives.
     */
    std::optional<uint256> hashActivationBlock;

    /**
     * This network's own branch ID for the upgrade, when it is not NetworkUpgradeInfo's (the
     * testnet shadow fork: docs/plans/yellowback-testnet-shadow-fork-plan.md §2). The upgrade's
     * rules are unchanged; only the ID that signatures commit to and that the node checks differs.
     * Read it through NetworkBranchId() (consensus/upgrades.h), never directly.
     */
    std::optional<uint32_t> nBranchId;
};

enum ConsensusFeature : uint32_t {
    // Index value for the maximum consensus feature ID.
    MAX_FEATURES
};
const auto FIRST_CONSENSUS_FEATURE = MAX_FEATURES;

template <class Feature>
struct FeatureInfo {
    std::vector<Feature> dependsOn;
    UpgradeIndex activation;
};

/**
 * A FeatureSet encodes a directed acyclic graph of feature dependencies
 * as an array indexed by feature ID. Values are FeatureInfo objects
 * containing the list of feature IDs upon which the index's feature ID
 * depends.
 *
 * The `Feature` and `Params` template parameters permit for the
 * logic of `FeatureActive` to be tested against a mock set of
 * features and activation heights.
 */
template <class Feature, class Params>
class FeatureSet {
private:
    std::vector<FeatureInfo<Feature>> features;
public:
    FeatureSet(std::vector<FeatureInfo<Feature>> features): features(features) {
    }

    bool FeatureActive(
            const Params& params,
            const int nHeight,
            const Feature feature) const {
        assert(feature < features.size());

        // The feature must be explicitly required by a CLI argument or by
        // the feature being universally available above a network upgrade
        // activation height.
        if (params.NetworkUpgradeActive(nHeight, features[feature].activation) ||
                params.FeatureRequired(feature)) {
            // Transitively check that if a feature is active, all of the other features
            // that it depends on are also active.
            auto requires = features[feature].dependsOn;
            assert(std::all_of(
                requires.begin(),
                requires.end(),
                [&](Feature feat) {
                    return FeatureActive(params, nHeight, feat);
                }
            ));

            return true;
        } else {
            return false;
        }
    }
};

/**
 * The set of features supported by Zcashd.
 */
const FeatureSet<ConsensusFeature, Params> Features({});

/** ZIP208 block target interval in seconds. */
static const unsigned int PRE_BLOSSOM_POW_TARGET_SPACING = 150;
static const unsigned int POST_BLOSSOM_POW_TARGET_SPACING = 75;
static_assert(PRE_BLOSSOM_POW_TARGET_SPACING > POST_BLOSSOM_POW_TARGET_SPACING, "Blossom target spacing must be less than pre-Blossom target spacing.");
static_assert(PRE_BLOSSOM_POW_TARGET_SPACING % POST_BLOSSOM_POW_TARGET_SPACING == 0, "Blossom target spacing must exactly divide pre-Blossom target spacing.");

static const int BLOSSOM_POW_TARGET_SPACING_RATIO = PRE_BLOSSOM_POW_TARGET_SPACING / POST_BLOSSOM_POW_TARGET_SPACING;
static_assert(BLOSSOM_POW_TARGET_SPACING_RATIO * POST_BLOSSOM_POW_TARGET_SPACING == PRE_BLOSSOM_POW_TARGET_SPACING, "Invalid BLOSSOM_POW_TARGET_SPACING_RATIO");

static const unsigned int PRE_BLOSSOM_HALVING_INTERVAL = 840000;
static const unsigned int PRE_BLOSSOM_REGTEST_HALVING_INTERVAL = 144;

#define POST_BLOSSOM_HALVING_INTERVAL(preBlossomInterval) \
    (preBlossomInterval * Consensus::BLOSSOM_POW_TARGET_SPACING_RATIO)

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    /**
     * Returns the activation height for the specified network upgrade, if any.
     */
    std::optional<int> GetActivationHeight(Consensus::UpgradeIndex idx) const;

    /**
     * Returns true if the given network upgrade is active as of the given block
     * height. Caller must check that the height is >= 0 (and handle unknown
     * heights).
     */
    bool NetworkUpgradeActive(int nHeight, Consensus::UpgradeIndex idx) const;

    /**
     * Returns the activation height of the latest settled upgrade, as defined
     * in <https://zips.z.cash/protocol/protocol.pdf#blockchain>.
     */
    int HeightOfLatestSettledUpgrade() const;

    bool FutureTimestampSoftForkActive(int nHeight) const;

    bool TemporaryOrchardDisablingSoftForkActive(int nHeight) const;

    bool FeatureActive(int nHeight, Consensus::ConsensusFeature feature) const;

    bool FeatureRequired(Consensus::ConsensusFeature feature) const;

    uint256 hashGenesisBlock;

    bool fCoinbaseMustBeShielded = false;

    /**
     * The height from which OP_CHECKPQSIG scheme 0x02 (FN-DSA-512) is admitted, with UPGRADE_PQREADY
     * active (IsPQFalconActive; GetVaultScriptFlags adds SCRIPT_VERIFY_PQ_FALCON). 0 on mainnet and
     * testnet: Falcon from day one, active exactly with UPGRADE_PQREADY (docs/plans/yellowback-quantum-plan.md
     * D-Q-2, owner 2026-10-10; §4.8; quantum spec R-A2: a height, so every node switches at the same block
     * and a reindex applies the rule only from it). Regtest: NO_ACTIVATION_HEIGHT (this default) unless
     * -pqfalconheight=<h>, or -pqfalcon=1 for height 0.
     */
    int pqFalconHeight = NetworkUpgrade::NO_ACTIVATION_HEIGHT;

    /**
     * The PQREADY coinbase rule, step 1 (PQREADY plan PQ-D4, PQ-D22; IsPQCoinbaseStep1Active): the
     * height from which a transaction that spends a coinbase output paying a coinbase-eligible
     * post-quantum script (IsPQCoinbaseScript) is exempt from fCoinbaseMustBeShielded. A height of
     * its own, not an upgrade: no branch ID, no epoch. From the same height a coinbase output that
     * carries value may not pay such a script whose scheme is not active at the block's height
     * (IsPQCoinbaseSchemeInactive, bad-cb-pq-scheme-inactive). Never below UPGRADE_PQREADY's height
     * (init.cpp). NO_ACTIVATION_HEIGHT (this default) on mainnet and the slow and legacy testnets;
     * the fast testnet sets 527,008 (chainparams.cpp CTestNetFastParams).
     * Regtest: UPGRADE_PQREADY's height unless -pqcoinbaseheight=<h>.
     */
    int nPQCoinbaseHeight = NetworkUpgrade::NO_ACTIVATION_HEIGHT;

    /**
     * The PQREADY coinbase rule, step 2 (PQ-D5, PQ-D11, PQ-D12, PQ-D13, PQ-D22;
     * IsPQCoinbaseStep2Active): the height from which every value-carrying coinbase output must pay
     * a coinbase-eligible post-quantum script and a coinbase has no shielded output, and from which
     * fCoinbaseMustBeShielded binds no coinbase coin. Strictly above nPQCoinbaseHeight and never
     * without it (init.cpp). NO_ACTIVATION_HEIGHT (this default): the network never enforces step 2.
     * The fast testnet sets 535,072 (chainparams.cpp CTestNetFastParams).
     * Regtest: -pqcoinbaseonlyheight=<h>.
     */
    int nPQCoinbaseOnlyHeight = NetworkUpgrade::NO_ACTIVATION_HEIGHT;

    /**
     * Sapling no-deposit (PQREADY plan PQ-D8, PQ-D13; IsSaplingNoDepositActive;
     * doc/yugen-node.md, "Sapling no-deposit"): the height from which a transaction's Sapling
     * value balance (valueBalanceSapling) must not be negative, so no transaction adds value to the
     * Sapling pool; it may still spend Sapling notes and make Sapling outputs (change, transfers)
     * that the spends cover. A height of its own in YUGEN's scope, not an upgrade: no branch ID, no
     * epoch. Never below nPQCoinbaseOnlyHeight (step 2) nor UPGRADE_YUGEN's height, and never
     * without step 2 (init.cpp). NO_ACTIVATION_HEIGHT (this default) on every network until a
     * release sets it. The fast testnet sets 536,224 (chainparams.cpp CTestNetFastParams).
     * Regtest: -saplingnodepositheight=<h>.
     */
    int nSaplingNoDepositHeight = NetworkUpgrade::NO_ACTIVATION_HEIGHT;

    /**
     * The minimum peer protocol version from nPQCoinbaseHeight (step 1) on (pqready plan PQ-D26, RC-3; the lead
     * architect 2026-12-13: at step 1, so pre-PQREADY nodes drop off before they could split on an unshielded
     * post-quantum coinbase spend), and the
     * version this node advertises on such a network (net.cpp PushVersion). 0 (this default): none, the
     * node advertises PROTOCOL_VERSION and holds peers to the current epoch's version only. Set on the fast
     * testnet alone (PQ_COINBASE_PROTOCOL_VERSION); mainnet, the other testnets and regtest keep 0.
     * Not a consensus rule: a peer-selection rule, as the epochs' nProtocolVersion.
     */
    int nPQCoinbaseProtocolVersion = 0;

    /**
     * Consensus: the height from which OP_CHECKPQSIG admits scheme 0x03 (IsPQBonsaiActive). Not an upgrade, not
     * recorded in any block database. Never below UPGRADE_PQREADY's height. Regtest: -pqbonsaiheight=<h>.
     */
    int pqBonsaiHeight = NetworkUpgrade::NO_ACTIVATION_HEIGHT;

    /**
     * Policy, NEVER part of a block's verdict: the first-use height of shared signatures, Falcon multisig and Bonsai
     * (doc/pqready.md). 0: none, and no peer minimum. Regtest: -pqfeaturesuseheight=<h>.
     */
    int nPQFeaturesUseHeight = 0;

    /**
     * Policy: the peer protocol version of those features, advertised at once and asked of peers from tip
     * nPQFeaturesUseHeight - 1. 0: none. Regtest: -pqfeaturesprotocolversion=<v>.
     */
    int nPQFeaturesProtocolVersion = 0;

    /**
     * Yugen's pool cap schedule (yugen-spec 0.6.0 §13.3.6, SPEC-227; primitives/yugen.h CapSchedule,
     * PoolCap): entries (height, cap in zatoshi); the cap at a height is that of the last entry at or
     * below it, and the first entry (height 0) applies from Yugen's activation. A leaf deposit that
     * takes the pool balance above the cap is invalid and a bundled one is skipped (S3); a
     * withdrawal is never refused by it. Every network: 1,000,000 YEC (this default). A later
     * release raises the cap by one added entry (raise height, new cap, at most MAX_MONEY) in
     * chainparams.cpp, with no new branch ID: every node must run that release before the raise
     * height. Regtest: -yugentestvaluecap replaces the schedule. Checked at startup (init.cpp).
     */
    std::vector<std::pair<int, int64_t>> vYugenPoolCap{{0, yugen::POOL_CAP_ACTIVATION}};

    /**
     * D-Q-31 (owner, 2026-10-11): the least maturity a vault signer set may be created with -- every set's members
     * have at least this exit window (the bond exit delay is the set's maturity). 16,128 blocks (14 days) on mainnet;
     * testnet-yb-slow the same, testnet-yb-fast 48 (testnet plan D4); regtest 2 so the suites run. Read once at init into
     * vault::SetMinSetMaturity.
     */
    uint32_t nVaultMinSetMaturity = 16128;

    /** Needs to evenly divide MAX_SUBSIDY to avoid rounding errors. */
    int nSubsidySlowStartInterval;
    /**
     * Shift based on a linear ramp for slow start:
     *
     * MAX_SUBSIDY*(t_s/2 + t_r) = MAX_SUBSIDY*t_h  Coin balance
     *              t_s   + t_r  = t_h + t_c        Block balance
     *
     * t_s = nSubsidySlowStartInterval
     * t_r = number of blocks between end of slow start and first halving
     * t_h = nPreBlossomSubsidyHalvingInterval
     * t_c = SubsidySlowStartShift()
     */
    int SubsidySlowStartShift() const { return nSubsidySlowStartInterval / 2; }
    int nPreBlossomSubsidyHalvingInterval;
    int nPostBlossomSubsidyHalvingInterval;

    /**
     * Identify the halving index at the specified height. The result will be
     * negative during the slow-start period.
     */
    int Halving(int nHeight) const;

    /**
     * Get the block height of the specified halving.
     */
    int HalvingHeight(int nHeight, int halvingIndex) const;

    int GetLastFoundersRewardBlockHeight(int nHeight) const;


    /** Used to check majorities for block version upgrade */
    int nMajorityEnforceBlockUpgrade;
    int nMajorityRejectBlockOutdated;
    int nMajorityWindow;
    NetworkUpgrade vUpgrades[MAX_NETWORK_UPGRADES];

    /**
     * Returns the total block subsidy as of the given block height
     */
    CAmount GetBlockSubsidy(int nHeight) const;

    /**
     * A set of features that have been explicitly force-enabled
     * via the CLI, overriding block-height based decisions for
     * this feature.
     */
    std::set<ConsensusFeature> vRequiredFeatures;

    /**
     * Default block height at which the future timestamp soft fork rule activates.
     *
     * Genesis blocks are hard-coded into the binary for all networks
     * (mainnet, testnet, regtest), and have now-ancient timestamps. So we need to
     * handle the case where we might use the genesis block's timestamp as the
     * median-time-past.
     *
     * GetMedianTimePast() is implemented such that the chosen block is the
     * median of however many blocks we are able to select up to
     * nMedianTimeSpan = 11. For example, if nHeight == 6:
     *
     *    ,-<pmedian  ,-<pbegin            ,-<pend
     *   [-, -, -, -, 0, 1, 2, 3, 4, 5, 6] -
     *
     * and thus pbegin[(pend - pbegin)/2] will select block height 3, assuming
     * that the block timestamps are all greater than the genesis block's
     * timestamp. For regtest mode, this is a valid assumption; we generate blocks
     * deterministically and in-order. For mainnet it was true in practice, and
     * we aren't going to be starting a new chain linked directly from the mainnet
     * genesis block.
     *
     * Therefore, for regtest and mainnet we only risk using the regtest genesis
     * block's timestamp for nHeight < 2 (as GetMedianTimePast() uses floor division).
     *
     * Separately, for mainnet this is also necessary because there was a long time
     * between starting to find the mainnet genesis block (which was mined with a
     * single laptop) and mining the block at height 1. For any new mainnet chain
     * using Zcash code, the soft fork rule would be enabled from the start so that
     * miners would limit their timestamps accordingly.
     *
     * For testnet, the future timestamp soft fork rule was violated for many
     * blocks prior to Blossom activation. At Blossom, the time threshold for the
     * (testnet-specific) minimum difficulty rule was changed in such a way that
     * starting from shortly after the Blossom activation, no further blocks
     * violate the soft fork rule. So for testnet we override the soft fork
     * activation height in chainparams.cpp.
     */
    int nFutureTimestampSoftForkHeight = 2;

    int nTemporaryOrchardDisablingSoftForkHeight = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;

    /** Proof of work parameters */
    unsigned int nEquihashN = 0;
    unsigned int nEquihashK = 0;
    uint256 powLimit;
    std::optional<uint32_t> nPowAllowMinDifficultyBlocksAfterHeight;
    bool fPowNoRetargeting;
    // Ycash-fork difficulty rule flags (consumed by the difficulty adjustment
    // logic around the UPGRADE_YCASH activation height).
    bool minDifficultyAtYcashFork = false;
    bool scaledDifficultyAtYcashFork = false;
    int64_t nPowAveragingWindow;
    int64_t nPowMaxAdjustDown;
    int64_t nPowMaxAdjustUp;
    int64_t nPreBlossomPowTargetSpacing;
    int64_t nPostBlossomPowTargetSpacing;

    int64_t PoWTargetSpacing(int nHeight) const;
    int64_t AveragingWindowTimespan(int nHeight) const;
    int64_t MinActualTimespan(int nHeight) const;
    int64_t MaxActualTimespan(int nHeight) const;

    uint256 nMinimumChainWork;
};
} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
