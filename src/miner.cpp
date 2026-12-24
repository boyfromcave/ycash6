// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2016-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "miner.h"
#include "yugen/state.h"
#ifdef ENABLE_MINING
#include "pow/tromp/equi_miner.h"
#endif

#include "amount.h"
#include "chainparams.h"
#include "consensus/consensus.h"
#include "consensus/merkle.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#ifdef ENABLE_MINING
#include "crypto/equihash.h"
#endif
#include "hash.h"
#include "key_io.h"
#include "main.h"
#include "metrics.h"
#include "net.h"
#include "zcash/Note.hpp"
#include "policy/policy.h"
#include "policy/pqfeatures.h"
#include "pow.h"
#include "primitives/transaction.h"
#include "random.h"
#include "timedata.h"
#include "transaction_builder.h"
#include "ui_interface.h"
#include "util/system.h"
#include "util/match.h"
#include "util/moneystr.h"
#include "validationinterface.h"
#include "zip317.h"
#include "yellowback/policy.h"
#include "vault/node.h"

#include <librustzcash.h>
#include <rust/bridge.h>

#include <boost/thread.hpp>
#include <boost/tuple/tuple.hpp>
#include <atomic>
#ifdef ENABLE_MINING
#include <functional>
#endif
#include <mutex>
#include <queue>

using namespace std;

//////////////////////////////////////////////////////////////////////////////
//
// BitcoinMiner
//

//
// Unconfirmed transactions in the memory pool often depend on other
// transactions in the memory pool. When we select transactions from the
// pool, we select by highest fee rate, so we might consider transactions
// that depend on transactions that aren't yet in the block.

std::optional<uint64_t> last_block_num_txs;
std::optional<uint64_t> last_block_size;

int64_t UpdateTime(CBlockHeader* pblock, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev)
{
    int64_t nOldTime = pblock->nTime;
    auto medianTimePast = pindexPrev->GetMedianTimePast();
    int64_t nNewTime = std::max(medianTimePast + 1, GetTime());
    // See the comment in ContextualCheckBlockHeader() for background.
    if (consensusParams.FutureTimestampSoftForkActive(pindexPrev->nHeight + 1)) {
        nNewTime = std::min(nNewTime, medianTimePast + MAX_FUTURE_BLOCK_TIME_MTP);
    }

    // The timestamp of a given block template should not go backwards.
    if (nOldTime < nNewTime)
        pblock->nTime = nNewTime;

    // Updating time can change work required on testnet:
    if (consensusParams.nPowAllowMinDifficultyBlocksAfterHeight != std::nullopt) {
        pblock->nBits = GetNextWorkRequired(pindexPrev, pblock, consensusParams);
    }

    return nNewTime - nOldTime;
}

bool IsShieldedMinerAddress(const MinerAddress& minerAddr) {
    return !std::holds_alternative<boost::shared_ptr<CReserveScript>>(minerAddr);
}

std::string PQCoinbaseMinerAddressRefusal(const MinerAddress& minerAddr, int nHeight, const Consensus::Params& consensus)
{
    const auto script = std::get_if<boost::shared_ptr<CReserveScript>>(&minerAddr);
    const bool pq = script && script->get() && IsPQCoinbaseScript(consensus, nHeight, (*script)->reserveScript);
    if (IsPQCoinbaseStep2Active(consensus, nHeight) && !pq) {
        // What to set, exactly. Without -mineraddress the wallet mines to a post-quantum address of its own from
        // step 2 (CWallet::GetAddressForMining), so that case is a wallet that could not make the key.
        // A locked wallet is the common case and needs no restart: unlocking it is named first (review N-1).
        const bool set = mapArgs.count("-mineraddress");
        return strprintf("from height %d a coinbase pays post-quantum addresses only (the post-quantum-only coinbase height, "
                         "step 2), and %s. %sMake a post-quantum address with `getnewaddress pq` (or take one of "
                         "another wallet), put mineraddress=<that address> in the configuration file (and "
                         "minetolocalwallet=0 if the address is not this wallet's) and restart the node",
                         consensus.nPQCoinbaseOnlyHeight,
                         set ? "-mineraddress is not a post-quantum address"
                             : "this node has no -mineraddress and its wallet could not make a post-quantum mining address (it is locked or has no seed)",
                         set ? "" : "If the wallet is locked, unlock it (`walletpassphrase`): mining resumes with no restart, and the "
                                    "address is kept when it is locked again. If it has no seed: ");
    }
    // A post-quantum address is paid from PQREADY (consensus has taken such a coinbase output since then;
    // before step 1 its reward is shielded like any coinbase), and only where its scheme is active at the
    // template's height: from step 1 consensus refuses the output (bad-cb-pq-scheme-inactive), and before it
    // the coin could not be spent until the scheme is admitted.
    if (pq && !consensus.NetworkUpgradeActive(nHeight, Consensus::UPGRADE_PQREADY)) {
        const int pqHeight = consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight;
        if (pqHeight == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT)
            return "the post-quantum -mineraddress cannot be used: this network has no PQREADY upgrade";
        return strprintf("the post-quantum -mineraddress is paid from height %d (the PQREADY upgrade); the next block is %d",
                         pqHeight, nHeight);
    }
    // A Bonsai address below its height is not `pq`.
    if (script && script->get() && IsPQCoinbaseSchemeUnusable(consensus, nHeight, (*script)->reserveScript)) {
        return strprintf("the signature scheme of the post-quantum -mineraddress is not active at height %d, so its reward could "
                         "not be spent; use an address of an active scheme (`getnewaddress pqslh` makes an SLH-DSA-SHA2-128s one)",
                         nHeight);
    }
    return "";
}

void RefreshMinerAddress(MinerAddress& minerAddr, int nHeight, const Consensus::Params& consensus)
{
    // Only an address the node resolved itself is resolved again, and only when the one in hand cannot be paid
    // at nHeight: the wallet's reserve key is kept as it always was, block after block, until step 2 of the
    // PQREADY coinbase rule, where the wallet answers with its post-quantum mining address
    // (CWallet::GetAddressForMining). A -mineraddress is the operator's: CreateNewBlock refuses it by name.
    if (mapArgs.count("-mineraddress") || PQCoinbaseMinerAddressRefusal(minerAddr, nHeight, consensus).empty()) return;
    std::optional<MinerAddress> fresh;
    GetMainSignals().AddressForMining(fresh);
    if (fresh.has_value() && std::visit(IsValidMinerAddress(), fresh.value())) minerAddr = fresh.value();
}

static std::atomic<uint64_t> g_minerWalletStatus{0};

void NotifyMinerWalletStatusChanged()
{
    ++g_minerWalletStatus;
}

void RefreshMinerAddress(MinerAddress& minerAddr, const CBlockIndex* tip, const Consensus::Params& consensus,
                         MinerAddressRefreshGate& gate)
{
    // Read before resolving: a lock or unlock during the call is seen on the next one.
    const uint64_t walletStatus = g_minerWalletStatus.load();
    if (gate.resolved && gate.tip == tip->GetBlockHash() && gate.walletStatus == walletStatus) return;
    gate.resolved = true;
    gate.tip = tip->GetBlockHash();
    gate.walletStatus = walletStatus;
    RefreshMinerAddress(minerAddr, tip->nHeight + 1, consensus);
}

class AddOutputsToCoinbaseTxAndSign
{
private:
    CMutableTransaction &mtx;
    const CChainParams &chainparams;
    const int nHeight;
    const CAmount nFees;
    const std::vector<std::pair<CAmount, CScript>> yugenRun;

public:
    AddOutputsToCoinbaseTxAndSign(
        CMutableTransaction &mtx,
        const CChainParams &chainparams,
        const int nHeight,
        const CAmount nFees,
        const std::vector<std::pair<CAmount, CScript>>& yugenRun = {}) : mtx(mtx), chainparams(chainparams), nHeight(nHeight), nFees(nFees), yugenRun(yugenRun) {}

    const libzcash::Zip212Enabled GetZip212Flag() const {
        if (chainparams.GetConsensus().NetworkUpgradeActive(nHeight, Consensus::UPGRADE_CANOPY)) {
            return libzcash::Zip212Enabled::AfterZip212;
        } else {
            return libzcash::Zip212Enabled::BeforeZip212;
        }
    }

    CAmount SetFoundersRewardAndGetMinerValue(sapling::Builder& saplingBuilder) const {
        const auto& consensus = chainparams.GetConsensus();
        const auto block_subsidy = consensus.GetBlockSubsidy(nHeight);
        auto miner_reward = block_subsidy; // founders' reward or funding stream amounts will be subtracted below

        // Pre-Ycash-fork: pay 20% of the block subsidy to the inherited
        // Zcash founders multisig.
        // Post-Ycash-fork (until nYdfMandateEndHeight): pay 5% to the YDF.
        // After nYdfMandateEndHeight: the YDF payment is optional, -ydf=<n>
        // percent of the subsidy (0..100, default 0: no fund output).
        if (nHeight > 0) {
            if (!consensus.NetworkUpgradeActive(nHeight, Consensus::UPGRADE_YCASH)) {
                if (nHeight <= consensus.GetLastFoundersRewardBlockHeight(nHeight)) {
                    const auto vFoundersReward = miner_reward / 5;
                    miner_reward -= vFoundersReward;
                    mtx.vout.push_back(CTxOut(vFoundersReward, chainparams.GetFoundersRewardScriptAtHeight(nHeight)));
                }
            } else {
                CAmount vFoundersReward = 0;
                if (nHeight < chainparams.GetYdfMandateEndHeight()) {
                    vFoundersReward = miner_reward / 20;
                } else {
                    unsigned int nYdfFeePercentage =
                        GetArg("-ydf", DEFAULT_YDF_FEE_PERCENTAGE);
                    vFoundersReward = miner_reward * nYdfFeePercentage / 100;
                }
                // The PQREADY coinbase rule, step 2: a coinbase output that carries value pays a
                // post-quantum script, the fund's included (PQ-D12). The fund's script is not one, so
                // the voluntary output is left out from that height (init.cpp keeps the mandate below it).
                if (IsPQCoinbaseStep2Active(consensus, nHeight) && !IsPQCoinbaseScript(consensus, nHeight, chainparams.GetFoundersRewardScriptAtHeight(nHeight))) {
                    if (vFoundersReward > 0 && nHeight == consensus.nPQCoinbaseOnlyHeight)
                        LogPrintf("Mining: from height %d a coinbase pays post-quantum addresses only; the development-fund output (-ydf) is left out\n", nHeight);
                    vFoundersReward = 0;
                }
                if (vFoundersReward > 0) {
                    miner_reward -= vFoundersReward;
                    mtx.vout.push_back(CTxOut(vFoundersReward, chainparams.GetFoundersRewardScriptAtHeight(nHeight)));
                }
            }

        }
        // (Ycash has no ZIP 207 funding streams or ZIP 271 one-time
        //  lockbox disbursements; the equivalent Zcash logic has been
        //  removed.)
        LogPrint("pow", "%s: Miner reward at height %d is %d", __func__, nHeight, miner_reward);

        // Yugen: the record run is the last transparent outputs (§13.3.12), paid out of the fees.
        CAmount runTotal = 0;
        for (const auto& [v, script] : yugenRun) { mtx.vout.push_back(CTxOut(v, script)); runTotal += v; }

        return miner_reward + nFees - runTotal;
    }

    void ComputeBindingSig(rust::Box<sapling::Builder> saplingBuilder, std::optional<orchard::UnauthorizedBundle> orchardBundle) const {
        auto consensusBranchId = CurrentEpochBranchId(nHeight, chainparams.GetConsensus());
        auto saplingBundle = sapling::build_bundle(std::move(saplingBuilder));

        // Empty output script.
        uint256 dataToBeSigned;
        if (mtx.fOverwintered) {
            // ProduceShieldedSignatureHash is only usable with v3+ transactions.
            dataToBeSigned = ProduceShieldedSignatureHash(
                consensusBranchId,
                mtx,
                {},
                *saplingBundle,
                orchardBundle);
        } else {
            CScript scriptCode;
            PrecomputedTransactionData txdata(mtx, {});
            dataToBeSigned = SignatureHash(
                scriptCode, mtx, NOT_AN_INPUT, SIGHASH_ALL, 0,
                consensusBranchId,
                txdata);
        }

        if (orchardBundle.has_value()) {
            // The bundle proves against the circuit version its builder was created with.
            auto authorizedBundle = orchardBundle.value().ProveAndSign({}, dataToBeSigned);
            if (authorizedBundle.has_value()) {
                mtx.orchardBundle = authorizedBundle.value();
            } else {
                throw std::runtime_error("Failed to create Orchard proof or signatures");
            }
        }

        mtx.saplingBundle = sapling::apply_bundle_signatures(
            std::move(saplingBundle), dataToBeSigned.GetRawBytes());
    }

    // Create Orchard output
    void operator()(const libzcash::OrchardRawAddress &to) const {
        std::array<uint8_t, 32> saplingAnchor = {};  // coinbase bundles have no spends, so the anchor is unconstrained; it must still be a canonical field element for sapling::new_builder
        auto saplingBuilder = sapling::new_builder(*chainparams.RustNetwork(), nHeight, saplingAnchor, true);

        // `enableSpends` must be set to `false` for coinbase transactions. This
        // means the Orchard anchor is unconstrained, so we set it to the empty
        // tree root via a null (all zeroes) uint256.
        uint256 orchardAnchor;
        // Choose the Orchard circuit to prove against (see CChainParams::UseFixedCircuitForProving).
        bool useFixedCircuitForProving = chainparams.UseFixedCircuitForProving(nHeight);
        auto builder = orchard::Builder(true, orchardAnchor, useFixedCircuitForProving);

        // Shielded coinbase outputs must be recoverable with an all-zeroes ovk.
        uint256 ovk;
        auto miner_reward = SetFoundersRewardAndGetMinerValue(*saplingBuilder);
        builder.AddOutput(ovk, to, miner_reward, std::nullopt);

        // orchard::Builder pads to two Actions, but does so using a "no OVK" policy for
        // dummy outputs, which violates coinbase rules requiring all shielded outputs to
        // be recoverable. We manually add a dummy output to sidestep this issue.
        // TODO: If/when we have funding streams going to Orchard recipients, this dummy
        // output can be removed.
        RawHDSeed rawSeed(32, 0);
        GetRandBytes(rawSeed.data(), 32);
        auto dummyTo = libzcash::OrchardSpendingKey::ForAccount(HDSeed(rawSeed), Params().BIP44CoinType(), 0)
            .ToFullViewingKey()
            .ToIncomingViewingKey()
            .Address(0);
        builder.AddOutput(ovk, dummyTo, 0, std::nullopt);

        auto bundle = builder.Build();
        if (!bundle.has_value()) {
            throw std::runtime_error("Failed to create shielded output for miner");
        }

        ComputeBindingSig(std::move(saplingBuilder), std::move(bundle));
    }

    // Create Sapling output
    void operator()(const libzcash::SaplingPaymentAddress &pa) const {
        std::array<uint8_t, 32> saplingAnchor = {};  // coinbase bundles have no spends, so the anchor is unconstrained; it must still be a canonical field element for sapling::new_builder
        auto saplingBuilder = sapling::new_builder(*chainparams.RustNetwork(), nHeight, saplingAnchor, true);

        auto miner_reward = SetFoundersRewardAndGetMinerValue(*saplingBuilder);

        saplingBuilder->add_recipient(
            {},
            pa.GetRawBytes(),
            miner_reward,
            libzcash::Memo::ToBytes(std::nullopt));

        ComputeBindingSig(std::move(saplingBuilder), std::nullopt);
    }

    // Create transparent output
    void operator()(const boost::shared_ptr<CReserveScript> &coinbaseScript) const {
        // Add the FR output and fetch the miner's output value.
        std::array<uint8_t, 32> saplingAnchor = {};  // coinbase bundles have no spends, so the anchor is unconstrained; it must still be a canonical field element for sapling::new_builder
        auto saplingBuilder = sapling::new_builder(*chainparams.RustNetwork(), nHeight, saplingAnchor, true);

        // Miner output will be vout[0]; Founders' Reward & funding stream outputs
        // will follow.
        mtx.vout.resize(1);
        auto value = SetFoundersRewardAndGetMinerValue(*saplingBuilder);

        // Now fill in the miner's output.
        mtx.vout[0] = CTxOut(value, coinbaseScript->reserveScript);

        ComputeBindingSig(std::move(saplingBuilder), std::nullopt);
    }
};

CMutableTransaction CreateCoinbaseTransaction(const CChainParams& chainparams, CAmount nFees, const MinerAddress& minerAddress, int nHeight)
{
        return CreateCoinbaseTransaction(chainparams, nFees, minerAddress, nHeight, COINBASE_FLAGS);
}

CMutableTransaction CreateCoinbaseTransaction(const CChainParams& chainparams, CAmount nFees, const MinerAddress& minerAddress, int nHeight, const CScript& coinbaseFlags)
{
        return CreateCoinbaseTransaction(chainparams, nFees, minerAddress, nHeight, coinbaseFlags, {});
}

CMutableTransaction CreateCoinbaseTransaction(const CChainParams& chainparams, CAmount nFees, const MinerAddress& minerAddress, int nHeight, const CScript& coinbaseFlags, const std::vector<std::pair<CAmount, CScript>>& yugenRun)
{
        CMutableTransaction mtx = CreateNewContextualCMutableTransaction(
                chainparams.GetConsensus(), nHeight,
                !std::holds_alternative<libzcash::OrchardRawAddress>(minerAddress) && nPreferredTxVersion < ZIP225_MIN_TX_VERSION);
        mtx.vin.resize(1);
        mtx.vin[0].prevout.SetNull();
        if (chainparams.GetConsensus().NetworkUpgradeActive(nHeight, Consensus::UPGRADE_NU5)) {
            // ZIP 203: From NU5 onwards, nExpiryHeight is set to the block height in
            // coinbase transactions.
            mtx.nExpiryHeight = nHeight;
        } else {
            // Set to 0 so expiry height does not apply to coinbase txs
            mtx.nExpiryHeight = 0;
        }

        // Add outputs and sign
        std::visit(
            AddOutputsToCoinbaseTxAndSign(mtx, chainparams, nHeight, nFees, yugenRun),
            minerAddress);

        mtx.vin[0].scriptSig = (CScript() << nHeight << OP_0) + coinbaseFlags;
        return mtx;
}

BlockAssembler::BlockAssembler(const CChainParams& _chainparams)
    : chainparams(_chainparams)
{
    // Largest block you're willing to create:
    nBlockMaxSize = GetArg("-blockmaxsize", DEFAULT_BLOCK_MAX_SIZE);
    // Limit to between 1K and MAX_BLOCK_SIZE-1K for sanity:
    nBlockMaxSize = std::max((unsigned int)1000, std::min((unsigned int)(MAX_BLOCK_SIZE-1000), nBlockMaxSize));

    // Number of unpaid actions allowed in a block:
    nBlockUnpaidActionLimit = (size_t) GetArg("-blockunpaidactionlimit", DEFAULT_BLOCK_UNPAID_ACTION_LIMIT);
}

void BlockAssembler::resetBlock(const MinerAddress& minerAddress)
{
    inBlock.clear();

    // Reserve space for coinbase tx
    // nBlockMaxSize already includes 1000 bytes for transaction structure overhead.
    nBlockSize = examine(minerAddress, match {
        [](const libzcash::OrchardRawAddress&) { return 9000; },
        [](const libzcash::SaplingPaymentAddress&) { return 1000; },
        [](const boost::shared_ptr<CReserveScript> &) { return 1000; },
    });
    nBlockSigOps = 100;

    // These counters do not include coinbase tx
    nBlockTx = 0;
    nFees = 0;
    nYugenProofBytes = 0;
    nYugenRunBytes = 0;
    nYugenW5 = 0;
    nYugenW5Bytes = 0;
    nYugenRunSigOps = 0;
    nYugenPoolDebit = 0;

    sproutValue = 0;
    saplingValue = 0;
    orchardValue = 0;

    lastFewTxs = 0;
    blockFinished = false;
}

CBlockTemplate* BlockAssembler::CreateNewBlock(
    const MinerAddress& minerAddress,
    const std::optional<CMutableTransaction>& next_cb_mtx)
{
    resetBlock(minerAddress);

    pblocktemplate.reset(new CBlockTemplate());

    if(!pblocktemplate.get())
        return NULL;
    pblock = &pblocktemplate->block; // pointer for convenience

    // Add dummy coinbase tx as first transaction
    pblock->vtx.push_back(CTransaction());
    pblocktemplate->vTxFees.push_back(-1); // updated at end
    pblocktemplate->vTxSigOps.push_back(-1); // updated at end

    // If we're given a coinbase tx, it's been precomputed, its fees are zero,
    // so we can't include any mempool transactions; this will be an empty block.
    blockFinished = blockFinished || next_cb_mtx;

    LOCK2(cs_main, mempool.cs);
    COINBASE_FLAGS = yellowback::g_yellowback ? yellowback::policy::TagScript(*yellowback::g_yellowback) : CScript();
    std::optional<yellowback::TemplateView> ybviewHolder;   // holds cs_yellowback until this frame ends, before LOCK2's release
    if (yellowback::g_yellowback) ybview = &ybviewHolder.emplace(yellowback::g_yellowback->TemplateView());
    CBlockIndex* pindexPrev = chainActive.Tip();
    nHeight = pindexPrev->nHeight + 1;
    uint32_t consensusBranchId = CurrentEpochBranchId(nHeight, chainparams.GetConsensus());

    // The PQREADY coinbase rule: no template that pays an address its coinbase may not pay at nHeight.
    {
        const std::string refusal = PQCoinbaseMinerAddressRefusal(minerAddress, nHeight, chainparams.GetConsensus());
        if (!refusal.empty()) throw std::runtime_error("pq-coinbase-miner-address: " + refusal);
    }

    // -regtest only: allow overriding block.nVersion with
    // -blockversion=N to test forking scenarios
    if (chainparams.MineBlocksOnDemand())
        pblock->nVersion = GetArg("-blockversion", pblock->nVersion);

    // Setting nTime to 0 and then calling UpdateTime ensures that it is set to the
    // nearest timestamp to the current time in the consensus-valid range (see #6960).
    pblock->nTime = 0;
    UpdateTime(pblock, chainparams.GetConsensus(), pindexPrev);

    const int64_t nMedianTimePast = pindexPrev->GetMedianTimePast();
    CCoinsViewCache view(pcoinsTip);

    // UPGRADE_VAULT (plan §15.6 "Miner"): acts, the rate limit and the template inputs' scripts
    // apply against a running copy of the set state (vault::TemplateRun: 6.20.0 keeps no
    // per-template coins view and its template check skips scripts); a transaction that fails is
    // skipped.
    std::optional<vault::TemplateRun> vaultRunHolder;
    vaultRun = nullptr;
    if (chainparams.GetConsensus().NetworkUpgradeActive(nHeight, Consensus::UPGRADE_VAULT) && vault::g_vaultdb)
        vaultRun = &vaultRunHolder.emplace(*vault::g_vaultdb, pcoinsTip, mempool, nHeight, chainparams.GetConsensus());

    SaplingMerkleTree sapling_tree;
    assert(view.GetSaplingAnchorAt(view.GetBestAnchor(SAPLING), sapling_tree));

    nLockTimeCutoff = (STANDARD_LOCKTIME_VERIFY_FLAGS & LOCKTIME_MEDIAN_TIME_PAST)
                       ? nMedianTimePast
                       : pblock->GetBlockTime();

    // Track the chain pool value pool balances for turnstile enforcement.
    //
    // `pindexPrev` is `chainActive.Tip()` (set above), and the active tip is
    // guaranteed to have populated chain pool values:
    //
    // - For Sapling and Orchard, `ConnectBlock` asserts via
    //   `assert(pindex->nChain*Value.has_value())` that these are populated;
    //   the active tip could not have been set otherwise.
    // - For Sprout, `ConnectBlock` halts with a "reindex required" message
    //   via `AbortNode` if `nChainSproutValue` is missing (which only
    //   happens with legacy block index data written by clients older than
    //   `SPROUT_VALUE_VERSION`); the active tip could not have been
    //   advanced past such a state without the user reindexing first.
    //
    // Therefore the assertions below cannot fail in any reachable state.
    if (chainparams.ZIP209Enabled()) {
        assert(pindexPrev->nChainSproutValue.has_value());
        assert(pindexPrev->nChainSaplingValue.has_value());
        assert(pindexPrev->nChainOrchardValue.has_value());
        sproutValue = pindexPrev->nChainSproutValue.value();
        saplingValue = pindexPrev->nChainSaplingValue.value();
        orchardValue = pindexPrev->nChainOrchardValue.value();
    }

    constructZIP317BlockTemplate();

    last_block_num_txs = nBlockTx;
    last_block_size = nBlockSize;
    LogPrintf("%s: total size %u (excluding coinbase) txs: %u fees: %ld sigops %d", __func__, nBlockSize, nBlockTx, nFees, nBlockSigOps);

    // Review H-2, second fix pass: when the finished block fails its validity test and holds Yugen
    // transactions, the likely cause is left out (with what spends from it) and the block built again,
    // rather than no template at all, and rather than no Yugen transaction in any template: first the
    // bundle selected last (else the last Yugen transaction), then the later half of those that remain,
    // and so on until the block is valid or none is left (1 + log2 rounds at most). What is left out is not
    // selected again until the tip moves (yugen::TemplateRefuse), so the next template is built once.
    const SaplingMerkleTree sapling_tree_before = sapling_tree;
    std::map<uint256, CAmount> yugenWithheld;   // what the last round took off the fees, per transaction
    for (int round = 0;; round++) {
    sapling_tree = sapling_tree_before;
    for (size_t i = 1; i < pblock->vtx.size(); i++) {
        const auto it = yugenWithheld.find(pblock->vtx[i].GetHash());
        if (it == yugenWithheld.end()) continue;
        pblocktemplate->vTxFees[i] += it->second;
        nFees += it->second;
    }
    yugenWithheld.clear();
    // Create coinbase tx
    // Yugen: the fees of bundled transfers the block skips are not the block's (the coinbase never claims
    // them): they come off the bundle's fee and the total, so that a pool that builds its own coinbase
    // from the template's fees stays within the limit.
    const yugen::CoinbaseTail yugenTail = YugenTemplateTail();
    for (size_t i = 1; i < pblock->vtx.size(); i++) {
        const auto it = yugenTail.withheldByTx.find(pblock->vtx[i].GetHash());
        if (it == yugenTail.withheldByTx.end()) continue;
        pblocktemplate->vTxFees[i] -= it->second;
        nFees -= it->second;
        yugenWithheld[it->first] = it->second;
    }
    if (next_cb_mtx && yugenTail.Empty()) {
        pblock->vtx[0] = *next_cb_mtx;
    } else {
        pblock->vtx[0] = CreateCoinbaseTransaction(chainparams, nFees, minerAddress, nHeight, COINBASE_FLAGS, yugenTail.run);
    }
    pblocktemplate->vTxFees[0] = -nFees;

    // Update the Sapling commitment tree.
    for (const CTransaction& tx : pblock->vtx) {
        for (const auto& odesc : tx.GetSaplingOutputs()) {
            sapling_tree.append(uint256::FromRawBytes(odesc.cmu()));
        }
    }

    // Randomise nonce
    arith_uint256 nonce = UintToArith256(GetRandHash());
    // Clear the top and bottom 16 bits (for local use as thread flags and counters)
    nonce <<= 32;
    nonce >>= 16;
    pblock->nNonce = ArithToUint256(nonce);

    uint32_t prevConsensusBranchId = CurrentEpochBranchId(pindexPrev->nHeight, chainparams.GetConsensus());

    // Fill in header
    pblock->hashPrevBlock  = pindexPrev->GetBlockHash();
    if (chainparams.GetConsensus().NetworkUpgradeActive(nHeight, Consensus::UPGRADE_NU5)) {
        // hashBlockCommitments depends on the block transactions, so we have to
        // update it whenever the coinbase transaction changes.
        //
        // - For the internal miner (either directly or via the `generate` RPC), this
        //   will occur in `IncrementExtraNonce()`, like for `hashMerkleRoot`.
        // - For `getblocktemplate`, we have two sets of fields to handle:
        //   - The `defaultroots` fields, which contain both the default value (if
        //     nothing in the template is altered), and the roots that can be used to
        //     recalculate it (if some or all of the template is altered).
        //   - The legacy `finalsaplingroothash`, `lightclientroothash`, and
        //     `blockcommitmentshash` fields, which had the semantics of "place this
        //     value into the block header and things will work" (except for in
        //     v4.6.0 where they were accidentally set to always be the NU5 value).
        //
        // To accommodate all use cases, we calculate the `hashBlockCommitments`
        // default value here (unlike `hashMerkleRoot`), and additionally cache the
        // values necessary to recalculate it.
        pblocktemplate->hashChainHistoryRoot = view.GetHistoryRoot(prevConsensusBranchId);
        pblocktemplate->hashAuthDataRoot = pblock->BuildAuthDataMerkleTree();
        pblock->hashBlockCommitments = DeriveBlockCommitmentsHash(
                pblocktemplate->hashChainHistoryRoot,
                pblocktemplate->hashAuthDataRoot);
    } else if (IsActivationHeight(nHeight, chainparams.GetConsensus(), Consensus::UPGRADE_HEARTWOOD)) {
        pblocktemplate->hashChainHistoryRoot.SetNull();
        pblocktemplate->hashAuthDataRoot.SetNull();
        pblock->hashBlockCommitments.SetNull();
    } else if (chainparams.GetConsensus().NetworkUpgradeActive(nHeight, Consensus::UPGRADE_HEARTWOOD)) {
        pblocktemplate->hashChainHistoryRoot = view.GetHistoryRoot(prevConsensusBranchId);
        pblocktemplate->hashAuthDataRoot.SetNull();
        pblock->hashBlockCommitments = pblocktemplate->hashChainHistoryRoot;
    } else {
        pblocktemplate->hashChainHistoryRoot.SetNull();
        pblocktemplate->hashAuthDataRoot.SetNull();
        pblock->hashBlockCommitments = sapling_tree.root();
    }
    UpdateTime(pblock, chainparams.GetConsensus(), pindexPrev);
    pblock->nBits          = GetNextWorkRequired(pindexPrev, pblock, chainparams.GetConsensus());
    pblock->nSolution.clear();
    pblocktemplate->vTxSigOps[0] = GetLegacySigOpCount(pblock->vtx[0]);

    CValidationState state;
    // TEST ONLY (regtest, -yugentestfault=template:<n>): the validity test of a block with a Yugen transaction fails.
    bool yugenTestFault = false;
    for (size_t i = 1; i < pblock->vtx.size() && !yugenTestFault; i++)
        if (pblock->vtx[i].IsYugen()) yugenTestFault = yugen::TestTemplateFault();
    if (yugenTestFault) state.DoS(0, false, REJECT_INVALID, "yugen-test-template-fault");
    else if (TestNewBlockAtTipValidity(state, chainparams, *pblock, true)) break;
    std::vector<uint256> yugenTxs;   // in selection order
    uint256 lastBundle;
    for (size_t i = 1; i < pblock->vtx.size(); i++) {
        if (!pblock->vtx[i].IsYugen()) continue;
        yugenTxs.push_back(pblock->vtx[i].GetHash());
        if (pblock->vtx[i].IsYugenBundle()) lastBundle = yugenTxs.back();
    }
    if (yugenTxs.empty()) {
        throw std::runtime_error(strprintf("%s: TestNewBlockAtTipValidity failed: %s", __func__, FormatStateMessage(state)));
    }
    std::set<uint256> drop;
    if (round == 0) drop.insert(lastBundle.IsNull() ? yugenTxs.back() : lastBundle);
    else drop.insert(yugenTxs.begin() + yugenTxs.size() / 2, yugenTxs.end());
    for (const uint256& txid : drop) yugen::TemplateRefuse(txid);
    LogPrintf("%s: TestNewBlockAtTipValidity failed (%s): building again without %u of the %u Yugen transactions (%s%s)\n", __func__,
              FormatStateMessage(state), (unsigned)drop.size(), (unsigned)yugenTxs.size(), drop.begin()->ToString(),
              drop.size() > 1 ? ", ..." : "");
    RemoveFromTemplate(drop);
    }

    return pblocktemplate.release();
}

bool BlockAssembler::isStillDependent(CTxMemPool::txiter iter)
{
    for (CTxMemPool::txiter parent : mempool.GetMemPoolParents(iter))
    {
        if (!inBlock.count(parent)) {
            return true;
        }
    }
    return false;
}



bool BlockAssembler::TestForBlock(CTxMemPool::txiter iter)
{
    if (nBlockSize + iter->GetTxSize() >= nBlockMaxSize) {
        // If the block is so close to full that no more txs will fit
        // or if we've tried more than 50 times to fill remaining space
        // then flag that the block is finished
        if (nBlockSize >  nBlockMaxSize - 100 || lastFewTxs > 50) {
             blockFinished = true;
             return false;
        }
        // Once we're within 1000 bytes of a full block, only look at 50 more txs
        // to try to fill the remaining space.
        if (nBlockSize > nBlockMaxSize - 1000) {
            lastFewTxs++;
        }
        LogPrintf("%s: skipping tx %s: exceeded maximum block size %u.",
                  __func__,
                  iter->GetTx().GetHash().GetHex(),
                  nBlockMaxSize);
        return false;
    }

    if (nBlockSigOps + iter->GetSigOpCount() >= MAX_BLOCK_SIGOPS) {
        // If the block has room for no more sig ops then
        // flag that the block is finished
        if (nBlockSigOps > MAX_BLOCK_SIGOPS - 2) {
            blockFinished = true;
            return false;
        }
        // Otherwise attempt to find another tx with fewer sigops
        // to put in the block.
        LogPrintf("%s: skipping tx %s: exceeds legacy max sigops %u.",
                  __func__,
                  iter->GetTx().GetHash().GetHex(),
                  MAX_BLOCK_SIGOPS);
        return false;
    }

    // Must check that lock times are still valid
    // This can be removed once MTP is always enforced
    // as long as reorgs keep the mempool consistent.
    if (!IsFinalTx(iter->GetTx(), nHeight, nLockTimeCutoff))
        return false;

    // Must check that expiry heights are still valid.
    if (IsExpiredTx(iter->GetTx(), nHeight))
        return false;

    // First use of the post-quantum features: after a reorganisation the mempool can hold what older peers refuse.
    if (PQFeatureRelayRefusal(iter->GetTx(), CCoinsViewMemPool(pcoinsTip, mempool), chainparams.GetConsensus(), nHeight))
        return false;

    // Yugen (spec 0.5.1 §16.2 W3, W5; review H-2): anchors in the window and nullifiers unspent at
    // nHeight, and room in the weight. TEMPLATE_COINBASE_RESERVE (50,000) bytes stay free for the coinbase (N-D20).
    // Review H-2: the record run the template's bundles may add to the coinbase (nYugenRunBytes, an upper
    // bound from their payee tables) and their sidecar bytes count against the block size (W2) and the
    // weight (W3) for every transaction added after them, Yugen or not.
    // Second fix pass: a Yugen transaction a template of this tip left out as the likely cause of a failure
    // is not tried again; the run's outputs count legacy sigops in the block (the coinbase's), so their
    // upper bound is reserved as the bytes are, for every transaction added after the bundle; and W5's byte
    // bound (bundle bytes and the run within BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE) is tested as its weight is.
    if (iter->GetTx().IsYugen() && yugen::TemplateRefused(iter->GetTx().GetHash())) return false;
    // The PQREADY coinbase rule, step 2: the record run is coinbase outputs (PQ-D11), so a bundle with a payee
    // script that is not post-quantum has no valid block from that height and stays out of the template.
    if (IsPQCoinbaseStep2Active(chainparams.GetConsensus(), nHeight) &&
        !yugen::TxRunScriptsAll(iter->GetTx(), [&](const CScript& s) { return IsPQCoinbaseScript(chainparams.GetConsensus(), nHeight, s); })) return false;
    // From step 1 the same holds for a payee script of a scheme that is not active, or not yet used, at nHeight.
    if (IsPQCoinbaseStep1Active(chainparams.GetConsensus(), nHeight) &&
        !yugen::TxRunScriptsAll(iter->GetTx(), [&](const CScript& s) { return !IsPQCoinbaseSchemeUnusable(chainparams.GetConsensus(), nHeight, s); })) return false;
    const unsigned int yugenRunSigOps = yugen::TxRunSigOpsMax(iter->GetTx());
    if (nYugenRunSigOps + yugenRunSigOps > 0 &&
        nBlockSigOps + iter->GetSigOpCount() + nYugenRunSigOps + yugenRunSigOps >= MAX_BLOCK_SIGOPS) return false;
    const uint64_t yugenRun = yugen::TxRunBytesMax(iter->GetTx());
    if (nYugenRunBytes + yugenRun > 0 && nBlockSize + iter->GetTxSize() + nYugenRunBytes + yugenRun >= nBlockMaxSize) return false;
    if (nYugenProofBytes > 0 && !iter->GetTx().IsYugen() &&
        nBlockSize + iter->GetTxSize() + nYugenProofBytes + nYugenRunBytes + yugen::TEMPLATE_COINBASE_RESERVE > yugen::BLOCK_WEIGHT_MAX) return false;
    if (iter->GetTx().IsYugen()) {
        // Mining policy, no consensus rule (-yugenleafwait=<seconds>, default 0: off): a leaf transfer a
        // bundler may carry stays out of the template for its first seconds in the pool, so that the bundle
        // superseding it is mined and not the leaf before it (a bundle one of whose transfers was mined as
        // a leaf is refused whole). A leaf deposit is never held: its input signatures sign the leaf
        // transaction, so no bundle record can carry it (spec §15.5).
        if (!iter->GetTx().IsYugenBundle()) {
            const int64_t nLeafWait = GetArg("-yugenleafwait", yugen::DEFAULT_LEAF_WAIT);
            const auto leaf = iter->GetTx().GetYugenTransfer();
            if (nLeafWait > 0 && leaf && leaf->valueBalance >= 0 && GetTime() < iter->GetTime() + nLeafWait) return false;
        }
        if (yugen::StaleInPool(iter->GetTx(), nHeight, -1, chainparams)) return false;
        const uint64_t pb = yugen::TxProofBytes(iter->GetTx());
        if (nBlockSize + iter->GetTxSize() + nYugenProofBytes + pb + nYugenRunBytes + yugenRun + yugen::TEMPLATE_COINBASE_RESERVE > yugen::BLOCK_WEIGHT_MAX) return false;
        if (iter->GetTx().IsYugenBundle() &&
            nYugenW5 + iter->GetTxSize() + pb + nYugenRunBytes + yugenRun + yugen::TEMPLATE_COINBASE_RESERVE > yugen::BLOCK_WEIGHT_MAX - yugen::LEAF_RESERVE) return false;
        if (iter->GetTx().IsYugenBundle() &&
            nYugenW5Bytes + iter->GetTxSize() + nYugenRunBytes + yugenRun > yugen::BLOCK_BYTES_MAX - yugen::LEAF_BYTES_RESERVE) return false;
        // §13.3.2 turnstile: the pool must hold what the template's transactions take, in order.
        const CAmount nb = yugen::Current(chainparams).balance - nYugenPoolDebit - yugen::PoolDebit(iter->GetTx());
        if (nb < 0 || nb > MAX_MONEY) return false;
        // §13.3.6: a leaf deposit may not take B above cap(h), after the template's earlier transactions (the
        // block would be invalid). A bundle's deposit that the earlier transactions crowd out is skipped (S3)
        // and its fee withheld; one that no longer fits at the tip is stale (StaleInPool above, review M-2).
        if (!iter->GetTx().IsYugenBundle() &&
            !yugen::DepositsFit(iter->GetTx(), yugen::Current(chainparams).balance - nYugenPoolDebit,
                                yugen::PoolCap(chainparams.GetConsensus().vYugenPoolCap, nHeight)))
            return false;
    }

    // UPGRADE_VAULT: a trial against the running set state, committed below once nothing else can refuse the tx.
    // Try also rechecks PQ input scripts and BIP68 sequence locks at nHeight (parity with v4.5.0, audit 04/F-4; see vault/node.cpp).
    if (vaultRun) {
        if (auto vaultBad = vaultRun->Try(iter->GetTx())) {
            LogPrint("vault", "CreateNewBlock(): skipping %s: %s\n", iter->GetTx().GetHash().ToString(), vaultBad->c_str());
            return false;
        }
    }

    // The YED module (upgrade plan U-21), after the primitive's trial: a candidate the module finds invalid
    // at nHeight, after the candidates before it, is skipped; a kept one's effect joins the template overlay,
    // so it runs last but the turnstile (6.20.0's TestBlockValidity runs no scripts, finding 28).
    if (ybview && !yellowback::policy::FilterTemplate(*ybview, iter->GetTx(), nHeight)) return false;

    if (chainparams.ZIP209Enabled()) {
        // Does this transaction lead to a turnstile violation?

        CAmount sproutValueDummy = sproutValue;
        CAmount saplingValueDummy = saplingValue;
        CAmount orchardValueDummy = orchardValue;

        saplingValueDummy += -iter->GetTx().GetValueBalanceSapling();
        orchardValueDummy += -iter->GetTx().GetOrchardBundle().GetValueBalance();

        for (auto js : iter->GetTx().vJoinSplit) {
            sproutValueDummy += js.vpub_old;
            sproutValueDummy -= js.vpub_new;
        }

        if (sproutValueDummy < 0) {
            LogPrintf("CreateNewBlock: tx %s appears to violate Sprout turnstile\n",
                      iter->GetTx().GetHash().GetHex());
            return false;
        }
        if (saplingValueDummy < 0) {
            LogPrintf("CreateNewBlock: tx %s appears to violate Sapling turnstile\n",
                      iter->GetTx().GetHash().GetHex());
            return false;
        }
        if (orchardValueDummy < 0) {
            LogPrintf("CreateNewBlock: tx %s appears to violate Orchard turnstile\n",
                      iter->GetTx().GetHash().GetHex());
            return false;
        }

        // We update this here instead of in AddToBlock to avoid recalculating
        // the deltas, because there are no more checks and we know that the
        // transaction will be added to the block.
        sproutValue = sproutValueDummy;
        saplingValue = saplingValueDummy;
        orchardValue = orchardValueDummy;
    }

    if (vaultRun) vaultRun->Commit();

    return true;
}

// Template policy: the Yugen coinbase tail of the selected transactions. When their trial as one
// block fails, no coinbase over them is valid, so the cause leaves the template: a transaction the trial
// refused (at most once per Yugen transaction selected); else, twice at most, the transaction the trial was
// at when it failed without a verdict (a verifier fault, a timeout) or, for a refusal of the block as a
// whole (its weight, the record run), the bundle selected last; only then every Yugen transaction. Each time
// with every template transaction that spends from a removed one (transitively, by an input or a bundled
// deposit's input) and its fee, size and sigops; the other selection is kept. Nothing is remembered here:
// a fault is this node's and may pass, and the trial costs the same at the next template.
yugen::CoinbaseTail BlockAssembler::YugenTemplateTail()
{
    size_t nYugen = 0;
    for (size_t i = 1; i < pblock->vtx.size(); i++) nYugen += pblock->vtx[i].IsYugen();
    int unnamed = 0;
    for (size_t tries = 0;; tries++) {
        yugen::CoinbaseTail tail =
            yugen::TemplateCoinbaseTail(std::vector<CTransaction>(pblock->vtx.begin() + 1, pblock->vtx.end()), nHeight, chainparams);
        if (tail.ok) return tail;
        std::set<uint256> drop;
        if (!tail.refused.IsNull() && tries < nYugen) {
            drop.insert(tail.refused);
        } else if (unnamed < 2) {
            unnamed++;
            uint256 culprit = tail.suspect, lastYugen;
            for (size_t i = 1; i < pblock->vtx.size(); i++) {
                if (!pblock->vtx[i].IsYugen()) continue;
                lastYugen = pblock->vtx[i].GetHash();
                if (tail.suspect.IsNull() && pblock->vtx[i].IsYugenBundle()) culprit = lastYugen;
            }
            if (culprit.IsNull()) culprit = lastYugen;
            if (!culprit.IsNull()) drop.insert(culprit);
        }
        const bool one = !drop.empty();
        if (!one) {
            for (size_t i = 1; i < pblock->vtx.size(); i++)
                if (pblock->vtx[i].IsYugen()) drop.insert(pblock->vtx[i].GetHash());
        }
        LogPrintf("%s: Yugen template trial failed (%s): leaving out %s\n", __func__, tail.reason,
                  one ? drop.begin()->ToString() : "every Yugen transaction");
        RemoveFromTemplate(drop);
    }
}

void BlockAssembler::RemoveFromTemplate(std::set<uint256> drop)
{
    std::vector<CTransaction> vtx{pblock->vtx[0]};
    std::vector<CAmount> fees{pblocktemplate->vTxFees[0]};
    std::vector<int64_t> sigops{pblocktemplate->vTxSigOps[0]};
    for (size_t i = 1; i < pblock->vtx.size(); i++) {
        const CTransaction& tx = pblock->vtx[i];
        bool out = drop.count(tx.GetHash()) > 0;
        for (const CTxIn& in : tx.vin) out = out || drop.count(in.prevout.hash);
        if (tx.IsYugenBundle())
            for (const COutPoint& p : yugen::RecordPrevouts(tx, std::vector<bool>(tx.GetYugenTransfers().size(), true)))
                out = out || drop.count(p.hash);
        if (!out) {
            vtx.push_back(tx);
            fees.push_back(pblocktemplate->vTxFees[i]);
            sigops.push_back(pblocktemplate->vTxSigOps[i]);
            continue;
        }
        drop.insert(tx.GetHash());
        CTxMemPool::txiter it = mempool.mapTx.find(tx.GetHash());
        if (it != mempool.mapTx.end()) {
            nBlockSize -= it->GetTxSize();
            inBlock.erase(it);
        }
        nYugenProofBytes -= yugen::TxProofBytes(tx);
        nYugenRunBytes -= yugen::TxRunBytesMax(tx);
        if (tx.IsYugenBundle() && it != mempool.mapTx.end()) nYugenW5 -= it->GetTxSize() + yugen::TxProofBytes(tx);
        if (tx.IsYugenBundle() && it != mempool.mapTx.end()) nYugenW5Bytes -= it->GetTxSize();
        nYugenRunSigOps -= yugen::TxRunSigOpsMax(tx);
        nYugenPoolDebit -= yugen::PoolDebit(tx);
        --nBlockTx;
        nBlockSigOps -= pblocktemplate->vTxSigOps[i];
        nFees -= pblocktemplate->vTxFees[i];
    }
    pblock->vtx = std::move(vtx);
    pblocktemplate->vTxFees = std::move(fees);
    pblocktemplate->vTxSigOps = std::move(sigops);
}

void BlockAssembler::AddToBlock(CTxMemPool::txiter iter)
{
    pblock->vtx.push_back(iter->GetTx());
    pblocktemplate->vTxFees.push_back(iter->GetFee());
    pblocktemplate->vTxSigOps.push_back(iter->GetSigOpCount());
    nBlockSize += iter->GetTxSize();
    nYugenProofBytes += yugen::TxProofBytes(iter->GetTx());
    nYugenRunBytes += yugen::TxRunBytesMax(iter->GetTx());
    if (iter->GetTx().IsYugenBundle()) nYugenW5 += iter->GetTxSize() + yugen::TxProofBytes(iter->GetTx());
    if (iter->GetTx().IsYugenBundle()) nYugenW5Bytes += iter->GetTxSize();
    nYugenRunSigOps += yugen::TxRunSigOpsMax(iter->GetTx());
    nYugenPoolDebit += yugen::PoolDebit(iter->GetTx());
    ++nBlockTx;
    nBlockSigOps += iter->GetSigOpCount();
    nFees += iter->GetFee();
    inBlock.insert(iter);

    bool fPrintPriority = GetBoolArg("-printpriority", DEFAULT_PRINTPRIORITY);
    if (fPrintPriority) {
        LogPrintf("%s: txid %s; modified fee %s; conventional fee %s; size %d bytes; logical actions %d; unpaid actions %d\n",
                  __func__,
                  iter->GetTx().GetHash().ToString(),
                  FormatMoney(iter->GetModifiedFee()),
                  FormatMoney(iter->GetTx().GetConventionalFee()),
                  iter->GetTxSize(),
                  iter->GetTx().GetLogicalActionCount(),
                  iter->GetUnpaidActionCount());
    }
}

void BlockAssembler::constructZIP317BlockTemplate()
{
    CTxMemPool::weightedCandidates candidatesPayingConventionalFee;
    CTxMemPool::weightedCandidates candidatesNotPayingConventionalFee;

    for (auto mi = mempool.mapTx.begin(); mi != mempool.mapTx.end(); ++mi)
    {
        int128_t weightRatio = mi->GetWeightRatio();
        if (weightRatio >= WEIGHT_RATIO_SCALE) {
            candidatesPayingConventionalFee.add(mi->GetTx().GetHash(), mi, weightRatio);
        } else {
            candidatesNotPayingConventionalFee.add(mi->GetTx().GetHash(), mi, weightRatio);
        }
    }

    CTxMemPool::queueEntries waiting;
    CTxMemPool::queueEntries cleared;
    addTransactions(candidatesPayingConventionalFee, waiting, cleared);
    addTransactions(candidatesNotPayingConventionalFee, waiting, cleared);
}

void BlockAssembler::addTransactions(
    CTxMemPool::weightedCandidates& candidates,
    CTxMemPool::queueEntries& waiting,
    CTxMemPool::queueEntries& cleared)
{
    size_t nBlockUnpaidActions = 0;

    while (!blockFinished && !(candidates.empty() && cleared.empty()))
    {
        CTxMemPool::txiter iter;
        if (cleared.empty()) {
            // If no txs that were previously postponed are available to try
            // again, then select the next transaction randomly by weight ratio
            // from the candidate set.
            assert(!candidates.empty());
            iter = std::get<1>(candidates.takeRandom().value());
        } else {
            // If a previously postponed tx is available to try again, then it
            // has already been randomly sampled, so just take it in order.
            iter = cleared.front();
            cleared.pop_front();
        }

        // The tx should never already be in the block for ZIP 317.
        assert(inBlock.count(iter) == 0);

        // If the tx would cause the block to exceed the unpaid action limit, skip it.
        // A tx that pays at least the conventional fee will have no unpaid actions.
        size_t txUnpaidActions = iter->GetUnpaidActionCount();
        if (nBlockUnpaidActions + txUnpaidActions > nBlockUnpaidActionLimit) {
            continue;
        }

        // If tx is dependent on other mempool transactions that haven't yet been
        // included then put it in the waiting queue.
        if (isStillDependent(iter)) {
            waiting.push_back(iter);
            continue;
        }

        // If this tx fits in the block add it, otherwise keep looping.
        if (TestForBlock(iter)) {
            AddToBlock(iter);
            nBlockUnpaidActions += txUnpaidActions;

            // This tx was successfully added, so add waiting transactions that
            // depend on this one to the cleared queue to try again.
            //
            // TODO: This makes the overall algorithm O(n^2 log n) in the worst case
            // of a linear dependency chain. (children is a std::map; its count method
            // is O(log n) given the maximum number of children at each step, and is
            // called O(n^2) times.) Daira conjectures that O(n log n) is possible.
            auto children = mempool.GetMemPoolChildren(iter);
            CTxMemPool::queueEntries stillWaiting;
            for (CTxMemPool::txiter maybeChild : waiting)
            {
                if (children.count(maybeChild) > 0) {
                    cleared.push_back(maybeChild);
                } else {
                    stillWaiting.push_back(maybeChild);
                }
            }
            waiting.swap(stillWaiting);
        }
    }
}


//////////////////////////////////////////////////////////////////////////////
//
// Internal miner
//

#ifdef ENABLE_MINING

class MinerAddressScript : public CReserveScript
{
    // CReserveScript requires implementing this function, so that if an
    // internal (not-visible) wallet address is used, the wallet can mark it as
    // important when a block is mined (so it then appears to the user).
    // If -mineraddress is set, the user already knows about and is managing the
    // address, so we don't need to do anything here.
    void KeepScript() {}
};

std::optional<MinerAddress> ExtractMinerAddress::operator()(const CKeyID &keyID) const {
    boost::shared_ptr<MinerAddressScript> mAddr(new MinerAddressScript());
    mAddr->reserveScript = CScript() << OP_DUP << OP_HASH160 << ToByteVector(keyID) << OP_EQUALVERIFY << OP_CHECKSIG;
    return mAddr;
}
std::optional<MinerAddress> ExtractMinerAddress::operator()(const CScriptID &addr) const {
    return std::nullopt;
}
std::optional<MinerAddress> ExtractMinerAddress::operator()(const libzcash::SproutPaymentAddress &addr) const {
    return std::nullopt;
}
std::optional<MinerAddress> ExtractMinerAddress::operator()(const libzcash::SaplingPaymentAddress &addr) const {
    return addr;
}
std::optional<MinerAddress> ExtractMinerAddress::operator()(const libzcash::UnifiedAddress &addr) const {
    auto preferred = addr.GetPreferredRecipientAddress(consensus, height);
    if (preferred.has_value()) {
        return examine(preferred.value(), match {
            [&](const libzcash::OrchardRawAddress addr) -> std::optional<MinerAddress> { return MinerAddress(addr); },
            [&](const libzcash::SaplingPaymentAddress addr) -> std::optional<MinerAddress> { return MinerAddress(addr); },
            [&](const CKeyID keyID) -> std::optional<MinerAddress> { return operator()(keyID); },
            [&](const auto other) -> std::optional<MinerAddress> { return std::nullopt; }
        });
    } else {
        return std::nullopt;
    }
}


void GetMinerAddress(std::optional<MinerAddress> &minerAddress)
{
    KeyIO keyIO(Params());

    // If the user sets a UA miner address with an Orchard component, we want to ensure we
    // start using it once we reach that height.
    int height;
    {
        LOCK(cs_main);
        height = chainActive.Height() + 1;
    }

    auto mAddrArg = GetArg("-mineraddress", "");
    auto zaddr0 = keyIO.DecodePaymentAddress(mAddrArg);
    // A post-quantum address is no PaymentAddress (D-Q-20): the miner pays its script. Whether a template
    // may pay it at its height is CreateNewBlock's check (PQCoinbaseMinerAddressRefusal).
    if (!zaddr0.has_value()) {
        const CTxDestination dest = keyIO.DecodeDestination(mAddrArg);
        if (IsPQKeyDestination(dest)) {
            boost::shared_ptr<MinerAddressScript> mAddr(new MinerAddressScript());
            mAddr->reserveScript = GetScriptForDestination(dest);
            minerAddress = mAddr;
            return;
        }
    }
    if (zaddr0.has_value()) {
        auto zaddr = std::visit(ExtractMinerAddress(Params().GetConsensus(), height), zaddr0.value());
        if (zaddr.has_value()) {
            minerAddress = zaddr.value();
        }
    }
}

void IncrementExtraNonce(
    CBlockTemplate* pblocktemplate,
    const CBlockIndex* pindexPrev,
    unsigned int& nExtraNonce,
    const Consensus::Params& consensusParams)
{
    CBlock *pblock = &pblocktemplate->block;
    // Update nExtraNonce
    static uint256 hashPrevBlock;
    if (hashPrevBlock != pblock->hashPrevBlock)
    {
        nExtraNonce = 0;
        hashPrevBlock = pblock->hashPrevBlock;
    }
    ++nExtraNonce;
    unsigned int nHeight = pindexPrev->nHeight+1; // Height first in coinbase required for block.version=2
    CMutableTransaction txCoinbase(pblock->vtx[0]);
    txCoinbase.vin[0].scriptSig = (CScript() << nHeight << CScriptNum(nExtraNonce)) + COINBASE_FLAGS;
    assert(txCoinbase.vin[0].scriptSig.size() <= 100);

    pblock->vtx[0] = txCoinbase;
    pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);
    if (consensusParams.NetworkUpgradeActive(nHeight, Consensus::UPGRADE_NU5)) {
        pblocktemplate->hashAuthDataRoot = pblock->BuildAuthDataMerkleTree();
        pblock->hashBlockCommitments = DeriveBlockCommitmentsHash(
            pblocktemplate->hashChainHistoryRoot,
            pblocktemplate->hashAuthDataRoot);
    }
}

static bool ProcessBlockFound(const CBlock* pblock, const CChainParams& chainparams)
{
    LogPrintf("%s\n", pblock->ToString());
    LogPrintf("generated %s\n", FormatMoney(pblock->vtx[0].vout[0].nValue));

    // Found a solution
    {
        LOCK(cs_main);
        if (pblock->hashPrevBlock != chainActive.Tip()->GetBlockHash())
            return error("ZcashMiner: generated block is stale");
    }

    // Process this block the same as if we had received it from another node
    CValidationState state;
    if (!ProcessNewBlock(state, chainparams, NULL, pblock, true, NULL))
        return error("ZcashMiner: ProcessNewBlock, block not accepted");

    TrackMinedBlock(pblock->GetHash());

    return true;
}

void static BitcoinMiner(const CChainParams& chainparams)
{
    LogPrintf("YcashMiner started\n");
    SetThreadPriority(THREAD_PRIORITY_LOWEST);
    RenameThread("ycash-miner");

    // Each thread has its own counter
    unsigned int nExtraNonce = 0;

    std::optional<MinerAddress> maybeMinerAddress;
    GetMainSignals().AddressForMining(maybeMinerAddress);

    // n, k are refreshed per iteration below to track the height-aware
    // Equihash parameters returned by CChainParams::EquihashN/K(). They are
    // declared here so the per-thread cancellation/solver state below can
    // capture them by reference.
    unsigned int n = chainparams.GetConsensus().nEquihashN;
    unsigned int k = chainparams.GetConsensus().nEquihashK;

    std::string solver = GetArg("-equihashsolver", "default");
    assert(solver == "tromp" || solver == "default");
    LogPrint("pow", "Using Equihash solver \"%s\" (initial n = %u, k = %u; refreshed per block)\n", solver, n, k);

    std::mutex m_cs;
    bool cancelSolver = false;
    boost::signals2::connection c = uiInterface.NotifyBlockTip.connect(
        [&m_cs, &cancelSolver](bool, const CBlockIndex *) mutable {
            std::lock_guard<std::mutex> lock{m_cs};
            cancelSolver = true;
        }
    );
    miningTimer.start();

    try {
        // Throw an error if no address valid for mining was provided.
        if (!(maybeMinerAddress.has_value() && std::visit(IsValidMinerAddress(), maybeMinerAddress.value()))) {
            throw std::runtime_error("No miner address available (mining requires a wallet or -mineraddress)");
        }
        auto minerAddress = maybeMinerAddress.value();
        std::string lastRefusal;   // the PQREADY coinbase rule's refusal of the address, while it lasts
        MinerAddressRefreshGate refreshGate;   // the tip and lock state the address was last resolved against

        while (true) {
            if (chainparams.MiningRequiresPeers()) {
                // Busy-wait for the network to come online so we don't waste time mining
                // on an obsolete chain. In regtest mode we expect to fly solo.
                miningTimer.stop();
                do {
                    bool fvNodesEmpty;
                    {
                        LOCK(cs_vNodes);
                        fvNodesEmpty = vNodes.empty();
                    }
                    if (!fvNodesEmpty && !IsInitialBlockDownload(chainparams.GetConsensus()))
                        break;
                    MilliSleep(1000);
                } while (true);
                miningTimer.start();
            }

            //
            // Create new block
            //
            unsigned int nTransactionsUpdatedLast = mempool.GetTransactionsUpdated();
            CBlockIndex* pindexPrev;
            {
                LOCK(cs_main);
                pindexPrev = chainActive.Tip();
            }

            // If we don't have a valid chain tip to work from, wait and try again.
            if (pindexPrev == nullptr) {
                MilliSleep(1000);
                continue;
            }

            // Refresh the Equihash parameters for the height of the block we
            // are about to assemble. On Ycash these change at UPGRADE_YCASH
            // from (200, 9) to (192, 7); the miner thread must follow the
            // chain across that boundary.
            n = chainparams.EquihashN(pindexPrev->nHeight + 1);
            k = chainparams.EquihashK(pindexPrev->nHeight + 1);

            // The mining address is resolved again where the next block cannot pay the one in hand
            // (RefreshMinerAddress), under cs_main so that the template is built on the tip it was resolved for,
            // and only when the tip or the wallet's lock state has changed since it was last resolved.
            unique_ptr<CBlockTemplate> pblocktemplate;
            try {
                LOCK(cs_main);
                RefreshMinerAddress(minerAddress, chainActive.Tip(), chainparams.GetConsensus(), refreshGate);
                pblocktemplate.reset(BlockAssembler(chainparams).CreateNewBlock(minerAddress));
            } catch (const std::runtime_error& e) {
                // The PQREADY coinbase rule refuses this address at the next height (a wallet that is locked
                // at step 2, a post-quantum -mineraddress below PQREADY or its scheme's height): the thread
                // waits and tries again, so unlocking the wallet or reaching the height resumes mining with
                // no restart. Logged once per change of the refusal. Any other error ends the thread as before.
                const std::string what = e.what();
                if (what.rfind("pq-coinbase-miner-address: ", 0) != 0) throw;
                if (what != lastRefusal) {
                    LogPrintf("ZcashMiner: waiting: %s\n", what);
                    lastRefusal = what;
                }
                MilliSleep(1000);
                continue;
            }
            if (!lastRefusal.empty()) {
                LogPrintf("ZcashMiner: the mining address is accepted again; mining resumes\n");
                lastRefusal.clear();
            }
            if (!pblocktemplate.get())
            {
                if (GetArg("-mineraddress", "").empty()) {
                    LogPrintf("Error in ZcashMiner: Keypool ran out, please call keypoolrefill before restarting the mining thread\n");
                } else {
                    // Should never reach here, because -mineraddress validity is checked in init.cpp
                    LogPrintf("Error in ZcashMiner: Invalid -mineraddress\n");
                }
                return;
            }
            CBlock *pblock = &pblocktemplate->block;
            {
                LOCK(cs_main);   // K17: COINBASE_FLAGS is assigned under cs_main
                IncrementExtraNonce(pblocktemplate.get(), pindexPrev, nExtraNonce, chainparams.GetConsensus());
            }

            LogPrintf("Running ZcashMiner with %u transactions in block (%u bytes)\n", pblock->vtx.size(),
                ::GetSerializeSize(*pblock, SER_NETWORK, PROTOCOL_VERSION));

            //
            // Search
            //
            int64_t nStart = GetTime();
            arith_uint256 hashTarget = arith_uint256().SetCompact(pblock->nBits);

            while (true) {
                // Hash state
                eh_HashState state = EhInitialiseState(n, k);

                // I = the block header minus nonce and solution.
                CEquihashInput I{*pblock};
                CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
                ss << I;

                // H(I||...
                state.Update((unsigned char*)&ss[0], ss.size());

                // H(I||V||...
                eh_HashState curr_state = state;
                curr_state.Update(pblock->nNonce.begin(), pblock->nNonce.size());

                // (x_1, x_2, ...) = A(I, V, n, k)
                LogPrint("pow", "Running Equihash solver \"%s\" with nNonce = %s\n",
                         solver, pblock->nNonce.ToString());

                std::function<bool(std::vector<unsigned char>)> validBlock =
                        [&pblock, &hashTarget, &chainparams, &m_cs, &cancelSolver, &minerAddress]
                        (std::vector<unsigned char> soln) {
                    // Write the solution to the hash and compute the result.
                    LogPrint("pow", "- Checking solution against target\n");
                    pblock->nSolution = soln;
                    solutionTargetChecks.increment();

                    if (UintToArith256(pblock->GetHash()) > hashTarget) {
                        return false;
                    }

                    // Found a solution
                    SetThreadPriority(THREAD_PRIORITY_NORMAL);
                    LogPrintf("ZcashMiner:\n");
                    LogPrintf("proof-of-work found  \n  hash: %s  \ntarget: %s\n", pblock->GetHash().GetHex(), hashTarget.GetHex());
                    if (ProcessBlockFound(pblock, chainparams)) {
                        // Ignore chain updates caused by us
                        std::lock_guard<std::mutex> lock{m_cs};
                        cancelSolver = false;
                    }
                    SetThreadPriority(THREAD_PRIORITY_LOWEST);
                    std::visit(KeepMinerAddress(), minerAddress);

                    // In regression test mode, stop mining after a block is found.
                    if (chainparams.MineBlocksOnDemand()) {
                        // Increment here because throwing skips the call below
                        ehSolverRuns.increment();
                        throw boost::thread_interrupted();
                    }

                    return true;
                };
                std::function<bool(EhSolverCancelCheck)> cancelled = [&m_cs, &cancelSolver](EhSolverCancelCheck pos) {
                    std::lock_guard<std::mutex> lock{m_cs};
                    return cancelSolver;
                };

                // TODO: factor this out into a function with the same API for each solver.
                if (solver == "tromp") {
                    std::function<void()> incrementRuns = [&]() { ehSolverRuns.increment(); };
                    std::function<bool(size_t s, const std::vector<uint32_t>&)> checkSolution = [&](size_t s, const std::vector<uint32_t>& index_vector) {
                        LogPrint("pow", "Checking solution %d\n", s+1);
                        return validBlock(GetMinimalFromIndices(index_vector, DIGITBITS));
                    };
                    equihash_solve(curr_state.inner, incrementRuns, checkSolution);
                } else {
                    try {
                        // If we find a valid block, we rebuild
                        bool found = EhOptimisedSolve(n, k, curr_state, validBlock, cancelled);
                        ehSolverRuns.increment();
                        if (found) {
                            break;
                        }
                    } catch (EhSolverCancelledException&) {
                        LogPrint("pow", "Equihash solver cancelled\n");
                        std::lock_guard<std::mutex> lock{m_cs};
                        cancelSolver = false;
                    }
                }

                // Check for stop or if block needs to be rebuilt
                boost::this_thread::interruption_point();
                // Regtest mode doesn't require peers
                if (vNodes.empty() && chainparams.MiningRequiresPeers())
                    break;
                if ((UintToArith256(pblock->nNonce) & 0xffff) == 0xffff)
                    break;
                if (mempool.GetTransactionsUpdated() != nTransactionsUpdatedLast && GetTime() - nStart > 60)
                    break;
                if (pindexPrev != chainActive.Tip())
                    break;

                // Update nNonce and nTime
                pblock->nNonce = ArithToUint256(UintToArith256(pblock->nNonce) + 1);
                if (UpdateTime(pblock, chainparams.GetConsensus(), pindexPrev) < 0)
                    break; // Recreate the block if the clock has run backwards,
                           // so that we can use the correct time.
                if (chainparams.GetConsensus().nPowAllowMinDifficultyBlocksAfterHeight != std::nullopt)
                {
                    // Changing pblock->nTime can change work required on testnet:
                    hashTarget.SetCompact(pblock->nBits);
                }
            }
        }
    }
    catch (const boost::thread_interrupted&)
    {
        miningTimer.stop();
        c.disconnect();
        LogPrintf("ZcashMiner terminated\n");
        throw;
    }
    catch (const std::runtime_error &e)
    {
        miningTimer.stop();
        c.disconnect();
        LogPrintf("ZcashMiner runtime error: %s\n", e.what());
        return;
    }
    miningTimer.stop();
    c.disconnect();
}

void GenerateBitcoins(bool fGenerate, int nThreads, const CChainParams& chainparams)
{
    static boost::thread_group* minerThreads = NULL;

    if (nThreads < 0)
        nThreads = GetNumCores();

    if (minerThreads != NULL)
    {
        minerThreads->interrupt_all();
        minerThreads->join_all();
        delete minerThreads;
        minerThreads = NULL;
    }

    if (nThreads == 0 || !fGenerate)
        return;

    minerThreads = new boost::thread_group();
    for (int i = 0; i < nThreads; i++) {
        minerThreads->create_thread(boost::bind(&BitcoinMiner, boost::cref(chainparams)));
    }
}

#endif // ENABLE_MINING
