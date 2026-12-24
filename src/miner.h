// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2013 The Bitcoin Core developers
// Copyright (c) 2017-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_MINER_H
#define BITCOIN_MINER_H

#include "primitives/block.h"
#include "txmempool.h"
#include "weighted_map.h"

#include <stdint.h>
#include <memory>
#include <set>
#include <variant>

#include <boost/shared_ptr.hpp>

class CBlockIndex;
class CChainParams;
class CScript;

namespace Consensus { struct Params; };
namespace yellowback { class TemplateView; }
namespace vault { class TemplateRun; }

static const bool DEFAULT_GENERATE = false;
static const int DEFAULT_GENERATE_THREADS = 1;

static const bool DEFAULT_PRINTPRIORITY = false;

typedef std::variant<
    libzcash::OrchardRawAddress,
    libzcash::SaplingPaymentAddress,
    boost::shared_ptr<CReserveScript>> MinerAddress;

class ExtractMinerAddress
{
    const Consensus::Params& consensus;
    int height;

public:
    ExtractMinerAddress(const Consensus::Params& consensus, int height) :
        consensus(consensus), height(height) {}

    std::optional<MinerAddress> operator()(const CKeyID &keyID) const;
    std::optional<MinerAddress> operator()(const CScriptID &addr) const;
    std::optional<MinerAddress> operator()(const libzcash::SproutPaymentAddress &addr) const;
    std::optional<MinerAddress> operator()(const libzcash::SaplingPaymentAddress &addr) const;
    std::optional<MinerAddress> operator()(const libzcash::UnifiedAddress &addr) const;
};

class KeepMinerAddress
{
public:
    KeepMinerAddress() {}

    void operator()(const libzcash::OrchardRawAddress &addr) const {}
    void operator()(const libzcash::SaplingPaymentAddress &pa) const {}
    void operator()(const boost::shared_ptr<CReserveScript> &coinbaseScript) const {
        coinbaseScript->KeepScript();
    }
};

bool IsShieldedMinerAddress(const MinerAddress& minerAddr);

/** The PQREADY coinbase rule as the node's own miner follows it (doc/pqready.md): why a block template at
 *  nHeight cannot pay `minerAddr`, or "" when it can. From step 2 (IsPQCoinbaseStep2Active) only a
 *  coinbase-eligible post-quantum script is paid; a post-quantum script is paid from the PQREADY upgrade
 *  (before step 1 its reward is shielded like any coinbase) and only where its scheme is active at nHeight
 *  and in use (IsPQCoinbaseSchemeUnusable). */
std::string PQCoinbaseMinerAddressRefusal(const MinerAddress& minerAddr, int nHeight, const Consensus::Params& consensus);

/** Resolve the mining address again (the AddressForMining signal) where a block at nHeight cannot pay `minerAddr`
 *  and no -mineraddress is set: a wallet node moves to its post-quantum mining address at step 2 without a
 *  restart. Called per template by the built-in miner, `generate` and a getblocktemplate long poll. Otherwise
 *  `minerAddr` is left as it is. */
void RefreshMinerAddress(MinerAddress& minerAddr, int nHeight, const Consensus::Params& consensus);

/** The wallet was locked, unlocked or encrypted (CCryptoKeyStore::NotifyStatusChanged; init connects the wallet). */
void NotifyMinerWalletStatusChanged();

/** What the built-in miner last resolved its address against: the tip and the wallet's lock state. */
struct MinerAddressRefreshGate {
    uint256 tip;
    uint64_t walletStatus = 0;
    bool resolved = false;
};

/** RefreshMinerAddress for the built-in miner's loop: the address is resolved again only when the tip or the
 *  wallet's lock state has changed since the last call. A template the PQREADY coinbase rule refuses (a locked
 *  wallet at step 2) is retried every second; without the gate each retry reserved and returned a keypool key.
 *  A wallet fixed live without a restart (a seed or key added) is resolved again only on the next tip or lock-state
 *  change, not at once: restart the node, as the refusal message says. */
void RefreshMinerAddress(MinerAddress& minerAddr, const CBlockIndex* tip, const Consensus::Params& consensus,
                         MinerAddressRefreshGate& gate);

class IsValidMinerAddress
{
public:
    IsValidMinerAddress() {}

    bool operator()(const libzcash::OrchardRawAddress &addr) const {
        return true;
    }
    bool operator()(const libzcash::SaplingPaymentAddress &pa) const {
        return true;
    }
    bool operator()(const boost::shared_ptr<CReserveScript> &coinbaseScript) const {
        // Return false if no script was provided.  This can happen
        // due to some internal error but also if the keypool is empty.
        // In the latter case, already the pointer is NULL.
        return coinbaseScript.get() && !coinbaseScript->reserveScript.empty();
    }
};

struct CBlockTemplate
{
    CBlock block;
    // Cached whenever we update `block`, so we can update hashBlockCommitments
    // when we change the coinbase transaction.
    uint256 hashChainHistoryRoot;
    // Cached whenever we update `block`, so we can return it from `getblocktemplate`
    // (enabling the caller to update `hashBlockCommitments` when they change
    // `hashPrevBlock`).
    uint256 hashAuthDataRoot;
    std::vector<CAmount> vTxFees;
    std::vector<int64_t> vTxSigOps;
};

CMutableTransaction CreateCoinbaseTransaction(const CChainParams& chainparams, CAmount nFees, const MinerAddress& minerAddress, int nHeight);
/** The same coinbase with the scriptSig bytes after `<height> OP_0` given by the caller instead of read from the
 *  global COINBASE_FLAGS (which belongs to CreateNewBlock, under cs_main). The outputs, the development-fund
 *  rule (-ydf included) and the Sapling proof are those of the function above: it calls this one. Holds no lock
 *  and needs none, so getcoinbasetemplatefor proves outside cs_main. */
CMutableTransaction CreateCoinbaseTransaction(const CChainParams& chainparams, CAmount nFees, const MinerAddress& minerAddress, int nHeight, const CScript& coinbaseFlags);
// Yugen: with the record run (spec 0.5.1 §13.3.12) as the last transparent outputs, paid out of nFees.
CMutableTransaction CreateCoinbaseTransaction(const CChainParams& chainparams, CAmount nFees, const MinerAddress& minerAddress, int nHeight, const CScript& coinbaseFlags, const std::vector<std::pair<CAmount, CScript>>& yugenRun);

/** Generate a new block, without valid proof-of-work */
namespace yugen { struct CoinbaseTail; }

class BlockAssembler
{
private:
    // The constructed block template
    std::unique_ptr<CBlockTemplate> pblocktemplate;
    // A convenience pointer that always refers to the CBlock in pblocktemplate
    CBlock* pblock;

    // Configuration parameters for the block size and unpaid action limit
    unsigned int nBlockMaxSize;
    size_t nBlockUnpaidActionLimit;

    // Information on the current status of the block
    uint64_t nBlockSize;
    uint64_t nYugenProofBytes{0};   // sidecar proof bytes (spec 0.5.1 §16.2 W3)
    uint64_t nYugenRunBytes{0};     // reserve for the coinbase record run of the selected bundles (review H-2)
    uint64_t nYugenW5{0};           // bundle bytes and proofs (W5)
    uint64_t nYugenW5Bytes{0};      // bundle bytes without proofs (W5's byte bound)
    unsigned int nYugenRunSigOps{0}; // legacy sigops the record run of the selected bundles may add to the coinbase
    CAmount nYugenPoolDebit{0};     // what the template's Yugen transactions take from the pool (§13.3.2)
    uint64_t nBlockTx;
    unsigned int nBlockSigOps;
    CAmount nFees;
    CTxMemPool::setEntries inBlock;

    // Information on the current chain state after this block
    CAmount sproutValue;
    CAmount saplingValue;
    CAmount orchardValue;

    // Chain context for the block
    int nHeight;
    int64_t nLockTimeCutoff;
    const CChainParams& chainparams;

    // Yellowback (TPL-1/2): the template's overlay view; points into CreateNewBlock's frame, valid only during it
    yellowback::TemplateView* ybview = nullptr;
    // UPGRADE_VAULT (plan §15.6 "Miner"): the template's running set state; points into CreateNewBlock's frame
    vault::TemplateRun* vaultRun = nullptr;

    // Variables used for addScoreTxs and addPriorityTxs
    int lastFewTxs;
    bool blockFinished;

public:
    BlockAssembler(const CChainParams& chainparams);
    /** Construct a new block template with coinbase to minerAddress */
    CBlockTemplate* CreateNewBlock(
        const MinerAddress& minerAddress,
        const std::optional<CMutableTransaction>& next_coinbase_mtx = std::nullopt);

private:
    void constructZIP317BlockTemplate();
    void addTransactions(
        CTxMemPool::weightedCandidates& candidates,
        CTxMemPool::queueEntries& waiting,
        CTxMemPool::queueEntries& cleared);

    // utility functions
    /** Clear the block's state and prepare for assembling a new block */
    void resetBlock(const MinerAddress& minerAddress);
    /** Add a tx to the block */
    void AddToBlock(CTxMemPool::txiter iter);
    /** Yugen: the coinbase tail, leaving out the Yugen transactions whose trial fails */
    yugen::CoinbaseTail YugenTemplateTail();
    /** Remove these transactions and every template transaction spending from them (transitively) */
    void RemoveFromTemplate(std::set<uint256> drop);

    // Methods for how to add transactions to a block.
    /** Add transactions based on modified feerate */
    void addScoreTxs();

    // helper function for addScoreTxs and addPriorityTxs
    /** Test if tx will still "fit" in the block */
    bool TestForBlock(CTxMemPool::txiter iter);
    /** Test if tx still has unconfirmed parents not yet in block */
    bool isStillDependent(CTxMemPool::txiter iter);
};

#ifdef ENABLE_MINING
/** Get -mineraddress */
void GetMinerAddress(std::optional<MinerAddress> &minerAddress);
/** Modify the extranonce in a block */
void IncrementExtraNonce(
    CBlockTemplate* pblocktemplate,
    const CBlockIndex* pindexPrev,
    unsigned int& nExtraNonce,
    const Consensus::Params& consensusParams);
/** Run the miner threads */
void GenerateBitcoins(bool fGenerate, int nThreads, const CChainParams& chainparams);
#endif

int64_t UpdateTime(CBlockHeader* pblock, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev);

#endif // BITCOIN_MINER_H
