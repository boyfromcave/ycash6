// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2016-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_TXDB_H
#define BITCOIN_TXDB_H

#include "coins.h"
#include "dbwrapper.h"
#include "chain.h"

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <boost/function.hpp>
#include "zcash/History.hpp"

class CBlockIndex;

// START insightexplorer
struct CAddressUnspentKey;
struct CAddressUnspentValue;
struct CAddressIndexKey;
struct CAddressIndexIteratorKey;
struct CAddressIndexIteratorHeightKey;
struct CSpentIndexKey;
struct CSpentIndexValue;
struct CTimestampIndexKey;
struct CTimestampIndexIteratorKey;
struct CTimestampBlockIndexKey;
struct CTimestampBlockIndexValue;

typedef std::pair<CAddressUnspentKey, CAddressUnspentValue> CAddressUnspentDbEntry;
typedef std::pair<CAddressIndexKey, CAmount> CAddressIndexDbEntry;
typedef std::pair<CSpentIndexKey, CSpentIndexValue> CSpentIndexDbEntry;
// END insightexplorer

class CChain;
class uint256;

//! -dbcache default (MiB)
static const int64_t nDefaultDbCache = 450;
//! max. -dbcache (MiB)
static const int64_t nMaxDbCache = sizeof(void*) > 4 ? 16384 : 1024;
//! min. -dbcache in (MiB)
static const int64_t nMinDbCache = 4;

struct CDiskTxPos : public CDiskBlockPos
{
    unsigned int nTxOffset; // after header

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(*(CDiskBlockPos*)this);
        READWRITE(VARINT(nTxOffset));
    }

    CDiskTxPos(const CDiskBlockPos &blockIn, unsigned int nTxOffsetIn) : CDiskBlockPos(blockIn.nFile, blockIn.nPos), nTxOffset(nTxOffsetIn) {
    }

    CDiskTxPos() {
        SetNull();
    }

    void SetNull() {
        CDiskBlockPos::SetNull();
        nTxOffset = 0;
    }
};

/** CCoinsView backed by the coin database (chainstate/) */
class CCoinsViewDB : public CCoinsView
{
protected:
    CDBWrapper db;
    CCoinsViewDB(std::string dbName, size_t nCacheSize, bool fMemory = false, bool fWipe = false);
public:
    CCoinsViewDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);
    ~CCoinsViewDB() {}

    bool GetSproutAnchorAt(const uint256 &rt, SproutMerkleTree &tree) const;
    bool GetSaplingAnchorAt(const uint256 &rt, SaplingMerkleTree &tree) const;
    bool GetOrchardAnchorAt(const uint256 &rt, OrchardMerkleFrontier &tree) const;
    bool GetNullifier(const uint256 &nf, ShieldedType type) const;
    bool GetCoins(const uint256 &txid, CCoins &coins) const;
    bool HaveCoins(const uint256 &txid) const;
    uint256 GetBestBlock() const;
    uint256 GetBestAnchor(ShieldedType type) const;
    HistoryIndex GetHistoryLength(uint32_t epochId) const;
    HistoryNode GetHistoryAt(uint32_t epochId, HistoryIndex index) const;
    uint256 GetHistoryRoot(uint32_t epochId) const;
    std::optional<libzcash::LatestSubtree> GetLatestSubtree(ShieldedType type) const;
    std::optional<libzcash::SubtreeData> GetSubtreeData(
            ShieldedType type,
            libzcash::SubtreeIndex index) const;
    bool BatchWrite(CCoinsMap &mapCoins,
                    const uint256 &hashBlock,
                    const uint256 &hashSproutAnchor,
                    const uint256 &hashSaplingAnchor,
                    const uint256 &hashOrchardAnchor,
                    CAnchorsSproutMap &mapSproutAnchors,
                    CAnchorsSaplingMap &mapSaplingAnchors,
                    CAnchorsOrchardMap &mapOrchardAnchors,
                    CNullifiersMap &mapSproutNullifiers,
                    CNullifiersMap &mapSaplingNullifiers,
                    CNullifiersMap &mapOrchardNullifiers,
                    CHistoryCacheMap &historyCacheMap,
                    SubtreeCache &cacheSaplingSubtrees,
                    SubtreeCache &cacheOrchardSubtrees);
    bool GetStats(CCoinsStats &stats) const;
    //! Calls `visit` for each transaction with unspent coins until it answers false. False: stopped, or a record is unreadable.
    bool ForEachCoins(const std::function<bool(const uint256&, const CCoins&)> &visit) const;
};

/** Access to the block database (blocks/index/) */
class CBlockTreeDB : public CDBWrapper
{
public:
    CBlockTreeDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);
private:
    CBlockTreeDB(const CBlockTreeDB&);
    void operator=(const CBlockTreeDB&);
public:
    bool WriteBatchSync(const std::vector<std::pair<int, const CBlockFileInfo*> >& fileInfo, int nLastFile, const std::vector<CBlockIndex*>& blockinfo);
    bool EraseBatchSync(const std::vector<const CBlockIndex*>& blockinfo);
    bool ReadBlockFileInfo(int nFile, CBlockFileInfo &info) const;
    bool ReadLastBlockFile(int &nFile) const;
    bool WriteReindexing(bool fReindexing);
    bool ReadReindexing(bool &fReindexing) const;
    bool ReadDiskBlockIndex(const uint256 &blockhash, CDiskBlockIndex &dbindex) const;
    bool ReadTxIndex(const uint256 &txid, CDiskTxPos &pos) const;
    bool WriteTxIndex(const std::vector<std::pair<uint256, CDiskTxPos> > &vect);

    bool WriteFlag(const std::string &name, bool fValue);
    bool ReadFlag(const std::string &name, bool &fValue) const;
    // The PQREADY coinbase rule's two heights as this block tree was validated under them (init.cpp, the
    // changed-height guard). Read answers false and leaves both untouched when there is no record.
    bool WritePQCoinbaseHeights(int step1Height, int step2Height, int falconHeight);
    /** false: no record. `falconHeight` is nullopt for a record of the two step heights only. */
    bool ReadPQCoinbaseHeights(int &step1Height, int &step2Height, std::optional<int> &falconHeight) const;
    // The Sapling-no-deposit height as this block tree was validated under it (init.cpp, the same guard).
    bool WriteSaplingNoDepositHeight(int height);
    /** false: no record, `height` untouched. `fromOldKey`: the record is the one releases up to 6.25.0-beta6
     *  write, under their own key; the caller then writes the current one. The old one is never changed. */
    bool ReadSaplingNoDepositHeight(int &height, bool &fromOldKey) const;
    /** true: both records exist and hold different heights (init.cpp then refuses to start). Releases up to
     *  6.25.0-beta6 update theirs only, so neither can be trusted. Otherwise both arguments are unspecified. */
    bool SaplingNoDepositHeightsDiffer(int &height, int &oldKeyHeight) const;
    // The tip when the node first ran without the insight database (null: no chain yet). The indexes are complete up to
    // that block. Written with a sync: it must not be lost when later blocks are kept.
    bool WriteInsightIndexStop(const uint256 &tip);
    bool ReadInsightIndexStop(uint256 &tip) const;
    bool EraseInsightIndexStop();
    bool LoadBlockIndexGuts(
        std::function<CBlockIndex*(const uint256&)> insertBlockIndex,
        const CChainParams& chainParams);
};

/**
 * Access to the insight explorer index database (blocks/insight-index/).
 *
 * Houses the addressindex, address-unspent index, spent index, and timestamp
 * indexes used by the `-insightexplorer` / `-lightwalletd` features. Kept
 * separate from `CBlockTreeDB` because the two workloads have very different
 * access patterns: the block tree is mostly random-point reads with rare
 * bulk writes, while the insight indexes do bulk writes per connected block
 * and range-scan reads from RPCs. Mixing them in one leveldb instance
 * caused cache contention and compaction churn that hurt both. Splitting
 * also lets the operator wipe just the insight indexes (`rm -rf
 * blocks/insight-index/`) without losing the block tree.
 */
class CInsightExplorerDB : public CDBWrapper
{
public:
    CInsightExplorerDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);
private:
    CInsightExplorerDB(const CInsightExplorerDB&);
    void operator=(const CInsightExplorerDB&);
public:
    bool UpdateAddressUnspentIndex(const std::vector<CAddressUnspentDbEntry> &vect);
    bool ReadAddressUnspentIndex(uint160 addressHash, int type, std::vector<CAddressUnspentDbEntry> &vect);
    //! Erases the address unspent rows whose coin is not in `coins` (releases up to 6.25.0-beta6 could leave the row
    //! of a coin created and spent in one block). The caller flushes the coins first and holds cs_main.
    //! False: a coin could not be read, or `interrupted` answered true; the rows erased until then stay erased.
    bool EraseSpentAddressUnspentIndex(const CCoinsViewDB &coins, const std::function<bool()> &interrupted, size_t &nErased);
    bool WriteAddressIndex(const std::vector<CAddressIndexDbEntry> &vect);
    bool EraseAddressIndex(const std::vector<CAddressIndexDbEntry> &vect);
    bool ReadAddressIndex(uint160 addressHash, int type, std::vector<CAddressIndexDbEntry> &addressIndex, int start = 0, int end = 0);
    bool ReadAddressFirstLastHeight(uint160 addressHash, int type, int &firstHeight, int &lastHeight);
    bool ReadSpentIndex(CSpentIndexKey &key, CSpentIndexValue &value) const;
    bool UpdateSpentIndex(const std::vector<CSpentIndexDbEntry> &vect);
    //! One block's address, address unspent and spent rows (ConnectBlock: fConnect true; DisconnectBlock: false), in
    //! one batch with a journal entry of what they replace. ClearIndexJournal (after the chainstate flush) erases
    //! the journal; ReconcileIndexJournal (start, before the first connect) undoes, newest first, each block's
    //! newest entry that disagrees with `isActive`, and erases the journal. The caller holds cs_main.
    bool WriteBlockIndexRows(const uint256 &hash, bool fConnect, const std::vector<CAddressIndexDbEntry> &addressIndex,
            const std::vector<CAddressUnspentDbEntry> &addressUnspentIndex, const std::vector<CSpentIndexDbEntry> &spentIndex);
    bool ClearIndexJournal();
    bool ReconcileIndexJournal(const std::function<bool(const uint256&)> &isActive, size_t &nUndone);
    bool WriteTimestampIndex(const CTimestampIndexKey &timestampIndex);
    bool ReadTimestampIndex(unsigned int high, unsigned int low,
            const bool fActiveOnly, std::vector<std::pair<uint256, unsigned int> > &vect);
    bool WriteTimestampBlockIndex(const CTimestampBlockIndexKey &blockhashIndex,
            const CTimestampBlockIndexValue &logicalts);
    bool ReadTimestampBlockIndex(const uint256 &hash, unsigned int &logicalTS) const;
    //! True if every block of `chain` after genesis has its timestamp row (-insightexplorer writes one per block).
    //! The caller holds cs_main.
    bool HasEveryBlock(const CChain &chain);

    bool WriteFlag(const std::string &name, bool fValue);
    bool ReadFlag(const std::string &name, bool &fValue) const;
private:
    uint64_t nJournalFirst = 0, nJournalNext = 0;
};

#endif // BITCOIN_TXDB_H
