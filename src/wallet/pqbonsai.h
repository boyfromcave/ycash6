// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Bonsai keys of the wallet and their signature counters (beta7 BZ-4, bonsai.md §4.3 and §4.4; doc/pq-bonsai.md).
//
// A Bonsai key can make only a limited number of signatures: 2^21 in regular mode, 2^28 in custody mode. Past the
// limit, and with a counter that was set back, one more signature brings a forgery within reach. So the wallet keeps a
// counter per key, the "pqsigcount" record (CPQSigCountRecord), and CPQKey::Sign asks it (CPQSignatureCounter) to count
// and store each signature before the signer runs. The wallet database's record handling (load, write and flush,
// encryption, salvage) is the wallet hooks' (00-integration.md IN-8): they call into this file.

#ifndef YCASH_WALLET_PQBONSAI_H
#define YCASH_WALLET_PQBONSAI_H

#include "consensus/params.h"
#include "main.h"
#include "pqkey.h"
#include "primitives/transaction.h"
#include "serialize.h"
#include "sync.h"

#include <univalue.h>

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>

/** The signatures a Bonsai key may make in each mode (bonsai.md §4.3). */
static const uint64_t PQ_BONSAI_LIMIT_REGULAR = (uint64_t)1 << 21;
static const uint64_t PQ_BONSAI_LIMIT_CUSTODY = (uint64_t)1 << 28;
/** Added to the signatures found on the chain when a key's count is rebuilt (restore, import): not exact. */
static const uint64_t PQ_BONSAI_RESTORE_MARGIN = 1024;

uint64_t PQBonsaiSignatureLimit(pq::BonsaiMode mode);
/** "regular" or "custody". */
std::string PQBonsaiModeName(pq::BonsaiMode mode);

/**
 * The value of a "pqsigcount" record, keyed by the key's CPQKeyID (00-integration.md §2.6): the signatures the key
 * has made, or may have made, and whether that number is exact. A restored or imported key's count is not: it is the
 * signatures found on the chain plus PQ_BONSAI_RESTORE_MARGIN (another copy of the seed may have signed what never
 * reached the chain).
 */
class CPQSigCountRecord
{
public:
    static const int CURRENT_VERSION = 1;
    int nVersion = CURRENT_VERSION;
    uint64_t used = 0;
    bool exact = true;

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(nVersion);
        READWRITE(used);
        READWRITE(exact);
    }

    friend bool operator==(const CPQSigCountRecord& a, const CPQSigCountRecord& b)
    {
        return a.nVersion == b.nVersion && a.used == b.used && a.exact == b.exact;
    }
};

/**
 * The wallet's Bonsai signature counters. Reserve is CPQKey::Sign's question: a key without a counter, or at its
 * limit, signs nothing ("pqbonsai-signature-limit" at the limit, "pqbonsai-signer-fault" for no counter or a failed
 * write). The new count is written through Writer, which must write the record and flush it to disk before it
 * returns true; only then is it kept in memory and the signature made. A count never goes down.
 *
 * At half the limit the log says once that the key should be retired.
 */
class CPQBonsaiCounters : public CPQSignatureCounter
{
public:
    typedef std::function<bool(const CPQKeyID& id, const CPQSigCountRecord& rec)> Writer;

    //! limitForTests: 0 for the limits of the modes; else this limit for every key (tests only).
    explicit CPQBonsaiCounters(Writer writer, uint64_t limitForTests = 0);

    //! A record read from the wallet at load. A second record of one key keeps the larger count, not exact if either is.
    void Load(const CPQKeyID& id, const CPQSigCountRecord& rec);
    //! A key this wallet has just made from its seed: count 0, exact. Written. False if the write fails; a key that has
    //! a counter keeps it.
    bool AddNewKey(const CPQKey& key);
    //! A key restored or imported: chainSignatures (CountPQBonsaiSignatures over the wallet's transactions) plus
    //! PQ_BONSAI_RESTORE_MARGIN, not exact. Never lowers a count the wallet has. Written; false if the write fails.
    bool Restore(const CPQKey& key, uint64_t chainSignatures);

    std::optional<CPQSigCountRecord> Get(const CPQKeyID& id) const;
    uint64_t Limit(pq::BonsaiMode mode) const;

    bool Reserve(const CPQKey& key, std::string& error) override;

private:
    bool Store(const CPQKeyID& id, const CPQSigCountRecord& rec);   // write, then keep; cs held

    mutable CCriticalSection cs;
    Writer writer;
    const uint64_t limitForTests;
    std::map<CPQKeyID, CPQSigCountRecord> counts;
};

/**
 * Why the wallet must not make a new Bonsai address for the block at nNextHeight, or nothing: "pqbonsai-not-active"
 * while Bonsai is not usable there (IsPQFeatureUsable; getblockchaininfo pqfeatures.bonsai.nextblock false). So
 * always on a network without a Bonsai height (mainnet), below the first-use height H_U, and in a node without Bonsai.
 * "pq" never means Bonsai: only "pqbonsai" asks this. (`built`: for tests.)
 */
std::optional<std::string> PQBonsaiNewKeyRefusal(const Consensus::Params& params, int nNextHeight,
                                                 bool (*built)(PQFeature) = IsPQFeatureBuilt);

/** The mode of a new Bonsai key: custody only under -pqbonsaicustody (for pools), else regular. */
pq::BonsaiMode PQBonsaiNewKeyMode();

/** The index-th Bonsai key of the wallet's HD seed in mode (DerivePQSeed with scheme 3). False if this node has no Bonsai. */
bool DerivePQBonsaiKey(const unsigned char* hdSeed, size_t hdSeedLen, uint32_t index, pq::BonsaiMode mode, CPQKey& key);

/**
 * The signatures of the Bonsai key pk in tx: its inputs whose scriptSig is a Bonsai spend by pk, that is ends in the
 * push of pk and OP_1 (bonsai.md §4.1: sig_1 … sig_16 OP_16 pk_1 OP_1). A member of a shared group (empty
 * scriptSig) made no signature of its own.
 */
uint64_t CountPQBonsaiSignatures(const CTransaction& tx, const std::vector<unsigned char>& pk);

/** validateaddress's "pqsignatures" object of an own Bonsai key: {used, limit, mode, exact} (bonsai.md §4.4). */
UniValue PQBonsaiSignaturesJSON(const CPQSigCountRecord& rec, pq::BonsaiMode mode, uint64_t limit);

#endif // YCASH_WALLET_PQBONSAI_H
