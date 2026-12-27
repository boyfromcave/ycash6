// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Bonsai keys of the wallet and their signature counters (beta7 BZ-4, bonsai.md §4.3 and §4.4; doc/pq-bonsai.md).
//
// A Bonsai key can make only a limited number of signatures: 2^21 in regular mode, 2^28 in custody mode. Past the
// limit, and with a counter that was set back, one more signature brings a forgery within reach. So the wallet keeps a
// counter per key, the "pqsigcount" record (CPQSigCountRecord, wallet/walletdb.h), and CPQKey::Sign asks it
// (CPQSignatureCounter) to count and store each signature before the signer runs.
//
// The wallet keeps a Bonsai key in a "pqkey2" / "cpqkey2" record (role 0, its mode; CWallet::AddPQKey2) and its
// counter in a "pqsigcount" record (CWallet::SetPQSigCount); 00-integration.md §2.6. The wallet's record handling
// (load, write and flush, encryption, salvage) is IN-8's: it calls the hooks at the end of this file. Each hook does
// nothing while the node has no Bonsai (PQBonsaiWalletBuilt() false): a feature that is not built writes nothing and
// reads nothing.
//
// A Bonsai key never takes part in a shared signature (CPQKey::SignShared, PQKeyMaySignShared): each of its inputs
// carries a signature of its own, so each signature is one count and one scriptSig on the chain.

#ifndef YCASH_WALLET_PQBONSAI_H
#define YCASH_WALLET_PQBONSAI_H

#include "consensus/params.h"
#include "main.h"
#include "pqkey.h"
#include "primitives/transaction.h"
#include "sync.h"
#include "wallet/walletdb.h"

#include <univalue.h>

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <ostream>
#include <string>

class CWallet;

/** The signatures a Bonsai key may make in each mode (bonsai.md §4.3). */
static const uint64_t PQ_BONSAI_LIMIT_REGULAR = (uint64_t)1 << 21;
static const uint64_t PQ_BONSAI_LIMIT_CUSTODY = (uint64_t)1 << 28;
/** Added to the signatures found on the chain when a key's count is rebuilt (restore, import): not exact. */
static const uint64_t PQ_BONSAI_RESTORE_MARGIN = 1024;
/** The Bonsai keys a wallet holds beyond the highest one in use, so that a restore from the seed finds them. */
static const uint32_t PQ_BONSAI_LOOKAHEAD = 5;

uint64_t PQBonsaiSignatureLimit(pq::BonsaiMode mode);
/** "regular" or "custody". */
std::string PQBonsaiModeName(pq::BonsaiMode mode);

/**
 * True when the wallet makes, reads and signs with Bonsai keys: pq::BonsaiBuilt(). A test may force it
 * (SetPQBonsaiWalletBuiltForTests) to reach the wallet paths of a build that does not switch Bonsai on; no product
 * code calls that.
 */
bool PQBonsaiWalletBuilt();
void SetPQBonsaiWalletBuiltForTests(bool built);

/**
 * The next count of a key that has made `cur.nUsed` signatures, or nothing with error: "pqbonsai-signature-limit" at
 * the limit. The log warns once, at half the limit, that the key should be retired. (Shared by both counters below.)
 */
std::optional<CPQSigCountRecord> PQBonsaiNextCount(const CPQKeyID& id, const CPQSigCountRecord& cur, uint64_t limit, std::string& error);

/**
 * Bonsai signature counters with a store of their own (a stand-in for the wallet file; tests and tools). Reserve is
 * CPQKey::Sign's question: a key without a counter, or at its limit, signs nothing ("pqbonsai-signature-limit" at the
 * limit, "pqbonsai-signer-fault" for no counter or a failed write). The new count is written through Writer, which
 * must write the record and flush it to disk before it returns true; only then is it kept in memory and the
 * signature made. A count never goes down.
 */
class CPQBonsaiCounters : public CPQSignatureCounter
{
public:
    typedef std::function<bool(const CPQKeyID& id, const CPQSigCountRecord& rec)> Writer;

    //! limitForTests: 0 for the limits of the modes; else this limit for every key (tests only).
    explicit CPQBonsaiCounters(Writer writer, uint64_t limitForTests = 0);

    //! A record read from the store at load. A second record of one key keeps the larger count, not exact if either is.
    void Load(const CPQKeyID& id, const CPQSigCountRecord& rec);
    //! A key just made from its seed: count 0, exact. Written. False if the write fails; a key that has a counter keeps it.
    bool AddNewKey(const CPQKey& key);
    //! A key restored or imported: chainSignatures plus PQ_BONSAI_RESTORE_MARGIN, not exact. Never lowers a count it
    //! has. Written; false if the write fails.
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
 * The counter of a wallet: its "pqsigcount" records (CWallet::mapPQSigCount, written and flushed by
 * CWallet::SetPQSigCount), under cs_wallet. Reserve refuses a key that is not an own Bonsai key of the wallet or has
 * no record ("pqbonsai-signer-fault"). Before it counts it compares the record with the signatures of the key in the
 * wallet's transactions: more there than counted means another copy of the seed signed, and the count becomes those
 * signatures plus PQ_BONSAI_RESTORE_MARGIN, not exact, before this signature is counted.
 *
 * wallet nullptr: the node's wallet (pwalletMain) at each call. The hooks below install that one for the process
 * when no counter is set (EnsurePQBonsaiCounter), so a node needs no call site of its own.
 */
class CPQWalletBonsaiCounter : public CPQSignatureCounter
{
public:
    explicit CPQWalletBonsaiCounter(CWallet* wallet = nullptr, uint64_t limitForTests = 0);
    bool Reserve(const CPQKey& key, std::string& error) override;
    uint64_t Limit(pq::BonsaiMode mode) const;

private:
    CWallet* const wallet;
    const uint64_t limitForTests;
};

/** Set the process's counter to the node wallet's (CPQWalletBonsaiCounter(nullptr)) if none is set. */
void EnsurePQBonsaiCounter();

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
/** The same over every transaction of the wallet (restore: "count the spent inputs of each key on the chain"). cs_wallet held. */
uint64_t CountPQBonsaiSignaturesInWallet(const CWallet& wallet, const std::vector<unsigned char>& pk);

/** validateaddress's "pqsignatures" object of an own Bonsai key: {used, limit, mode, exact} (bonsai.md §4.4). */
UniValue PQBonsaiSignaturesJSON(const CPQSigCountRecord& rec, pq::BonsaiMode mode, uint64_t limit);
/** That object for `id`, where it is an own Bonsai key of the wallet with a counter; else nothing. Takes cs_wallet. */
std::optional<UniValue> PQBonsaiSignaturesOf(const CWallet& wallet, const CPQKeyID& id);

/**
 * The wallet's count of an own Bonsai key after a restore or an import: max(the count it has, a count it was given,
 * chainSignatures) + PQ_BONSAI_RESTORE_MARGIN, not exact; never lower than the count it has. Written and flushed.
 * cs_wallet held.
 */
bool RestorePQBonsaiCount(CWallet& wallet, const CPQKeyID& id, uint64_t given, uint64_t chainSignatures);

/** The line of one Bonsai key in a wallet dump: "pqbonsai=<text form> <time> pqsigcount=<used>:<exact 0|1> # addr=<address>". */
std::string PQBonsaiDumpLine(const CPQKey& key, int64_t nCreateTime, const CPQSigCountRecord& rec, const std::string& address);

// ---- The wallet's calls into Bonsai (IN-8's call sites in wallet.cpp, rpcwallet.cpp, rpcdump.cpp, crypter.cpp) ----

/**
 * Rebuild the signing key of a Bonsai key (scheme 3) in `mode` (PQKEY2_MODE_*) from its 60-byte seed, at `index`.
 * The wallet checks the result against the record's id and public key. False while this node has no Bonsai.
 */
bool SetPQBonsaiKey(CPQKey& key, uint8_t mode, const CPQKey::Secret& seed, uint32_t index);

/**
 * getnewaddress "pqbonsai": the wallet's next Bonsai key in `mode`, stored (CWallet::AddPQKey2, role 0) with a counter
 * of 0, exact. The next index is one past the highest of the wallet's own Bonsai keys that are in use (that have a
 * counter); a key of the look-ahead at that index is taken as it is. The caller has refused the call while Bonsai is
 * not usable at the next block. False, with `error`, on any failure ("pqbonsai-not-active" in a node without Bonsai).
 */
bool GetNewPQBonsaiKey(CWallet& wallet, uint8_t mode, CPQKeyID& idOut, std::string& error);

/**
 * The Bonsai look-ahead (CWallet::TopUpPQKeys calls it): PQ_BONSAI_LOOKAHEAD keys of the wallet's seed in the mode of
 * PQBonsaiNewKeyMode() beyond the highest in use, held without a counter, so that a wallet restored from its seed
 * sees their coins. Then every own Bonsai key that has signatures in the wallet's transactions and no counter, or a
 * counter below them, gets RestorePQBonsaiCount. Unlocked wallet with a seed only. cs_wallet held.
 */
void TopUpPQBonsaiKeys(CWallet& wallet);

/**
 * A Bonsai key of this wallet is paid on the chain (CWallet::MarkPQKeyUsed calls it): a key of the look-ahead becomes
 * a key in use, with RestorePQBonsaiCount (its seed may have signed elsewhere), and the look-ahead moves past it.
 * cs_wallet held.
 */
void NotePQBonsaiKeyUsed(CWallet& wallet, const CPQKeyID& id);

/**
 * z_exportwallet: a PQBonsaiDumpLine for each own Bonsai key in use. True when this build exports them (z_exportwallet
 * then writes no warning about them); false when it has no Bonsai. cs_main and cs_wallet held, wallet unlocked.
 */
bool ExportPQBonsai(const CWallet& wallet, std::ostream& file);

/**
 * z_importwallet (each line of the file) and z_importpqkey (its argument): nothing when `line` is not a Bonsai key
 * (or this node has no Bonsai); true when it was imported or was already present (`idOut` set when given); false when
 * it is one and is refused. A line is "[pqbonsai=]3:<mode>:<index>:<120 hex>", then optionally a time, a
 * "pqsigcount=<used>:<0|1>" and a comment; an "addr=" in the comment must name the key. The index is kept only where
 * the wallet's own seed makes the key at it (quantum review F-1), else the key is stored as imported (-1). The count
 * is RestorePQBonsaiCount of the given one. Lowers nTimeBegin to the line's time (the rescan's start). cs_main and
 * cs_wallet held, wallet unlocked.
 */
std::optional<bool> ImportPQBonsai(CWallet& wallet, const std::string& line, int64_t& nTimeBegin, CPQKeyID* idOut = nullptr);

#endif // YCASH_WALLET_PQBONSAI_H
