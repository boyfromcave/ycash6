// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Yugen pool state in ycashd (doc/yugen-node.md): the note tree
// (commitments in block order, cm* first), the nullifier set, the pool balance B (§13.3.2
// turnstile) and, per block from activation, the root after it and its undo record. Held in
// memory, saved to <datadir>/yugen/state.dat at each chainstate flush (review M-3) and loaded at
// startup; a block is disconnected from its undo record. Only when the saved state is missing or
// off the active chain is it replayed from blocks (proofs are not re-verified on a replay). Proof verification runs in the helper process
// yugen-leafverify (decision N-D1, doc/yugen-node.md).

#ifndef YCASH_YUGEN_STATE_H
#define YCASH_YUGEN_STATE_H

#include "amount.h"
#include "primitives/block.h"
#include "script/script.h"
#include "uint256.h"

#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

class CBlockIndex;
class CKeyStore;
struct CMutableTransaction;
class CChainParams;
class CCoinsViewCache;
class CTxMemPool;
class CTxUndo;
class CValidationState;
namespace Consensus { struct Params; }

namespace yugen {

typedef std::array<uint8_t, 48> Root;

struct BlockRecord {
    uint64_t treeSizeBefore{0};     // leaves before the block, cm* included
    Root rootAfter{};
    std::vector<std::pair<uint256, std::vector<unsigned char>>> transfers;   // (txid, transfer bytes)
    // Undo data (§13.3.2): the block, the nullifiers it added (never re-derived from the
    // transactions, T-2), the commitments it appended (count) and B before and after it.
    uint256 hash;
    std::vector<std::array<uint8_t, 32>> nfsAdded;
    uint64_t cmsAdded{0};
    CAmount balanceBefore{0};
    CAmount balanceAfter{0};
    // Derived, never saved: the distinct txids of `transfers` (IndexRecord), for MinedWithin.
    std::set<uint256> txids;
};
// Fills rec.txids from rec.transfers. Every record that enters a PoolState's `blocks` passes here (a block
// applied, the state file loaded); a record built by hand (tests) calls it itself.
void IndexRecord(BlockRecord& rec);

struct PoolState {
    uint256 tip;                                 // hash of the last block applied (null: none)
    int tipHeight{-1};
    std::vector<std::array<uint8_t, 48>> cms;    // applied commitments after cm*
    std::set<std::array<uint8_t, 32>> nullifiers;
    std::map<std::array<uint8_t, 32>, int> nfHeight;
    std::map<int, BlockRecord> blocks;           // from the activation height
    CAmount balance{0};                          // B, the turnstile (§13.3.2); zat
};

// What a Yugen transaction takes from the pool (its transfers' vb + fee, summed; §13.3.2 rule
// one): B changes by minus this when the transaction is applied. 0 for any other transaction.
CAmount PoolDebit(const CTransaction& tx);
// Policy (the mempool, templates): whether every deposit of the transaction, in order from pool balance
// `balance`, stays within `cap` (§13.3.6: else a leaf is invalid and a bundled deposit is skipped, S3).
bool DepositsFit(const CTransaction& tx, CAmount balance, CAmount cap);
// SPEC-234 (§15.6 B1b): whether a block of `s` at a height in [h - BUNDLE_ONCE_WINDOW, h - 1] holds a
// transfer of the transaction `txid` (every Yugen transaction of a connected block has one).
// Reads the records' txid sets (BlockRecord::txids); MinedWithinScan is the same answer from the transfers
// themselves (the form before the sets; kept for the test that the two agree).
bool MinedWithin(const PoolState& s, const uint256& txid, int h);
bool MinedWithinScan(const PoolState& s, const uint256& txid, int h);
// ZIP 209: B after `pindex` (0 below the activation height, and for none); nullopt when the state cannot
// be brought there. Caller holds cs_main.
// `fJustCheck`: the caller's ConnectBlock is a trial (a template's validity test): the TEST-ONLY balance
// fault is not consumed.
std::optional<CAmount> PoolBalanceAfter(const CBlockIndex* pindex, const CChainParams& params, bool fJustCheck = false);

// Undo the active chain's tip block (pindex) from the state, if the state is at it. Caller holds cs_main.
// Until EndDisconnect (after chainActive has moved back), Yugen's mempool checks take pindex->pprev
// as the tip, so the block's transactions are resurrected against the state without it.
void DisconnectBlock(const CBlockIndex* pindex);
void EndDisconnect();

// The format number of a saved state file written under other Yugen rules (any number but this
// release's), or nullopt (no file, not a state file, or this release's). init.cpp refuses to start on
// one without -reindex: its chain was validated under the other rules and a replay verifies nothing.
// `damaged`: the file's checksum fails too, so the number itself may be what is damaged.
struct StaleState { uint32_t version; bool damaged; };
std::optional<StaleState> StaleStateFile();
uint32_t StateFileVersion();   // the format number this release writes
// Renames that file to state.dat.stale (init.cpp, once -reindex or -reindex-chainstate is accepted), so
// that a reindex interrupted and resumed without the option does not meet it again.
bool SetStaleStateFileAside();
// Save the state to <datadir>/yugen/state.dat (atomically). False on an I/O error.
bool Flush();

// The state as of chainActive's tip (rebuilt if needed). Caller holds cs_main.
const PoolState& Current(const CChainParams& params);

// Spec 0.5.4 §15.5, §15.6 B6: the transparent side of a bundle's VB records, decided where the bundle
// stands in its block (S1, S2) by ConnectBundleCoins, or for the pool and templates against the tip's
// coins (MempoolBundleCoins), and read back from a block's undo data on a replay.
struct BundleCoins {
    std::vector<bool> applied;                  // per transfer: not skipped (S1, S2, S3)
    std::vector<std::vector<CTxOut>> spent;     // per transfer: the coins its inputs spent (applied deposits)
    unsigned int flags{0};                      // the script verification flags in force
};
typedef std::map<uint256, BundleCoins> BundleCoinsMap;
// A block's coins pass (main.cpp ConnectBlock): the nullifiers of the Yugen transactions before the
// current one (S1) and each bundle's decision.
struct BlockCoins {
    std::set<std::array<uint8_t, 32>> nfs;
    BundleCoinsMap bundles;
    CAmount debited{0};                         // what the earlier Yugen transfers took from B (S3)
    // ZIP 209 (main.cpp's chain supply check): the fees of the bundled transfers skipped so far (S1, S2,
    // S3), which a bundle's value in counts though nothing pays them, and whether a bundle could not be
    // decided here (the state unavailable: ConnectBlock then fails the block as a node fault).
    CAmount skippedFees{0};
    bool undecided{false};
};
// For each Yugen transaction of a block at pindex in block order, after UpdateCoins: a bundle's N-D12
// record-output failure, its S1, S2 and S3 decisions, rule B6's coin and balance checks of each applied deposit, its inputs spent and
// its applied records' outputs created at its txid (indices across all records, §15.5), and `undo`
// (the bundle's CTxUndo) given the applied mask (its first entry, UndoMask) and the spent coins.
// `transparentDelta` changes by the outputs created less the coins spent. The deposit scripts are
// verified by ConnectBlock (they sign the transfer hash, which the helper computes).
// `recorded`: the applied mask this bundle's undo entry holds, when the block is re-verified on the
// active chain (VerifyDB, verifychain): the module's state after the parent is gone then, so a deposit
// the rest of S2 would apply takes its module decision from the mask (N-D12; nothing else does).
// A false return with state.IsError() is a node-local failure (the module's answer is unknown), never
// a verdict on the block.
bool ConnectBundleCoins(const CTransaction& tx, CCoinsViewCache& view, CTxUndo& undo, const CBlockIndex* pindex,
                        const CChainParams& params, unsigned int flags, BlockCoins& bc, CAmount& transparentDelta,
                        CValidationState& state, const std::vector<bool>* recorded = nullptr);
// A fault of this node while a block is connected (the verifier helper, the pool state): never a verdict.
// One path for all of them: the block is not marked invalid, its body is reset and fetched again. Failures
// are counted per body (block hash, sidecar and the leaf transfers' inline proofs, all of which lie outside
// the block hash): the same body failing HELPER_RETRIES_MAX times is paused for HELPER_GIVEUP_SECONDS
// (HelperGaveUp: refused unchecked, the block hash still requested from peers), then the count starts again;
// another body of the same block is counted on its own and never paused by it. A verifier failure on the
// same body a second time scores its sender HELPER_SAME_BODY_DOS, once per body ever (bounded set); a state fault (the pool state unavailable) scores no one.
// `fJustCheck`: a trial (a template's validity test): nothing is counted. Sets `state` and returns false.
bool NodeFault(const CBlock& block, int height, CValidationState& state, const std::string& why, bool fJustCheck = false);
// Review M-1: a block whose bundles' coins could not be decided (the state unavailable in ConnectBundleCoins,
// bc.undecided) is a node fault (NodeFault, never a verdict), even if a later Ensure replays the state: a
// bundle with no decision would otherwise connect without its coins. main.cpp ConnectBlock calls it after
// each ConnectBundleCoins.
bool CheckBlockCoinsDecided(const BlockCoins& bc, const CBlock& block, int height, CValidationState& state, bool fJustCheck = false);
// main.cpp ConnectBlock, when a check after yugen::ConnectBlock refuses a block whose transfers were
// applied (the coinbase limit, scripts, the vault rules, the YED module, an undo write): the state goes
// back to the parent at once, as the next Ensure would take it (UndoTip). No-op unless the state is at `hash`.
void AbandonBlock(const uint256& hash);
// TEST ONLY: the next n Ensure calls fail as a state fault does (the state cleared).
void SetTestEnsureFaults(int n);
// TEST ONLY (regtest, -yugentestfault=coins:<n>|balance:<n>): the next n block connects find the state
// unavailable where a bundle's coins are decided (coins), or where the chain supply check reads B (balance).
// The coins and balance faults are consumed by block connects only, never by a trial (a mempool candidate, a
// template, a template's validity test); template:<n> fails the next n validity tests of a block template
// that holds a Yugen transaction (miner.cpp), and nothing else.
void SetTestConnectFaults(int coins, int balance);
void SetTestTemplateFaults(int n);
bool TestTemplateFault();
// N-D12: the YED module's answer for a bundle's deposit coins in its state after `pprev`: KNOWN fills
// `tracked` (a token, a vault, an intent, a bond: true); UNKNOWN when the module cannot say (its index is
// stopped, unhealthy, not built yet or not at `pprev`). One call per bundle: one lock, one tip read.
enum class ModuleAnswer { KNOWN, UNKNOWN };
// Set by init.cpp wherever the YED module is live (an attestor set: on a public network a chain
// parameter, so every node of the network or none); unset, the module is inert and tracks nothing.
// ConnectBundleCoins skips a deposit of a tracked coin (S2).
extern ModuleAnswer (*g_moduleTracks)(const std::vector<COutPoint>& outs, const CBlockIndex* pprev, std::vector<bool>& tracked);
// The applied mask a bundle's undo entry records (empty if it records none), and the outputs and
// the outpoints of its applied records (for DisconnectBlock).
std::vector<bool> UndoMask(const CTxUndo& undo);
std::vector<CTxOut> RecordOutputs(const CTransaction& tx, const std::vector<bool>& applied);
std::vector<COutPoint> RecordPrevouts(const CTransaction& tx, const std::vector<bool>& applied);
// §15.5: the digest input k of a deposit signs (dep_sighash), and its coin rule.
uint256 DepositSighash(uint32_t branchId, uint8_t network, const std::array<uint8_t, 48>& transferHash,
                       const std::vector<COutPoint>& prevouts, uint32_t k, uint64_t amount,
                       const std::vector<unsigned char>& scriptCode);

struct BlockResult {
    CAmount skippedFees{0};                              // fees of bundled transfers skipped (§15.6 S1)
    std::vector<std::pair<CAmount, CScript>> run;        // the record run (§13.3.12), coinbase tail
    // Template policy, not consensus: the transaction being checked when the block failed (null once
    // every transaction passed), so that a template can leave out a refused one.
    uint256 current;
};

// §7.9 rules 2, 3, 5, 6 for every Yugen transaction of a block at pindex (state at pindex->pprev);
// applies the block to the state unless fJustCheck.
// `coins`: the block's coins pass (ConnectBundleCoins); its decisions are the bundles' applied masks.
bool ConnectBlock(const CBlock& block, const CBlockIndex* pindex, const CChainParams& params,
                  bool fJustCheck, CValidationState& state, BlockResult& res, const BundleCoinsMap& coins);

// Round 3, second fix pass: a block one body of which failed as a node fault (not a verdict)
// HELPER_RETRIES_MAX times is refused unchecked for HELPER_GIVEUP_SECONDS (third fix pass: the body, not
// the block hash, so the block is still requested from other peers), then counted again; the same body
// failing in the verifier a second time scores its sender HELPER_SAME_BODY_DOS (once per body).
static const int HELPER_RETRIES_MAX = 5, HELPER_SAME_BODY_DOS = 10;
static const int64_t HELPER_GIVEUP_SECONDS = 600;
bool HelperGaveUp(const CBlock& block);   // true while this body is paused
// While a block is paused that way the node's warnings say so (warnings.cpp SetYugenFaultWarning: getinfo
// and getmininginfo `errors`, getnetworkinfo `warnings`).

// Review M-1: the cheap part (decode, anchors, nullifiers), before inputs and scripts.
bool PreCheckMempoolTx(const CTransaction& tx, const CTxMemPool& pool, const CChainParams& params,
                       CValidationState& state);

// Mempool policy (no consensus rule): a leaf (any Yugen transaction that is not a bundle) of `size`
// bytes is refused while the pool's leaf bytes plus `size` would exceed -yugenleafpoolbytes, with
// LEAF_POOL_FULL, DoS 0. A capacity refusal, not a verdict: main.cpp neither remembers it as rejected
// nor backs the peer off, so the same leaf is taken when announced again once there is room. Cheap,
// so it runs before the inputs and the proofs. Bundles are never counted and never refused here.
bool CheckLeafPoolCap(const CTransaction& tx, size_t size, const CTxMemPool& pool, CValidationState& state);

// The same rules for a mempool candidate at the next height, plus nullifier conflicts in the pool.
bool CheckMempoolTx(const CTransaction& tx, const CTxMemPool& pool, const CChainParams& params,
                    CValidationState& state);

std::string HexRoot(const Root& r);

// Defaults of the Yugen verification limits (review M-2, M-4).
static const int64_t DEFAULT_MEMPOOL_VERIFY_TIMEOUT = 120;   // s, -yugenmempoolverifytimeout
static const int64_t DEFAULT_PEER_VERIFY_RATE = 6;           // per minute, -yugenpeerverifyrate (0: none)
static const int64_t DEFAULT_LEAF_WAIT = 0;                  // s, -yugenleafwait: a leaf's first seconds out of templates (0: none)
// Bytes of leaf transactions (transfers and deposits; never bundles) the pool holds at most,
// -yugenleafpoolbytes (0: no cap). Mempool policy, lead architect 2026-12-04: about 11 leaves of
// about 1.41 MB, a fifth of the 80 MB default -mempooltxcostlimit, so leaves cannot fill the pool.
static const int64_t DEFAULT_LEAF_POOL_BYTES = 16000000;
static const size_t PROOF_CACHE_MAX = 16, BUNDLE_OK_MAX = 4096, REFUSED_CACHE_MAX = 20000;
// The helper's exit code for a verdict (contrib/yugen-leafverify): every other non-zero exit is a failure.
static const int HELPER_EXIT_REJECT = 10;

// Review M-2: a token bucket of `perMinute` tokens, refilled continuously (0: unlimited). Round 3,
// shared fairly: a peer that took its share (perMinute / the peers that asked within the last minute)
// within its last minute takes a token only while one is left for each other peer that waited within
// the last minute.
struct VerifyBudget {
    struct Peer { int64_t windowStart{0}; int used{0}; int64_t lastAsk{0}; int64_t lastWait{0}; };
    double tokens{0};
    int64_t last{0};
    std::map<int64_t, Peer> peers;
    bool Take(int64_t nowMicros, int64_t perMinute, int64_t peer);
};
// Round 3: while alive, Yugen transactions checked for the mempool came from peer `peer` (-1: none)
// and spend the budget in CheckMempoolTx, after the cheap checks, just before the helper.
struct PeerVerifyScope {
    explicit PeerVerifyScope(int64_t peer);
    ~PeerVerifyScope();
    // Whether a candidate in this scope took a token, so reached the helper's judgement. Only such a
    // refusal starts the peer's back-off: one refused by the cheap checks (a nullifier spent at the
    // tip, an anchor) cost no verification, and an honest peer sends one whenever it answers a stale
    // request (a leaf confirmed inside a bundle keeps no coin, so AlreadyHave misses it). A helper
    // failure or timeout after the token counts as a refusal (the peer's proof bytes can cause it); a
    // node-local fault that kept the helper from running on the bytes (a pipe, fork or exec failure, a
    // temp-file write failure: HELPER_NOT_RUN), or one before the helper (the YED module cannot answer,
    // the pool state), does not.
    bool Judged() const;
};
// The reject reason prefix of a helper failure or timeout (a state error, never a verdict on a block).
static const char* const VERIFIER_FAILED = "yugen-verifier-failed";
// Within a VERIFIER_FAILED reason: the helper never ran on the bytes (a node-local fault).
static const char* const HELPER_NOT_RUN = "helper not run: ";
// The longest reason the refusal cache keeps (a helper's answer line is the helper's to choose).
static const size_t REFUSED_REASON_MAX = 200;
// The reject reason of a mempool candidate that found no token: not a refusal (main.cpp asks again).
static const char* const VERIFY_DEFERRED = "yugen-verify-deferred";
// The reject reason of a leaf refused at the leaf byte cap (CheckLeafPoolCap): capacity, not a verdict.
static const char* const LEAF_POOL_FULL = "yugen-leaf-pool-full";
// Round 3: the back-off after a peer's refused Yugen transaction: 10 s, doubled per refusal in a row
// up to 10 min; a peer quiet for 20 min starts again at 10 s. Updates the counters; returns the end.
int64_t RefusalBackoff(int& refusals, int64_t& lastRefusal, int64_t nowMicros);
// A mempool candidate refused at this tip with exactly these bytes, proofs included (cheap).
bool KnownRefused(const CTransaction& tx);
// The active tip moved (main.cpp UpdateTip, after ConnectTip or DisconnectTip): the refusal cache is
// emptied. Not on a connect that main.cpp's later checks still reject, nor fJustCheck. Under cs_main.
void TipChanged();

// The bundle proof store: sidecar data kept beside the block files (<datadir>/yugen/proofs).
void PutProofs(const uint256& txid, const std::vector<std::vector<unsigned char>>& proofs);
std::optional<std::vector<std::vector<unsigned char>>> GetProofs(const uint256& txid);
// The two proofs' sizes the store holds, without copying them (RPC: the yugen object).
std::optional<std::pair<size_t, size_t>> GetProofSizes(const uint256& txid);
// At receipt, from UPGRADE_YUGEN. fromBlockFiles: the copy was read from this node's block files on -reindex
// (AcceptBlock's disk position; -loadblock and bootstrap.dat pass none) and carries no sidecar, so the stored
// one is kept.
void SaveSidecar(const CBlock& block, int height, const Consensus::Params& consensus, bool fromBlockFiles = false);
void AttachSidecar(CBlock& block);
// The sidecar a block connected with (its own, else AttachSidecar's), read once (RPC: getblock).
std::vector<YugenProofEntry> BlockSidecar(const CBlock& block);
void DropSidecar(const uint256& block);   // a body reset (review C-2)
uint64_t TxProofBytes(const CTransaction& tx);
// Peer relay of bundle proofs (doc/yugen-node.md N-D19): a "tx" message whose transaction is a Yugen
// bundle carries its two root proofs after the transaction, serialized as the proof store keeps them
// (CompactSize(2), then each proof as a byte vector), as a "block" message carries its sidecar.
// Bytes that do not read so are ignored, as upstream ignores trailing bytes.
bool RelayProofsWellFormed(const std::vector<std::vector<unsigned char>>& proofs);
// While a scope lives, GetProofs(txid) answers the peer's proofs, not the store's: a candidate from a
// peer is checked and verified with the proofs it came with, and the store keeps them only once the
// pool accepts it (main.cpp). Under cs_main.
class CandidateProofsScope {
public:
    CandidateProofsScope(const uint256& txid, const std::vector<std::vector<unsigned char>>* proofs);
    ~CandidateProofsScope();
private:
    bool m_set = false;
};
// Template policy (N-D20): the room a template keeps free for the coinbase beside W5's bound.
// submitbundle, the mempool and the bundler (yugen-bundler fits_block) use the same budget.
static const uint64_t TEMPLATE_COINBASE_RESERVE = 50000;
// A bundle with these proof bytes fits a template on its own: W5's weight bound less the coinbase
// reserve, and W5's byte bound, its record run's upper bound (TxRunBytesMax) included.
bool FitsTemplateBudget(const CTransaction& tx, uint64_t proofBytes);
// Template policy: the most bytes a bundle's records can add to the coinbase (its payee table: each entry a
// transaction output as serialized, 8 bytes, the script's compact size and the script, and 2 bytes for the
// output count's compact size growing past 252), and the most legacy signature operations those outputs
// count for in the block (consensus counts a coinbase's outputs against MAX_BLOCK_SIGOPS).
uint64_t TxRunBytesMax(const CTransaction& tx);
unsigned int TxRunSigOpsMax(const CTransaction& tx);
// Template policy (the PQREADY coinbase rule, step 2): every script of a bundle's payee table (as TxRunBytesMax
// reads it) passes `pred`. The record run pays table entries only, so a bundle that passes adds only such
// outputs to a coinbase. True for a transaction that is no bundle.
bool TxRunScriptsAll(const CTransaction& tx, const std::function<bool(const CScript&)>& pred);
// Mempool policy (the PQREADY coinbase rule): the reason a bundle's payee table has no valid block at
// nextHeight ("yugen-bundle-payee-not-pq" from step 2, "yugen-bundle-payee-scheme-inactive" from step 1),
// or "" when it has. Asked when a bundle enters the mempool and, through StaleInPool, after every tip change.
std::string PayeePolicyRefusal(const CTransaction& tx, int nextHeight, const Consensus::Params& consensus);
// getcoinbasetemplatefor (the PQREADY coinbase rule): why a coinbase at nHeight cannot carry this record run (a
// payee with value at a script that is not post-quantum from step 2, "pq-coinbase-record-run-not-pq", checked
// over the whole run first; at a post-quantum script whose scheme is not active from step 1,
// "pq-coinbase-record-run-scheme-inactive"), or "" when it can.
std::string RecordRunCoinbaseRefusal(const std::vector<std::pair<CAmount, CScript>>& run, int nHeight,
                                     const Consensus::Params& consensus);
// Template policy: a Yugen transaction a template left out as the likely cause of a failed trial or
// validity test is not selected again until the tip moves (TipChanged, DisconnectBlock). cs_main.
void TemplateRefuse(const uint256& txid);
bool TemplateRefused(const uint256& txid);
// RPC (yugen_getblockdata): a bundle's root statement bstmt (hex32) in a block at h with the given
// applied mask, through the helper (proofs not checked); nullopt if the helper cannot say.
std::optional<std::string> BundleStatement(const CTransaction& tx, int h, const std::vector<bool>& applied,
                                           const CChainParams& params,
                                           const std::vector<std::vector<unsigned char>>* proofs = nullptr);

// Review H-2: a pooled Yugen tx that the next block (nextHeight) cannot hold: an anchor out of the
// window, an anchor at or above a disconnected height (disconnectedHeight >= 0), or a spent nullifier;
// or a bundle whose payee table PayeePolicyRefusal refuses at nextHeight (the tip crossed step 2, or a
// reorg left a payee's scheme inactive), so that its nullifiers are freed for a corrected bundle.
// `tip`: the block the pool is judged after, when chainActive is not there yet (the sweep in ConnectTip).
bool StaleInPool(const CTransaction& tx, int nextHeight, int disconnectedHeight, const CChainParams& params,
                 const CBlockIndex* tip = nullptr);

// Template policy. What a template's coinbase at height h owes for its Yugen transactions: the record
// run (§13.3.12 CB-1) and the fees it may not claim, those of the bundled transfers the block skips
// (§15.6 S1-S3), which validation takes off the coinbase limit.
// `ok` false: the trial of these transactions as one block at h failed (`reason`), and no coinbase over
// them is valid; `refused` is then the Yugen transaction the trial refused, when one was (a verdict on
// that transaction; null for a helper fault, a timeout, a state error or a block-level refusal).
struct CoinbaseTail {
    std::vector<std::pair<CAmount, CScript>> run;
    CAmount withheldFees{0};
    bool ok{true};
    std::string reason;
    uint256 refused;
    uint256 suspect;   // ok false and `refused` null: the transaction being checked when the trial failed, if any (no verdict on it)
    std::map<uint256, CAmount> withheldByTx;    // per bundle with a skipped transfer: those transfers' fees
    bool Empty() const { return run.empty() && withheldFees == 0; }
};
CoinbaseTail TemplateCoinbaseTail(const std::vector<CTransaction>& vtx, int h, const CChainParams& params);

// What a leaf's proof check reads from the chain state (spec 0.5.1 §7.2): taken under cs_main, so the
// helper request can be formatted from it and the transaction without cs_main (LeafProofRequestDoc).
struct LeafProofRequest {
    uint256 txid;            // the transaction it was taken for
    uint32_t branchId{0};
    int network{0};
    int anchorHeight{-1};
    Root anchorRoot{};
    uint256 anchorHash;
    std::string regRoot;     // hex
};

// The helper's `verify` request for `tx` under `r`, byte for byte what a block's or the mempool's proof
// check sends; empty if `tx`'s txid is not the one `r` was taken for (a guard only: the proofs are outside
// the txid, so the caller passes the very object it checked). Needs no lock.
std::string LeafProofRequestDoc(const LeafProofRequest& r, const CTransaction& tx);
// The same request without its four byte fields (transfer, vout, proof_a, proof_b), for PoolVerifyBin.
std::string LeafProofRequestHead(const LeafProofRequest& r);

// yugen_checktransfer's "cheap" and "proofs" modes (doc/yugen-bundler-first.md, "Admit first, verify
// behind"): while a scope is open, a leaf's proof check in a trial (CheckMempoolTx) is not run and
// passes; the context of the request it would have sent is stored in *req (unset if no leaf reached
// it), and the request itself is not formatted (about 2.8 MB of hex: "proofs" formats it after cs_main
// is released, "cheap" never). Open it only under cs_main, around a check whose result never enters
// the mempool, a block or a cache.
struct LeafProofDeferScope {
    explicit LeafProofDeferScope(std::optional<LeafProofRequest>* req);
    ~LeafProofDeferScope();
    LeafProofDeferScope(const LeafProofDeferScope&) = delete;
    LeafProofDeferScope& operator=(const LeafProofDeferScope&) = delete;
};

// While open (under cs_main): a leaf's proof check records the context of its request in *req and runs as
// usual (no deferral); yugen_checktransfer "all" reports it beside its verdict.
struct LeafProofCaptureScope {
    explicit LeafProofCaptureScope(std::optional<LeafProofRequest>* req);
    ~LeafProofCaptureScope();
    LeafProofCaptureScope(const LeafProofCaptureScope&) = delete;
    LeafProofCaptureScope& operator=(const LeafProofCaptureScope&) = delete;
};

// Whether the -yugenverifier helper runs (checked at startup when Yugen has a height).
bool HelperAvailable();
// Runs `<b2verify> cpu` (init): false with the helper's line in `why` on a CPU the build cannot run on.
bool B2VerifyCpuOk(const std::string& b2verify, std::string& why);

// The bundler route (doc/yugen-bundler-first.md), outside every consensus path: yugen_checktransfer and
// the wallet only.
// The §7.3 transfer hash of a leaf-shaped Yugen transaction at the next block (the verifier helper's
// `transferhash`, the context VerifyProofs gives): what a deposit's inputs sign under §15.5.
bool LeafTransferHash(const CTransaction& tx, const CChainParams& params, std::array<uint8_t, 48>& out, std::string& err);
// §15.5 for a deposit in a leaf envelope (route "deposit"): each coin unspent in `view`, no coinbase coin,
// P2PKH or TX_PQPKH, each scriptSig verified by DepositSignatureChecker at height h; SPEC-220: the inputs
// pay exactly -value_balance plus the outputs. Refusals are DoS 0, with ConnectBundleCoins's reasons.
bool CheckDepositInputs(const CTransaction& tx, const CCoinsViewCache& view, const std::array<uint8_t, 48>& transferHash,
                        int h, const CChainParams& params, CValidationState& state);
// Signs every input of mtx over dep_sighash (SIGHASH_ALL), `coins` the outputs they spend, and checks
// each against DepositSignatureChecker under `flags`.
bool SignDepositInputs(const CKeyStore& keystore, CMutableTransaction& mtx, const std::vector<CTxOut>& coins,
                       const std::array<uint8_t, 48>& transferHash, uint32_t branchId, const CChainParams& params,
                       unsigned int flags);

} // namespace yugen

#endif
