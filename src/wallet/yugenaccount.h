// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The Yugen account of the ycashd wallet (doc/yugen-node.md, decisions N-A1..N-A4). The account's
// keys, note scan, mailbox-host sync, transfer builder and provers are the wallet engine of yewd
// (yewd-yugen, yew yewd/yugen), run as a child process per call, the same binary
// -yugenprover names. Its seed is derived from the wallet's mnemonic seed (N-A2), kept in wallet.dat under the
// wallet's encryption (N-A5) and handed to the engine per call on fd 3 only while the wallet is unlocked.
//
// LOCKING: Call() runs a process that calls back into this node's RPC (yugen_getinfo,
// yugen_getblockdata, submittransfer, ...). Never call it with cs_main or cs_wallet held.

#ifndef BITCOIN_WALLET_YUGENACCOUNT_H
#define BITCOIN_WALLET_YUGENACCOUNT_H

#include <cassert>

#include "support/allocators/secure.h"

#include <univalue.h>

#include <optional>
#include <string>
#include <vector>

class CBlock;
class CTransaction;
class CWallet;

namespace yugenwallet {

//! The engine binary (-yugenwallet, else -yugenprover) is set and Yugen has a height.
bool Configured();
//! Configured() and the account exists (z_getnewaddress "yugen" or a restore created it).
bool Exists();
//! A Yugen address string of the decision Y-14 form (yqf/yqtf/yqrf, yqk...): the prefix only.
bool LooksLikeYugenAddress(const std::string& s);
//! N-A2: the account seed from the wallet's mnemonic seed; nullopt while the wallet is locked or has none.
std::optional<std::vector<unsigned char>> DerivedSeed();
//! Runs `yewd-yugen <method> <params>`; returns its JSON value; throws a JSONRPCError on refusal, and while the account
//! has not been scanned. Waits for a running engine call: only for the operation threads, never in an RPC worker.
UniValue Call(const std::string& method, const UniValue& params);
//! Around submittransfer for the running engine: a run that fails after it still says that the payment was sent, or that this is
//! not known. Throws once the run is over. Without a Done() the outcome is not known.
class EngineSubmit {
public:
    explicit EngineSubmit(const CTransaction& tx);
    void Done(bool sent);
private:
    std::string txid;
};
//! One transfer the running engine handed over (EngineSubmit). `resent`: the account state held it as submitted before the run,
//! and the engine submitted it again because the node no longer knew it; it is no payment of this run.
struct Handover { std::string txid, nf1; int expiry{0}; bool sent{false}; bool resent{false}; };
//! The start of an engine run on the account state `state` (wallet.json), and its end: the transfers it handed over.
void OpenSubmits(const UniValue& state);
std::vector<Handover> CloseSubmits();
//! The transfer of the payment a send or withdraw run made: the last one handed over that is not `resent`; null when none.
const Handover* OwnPayment(const std::vector<Handover>& handed);
//! After a session with the hosts, which sends the queued payments: the handed-over transfers, other than `resent` ones, that
//! no queued payment of `state` names. With any, the payments still waiting are marked failed in `state` (they would be sent again).
std::vector<std::string> FailUnrecorded(UniValue& state, const std::vector<Handover>& handed);
//! The engine records a queued payment's transfer (`submitted`, with the payment's id as `queued`) before it submits it, and
//! the payment's own record after. A run that stopped in between left the payment waiting: the engine would send it a second
//! time, and submit the recorded transfer again as well. Such a payment takes its transfer's state ("submitted" or "mined"),
//! txid and expiry in `state`, so it follows that transfer. Returns whether `state` changed.
bool FollowQueued(UniValue& state);
//! A payment queued for a short address may have been sent although the state says that it failed.
bool UnrecordedTransfer();
//! A transfer of the account that can no longer be mined (past its expiry, its nullifiers not on chain): its notes'
//! pending spend is cleared in the state file. Returns the notes released, or -1 when the engine is running now (or
//! the state file still holds a legacy seed): called again later.
int ReleasePendingSpend(const std::string& txid);
//! The account's state file (wallet.json), after a chain scan when `scan`.
UniValue State(bool scan);
//! The addresses handed out by z_getnewaddress (default first).
std::vector<std::string> Addresses();
//! True for an address in Addresses().
bool IsOwnAddress(const std::string& s);
//! z_getnewaddress "yugen": the default short address, or with `onetime` the one-time form.
std::string NewAddress(bool onetime);
//! Backup: the seed hex of the account from wallet.dat ("" when there is no Yugen account). Throws (never "")
//! when the account exists and its seed is not available, so a dump never silently leaves it out. `unused`: nobody can
//! have an address of it.
SecureString SeedHex(bool& unused);
//! Restore from a backup's seed line: creates the account from `seedHex` if none exists, or in place of one nobody can
//! have an address of; with `unused` (the line says so) never in place of this wallet's own. OTHER: this wallet keeps its own
//! account, nothing changed.
enum class Restored { OK, OTHER, FAILED };
Restored RestoreSeed(const SecureString& seedHex, bool unused, std::string& err);
//! At the creation of a wallet with a new recovery phrase (not a restored one).
void NoteNewWallet(const CWallet* wallet);
//! N-A5: move a seed left in the engine's state file by an earlier version into wallet.dat (encrypted when the
//! wallet is) and overwrite the file without it. False (with `err`) when the wallet is locked or the seeds differ.
bool MigrateLegacySeed(std::string& err);
//! The wallet is encrypted and locked: no engine call (reads use the last state), spends are refused.
bool Locked();
//! Rescan: forget the chain and host state (keeps counters, issued requests); the next call rebuilds it. A legacy
//! seed in the state file is first moved into wallet.dat; false (nothing changed) when it cannot be (a locked wallet).
bool ResetChainState(std::string& err);
//! The recovery step for a ResetChainState error, worded per cause (locked, another seed, malformed, not on disk).
std::string RescanRecovery(const std::string& err);
//! Balances in zatoshis: spendable (anchored, unspent), pending (found, not yet anchored, or change of a
//! spend not yet mined), outgoing (queued payments to short addresses).
struct Balances { int64_t spendable{0}, pending{0}, outgoing{0}; };
//! Whether the balances are all of the account's. `status` is z_gettotalbalance's yugen_status (doc/yugen-node.md N-A6):
//! "inactive", "no_account", "locked", "scanning", "incomplete" or "complete". Takes cs_main; runs no engine.
struct ScanStatus {
    std::string status;
    std::optional<int> scanned;    //!< the chain is scanned up to this block
    std::optional<int> lastSync;   //!< the mailbox hosts are read up to this block (the engine's last_sync)
    //! The amounts are right as of at most 3 blocks below the tip, those at a short address as of the last 16-block boundary
    //! or the one before: with "complete", "incomplete" and "inactive", and between a boundary and its host session.
    bool known{false};
    std::string incomplete;        //!< why the balances may not be all; "" with "complete" and "inactive"
};
ScanStatus GetScanStatus();
//! With `scan` false: from the last state, no engine run. `status`: that of the same state.
Balances GetBalances(bool scan = true, ScanStatus* status = nullptr);
//! For z_getbalance, which cannot say that its amount is unfinished: the balances if they are known (ScanStatus::known), else
//! throws, after at most about 20 s. Call with no lock held.
Balances KnownBalances();
//! Note rows (z_listunspent / z_listreceivedbyaddress shape, "pool": "yugen"); `unspentOnly` drops spent
//! notes and change of value 0. `includeChange` keeps internal change notes.
UniValue NoteRows(bool unspentOnly, int minconf, bool includeChange);
//! Transaction rows (listtransactions shape, "pool": "yugen"): receive rows per received note, a send row per
//! own Yugen spend (amount = notes in - change - fee).
UniValue TxRows();
//! The Yugen rows of one transaction (gettransaction), or null.
UniValue TxDetail(const std::string& txid);
//! Bundle records (doc/yugen-bundler-first.md, "Wallet"). A bundle transaction has no transparent inputs or
//! outputs of its own: its applied deposits spend their records' coins and its records create outputs at the
//! bundle's txid, indexed across all records (yugen::RecordPrevouts, yugen::RecordOutputs). The wallet holds a
//! mined bundle as its record view: vin = the applied records' prevouts, vout = the record outputs (a skipped
//! record's outputs a zero-value placeholder with an empty script, so the indices never move). The view lives in
//! memory and in mapValue["yugenview"]; wallet.dat keeps the bundle as mined (empty vin and vout, its txid).
//! Sets the view of `tx` for the applied mask (no change if the mask does not fit the bundle).
void SetRecordView(CTransaction& tx, const std::vector<bool>& applied);
//! Empties vin and vout (the bundle as mined, or disconnected).
void ClearRecordView(CTransaction& tx);
//! True for a bundle that carries a record view.
bool HasRecordView(const CTransaction& tx);
//! The view's vin and vout, serialized as hex ("" for none), and back (false on a malformed value).
std::string RecordViewHex(const CTransaction& tx);
bool LoadRecordView(CTransaction& tx, const std::string& hex);
//! The view of `tx` as mined in `pblock` (its applied mask read from the block's undo data; takes cs_main, so
//! never call it with cs_wallet held and cs_main not); `tx` itself unchanged when it is no bundle, `pblock` is
//! null (a disconnect, the mempool), or the undo data cannot be read.
CTransaction MinedRecordView(const CTransaction& tx, const CBlock* pblock);

//! Blocks per background scan step (-yugenscanchunk): the most an interruption loses.
static const int DEFAULT_SCAN_CHUNK = 1000;
//! The blocks of the background step after one of `blocks` that took `secs`, or that was stopped at its time limit; at most
//! `most`, at least 1. So a step that is too long is never repeated as it was.
int NextScanStep(int blocks, int64_t secs, bool stopped, int most);
//! The background thread: makes the account and scans the chain (N-A6), then one host sync per 16-block boundary (spec
//! §17.8 item 1, decision Y-16).
void ThreadScheduledSync();
//! Makes the background thread look again now.
void Wake();
//! yugen_getinfo's tip_height for an engine request: the end of the running background step, else `tip`.
int EngineTip(int tip);
//! While it lives, nobody else starts an engine run; the constructor waits (at most `waitSecs`) for the running one, with
//! `finishScan` as long first for the whole scan of an account that an import may replace. For calls that need the engine idle under cs_main. Construct with no
//! lock held: a running engine calls back into this node.
class EngineHold {
public:
    explicit EngineHold(int waitSecs, bool finishScan = false);
    ~EngineHold();
    bool Idle() const { return idle; }   //!< no engine runs
    EngineHold(const EngineHold&) = delete;
    EngineHold& operator=(const EngineHold&) = delete;
private:
    bool idle{false};
};

} // namespace yugenwallet

#endif // BITCOIN_WALLET_YUGENACCOUNT_H
