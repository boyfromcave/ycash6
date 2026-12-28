// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2016-2025 The Zcash developers
// Copyright (c) 2019-present The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#if defined(HAVE_CONFIG_H)
#include "config/bitcoin-config.h"
#endif

#include "init.h"
#include "yugen/state.h"
#include "yugen/verifypool.h"
#ifdef ENABLE_WALLET
#include "wallet/yugenaccount.h"
#endif
#include "addrman.h"
#include "amount.h"
#include "checkpoints.h"
#include "compat.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "deprecation.h"
#include "experimental_features.h"
#include "fs.h"
#include "httpserver.h"
#include "httprpc.h"
#include "key.h"
#ifdef ENABLE_MINING
#include "key_io.h"
#endif
#include "main.h"
#include "mempool_limit.h"
#include "metrics.h"
#include "miner.h"
#include "net.h"
#include "policy/policy.h"
#include "rpc/server.h"
#include "rpc/register.h"
#include "script/pqmultisig.h"
#include "script/standard.h"
#include "script/sigcache.h"
#include "scheduler.h"
#include "txdb.h"
#include "torcontrol.h"
#include "ui_interface.h"
#include "util/system.h"
#include "util/moneystr.h"
#include "validationinterface.h"
#include "valuepools.h"
#include "crypto/pq/scheme.h"
#include "yellowback/index.h"
#include "yellowback/module.h"
#include "vault/node.h"
#ifdef ENABLE_WALLET
#include "yellowback/wallet.h"
#endif
#ifdef ENABLE_WALLET
#include "wallet/wallet.h"
#include "wallet/walletdb.h"
#include "wallet/rpcwallet.h"
#endif
#include "warnings.h"
#include "zip317.h"
#include <chrono>
#include <stdint.h>
#include <stdio.h>

#ifndef WIN32
#include <signal.h>
#endif

#include <boost/algorithm/string/classification.hpp>
#include <boost/algorithm/string/predicate.hpp>
#include <boost/algorithm/string/replace.hpp>
#include <boost/algorithm/string/split.hpp>
#include <boost/bind/bind.hpp>
#include <boost/dll/runtime_symbol_info.hpp>
#include <boost/interprocess/sync/file_lock.hpp>
#include <boost/thread.hpp>
#include <sodium.h>

#if ENABLE_ZMQ
#include "zmq/zmqnotificationinterface.h"
#endif

#include <rust/bridge.h>
#include <rust/init.h>
#include <rust/metrics.h>

#include "librustzcash.h"

using namespace boost::placeholders;

TracingHandle* pTracingHandle = nullptr;

static const bool DEFAULT_PROXYRANDOMIZE = true;
static const bool DEFAULT_REST_ENABLE = false;
static const bool DEFAULT_DISABLE_SAFEMODE = false;
static const bool DEFAULT_STOPAFTERBLOCKIMPORT = false;

// The time that the wallet will wait for the block index to load
// during startup before timing out.
static const int64_t WALLET_INITIAL_SYNC_TIMEOUT = 1000 * 60 * 60 * 2;

#if ENABLE_ZMQ
static CZMQNotificationInterface* pzmqNotificationInterface = NULL;
#endif

#ifdef WIN32
// Win32 LevelDB doesn't use file descriptors, and the ones used for
// accessing block files don't count towards the fd_set size limit
// anyway.
#define MIN_CORE_FILEDESCRIPTORS 0
#define INSIGHT_DB_FILEDESCRIPTORS 0
#else
// The stock 150 reserves the block index and coins LevelDB instances (64 open files each, dbwrapper.cpp
// max_open_files) and the block files. The vault upgrade adds two more instances at the same 64 files each,
// <datadir>/vaults (vault/db.cpp, every node) and <datadir>/yellowback (yellowback/db.cpp, where YED is live),
// reserved here before the connections are assigned so a low limit cannot starve them at runtime (an index
// storage failure stops the node, U-21; cf. DigiByte v9.26.6 test/functional/feature_file_descriptors.py).
#define VAULT_DB_FILEDESCRIPTORS 64
#define YELLOWBACK_DB_FILEDESCRIPTORS 64
#define MIN_CORE_FILEDESCRIPTORS (150 + VAULT_DB_FILEDESCRIPTORS + YELLOWBACK_DB_FILEDESCRIPTORS)
// The 6.20.0 line keeps the insight explorer index in a LevelDB of its own (<datadir>/blocks/insight-index) with a
// 256-file table cache (txdb.cpp InsightExplorerDBOptions); reserved on top when -insightexplorer is set.
#define INSIGHT_DB_FILEDESCRIPTORS 256
#endif

/** Used to pass flags to the Bind() function */
enum BindFlags {
    BF_NONE         = 0,
    BF_EXPLICIT     = (1U << 0),
    BF_REPORT_ERROR = (1U << 1),
    BF_WHITELIST    = (1U << 2),
};

CClientUIInterface uiInterface; // Declared but not defined in ui_interface.h

//////////////////////////////////////////////////////////////////////////////
//
// Shutdown
//

//
// Thread management and startup/shutdown:
//
// The network-processing threads are all part of a thread group
// created by AppInit().
//
// A clean exit happens when StartShutdown() or the SIGTERM
// signal handler sets fRequestShutdown, which triggers
// the DetectShutdownThread(), which interrupts the main thread group.
// DetectShutdownThread() then exits, which causes AppInit() to
// continue (it .joins the shutdown thread).
// Shutdown() is then
// called to clean up database connections, and stop other
// threads that should only be stopped after the main network-processing
// threads have exited.
//
// Note that if running -daemon the parent process returns from AppInit2
// before adding any threads to the threadGroup, so .join_all() returns
// immediately and the parent exits from main().
//

std::atomic<bool> fRequestShutdown(false);

void StartShutdown()
{
    fRequestShutdown = true;
}
bool ShutdownRequested()
{
    return fRequestShutdown;
}

class CCoinsViewErrorCatcher : public CCoinsViewBacked
{
public:
    CCoinsViewErrorCatcher(CCoinsView* view) : CCoinsViewBacked(view) {}
    ~CCoinsViewErrorCatcher() {}

    bool GetCoins(const uint256 &txid, CCoins &coins) const {
        try {
            return CCoinsViewBacked::GetCoins(txid, coins);
        } catch(const std::runtime_error& e) {
            uiInterface.ThreadSafeMessageBox(_("Error reading from database, shutting down."), "", CClientUIInterface::MSG_ERROR);
            LogPrintf("Error reading from database: %s\n", e.what());
            // Starting the shutdown sequence and returning false to the caller would be
            // interpreted as 'entry not found' (as opposed to unable to read data), and
            // could lead to invalid interpretation. Just exit immediately, as we can't
            // continue anyway, and all writes should be atomic.
            abort();
        }
    }
    // Writes do not need similar protection, as failure to write is handled by the caller.
};

static CCoinsViewDB *pcoinsdbview = NULL;
static CCoinsViewErrorCatcher *pcoinscatcher = NULL;

void Interrupt(boost::thread_group& threadGroup)
{
    InterruptHTTPServer();
    InterruptHTTPRPC();
    InterruptRPC();
    InterruptREST();
    InterruptTorControl();
    // Yugen bundle checks waiting on a worker end now (helper not run), so joining the threads below
    // does not wait out a check's timeout.
    yugen::InterruptBundleWorkers();
    threadGroup.interrupt_all();
}

void Shutdown()
{
    auto span = TracingSpan("info", "main", "Shutdown");
    auto spanGuard = span.Enter();

    static CCriticalSection cs_Shutdown;
    TRY_LOCK(cs_Shutdown, lockShutdown);
    if (!lockShutdown)
        return;

    /// Note: Shutdown() must be able to handle cases in which AppInit2() failed part of the way,
    /// for example if the data directory was found to be locked.
    /// Be sure that anything that writes files or flushes caches only does this if the respective
    /// module was initialized.
    RenameThread("ycash-shutoff");
    mempool.AddTransactionsUpdated(1);

    StopHTTPRPC();
    StopREST();
    StopRPC();
    StopHTTPServer();
    // The YED wallet's completion thread runs completions that take cs_main and the wallet:
    // join it before anything it uses is torn down (cf. DigiByte v9.26.7 c9d6abdf26).
#ifdef ENABLE_WALLET
    if (yellowback::g_yellowbackWallet)
        yellowback::g_yellowbackWallet->StopThread();
    if (pwalletMain)
        pwalletMain->Flush(false);
#endif
#ifdef ENABLE_MINING
    GenerateBitcoins(false, 0, Params());
#endif
    StopNode();
    // The Yugen bundle workers, once nothing checks blocks: their starter thread is joined and the
    // workers killed (none if unused).
    yugen::StopBundleWorkers();
    StopTorControl();
    UnregisterNodeSignals(GetNodeSignals());
    // Yellowback (plan D2): unregister, then stop and flush under cs_yellowback; never deleted here.
    // Only now, with the miner, the network, RPC and the YED wallet thread stopped, so no block
    // can connect against a stopped index (which fails closed: cf. DigiByte v9.26.7 a6a0c1690f).
    if (yellowback::g_yellowback) {
        UnregisterValidationInterface(yellowback::g_yellowback);
        yellowback::g_yellowback->Stop();
        yellowback::g_yellowback->Flush(true);
    }
    // The YED wallet holds raw pointers to pwalletMain and the index: detach and delete it before
    // the coins view and the wallet go.
#ifdef ENABLE_WALLET
    if (yellowback::g_yellowbackWallet) {
        yellowback::g_yellowbackWallet->Detach();
        delete yellowback::g_yellowbackWallet;
        yellowback::g_yellowbackWallet = nullptr;
    }
#endif

    {
        LOCK(cs_main);
        if (pcoinsTip != NULL) {
            FlushStateToDisk();
        }
        if (vault::g_vaultdb) {
            vault::g_vaultdb->Flush();
            delete vault::g_vaultdb;
            vault::g_vaultdb = nullptr;
        }
        valuepools::Close();
        delete pcoinsTip;
        pcoinsTip = NULL;
        delete pcoinscatcher;
        pcoinscatcher = NULL;
        delete pcoinsdbview;
        pcoinsdbview = NULL;
        delete pblocktree;
        pblocktree = NULL;
        delete pinsightExplorerDB;
        pinsightExplorerDB = NULL;
    }
#ifdef ENABLE_WALLET
    if (pwalletMain)
        pwalletMain->Flush(true);
#endif

#if ENABLE_ZMQ
    if (pzmqNotificationInterface) {
        UnregisterValidationInterface(pzmqNotificationInterface);
        delete pzmqNotificationInterface;
        pzmqNotificationInterface = NULL;
    }
#endif

#ifndef WIN32
    try {
        fs::remove(GetPidFile());
    } catch (const fs::filesystem_error& e) {
        LogPrintf("%s: Unable to remove pidfile: %s\n", __func__, e.what());
    }
#endif
    UnregisterAllValidationInterfaces();
#ifdef ENABLE_WALLET
    delete pwalletMain;
    pwalletMain = NULL;
#endif
    ECC_Stop();
    TracingInfo("main", "done");
    if (pTracingHandle) {
        tracing_free(pTracingHandle);
    }
}

/**
 * Signal handlers are very limited in what they are allowed to do, so:
 */
#ifndef WIN32
void HandleSIGTERM(int)
{
    fRequestShutdown = true;
}

void HandleSIGHUP(int)
{
    fReopenDebugLog = true;
}
#else
// Windows has no POSIX signals; the console sends control events instead.
// Ctrl+C, Ctrl+Break, and the console close/logoff/shutdown events all arrive
// here on a thread Windows spawns for the event. We request a graceful shutdown
// (StartShutdown sets fRequestShutdown, which the main WaitForShutdown loop
// polls), then Sleep(INFINITE): the handler thread must block so the process
// stays alive while the main thread flushes — for CTRL_CLOSE_EVENT Windows
// otherwise force-kills us after ~5s, mid-flush.
static BOOL WINAPI consoleCtrlHandler(DWORD dwCtrlType)
{
    StartShutdown();
    Sleep(INFINITE);
    return true;
}
#endif

bool static InitError(const std::string &str)
{
    uiInterface.ThreadSafeMessageBox(str, "", CClientUIInterface::MSG_ERROR);
    return false;
}

bool static InitWarning(const std::string &str)
{
    uiInterface.ThreadSafeMessageBox(str, "", CClientUIInterface::MSG_WARNING);
    return true;
}

bool static Bind(const CService &addr, unsigned int flags) {
    if (!(flags & BF_EXPLICIT) && IsLimited(addr))
        return false;
    std::string strError;
    if (!BindListenPort(addr, strError, (flags & BF_WHITELIST) != 0)) {
        if (flags & BF_REPORT_ERROR)
            return InitError(strError);
        return false;
    }
    return true;
}

void OnRPCStopped()
{
    g_best_block_cv.notify_all();
    LogPrint("rpc", "RPC stopped.\n");
}

void OnRPCPreCommand(const CRPCCommand& cmd)
{
    // Observe safe mode
    std::string strWarning = GetWarnings("rpc").first;
    if (strWarning != "" && !GetBoolArg("-disablesafemode", DEFAULT_DISABLE_SAFEMODE) &&
        !cmd.okSafeMode)
        throw JSONRPCError(RPC_FORBIDDEN_BY_SAFE_MODE, std::string("Safe mode: ") + strWarning);
}

std::string HelpMessage(HelpMessageMode mode)
{
    const bool showDebug = GetBoolArg("-help-debug", false);

    // When adding new options to the categories, please keep and ensure alphabetical ordering.
    // Do not translate _(...) -help-debug options, Many technical terms, and only a very small audience, so is unnecessary stress to translators.
    std::string strUsage = HelpMessageGroup(_("Options:"));
    strUsage += HelpMessageOpt("-?", _("Print this help message and exit"));
    strUsage += HelpMessageOpt("-version", _("Print version and exit"));
    strUsage += HelpMessageOpt("-alertnotify=<cmd>", _("Execute command on node end-of-service or when we see a really long fork (%s in cmd is replaced by message)"));
    strUsage += HelpMessageOpt("-allowdeprecated=<feature>", strprintf(_("Explicitly allow the use of the specified deprecated feature. Multiple instances of this parameter are permitted; values for <feature> must be selected from among {%s}"), GetAllowableDeprecatedFeatures()));
    strUsage += HelpMessageOpt("-blocknotify=<cmd>", _("Execute command when the best block changes (%s in cmd is replaced by block hash)"));
    if (showDebug)
        strUsage += HelpMessageOpt("-blocksonly", strprintf(_("Whether to reject transactions from network peers. Automatic broadcast and rebroadcast of any transactions from inbound peers is disabled, unless '-whitelistforcerelay' is '1', in which case whitelisted peers' transactions will be relayed. RPC transactions are not affected. (default: %u)"), DEFAULT_BLOCKSONLY));
    strUsage += HelpMessageOpt("-checkblocks=<n>", strprintf(_("How many blocks to check at startup (default: %u, 0 = all)"), DEFAULT_CHECKBLOCKS));
    strUsage += HelpMessageOpt("-checklevel=<n>", strprintf(_("How thorough the block verification of -checkblocks is (0-4, default: %u)"), DEFAULT_CHECKLEVEL));
    strUsage += HelpMessageOpt("-conf=<file>", strprintf(_("Specify configuration file. Relative paths will be prefixed by datadir location. (default: %s)"), BITCOIN_CONF_FILENAME));
    if (mode == HMM_BITCOIND)
    {
#ifndef WIN32
        strUsage += HelpMessageOpt("-daemon", _("Run in the background as a daemon and accept commands"));
#endif
    }
    strUsage += HelpMessageOpt("-datadir=<dir>", _("Specify data directory (this path cannot use '~')"));
    strUsage += HelpMessageOpt("-paramsdir=<dir>", _("Specify Zcash network parameters directory"));
    strUsage += HelpMessageOpt("-dbcache=<n>", strprintf(_("Set database cache size in megabytes (%d to %d, default: %d)"), nMinDbCache, nMaxDbCache, nDefaultDbCache));
    strUsage += HelpMessageOpt("-dbwriteinterval=<n>", strprintf(_("Seconds between periodic block index / block file writes to disk (%u to %u, default: %u). Lower values reduce in-memory retention of Equihash solutions and dirty block index entries during reindex/IBD, at the cost of more frequent block index DB writes."), MIN_DATABASE_WRITE_INTERVAL, MAX_DATABASE_WRITE_INTERVAL, DATABASE_WRITE_INTERVAL));
    strUsage += HelpMessageOpt("-debuglogfile=<file>", strprintf(_("Specify location of debug log file. Relative paths will be prefixed by a net-specific datadir location. (default: %s)"), DEFAULT_DEBUGLOGFILE));
    strUsage += HelpMessageOpt("-exportdir=<dir>", _("Specify directory to be used when exporting data"));
    strUsage += HelpMessageOpt("-autoexportafterimport", _("After every successful importprivkey / z_importkey / importwallet, automatically write a fresh z_exportwallet-format snapshot into -exportdir (filename: autoexport-<utc-timestamp>-<method>.dat). Requires -exportdir to be set; otherwise the option is silently a no-op. Default: 0 (off)."));
    strUsage += HelpMessageOpt("-deletetx", _("Periodically purge fully-spent + deeply-confirmed wallet transactions to keep mapWallet and wallet.dat from growing without bound on long-running nodes (mining pools especially). Default: 0 (off). When enabled, BDB pages are also returned to the free list and the file is truncated, so wallet.dat actually shrinks online. Warning: schema is not backward-compatible -- downgrading to a pre-deletetx build will lose the purge tombstones and bloat the wallet back on rescan."));
    strUsage += HelpMessageOpt("-deletetxinterval=<n>", strprintf(_("Run the wallet purge every <n> blocks (default: %d). No effect unless -deletetx is set."), DEFAULT_TX_DELETE_INTERVAL));
    strUsage += HelpMessageOpt("-keeptxfornblocks=<n>", strprintf(_("Minimum confirmation depth before a fully-spent wallet transaction is eligible for purge (default: %u). No effect unless -deletetx is set."), DEFAULT_TX_RETENTION_BLOCKS));
    strUsage += HelpMessageOpt("-keeptxnum=<n>", strprintf(_("Always retain at least <n> most-recent wallet transactions regardless of spent state (default: %u). No effect unless -deletetx is set."), DEFAULT_TX_RETENTION_LASTTX));
    strUsage += HelpMessageOpt("-deletetxconflict", strprintf(_("When -deletetx is set, also purge conflicted / orphaned / expired wallet transactions (default: %d)."), 1));
    strUsage += HelpMessageOpt("-ibdskiptxverification", strprintf(_("Skip transaction verification during initial block download up to the last checkpoint height. Incompatible with flags that disable checkpoints. (default = %u)"), DEFAULT_IBD_SKIP_TX_VERIFICATION));
    strUsage += HelpMessageOpt("-reindex-one-phase", strprintf(_("Connect each block to the active chain immediately after accepting it during reindex, instead of accepting all blocks first and then activating the best chain at the end. This avoids reading every block file twice and is faster on RAM-constrained or slow-disk nodes; it is functionally equivalent. Set to 0 for the older two-phase reindex (accept all, then connect). (default = %u)"), DEFAULT_REINDEX_ONE_PHASE));
    strUsage += HelpMessageOpt("-loadblock=<file>", _("Imports blocks from external blk000??.dat file on startup"));
    strUsage += HelpMessageOpt("-maxorphantx=<n>", strprintf(_("Keep at most <n> unconnectable transactions in memory (default: %u)"), DEFAULT_MAX_ORPHAN_TRANSACTIONS));
    strUsage += HelpMessageOpt("-par=<n>", strprintf(_("Set the number of script verification threads (%u to %d, 0 = auto, <0 = leave that many cores free, default: %d)"),
        -GetNumCores(), MAX_SCRIPTCHECK_THREADS, DEFAULT_SCRIPTCHECK_THREADS));
#ifndef WIN32
    strUsage += HelpMessageOpt("-pid=<file>", strprintf(_("Specify pid file. Relative paths will be prefixed by a net-specific datadir location. (default: %s)"), BITCOIN_PID_FILENAME));
#endif
    strUsage += HelpMessageOpt("-prune=<n>", strprintf(_("Reduce storage requirements by pruning (deleting) old blocks. This mode is incompatible with -txindex and refuses wallet rescans and key, address and wallet imports. "
            "Where the vault upgrade has an activation height, it keeps every block from %u below that height. "
            "Warning: Reverting this setting requires re-downloading the entire blockchain. "
            "(default: 0 = disable pruning blocks, >%u = target size in MiB to use for block files)"), MIN_BLOCKS_TO_KEEP, MIN_DISK_SPACE_FOR_BLOCK_FILES / 1024 / 1024));
#ifdef ENABLE_WALLET
    strUsage += HelpMessageOpt("-reindex-chainstate", _("Rebuild chain state from the currently indexed blocks (the wallet is not rescanned; its balances read low until the rebuild reaches its last block)"));
    strUsage += HelpMessageOpt("-reindex", _("Rebuild chain state and block index from the blk*.dat files on disk (implies -rescan)"));
#else
    strUsage += HelpMessageOpt("-reindex-chainstate", _("Rebuild chain state from the currently indexed blocks"));
    strUsage += HelpMessageOpt("-reindex", _("Rebuild chain state and block index from the blk*.dat files on disk"));
#endif
#ifndef WIN32
    strUsage += HelpMessageOpt("-sysperms", _("Create new files with system default permissions, instead of umask 077 (only effective with disabled wallet functionality)"));
#endif
    strUsage += HelpMessageOpt("-txexpirynotify=<cmd>", _("Execute command when transaction expires (%s in cmd is replaced by transaction id)"));
    strUsage += HelpMessageOpt("-txindex", strprintf(_("Maintain a full transaction index, used by the getrawtransaction rpc call (default: %u)"), DEFAULT_TXINDEX));
    strUsage += HelpMessageOpt("-yellowback", _("Accepted and ignored: Yellowback is consensus wherever the vault upgrade and a YED attestor set are configured; -yellowback=0 only acknowledges a leftover index or a wallet that has held YED"));
    strUsage += HelpMessageOpt("-reindex-yellowback", _("Wipe and rebuild the Yellowback index from the start height on startup"));
    if (showDebug)
        strUsage += HelpMessageOpt("-valuepoolsseed", _("Start the transparent pools-by-type index from the compiled seed at the chain-supply checkpoint when it is empty; 0 fills it from genesis and checks the seed (default: 1)"));
    strUsage += HelpMessageOpt("-yellowbackfee=<zat>", strprintf(_("Flat fee for Yellowback transactions in zatoshi (default and minimum: %d)"), yellowback::DEFAULT_YELLOWBACK_FEE));
    strUsage += HelpMessageOpt("-yellowbackmintlag=<n>", strprintf(_("Blocks below the index tip at which a mint is evaluated (default: %d, max %d)"), yellowback::DEFAULT_REF_LAG, yellowback::MAX_REF_LAG));
    strUsage += HelpMessageOpt("-yellowbackpayoutaddress=<addr>", _("P2PKH or post-quantum address the coinbase tag names for pool fees (tag v1 for P2PKH, v2 for post-quantum; an FN-DSA-512 address is refused before Falcon is active; default: -mineraddress when that is a P2PKH or post-quantum address)"));
    strUsage += HelpMessageOpt("-yellowbackpayoutdefault", _("Take -mineraddress as the payout address when -yellowbackpayoutaddress is not set; with -yellowbackpayoutdefault=0 a node without -yellowbackpayoutaddress names no payout key and emits no tag (default: 1)"));
    strUsage += HelpMessageOpt("-yellowbackquotemaxage=<sec>", strprintf(_("Age past which a stored quote is no longer put in the tag (default: %d)"), 1800));
    strUsage += HelpMessageOpt("-yellowbackpreferredpayee=<addr>", _("P2PKH or post-quantum address the wallet pays pool fees to when it is eligible (an FN-DSA-512 address is refused before Falcon is active)"));
    strUsage += HelpMessageOpt("-yellowbackpayeepenaltyblocks=<n>", _("Wallet payee policy: blocks a penalised pool is skipped for (default: the network's N_PENALTY)"));
    strUsage += HelpMessageOpt("-yellowbackpayeeaccuracywindow=<n>", _("Wallet payee policy: accuracy window in blocks (default: the network's ACCURACY_WINDOW)"));
    strUsage += HelpMessageOpt("-yellowbackpayeetiltbps=<bps>", _("Wallet payee policy: accuracy weighting tilt in bps (default: the network's PAYEE_TILT_BPS)"));
    strUsage += HelpMessageOpt("-yellowbackpreferredattestor=<seq>", _("Attestor seq the wallet pays attestation fees to when it is in the bundle (AFEE-W)"));
    strUsage += HelpMessageOpt("-yellowbackcarriertimeout=<sec>", _("Seconds a wait=true yed_mint/yed_claim/yed_claimnotice/yed_reportequivocation blocks for its carrier to confirm (default: 600, max 3600); at most half of -rpcthreads such calls wait at once"));
    if (showDebug) {
        strUsage += HelpMessageOpt("-yellowbackattestorset=<setid>", "The YED attestor set (a vault primitive set id); with -nuparams=6d5b7a31:<h> it makes Yellowback live from <h> (regtest only)");
        strUsage += HelpMessageOpt("-yellowbacksigmaref=<bps>", "Yellowback SIGMA_REF_BPS override, 0 = multiplier fixed at 1 (regtest only)");
        strUsage += HelpMessageOpt("-yellowbacksupplycapbps=<bps>", "Yellowback supply cap as bps of market cap, 0 = none (regtest only)");
        strUsage += HelpMessageOpt("-yellowbackattestarmmin=<n>", "Yellowback ATTEST_ARM_MIN override, 0 = attestation never arms (regtest only, default 3)");
        strUsage += HelpMessageOpt("-yellowbackmintrequiresarmed", "Yellowback MINT_REQUIRES_ARMED: an unarmed mint is VOID (mint-halted-unarmed) (regtest only, default 0; always on mainnet and testnet)");
        strUsage += HelpMessageOpt("-yellowbackbundlecarrier=<mode>", "Yellowback BUNDLE_CARRIER override: scriptsig, opreturn or either (regtest only, default scriptsig)");
        strUsage += HelpMessageOpt("-yellowbacktestfault=<spec>", "Inject a fault once: storage:<check|commit|undo>[:<height>], storage:mempool, error:mempool, crash:<height>, template or schema (regtest only)");
    }

    strUsage += HelpMessageGroup(_("Connection options:"));
    strUsage += HelpMessageOpt("-addnode=<ip>", _("Add a node to connect to and attempt to keep the connection open"));
    strUsage += HelpMessageOpt("-banscore=<n>", strprintf(_("Threshold for disconnecting misbehaving peers (default: %u)"), DEFAULT_BANSCORE_THRESHOLD));
    strUsage += HelpMessageOpt("-bantime=<n>", strprintf(_("Number of seconds to keep misbehaving peers from reconnecting (default: %u)"), DEFAULT_MISBEHAVING_BANTIME));
    strUsage += HelpMessageOpt("-bind=<addr>", _("Bind to given address and always listen on it. Use [host]:port notation for IPv6"));
    strUsage += HelpMessageOpt("-connect=<ip>", _("Connect only to the specified node(s); -noconnect or -connect=0 alone to disable automatic connections"));
    strUsage += HelpMessageOpt("-discover", _("Discover own IP addresses (default: 1 when listening and no -externalip or -proxy)"));
    strUsage += HelpMessageOpt("-dns", _("Allow DNS lookups for -addnode, -seednode and -connect") + " " + strprintf(_("(default: %u)"), DEFAULT_NAME_LOOKUP));
    strUsage += HelpMessageOpt("-dnsseed", _("Query for peer addresses via DNS lookup, if low on addresses (default: 1 unless -connect/-noconnect)"));
    strUsage += HelpMessageOpt("-externalip=<ip>", _("Specify your own public address"));
    strUsage += HelpMessageOpt("-forcednsseed", strprintf(_("Always query for peer addresses via DNS lookup (default: %u)"), DEFAULT_FORCEDNSSEED));
    strUsage += HelpMessageOpt("-listen", _("Accept connections from outside (default: 1 if no -proxy or -connect/-noconnect)"));
    strUsage += HelpMessageOpt("-listenonion", strprintf(_("Automatically create a legacy Tor v2 hidden service (default: %d). Note: Tor v2 onion services were disabled by the Tor network in 2021, so this is non-functional; kept only for legacy compatibility."), DEFAULT_LISTEN_ONION));
    strUsage += HelpMessageOpt("-maxconnections=<n>", strprintf(_("Maintain at most <n> connections to peers (default: %u)"), DEFAULT_MAX_PEER_CONNECTIONS));
    strUsage += HelpMessageOpt("-maxreceivebuffer=<n>", strprintf(_("Maximum per-connection receive buffer, <n>*1000 bytes (default: %u)"), DEFAULT_MAXRECEIVEBUFFER));
    strUsage += HelpMessageOpt("-maxsendbuffer=<n>", strprintf(_("Maximum per-connection send buffer, <n>*1000 bytes (default: %u)"), DEFAULT_MAXSENDBUFFER));
    strUsage += HelpMessageOpt("-mempoolevictionmemoryminutes=<n>", strprintf(_("The number of minutes before allowing rejected transactions to re-enter the mempool. (default: %u)"), DEFAULT_MEMPOOL_EVICTION_MEMORY_MINUTES));
    strUsage += HelpMessageOpt("-mempooltxcostlimit=<n>",strprintf(_("An upper bound on the maximum size in bytes of all transactions in the mempool. (default: %s)"), DEFAULT_MEMPOOL_TOTAL_COST_LIMIT));
    strUsage += HelpMessageOpt("-onion=<ip:port>", strprintf(_("Use separate SOCKS5 proxy to reach peers via Tor hidden services (default: %s)"), "-proxy"));
    strUsage += HelpMessageOpt("-onlynet=<net>", _("Only connect to nodes in network <net> (ipv4, ipv6 or onion)"));
    strUsage += HelpMessageOpt("-permitbaremultisig", strprintf(_("Relay non-P2SH multisig (default: %u)"), DEFAULT_PERMIT_BAREMULTISIG));
    strUsage += HelpMessageOpt("-peerbloomfilters", strprintf(_("Support filtering of blocks and transaction with bloom filters (default: %u)"), DEFAULT_PEERBLOOMFILTERS));
    if (showDebug)
        strUsage += HelpMessageOpt("-enforcenodebloom", strprintf("Enforce minimum protocol version to limit use of bloom filters (default: %u)", DEFAULT_ENFORCENODEBLOOM));
    strUsage += HelpMessageOpt("-port=<port>", strprintf(_("Listen for connections on <port> (default: %u or testnet: %u)"),
        Params(CBaseChainParams::MAIN).GetDefaultPort(), Params(CBaseChainParams::TESTNET).GetDefaultPort()));
    strUsage += HelpMessageOpt("-proxy=<ip:port>", _("Connect through SOCKS5 proxy"));
    strUsage += HelpMessageOpt("-proxyrandomize", strprintf(_("Randomize credentials for every proxy connection. This enables Tor stream isolation (default: %u)"), DEFAULT_PROXYRANDOMIZE));
    strUsage += HelpMessageOpt("-seednode=<ip>", _("Connect to a node to retrieve peer addresses, and disconnect"));
    strUsage += HelpMessageOpt("-timeout=<n>", strprintf(_("Specify connection timeout in milliseconds (minimum: 1, default: %d)"), DEFAULT_CONNECT_TIMEOUT));
    strUsage += HelpMessageOpt("-torcontrol=<ip>:<port>", strprintf(_("Tor control port to use if onion listening enabled (default: %s)"), DEFAULT_TOR_CONTROL));
    strUsage += HelpMessageOpt("-torpassword=<pass>", _("Tor control port password (default: empty)"));
    strUsage += HelpMessageOpt("-whitebind=<addr>", _("Bind to given address and whitelist peers connecting to it. Use [host]:port notation for IPv6"));
    strUsage += HelpMessageOpt("-whitelist=<netmask>", _("Whitelist peers connecting from the given netmask or IP address. Can be specified multiple times.") +
        " " + _("Whitelisted peers cannot be DoS banned and their transactions are always relayed, even if they are already in the mempool, useful e.g. for a gateway"));
    strUsage += HelpMessageOpt("-whitelistrelay", strprintf(_("Accept relayed transactions received from whitelisted inbound peers even when not relaying transactions (default: %d)"), DEFAULT_WHITELISTRELAY));
    strUsage += HelpMessageOpt("-whitelistforcerelay", strprintf(_("Force relay of transactions from whitelisted inbound peers even they violate local relay policy (default: %d)"), DEFAULT_WHITELISTFORCERELAY));
    strUsage += HelpMessageOpt("-maxuploadtarget=<n>", strprintf(_("Tries to keep outbound traffic under the given target (in MiB per 24h), 0 = no limit (default: %d)"), DEFAULT_MAX_UPLOAD_TARGET));

#ifdef ENABLE_WALLET
    strUsage += CWallet::GetWalletHelpString(showDebug);
    // Options of features this build may not have yet: shown from the build that has them.
    if (IsPQFeatureBuilt(PQFeature::SHARED))
        strUsage += HelpMessageOpt("-pqsharesigs", strprintf(_("Sign coins of one post-quantum address in a transaction with one shared signature (default: %u)"), DEFAULT_PQ_SHARE_SIGS));
    if (IsPQFeatureBuilt(PQFeature::BONSAI))
        strUsage += HelpMessageOpt("-pqbonsaicustody", strprintf(_("Make new Bonsai keys in custody mode (at most 2^28 signatures instead of 2^21); for pools (default: %u)"), DEFAULT_PQ_BONSAI_CUSTODY));
#endif

#if ENABLE_ZMQ
    strUsage += HelpMessageGroup(_("ZeroMQ notification options:"));
    strUsage += HelpMessageOpt("-zmqpubhashblock=<address>", _("Enable publish hash block in <address>"));
    strUsage += HelpMessageOpt("-zmqpubhashtx=<address>", _("Enable publish hash transaction in <address>"));
    strUsage += HelpMessageOpt("-zmqpubrawblock=<address>", _("Enable publish raw block in <address>"));
    strUsage += HelpMessageOpt("-zmqpubrawtx=<address>", _("Enable publish raw transaction in <address>"));
#endif

    strUsage += HelpMessageGroup(_("Monitoring options:"));
    strUsage += HelpMessageOpt("-metricsallowip=<ip>", _("Allow metrics connections from specified source. "
            "Valid for <ip> are a single IP (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0) or a network/CIDR (e.g. 1.2.3.4/24). "
            "This option can be specified multiple times. (default: only localhost)"));
    strUsage += HelpMessageOpt("-metricsbind=<addr>", _("Bind to given address to listen for metrics connections. (default: bind to all interfaces)"));
    strUsage += HelpMessageOpt("-prometheusport=<port>", _("Expose node metrics in the Prometheus exposition format. "
            "An HTTP listener will be started on <port>, which responds to GET requests on any request path. "
            "Use -metricsallowip and -metricsbind to control access."));
    strUsage += HelpMessageOpt("-debugmetrics", _("Include debug metrics in exposed node metrics."));

    strUsage += HelpMessageGroup(_("Debugging/Testing options:"));
    strUsage += HelpMessageOpt("-uacomment=<cmt>", _("Append comment to the user agent string"));
    if (showDebug)
    {
        strUsage += HelpMessageOpt("-checkblockindex", strprintf("Do a full consistency check for mapBlockIndex, setBlockIndexCandidates, chainActive and mapBlocksUnlinked occasionally. (default: %u)", Params(CBaseChainParams::MAIN).DefaultConsistencyChecks()));
        strUsage += HelpMessageOpt("-checkmempool=<n>", strprintf("Run checks every <n> transactions (default: %u)", Params(CBaseChainParams::MAIN).DefaultConsistencyChecks()));
        strUsage += HelpMessageOpt("-checkpoints", strprintf("Disable expensive verification for known chain history (default: %u)", DEFAULT_CHECKPOINTS_ENABLED));
        strUsage += HelpMessageOpt("-disablesafemode", strprintf("Disable safemode, override a real safe mode event (default: %u)", DEFAULT_DISABLE_SAFEMODE));
        strUsage += HelpMessageOpt("-testsafemode", strprintf("Force safe mode (default: %u)", DEFAULT_TESTSAFEMODE));
        strUsage += HelpMessageOpt("-dropmessagestest=<n>", "Randomly drop 1 of every <n> network messages");
        strUsage += HelpMessageOpt("-fuzzmessagestest=<n>", "Randomly fuzz 1 of every <n> network messages");
        strUsage += HelpMessageOpt("-stopafterblockimport", strprintf("Stop running after importing blocks from disk (default: %u)", DEFAULT_STOPAFTERBLOCKIMPORT));
        strUsage += HelpMessageOpt("-limitancestorcount=<n>", strprintf("Do not accept transactions if number of in-mempool ancestors is <n> or more (default: %u)", DEFAULT_ANCESTOR_LIMIT));
        strUsage += HelpMessageOpt("-limitancestorsize=<n>", strprintf("Do not accept transactions whose size with all in-mempool ancestors exceeds <n> kilobytes (default: %u)", DEFAULT_ANCESTOR_SIZE_LIMIT));
        strUsage += HelpMessageOpt("-limitdescendantcount=<n>", strprintf("Do not accept transactions if any ancestor would have <n> or more in-mempool descendants (default: %u)", DEFAULT_DESCENDANT_LIMIT));
        strUsage += HelpMessageOpt("-limitdescendantsize=<n>", strprintf("Do not accept transactions if any ancestor would have more than <n> kilobytes of in-mempool descendants (default: %u).", DEFAULT_DESCENDANT_SIZE_LIMIT));
        strUsage += HelpMessageOpt("-nuparams=hexBranchId:activationHeight", "Use given activation height for specified network upgrade (regtest-only)");
        strUsage += HelpMessageOpt("-yugenverifier=<path>", "Yugen: the yugen-leafverify helper (contrib/yugen-leafverify); required when Yugen has a height");
        strUsage += HelpMessageOpt("-yugenbuilder=<path>", "Yugen: the yugen-sendbuild helper (contrib/yugen-sendbuild) z_sendmany runs to pay a Yugen address");
        strUsage += HelpMessageOpt("-yugenprover=<path>", "Yugen: the wallet prover binary (yewd-yugen, run as `prove a|b`) the builder uses");
        strUsage += HelpMessageOpt("-yugenbundler=<url>[,<url>...]", "Yugen: bundlers z_sendmany hands a deposit to first (doc/yugen-bundler-first.md), tried in order; https://, or http:// to a loopback address; unset: the deposit is broadcast as a leaf");
        strUsage += HelpMessageOpt("-yugencheckrate=<n>", "Yugen: yugen_checktransfer \"all\" calls served per minute (a token bucket; an empty one answers busy, -25; default: 60)");
        strUsage += HelpMessageOpt("-yugencheckcheaprate=<n>", "Yugen: yugen_checktransfer \"cheap\" calls served per minute (a token bucket; an empty one answers busy, -25; default: 6000)");
        strUsage += HelpMessageOpt("-yugencheckdir=<dir>", "Yugen: directory from which yugen_checktransfer takes a transaction by file name (\"txfile\", a caller on the same host; default: none, hex only)");
        strUsage += HelpMessageOpt("-yugencheckworkers=<n>", "Yugen: persistent verifier processes (yugen-leafverify serve) for yugen_checktransfer \"proofs\" calls, run at once; 0 disables those calls (default: 2; each holds ~0.8 GB)");
        strUsage += HelpMessageOpt("-yugenbundlerwait=<n>", "Yugen: blocks to wait for a bundler-accepted deposit to be mined before it is broadcast as a leaf (default: 8)");
        strUsage += HelpMessageOpt("-yugenhosts=<url,url>", "Yugen: the two mailbox hosts (yugen-hostd) z_sendmany asks to resolve a short Yugen address (spec §12.3, §17.8), each https://host[:port], or plain HTTP (http://host[:port] or host:port) only to a loopback host (localhost, 127.0.0.0/8, ::1); the short address commits to one spelling per host (https://host, :port only when not 443; plain HTTP as host:port; lowercase)");
        strUsage += HelpMessageOpt("-yugenwallet=<path>", "Yugen: the wallet engine (yewd-yugen) of the wallet's Yugen account (default: -yugenprover)");
        strUsage += HelpMessageOpt("-yugenscanchunk=<n>", strprintf("Yugen: blocks one step of the account's background scan reads; an interruption loses at most one step (1 to 100000, smaller by itself when a step takes long, default: %d)", yugenwallet::DEFAULT_SCAN_CHUNK));
        strUsage += HelpMessageOpt("-yugensyncdelay=<n>", "Yugen: the largest random delay in seconds after a 16-block boundary before the account's scheduled host sync (default: 60)");
        strUsage += HelpMessageOpt("-yugenprovetimeout=<n>", "Yugen: seconds before a z_sendmany build and prove is abandoned (default: 1800)");
        strUsage += HelpMessageOpt("-yugenverifytimeout=<n>", "Yugen: seconds before a verifier helper run is a node failure (default: 600)");
        strUsage += HelpMessageOpt("-yugenmempoolverifytimeout=<n>", strprintf("Yugen: the same for a mempool candidate (default: %d)", yugen::DEFAULT_MEMPOOL_VERIFY_TIMEOUT));
        strUsage += HelpMessageOpt("-yugenpeerverifyrate=<n>", strprintf("Yugen: Yugen transactions from peers, whitelisted ones included, judged per minute at most; others wait for the next request (default: %d, 0: no limit)", yugen::DEFAULT_PEER_VERIFY_RATE));
        strUsage += HelpMessageOpt("-yugenleafwait=<n>", strprintf("Yugen: seconds a leaf transfer waits in the pool before a block template takes it, so that a bundler's bundle carrying it is mined instead; deposits never wait (mining policy; default: %d, 0: no wait)", yugen::DEFAULT_LEAF_WAIT));
        strUsage += HelpMessageOpt("-yugenleafpoolbytes=<n>", strprintf("Yugen: bytes of leaf transactions (transfers and deposits, about 1.41 MB each; bundles are not counted) the mempool holds at most; a leaf over it is refused for capacity, not as invalid, and is taken if it arrives again (another peer, the sender's resend) once there is room (mempool policy; default: %d, 0: no cap)", yugen::DEFAULT_LEAF_POOL_BYTES));
        strUsage += HelpMessageOpt("-yugenb2verify=<path>", "Yugen: System B's root verifier binary (yugen-proof-b2 b2verify), for bundles");
        strUsage += HelpMessageOpt("-yugenbundleworkers=<n>", strprintf("Yugen: persistent bundle verifiers (yugen-leafverify serve --bplan), each holding System B's root verifier with -yugenbplan loaded once (~9.6 GB each), instead of a helper and a b2verify run per bundle check; 0 runs them per check (default: %d)", yugen::DEFAULT_BUNDLE_WORKERS));
        strUsage += HelpMessageOpt("-yugenbplan=<dir>", "Yugen: System B's verifying plan directory (recbench vplan), for bundles");
        strUsage += HelpMessageOpt("-yugentestvaluecap=<zat>[,<height>:<zat>...]", "Yugen, regtest only, TEST ONLY: the pool cap schedule of the deposit rules (S3, the leaf deposit): the cap from activation, then (height, cap) raises, in zatoshi");
        strUsage += HelpMessageOpt("-yugenteststubproofs", "Yugen, regtest only, TEST ONLY: bundle proofs are stubs that bind the statement and nothing else");
        strUsage += HelpMessageOpt("-yugentestfault=<coins|balance|template>:<n>", "Yugen, regtest only, TEST ONLY: the next n block connects find the pool state unavailable (where a bundle's coins are decided, or where the chain supply check reads the pool balance); template: the next n validity tests of a block template with a Yugen transaction fail");
        strUsage += HelpMessageOpt("-acceptnonstdtxn", "Accept non-standard transactions into the mempool (regtest-only) (default: 1; 0 enforces the standardness policy)");
        strUsage += HelpMessageOpt("-pqfalcon", "Admit OP_CHECKPQSIG scheme 0x02 (FN-DSA-512) from the PQREADY upgrade, as -pqfalconheight=0 (regtest-only) (default: 0)");
        strUsage += HelpMessageOpt("-pqfalconheight=<h>", "Admit OP_CHECKPQSIG scheme 0x02 (FN-DSA-512) from height <h> once the PQREADY upgrade is active (regtest-only)");
        strUsage += HelpMessageOpt("-pqcoinbaseheight=<h>", "Step 1 of the post-quantum coinbase rule: from height <h> a coinbase output paying a post-quantum address is spent without being shielded first (regtest-only) (default: the PQREADY upgrade's height)");
        strUsage += HelpMessageOpt("-pqcoinbaseonlyheight=<h>", "Step 2 of the post-quantum coinbase rule: from height <h> a coinbase pays post-quantum addresses only, and no coinbase must be shielded before it is spent; above -pqcoinbaseheight (regtest-only) (default: never)");
        strUsage += HelpMessageOpt("-saplingnodepositheight=<h>", "Sapling no-deposit: from height <h> no transaction adds value to the Sapling pool; at or above -pqcoinbaseonlyheight and the Yugen height (regtest-only) (default: never)");
        strUsage += HelpMessageOpt("-pqbonsaiheight=<h>", "Admit OP_CHECKPQSIG scheme 0x03 (Bonsai) from height <h>, at or above the PQREADY upgrade's height (regtest-only) (default: never)");
        strUsage += HelpMessageOpt("-pqfeaturesuseheight=<h>", "First-use height of shared post-quantum signatures, Falcon multisig and Bonsai (policy, doc/pqready.md); 0 or at or above the PQREADY upgrade's height (regtest-only) (default: 0, none)");
        strUsage += HelpMessageOpt("-pqfeaturesprotocolversion=<v>", "The protocol version this node advertises, if above its own, and asks of its peers from tip -pqfeaturesuseheight minus 1 (regtest-only) (default: 0, none)");
        strUsage += HelpMessageOpt("-nurejectoldversions", strprintf("Reject peers that don't know about the current epoch (regtest-only) (default: %u)", DEFAULT_NU_REJECT_OLD_VERSIONS));
        strUsage += HelpMessageOpt("-regtestallowlegacychainsupplydata", "Skip the chain supply consistency check on blocks where chain supply tracking fields are missing, instead of aborting the node (regtest-only). Needed only for tests that load a regtest cache generated by a zcashd version before v5.4.0");
        strUsage += HelpMessageOpt("-regtestchainsupplycheckpoint", "Enable a hardcoded chain supply checkpoint at the regtest cache tip height, to test the checkpoint fallback for legacy block index data (regtest-only)");
        strUsage += HelpMessageOpt("-regtestenablezip209", "Enable ZIP 209 turnstile enforcement on regtest without zeroing shielded pool balances (regtest-only)");
    }
    std::string debugCategories = "addrman, antispam, bench, coindb, db, deletetx, http, libevent, lock, mempool, mempoolrej, net, partitioncheck, pow, proxy, prune, "
                             "rand, receiveunsafe, reindex, rpc, selectcoins, tor, valuepool, vault, yellowback, zmq, zrpc, zrpcunsafe (implies zrpc)"; // Don't translate these
    strUsage += HelpMessageOpt("-debug=<category>", strprintf(_("Output debugging information (default: %u, supplying <category> is optional)"), 0) + ". " +
        _("If <category> is not supplied or if <category> = 1, output all debugging information.") + " " + _("<category> can be:") + " " + debugCategories + ". " +
        _("For multiple specific categories use -debug=<category> multiple times."));
    strUsage += HelpMessageOpt("-experimentalfeatures", _("Enable use of experimental features"));
    strUsage += HelpMessageOpt("-atomicswaps", _("Enable atomic-swap (HTLC) RPCs: initiateswap, participateswap, claimswap, refundswap, auditswap, monitorswap, listatomicswaps, getswapsecret, deleteswap, initiateswapfromhash. Requires -experimentalfeatures. Swap records are persisted in wallet.dat."));
    strUsage += HelpMessageOpt("-compactblocks", _("Enable the getcompactblock and getcompactblockrange RPCs, which emit lightwalletd-ready compact blocks (CompactBlock protobuf, hex-encoded). Advertised as \"compactblocks\" in getexperimentalfeatures. Requires -experimentalfeatures."));
    if (showDebug)
        strUsage += HelpMessageOpt("-nodebug", "Turn off debugging messages, same as -debug=0");
    strUsage += HelpMessageOpt("-help-debug", _("Show all debugging options (usage: --help -help-debug)"));
    strUsage += HelpMessageOpt("-logips", strprintf(_("Include IP addresses in debug output (default: %u)"), DEFAULT_LOGIPS));
    strUsage += HelpMessageOpt("-logtimestamps", strprintf(_("Prepend debug output with timestamp (default: %u)"), DEFAULT_LOGTIMESTAMPS));
    if (showDebug)
    {
        strUsage += HelpMessageOpt("-clockoffset=<n>", "Applies offset of <n> seconds to the actual time. Incompatible with -mocktime (default: 0)");
        strUsage += HelpMessageOpt("-mocktime=<n>", "Replace actual time with <n> seconds since epoch. Incompatible with -clockoffset (default: 0)");
        strUsage += HelpMessageOpt("-maxsigcachesize=<n>", strprintf("Limit total size of signature and bundle caches to <n> MiB (default: %u)", DEFAULT_MAX_SIG_CACHE_SIZE));
        strUsage += HelpMessageOpt("-maxtipage=<n>", strprintf("Maximum tip age in seconds to consider node in initial block download (default: %u)", DEFAULT_MAX_TIP_AGE));
        strUsage += HelpMessageOpt("-stopatheight=<n>", strprintf("Stop running after the active chain reaches the given height; connect no block above it (default: %u, never)", DEFAULT_STOPATHEIGHT));
    }
    strUsage += HelpMessageOpt("-minrelaytxfee=<amt>", strprintf(_("Transactions must have at least this fee rate (in %s per 1000 bytes) for relaying, mining and transaction creation (default: %s). This is not the only fee constraint."),
        CURRENCY_UNIT, FormatMoney(DEFAULT_MIN_RELAY_TX_FEE)));
    strUsage += HelpMessageOpt("-pqfeerate=<amt>", strprintf(_("Fallback fee rate (in %s/kB) the wallet charges a transaction with a post-quantum input while no attested YEC price exists: max(the flat fee, this rate x size) (default: -minrelaytxfee, %s)"),
        CURRENCY_UNIT, FormatMoney(DEFAULT_MIN_RELAY_TX_FEE)));
    strUsage += HelpMessageOpt("-pqfeeusdperkb=<usd>", strprintf(_("Dollars per kB the wallet charges a transaction with a post-quantum input at the attested YEC price (floor %d zat/kB; 0 = the -pqfeerate behaviour) (default: %s)"),
        (int)DEFAULT_ATTESTED_FEE_FLOOR_PER_KB, "0.02"));
    strUsage += HelpMessageOpt("-yellowbackfeeusdperkb=<usd>", strprintf(_("Dollars per kB the wallet charges a vault or Yellowback transaction at the attested YEC price (floor %d zat/kB; 0 = the -pqfeerate behaviour) (default: %s)"),
        (int)DEFAULT_ATTESTED_FEE_FLOOR_PER_KB, "0.05"));
    strUsage += HelpMessageOpt("-yellowbackmaxtxfeeusd=<usd>", strprintf(_("The cap of a vault or Yellowback transaction's size-priced fee is max(-maxtxfee, this many dollars at the attested YEC price), at most -yellowbackmaxtxfee (default: %s)"), "2"));
    strUsage += HelpMessageOpt("-yellowbackmaxtxfee=<amt>", strprintf(_("Absolute ceiling (in %s) of a vault or Yellowback transaction's size-priced fee, whatever the attested price (default: %s)"),
        CURRENCY_UNIT, FormatMoney(DEFAULT_YED_MAX_TX_FEE)));
    strUsage += HelpMessageOpt("-maxtxfee=<amt>", strprintf(_("Maximum total fees (in %s) to use in a single wallet transaction or raw transaction; setting this too low may abort large transactions (default: %s)"),
        CURRENCY_UNIT, FormatMoney(DEFAULT_TRANSACTION_MAXFEE)));
    strUsage += HelpMessageOpt("-printtoconsole", _("Send trace/debug info to console instead of the debug log"));
    if (showDebug)
    {
        strUsage += HelpMessageOpt("-printpriority", strprintf("Log the modified fee, conventional fee, size, number of logical actions, and number of unpaid actions for each transaction when mining blocks (default: %u)", DEFAULT_PRINTPRIORITY));
    }
    // strUsage += HelpMessageOpt("-shrinkdebugfile", _("Shrink the debug log on client startup (default: 1 when no -debug)"));

    AppendParamsHelpMessages(strUsage, showDebug);

    strUsage += HelpMessageGroup(_("Node relay options:"));
    strUsage += HelpMessageOpt("-datacarrier", strprintf(_("Relay and mine data carrier transactions (default: %u)"), DEFAULT_ACCEPT_DATACARRIER));
    strUsage += HelpMessageOpt("-datacarriersize=<n>", strprintf(_("Maximum size of data in data carrier transactions we relay and mine (default: %u)"), MAX_OP_RETURN_RELAY));
    strUsage += HelpMessageOpt("-txunpaidactionlimit=<n>", strprintf(_("Transactions with more than this number of unpaid actions will not be accepted to the mempool or relayed (default: %u)"), DEFAULT_TX_UNPAID_ACTION_LIMIT));
    strUsage += HelpMessageOpt("-feepolicy=<peroutput|zip317>", _("Wallet fee policy for transactions sent with no explicit fee: 'peroutput' = Ycash per-Sapling-output floor (default, matches ycash v4.5.0 nodes); 'zip317' = ZIP 317 conventional fee. Node-local wallet funding only; does not change relay or mempool-accept policy."));

    strUsage += HelpMessageGroup(_("Block creation options:"));
    strUsage += HelpMessageOpt("-blockmaxsize=<n>", strprintf(_("Set maximum block size in bytes (default: %d)"), DEFAULT_BLOCK_MAX_SIZE));
    strUsage += HelpMessageOpt("-blockunpaidactionlimit=<n>", strprintf(_("Set the limit on unpaid actions that will be accepted in a block for transactions paying less than the ZIP 317 fee (default: %d)"), DEFAULT_BLOCK_UNPAID_ACTION_LIMIT));
    if (GetBoolArg("-help-debug", false))
        strUsage += HelpMessageOpt("-blockversion=<n>", strprintf("Override block version to test forking scenarios (default: %d)", (int)CBlock::CURRENT_VERSION));

#ifdef ENABLE_MINING
    strUsage += HelpMessageGroup(_("Mining options:"));
    strUsage += HelpMessageOpt("-gen", strprintf(_("Generate coins (default: %u)"), DEFAULT_GENERATE));
    strUsage += HelpMessageOpt("-genproclimit=<n>", strprintf(_("Set the number of threads for coin generation if enabled (-1 = all cores, default: %d)"), DEFAULT_GENERATE_THREADS));
    strUsage += HelpMessageOpt("-equihashsolver=<name>", _("Specify the Equihash solver to be used if enabled (default: \"default\")"));
    strUsage += HelpMessageOpt("-mineraddress=<addr>", _("Send mined coins to a specific single address"));
    strUsage += HelpMessageOpt("-ydf=<n>", strprintf(_("After the Ycash Development Fund mandate ends, include an output of n%% of the block subsidy in mined blocks as a donation to the fund (0 pays nothing; a miner who donates sets -ydf=5). Before the mandate ends the 5%% output is required whatever -ydf says. Values outside 0..100 are reset to the default. (default: %u)"), DEFAULT_YDF_FEE_PERCENTAGE));
    strUsage += HelpMessageOpt("-minetolocalwallet", strprintf(
            _("Require that mined blocks use a coinbase address in the local wallet (default: %u)"),
 #ifdef ENABLE_WALLET
            1
 #else
            0
 #endif
            ));
#endif

    strUsage += HelpMessageGroup(_("RPC server options:"));
    strUsage += HelpMessageOpt("-server", _("Accept command line and JSON-RPC commands"));
    strUsage += HelpMessageOpt("-rest", strprintf(_("Accept public REST requests (default: %u)"), DEFAULT_REST_ENABLE));
    strUsage += HelpMessageOpt("-rpcbind=<addr>", _("Bind to given address to listen for JSON-RPC connections. Use [host]:port notation for IPv6. This option can be specified multiple times (default: bind to all interfaces)"));
    strUsage += HelpMessageOpt("-rpccookiefile=<loc>", _("Location of the auth cookie. Relative paths will be prefixed by a net-specific datadir location. (default: data dir)"));
    strUsage += HelpMessageOpt("-rpcuser=<user>", _("Username for JSON-RPC connections"));
    strUsage += HelpMessageOpt("-rpcpassword=<pw>", _("Password for JSON-RPC connections"));
    strUsage += HelpMessageOpt("-rpcauth=<userpw>", _("Username and hashed password for JSON-RPC connections. The field <userpw> comes in the format: <USERNAME>:<SALT>$<HASH>. A canonical python script is included in share/rpcuser. This option can be specified multiple times"));
    strUsage += HelpMessageOpt("-rpcport=<port>", strprintf(_("Listen for JSON-RPC connections on <port> (default: %u or testnet: %u)"), 8232, 18232));
    strUsage += HelpMessageOpt("-rpcallowip=<ip>", _("Allow JSON-RPC connections from specified source. Valid for <ip> are a single IP (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0) or a network/CIDR (e.g. 1.2.3.4/24). This option can be specified multiple times"));
    strUsage += HelpMessageOpt("-rpcthreads=<n>", strprintf(_("Set the number of threads to service RPC calls (default: %d)"), DEFAULT_HTTP_THREADS));
    if (showDebug) {
        strUsage += HelpMessageOpt("-rpcworkqueue=<n>", strprintf("Set the depth of the work queue to service RPC calls (default: %d)", DEFAULT_HTTP_WORKQUEUE));
        strUsage += HelpMessageOpt("-rpcservertimeout=<n>", strprintf("Timeout during HTTP requests (default: %d)", DEFAULT_HTTP_SERVER_TIMEOUT));
    }

    // Disabled until we can lock notes and also tune performance of the prover which by default uses multiple threads
    //strUsage += HelpMessageOpt("-rpcasyncthreads=<n>", strprintf(_("Set the number of threads to service Async RPC calls (default: %d)"), 1));

    if (mode == HMM_BITCOIND) {
        strUsage += HelpMessageGroup(_("Metrics Options (only if -daemon and -printtoconsole are not set):"));
        strUsage += HelpMessageOpt("-showmetrics", _("Show metrics on stdout (default: 1 if running in a console, 0 otherwise)"));
        strUsage += HelpMessageOpt("-metricsui", _("Set to 1 for a persistent metrics screen, 0 for sequential metrics output (default: 1 if running in a console, 0 otherwise)"));
        strUsage += HelpMessageOpt("-metricsrefreshtime", strprintf(_("Number of seconds between metrics refreshes (default: %u if running in a console, %u otherwise)"), 1, 600));
    }

    strUsage += HelpMessageGroup(_("Compatibility options:"));
    strUsage += HelpMessageOpt(
            "-preferredtxversion",
            strprintf(_("Preferentially create transactions having the specified version when possible (default: %d)"), DEFAULT_PREFERRED_TX_VERSION));

    return strUsage;
}

static void BlockNotifyCallback(bool initialSync, const CBlockIndex *pBlockIndex)
{
    if (initialSync || !pBlockIndex)
        return;

    std::string strCmd = GetArg("-blocknotify", "");

    boost::replace_all(strCmd, "%s", pBlockIndex->GetBlockHash().GetHex());
    boost::thread t(runCommand, strCmd); // thread runs free
}

static void TxExpiryNotifyCallback(const uint256& txid)
{
    std::string strCmd = GetArg("-txexpirynotify", "");

    boost::replace_all(strCmd, "%s", txid.GetHex());
    boost::thread t(runCommand, strCmd); // thread runs free
}

static bool fHaveGenesis = false;
static Mutex g_genesis_wait_mutex;
static std::condition_variable g_genesis_wait_cv;

static void BlockNotifyGenesisWait(bool, const CBlockIndex *pBlockIndex)
{
    if (pBlockIndex != NULL) {
        {
            LOCK(g_genesis_wait_mutex);
            fHaveGenesis = true;
        }
        g_genesis_wait_cv.notify_all();
    }
}

struct CImportingNow
{
    CImportingNow() {
        assert(fImporting == false);
        fImporting = true;
    }

    ~CImportingNow() {
        assert(fImporting == true);
        fImporting = false;
    }
};


// If we're using -prune with -reindex, then delete block files that will be ignored by the
// reindex.  Since reindexing works by starting at block file 0 and looping until a blockfile
// is missing, do the same here to delete any later block files after a gap.  Also delete all
// rev files since they'll be rewritten by the reindex anyway.  This ensures that vinfoBlockFile
// is in sync with what's actually on disk by the time we start downloading, so that pruning
// works correctly.
void CleanupBlockRevFiles()
{
    using namespace fs;
    std::map<std::string, path> mapBlockFiles;

    // Glob all blk?????.dat and rev?????.dat files from the blocks directory.
    // Remove the rev files immediately and insert the blk file paths into an
    // ordered map keyed by block file index.
    LogPrintf("Removing unusable blk?????.dat and rev?????.dat files for -reindex with -prune\n");
    path blocksdir = GetDataDir() / "blocks";
    for (directory_iterator it(blocksdir); it != directory_iterator(); it++) {
        if (is_regular_file(*it) &&
            it->path().filename().string().length() == 12 &&
            it->path().filename().string().substr(8,4) == ".dat")
        {
            if (it->path().filename().string().substr(0,3) == "blk")
                mapBlockFiles[it->path().filename().string().substr(3,5)] = it->path();
            else if (it->path().filename().string().substr(0,3) == "rev")
                remove(it->path());
        }
    }

    // Remove all block files that aren't part of a contiguous set starting at
    // zero by walking the ordered map (keys are block file indices) by
    // keeping a separate counter.  Once we hit a gap (or if 0 doesn't exist)
    // start removing block files.
    int nContigCounter = 0;
    for (const std::pair<std::string, path>& item : mapBlockFiles) {
        if (atoi(item.first) == nContigCounter) {
            nContigCounter++;
            continue;
        }
        remove(item.second);
    }
}

void ThreadStartWalletNotifier()
{
    CBlockIndex *pindexLastTip{nullptr};

    // If the wallet is compiled in and enabled, we want to start notifying
    // from the block which corresponds with the wallet's view of the chain
    // tip. In particular, we want to handle the case where the node shuts
    // down uncleanly, and on restart the chain's tip is potentially up to
    // an hour of chain sync older than the wallet's tip. We assume here
    // that there is only a single wallet connected to the validation
    // interface, which is currently true.
#ifdef ENABLE_WALLET
    if (pwalletMain)
    {
        std::optional<uint256> walletBestBlockHash;
        if (!fReindex) {
            LOCK(pwalletMain->cs_wallet);
            walletBestBlockHash = pwalletMain->GetPersistedBestBlock();
        }

        if (walletBestBlockHash.has_value()) {
            int64_t slept{0};
            auto timedOut = [&]() -> bool {
                MilliSleep(500);
                // once we're out of reindexing, we can start incrementing the slept counter
                if (!IsInitialBlockDownload(Params().GetConsensus())) {
                    slept += 500;
                }

                if (slept > WALLET_INITIAL_SYNC_TIMEOUT) {
                    auto errmsg = strprintf(
                            "The wallet's best block hash %s was not detected in restored chain state. "
                            "Giving up; please restart with `-rescan`.",
                            walletBestBlockHash.value().GetHex());

                    LogError("main", "*** %s: %s", __func__, errmsg);
                    uiInterface.ThreadSafeMessageBox(
                        strprintf(_("Error: A fatal wallet synchronization error occurred, see %s for details"), GetDebugLogPath()),
                        "", CClientUIInterface::MSG_ERROR);
                    StartShutdown();
                    return true;
                }

                return false;
            };

            // Wait until we've found the block that the wallet identifies as its
            // best block.
            while (true) {
                boost::this_thread::interruption_point();

                {
                    LOCK(cs_main);
                    BlockMap::iterator mi = mapBlockIndex.find(walletBestBlockHash.value());
                    if (mi != mapBlockIndex.end()) {
                        pindexLastTip = (*mi).second;
                        assert(pindexLastTip != nullptr);
                        break;
                    }
                }

                if (timedOut()) {
                    return;
                }
            }

            // We cannot progress with wallet notification until the chain tip is no
            // more than 100 blocks behind pindexLastTip. This can occur if the node
            // shuts down abruptly without being able to write out chainActive; the
            // node writes chain data out roughly hourly, while the wallet writes it
            // every 10 minutes. We need to wait for ThreadImport to catch up, or any
            // missing blocks to be fetched from peers.
            bool fLoggedWait = false;
            while (true) {
                boost::this_thread::interruption_point();

                {
                    LOCK(cs_main);
                    const CBlockIndex *pindexFork = chainActive.FindFork(pindexLastTip);
                    // The active chain is empty while -reindex-chainstate reconnects it from genesis (the
                    // chainstate was wiped, the block index kept): wait for it like any other missing block.
                    // IsInitialBlockDownload holds meanwhile, so timedOut() does not count that time.
                    if (pindexFork != nullptr &&
                        (pindexLastTip->nHeight < pindexFork->nHeight || pindexLastTip->nHeight - pindexFork->nHeight < 100) &&
                        !pindexLastTip->GetBlockPos().IsNull())
                    {
                        if (fLoggedWait) {
                            LogPrintf("Wallet notifier: the active chain is within 100 blocks of the wallet's last block; "
                                      "notifying the wallet from height %d\n", pindexLastTip->nHeight);
                        }
                        break;
                    }
                    if (!fLoggedWait) {
                        fLoggedWait = true;
                        LogPrintf("Wallet notifier: waiting for the active chain (height %d) to reach the wallet's last "
                                  "block %s (height %d); until then the wallet's balances may read low\n",
                                  chainActive.Height(), pindexLastTip->GetBlockHash().GetHex(), pindexLastTip->nHeight);
                    }
                }

                if (timedOut()) {
                    return;
                }
            }
        }
    } else {
        LOCK(cs_main);
        pindexLastTip = chainActive.Tip();
    }
#else
    {
        LOCK(cs_main);
        pindexLastTip = chainActive.Tip();
    }
#endif

    // Become the thread that notifies listeners of transactions that have been
    // recently added to the mempool, or have been added to or removed from the
    // chain.
    ThreadNotifyWallets(pindexLastTip);
}

void ThreadImport(std::vector<fs::path> vImportFiles, const CChainParams& chainparams)
{
    RenameThread("ycash-loadblk");
    CImportingNow imp;

    // -reindex
    if (fReindex) {
        nSizeReindexed = 0;  // will be modified inside LoadExternalBlockFile
        // Find the summary size of all block files first
        int nFile = 0;
        size_t fullSize = 0;
        while (true) {
            CDiskBlockPos pos(nFile, 0);
            fs::path blkFile = GetBlockPosFilename(pos, "blk");
            if (!fs::exists(blkFile))
                break; // No block files left to reindex
            nFile++;
            fullSize += fs::file_size(blkFile);
        }
        nFullSizeToReindex = std::max<size_t>(1, fullSize);
        nFile = 0;
        while (true) {
            CDiskBlockPos pos(nFile, 0);
            if (!fs::exists(GetBlockPosFilename(pos, "blk")))
                break; // No block files left to reindex
            FILE *file = OpenBlockFile(pos, true);
            if (!file)
                break; // This error is logged in OpenBlockFile
            LogPrintf("Reindexing block file blk%05u.dat...\n", (unsigned int)nFile);
            LoadExternalBlockFile(chainparams, file, &pos);
            nFile++;
        }
        // Write the reindexed block index before the flag goes: a node stopped hard between the two
        // would otherwise restart with no reindex to resume and an empty block index.
        FlushStateToDisk();
        pblocktree->WriteReindexing(false);
        fReindex = false;
        nSizeReindexed = 0;
        nFullSizeToReindex = 1;
        LogPrintf("Reindexing finished\n");
        // To avoid ending up in a situation without genesis block, re-try initializing (no-op if reindexing worked):
        InitBlockIndex(chainparams);
    }

    // hardcoded $DATADIR/bootstrap.dat
    fs::path pathBootstrap = GetDataDir() / "bootstrap.dat";
    if (fs::exists(pathBootstrap)) {
        FILE *file = fsbridge::fopen(pathBootstrap, "rb");
        if (file) {
            fs::path pathBootstrapOld = GetDataDir() / "bootstrap.dat.old";
            LogPrintf("Importing bootstrap.dat...\n");
            LoadExternalBlockFile(chainparams, file);
            RenameOver(pathBootstrap, pathBootstrapOld);
        } else {
            LogPrintf("Warning: Could not open bootstrap file %s\n", pathBootstrap.string());
        }
    }

    // -loadblock=
    for (const fs::path& path : vImportFiles) {
        FILE *file = fsbridge::fopen(path, "rb");
        if (file) {
            LogPrintf("Importing blocks file %s...\n", path.string());
            LoadExternalBlockFile(chainparams, file);
        } else {
            LogPrintf("Warning: Could not open blocks file %s\n", path.string());
        }
    }

    // scan for better chains in the block chain database, that are not yet connected in the active best chain
    CValidationState state;
    if (!ActivateBestChain(state, chainparams)) {
        LogPrintf("Failed to connect best block");
        StartShutdown();
    }

    if (GetBoolArg("-stopafterblockimport", DEFAULT_STOPAFTERBLOCKIMPORT)) {
        LogPrintf("Stopping after block import\n");
        StartShutdown();
    }
}

/** Sanity checks
 *  Ensure that Bitcoin is running in a usable environment with all
 *  necessary library support.
 */
bool InitSanityCheck(void)
{
    if(!CKey::ECC_InitSanityCheck()) {
        InitError("Elliptic curve cryptography sanity check failure. Aborting.");
        return false;
    }

    if (!ChronoSanityCheck()) {
        return InitError("Clock epoch mismatch. Aborting.");
    }

    return true;
}


static void ZC_LoadParams(
    const CChainParams& chainparams
)
{
    struct timeval tv_start, tv_end;
    float elapsed;

    fs::path sprout_groth16 = ZC_GetParamsDir() / "sprout-groth16.params";
    static_assert(
        sizeof(fs::path::value_type) == sizeof(codeunit),
        "librustzcash not configured correctly");
    auto sprout_groth16_str = sprout_groth16.native();

    LogPrintf("Sprout parameters will be fetched from %s if needed\n", sprout_groth16.string().c_str());
    LogPrintf("Sapling parameters are bundled in this binary\n");
    LogPrintf("Orchard parameters are generated deterministically\n");

    gettimeofday(&tv_start, 0);

    init::zksnark_params(
        rust::String(
            reinterpret_cast<const codeunit*>(sprout_groth16_str.data()),
            sprout_groth16_str.size()),
        true
    );

    gettimeofday(&tv_end, 0);
    elapsed = float(tv_end.tv_sec-tv_start.tv_sec) + (tv_end.tv_usec-tv_start.tv_usec)/float(1000000);
    LogPrintf("Loaded proof system parameters in %fs seconds.\n", elapsed);
}

bool AppInitServers(boost::thread_group& threadGroup)
{
    RPCServer::OnStopped(&OnRPCStopped);
    RPCServer::OnPreCommand(&OnRPCPreCommand);
    if (!InitHTTPServer())
        return false;
    if (!StartRPC())
        return false;
    if (!StartHTTPRPC())
        return false;
    if (GetBoolArg("-rest", DEFAULT_REST_ENABLE) && !StartREST())
        return false;
    if (!StartHTTPServer())
        return false;
    return true;
}

// Parameter interaction based on rules
void InitParameterInteraction()
{
    // when specifying an explicit binding address, you want to listen on it
    // even when -connect or -proxy is specified
    if (mapArgs.count("-bind")) {
        if (SoftSetBoolArg("-listen", true))
            LogPrintf("%s: parameter interaction: -bind set -> setting -listen=1\n", __func__);
    }
    if (mapArgs.count("-whitebind")) {
        if (SoftSetBoolArg("-listen", true))
            LogPrintf("%s: parameter interaction: -whitebind set -> setting -listen=1\n", __func__);
    }

    if (mapArgs.count("-connect") && mapMultiArgs["-connect"].size() > 0) {
        // when only connecting to trusted nodes, do not seed via DNS, or listen by default
        if (SoftSetBoolArg("-dnsseed", false))
            LogPrintf("%s: parameter interaction: -connect set -> setting -dnsseed=0\n", __func__);
        if (SoftSetBoolArg("-listen", false))
            LogPrintf("%s: parameter interaction: -connect set -> setting -listen=0\n", __func__);
    }

    if (mapArgs.count("-proxy")) {
        // to protect privacy, do not listen by default if a default proxy server is specified
        if (SoftSetBoolArg("-listen", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -listen=0\n", __func__);
        // to protect privacy, do not discover addresses by default
        if (SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -discover=0\n", __func__);
    }

    if (!GetBoolArg("-listen", DEFAULT_LISTEN)) {
        // do not try to retrieve public IP when not listening (pointless)
        if (SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -discover=0\n", __func__);
        if (SoftSetBoolArg("-listenonion", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -listenonion=0\n", __func__);
    }

    if (mapArgs.count("-externalip")) {
        // if an explicit public IP is specified, do not try to find others
        if (SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -externalip set -> setting -discover=0\n", __func__);
    }

    if (GetBoolArg("-salvagewallet", false)) {
        // Rewrite just private keys: rescan to find transactions
        if (SoftSetBoolArg("-rescan", true))
            LogPrintf("%s: parameter interaction: -salvagewallet=1 -> setting -rescan=1\n", __func__);
    }

    if (GetBoolArg("-zapwallettxes", false)) {
        if (SoftSetBoolArg("-rescan", true))
            LogPrintf("%s: parameter interaction: -zapwallettxes=<mode> -> setting -rescan=1\n", __func__);
    }

    // disable walletbroadcast and whitelistrelay in blocksonly mode
    if (GetBoolArg("-blocksonly", DEFAULT_BLOCKSONLY)) {
        if (SoftSetBoolArg("-whitelistrelay", false))
            LogPrintf("%s: parameter interaction: -blocksonly=1 -> setting -whitelistrelay=0\n", __func__);
#ifdef ENABLE_WALLET
        if (SoftSetBoolArg("-walletbroadcast", false))
            LogPrintf("%s: parameter interaction: -blocksonly=1 -> setting -walletbroadcast=0\n", __func__);
#endif
    }

    // Forcing relay from whitelisted hosts implies we will accept relays from them in the first place.
    if (GetBoolArg("-whitelistforcerelay", DEFAULT_WHITELISTFORCERELAY)) {
        if (SoftSetBoolArg("-whitelistrelay", true))
            LogPrintf("%s: parameter interaction: -whitelistforcerelay=1 -> setting -whitelistrelay=1\n", __func__);
    }
}

void InitLogging()
{
    fPrintToConsole = GetBoolArg("-printtoconsole", false);
    fLogTimestamps = GetBoolArg("-logtimestamps", DEFAULT_LOGTIMESTAMPS);
    fLogIPs = GetBoolArg("-logips", DEFAULT_LOGIPS);

    // Set up the initial filtering directive from the -debug flags.
    std::string initialFilter = LogConfigFilter();

    fs::path pathDebug = GetDebugLogPath();
    const fs::path::string_type& pathDebugStr = pathDebug.native();
    static_assert(sizeof(fs::path::value_type) == sizeof(codeunit),
                    "native path has unexpected code unit size");
    const codeunit* pathDebugCStr = nullptr;
    size_t pathDebugLen = 0;
    if (!fPrintToConsole) {
        pathDebugCStr = reinterpret_cast<const codeunit*>(pathDebugStr.c_str());
        pathDebugLen = pathDebugStr.length();
    }

    pTracingHandle = tracing_init(
        pathDebugCStr, pathDebugLen,
        initialFilter.c_str(),
        fLogTimestamps);

    LogPrintf("\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n");
    LogPrintf("Ycash version %s\n", FormatFullVersion());
}

[[noreturn]] static void new_handler_terminate()
{
    // Rather than throwing std::bad-alloc if allocation fails, terminate
    // immediately to (try to) avoid chain corruption.
    // Since LogPrintf may itself allocate memory, set the handler directly
    // to terminate first.
    std::set_new_handler(std::terminate);
    fputs("Error: Out of memory. Terminating.\n", stderr);
    LogPrintf("Error: Out of memory. Terminating.\n");

    // The log was successful, terminate now.
    std::terminate();
};

/** Initialize bitcoin.
 *  @pre Parameters should be parsed and config file should be read.
 */
bool AppInit2(boost::thread_group& threadGroup, CScheduler& scheduler)
{
    // ********************************************************* Step 1: setup
#ifdef _MSC_VER
    // Turn off Microsoft heap dump noise
    _CrtSetReportMode(_CRT_WARN, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_WARN, CreateFileA("NUL", GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, 0));
#endif
#if _MSC_VER >= 1400
    // Disable confusing "helpful" text message on abort, Ctrl-C
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
#ifdef WIN32
    // Enable Data Execution Prevention (DEP)
    SetProcessDEPPolicy(PROCESS_DEP_ENABLE);
#endif

    if (!SetupNetworking())
        return InitError("Initializing networking failed");

#ifndef WIN32
    if (GetBoolArg("-sysperms", false)) {
#ifdef ENABLE_WALLET
        if (!GetBoolArg("-disablewallet", false))
            return InitError("-sysperms is not allowed in combination with enabled wallet functionality");
#endif
    } else {
        umask(077);
    }

    // Clean shutdown on SIGTERM
    assert(fRequestShutdown.is_lock_free());
    struct sigaction sa;
    sa.sa_handler = HandleSIGTERM;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    // Reopen debug log on SIGHUP
    assert(fReopenDebugLog.is_lock_free());
    struct sigaction sa_hup;
    sa_hup.sa_handler = HandleSIGHUP;
    sigemptyset(&sa_hup.sa_mask);
    sa_hup.sa_flags = SA_RESTART;
    sigaction(SIGHUP, &sa_hup, NULL);

    // Ignore SIGPIPE, otherwise it will bring the daemon down if the client closes unexpectedly
    signal(SIGPIPE, SIG_IGN);
#else
    // Clean shutdown on Ctrl+C / console-close on Windows (no POSIX signals).
    SetConsoleCtrlHandler(consoleCtrlHandler, true);
#endif

    std::set_new_handler(new_handler_terminate);

    // Set up global Rayon threadpool.
    init::rayon_threadpool();

    // ********************************************************* Step 2: parameter interactions
    const CChainParams& chainparams = Params();

    // also see: InitParameterInteraction()

    // Set this early so that experimental features are correctly enabled/disabled
    auto err = InitExperimentalMode();
    if (err) {
        return InitError(err.value());
    }

    // Atomic swaps derive swap status from chain data on demand. The common
    // case (we are a swap party) resolves from our own wallet with no index.
    // Resolving a *historical, third-party* claim/refund -- e.g. auditing a
    // swap we only `participateswap`-registered -- needs to locate an
    // arbitrary spending tx by outpoint, which requires -txindex on a pruned
    // node. Warn but do not block: blocking would force a full reindex just
    // to use the local-party path that needs no index at all.
    if (fExperimentalAtomicSwaps && !GetBoolArg("-txindex", DEFAULT_TXINDEX)) {
        InitWarning(_(
            "-atomicswaps is enabled without -txindex. Local swaps (where this "
            "wallet is the initiator or participant) work fully, but resolving "
            "the status of a historical third-party claim/refund may report "
            "'unknown'. Enable -txindex if you need to audit swaps this wallet "
            "is not a party to."));
    }

    // if using block pruning, then disable txindex
    if (GetArg("-prune", 0)) {
        if (GetBoolArg("-txindex", DEFAULT_TXINDEX))
            return InitError(_("Prune mode is incompatible with -txindex."));
#ifdef ENABLE_WALLET
        if (GetBoolArg("-rescan", false)) {
            return InitError(_("Rescans are not possible in pruned mode. You will need to use -reindex which will download the whole blockchain again."));
        }
#endif
    }

#ifdef ENABLE_WALLET
    // -rescan clears the wallet's note witness cache when the wallet loads, but on a -reindex-chainstate start the active
    // chain is still empty then, so no scan runs, and the wallet notifier resumes from the wallet's last saved block: notes
    // mined at or below it are never witnessed again (unspendable, "Missing witness"), and disconnecting a block then
    // stops the node at DecrementNoteWitnesses' cache-size assert. (-reindex starts the wallet from genesis instead.)
    if (GetBoolArg("-reindex-chainstate", false) && !GetBoolArg("-reindex", false) && GetBoolArg("-rescan", false) &&
        !GetBoolArg("-disablewallet", false)) {
        return InitError(_("-reindex-chainstate and -rescan cannot be used together (-rescan is also implied by "
                           "-salvagewallet and -zapwallettxes). Start with -reindex-chainstate alone, then use -rescan on a "
                           "later start once the rebuild has completed."));
    }
#endif

    // Make sure enough file descriptors are available
    int nBind = std::max((int)mapArgs.count("-bind") + (int)mapArgs.count("-whitebind"), 1);
    int nUserMaxConnections = GetArg("-maxconnections", DEFAULT_MAX_PEER_CONNECTIONS);
    nMaxConnections = std::max(nUserMaxConnections, 0);

    // Trim requested connection counts, to fit into system limitations
    const int nCoreFD = MIN_CORE_FILEDESCRIPTORS + (fExperimentalInsightExplorer ? INSIGHT_DB_FILEDESCRIPTORS : 0);
    nMaxConnections = std::max(std::min(nMaxConnections, FD_SETSIZE - nBind - nCoreFD), 0);
    int nFD = RaiseFileDescriptorLimit(nMaxConnections + nCoreFD);
    if (nFD < nCoreFD)
        return InitError(strprintf("%s (%d needed, %d available; macOS defaults to 256 open files per process: raise the limit with `ulimit -n`)",
                                   _("Not enough file descriptors available."), nCoreFD, nFD));
    nMaxConnections = std::min(nFD - nCoreFD, nMaxConnections);

    if (nMaxConnections < nUserMaxConnections)
        InitWarning(strprintf(_("Reducing -maxconnections from %d to %d, because of system limitations."), nUserMaxConnections, nMaxConnections));

    // ensure that the user has not disabled checkpoints when requesting to
    // skip transaction verification in initial block download.
    if (GetBoolArg("-ibdskiptxverification", DEFAULT_IBD_SKIP_TX_VERIFICATION)) {
        if (!GetBoolArg("-checkpoints", DEFAULT_CHECKPOINTS_ENABLED)) {
            return InitError(_("-ibdskiptxverification requires checkpoints to be enabled; it is incompatible with flags that disable checkpoints"));
        }
    }

    // doc/yugen-bundler-first.md rule 4: the Yugen account's transfers go to the same bundlers. The list rides in the
    // engine's environment (the engine refuses it on the command line, where every local user reads it); set here,
    // before any thread starts (review F5).
    if (mapMultiArgs.count("-yugenbundler")) {
        std::string list;
        for (const auto& u : mapMultiArgs.at("-yugenbundler")) list += (list.empty() ? "" : ",") + u;
        setenv("YEWD_YUGEN_BUNDLERS", list.c_str(), 1);
    }

    // ********************************************************* Step 3: parameter-to-internal-flags

    fDebug = !mapMultiArgs["-debug"].empty();
    // Special-case: if -debug=0/-nodebug is set, turn off debugging messages
    const std::vector<std::string>& categories = mapMultiArgs["-debug"];
    if (GetBoolArg("-nodebug", false) || find(categories.begin(), categories.end(), std::string("0")) != categories.end())
        fDebug = false;

    // Special case: if debug=zrpcunsafe, implies debug=zrpc, so add it to debug categories
    if (find(categories.begin(), categories.end(), std::string("zrpcunsafe")) != categories.end()) {
        if (find(categories.begin(), categories.end(), std::string("zrpc")) == categories.end()) {
            LogPrintf("%s: parameter interaction: setting -debug=zrpcunsafe -> -debug=zrpc\n", __func__);
            std::vector<std::string>& v = mapMultiArgs["-debug"];
            v.push_back("zrpc");
        }
    }

    // Check for -debugnet
    if (GetBoolArg("-debugnet", false))
        InitWarning(_("Unsupported argument -debugnet ignored, use -debug=net."));
    // Check for -socks - as this is a privacy risk to continue, exit here
    if (mapArgs.count("-socks"))
        return InitError(_("Unsupported argument -socks found. Setting SOCKS version isn't possible anymore, only SOCKS5 proxies are supported."));
    // Check for -tor - as this is a privacy risk to continue, exit here
    if (GetBoolArg("-tor", false))
        return InitError(_("Unsupported argument -tor found, use -onion."));

    if (GetBoolArg("-benchmark", false))
        InitWarning(_("Unsupported argument -benchmark ignored, use -debug=bench."));

    // Checkmempool and checkblockindex default to true in regtest mode
    int ratio = std::min<int>(std::max<int>(GetArg("-checkmempool", chainparams.DefaultConsistencyChecks() ? 1 : 0), 0), 1000000);
    if (ratio != 0) {
        mempool.setSanityCheck(1.0 / ratio);
    }

    int64_t mempoolTotalCostLimit = GetArg("-mempooltxcostlimit", DEFAULT_MEMPOOL_TOTAL_COST_LIMIT);
    int64_t mempoolEvictionMemorySeconds = GetArg("-mempoolevictionmemoryminutes", DEFAULT_MEMPOOL_EVICTION_MEMORY_MINUTES) * 60;
    mempool.SetMempoolCostLimit(mempoolTotalCostLimit, mempoolEvictionMemorySeconds);

    fCheckBlockIndex = GetBoolArg("-checkblockindex", chainparams.DefaultConsistencyChecks());
    fIBDSkipTxVerification = GetBoolArg("-ibdskiptxverification", DEFAULT_IBD_SKIP_TX_VERIFICATION);
    fReindexOnePhase = GetBoolArg("-reindex-one-phase", DEFAULT_REINDEX_ONE_PHASE);

    {
        int64_t interval = GetArg("-dbwriteinterval", DATABASE_WRITE_INTERVAL);
        if (interval < (int64_t)MIN_DATABASE_WRITE_INTERVAL || interval > (int64_t)MAX_DATABASE_WRITE_INTERVAL) {
            return InitError(strprintf(_("-dbwriteinterval=%d is outside the permitted range (%u to %u)"),
                                       interval, MIN_DATABASE_WRITE_INTERVAL, MAX_DATABASE_WRITE_INTERVAL));
        }
        nDbWriteInterval = (unsigned int)interval;
        if (nDbWriteInterval != DATABASE_WRITE_INTERVAL) {
            LogPrintf("Using -dbwriteinterval=%u seconds (default %u)\n", nDbWriteInterval, DATABASE_WRITE_INTERVAL);
        }
    }
    fCheckpointsEnabled = GetBoolArg("-checkpoints", DEFAULT_CHECKPOINTS_ENABLED);

    // -par=0 means autodetect, but nScriptCheckThreads==0 means no concurrency
    nScriptCheckThreads = GetArg("-par", DEFAULT_SCRIPTCHECK_THREADS);
    if (nScriptCheckThreads <= 0)
        nScriptCheckThreads += GetNumCores();
    if (nScriptCheckThreads <= 1)
        nScriptCheckThreads = 0;
    else if (nScriptCheckThreads > MAX_SCRIPTCHECK_THREADS)
        nScriptCheckThreads = MAX_SCRIPTCHECK_THREADS;

    fServer = GetBoolArg("-server", false);

    // block pruning; get the amount of disk space (in MiB) to allot for block & undo files
    int64_t nSignedPruneTarget = GetArg("-prune", 0) * 1024 * 1024;
    if (nSignedPruneTarget < 0) {
        return InitError(_("Prune cannot be configured with a negative value."));
    }
    nPruneTarget = (uint64_t) nSignedPruneTarget;
    if (nPruneTarget) {
        if (nPruneTarget < MIN_DISK_SPACE_FOR_BLOCK_FILES) {
            return InitError(strprintf(_("Prune configured below the minimum of %d MiB.  Please use a higher number."), MIN_DISK_SPACE_FOR_BLOCK_FILES / 1024 / 1024));
        }
        LogPrintf("Prune configured to target %uMiB on disk for block and undo files.\n", nPruneTarget / 1024 / 1024);
        fPruneMode = true;
    }



    RegisterAllCoreRPCCommands(tableRPC);
#ifdef ENABLE_WALLET
    bool fDisableWallet = GetBoolArg("-disablewallet", false);
    if (!fDisableWallet)
        RegisterWalletRPCCommands(tableRPC);
#endif

    nConnectTimeout = GetArg("-timeout", DEFAULT_CONNECT_TIMEOUT);
    if (nConnectTimeout <= 0)
        nConnectTimeout = DEFAULT_CONNECT_TIMEOUT;

    // Fee rate in yoshis per 1000 bytes required for mempool acceptance and relay.
    // TODO(update when ZIP 317 is implemented):
    // If you are mining, be careful setting this. If you set it too low then a
    // transaction spammer can cheaply fill blocks. It should be set above the real
    // cost to you of processing a transaction.
    if (mapArgs.count("-minrelaytxfee"))
    {
        CAmount n = 0;
        if (ParseMoney(mapArgs["-minrelaytxfee"], n))
            ::minRelayTxFee = CFeeRate(n);
        else
            return InitError(strprintf(_("Invalid amount for -minrelaytxfee=<amount>: '%s'"), mapArgs["-minrelaytxfee"]));
    }

    // -pqfeerate (quantum plan §4.5): wallets price a transaction with a post-quantum input by size,
    // max(flat fee, rate x size); the default is 1x the relay floor.
    ::pqFeeRate = ::minRelayTxFee;
    if (mapArgs.count("-pqfeerate"))
    {
        CAmount n = 0;
        if (ParseMoney(mapArgs["-pqfeerate"], n) && n > 0)
            ::pqFeeRate = CFeeRate(n);
        else
            return InitError(strprintf(_("Invalid amount for -pqfeerate=<amount>: '%s'"), mapArgs["-pqfeerate"]));
    }
    // D-Q-23 (b): the dollars-per-kB targets at the attested price (6 decimals: micro-dollars), the Yellowback
    // index publishes the price; the floor and the defaults are policy.h's parameters.
    {
        struct { const char* name; int64_t* out; } usdArgs[] = {
            { "-pqfeeusdperkb", &::attestedFeePolicy.plainUsdPerKBMicro },
            { "-yellowbackfeeusdperkb", &::attestedFeePolicy.yedUsdPerKBMicro },
            { "-yellowbackmaxtxfeeusd", &::attestedFeePolicy.yedMaxTxFeeUsdMicro },
        };
        for (const auto& a : usdArgs) {
            if (!mapArgs.count(a.name)) continue;
            int64_t micro = 0;
            if (!ParseFixedPoint(mapArgs[a.name], 6, &micro) || micro < 0 || micro > 1000000000000LL)
                return InitError(strprintf(_("Invalid amount for %s=<usd>: '%s'"), a.name, mapArgs[a.name]));
            *a.out = micro;
        }
        if (mapArgs.count("-yellowbackmaxtxfee")) {
            CAmount n = 0;
            if (!ParseMoney(mapArgs["-yellowbackmaxtxfee"], n) || n <= 0 || !MoneyRange(n))
                return InitError(strprintf(_("Invalid amount for -yellowbackmaxtxfee=<amount>: '%s'"), mapArgs["-yellowbackmaxtxfee"]));
            ::attestedFeePolicy.yedMaxTxFeeZat = n;
        }
        if (::attestedFeePolicy.yedMaxTxFeeZat < MIN_YED_MAX_TX_FEE)
            return InitError(strprintf(_("-yellowbackmaxtxfee must be at least %s, above the fees the wallet must pay"), FormatMoney(MIN_YED_MAX_TX_FEE)));
    }

#ifdef ENABLE_WALLET
    if (!CWallet::ParameterInteraction(chainparams))
        return false;
#endif // ENABLE_WALLET

    nPreferredTxVersion = GetArg("-preferredtxversion", DEFAULT_PREFERRED_TX_VERSION);
    if (SUPPORTED_TX_VERSIONS.count(nPreferredTxVersion) == 0) {
        return InitError(strprintf(
                _("Invalid value for -preferredtxversion=<version>: %d"),
                nPreferredTxVersion));
    }

    fIsBareMultisigStd = GetBoolArg("-permitbaremultisig", DEFAULT_PERMIT_BAREMULTISIG);
    fAcceptDatacarrier = GetBoolArg("-datacarrier", DEFAULT_ACCEPT_DATACARRIER);
    nMaxDatacarrierBytes = GetArg("-datacarriersize", nMaxDatacarrierBytes);

    if (GetArg("-txunpaidactionlimit", 0) < 0) {
        return InitError(_("-txunpaidactionlimit cannot be configured with a negative value."));
    }
    nTxUnpaidActionLimit = (size_t) GetArg("-txunpaidactionlimit", (int64_t) DEFAULT_TX_UNPAID_ACTION_LIMIT);

    {
        std::string strFeePolicy = GetArg("-feepolicy", "peroutput");
        if (strFeePolicy == "peroutput") {
            nFeePolicy = FeePolicy::PerOutput;
        } else if (strFeePolicy == "zip317") {
            nFeePolicy = FeePolicy::ZIP317;
        } else {
            return InitError(strprintf(_("Unknown -feepolicy '%s' (expected 'peroutput' or 'zip317')."), strFeePolicy));
        }
    }

    // Option to startup with mocktime set (used for regression testing);
    // a mocktime of 0 (the default) selects the system clock.
    int64_t nMockTime = GetArg("-mocktime", 0);
    int64_t nOffsetTime = GetArg("-clockoffset", 0);
    if (nMockTime != 0 && nOffsetTime != 0) {
        return InitError(_("-mocktime and -clockoffset cannot be used together"));
    } else if (nMockTime != 0) {
        FixedClock::SetGlobal();
        FixedClock::Instance()->Set(std::chrono::seconds(nMockTime));
    } else if (nOffsetTime != 0) {
        // Option to start a node with the system clock offset by a constant
        // value throughout the life of the node (used for regression testing):
        OffsetClock::SetGlobal();
        OffsetClock::Instance()->Set(std::chrono::seconds(nOffsetTime));
    }

    if (GetBoolArg("-peerbloomfilters", DEFAULT_PEERBLOOMFILTERS))
        nLocalServices |= NODE_BLOOM;

    nMaxTipAge = GetArg("-maxtipage", DEFAULT_MAX_TIP_AGE);

    if (GetArg("-blockminsize", 0) != 0) {
        InitWarning(_("The argument -blockminsize is no longer supported."));
    }

    if (GetArg("-blockprioritysize", 0) != 0) {
        InitWarning(_("The argument -blockprioritysize is no longer supported."));
    }

    if (GetArg("-blockunpaidactionlimit", 0) < 0) {
        return InitError(_("-blockunpaidactionlimit cannot be configured with a negative value."));
    }

    if (mapArgs.count("-regtestallowlegacychainsupplydata") && chainparams.NetworkIDString() != "regtest") {
        return InitError("-regtestallowlegacychainsupplydata may only be used on regtest.");
    }

    if (mapArgs.count("-regtestchainsupplycheckpoint") && chainparams.NetworkIDString() != "regtest") {
        return InitError("-regtestchainsupplycheckpoint may only be used on regtest.");
    }

    if (mapArgs.count("-regtestenablezip209") && chainparams.NetworkIDString() != "regtest") {
        return InitError("-regtestenablezip209 may only be used on regtest.");
    }

    // -acceptnonstdtxn (regtest only; chainparams read it): =0 enforces relay policy on regtest (audit 01/V-4 tests).
    if (mapArgs.count("-acceptnonstdtxn") && chainparams.NetworkIDString() != "regtest") {
        return InitError("-acceptnonstdtxn may only be used on regtest.");
    }
    // Falcon activation (quantum spec R-A2, R-B3): regtest only; chainparams read the value.
    if (mapArgs.count("-pqfalcon") || mapArgs.count("-pqfalconheight")) {
        if (chainparams.NetworkIDString() != "regtest") {
            return InitError("-pqfalcon and -pqfalconheight may only be used on regtest.");
        }
        // A decimal integer in [0, INT_MAX]: GetArg would read "abc" as 0, Falcon from genesis (review F-4).
        int32_t pqFalconHeight = 0;
        if (mapArgs.count("-pqfalconheight") &&
            (!ParseInt32(mapArgs["-pqfalconheight"], &pqFalconHeight) || pqFalconHeight < 0)) {
            return InitError("-pqfalconheight must be a block height (>= 0).");
        }
    }

    // D-Q-31: the least signer-set maturity (the exit window) of this network
    vault::SetMinSetMaturity(chainparams.GetConsensus().nVaultMinSetMaturity);

    auto maxUpgradeHeight = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
    if (!mapMultiArgs["-nuparams"].empty()) {
        // Allow overriding network upgrade parameters for testing
        if (chainparams.NetworkIDString() != "regtest") {
            return InitError("Network upgrade parameters may only be overridden on regtest.");
        }
        const std::vector<std::string>& deployments = mapMultiArgs["-nuparams"];
        for (auto i : deployments) {
            std::vector<std::string> vDeploymentParams;
            boost::split(vDeploymentParams, i, boost::is_any_of(":"));
            if (vDeploymentParams.size() != 2) {
                return InitError("Network upgrade parameters malformed, expecting hexBranchId:activationHeight");
            }
            int nActivationHeight;
            if (!ParseInt32(vDeploymentParams[1], &nActivationHeight)) {
                return InitError(strprintf("Invalid nActivationHeight (%s)", vDeploymentParams[1]));
            }
            bool found = false;
            // Exclude Sprout from upgrades
            for (auto i = Consensus::BASE_SPROUT + 1; i < Consensus::MAX_NETWORK_UPGRADES; ++i)
            {
                if (vDeploymentParams[0].compare(HexInt(NetworkUpgradeInfo[i].nBranchId)) == 0) {
                    UpdateNetworkUpgradeParameters(Consensus::UpgradeIndex(i), nActivationHeight);
                    maxUpgradeHeight = std::max(maxUpgradeHeight, nActivationHeight);
                    found = true;
                    LogPrintf("Setting network upgrade activation parameters for %s to height=%d\n", vDeploymentParams[0], nActivationHeight);
                    break;
                }
            }
            if (!found) {
                return InitError(strprintf("Invalid network upgrade (%s)", vDeploymentParams[0]));
            }
        }

        // To make testing easier (this code path is active only for regtest), activate missing network versions,
        // so for example, if a Python (RPC) test does:
        // extra_args = [
        //    nuparams(BLOSSOM_BRANCH_ID, 205),
        //    nuparams(HEARTWOOD_BRANCH_ID, 205),
        //    nuparams(CANOPY_BRANCH_ID, 205),
        //    nuparams(NU5_BRANCH_ID, 210),
        // ]
        //
        // This can be simplified to:
        // extra_args = [
        //    nuparams(CANOPY_BRANCH_ID, 205),
        //    nuparams(NU5_BRANCH_ID, 210),
        // ]
        const auto& consensus = chainparams.GetConsensus();
        int nActivationHeight = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
        for (auto i = Consensus::MAX_NETWORK_UPGRADES-1; i >= Consensus::BASE_SPROUT + 1; --i) {
            if (consensus.vUpgrades[i].nActivationHeight == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) {
                UpdateNetworkUpgradeParameters(Consensus::UpgradeIndex(i), nActivationHeight);
            }
            // Vault activates without NU5..NU6.2 (docs/plans/yellowback-upgrade-plan.md §15.0
            // U-9): its height must not back-fill theirs, or -nuparams=6d5b7a31:<h> alone would
            // also activate NU5, NU6, NU6.1 and NU6.2 at <h>. The testnet shadow upgrade follows
            // Canopy the same way (docs/plans/yellowback-testnet-shadow-fork-plan.md).
            // Yugen likewise: -nuparams=59474e30:<h> needs an explicit Vault height (checked below).
            // PQREADY, directly before Vault, does not back-fill them either.
            if (i != Consensus::UPGRADE_VAULT && i != Consensus::UPGRADE_SHADOW && i != Consensus::UPGRADE_YUGEN && i != Consensus::UPGRADE_PQREADY) {
                nActivationHeight = consensus.vUpgrades[i].nActivationHeight;
            }
        }
        // Regtest only (this block): a Vault height with no PQREADY height implies PQREADY at the same
        // height, so -nuparams=6d5b7a31:<h> alone keeps meaning what it meant before the split (the
        // epoch at <h> is Vault's; PQREADY's branch ID is in force at no height). Compiled chain
        // parameters get no such help: the check below refuses them.
        if (consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT &&
            consensus.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) {
            UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, consensus.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight);
            LogPrintf("Setting network upgrade activation parameters for %s to height=%d (implied by the Vault height)\n",
                      HexInt(NetworkUpgradeInfo[Consensus::UPGRADE_PQREADY].nBranchId), consensus.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight);
        }
    }

    // Quantum spec R-A3, checked on every network's final upgrade schedule (compiled chainparams
    // and regtest -nuparams alike):
    // - the vault opcodes and templates are defined over the ZIP-243 sighash of v4 (Sapling)
    //   transactions only, so Vault needs Sapling active at or below its height; otherwise a
    //   pre-Sapling (Sprout / ZIP-143 sighash) transaction could spend a vault or OP_CHECKPQSIG;
    // - under Vault a v5 transaction is invalid, and ycashd builds V1 history-tree leaves in the
    //   Vault epoch while ConnectBlock builds V2 leaves under NU5, so no order of NU5..NU6.2 and
    //   Vault is usable: the whole configuration is refused (including NU5..NU6.2 back-filled
    //   from a higher -nuparams, e.g. ZFUTURE).
    {
        const auto& upgrades = chainparams.GetConsensus().vUpgrades;
        const int vaultHeight = upgrades[Consensus::UPGRADE_VAULT].nActivationHeight;
        if (vaultHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) {
            const int saplingHeight = upgrades[Consensus::UPGRADE_SAPLING].nActivationHeight;
            if (saplingHeight == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT || saplingHeight > vaultHeight) {
                return InitError("The Vault upgrade requires Sapling active at or below its height (quantum spec R-A3: the vault opcodes are defined for v4 transactions only)");
            }
            for (auto i = Consensus::UPGRADE_NU5; i <= Consensus::UPGRADE_NU6_2; i = Consensus::UpgradeIndex(i + 1)) {
                if (upgrades[i].nActivationHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) {
                    return InitError("NU5..NU6.2 cannot be scheduled together with the Vault upgrade (quantum spec R-A3; this node builds V1 history-tree leaves in the Vault epoch)");
                }
            }
        }
    }

    // PQREADY carries OP_CHECKPQSIG, which is defined over the ZIP-243 sighash of v4 transactions only
    // (R-A3 starts with it), so it has Vault's two schedule rules; and Vault requires it: every vault
    // owner is a post-quantum key. Equal heights are a schedule (the epoch is then Vault's).
    {
        const auto& upgrades = chainparams.GetConsensus().vUpgrades;
        const int pqHeight = upgrades[Consensus::UPGRADE_PQREADY].nActivationHeight;
        const int vaultHeight = upgrades[Consensus::UPGRADE_VAULT].nActivationHeight;
        if (pqHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) {
            const int saplingHeight = upgrades[Consensus::UPGRADE_SAPLING].nActivationHeight;
            if (saplingHeight == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT || saplingHeight > pqHeight) {
                return InitError("The PQREADY upgrade requires Sapling active at or below its height (quantum spec R-A3: OP_CHECKPQSIG is defined for v4 transactions only)");
            }
            for (auto i = Consensus::UPGRADE_NU5; i <= Consensus::UPGRADE_NU6_2; i = Consensus::UpgradeIndex(i + 1)) {
                if (upgrades[i].nActivationHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) {
                    return InitError("NU5..NU6.2 cannot be scheduled together with the PQREADY upgrade (quantum spec R-A3; this node builds V1 history-tree leaves in the PQREADY epoch)");
                }
            }
        }
        if (vaultHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT &&
            (pqHeight == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT || pqHeight > vaultHeight)) {
            return InitError("The Vault upgrade requires PQREADY active at or below its height (vault owners are post-quantum keys)");
        }
    }

    // The PQREADY coinbase rule's two heights (PQREADY plan PQ-D22; doc/pqready.md). Regtest reads
    // them here, after -nuparams: step 1 is PQREADY's height unless -pqcoinbaseheight=<h>, step 2 is
    // unset unless -pqcoinbaseonlyheight=<h>. Then the order, on every network's final parameters:
    // step 1 at or above PQREADY; step 2 strictly above step 1 and never without it; and step 2 not
    // below the end of the development-fund mandate, whose required output pays a script that is not
    // post-quantum (ContextualCheckBlock), nor at a height where the founders' reward of before the
    // Ycash upgrade is still required (the same), so that no height has two rules no coinbase can meet.
    // No rule ties the heights to a scheme's: scheme 0x01 is active wherever step 1 is, so a coinbase
    // that meets bad-cb-pq-scheme-inactive always exists.
    {
        const bool fRegtest = chainparams.NetworkIDString() == "regtest";
        if ((mapArgs.count("-pqcoinbaseheight") || mapArgs.count("-pqcoinbaseonlyheight")) && !fRegtest) {
            return InitError("-pqcoinbaseheight and -pqcoinbaseonlyheight may only be used on regtest.");
        }
        if (fRegtest) {
            // A decimal integer in [0, INT_MAX]: GetArg would read "abc" as 0.
            int32_t step1 = chainparams.GetConsensus().vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight;
            int32_t step2 = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
            if (mapArgs.count("-pqcoinbaseheight") &&
                (!ParseInt32(mapArgs["-pqcoinbaseheight"], &step1) || step1 < 0)) {
                return InitError("-pqcoinbaseheight must be a block height (>= 0).");
            }
            if (mapArgs.count("-pqcoinbaseonlyheight") &&
                (!ParseInt32(mapArgs["-pqcoinbaseonlyheight"], &step2) || step2 < 0)) {
                return InitError("-pqcoinbaseonlyheight must be a block height (>= 0).");
            }
            UpdateRegtestPQCoinbaseHeights(step1, step2);
        }
        const Consensus::Params& consensus = chainparams.GetConsensus();
        const int pqHeight = consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight;
        const int step1 = consensus.nPQCoinbaseHeight;
        const int step2 = consensus.nPQCoinbaseOnlyHeight;
        const int never = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
        if (step1 != never && (pqHeight == never || step1 < pqHeight)) {
            return InitError("The post-quantum coinbase height (step 1) requires PQREADY active at or below it");
        }
        if (step2 != never && step1 == never) {
            return InitError("The post-quantum-only coinbase height (step 2) requires a post-quantum coinbase height (step 1)");
        }
        if (step2 != never && step2 <= step1) {
            return InitError("The post-quantum-only coinbase height (step 2) must be above the post-quantum coinbase height (step 1)");
        }
        if (step2 != never && step2 < chainparams.GetYdfMandateEndHeight()) {
            return InitError("The post-quantum-only coinbase height (step 2) must not be below the end of the development-fund mandate");
        }
        if (step2 != never && !consensus.NetworkUpgradeActive(step2, Consensus::UPGRADE_YCASH) &&
            step2 <= consensus.GetLastFoundersRewardBlockHeight(step2)) {
            return InitError("The post-quantum-only coinbase height (step 2) must not be at a height that still requires the founders' reward (before the Ycash upgrade)");
        }
        if (step1 != never) {
            LogPrintf("Post-quantum coinbase rule: step 1 at height %d, step 2 %s\n", step1,
                      step2 != never ? strprintf("at height %d", step2) : std::string("unset"));
        }
    }

    // Sapling no-deposit (PQ-D8, PQ-D13; doc/yugen-node.md): a height of its own. Regtest reads
    // -saplingnodepositheight=<h> here (unset by default). Then the order, on every network's final
    // parameters: it requires the step 2 height and is not below it (until step 2 a legacy coinbase
    // coin can only be spent into Sapling, so closing Sapling earlier would strand it), and it is not
    // below the Yugen height (below it Sapling is the only shielded destination; decided by the Yellowback
    // lead architect on 2026-12-13, W = Y and W = B allowed: workspace
    // docs/plans/pqready/, the decision record of that day). Yugen requires Vault, Vault PQREADY,
    // PQREADY Sapling (above), so Sapling is active wherever this height is.
    {
        const bool fRegtest = chainparams.NetworkIDString() == "regtest";
        if (mapArgs.count("-saplingnodepositheight") && !fRegtest) {
            return InitError("-saplingnodepositheight may only be used on regtest.");
        }
        if (fRegtest && mapArgs.count("-saplingnodepositheight")) {
            int32_t height;
            if (!ParseInt32(mapArgs["-saplingnodepositheight"], &height) || height < 0) {
                return InitError("-saplingnodepositheight must be a block height (>= 0).");
            }
            UpdateRegtestSaplingNoDepositHeight(height);
        }
        const Consensus::Params& consensus = chainparams.GetConsensus();
        const int never = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
        const int nd = consensus.nSaplingNoDepositHeight;
        const int step2 = consensus.nPQCoinbaseOnlyHeight;
        const int yugenHeight = consensus.vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight;
        if (nd != never && step2 == never) {
            return InitError("The Sapling no-deposit height requires a post-quantum-only coinbase height (step 2)");
        }
        if (nd != never && nd < step2) {
            return InitError("The Sapling no-deposit height must not be below the post-quantum-only coinbase height (step 2)");
        }
        if (nd != never && (yugenHeight == never || nd < yugenHeight)) {
            return InitError("The Sapling no-deposit height requires Yugen active at or below it");
        }
        if (nd != never) {
            LogPrintf("Sapling no-deposit from height %d\n", nd);
        }
    }

    // The post-quantum features of 6.25.0-beta7 (doc/pqready.md): the regtest options, after -nuparams, then the
    // order of the heights on every network.
    {
        const bool fRegtest = chainparams.NetworkIDString() == "regtest";
        if (!fRegtest) {
            for (const char* opt : {"-pqbonsaiheight", "-pqfeaturesuseheight", "-pqfeaturesprotocolversion", "-pqmultisigforms"}) {
                if (mapArgs.count(opt)) return InitError(strprintf("%s may only be used on regtest.", opt));
            }
        } else {
            int32_t bonsai = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
            int32_t useHeight = 0;
            int32_t version = 0;
            if (mapArgs.count("-pqbonsaiheight") &&
                (!ParseInt32(mapArgs["-pqbonsaiheight"], &bonsai) || bonsai < 0)) {
                return InitError("-pqbonsaiheight must be a block height (>= 0).");
            }
            if (mapArgs.count("-pqfeaturesuseheight") &&
                (!ParseInt32(mapArgs["-pqfeaturesuseheight"], &useHeight) || useHeight < 0)) {
                return InitError("-pqfeaturesuseheight must be a block height (>= 0).");
            }
            if (mapArgs.count("-pqfeaturesprotocolversion") &&
                (!ParseInt32(mapArgs["-pqfeaturesprotocolversion"], &version) || version < 0)) {
                return InitError("-pqfeaturesprotocolversion must be a protocol version (>= 0).");
            }
            UpdateRegtestPQFeatures(bonsai, useHeight, version);
            // Test only: what is not consensus of Falcon multisig, on or off whatever the build has.
            if (mapArgs.count("-pqmultisigforms")) SetPQMultisigFormsBuiltForTest(GetBoolArg("-pqmultisigforms", false));
        }
        const Consensus::Params& consensus = chainparams.GetConsensus();
        if (const auto err = PQFeatureParamsError(consensus)) return InitError(err.value());
        if (consensus.nPQFeaturesUseHeight != 0) {
            LogPrintf("Post-quantum features: first use at height %d, peer protocol version %d from tip %d\n",
                      consensus.nPQFeaturesUseHeight, consensus.nPQFeaturesProtocolVersion, consensus.nPQFeaturesUseHeight - 1);
        }
    }

    // Yugen (doc/yugen-node.md, activation): requires Vault active at or below its height; the
    // TEST-ONLY stub bundle proofs are for regtest only.
    {
        const auto& upgrades = chainparams.GetConsensus().vUpgrades;
        const int yugenHeight = upgrades[Consensus::UPGRADE_YUGEN].nActivationHeight;
        const int vaultHeight = upgrades[Consensus::UPGRADE_VAULT].nActivationHeight;
        if (yugenHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT &&
            (vaultHeight == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT || vaultHeight > yugenHeight)) {
            return InitError("The Yugen upgrade requires Vault active at or below its height");
        }
        if (GetBoolArg("-yugenteststubproofs", false) && chainparams.NetworkIDString() != CBaseChainParams::REGTEST) {
            return InitError("-yugenteststubproofs is for regtest only");
        }
        // The pool cap schedule (§13.3.6): a chain parameter; replaced on regtest only (chainparams read
        // the value), and well formed on every network or the node does not start.
        if (mapArgs.count("-yugentestvaluecap")) {
            if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
                return InitError("-yugentestvaluecap is for regtest only");
            std::vector<std::pair<int, int64_t>> schedule;
            if (!ParseYugenPoolCap(mapArgs["-yugentestvaluecap"], schedule))
                return InitError("-yugentestvaluecap must be <zat>[,<height>:<zat>...]: heights rising, caps never falling, each cap from 0 to MAX_MONEY");
        }
        if (!yugen::CapScheduleValid(chainparams.GetConsensus().vYugenPoolCap))
            return InitError("The Yugen pool cap schedule of this network is malformed");
        // TEST ONLY: -yugentestfault=coins:<n>, balance:<n> (yugen::SetTestConnectFaults) or template:<n>.
        if (mapArgs.count("-yugentestfault")) {
            if (chainparams.NetworkIDString() != CBaseChainParams::REGTEST)
                return InitError("-yugentestfault is for regtest only");
            const std::string arg = mapArgs["-yugentestfault"];
            const size_t colon = arg.find(':');
            int32_t n = 0;
            const std::string where = arg.substr(0, colon);
            if (colon == std::string::npos || !ParseInt32(arg.substr(colon + 1), &n) || n < 0 || (where != "coins" && where != "balance" && where != "template"))
                return InitError("-yugentestfault must be coins:<n>, balance:<n> or template:<n>");
            yugen::SetTestConnectFaults(where == "coins" ? n : 0, where == "balance" ? n : 0);
            yugen::SetTestTemplateFaults(where == "template" ? n : 0);
        }
        // A pool state file of another format number was written under other Yugen rules (another release,
        // older or newer, or an unpublished build): the chain beside it was validated under those rules, and
        // a replay of the state verifies nothing. Refused, unless the blocks are validated again; then the
        // file is set aside (state.dat.stale) once the data directory is locked and the reindex is recorded
        // in the block database (below, after the databases open), so that a reindex interrupted and resumed
        // without the option is not refused on a file the reindex is replacing.
        if (yugenHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) {
            if (const auto stale = yugen::StaleStateFile()) {
                if (GetBoolArg("-reindex", false) || GetBoolArg("-reindex-chainstate", false)) {
                    // set aside after the databases open
                } else if (stale->damaged) {
                    return InitError(strprintf("The Yugen pool state in this data directory (yugen/state.dat) is damaged: its format "
                                               "number reads %u (this release writes %u) and its checksum does not hold, so the rules "
                                               "its chain was validated under cannot be told. Restart with -reindex to validate every "
                                               "block again, or start from a new data directory.", stale->version, yugen::StateFileVersion()));
                } else {
                    return InitError(strprintf("The Yugen pool state in this data directory (yugen/state.dat, format %u) was written under "
                                               "other Yugen rules: by another release, older or newer, than this one (which writes "
                                               "format %u), and its chain is not replayed under this release's. Start from a new data "
                                               "directory (Yugen test networks restart for 6.23.0-beta5), or restart with -reindex to "
                                               "validate every block again.", stale->version, yugen::StateFileVersion()));
                }
            }
        }
    }

    // Yugen: the helper processes (doc/yugen-node.md, Helper build).
    {
        // The helpers the build installs next to ycashd (src/Makefile.yugen.include) are the defaults for
        // -yugenverifier and -yugenbuilder. -yugenprover stays explicit: without it the node keeps no Yugen
        // account and behaves as stock (doc/yugen-node.md N-A1).
        {
            boost::system::error_code ec;
            const fs::path self = boost::dll::program_location(ec);
            if (!ec) {
                for (const auto& [arg, name] : {std::make_pair("-yugenverifier", "yugen-leafverify"),
                                                std::make_pair("-yugenbuilder", "yugen-sendbuild")}) {
                    const fs::path p = self.parent_path() / name;
                    if (mapArgs.count(arg) == 0 && fs::exists(p)) SoftSetArg(arg, p.string());
                }
            }
        }
        const int yugenHeight = chainparams.GetConsensus().vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight;
        if (yugenHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT && !yugen::HelperAvailable()) {
            return InitError("The Yugen upgrade needs the verifier helper: set -yugenverifier=<path to yugen-leafverify> (debug.log has the helper's answer; it refuses a CPU without the features of doc/yugen-node.md \"Helper build\")");
        }
        // Review item (5): a bundle's System B proof is verified by b2verify with its plan. Without them
        // the first bundle could never connect, so they are checked here: required off regtest; on
        // regtest they may be left out together (leaf-only suites, stub bundle proofs), with a warning.
        if (yugenHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) {
            const std::string b2 = GetArg("-yugenb2verify", ""), plan = GetArg("-yugenbplan", "");
            const bool regtest = chainparams.NetworkIDString() == CBaseChainParams::REGTEST;
            if (b2.empty() && plan.empty() && regtest) {
                LogPrintf("Warning: Yugen: no -yugenb2verify and -yugenbplan: a bundle with real proofs cannot be verified\n");
            } else if (b2.empty() || plan.empty()) {
                return InitError("The Yugen upgrade verifies bundles with System B: set -yugenb2verify=<b2verify> and -yugenbplan=<plan directory>");
            } else if (!fs::is_regular_file(b2)) {
                return InitError(strprintf("-yugenb2verify: %s is not a file", b2));
            } else if (!fs::is_directory(plan)) {
                return InitError(strprintf("-yugenbplan: %s is not a directory", plan));
            }
            if (!b2.empty()) {
                std::string why;
                if (!yugen::B2VerifyCpuOk(b2, why))
                    return InitError(strprintf("-yugenb2verify: %s cannot run here: %s (doc/yugen-node.md \"Helper build\")", b2, why));
            }
            if (yugen::BundleWorkers() > 0) {
                if (plan.empty()) return InitError("-yugenbundleworkers needs -yugenbplan=<plan directory>");
                yugen::StartBundleWorkers();
            }
        }
        if (yugenHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT && yugenHeight % yugen::ANCHOR_GRID != 0) {
            return InitError("The Yugen activation height must be a multiple of 16 (spec 0.5.1 §2)");
        }
    }

    if (mapArgs.count("-nurejectoldversions")) {
        if (chainparams.NetworkIDString() != "regtest") {
            return InitError("-nurejectoldversions may only be set on regtest.");
        }
    }

    // Yellowback (upgrade plan U-21, U-22): the YED module is consensus wherever UPGRADE_VAULT has a height
    // and the network's attestor set is known (regtest: -nuparams=6d5b7a31:<h> -yellowbackattestorset=<setid>);
    // -yellowback and -experimentalfeatures no longer gate it. Read here, after -nuparams. The index rebuilds
    // from blocks on disk, so it refuses -prune; the flat fee may not go below DEFAULT_FEE; the regtest
    // parameter flags and the test fault are regtest-only; the payout and payee addresses must be P2PKH (K22).
    {
        yellowback::Params yellowbackParams;
        auto yellowbackErr = yellowback::ParamsFromArgs(chainparams.NetworkIDString(), chainparams.TestnetProfile(), chainparams.GetConsensus(), yellowbackParams);
        if (yellowbackErr.has_value()) {
            return InitError(yellowbackErr.value());
        }
        yellowback::g_yellowbackLive = yellowbackParams.IsConfigured();
        // N-D12: a bundle skips a deposit of a coin the module tracks (yugen::ConnectBundleCoins, S2). Set here,
        // before VerifyDB, wherever the module is live: until the index exists the answer is unknown (a
        // re-verified block then takes its recorded decision; any other block is a local failure, never invalid).
        if (yellowback::g_yellowbackLive) {
            yugen::g_moduleTracks = [](const std::vector<COutPoint>& outs, const CBlockIndex* pprev, std::vector<bool>& tracked) {
                tracked.assign(outs.size(), false);
                return yellowback::g_yellowback != nullptr && yellowback::g_yellowback->TracksAtParent(outs, pprev, tracked)
                           ? yugen::ModuleAnswer::KNOWN : yugen::ModuleAnswer::UNKNOWN;
            };
        }
        // The module's per-transaction rules run inside the primitive from the first block connected (§15.7).
        yellowback::SetModuleParams(yellowbackParams);
        // 01/V-7: until P8 makes the attestor set a chain parameter it is a node parameter on regtest, and nodes
        // started with different sets compute different set state; say which one this node validates with.
        if (yellowbackParams.IsConfigured()) {
            LogPrintf("Yellowback: attestor set %s (%s); every validating node of this network must name the same set\n",
                      yellowbackParams.attestorSetId.GetHex(), chainparams.NetworkIDString() == "regtest" ? "regtest -yellowbackattestorset" : "the network's");
        } else {
            LogPrintf("Yellowback: no attestor set; the YED module validates inertly on this network (its set state can differ from a node's that has one)\n");
        }
    }
    for (const char* retired : { "-yellowbackenforce", "-yellowbacksignal", "-yellowbacktemplatepolicy", "-yellowbackrequirehealthy" }) {
        if (mapArgs.count(retired)) LogPrintf("Yellowback: %s is retired with the vault upgrade and ignored\n", retired);
    }
    // H6 (Phase 8): a datadir that holds a Yellowback index on a node where YED is not live (an attestor set
    // that is no longer given, say) must not start with a wallet: its YED outputs would be unlocked and an
    // ordinary sendtoaddress could burn them. -yellowback=0 given explicitly is the acknowledgement.
    if (!yellowback::g_yellowbackLive && !GetBoolArg("-disablewallet", false) && !(mapArgs.count("-yellowback") && !GetBoolArg("-yellowback", true)) &&
        boost::filesystem::exists(GetDataDir() / "yellowback")) {
        return InitError(_("This datadir holds a Yellowback index, so this wallet may hold YED, but Yellowback is not live with these options. "
                           "Start with the network's attestor set (regtest -yellowbackattestorset) to keep those outputs locked, "
                           "or with -yellowback=0 to acknowledge that they are spendable as plain YEC."));
    }
    // Audit 01/N-1 refused -prune wherever the upgrade has a height. The vault Reconcile and the YED index replay read
    // blocks (and the vault undo data) only from the activation height (rule S-0), so -prune keeps every block from
    // VaultPruneFloor (MIN_BLOCKS_TO_KEEP below it) instead: FindFilesToPrune, and the data check after the block index loads.
    if (yellowback::g_yellowbackLive) {
        if (mapArgs.count("-yellowbacktestfault") && chainparams.NetworkIDString() != "regtest") {
            return InitError(_("-yellowbacktestfault is regtest-only."));
        }
        {
            KeyIO yellowbackKeyIO(chainparams);
            for (const char* opt : { "-yellowbackpayoutaddress", "-yellowbackpreferredpayee" }) {
                if (!mapArgs.count(opt)) continue;
                CTxDestination dest = yellowbackKeyIO.DecodeDestination(mapArgs[opt]);
                if (!yellowback::Payee::FromDestination(dest).has_value()) {     // tag v2 (beta4 D-T2): P2PKH or a plain post-quantum address
                    return InitError(strprintf(_("%s must be a transparent P2PKH or post-quantum address of this network: '%s'"), opt, mapArgs[opt]));
                }
            }
            if (GetArg("-yellowbackquotemaxage", 1800) < 0) return InitError(_("-yellowbackquotemaxage must be >= 0."));
            if (GetArg("-yellowbackpayeepenaltyblocks", 0) < 0 || GetArg("-yellowbackpayeeaccuracywindow", 0) < 0 || GetArg("-yellowbackpayeetiltbps", 0) < 0) {
                return InitError(_("The -yellowbackpayee* overrides must be >= 0."));
            }
            if (mapArgs.count("-yellowbackpreferredattestor") && (GetArg("-yellowbackpreferredattestor", -1) < 0 || GetArg("-yellowbackpreferredattestor", 0) > 0xFFFF)) {
                return InitError(_("-yellowbackpreferredattestor must be a seq between 0 and 65535."));
            }
        }
        yellowback::g_yellowbackFee = GetArg("-yellowbackfee", yellowback::DEFAULT_YELLOWBACK_FEE);
        if (yellowback::g_yellowbackFee < yellowback::DEFAULT_YELLOWBACK_FEE) {
            return InitError(strprintf(_("-yellowbackfee must be at least %d zatoshi."), yellowback::DEFAULT_YELLOWBACK_FEE));
        }
        // the vault/Yellowback fee cap admits the flat fees: -yellowbackmaxtxfee may not be below them, and the cap never is
        ::attestedFeePolicy.minCapZat = std::max(yellowback::g_yellowbackFee, VAULT_RPC_FEE);
        if (::attestedFeePolicy.yedMaxTxFeeZat < ::attestedFeePolicy.minCapZat)
            return InitError(strprintf(_("-yellowbackmaxtxfee must be at least max(-yellowbackfee, %s): %s"),
                                       FormatMoney(VAULT_RPC_FEE), FormatMoney(::attestedFeePolicy.minCapZat)));
        yellowback::g_yellowbackMintLag = GetArg("-yellowbackmintlag", yellowback::DEFAULT_REF_LAG);
        if (yellowback::g_yellowbackMintLag < 0 || yellowback::g_yellowbackMintLag > yellowback::MAX_REF_LAG) {
            return InitError(strprintf(_("-yellowbackmintlag must be between 0 and %d."), yellowback::MAX_REF_LAG));
        }
    } else if (mapArgs.count("-yellowbackpayoutaddress") || mapArgs.count("-reindex-yellowback") || mapArgs.count("-yellowbacktestfault")) {
        // Not an error: a regtest node is started before its attestor set exists, with the arguments it keeps.
        LogPrintf("Yellowback: not live with these options (no UPGRADE_VAULT height or no attestor set); the Yellowback options are ignored\n");
    }
    // The yed_* commands exist only where Yellowback is live (plan section 8.3). RegisterAllCoreRPCCommands
    // ran before -nuparams was read, when g_yellowbackLive could not be known yet, and registered none.
    if (yellowback::g_yellowbackLive) {
        RegisterYellowbackRPCCommands(tableRPC);
#ifdef ENABLE_WALLET
        if (!GetBoolArg("-disablewallet", false)) RegisterYellowbackWalletRPCCommands(tableRPC);
#endif
    }

#ifdef ENABLE_MINING
    if (mapArgs.count("-mineraddress")) {
        KeyIO keyIO(chainparams);
        auto addr = keyIO.DecodePaymentAddress(mapArgs["-mineraddress"]);
        auto consensus = chainparams.GetConsensus();
        int height = consensus.HeightOfLatestSettledUpgrade();
        if (chainparams.NetworkIDString() == "regtest") {
            height = std::max(height, maxUpgradeHeight);
        }
        // The PQREADY coinbase rule: a post-quantum (sq…) address is no PaymentAddress (D-Q-20); the miner pays
        // its script from the PQREADY upgrade (before step 1 its reward is shielded like any coinbase), so it is
        // accepted on a network that has the upgrade, and refused by name otherwise. So is one whose scheme this
        // network never admits (its reward could never be spent); a scheme with a later height is the template's
        // check (PQCoinbaseMinerAddressRefusal).
        const bool fPQMinerAddress = !addr.has_value() && IsPQKeyDestination(keyIO.DecodeDestination(mapArgs["-mineraddress"]));
        if (fPQMinerAddress && consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) {
            return InitError(strprintf(
                _("Invalid address for -mineraddress=<addr>: '%s' (a post-quantum address is paid from the PQREADY upgrade, which this network does not have; a transparent address must be P2PKH; P2SH is not supported)"),
                mapArgs["-mineraddress"]));
        }
        if (fPQMinerAddress && consensus.pqFalconHeight == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT &&
            std::get<CPQKeyID>(keyIO.DecodeDestination(mapArgs["-mineraddress"])).scheme == pq::SCHEME_FN_DSA_512) {
            return InitError(strprintf(
                _("Invalid address for -mineraddress=<addr>: '%s' (an FN-DSA-512 address: this network has no height for that signature scheme, so the reward could never be spent; use an SLH-DSA-SHA2-128s address)"),
                mapArgs["-mineraddress"]));
        }
        if (!addr.has_value() && std::holds_alternative<CPQMultisigID>(keyIO.DecodeDestination(mapArgs["-mineraddress"]))) {
            return InitError(strprintf(
                _("Invalid address for -mineraddress=<addr>: '%s' (a multisig address cannot receive a coinbase)"),
                mapArgs["-mineraddress"]));
        }
        if (!addr.has_value() && !fPQMinerAddress) {
            return InitError(strprintf(
                _("Invalid address for -mineraddress=<addr>: Unable to parse '%s' as a Ycash address.)"),
                mapArgs["-mineraddress"]));
        }
        if (!fPQMinerAddress && !std::visit(ExtractMinerAddress(consensus, height), addr.value()).has_value()) {
            return InitError(strprintf(
                _("Invalid address for -mineraddress=<addr>: '%s' (must be a Sapling or transparent P2PKH address, or a Unified Address containing a valid receiver for the most recent settled network upgrade.)"),
                mapArgs["-mineraddress"]));
        }
    }
#endif

    // Validate the optional post-mandate YDF fee percentage. Values outside
    // the 0..100 range are silently reset to the default and logged.
    if (mapArgs.count("-ydf")) {
        int64_t nYdf = GetArg("-ydf", DEFAULT_YDF_FEE_PERCENTAGE);
        if (nYdf < 0 || nYdf > 100) {
            mapArgs["-ydf"] = std::to_string((int)DEFAULT_YDF_FEE_PERCENTAGE);
            LogPrintf("%s: parameter validation: invalid -ydf setting detected, forced to default %u%%\n",
                      __func__, DEFAULT_YDF_FEE_PERCENTAGE);
        }
    }

    // ********************************************************* Step 4: application initialization: dir lock, daemonize, pidfile, debug log

    // Initialize libsodium
    if (sodium_init() == -1) {
        return false;
    }

    // Initialize elliptic curve code
    std::string sha256_algo = SHA256AutoDetect();
    LogPrintf("Using the '%s' SHA256 implementation\n", sha256_algo);
    ECC_Start();

    // Sanity check
    if (!InitSanityCheck())
        return InitError(_("Initialization sanity check failed. Ycash is shutting down."));

    std::string strDataDir = GetDataDir().string();

    // Make sure only a single Bitcoin process is using the data directory.
    fs::path pathLockFile = GetDataDir() / ".lock";
    FILE* file = fsbridge::fopen(pathLockFile, "a"); // empty lock file; created if it doesn't exist.
    if (file) fclose(file);

    try {
        static boost::interprocess::file_lock lock(pathLockFile.string().c_str());
        if (!lock.try_lock())
            return InitError(strprintf(_("Cannot obtain a lock on data directory %s. Ycash is probably already running."), strDataDir));
    } catch(const boost::interprocess::interprocess_exception& e) {
        return InitError(strprintf(_("Cannot obtain a lock on data directory %s. Ycash is probably already running.") + " %s.", strDataDir, e.what()));
    }

#ifndef WIN32
    CreatePidFile(GetPidFile(), getpid());
#endif
    // if (GetBoolArg("-shrinkdebugfile", !fDebug))
    //     ShrinkDebugFile();

#ifdef ENABLE_WALLET
    LogPrintf("Using BerkeleyDB version %s\n", DbEnv::version(0, 0, 0));
#endif
    if (!fLogTimestamps)
        LogPrintf("Startup time: %s\n", DateTimeStrFormat("%Y-%m-%d %H:%M:%S", GetTime()));
    LogPrintf("Default data directory %s\n", GetDefaultDataDir().string());
    LogPrintf("Using data directory %s\n", strDataDir);
    LogPrintf("Using config file %s\n", GetConfigFile(GetArg("-conf", BITCOIN_CONF_FILENAME)).string());
    LogPrintf("Using at most %i connections (%i file descriptors available)\n", nMaxConnections, nFD);
    std::ostringstream strErrors;

    // Initialize the validity caches. We currently have three:
    // - Transparent signature validity.
    // - Sapling bundle validity.
    // - Orchard bundle validity.
    // Assign half of the cap to transparent signatures, and split the rest
    // between Sapling and Orchard bundles.
    int64_t nMaxCacheSize = GetArg("-maxsigcachesize", DEFAULT_MAX_SIG_CACHE_SIZE) * ((int64_t) 1 << 20);
    if (nMaxCacheSize <= 0) {
        return InitError(strprintf(_("-maxsigcachesize must be at least 1")));
    }
    InitSignatureCache(nMaxCacheSize / 2);
    bundlecache::init(nMaxCacheSize / 4);

    LogPrintf("Using %u threads for script verification\n", nScriptCheckThreads);
    if (nScriptCheckThreads) {
        for (int i=0; i<nScriptCheckThreads-1; i++)
            threadGroup.create_thread(&ThreadScriptCheck);
    }

    // Start the lightweight task scheduler thread
    CScheduler::Function serviceLoop = boost::bind(&CScheduler::serviceQueue, &scheduler);
    threadGroup.create_thread(boost::bind(&TraceThread<CScheduler::Function>, "scheduler", serviceLoop));

    // Count uptime
    MarkStartTime();

    int prometheusPort = GetArg("-prometheusport", -1);
    if (prometheusPort > 0) {
        const std::vector<std::string>& vAllow = mapMultiArgs["-metricsallowip"];
        std::vector<const char*> vAllowCstr;
        for (const std::string& strAllow : vAllow) {
            vAllowCstr.push_back(strAllow.c_str());
        }

        std::string metricsBind = GetArg("-metricsbind", "");
        const char* metricsBindCstr = nullptr;
        if (!metricsBind.empty()) {
            metricsBindCstr = metricsBind.c_str();
        }

        bool debugMetrics = GetBoolArg("-debugmetrics", false);

        // Start up the metrics runtime. This spins off a Rust thread that runs
        // the Prometheus exporter. We just let this thread die at process end.
        LogPrintf("metrics thread start");
        if (!metrics_run(metricsBindCstr, vAllowCstr.data(), vAllowCstr.size(), prometheusPort, debugMetrics)) {
            return InitError(strprintf(_("Failed to start Prometheus metrics exporter")));
        }
    }

    // Expose binary metadata to metrics, using a single time series with value 1.
    // https://www.robustperception.io/exposing-the-software-version-to-prometheus
    MetricsIncrementCounter(
        "ycashd.build.info",
        "version", CLIENT_BUILD.c_str());

    if ((chainparams.NetworkIDString() != "regtest") &&
            GetBoolArg("-showmetrics", isatty(STDOUT_FILENO)) &&
            !fPrintToConsole && !GetBoolArg("-daemon", false)) {
        // Start the persistent metrics interface
        ConnectMetricsScreen();
        threadGroup.create_thread(
            boost::bind(&TraceThread<void (*)()>, "metrics-ui", &ThreadShowMetricsScreen)
        );
    }

    // Initialize Zcash circuit parameters
    ZC_LoadParams(chainparams);

    /* Start the RPC server already.  It will be started in "warmup" mode
     * and not really process calls already (but it will signify connections
     * that the server is there and will be ready later).  Warmup mode will
     * be disabled when initialisation is finished.
     */
    if (fServer)
    {
        uiInterface.InitMessage.connect(SetRPCWarmupStatus);
        if (!AppInitServers(threadGroup))
            return InitError(strprintf(_("Unable to start HTTP server. See %s for details."), GetDebugLogPath()));
    }

    int64_t nStart;

    // ********************************************************* Step 5: verify wallet database integrity
#ifdef ENABLE_WALLET
    if (!fDisableWallet) {
        if (!CWallet::Verify())
            return false;
    } // (!fDisableWallet)
#endif // ENABLE_WALLET
    // ********************************************************* Step 6: network initialization

    RegisterNodeSignals(GetNodeSignals());

    // sanitize comments per BIP-0014, format user agent and check total size
    std::vector<std::string> uacomments;
    for (std::string cmt : mapMultiArgs["-uacomment"])
    {
        if (cmt != SanitizeString(cmt, SAFE_CHARS_UA_COMMENT))
            return InitError(strprintf("User Agent comment (%s) contains unsafe characters.", cmt));
        uacomments.push_back(SanitizeString(cmt, SAFE_CHARS_UA_COMMENT));
    }
    strSubVersion = FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, uacomments);
    if (strSubVersion.size() > MAX_SUBVERSION_LENGTH) {
        return InitError(strprintf("Total length of network version string %i exceeds maximum of %i characters. Reduce the number and/or size of uacomments.",
            strSubVersion.size(), MAX_SUBVERSION_LENGTH));
    }

    if (mapArgs.count("-onlynet")) {
        std::set<enum Network> nets;
        for (const std::string& snet : mapMultiArgs["-onlynet"]) {
            enum Network net = ParseNetwork(snet);
            if (net == NET_UNROUTABLE)
                return InitError(strprintf(_("Unknown network specified in -onlynet: '%s'"), snet));
            nets.insert(net);
        }
        for (int n = 0; n < NET_MAX; n++) {
            enum Network net = (enum Network)n;
            if (!nets.count(net))
                SetLimited(net);
        }
    }

    if (mapArgs.count("-whitelist")) {
        for (const std::string& net : mapMultiArgs["-whitelist"]) {
            CSubNet subnet(net);
            if (!subnet.IsValid())
                return InitError(strprintf(_("Invalid netmask specified in -whitelist: '%s'"), net));
            CNode::AddWhitelistedRange(subnet);
        }
    }

    bool proxyRandomize = GetBoolArg("-proxyrandomize", DEFAULT_PROXYRANDOMIZE);
    // -proxy sets a proxy for all outgoing network traffic
    // -noproxy (or -proxy=0) as well as the empty string can be used to not set a proxy, this is the default
    std::string proxyArg = GetArg("-proxy", "");
    SetLimited(NET_TOR);
    if (proxyArg != "" && proxyArg != "0") {
        proxyType addrProxy = proxyType(CService(proxyArg, 9050), proxyRandomize);
        if (!addrProxy.IsValid())
            return InitError(strprintf(_("Invalid -proxy address: '%s'"), proxyArg));

        SetProxy(NET_IPV4, addrProxy);
        SetProxy(NET_IPV6, addrProxy);
        SetProxy(NET_TOR, addrProxy);
        SetNameProxy(addrProxy);
        SetLimited(NET_TOR, false); // by default, -proxy sets onion as reachable, unless -noonion later
    }

    // -onion can be used to set only a proxy for .onion, or override normal proxy for .onion addresses
    // -noonion (or -onion=0) disables connecting to .onion entirely
    // An empty string is used to not override the onion proxy (in which case it defaults to -proxy set above, or none)
    std::string onionArg = GetArg("-onion", "");
    if (onionArg != "") {
        if (onionArg == "0") { // Handle -noonion/-onion=0
            SetLimited(NET_TOR); // set onions as unreachable
        } else {
            proxyType addrOnion = proxyType(CService(onionArg, 9050), proxyRandomize);
            if (!addrOnion.IsValid())
                return InitError(strprintf(_("Invalid -onion address: '%s'"), onionArg));
            SetProxy(NET_TOR, addrOnion);
            SetLimited(NET_TOR, false);
        }
    }

    // see Step 2: parameter interactions for more information about these
    fListen = GetBoolArg("-listen", DEFAULT_LISTEN);
    fDiscover = GetBoolArg("-discover", true);
    fNameLookup = GetBoolArg("-dns", DEFAULT_NAME_LOOKUP);

    bool fBound = false;
    if (fListen) {
        if (mapArgs.count("-bind") || mapArgs.count("-whitebind")) {
            for (const std::string& strBind : mapMultiArgs["-bind"]) {
                CService addrBind;
                if (!Lookup(strBind.c_str(), addrBind, GetListenPort(), false))
                    return InitError(strprintf(_("Cannot resolve -bind address: '%s'"), strBind));
                fBound |= Bind(addrBind, (BF_EXPLICIT | BF_REPORT_ERROR));
            }
            for (const std::string& strBind : mapMultiArgs["-whitebind"]) {
                CService addrBind;
                if (!Lookup(strBind.c_str(), addrBind, 0, false))
                    return InitError(strprintf(_("Cannot resolve -whitebind address: '%s'"), strBind));
                if (addrBind.GetPort() == 0)
                    return InitError(strprintf(_("Need to specify a port with -whitebind: '%s'"), strBind));
                fBound |= Bind(addrBind, (BF_EXPLICIT | BF_REPORT_ERROR | BF_WHITELIST));
            }
        }
        else {
            struct in_addr inaddr_any;
            inaddr_any.s_addr = INADDR_ANY;
            fBound |= Bind(CService(in6addr_any, GetListenPort()), BF_NONE);
            fBound |= Bind(CService(inaddr_any, GetListenPort()), !fBound ? BF_REPORT_ERROR : BF_NONE);
        }
        if (!fBound)
            return InitError(_("Failed to listen on any port. Use -listen=0 if you want this."));
    }

    if (mapArgs.count("-externalip")) {
        for (const std::string& strAddr : mapMultiArgs["-externalip"]) {
            CService addrLocal(strAddr, GetListenPort(), fNameLookup);
            if (!addrLocal.IsValid())
                return InitError(strprintf(_("Cannot resolve -externalip address: '%s'"), strAddr));
            AddLocal(CService(strAddr, GetListenPort(), fNameLookup), LOCAL_MANUAL);
        }
    }

    for (const std::string& strDest : mapMultiArgs["-seednode"])
        AddOneShot(strDest);

#if ENABLE_ZMQ
    pzmqNotificationInterface = CZMQNotificationInterface::CreateWithArguments(mapArgs);

    if (pzmqNotificationInterface) {
        RegisterValidationInterface(pzmqNotificationInterface);
    }
#endif
    if (mapArgs.count("-maxuploadtarget")) {
        CNode::SetMaxOutboundTarget(
            chainparams.GetConsensus().nPostBlossomPowTargetSpacing,
            GetArg("-maxuploadtarget", DEFAULT_MAX_UPLOAD_TARGET)*1024*1024);
    }

    // ********************************************************* Step 7: load block chain

    fReindex = GetBoolArg("-reindex", false);
    bool fReindexChainState = GetBoolArg("-reindex-chainstate", false);

    fSkipScanPreFork = GetBoolArg("-skipscanprefork", DEFAULT_SKIP_SCAN_PRE_FORK);
    if (fSkipScanPreFork) {
        LogPrintf("The wallet will skip pre-fork blocks during rescan, as asked by -skipscanprefork option!\n");
    }

    nForceBirthday = GetArg("-forcebirthday", 0);
    if (nForceBirthday && nForceBirthday < Params().GenesisBlock().GetBlockTime()) {
        nForceBirthday = Params().GenesisBlock().GetBlockTime();
    }
    if (nForceBirthday) {
        LogPrintf("The wallet will use an alternative birthday timestamp %d during rescan, as asked by -forcebirthday option!\n", nForceBirthday);
    }

    fIgnoreSpam = GetBoolArg("-ignorespam", DEFAULT_IGNORE_SPAM);
    LogPrintf("Antispam filter is %s\n", fIgnoreSpam ? "enabled" : "disabled");

    nSpamOutputsLimit = GetArg("-spamoutputslimit", DEFAULT_SPAM_OUTPUTS_LIMIT);
    if (nSpamOutputsLimit < 3) {
        nSpamOutputsLimit = 3;
    }
    if (fIgnoreSpam) {
        LogPrintf("Transactions with >= %d shielded outputs would be considered spam\n", nSpamOutputsLimit);
    }

    fs::create_directories(GetDataDir() / "blocks");

    // cache size calculations
    int64_t nTotalCache = (GetArg("-dbcache", nDefaultDbCache) << 20);
    nTotalCache = std::max(nTotalCache, nMinDbCache << 20); // total cache cannot be less than nMinDbCache
    nTotalCache = std::min(nTotalCache, nMaxDbCache << 20); // total cache cannot be greater than nMaxDbcache
    int64_t nBlockTreeDBCache = nTotalCache / 8;
    if (nBlockTreeDBCache > (1 << 21) && !GetBoolArg("-txindex", DEFAULT_TXINDEX))
        nBlockTreeDBCache = (1 << 21); // block tree db cache shouldn't be larger than 2 MiB

    // https://github.com/bitpay/bitcoin/commit/c91d78b578a8700a45be936cb5bb0931df8f4b87#diff-c865a8939105e6350a50af02766291b7R1233
    int64_t nInsightExplorerDBCache = 0;
    if (GetBoolArg("-insightexplorer", false) && !GetBoolArg("-txindex", false)) {
        return InitError(_("-insightexplorer requires -txindex."));
    }
    // The database holds the address index too, which -lightwalletd alone turns on
    // (fAddressIndex, LoadBlockIndexDB / InitBlockIndex): open it for either flag, as
    // upstream's address index in the block tree is there for either.
    if (GetBoolArg("-insightexplorer", false) || GetBoolArg("-lightwalletd", false)) {
        // The insight-explorer indexes live in their own leveldb instance
        // (see CInsightExplorerDB). Carve half of the remaining cache for
        // it: bulk writes per connected block plus range-scan reads from
        // getaddress* / getspent* RPCs are very different from the block
        // tree's random-point read pattern, and giving each its own cache
        // avoids contention. The split is hidden behind `-dbcache-insight`
        // (in MiB) for operators with unusual workloads.
        nInsightExplorerDBCache = (nTotalCache - nBlockTreeDBCache) / 2;
        int64_t nInsightExplorerDBCacheArg = GetArg("-dbcache-insight", 0) << 20;
        if (nInsightExplorerDBCacheArg > 0) {
            // The insight cache is carved out of -dbcache after the block tree
            // cache. It must leave room for the coin DB and in-memory UTXO
            // caches; otherwise the remaining budget goes negative and, since
            // nCoinCacheUsage is unsigned, underflows to a huge bogus value
            // (disabling cache-pressure flushes -> unbounded coins cache). Reject
            // an over-subscribed request instead of silently miscomputing.
            int64_t nAvailableForInsight = nTotalCache - nBlockTreeDBCache - (nMinDbCache << 20);
            if (nInsightExplorerDBCacheArg > nAvailableForInsight) {
                return InitError(strprintf(_(
                    "-dbcache-insight=%d MiB does not fit within -dbcache=%d MiB "
                    "(block tree cache takes %d MiB, and room must remain for the "
                    "chain state and UTXO caches). Increase -dbcache or lower -dbcache-insight."),
                    nInsightExplorerDBCacheArg >> 20, nTotalCache >> 20, nBlockTreeDBCache >> 20));
            }
            nInsightExplorerDBCache = nInsightExplorerDBCacheArg;
        }
    }
    nTotalCache -= nBlockTreeDBCache;
    nTotalCache -= nInsightExplorerDBCache;
    int64_t nCoinDBCache = std::min(nTotalCache / 2, (nTotalCache / 4) + (1 << 23)); // use 25%-50% of the remainder for disk cache
    nTotalCache -= nCoinDBCache;
    nCoinCacheUsage = nTotalCache; // the rest goes to in-memory cache
    LogPrintf("Cache configuration:\n");
    LogPrintf("* Using %.1fMiB for block index database\n", nBlockTreeDBCache * (1.0 / 1024 / 1024));
    if (nInsightExplorerDBCache > 0)
        LogPrintf("* Using %.1fMiB for insight explorer index database\n", nInsightExplorerDBCache * (1.0 / 1024 / 1024));
    LogPrintf("* Using %.1fMiB for chain state database\n", nCoinDBCache * (1.0 / 1024 / 1024));
    LogPrintf("* Using %.1fMiB for in-memory UTXO set\n", nCoinCacheUsage * (1.0 / 1024 / 1024));

    bool clearWitnessCaches = false;

    bool fLoaded = false;
    while (!fLoaded) {
        bool fReset = fReindex;
        std::string strLoadError;

        uiInterface.InitMessage(_("Loading block index..."));

        nStart = GetTimeMillis();
        do {
            try {
                UnloadBlockIndex();
                delete pcoinsTip;
                delete pcoinsdbview;
                delete pcoinscatcher;
                delete pblocktree;
                delete pinsightExplorerDB;
                pinsightExplorerDB = NULL;

                pblocktree = new CBlockTreeDB(nBlockTreeDBCache, false, fReindex);
                // Either rebuild connects every block again, which writes the whole index. Read here: LoadBlockIndex sets
                // fReindex when it resumes an interrupted -reindex, which wipes nothing.
                const bool fNewInsightExplorerDB = fReindex || fReindexChainState;
                if (nInsightExplorerDBCache > 0) {
                    pinsightExplorerDB = new CInsightExplorerDB(nInsightExplorerDBCache, false, fNewInsightExplorerDB);
                }
                pcoinsdbview = new CCoinsViewDB(nCoinDBCache, false, fReindex || fReindexChainState);
                pcoinscatcher = new CCoinsViewErrorCatcher(pcoinsdbview);
                pcoinsTip = new CCoinsViewCache(pcoinscatcher);

                if (fReindex) {
                    pblocktree->WriteReindexing(true);
                    //If we're reindexing in prune mode, wipe away unusable block files and all undo data files
                    if (fPruneMode)
                        CleanupBlockRevFiles();
                }
                // Yugen: a stale pool state file accepted above under -reindex or -reindex-chainstate is set
                // aside only now, with the data directory locked, the reindex recorded and the coins wiped.
                if ((fReindex || fReindexChainState) && yugen::StaleStateFile()) yugen::SetStaleStateFileAside();

                if (!LoadBlockIndex()) {
                    strLoadError = _("Error loading block database");
                    break;
                }

                // If the loaded chain has a wrong genesis, bail out immediately
                // (we're likely using a testnet datadir, or the other way around).
                if (!mapBlockIndex.empty() && mapBlockIndex.count(chainparams.GetConsensus().hashGenesisBlock) == 0)
                    return InitError(_("Incorrect or no genesis block found. Wrong datadir for network?"));

                // A database built with -insightexplorer or -lightwalletd turns the address index on (LoadBlockIndexDB),
                // which lives in the insight database, open only with either option. Refuse here: under
                // -reindex-chainstate InitBlockIndex connects the genesis block before the option checks below.
                if (fAddressIndex && !pinsightExplorerDB) {
                    strLoadError = fTimestampIndex
                        ? _("You need to rebuild the database using -reindex to change -insightexplorer")
                        : _("You need to rebuild the database using -reindex to change -lightwalletd");
                    break;
                }

                // Index rows of blocks connected or disconnected after the last chainstate flush (a kill) are
                // undone to match the loaded chainstate, before any block connects.
                if (pinsightExplorerDB) {
                    LOCK(cs_main);
                    size_t nUndone = 0;
                    if (!pinsightExplorerDB->ReconcileIndexJournal([](const uint256& hash) {
                            auto mi = mapBlockIndex.find(hash);
                            return mi != mapBlockIndex.end() && mi->second && chainActive.Contains(mi->second);
                        }, nUndone)) {
                        strLoadError = _("Error loading block database");
                        break;
                    }
                    if (nUndone > 0) LogPrintf("Undid %u index journal entries the chainstate does not match\n", nUndone);
                }

                // Initialize the block index (no-op if non-empty database was already loaded)
                if (!InitBlockIndex(chainparams)) {
                    strLoadError = _("Error initializing block database");
                    break;
                }

                // Check for changed -txindex state
                if (fTxIndex != GetBoolArg("-txindex", DEFAULT_TXINDEX)) {
                    // TODO: Recommend `-reindex-chainstate` instead of
                    //      `-reindex` after #5964 and/or #5977 are fixed.
                    strLoadError = _("You need to rebuild the database using -reindex to change -txindex");
                    break;
                }

                // Check for changed -insightexplorer state.
                //
                // The insightexplorer flag now lives in CInsightExplorerDB
                // (since the indexes were moved out of pblocktree). When the
                // current run has -insightexplorer on, the flag is read from
                // pinsightExplorerDB. When off, fall back to pblocktree to
                // pick up the legacy location.
                //
                // Migration: if the current run has -insightexplorer on but
                // pinsightExplorerDB has no flag (freshly-created empty DB)
                // while pblocktree's legacy flag is set, the user is
                // upgrading from a version that stored insight indexes in
                // pblocktree. Demand a reindex so the new DB is populated;
                // the legacy entries in pblocktree are now dead weight that
                // a full reindex will leave behind to be cleaned up next
                // time pblocktree compacts (or the user can wipe blocks/
                // index/ as part of the reindex).
                bool fInsightExplorerPreviouslySet = false;
                bool fInsightExplorerInLegacyDB = false;
                pblocktree->ReadFlag("insightexplorer", fInsightExplorerInLegacyDB);
                if (pinsightExplorerDB) {
                    if (!pinsightExplorerDB->ReadFlag("insightexplorer", fInsightExplorerPreviouslySet)) {
                        if (fInsightExplorerInLegacyDB) {
                            strLoadError = _(
                                "Insight explorer indexes have moved to a separate database. "
                                "You need to rebuild using -reindex.");
                            break;
                        }
                    }
                } else {
                    fInsightExplorerPreviouslySet = fInsightExplorerInLegacyDB;
                }
                if (fExperimentalInsightExplorer != fInsightExplorerPreviouslySet) {
                    strLoadError = _("You need to rebuild the database using -reindex to change -insightexplorer");
                    break;
                }

                // Check for changed -lightwalletd state
                bool fLightWalletdPreviouslySet = false;
                pblocktree->ReadFlag("lightwalletd", fLightWalletdPreviouslySet);
                if (fExperimentalLightWalletd != fLightWalletdPreviouslySet) {
                    strLoadError = _("You need to rebuild the database using -reindex to change -lightwalletd");
                    break;
                }

                // A node that ran without the insight database has a hole in it, unless its chain is where it was.
                {
                    LOCK(cs_main);
                    const CBlockIndex* tip = chainActive.Tip();
                    uint256 stop;
                    const bool fStopped = pblocktree->ReadInsightIndexStop(stop);
                    if (!pinsightExplorerDB) {
                        if (!fStopped) pblocktree->WriteInsightIndexStop(tip ? tip->GetBlockHash() : uint256());
                    } else {
                        bool fComplete = !fStopped || fNewInsightExplorerDB || (tip && tip->GetBlockHash() == stop);
                        // Look for the blocks too: releases up to 6.25.0-beta6 record no stop, and an older copy of the
                        // insight database may have been put back. -lightwalletd alone writes no timestamp rows.
                        if (fComplete && fExperimentalInsightExplorer) {
                            const int64_t nCheckStart = GetTimeMillis();
                            fComplete = pinsightExplorerDB->HasEveryBlock(chainActive);
                            LogPrintf("init: insight index checked for every block in %dms\n", GetTimeMillis() - nCheckStart);
                        }
                        if (!fComplete) {
                            strLoadError = _("The address index lacks blocks of the chain, or may lack them. "
                                             "You need to rebuild the database using -reindex or -reindex-chainstate. "
                                             "The node still starts without -insightexplorer");
                            break;
                        }
                        if (fStopped) pblocktree->EraseInsightIndexStop();
                    }
                }

                // Check for changed -prune state.  What we are concerned about is a user who has pruned blocks
                // in the past, but is now trying to run unpruned.
                if (fHavePruned && !fPruneMode) {
                    strLoadError = _("You need to rebuild the database using -reindex to go back to unpruned mode.  This will redownload the entire blockchain");
                    break;
                }

                // The vault prune floor (replaces the 01/N-1 refusal): a pruned datadir must hold the block and undo
                // data of every active-chain block from VaultPruneFloor, which the vault and YED replays read
                // (LoadBlockIndexDB has already checked that each blk file is present; this checks the rev files).
                if (fHavePruned && !fReindex) {
                    LOCK(cs_main);
                    const int nFloor = VaultPruneFloor(chainparams.GetConsensus());
                    int nMissing = -1;
                    std::set<int> setFilesChecked;
                    for (int h = std::max(1, nFloor); nFloor >= 0 && h <= chainActive.Height(); h++) {
                        const CBlockIndex* pindex = chainActive[h];
                        if ((pindex->nStatus & BLOCK_HAVE_DATA) == 0 || (pindex->nStatus & BLOCK_HAVE_UNDO) == 0 ||
                            (setFilesChecked.insert(pindex->nFile).second && !fs::exists(GetBlockPosFilename(pindex->GetUndoPos(), "rev")))) {
                            nMissing = h;
                            break;
                        }
                    }
                    if (nMissing >= 0) {
                        strLoadError = strprintf(_("The block or undo data of block %d is missing, but this pruned node must keep every block from height %d "
                                                   "(%u below the vault activation height): the vault and Yellowback databases are rebuilt from them. "
                                                   "Restart with -reindex to re-download the block chain"),
                                                 nMissing, nFloor, MIN_BLOCKS_TO_KEEP);
                        break;
                    }
                }

                if (!fReindex && chainActive.Tip() != NULL) {
                    uiInterface.InitMessage(_("Rewinding blocks if needed..."));
                    if (!RewindBlockIndex(chainparams, clearWitnessCaches)) {
                        strLoadError = _("Unable to rewind the database to a pre-upgrade state. You will need to redownload the blockchain");
                        break;
                    }
                }

                // The PQREADY coinbase rule's two heights are no upgrades (no branch ID), so the rewind
                // above does not see a change of either. The block tree records the heights the chain
                // was validated under, with the height from which Falcon is active (check 2 of the rule
                // reads it; scheme review N-1); where one differs and a block at or above the smaller of
                // the old and the new height is in the active chain, that block was checked under another
                // rule: refuse, and name -reindex. A reindex validates every block again and records the
                // new heights. Not a consensus rule (doc/pqready.md, "Changed heights").
                {
                    const Consensus::Params& consensus = chainparams.GetConsensus();
                    const int never = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
                    // Falcon as check 2 reads it: active from max(pqFalconHeight, PQREADY's height).
                    const int pqreadyHeight = consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight;
                    const int falconNow = consensus.pqFalconHeight == never || pqreadyHeight == never
                                              ? never : std::max(consensus.pqFalconHeight, pqreadyHeight);
                    int stored1 = never, stored2 = never;
                    std::optional<int> storedFalcon;
                    // No record: a datadir of a build without this guard, read as "neither height".
                    const bool recorded = pblocktree->ReadPQCoinbaseHeights(stored1, stored2, storedFalcon);
                    // Falcon matters only from step 1 (check 2), and only when it was recorded.
                    const int step1Low = stored1 == never ? consensus.nPQCoinbaseHeight
                                         : consensus.nPQCoinbaseHeight == never ? stored1
                                         : std::min(stored1, consensus.nPQCoinbaseHeight);
                    const bool falconChanged = storedFalcon.has_value() && *storedFalcon != falconNow && step1Low != never;
                    const bool changed = stored1 != consensus.nPQCoinbaseHeight || stored2 != consensus.nPQCoinbaseOnlyHeight || falconChanged;
                    // The highest block this node has accepted: the tip, or a block with data beyond or
                    // beside it (accepted, so tested against the step 2 rule, and not yet connected; all
                    // of them under -reindex-chainstate). None under -reindex.
                    int tipHeight = 0;
                    if (!fReindex && changed) {
                        LOCK(cs_main);
                        tipHeight = std::max(chainActive.Height(), 0);
                        for (const auto& entry : mapBlockIndex)
                            if (entry.second->nStatus & BLOCK_HAVE_DATA) tipHeight = std::max(tipHeight, entry.second->nHeight);
                    }
                    const auto lowOf = [&](int was, int now) {
                        return was == never ? now : now == never ? was : std::min(was, now);
                    };
                    const auto changedBelowTip = [&](int was, int now) {
                        if (was == now) return false;
                        return tipHeight >= std::max(lowOf(was, now), 1);   // the genesis block is under neither step
                    };
                    const bool falconBelowTip = falconChanged &&
                        tipHeight >= std::max({lowOf(*storedFalcon, falconNow), step1Low, 1});
                    if (changedBelowTip(stored1, consensus.nPQCoinbaseHeight) || changedBelowTip(stored2, consensus.nPQCoinbaseOnlyHeight) ||
                        falconBelowTip) {
                        const auto name = [&](int h) { return h == never ? std::string("none") : strprintf("%d", h); };
                        if (!recorded) {
                            strLoadError = strprintf(_("This node's block database has no record of the heights of the post-quantum coinbase rule "
                                                       "(it was written by a release without the rule), and its chain (height %d) reaches them "
                                                       "(step 1: %s; step 2: %s), so its blocks there were not validated under the rule. "
                                                       "You need to rebuild the database using -reindex"),
                                                     tipHeight, name(consensus.nPQCoinbaseHeight), name(consensus.nPQCoinbaseOnlyHeight));
                        } else {
                            strLoadError = strprintf(_("The heights of the post-quantum coinbase rule have changed (step 1: %s, was %s; step 2: %s, was %s; "
                                                       "Falcon: %s, was %s) and this node's chain (height %d) has blocks validated under the old ones. "
                                                       "You need to rebuild the database using -reindex"),
                                                     name(consensus.nPQCoinbaseHeight), name(stored1),
                                                     name(consensus.nPQCoinbaseOnlyHeight), name(stored2),
                                                     name(falconNow), storedFalcon ? name(*storedFalcon) : std::string("not recorded"), tipHeight);
                        }
                        break;
                    }
                    // Written when it differs, or to add the Falcon height to a record without it. A datadir with no
                    // record on a network with neither step height (every public network) gets none: nothing to guard.
                    const bool write = recorded ? (changed || !storedFalcon.has_value())
                                                : (consensus.nPQCoinbaseHeight != never || consensus.nPQCoinbaseOnlyHeight != never);
                    if (write && !pblocktree->WritePQCoinbaseHeights(consensus.nPQCoinbaseHeight, consensus.nPQCoinbaseOnlyHeight, falconNow)) {
                        strLoadError = _("Error writing the post-quantum coinbase heights to the block database");
                        break;
                    }
                }

                // Sapling no-deposit's height, guarded the same way: no upgrade, so the rewind above does
                // not see a change of it. Where the recorded height differs and the chain reaches the smaller
                // of the two, refuse and name -reindex. Not a consensus rule (doc/yugen-node.md).
                {
                    const int never = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
                    const int ndNow = chainparams.GetConsensus().nSaplingNoDepositHeight;
                    int ndStored = never, ndOldKey = never;
                    if (pblocktree->SaplingNoDepositHeightsDiffer(ndStored, ndOldKey)) {
                        const auto name = [&](int h) { return h == never ? std::string("none") : strprintf("%d", h); };
                        strLoadError = strprintf(_("This node's block database has two different records of the Sapling no-deposit height "
                                                   "(%s, and %s written by a release up to 6.25.0-beta6), so its blocks may have been "
                                                   "validated under either. You need to rebuild the database using -reindex"),
                                                 name(ndStored), name(ndOldKey));
                        break;
                    }
                    ndStored = never;
                    bool fromOldKey = false;
                    const bool recorded = pblocktree->ReadSaplingNoDepositHeight(ndStored, fromOldKey);
                    if (ndStored != ndNow && !fReindex) {
                        int tipHeight;
                        {
                            LOCK(cs_main);
                            tipHeight = std::max(chainActive.Height(), 0);
                            for (const auto& entry : mapBlockIndex)
                                if (entry.second->nStatus & BLOCK_HAVE_DATA) tipHeight = std::max(tipHeight, entry.second->nHeight);
                        }
                        const int low = ndStored == never ? ndNow : ndNow == never ? ndStored : std::min(ndStored, ndNow);
                        if (tipHeight >= std::max(low, 1)) {
                            const auto name = [&](int h) { return h == never ? std::string("none") : strprintf("%d", h); };
                            strLoadError = recorded
                                ? strprintf(_("The Sapling no-deposit height has changed (%s, was %s) and this node's chain (height %d) "
                                              "has blocks validated under the old one. You need to rebuild the database using -reindex"),
                                            name(ndNow), name(ndStored), tipHeight)
                                : strprintf(_("This node's block database has no record of the Sapling no-deposit height (it was written "
                                              "by a release without the rule), and its chain (height %d) reaches it (%s), so its blocks there "
                                              "were not validated under the rule. You need to rebuild the database using -reindex"),
                                            tipHeight, name(ndNow));
                            break;
                        }
                    }
                    // Written when it differs, or when it was read from the key of releases up to 6.25.0-beta6; a datadir
                    // with no record on a network with no height gets none.
                    if ((ndStored != ndNow || fromOldKey) && !pblocktree->WriteSaplingNoDepositHeight(ndNow)) {
                        strLoadError = _("Error writing the Sapling no-deposit height to the block database");
                        break;
                    }
                }

                uiInterface.InitMessage(_("Verifying blocks..."));
                if (fHavePruned && GetArg("-checkblocks", DEFAULT_CHECKBLOCKS) > MIN_BLOCKS_TO_KEEP) {
                    LogPrintf("Prune: pruned datadir may not have more than %d blocks; -checkblocks=%d may fail\n",
                        MIN_BLOCKS_TO_KEEP, GetArg("-checkblocks", DEFAULT_CHECKBLOCKS));
                }

                {
                    LOCK(cs_main);
                    CBlockIndex* tip = chainActive.Tip();
                    if (tip && tip->nTime > GetTime() + 2 * 60 * 60) {
                        strLoadError = _("The block database contains a block which appears to be from the future. "
                                "This may be due to your computer's date and time being set incorrectly. "
                                "Only rebuild the block database if you are sure that your computer's date and time are correct");
                        break;
                    }
                }

                if (!CVerifyDB().VerifyDB(chainparams, pcoinsdbview, GetArg("-checklevel", DEFAULT_CHECKLEVEL),
                              GetArg("-checkblocks", DEFAULT_CHECKBLOCKS))) {
                    strLoadError = _("Corrupted block database detected");
                    break;
                }

                // Once per insight database: the address unspent index may list coins that are spent
                // (CInsightExplorerDB::EraseSpentAddressUnspentIndex). A rebuild from genesis has no coins
                // to compare with yet; the start after it does the check.
                bool fUnspentIndexChecked = false;
                if (fAddressIndex && !fReindex && !fReindexChainState && chainActive.Tip() != NULL &&
                    !(pinsightExplorerDB->ReadFlag("unspentindexchecked", fUnspentIndexChecked) && fUnspentIndexChecked)) {
                    LOCK(cs_main);
                    uiInterface.InitMessage(_("Checking the address index..."));
                    const int64_t nCheckStart = GetTimeMillis();
                    size_t nErased = 0;
                    FlushStateToDisk();
                    if (pinsightExplorerDB->EraseSpentAddressUnspentIndex(*pcoinsdbview, ShutdownRequested, nErased)) {
                        pinsightExplorerDB->WriteFlag("unspentindexchecked", true);
                        LogPrintf("init: address unspent index checked in %dms, %u rows of spent coins erased\n",
                                  GetTimeMillis() - nCheckStart, nErased);
                    } else if (!ShutdownRequested()) {
                        strLoadError = _("Error checking the address index");
                        break;
                    }
                }

                if (fExperimentalLightWalletd) {
                    LOCK(cs_main);

                    SaplingMerkleTree sapling_tree;
                    OrchardMerkleFrontier orchard_tree;
                    assert(pcoinsdbview->GetSaplingAnchorAt(pcoinsdbview->GetBestAnchor(SAPLING), sapling_tree));
                    assert(pcoinsdbview->GetOrchardAnchorAt(pcoinsdbview->GetBestAnchor(ORCHARD), orchard_tree));

                    if (pcoinsdbview->CurrentSubtreeIndex(SAPLING) != sapling_tree.current_subtree_index()) {
                        uiInterface.InitMessage(_("Regenerating subtrees for Sapling..."));
                        LogPrintf("init: the complete subtree database for Sapling needs to be migrated. Starting RegenerateSubtrees...\n");
                        struct timeval tv_start, tv_end;
                        float elapsed;
                        gettimeofday(&tv_start, 0);
                        if (!RegenerateSubtrees(SAPLING, chainparams.GetConsensus())) {
                            strLoadError = _("Error migrating subtree database for Sapling");
                            break;
                        }
                        gettimeofday(&tv_end, 0);
                        elapsed = float(tv_end.tv_sec-tv_start.tv_sec) + (tv_end.tv_usec-tv_start.tv_usec)/float(1000000);
                        LogPrintf("init: Sapling subtree database migrated in %f seconds\n", elapsed);
                    }

                    if (pcoinsdbview->CurrentSubtreeIndex(ORCHARD) != orchard_tree.current_subtree_index()) {
                        uiInterface.InitMessage(_("Regenerating subtrees for Orchard..."));
                        LogPrintf("init: the complete subtree database for Orchard needs to be migrated. Starting RegenerateSubtrees...\n");
                        struct timeval tv_start, tv_end;
                        float elapsed;
                        gettimeofday(&tv_start, 0);
                        if (!RegenerateSubtrees(ORCHARD, chainparams.GetConsensus())) {
                            strLoadError = _("Error migrating subtree database for Orchard");
                            break;
                        }
                        gettimeofday(&tv_end, 0);
                        elapsed = float(tv_end.tv_sec-tv_start.tv_sec) + (tv_end.tv_usec-tv_start.tv_usec)/float(1000000);
                        LogPrintf("init: Orchard subtree database migrated in %f seconds\n", elapsed);
                    }
                }
            } catch (const std::exception& e) {
                if (fDebug) LogPrintf("%s\n", e.what());
                strLoadError = _("Error opening block database");
                break;
            }

            fLoaded = true;
        } while(false);

        if (!fLoaded) {
            // first suggest a reindex
            if (!fReset) {
                bool fRet = uiInterface.ThreadSafeQuestion(
                    strLoadError + ".\n\n" + _("Do you want to rebuild the block database now?"),
                    // TODO: Recommend `-reindex or -reindex-chainstate` after
                    //       #5964 and/or #5977 are fixed.
                    strLoadError + ".\nPlease restart with -reindex to recover.",
                    "", CClientUIInterface::MSG_ERROR | CClientUIInterface::BTN_ABORT);
                if (fRet) {
                    fReindex = true;
                    fRequestShutdown = false;
                } else {
                    LogPrintf("Aborted block database rebuild. Exiting.\n");
                    return false;
                }
            } else {
                return InitError(strLoadError);
            }
        }
    }

    // As LoadBlockIndex can take several minutes, it's possible the user
    // requested to kill the GUI during the last operation. If so, exit.
    // As the program has not fully started yet, Shutdown() is possibly overkill.
    if (fRequestShutdown)
    {
        LogPrintf("Shutdown requested. Exiting.\n");
        return false;
    }
    LogPrintf(" block index %15dms\n", GetTimeMillis() - nStart);

    // The vault primitive's set-state database (docs/plans/yellowback-upgrade-plan.md U-18), on
    // every node: empty until UPGRADE_VAULT activates, wiped by -reindex (and, on 6.20.0, by
    // -reindex-chainstate, which rebuilds the chainstate from genesis), and reconciled with
    // chainActive here (disconnect off-chain blocks by its own undo, replay the rest from disk)
    // before anything else can connect a block.
    vault::g_vaultdb = new vault::VaultDB(GetDataDir() / "vaults", 1 << 22, false, fReindex || fReindexChainState);
    {
        LOCK(cs_main);
        std::string vaultErr;
        bool vaultInterrupted = false;
        if (!fReindex && !fReindexChainState && !vault::Reconcile(chainparams, vaultErr, ShutdownRequested, &vaultInterrupted)) {
            if (vaultInterrupted) {
                LogPrintf("Shutdown requested. Exiting.\n");
                return false;
            }
            return InitError(vaultErr + ". " + _("Restart with -reindex to rebuild the vault database."));
        }
        // The invariant audit (cf. DigiByte v9.26.7 19c8b1c272): every set's lockedValue against its unspent V outputs.
        std::vector<std::string> vaultMismatches = vault::AuditLockedValue(*vault::g_vaultdb);
        for (const std::string& m : vaultMismatches) LogPrintf("vault: invariant audit: %s\n", m);
        if (!vaultMismatches.empty()) {
            return InitError(strprintf("vault: the set-state database fails its invariant audit (%s). ", vaultMismatches.front()) +
                             _("Restart with -reindex to rebuild the vault database."));
        }
    }

    // The transparent value pools by address type (beta3 item 2, valuepools.h): a node-side index, wiped by -reindex
    // and -reindex-chainstate, filled here once from the block and undo files (from the compiled seed at the
    // chain-supply checkpoint where the network has one) before the node connects a block; never a reason to stop,
    // except a record that contradicts the compiled seed.
    valuepools::Open(GetDataDir() / "blocks" / "valuepools", fReindex || fReindexChainState);
    {
        LOCK(cs_main);
        // Coins of the new post-quantum forms made by a release without them (beta7 IN-12): before the fill.
        FlushStateToDisk();
        valuepools::CatchUpForms(chainparams, [](const auto& visit) { return pcoinsdbview->ForEachCoins(visit); }, ShutdownRequested);
        std::string valuePoolsErr;
        if (!valuepools::Fill(chainparams, ShutdownRequested, valuePoolsErr)) {
            return InitError(valuePoolsErr);
        }
    }

    // ********************************************************* Step 8: load wallet
#ifdef ENABLE_WALLET
    if (fDisableWallet) {
        pwalletMain = NULL;
        LogPrintf("Wallet disabled!\n");
    } else {
        CWallet::InitLoadWallet(chainparams, clearWitnessCaches || fReindex);
        if (!pwalletMain)
            return false;
        // beta2 item 32, H6 from the wallet side: a wallet that has held YED carries the "yedheld" marker. Where
        // Yellowback is not live there is no index to rebuild its YED coin locks from (a copied wallet.dat, a fresh
        // datadir), so an ordinary send could burn them. -yellowback=0 given explicitly is the same acknowledgement as H6's.
        if (pwalletMain->IsYedHeld() && !yellowback::g_yellowbackLive) {
            if (!(mapArgs.count("-yellowback") && !GetBoolArg("-yellowback", true))) {
                return InitError(_("This wallet has held YED, but Yellowback is not live with these options, so its YED outputs cannot be locked. "
                                   "Start with the network's attestor set (regtest -yellowbackattestorset) to keep those outputs locked, "
                                   "or with -yellowback=0 to acknowledge that they are spendable as plain YEC."));
            }
            const std::string heldWarning = _("This wallet has held YED and Yellowback is not live (-yellowback=0): its YED outputs are not locked, "
                                              "and any send that spends one destroys the YED it carries.");
            InitWarning(heldWarning);
            // The acknowledgement may sit in the config file, so the warning also stays visible for the life of the
            // process: getinfo "errors" (the misc warning) and getwalletinfo "yed_unlocked".
            SetMiscWarning(heldWarning, GetTime());
        }
    }
    if (pwalletMain) {
        // Beta4 (item 2b): a restore whose start-up scan reached the tip of a chain no block extends completes once the
        // node stays at its header tip with peers (CWallet::MaybeCompleteRestore).
        scheduler.scheduleEvery([] { if (pwalletMain) pwalletMain->MaybeCompleteRestore(); }, 5);
    }
#else // ENABLE_WALLET
    LogPrintf("No wallet support compiled in!\n");
#endif // !ENABLE_WALLET

#ifdef ENABLE_MINING
 #ifndef ENABLE_WALLET
    if (GetBoolArg("-minetolocalwallet", false)) {
        return InitError(_("Ycash was not built with wallet support. Set -minetolocalwallet=0 to use -mineraddress, or rebuild Ycash with wallet support."));
    }
    if (GetArg("-mineraddress", "").empty() && GetBoolArg("-gen", false)) {
        return InitError(_("Ycash was not built with wallet support. Set -mineraddress, or rebuild Ycash with wallet support."));
    }
 #endif // !ENABLE_WALLET

 #ifdef ENABLE_WALLET
    // The built-in miner resolves its address again when the wallet is locked or unlocked (MinerAddressRefreshGate).
    if (pwalletMain) pwalletMain->NotifyStatusChanged.connect([](CCryptoKeyStore*) { NotifyMinerWalletStatusChanged(); });
 #endif // ENABLE_WALLET

    if (mapArgs.count("-mineraddress")) {
 #ifdef ENABLE_WALLET
        bool minerAddressInLocalWallet = false;
        if (pwalletMain) {
            KeyIO keyIO(chainparams);
            auto zaddr = keyIO.DecodePaymentAddress(mapArgs["-mineraddress"]);
            // A post-quantum -mineraddress (the PQREADY coinbase rule) is no PaymentAddress: ask the keystore.
            const CTxDestination pqMinerDest = keyIO.DecodeDestination(mapArgs["-mineraddress"]);
            if (!zaddr.has_value() && IsPQKeyDestination(pqMinerDest)) {
                LOCK(pwalletMain->cs_wallet);
                minerAddressInLocalWallet = ::IsMine(*pwalletMain, pqMinerDest) != ISMINE_NO;
            } else {
            if (!zaddr.has_value()) {
                return InitError(_("-mineraddress is not a valid " PACKAGE_NAME " address."));
            }
            auto ztxoSelector = pwalletMain->ZTXOSelectorForAddress(
                    zaddr.value(),
                    true,
                    TransparentCoinbasePolicy::Allow,
                    std::nullopt);
            minerAddressInLocalWallet = ztxoSelector.has_value();
            }
        }
        if (GetBoolArg("-minetolocalwallet", true) && !minerAddressInLocalWallet) {
            return InitError(_("-mineraddress is not in the local wallet. Either use a local address, or set -minetolocalwallet=0"));
        }
 #endif // ENABLE_WALLET

        // The PQREADY coinbase rule, step 2: where the next block is already under it, a -mineraddress
        // that is not post-quantum can never be paid again; say so now rather than at the first template.
        {
            int nNextHeight;
            {
                LOCK(cs_main);
                nNextHeight = chainActive.Height() + 1;
            }
            KeyIO keyIO(chainparams);
            if (IsPQCoinbaseStep2Active(chainparams.GetConsensus(), nNextHeight) &&
                !IsPQKeyDestination(keyIO.DecodeDestination(mapArgs["-mineraddress"]))) {
                return InitError(strprintf(
                    _("Invalid address for -mineraddress=<addr>: '%s' (from height %d a coinbase pays post-quantum addresses only; set a post-quantum address)"),
                    mapArgs["-mineraddress"], chainparams.GetConsensus().nPQCoinbaseOnlyHeight));
            }
            // Below it: the node starts, and says once what has to change before that height.
            if (chainparams.GetConsensus().nPQCoinbaseOnlyHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT &&
                !IsPQKeyDestination(keyIO.DecodeDestination(mapArgs["-mineraddress"]))) {
                LogPrintf("Warning: -mineraddress is not a post-quantum address. From height %d a coinbase pays post-quantum addresses only "
                          "and this node will build no block template; a post-quantum -mineraddress is accepted now (next block %d)\n",
                          chainparams.GetConsensus().nPQCoinbaseOnlyHeight, nNextHeight);
            }
            // A post-quantum -mineraddress that the next block cannot pay yet: the node starts, and every template
            // is refused by name until the height (PQCoinbaseMinerAddressRefusal). Say so once now (scheme review N-3).
            const CTxDestination minerDest = keyIO.DecodeDestination(mapArgs["-mineraddress"]);
            if (const CPQKeyID* pqMiner = std::get_if<CPQKeyID>(&minerDest)) {
                const Consensus::Params& consensus = chainparams.GetConsensus();
                const int pqreadyHeight = consensus.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight;
                if (!consensus.NetworkUpgradeActive(nNextHeight, Consensus::UPGRADE_PQREADY)) {
                    LogPrintf("Warning: -mineraddress is a post-quantum address, which a coinbase pays from height %d (the PQREADY "
                              "upgrade); until then this node builds no block template (next block %d)\n", pqreadyHeight, nNextHeight);
                } else if (pqMiner->scheme == pq::SCHEME_FN_DSA_512 && !IsPQFalconActive(consensus, nNextHeight)) {
                    LogPrintf("Warning: -mineraddress is an FN-DSA-512 address, and that signature scheme is active from height %d; "
                              "until then this node builds no block template (next block %d). An SLH-DSA-SHA2-128s address "
                              "(`getnewaddress pqslh`) is paid now\n",
                              std::max(consensus.pqFalconHeight, pqreadyHeight), nNextHeight);
                }
            }
        }

        // This is leveraging the fact that boost::signals2 executes connected
        // handlers in-order. Further up, the wallet is connected to this signal
        // if the wallet is enabled. The wallet's AddressForMining handler does
        // nothing if -mineraddress is set, and GetMinerAddress() does nothing
        // if -mineraddress is not set (or set to an address that is not valid
        // for mining).
        //
        // The upshot is that when AddressForMining(address) is called:
        // - If -mineraddress is set (whether or not the wallet is enabled), the
        //   argument is set to -mineraddress.
        // - If the wallet is enabled and -mineraddress is not set, the argument
        //   is set to a wallet address.
        // - If the wallet is disabled and -mineraddress is not set, the
        //   argument is not modified; in practice this means it is empty, and
        //   GenerateBitcoins() returns an error.
        GetMainSignals().AddressForMining.connect(GetMinerAddress);
    }
#endif // ENABLE_MINING

    // Yellowback index (plan §4.3, V2): constructed after RewindBlockIndex and VerifyDB have run
    // (neither touches it), synced to chainActive and configured, all before the notifier thread
    // (Step 8) and ThreadImport (Step 10). The ConnectBlock /
    // DisconnectBlock hooks in main.cpp keep it at the tip from here on; the subscriber below
    // only reconciles wallet coin locks.
    if (yellowback::g_yellowbackLive) {
        yellowback::Params yellowbackParams;
        yellowback::ParamsFromArgs(chainparams.NetworkIDString(), chainparams.TestnetProfile(), chainparams.GetConsensus(), yellowbackParams); // validated in step 3
        yellowback::g_yellowback = new yellowback::YellowbackIndex(yellowbackParams, GetDataDir() / "yellowback", 1 << 22, GetBoolArg("-reindex-yellowback", false));
        // the primitive's liveness hook verifies through the index's signature cache (focused review; never deleted)
        vault::SetModuleCache(static_cast<yellowback::SigCache*>(yellowback::g_yellowback->GetSigCache()));
        {
            // MINER-1..3, L6 (validated in step 3).
            KeyIO yellowbackKeyIO(chainparams);
            yellowback::MinerConfig cfg;
            // Policy, not a rule (beta4 P1 follow-up): an FN-DSA (scheme 0x02) payout key or preferred payee is refused
            // while Falcon is not active at the next block. The chain is loaded here, so the tip is known; a node
            // started past the Falcon height and reorganised below it emits no FN-DSA tag (GetMinerStatus). Under -reindex the
            // chain is rebuilt after this point, so only that miner gate applies.
            int yellowbackNextHeight;
            {
                LOCK(cs_main);
                yellowbackNextHeight = chainActive.Height() + 1;
            }
            for (const char* opt : { "-yellowbackpayoutaddress", "-yellowbackpreferredpayee" }) {
                if (!mapArgs.count(opt)) continue;
                std::optional<yellowback::Payee> k = yellowback::Payee::FromDestination(yellowbackKeyIO.DecodeDestination(mapArgs[opt]));
                if (k.has_value() && k->kind == ::pq::SCHEME_FN_DSA_512 && !fReindex && !yellowbackParams.IsPQFalconActive(yellowbackNextHeight)) {
                    return InitError(strprintf(_("%s: an FN-DSA-512 address is refused before Falcon is active (next block %d, Falcon height %s); use a P2PKH or SLH-DSA address until then: '%s'"),
                                               opt, yellowbackNextHeight, yellowbackParams.pqFalconHeight >= 0 ? strprintf("%d", yellowbackParams.pqFalconHeight) : std::string("none"), mapArgs[opt]));
                }
            }
            std::string payout = GetArg("-yellowbackpayoutaddress", "");
            if (payout.empty() && mapArgs.count("-mineraddress") && GetBoolArg("-yellowbackpayoutdefault", true))
                payout = mapArgs["-mineraddress"];   // MINER-2's default (K22); -yellowbackpayoutdefault=0 opts out (F-S5-9)
            if (!payout.empty()) {
                cfg.payoutKey = yellowback::Payee::FromDestination(yellowbackKeyIO.DecodeDestination(payout));   // P2PKH: tag v1; post-quantum: v2
            }
            cfg.quoteMaxAge = GetArg("-yellowbackquotemaxage", 1800);
            yellowback::g_yellowback->SetMinerConfig(cfg);
            yellowback::PayeePolicy pp = yellowback::PayeePolicy::Defaults(yellowbackParams);
            pp.penaltyBlocks = GetArg("-yellowbackpayeepenaltyblocks", pp.penaltyBlocks);
            pp.accuracyWindow = GetArg("-yellowbackpayeeaccuracywindow", pp.accuracyWindow);
            pp.tiltBps = GetArg("-yellowbackpayeetiltbps", pp.tiltBps);
            if (mapArgs.count("-yellowbackpreferredpayee")) {
                pp.preferred = yellowback::Payee::FromDestination(yellowbackKeyIO.DecodeDestination(mapArgs["-yellowbackpreferredpayee"]));
            }
            yellowback::g_yellowback->SetPayeePolicy(pp);
            if (mapArgs.count("-yellowbackpreferredattestor")) {          // AFEE-W (validated in step 3)
                yellowback::AttestPolicy ap;
                ap.preferred = (uint16_t)GetArg("-yellowbackpreferredattestor", 0);
                yellowback::g_yellowback->SetAttestPolicy(ap);
            }
            if (mapArgs.count("-yellowbacktestfault")) {
                auto faultErr = yellowback::g_yellowback->SetTestFault(mapArgs["-yellowbacktestfault"]);
                if (faultErr.has_value()) return InitError(faultErr.value());
            }
            LogPrintf("yellowback: live from height %d, attestor set %s, payout=%s\n", yellowbackParams.startHeight, yellowbackParams.attestorSetId.GetHex(),
                      cfg.payoutKey.has_value() ? yellowbackKeyIO.EncodeDestination(cfg.payoutKey->Destination()) : std::string("none"));
        }
        // The index is consensus state (U-21): a node that cannot bring it to the tip does not start.
        if (!yellowback::g_yellowback->SyncToChain(ShutdownRequested)) {
            if (yellowback::g_yellowback->WasInterrupted()) {
                LogPrintf("Shutdown requested. Exiting.\n");
                return false;
            }
            return InitError(strprintf(_("The Yellowback index could not be brought to the tip: %s. Restart with -reindex-yellowback."), yellowback::g_yellowback->UnhealthyReason()));
        }
        RegisterValidationInterface(yellowback::g_yellowback);
#ifdef ENABLE_WALLET
        if (pwalletMain) {
            yellowback::g_yellowbackWallet = new yellowback::YellowbackWallet(pwalletMain, yellowback::g_yellowback);
            yellowback::g_yellowbackWallet->Attach();
            yellowback::g_yellowbackWallet->Reconcile(); // stage (iii) at startup: re-lock every YED output that is mine
        }
#endif
    }


    // Spawn a thread that will wait for the chain state needed for
    // ThreadNotifyWallets to become available.
    threadGroup.create_thread(
        boost::bind(&TraceThread<void (*)()>, "txnotify", &ThreadStartWalletNotifier)
    );

    // ********************************************************* Step 9: data directory maintenance

    // if pruning, unset the service bit and perform the initial blockstore prune
    // after any wallet rescanning has taken place.
    if (fPruneMode) {
        LogPrintf("Unsetting NODE_NETWORK on prune mode\n");
        nLocalServices &= ~NODE_NETWORK;
        if (!fReindex) {
            uiInterface.InitMessage(_("Pruning blockstore..."));
            PruneAndFlush();
        }
    }

    // ********************************************************* Step 10: import blocks

    if (!CheckDiskSpace())
        return false;

    // Either install a handler to notify us when genesis activates, or set fHaveGenesis directly.
    // No locking, as this happens before any background thread is started.
    if (chainActive.Tip() == NULL) {
        uiInterface.NotifyBlockTip.connect(BlockNotifyGenesisWait);
    } else {
        fHaveGenesis = true;
    }

    if (mapArgs.count("-blocknotify"))
        uiInterface.NotifyBlockTip.connect(BlockNotifyCallback);

    if (mapArgs.count("-txexpirynotify"))
        uiInterface.NotifyTxExpiration.connect(TxExpiryNotifyCallback);

    std::vector<fs::path> vImportFiles;
    if (mapArgs.count("-loadblock"))
    {
        for (const std::string& strFile : mapMultiArgs["-loadblock"])
            vImportFiles.push_back(strFile);
    }

    threadGroup.create_thread(boost::bind(&ThreadImport, vImportFiles, chainparams));

    // Wait for genesis block to be processed
    {
        WAIT_LOCK(g_genesis_wait_mutex, lock);
        // We previously could hang here if StartShutdown() is called prior to
        // ThreadImport getting started, so instead we just wait on a timer to
        // check ShutdownRequested() regularly.
        while (!fHaveGenesis && !ShutdownRequested()) {
            g_genesis_wait_cv.wait_for(lock, std::chrono::milliseconds(500));
        }
        uiInterface.NotifyBlockTip.disconnect(BlockNotifyGenesisWait);
    }
    if (!fHaveGenesis) {
        return false;
    }

    if (ShutdownRequested()) {
        return false;
    }

    // ********************************************************* Step 11: start node

    if (!strErrors.str().empty())
        return InitError(strErrors.str());

    //// debug print
    {
        LOCK(cs_main);
        LogPrintf("mapBlockIndex.size() = %u\n", mapBlockIndex.size());
        LogPrintf("nBestHeight = %d\n", chainActive.Height());
    }
#ifdef ENABLE_WALLET
    if (pwalletMain)
    {
        LOCK(pwalletMain->cs_wallet);
        LogPrintf("setKeyPool.size() = %u\n",      pwalletMain->setKeyPool.size());
        LogPrintf("mapWallet.size() = %u\n",       pwalletMain->mapWallet.size());
        LogPrintf("mapAddressBook.size() = %u\n",  pwalletMain->mapAddressBook.size());
    }
#endif

    if (GetBoolArg("-listenonion", DEFAULT_LISTEN_ONION))
        StartTorControl(threadGroup, scheduler);

    StartNode(threadGroup, scheduler);

#ifdef ENABLE_MINING
    // Generate coins in the background
    GenerateBitcoins(GetBoolArg("-gen", DEFAULT_GENERATE), GetArg("-genproclimit", DEFAULT_GENERATE_THREADS), chainparams);
#endif

    // ********************************************************* Step 12: finished

#ifdef ENABLE_WALLET
    // Review F4: the open Yugen deposits' coins are locked again before the first RPC, with or without -yugenbuilder.
    const bool yugenDepositsOpen = pwalletMain && YugenDepositsInit();
#endif
    SetRPCWarmupFinished();
    uiInterface.InitMessage(_("Done loading"));

#ifdef ENABLE_WALLET
    if (pwalletMain) {
        // Add wallet transactions that aren't already in a block to mapTransactions
        pwalletMain->ReacceptWalletTransactions();

        // Run a thread to flush wallet periodically
        threadGroup.create_thread(boost::bind(&ThreadFlushWalletDB, boost::ref(pwalletMain->strWalletFile)));

        // doc/yugen-bundler-first.md "Deposit tracking": bundled deposits are followed after their operation ends.
        if (!GetArg("-yugenbuilder", "").empty() || yugenDepositsOpen) threadGroup.create_thread(&ThreadYugenDeposits);

        // The Yugen account (doc/yugen-node.md N-A1): -rescan rebuilds its chain state; one sync per 16 blocks.
        if (yugenwallet::Configured()) {
            std::string yerr;
            if (GetBoolArg("-rescan", false) && !yugenwallet::ResetChainState(yerr))
                return InitError(strprintf(_("Yugen account: -rescan refused (%s). %s"), yerr, yugenwallet::RescanRecovery(yerr)));
            yerr.clear();  // N-A5: a seed left in the state file moves into wallet.dat (a locked wallet: at walletpassphrase)
            if (!yugenwallet::MigrateLegacySeed(yerr)) LogPrintf("Yugen account: seed migration deferred: %s\n", yerr);
            threadGroup.create_thread(&yugenwallet::ThreadScheduledSync);
        }
    }
#endif

    return !fRequestShutdown;
}
