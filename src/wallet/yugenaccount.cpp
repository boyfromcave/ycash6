// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "wallet/yugenaccount.h"
#include "clientversion.h"
#include "undo.h"
#include "yugen/state.h"
#include "yugen/spawn.h"

#include "chainparams.h"
#include "chainparamsbase.h"
#include "consensus/upgrades.h"
#include "hash.h"
#include "httprpc.h"
#include "init.h"
#include "main.h"
#include "random.h"
#include "rpc/protocol.h"
#include "util/system.h"
#include "util/strencodings.h"
#include "util/time.h"
#include "core_io.h"
#include "rpc/server.h"
#include "txmempool.h"
#include "httpserver.h"
#include "crypto/common.h"
#include "wallet/rpcwallet.h"
#include "wallet/wallet.h"
#include "wallet/yugentags.h"
#include "support/allocators/secure.h"
#include "support/cleanse.h"

#include <boost/thread.hpp>
#include <utf8cpp/utf8.h>

#include <atomic>
#include <chrono>
#include <fcntl.h>
#include <cmath>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <set>
#include <vector>
#include <mutex>
#include <utility>
#include <poll.h>
#include <signal.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace yugenwallet {

namespace {
std::timed_mutex engineMutex;   // one engine process at a time: they share wallet.json
std::mutex addrMutex;

// The background scan (doc/yugen-node.md N-A6).
const int SCAN_LAG = 3;                      // a scan this many blocks behind the tip counts as up to date (a note is spendable from 3 confirmations, spec §8.3)
const int REQUEST_GAP = 20;                  // after a restore: one-time address numbers of the day not given out again
const int REQUEST_SEARCH = 256;              // spec §9.3 (SPEC-62): one-time address numbers beyond the highest paid one of a day; none further on is given out
const int REQUEST_PAID_DEPTH = 10;           // blocks after which a payment counts for that when an address is given out
const int STEP_TRANSFERS = 5000;             // of one scan step: the search for one-time addresses takes about 1.2 ms for each
const int REQUEST_DAY_BLOCKS = 1152;         // spec §2 DAY_BLOCKS
const int REQUEST_LIFETIME = 7;              // spec §2 REQ_LIFETIME_DAYS
const uint8_t KIND_REQUEST = 1;              // spec §7.2: the first byte of a one-time address's identifier
const int OTAG_PERIOD_BLOCKS = 8064;         // spec §2 OTAG_EPOCH_BLOCKS
const int OTAG_TRIED = 4096;                 // outgoing tags tried per period beyond the last one found
const int SYNC_PERIOD = 16;                  // blocks between two host sessions (spec §17.8)
const int MAX_SCAN_CHUNK = 100000;
const int STEP_TIMEOUT = 300;                // seconds: a background step that takes longer is stopped and made smaller
const int STEP_LONG = 30, STEP_SHORT = 10;   // seconds: the next step is half as long, or twice
const int READ_WAIT = 10;                    // seconds a balance or list call spends at most on the engine
const int CALL_WAIT = 10;                    // seconds z_getnewaddress waits for a running engine call
const int CALL_TIMEOUT = 60;                 // seconds its own engine call may take
std::atomic<int> scanStep{0};                // blocks of the next background step (0: -yugenscanchunk)
std::atomic<int> engineTipCap{-1};           // the last block the running engine call is shown (-1: no cap)
std::atomic<int> engineHolds{0};             // EngineHold objects alive: nobody else starts an engine run
std::atomic<int> rpcWaiters{0};              // RPC calls waiting for the engine
std::atomic<bool> tookBack{false};           // an engine run's blocks were not the searched ones: the hosts are read again
std::atomic<bool> readsWait{false};          // a read could not finish its scan in READ_WAIT: the background scan does it
std::mutex reasonMutex;
std::string scanReason;                      // why the last background step did not finish ("" after one that did)
boost::mutex wakeMutex;
boost::condition_variable wakeCv;

void SetReason(const std::string& r) { std::lock_guard<std::mutex> g(reasonMutex); scanReason = r; }
std::string Reason() { std::lock_guard<std::mutex> g(reasonMutex); return scanReason; }

fs::path Dir() { return GetDataDir() / "yugenwallet"; }
fs::path StoreFile() { return Dir() / "wallet.json"; }
fs::path AddrFile() { return Dir() / "ycashd-addresses.txt"; }
// How far the first scan of the state file is (the FirstScan struct). Without it the state is not known to hold the payments
// to one-time addresses it does not list (an earlier release's state, a copied wallet.dat): it is scanned again.
fs::path FirstScanFile() { return Dir() / "ycashd-firstscan.txt"; }
// The one-time address numbers the node listed for the engine to try, "<day> <number>" each: all others are the wallet's own.
fs::path GapFile() { return Dir() / "ycashd-gap.txt"; }
// The blocks the node searched for the engine run that is going on, or was the last: "<from> <to> <hash of block to>" (the
// Searched struct). Removed after the run if the engine read the same chain; else it stays until the next run.
fs::path SearchedFile() { return Dir() / "ycashd-searched.txt"; }
// The -yugenhosts pair the state's host_synced is about.
fs::path HostsFile() { return Dir() / "ycashd-hosts.txt"; }
// The fingerprint of the account seed of a wallet whose recovery phrase was made here, until the account is first used.
fs::path UnusedFile() { return Dir() / "ycashd-unused.txt"; }

std::string Binary()
{
    std::string b = GetArg("-yugenwallet", "");
    return b.empty() ? GetArg("-yugenprover", "") : b;
}

std::string NetworkName()
{
    const std::string n = Params().NetworkIDString();
    return n == "main" ? "main" : n == "test" ? "testnet" : "regtest";
}

// Runs argv without a shell; returns stdout; kills the process group at the deadline.
// With `seed`, the child reads it from fd 3 as hex followed by '\n' (the engine reads to the newline, never to end
// of file): a pipe created close-on-exec (pipe2, or pipe + FD_CLOEXEC under SpawnMutex, which every fork of this
// node holds), so no other child inherits it; the child's dup2 onto 3 clears the flag on its copy only, and the
// child closes every other descriptor from 4 up (doc/yugen-node.md N-A5).
std::string RunProcess(const std::vector<std::string>& argv, int64_t timeoutSecs, int& status, bool& timedOut,
                       const CKeyingMaterial* seed = nullptr)
{
    std::vector<char*> cargv;
    for (auto& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
    cargv.push_back(nullptr);
    const long maxfd = OpenFdLimit();
    int fd[2] = {-1, -1};
    int sp[2] = {-1, -1};
    pid_t pid;
    {
        std::lock_guard<std::mutex> sg(SpawnMutex());
        if (!PipeCloexec(fd)) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: pipe failed");
        if (seed != nullptr) {
            if (!PipeCloexec(sp)) { close(fd[0]); close(fd[1]); throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: pipe failed"); }
            static const char hexd[] = "0123456789abcdef";
            SecureString h;
            for (unsigned char c : *seed) { h.push_back(hexd[c >> 4]); h.push_back(hexd[c & 15]); }
            h.push_back('\n');
            // 65 to 129 bytes: well inside the pipe buffer, so the write never blocks
            const bool ok = write(sp[1], h.data(), h.size()) == (ssize_t)h.size();
            close(sp[1]);
            if (!ok) { close(sp[0]); close(fd[0]); close(fd[1]); throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: seed pipe failed"); }
        }
        pid = fork();
    }
    if (pid < 0) { close(fd[0]); close(fd[1]); if (sp[0] >= 0) close(sp[0]); throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: fork failed"); }
    if (pid == 0) {
        setpgid(0, 0);
        dup2(fd[1], 1);
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) { dup2(devnull, 0); dup2(devnull, 2); }
        int first = 3;
        if (sp[0] >= 0) {
            if (sp[0] == 3) fcntl(3, F_SETFD, 0); else dup2(sp[0], 3);
            first = 4;
        }
        CloseFdsFrom(first, maxfd);
        execve(cargv[0], cargv.data(), environ);
        _exit(127);
    }
    if (sp[0] >= 0) close(sp[0]);
    setpgid(pid, pid);  // also in the parent, so kill(-pid) reaches the group whichever runs first
    close(fd[1]);
    std::string out;
    const int64_t deadline = GetTimeMillis() + 1000 * timeoutSecs;
    timedOut = false;
    char buf[65536];
    for (;;) {
        int64_t left = deadline - GetTimeMillis();
        if (left <= 0 || ShutdownRequested()) { timedOut = true; break; }
        struct pollfd pf{fd[0], POLLIN, 0};
        int n = poll(&pf, 1, (int)std::min<int64_t>(left, 1000));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (n == 0) continue;
        ssize_t k = read(fd[0], buf, sizeof(buf));
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        out.append(buf, k);
    }
    close(fd[0]);
    status = 0;
    if (!timedOut) {
        // stdout closed: wait for the exit, still bounded by the deadline
        for (;;) {
            pid_t w = waitpid(pid, &status, WNOHANG);
            if (w == pid) return out;
            if (w < 0 && errno != EINTR) return out;
            if (GetTimeMillis() >= deadline || ShutdownRequested()) { timedOut = true; break; }
            MilliSleep(50);
        }
    }
    kill(-pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return out;
}

} // namespace


namespace {
std::vector<std::string> ReadLines(const fs::path& p)
{
    std::vector<std::string> v;
    std::ifstream f(p.string());
    std::string l;
    while (std::getline(f, l)) if (!l.empty()) v.push_back(l);
    return v;
}
} // namespace

bool Configured()
{
    if (Binary().empty() || pwalletMain == nullptr) return false;
    return Params().GetConsensus().vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight !=
           Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
}

bool Exists()
{
    return Configured() && fs::exists(StoreFile());
}

static int ActivationHeight() { return Params().GetConsensus().vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight; }

static int Tip()
{
    LOCK(cs_main);
    return chainActive.Height();
}

static int ScanChunk() { return (int)std::min<int64_t>(MAX_SCAN_CHUNK, std::max<int64_t>(1, GetArg("-yugenscanchunk", DEFAULT_SCAN_CHUNK))); }

static int ScanStep()
{
    const int step = scanStep;
    return step > 0 ? std::min(step, ScanChunk()) : ScanChunk();
}

bool LooksLikeYugenAddress(const std::string& s)
{
    return s.size() > 3 && s.compare(0, 2, "yq") == 0;
}

static std::optional<std::vector<unsigned char>> DerivedSeedOf(const CWallet* wallet)
{
    if (wallet == nullptr) return std::nullopt;
    LOCK(wallet->cs_wallet);
    auto ms = wallet->GetMnemonicSeed();
    if (!ms.has_value()) return std::nullopt;
    auto raw = ms.value().RawSeed();
    // N-A2: BLAKE2b-256, personalisation "Ycash_YugenSeed_", over the BIP 39 seed bytes (64).
    CBLAKE2bWriter w(SER_GETHASH, 0, (const unsigned char*)"Ycash_YugenSeed_");
    w.write((const char*)raw.data(), raw.size());
    uint256 h = w.GetHash();
    return std::vector<unsigned char>(h.begin(), h.end());
}

std::optional<std::vector<unsigned char>> DerivedSeed() { return DerivedSeedOf(pwalletMain); }

// fsync, and on macOS F_FULLFSYNC (fsync there leaves the data in the drive's cache).
static int FullSync(int fd)
{
#ifdef __APPLE__
    if (fcntl(fd, F_FULLFSYNC) == 0) return 0;
#endif
    return fsync(fd);
}

static void CleanseStr(const std::string& t)
{
    if (!t.empty()) memory_cleanse(const_cast<char*>(t.data()), t.size());
}

// Constant-time equality of two seeds (no early exit on the first differing byte).
static bool SeedEqual(const CKeyingMaterial& a, const CKeyingMaterial& b)
{
    if (a.size() != b.size()) return false;
    unsigned char d = 0;
    for (size_t i = 0; i < a.size(); i++) d |= a[i] ^ b[i];
    return d == 0;
}

// Hex (64 to 128 characters) into a seed; no plain copy.
static bool SeedFromHex(const char* h, size_t n, CKeyingMaterial& out)
{
    if (n < 64 || n > 128 || n % 2) return false;
    out.assign(n / 2, 0);
    for (size_t i = 0; i < n; i++) {
        const signed char v = HexDigit(h[i]);
        if (v < 0) { memory_cleanse(out.data(), out.size()); out.clear(); return false; }
        out[i / 2] = (unsigned char)((out[i / 2] << 4) | v);
    }
    return true;
}

// The state file read through a secure buffer; a legacy "seed" in the returned value is cleansed by the caller
// (CleanseStr) once used (N-A5).
static UniValue ReadStoreSecure()
{
    UniValue v;
    int fd = open(StoreFile().string().c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return UniValue(UniValue::VOBJ);
    // Not a SecureString: the locked pool serves at most 256 KiB per allocation (LockedPool::ARENA_SIZE), and the
    // state file outgrows that (its "sizes" list grows every block), so a SecureString read threw std::bad_alloc on
    // every engine call once the file passed 128 KiB. An ordinary buffer, sized once from fstat (so a legacy seed is
    // never left behind in a reallocated block), cleansed before it is freed.
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size < 0) { close(fd); return UniValue(UniValue::VOBJ); }
    std::vector<char> buf((size_t)sb.st_size);
    size_t got = 0;
    while (got < buf.size()) {
        ssize_t k = read(fd, buf.data() + got, buf.size() - got);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        got += (size_t)k;
    }
    close(fd);
    const bool ok = v.read(buf.data(), got) && v.isObject();
    memory_cleanse(buf.data(), buf.size());
    if (!ok) return UniValue(UniValue::VOBJ);
    return v;
}

static UniValue ReadStore()
{
    // wallet.json is replaced by an atomic rename, so it is read without the engine mutex (no lock waits on a send)
    UniValue v;
    std::ifstream f(StoreFile().string());
    std::stringstream ss;
    ss << f.rdbuf();
    if (!v.read(ss.str()) || !v.isObject()) return UniValue(UniValue::VOBJ);
    return v;
}

// Writes `text` to `p` atomically with mode 0600 (temporary file, full sync, rename, directory sync). With
// `scrubOld` the file being replaced held a seed (N-A5): it is opened first (O_NOFOLLOW, a regular file only),
// the new file is renamed over it and the directory synced, and only then is the old inode, still open here,
// overwritten with zeros and synced, so a crash leaves either the old file whole or the new one in place.
static void WritePrivate(const fs::path& p, const std::string& text, bool scrubOld)
{
    fs::create_directories(p.parent_path());
    chmod(p.parent_path().string().c_str(), 0700);
    int of = -1;
    if (scrubOld) {
        of = open(p.string().c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        struct stat sb;
        // only a regular file with a single link is zeroed (another link would be a different file's content)
        if (of >= 0 && (fstat(of, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_nlink != 1)) {
            LogPrintf("Yugen account: %s is not a single-link regular file; the old content is not overwritten\n", p.string());
            close(of);
            of = -1;
        }
    }
    const fs::path tmp = p.string() + ".tmp";
    unlink(tmp.string().c_str());
    int fd = open(tmp.string().c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0 || fchmod(fd, 0600) != 0 || write(fd, text.data(), text.size()) != (ssize_t)text.size() || FullSync(fd) != 0) {
        if (fd >= 0) close(fd);
        if (of >= 0) close(of);
        unlink(tmp.string().c_str());
        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: cannot write the account state");
    }
    close(fd);
    if (rename(tmp.string().c_str(), p.string().c_str()) != 0) {
        if (of >= 0) close(of);
        unlink(tmp.string().c_str());
        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: cannot replace the account state");
    }
    int dfd = open(p.parent_path().string().c_str(), O_RDONLY | O_CLOEXEC);
    if (dfd >= 0) { FullSync(dfd); close(dfd); }
    if (of >= 0) {
        struct stat sb;
        if (fstat(of, &sb) == 0 && sb.st_size > 0) {
            std::vector<char> z((size_t)sb.st_size, 0);
            if (pwrite(of, z.data(), z.size(), 0) != (ssize_t)z.size()) LogPrintf("Yugen account: could not overwrite the old %s\n", p.string());
            FullSync(of);
        }
        close(of);
    }
}

// Removes `p` so that a crash cannot bring it back.
static void RemoveDurably(const fs::path& p)
{
    if (!fs::remove(p)) return;
    int dfd = open(p.parent_path().string().c_str(), O_RDONLY | O_CLOEXEC);
    if (dfd >= 0) { FullSync(dfd); close(dfd); }
}

static std::string FingerprintHex(const CKeyingMaterial& seed)
{
    const uint256 fp = CCryptoKeyStore::YugenSeedFingerprint(seed);
    return HexStr(fp.begin(), fp.end());  // byte order of the engine's seed_fingerprint
}

// A whole number as the state file or a host states it, 0 to `most`; nothing for any other value.
static std::optional<int64_t> Int(const UniValue& v, int64_t most = std::numeric_limits<int64_t>::max())
{
    int64_t n;
    if (!v.isNum() || v.getValStr().find_first_not_of("0123456789") != std::string::npos || !ParseInt64(v.getValStr(), &n) || n > most) return std::nullopt;
    return n;
}

static std::optional<int> Height(const UniValue& v)
{
    const auto n = Int(v, std::numeric_limits<int>::max());
    return n.has_value() ? std::optional<int>((int)n.value()) : std::nullopt;
}

// Whether the pinned engine can read this state (yew yewd/yugen/wallet/src/store.rs): a file that it cannot read is a new
// account for it, without the payments, the issued requests and the counters.
static bool EngineReads(const UniValue& st)
{
    typedef std::function<bool(const UniValue&)> Is;
    const Is text = [](const UniValue& v) { return v.isStr(); };
    const Is flag = [](const UniValue& v) { return v.isBool(); };
    const auto upTo = [](int64_t most) -> Is { return [most](const UniValue& v) { return Int(v, most).has_value(); }; };
    const Is u8 = upTo(0xff), u16 = upTo(0xffff), u32 = upTo(0xffffffff), u64 = upTo(std::numeric_limits<int64_t>::max());
    const auto orNull = [](Is is) -> Is { return [is](const UniValue& v) { return v.isNull() || is(v); }; };
    const auto list = [](Is is) -> Is { return [is](const UniValue& v) { return v.isArray() && std::all_of(v.getValues().begin(), v.getValues().end(), is); }; };
    const auto map = [](Is key, Is is) -> Is {
        return [key, is](const UniValue& v) {
            if (!v.isObject()) return false;
            for (const std::string& k : v.getKeys()) if (!key(UniValue(UniValue::VNUM, k))) return false;
            return std::all_of(v.getValues().begin(), v.getValues().end(), is);
        };
    };
    struct Field { Is is; bool needed; };
    // each needed field is there, each known one once and of its type
    const auto fields = [](std::map<std::string, Field> f) -> Is {
        return [f](const UniValue& v) {
            if (!v.isObject()) return false;
            std::set<std::string> seen;
            for (size_t i = 0; i < v.size(); i++) {
                const auto it = f.find(v.getKeys()[i]);
                if (it != f.end() && (!it->second.is(v.getValues()[i]) || !seen.insert(it->first).second)) return false;
            }
            return std::all_of(f.begin(), f.end(), [&](const auto& x) { return !x.second.needed || seen.count(x.first); });
        };
    };
    const Is any = [](const UniValue&) { return true; };
    const Is request = [u32, u16](const UniValue& v) { return v.isArray() && v.size() == 2 && u32(v[0]) && u16(v[1]); };
    static const Is state = fields({
        {"seed", {text, false}}, {"seed_fp", {text, false}}, {"network", {u8, true}}, {"scanned", {orNull(u32), false}},
        {"leaves", {list(text), true}}, {"sizes", {map(u32, u64), true}}, {"requests", {list(request), true}},
        {"next_change", {u32, true}}, {"otag_counters", {map(u32, u32), true}}, {"dummy_counter", {u32, false}},
        {"dummy_next", {map(u32, u32), false}}, {"paid_requests", {list(text), false}}, {"host_synced", {orNull(u32), false}},
        {"resolved", {map(any, text), false}},
        {"notes", {list(fields({
            {"d", {text, true}}, {"v", {u64, true}}, {"auth", {text, true}}, {"nkc", {text, true}}, {"rho", {text, true}},
            {"rcm", {text, true}}, {"pos", {u64, true}}, {"height", {u32, true}}, {"txid", {text, true}}, {"nf", {text, true}},
            {"spent_in", {orNull(text), false}}, {"pending", {orNull(text), false}}, {"applied", {flag, true}}, {"memo", {orNull(text), false}}})), true}},
        {"deposit_utxos", {list(fields({{"txid", {text, true}}, {"vout", {u32, true}}, {"value", {u64, true}}, {"spent", {flag, true}}})), true}},
        {"pending_sends", {list(fields({
            {"id", {u32, true}}, {"to", {text, true}}, {"amount", {u64, true}}, {"memo", {orNull(text), false}}, {"queued", {u32, true}},
            {"state", {text, true}}, {"txid", {orNull(text), false}}, {"error", {orNull(text), false}}})), false}},
    });
    return state(st);
}

static uint8_t NetworkId()
{
    const std::string n = NetworkName();
    return n == "main" ? 0 : n == "testnet" ? 1 : 2;
}

// A new account state: no seed (N-A5), only the seed's fingerprint, mode 0600 (the engine's Store, yewd/yugen
// wallet/src/store.rs).
static void WriteNewStore(const CKeyingMaterial& seed)
{
    RemoveDurably(FirstScanFile());   // first: a crash in between must not leave a state that looks finished
    UniValue o(UniValue::VOBJ);
    o.pushKV("seed_fp", FingerprintHex(seed));
    o.pushKV("network", (int)NetworkId());
    o.pushKV("scanned", NullUniValue);
    o.pushKV("leaves", UniValue(UniValue::VARR));
    o.pushKV("sizes", UniValue(UniValue::VOBJ));
    o.pushKV("requests", UniValue(UniValue::VARR));
    // next_change cannot be recovered from the seed; a random start in [2^24, 2^31) keeps a restored account
    // off the change indices it used before (N-A4). Dummy nullifiers need no such start: the engine skips a
    // dummy counter whose nullifier is on chain (spec §5.6).
    const int64_t start = (1LL << 24) + (int64_t)GetRand((1ULL << 31) - (1ULL << 24));
    o.pushKV("next_change", start);
    o.pushKV("otag_counters", UniValue(UniValue::VOBJ));
    o.pushKV("notes", UniValue(UniValue::VARR));
    o.pushKV("deposit_utxos", UniValue(UniValue::VARR));
    WritePrivate(StoreFile(), o.write(1), false);
    // no address was given out yet: no number has to be tried, and the first one given out is 0, which a restore finds
    const auto unused = ReadLines(UnusedFile());
    if (!unused.empty() && unused[0] == FingerprintHex(seed))
        WritePrivate(FirstScanFile(), "new -1 " + FingerprintHex(seed) + "\n", false);
}

// How far the state file has been scanned with the numbers of ListRequests listed: "scan <to> <account>" before each engine
// run of the first scan ("new" for an account made just now, with none listed), "done <account>" after it. Anything else (no file, another account) says nothing about the state.
struct FirstScan { bool done{false}, fresh{false}; int to{-1}; };

static FirstScan ReadFirstScan(const std::string& account)
{
    FirstScan r;
    const auto lines = ReadLines(FirstScanFile());
    std::istringstream l(lines.empty() ? "" : lines[0]);
    std::string word, fp;
    int to = -1;
    l >> word;
    if (word == "scan" || word == "new") l >> to;
    l >> fp;
    if (l.fail() || fp != account) return r;
    r.done = word == "done";
    r.fresh = word == "new";
    if (word != "done") r.to = to;
    return r;
}

// A search of blocks `from` + 1..`to` (PrepareScan) and the block at `to` then; no hash: none.
struct Searched { int from{-1}, to{-1}; uint256 hash; };
struct ChainMoved {};
static Searched searching;   // the search going on; engineMutex held

static Searched ReadSearched()
{
    Searched r;
    const auto lines = ReadLines(SearchedFile());
    std::istringstream l(lines.empty() ? "" : lines[0]);
    std::string hash;
    l >> r.from >> r.to >> hash;
    if (l.fail()) return Searched();
    r.hash = uint256S(hash);
    return r;
}

// Block `s.to` is not the searched one (any more).
static bool OffSearched(const Searched& s)
{
    AssertLockHeld(cs_main);
    return !s.hash.IsNull() && (chainActive[s.to] == nullptr || chainActive[s.to]->GetBlockHash() != s.hash);
}

typedef std::set<std::pair<int, int>> Requests;

static Requests ReadGap()
{
    Requests r;
    for (const std::string& line : ReadLines(GapFile())) {
        std::istringstream l(line);
        int d, c;
        if (l >> d >> c) r.emplace(d, c);
    }
    return r;
}

static void WriteGap(const Requests& gap)
{
    if (gap.empty()) { RemoveDurably(GapFile()); return; }
    std::string t;
    for (const auto& [d, c] : gap) t += strprintf("%d %d\n", d, c);
    WritePrivate(GapFile(), t, false);
}

// The public tags of the transfers in blocks `from`..`to`.
struct SeenTransfer {
    int height;
    std::array<std::array<uint8_t, 8>, 2> otag, nonce;
    std::array<std::array<uint8_t, 6>, 2> itag;
};

static std::vector<SeenTransfer> SeenTransfers(int from, int to, bool nonces)
{
    const size_t OTAG = 164, ITAG = 204;   // spec §7.1: offsets in the fixed part
    std::vector<SeenTransfer> r;
    std::vector<Hash32> nf1;
    for (int h = from; h <= to; h++) {
        LOCK(cs_main);   // for one block only: a new block does not wait for the others
        if (OffSearched(searching)) throw ChainMoved();   // every block read is of the chain of block `to`
        const yugen::PoolState& pool = yugen::Current(Params());
        const auto it = pool.blocks.lower_bound(h);
        if (it == pool.blocks.end() || it->first > to) break;
        h = it->first;
        for (const auto& [txid, b] : it->second.transfers) {
            if (b.size() < yugen::FIXED_LEN) continue;
            SeenTransfer t;
            t.height = h;
            for (size_t j = 0; j < 2; j++) {
                std::copy_n(b.begin() + OTAG + 8 * j, 8, t.otag[j].begin());
                std::copy_n(b.begin() + ITAG + 6 * j, 6, t.itag[j].begin());
            }
            r.push_back(t);
            nf1.emplace_back();
            std::copy_n(b.begin() + 4, 32, nf1.back().begin());
        }
    }
    if (nonces)
        for (size_t i = 0; i < r.size(); i++)
            for (uint8_t j = 0; j < 2; j++) r[i].nonce[j] = OutputNonce(nf1[i], j + 1);
    return r;
}

// The engine recognises an own payment's change by its outgoing tag, and tries 20 tags beyond the counter in the state file:
// after a restore that is 0. Sets the counters in `v` past the own tags in blocks `from`..`to`, so the engine finds them all
// and uses none twice. True if one was changed.
static bool RaiseOutgoingTags(UniValue& v, const TagKeys& keys, int from, int to)
{
    std::set<std::array<uint8_t, 8>> tags;
    for (const auto& t : SeenTransfers(from, to, false)) tags.insert(t.otag.begin(), t.otag.end());
    if (tags.empty()) return false;
    UniValue counters = find_value(v, "otag_counters").isObject() ? find_value(v, "otag_counters") : UniValue(UniValue::VOBJ);
    bool changed = false;
    // the period is that of the transfer's anchor, up to ANCHOR_WINDOW blocks before its block
    for (int period = std::max(0, from - yugen::ANCHOR_WINDOW) / OTAG_PERIOD_BLOCKS; period <= to / OTAG_PERIOD_BLOCKS; period++) {
        const std::string name = strprintf("%d", period);
        const UniValue& held = find_value(counters, name);
        const int64_t start = held.isNum() ? held.get_int64() : 0;
        int64_t next = start;
        for (int64_t c = start; c < next + OTAG_TRIED; c++)
            if (tags.count(OutgoingTag(keys.ovk, period, c))) next = c + 1;
        if (next == start) continue;
        counters.pushKV(name, next);
        changed = true;
    }
    if (changed) v.pushKV("otag_counters", counters);
    return changed;
}

// The one-time addresses (day, number) with a note of the state file in a block up to `to`.
static Requests PaidOf(const UniValue& st, int to)
{
    Requests paid;
    const UniValue& notes = find_value(st, "notes");
    if (notes.isArray())
        for (const auto& n : notes.getValues()) {
            const std::vector<unsigned char> d = ParseHex(n["d"].getValStr());   // kind, LE32 day, LE16 number
            if (d.size() == 7 && d[0] == KIND_REQUEST && Height(n["height"]).value_or(std::numeric_limits<int>::max()) <= to) paid.emplace(ReadLE32(&d[1]), ReadLE16(&d[5]));
        }
    return paid;
}

// The highest number of `day`, -1 without one.
static int Highest(const Requests& r, int day)
{
    const auto next = r.lower_bound({day + 1, 0});
    return next != r.begin() && std::prev(next)->first == day ? std::prev(next)->second : -1;
}

// The one-time addresses that are paid in blocks `from`..`to`: of each day whose addresses can be paid there, the numbers up to
// REQUEST_SEARCH beyond the highest paid one, those of `paid` included. NewAddress gives out no other.
static Requests PaidRequests(const TagKeys& keys, int from, int to, const Requests& paid)
{
    Requests found;
    const auto seen = SeenTransfers(from, to, true);
    for (int d = std::max(0, from / REQUEST_DAY_BLOCKS - REQUEST_LIFETIME); !seen.empty() && d <= to / REQUEST_DAY_BLOCKS; d++) {
        int highest = Highest(paid, d);
        for (int c = 0; c <= std::min(0xffff, highest + REQUEST_SEARCH); c++) {
            if (ShutdownRequested()) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the node is shutting down");
            const Hash32 key = RequestKey(keys.ivk, d, c);
            for (const auto& t : seen) {
                const int age = t.height / REQUEST_DAY_BLOCKS - d;
                if (age < 0 || age > REQUEST_LIFETIME) continue;
                if (RequestTag(key, t.nonce[0]) != t.itag[0] && RequestTag(key, t.nonce[1]) != t.itag[1]) continue;
                found.emplace(d, c);
                highest = std::max(highest, c);
                break;
            }
        }
    }
    return found;
}

// Spec §9.3 (SPEC-62): lists in the state file `v` the one-time addresses paid in blocks `from` + 1..`to` that the wallet does
// not know it issued (before a restore, or by another wallet with the same phrase). The engine tries each listed one on every
// output (about 14 us), so the node searches and lists only those. The engine numbers a new address by its day's count: so that
// it gives none of them out again, today's numbers up to REQUEST_GAP beyond such a one are listed too, and in a first scan
// (not `done`) the first REQUEST_GAP. What the wallet issued, and what was paid, always stays. Called with engineMutex held.
static void ListRequests(UniValue& v, const TagKeys& keys, bool done, int from, int to, int tip)
{
    const Requests gap = ReadGap(), paid = PaidOf(v, std::numeric_limits<int>::max());
    const int current = std::max(0, tip - SCAN_LAG) / SYNC_PERIOD * SYNC_PERIOD / REQUEST_DAY_BLOCKS;   // the issue day (§9.1)
    const auto listed = find_value(v, "requests").getValues();
    const auto number = [](const UniValue& e) { return std::pair<int, int>(e[0].get_int64(), e[1].get_int()); };
    Requests want, have, kept;
    for (const auto& e : listed) have.insert(number(e));
    if (done) want.insert(gap.lower_bound({from / REQUEST_DAY_BLOCKS - REQUEST_LIFETIME, 0}), gap.end());
    else for (int c = 0; c < REQUEST_GAP; c++) { want.emplace(current, c); want.emplace(current + 1, c); }
    for (const auto& q : PaidRequests(keys, from + 1, to, paid)) {
        if (have.count(q) && !gap.count(q)) continue;   // the wallet issued it
        want.insert(q);
        if (q.first >= current) for (int c = 0; c <= std::min(0xffff, q.second + REQUEST_GAP); c++) want.emplace(q.first, c);
    }
    UniValue out(UniValue::VARR);
    for (const auto& e : listed) {
        const auto q = number(e);
        if (gap.count(q) && !want.count(q) && !paid.count(q)) continue;
        if (gap.count(q)) kept.insert(q);
        out.push_back(e);
    }
    const size_t stay = out.size();
    for (const auto& q : want)
        if (!have.count(q)) {
            UniValue e(UniValue::VARR);
            e.push_back(q.first);
            e.push_back(q.second);
            out.push_back(e);
            kept.insert(q);
        }
    if (stay == listed.size() && out.size() == stay) return;
    Requests both = gap;
    both.insert(kept.begin(), kept.end());
    WriteGap(both);          // before the state: after a crash no listed number passes for one the wallet issued
    v.pushKV("requests", out);
    WritePrivate(StoreFile(), v.write(1), false);
    WriteGap(kept);
}

static bool WalletLocked()
{
    return pwalletMain != nullptr && pwalletMain->IsCrypted() && pwalletMain->IsLocked();
}

[[noreturn]] static void ThrowUnlockNeeded()
{
    throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Error: Please enter the wallet passphrase with walletpassphrase first.");
}

// N-A5 migration: a state file written before seeds left it holds "seed". The seed moves into wallet.dat (encrypted
// under the master key when the wallet is encrypted); only once the record is read back from disk (YugenSeedDurable)
// is the file rewritten without it, the old content overwritten. Needs an unlocked wallet when encrypted; returns
// false (nothing changed, the file keeps the seed) otherwise.
static bool MigrateLegacyLocked(std::string& err)
{
    if (!fs::exists(StoreFile())) return true;
    UniValue v = ReadStoreSecure();
    const UniValue& h = find_value(v, "seed");
    if (!h.isStr()) return true;
    struct Cleanse { const UniValue& u; ~Cleanse() { CleanseStr(u.get_str()); } } cleanse{h};
    CKeyingMaterial legacy;
    if (!SeedFromHex(h.get_str().data(), h.get_str().size(), legacy)) { err = "the Yugen account state holds a malformed seed"; return false; }
    if (pwalletMain->HaveYugenSeed()) {
        auto held = pwalletMain->GetYugenSeed();
        if (!held.has_value()) { err = "the wallet is locked"; return false; }
        if (!SeedEqual(held.value(), legacy)) { err = "the Yugen account state holds another seed than the wallet"; return false; }
    } else if (!pwalletMain->SetYugenSeed(legacy)) {
        err = WalletLocked() ? "the wallet is locked" : "cannot store the Yugen seed in the wallet";
        return false;
    }
    if (!pwalletMain->YugenSeedDurable()) { err = "the Yugen seed could not be confirmed on disk in wallet.dat; the state file keeps it"; return false; }
    UniValue o(UniValue::VOBJ);
    for (const std::string& k : v.getKeys()) if (k != "seed") o.pushKV(k, find_value(v, k));
    if (find_value(o, "seed_fp").isNull()) o.pushKV("seed_fp", FingerprintHex(legacy));
    WritePrivate(StoreFile(), o.write(1), true);
    LogPrintf("Yugen account: the seed moved from %s into the wallet; the file no longer holds it\n", StoreFile().string());
    return true;
}

// The state file still holds a legacy seed in plain text (it has not moved into the wallet yet).
static bool LegacySeedPresent()
{
    if (!fs::exists(StoreFile())) return false;
    UniValue v = ReadStoreSecure();
    const UniValue& h = find_value(v, "seed");
    if (!h.isStr()) return false;
    CleanseStr(h.get_str());
    return true;
}

static void WarnLegacyWhileLocked()
{
    if (WalletLocked() && LegacySeedPresent())
        LogPrintf("Yugen account: WARNING: %s still holds the Yugen seed in plain text while the wallet is encrypted and "
                  "locked; unlock the wallet (walletpassphrase) to move it into the encrypted wallet\n", StoreFile().string());
}

// The account seed for one engine call. Creates the account (N-A2 seed into the wallet) when none exists.
static CKeyingMaterial AccountSeed()
{
    std::string err;
    if (!MigrateLegacyLocked(err)) {
        if (WalletLocked()) ThrowUnlockNeeded();
        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: " + err);
    }
    if (pwalletMain->HaveYugenSeed()) {
        auto s = pwalletMain->GetYugenSeed();
        if (!s.has_value()) ThrowUnlockNeeded();
        // no account state yet: a seed stored by a node without -yugenprover, or a new account whose
        // durability check failed; it is used only once the record is confirmed on disk
        if ((!fs::exists(StoreFile()) || pwalletMain->fYugenSeedUnconfirmed) && !pwalletMain->YugenSeedDurable())
            throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the Yugen seed could not be confirmed on disk in wallet.dat");
        if (!fs::exists(StoreFile())) WriteNewStore(s.value());
        return s.value();
    }
    if (fs::exists(StoreFile()))
        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the wallet holds no Yugen seed for the existing account state; restore it (importwallet)");
    CKeyingMaterial seed;
    if (WalletLocked()) ThrowUnlockNeeded();
    auto d = DerivedSeed();
    if (!d.has_value()) throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Yugen account: the wallet is locked or has no mnemonic seed; unlock it to create the Yugen account");
    seed.assign(d->begin(), d->end());
    memory_cleanse(d->data(), d->size());
    if (!pwalletMain->SetYugenSeed(seed)) {
        if (WalletLocked()) ThrowUnlockNeeded();
        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: cannot store the Yugen seed in the wallet");
    }
    if (!pwalletMain->YugenSeedDurable()) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the Yugen seed could not be confirmed on disk in wallet.dat");
    WriteNewStore(seed);
    return seed;
}

// The state without what the chain and the hosts give back; kept: network, issued requests, the counters (never reused),
// paid requests, resolved addresses, queued sends. The names the pinned engine does not have are a later one's.
static void ClearChainState(const UniValue& v)
{
    static const std::set<std::string> none{"scanned", "host_synced", "host_read", "host_lists", "spends_from", "sync_incomplete"},
        list{"leaves", "notes", "deposit_utxos"}, object{"sizes", "hashes", "otag_hits", "spends"};
    UniValue o(UniValue::VOBJ);
    for (const std::string& k : v.getKeys()) {
        if (none.count(k)) o.pushKV(k, NullUniValue);
        else if (list.count(k)) o.pushKV(k, UniValue(UniValue::VARR));
        else if (object.count(k)) o.pushKV(k, UniValue(UniValue::VOBJ));
        else o.pushKV(k, find_value(v, k));
    }
    RemoveDurably(FirstScanFile());   // first: a crash in between must not leave a cleared state that looks finished
    WritePrivate(StoreFile(), o.write(1), false);
}

// The fingerprint of the wallet's Yugen seed record, "" without one. Works in a locked wallet.
static std::string AccountFp()
{
    LOCK(pwalletMain->cs_wallet);
    const auto rec = pwalletMain->CryptedYugenSeedRecord();
    if (rec.has_value()) return HexStr(rec->first.begin(), rec->first.end());
    const auto held = pwalletMain->GetYugenSeed();
    return held.has_value() ? FingerprintHex(held.value()) : "";
}

// The state file is this wallet's account, not that of another wallet file used with this data directory, and the engine can
// read it: else no engine runs on it, and no balance is taken from it. A file that still
// holds its seed (N-A5) is taken for the account of a wallet without a seed record: it moves there.
static bool OwnState(const UniValue& st, const std::string& account)
{
    if (!EngineReads(st)) return false;
    const UniValue& fp = find_value(st, "seed_fp");
    if (find_value(st, "seed").isStr()) return account.empty() || !fp.isStr() || fp.get_str().empty() || fp.get_str() == account;
    return !account.empty() && fp.isStr() && fp.get_str() == account;
}

static int ScannedOf(const UniValue& st)
{
    return Height(find_value(st, "scanned")).value_or(-1);
}

// The commitment of a note of the state file, hex.
static std::string NoteCm(const UniValue& n)
{
    return HexStr(NoteCommitment(n["v"].get_int64(), ParseHex(n["auth"].getValStr()), ParseHex(n["nkc"].getValStr()),
                                 ParseHex(n["rho"].getValStr()), ParseHex(n["rcm"].getValStr())));
}

enum class ScannedOn { CHAIN, AHEAD, FORK };

// Whether the state holds this node's chain up to its scanned block. The state's own contents are compared with the node's
// note tree (the tree size after each block, the commitments in order, each note's place), so the answer does not depend on
// how the file came to be: a run that failed after it saved, a crash, another release, a reorganisation. AHEAD: scanned
// above the node's tip, the same up to there. FORK: it differs above block `fork` (-1: nothing of it can be kept).
static ScannedOn CompareWithChain(const UniValue& st, int& fork)
try {
    fork = -1;
    const int scanned = ScannedOf(st);
    if (scanned < 0) return ScannedOn::CHAIN;
    // read before the lock: a state of a long chain takes long, and blocks wait for cs_main
    const UniValue &sizes = find_value(st, "sizes"), &leaves = find_value(st, "leaves"), &notes = find_value(st, "notes");
    if (!sizes.isObject() || !leaves.isArray() || !notes.isArray()) return ScannedOn::FORK;
    std::map<int, int64_t> have;
    for (size_t i = 0; i < sizes.size(); i++) {
        const int h = atoi(sizes.getKeys()[i]);
        if (h <= scanned) have[h] = sizes.getValues()[i].get_int64();
    }
    const auto last = have.find(scanned);
    if (last == have.end() || last->second != (int64_t)leaves.size()) return ScannedOn::FORK;
    std::vector<std::vector<unsigned char>> cms;   // the leaves; empty: not hex, equal to none
    cms.reserve(leaves.size());
    for (const auto& l : leaves.getValues()) cms.push_back(ParseHex(l.getValStr()));
    // the notes: each is the leaf at its place, once. One beyond the scanned blocks (the hosts can be ahead of this node) says
    // nothing. The height and the transaction are a host's word: Settle puts them right.
    std::set<int64_t> places;
    std::vector<Hash32> spent;
    for (const auto& note : notes.getValues()) {
        const int64_t pos = note["pos"].get_int64();
        if (pos < (int64_t)leaves.size() && (pos < 1 || leaves[pos].getValStr() != NoteCm(note) || !places.insert(pos).second)) return ScannedOn::FORK;
        if (!note["spent_in"].isStr()) continue;
        const std::vector<unsigned char> b = ParseHex(note["nf"].getValStr());
        spent.emplace_back(Hash32{});
        if (b.size() == spent.back().size()) std::copy(b.begin(), b.end(), spent.back().begin());
    }
    LOCK(cs_main);
    const yugen::PoolState& pool = yugen::Current(Params());
    const int act = ActivationHeight(), top = std::min(scanned, pool.tipHeight);
    const auto nodeSize = [&](int h) -> int64_t {   // leaves after block h, the constant leaf 0 included
        if (h < act) return 0;
        const auto next = pool.blocks.find(h + 1);
        return next == pool.blocks.end() ? (int64_t)pool.cms.size() + 1 : (int64_t)next->second.treeSizeBefore;
    };
    if (scanned <= pool.tipHeight) for (const auto& nf : spent) {
        const auto at = pool.nfHeight.find(nf);
        if (at == pool.nfHeight.end() || at->second > scanned) return ScannedOn::FORK;
    }
    int bad = std::max(top, act - 1) + 1;   // the first block that differs
    for (int h = act; h < bad; h++) {
        const auto it = have.find(h);
        if (it == have.end() || it->second != nodeSize(h)) bad = h;
    }
    const int64_t n = std::min<int64_t>(cms.size(), nodeSize(bad - 1));
    for (int64_t i = 1; i < n; i++) {
        const auto& cm = pool.cms[i - 1];
        if (!std::equal(cms[i].begin(), cms[i].end(), cm.begin(), cm.end())) {
            for (int h = act; h < bad; h++) if (have[h] > i) bad = h;
            break;
        }
    }
    if (bad <= top) { fork = bad - 1; return ScannedOn::FORK; }
    return scanned > pool.tipHeight ? ScannedOn::AHEAD : ScannedOn::CHAIN;
} catch (const std::exception&) {   // a value of another type than the engine writes
    fork = -1;
    return ScannedOn::FORK;
}

// What the node knows better than the engine, which marks a note as spent only when it reads the block with the spend, but
// gets a note from the hosts later than that, with a height and a transaction the host says. Sets `spent_in` of notes spent in
// the scanned blocks, and the height and the transaction from the note's place in the tree; true if something was changed.
static bool Settle(UniValue& st)
{
    const UniValue &notes = find_value(st, "notes"), &leaves = find_value(st, "leaves");
    if (!notes.isArray() || !leaves.isArray()) return false;
    const int scanned = ScannedOf(st);
    UniValue out(UniValue::VARR);
    bool changed = false;
    LOCK(cs_main);
    const yugen::PoolState& pool = yugen::Current(Params());
    for (const auto& n : notes.getValues()) {
        UniValue c = n;
        const int64_t pos = Int(n["pos"]).value_or(0);
        const auto first = [](const yugen::BlockRecord& rec) { return (int64_t)std::max<uint64_t>(1, rec.treeSizeBefore); };   // leaf 0 is a constant
        const auto made = [&](const auto& x) { return pos >= first(x.second) && pos < first(x.second) + 2 * (int64_t)x.second.transfers.size(); };
        if (pos >= 1 && pos < (int64_t)leaves.size()) {
            auto it = pool.blocks.find(Height(n["height"]).value_or(-1));
            if (it == pool.blocks.end() || !made(*it)) it = std::find_if(pool.blocks.begin(), pool.blocks.end(), made);
            if (it != pool.blocks.end()) {
                const std::string txid = it->second.transfers[(pos - first(it->second)) / 2].first.GetHex();
                if (Height(n["height"]) != it->first || n["txid"].getValStr() != txid) {
                    c.pushKV("height", it->first);
                    c.pushKV("txid", txid);
                    changed = true;
                }
            }
        }
        const std::vector<unsigned char> b = ParseHex(n["nf"].getValStr());
        Hash32 nf;
        if (!n["spent_in"].isStr() && b.size() == nf.size()) {
            std::copy(b.begin(), b.end(), nf.begin());
            const auto at = pool.nfHeight.find(nf);
            const auto rec = at == pool.nfHeight.end() || at->second > scanned ? pool.blocks.end() : pool.blocks.find(at->second);
            if (rec != pool.blocks.end())
                for (const auto& [txid, t] : rec->second.transfers)
                    if (t.size() >= yugen::FIXED_LEN && (std::equal(nf.begin(), nf.end(), t.begin() + 4) || std::equal(nf.begin(), nf.end(), t.begin() + 36))) {
                        c.pushKV("spent_in", txid.GetHex());
                        c.pushKV("pending", NullUniValue);
                        changed = true;
                        break;
                    }
        }
        out.push_back(c);
    }
    if (changed) st.pushKV("notes", out);
    return changed;
}

struct Look {
    bool own{false};     // the state file is this wallet's account
    int scanned{-1};     // -1: nothing yet
    ScannedOn on{ScannedOn::CHAIN};
    int fork{-1};
    std::optional<int> synced;   // the hosts are read up to this block
};

static Look LookAt(const UniValue& st)
{
    Look r;
    r.own = OwnState(st, AccountFp());
    r.scanned = ScannedOf(st);
    r.on = CompareWithChain(st, r.fork);
    r.synced = Height(find_value(st, "host_synced"));
    return r;
}

// LookAt of the state file as it is now; reads it only if it, the tip or the wallet's account has changed.
static Look StateLook()
{
    typedef std::tuple<ino_t, off_t, int64_t, int64_t, uint256, std::string> Key;
    static std::mutex m;
    static std::optional<std::pair<Key, Look>> last;
    const auto key = []() -> std::optional<Key> {
        struct stat sb;
        if (stat(StoreFile().string().c_str(), &sb) != 0) return std::nullopt;
#ifdef __APPLE__
        const struct timespec& t = sb.st_mtimespec;
#else
        const struct timespec& t = sb.st_mtim;
#endif
        const std::string account = AccountFp();
        LOCK(cs_main);
        return Key(sb.st_ino, sb.st_size, t.tv_sec, t.tv_nsec, chainActive.Tip() == nullptr ? uint256() : chainActive.Tip()->GetBlockHash(), account);
    };
    const auto k = key();
    if (!k.has_value()) return Look();
    {
        std::lock_guard<std::mutex> g(m);
        if (last.has_value() && last->first == k.value()) return last->second;
    }
    const Look r = LookAt(ReadStore());
    if (key() != k) return r;
    std::lock_guard<std::mutex> g(m);
    last = std::make_pair(k.value(), r);
    return r;
}

// The state file if it is this wallet's account, else an empty object. Its notes are safe to read: each place once, without
// those beyond the scanned blocks.
static UniValue ReadOwnStore()
{
    UniValue st = ReadStore();
    if (!OwnState(st, AccountFp())) return UniValue(UniValue::VOBJ);
    Settle(st);
    const UniValue &notes = find_value(st, "notes"), &leaves = find_value(st, "leaves");
    if (!notes.isArray() || !leaves.isArray()) return st;
    UniValue in(UniValue::VARR);
    std::set<int64_t> places;
    for (const auto& n : notes.getValues()) {
        const auto pos = Int(n["pos"]);
        if (pos.has_value() && *pos < (int64_t)leaves.size() && Height(n["height"]).has_value() && Int(n["v"], MAX_MONEY).has_value() &&
            places.insert(*pos).second) in.push_back(n);
    }
    if (in.size() < notes.size()) st.pushKV("notes", in);
    return st;
}

// The engine keeps the hashes of the last blocks (a later pin does) and will see by itself that the last one left the chain.
static bool EngineSeesFork(const UniValue& v)
{
    const UniValue& hashes = find_value(v, "hashes");
    if (!hashes.isObject()) return false;
    LOCK(cs_main);
    const int top = std::min(ScannedOf(v), chainActive.Height());
    int h = -1;
    std::string hash;
    for (size_t i = 0; i < hashes.size(); i++) {
        const int x = atoi(hashes.getKeys()[i]);
        if (x > h && x <= top) { h = x; hash = hashes.getValues()[i].getValStr(); }
    }
    return h >= 0 && chainActive[h]->GetBlockHash().GetHex() != hash;
}

// Takes the state `v` back to block `fork` if no Yugen output was scanned above it (true), else to the start. Called with
// engineMutex held.
static bool TakeBack(UniValue& v, int fork)
{
    int64_t size = -1;
    const UniValue& leaves = find_value(v, "leaves");
    if (fork >= ActivationHeight()) size = find_value(find_value(v, "sizes"), strprintf("%d", fork)).get_int64();
    bool keep = size == (int64_t)leaves.size();
    if (keep) for (const auto& n : find_value(v, "notes").getValues()) keep = keep && (Int(n["pos"]).value_or(0) >= size || Height(n["height"]).value_or(fork + 1) <= fork);
    if (keep) {
        if (Height(find_value(v, "host_synced")).value_or(-1) > fork) v.pushKV("host_synced", fork / SYNC_PERIOD * SYNC_PERIOD);
        v.pushKV("scanned", fork);
        WritePrivate(StoreFile(), v.write(1), false);
    } else {
        ClearChainState(v);
    }
    return keep;
}

// Brings a state that does not hold this chain back: to the fork if no Yugen output was scanned above it, else to the start.
// Called with engineMutex held.
static void FollowReorg()
{
    const Look l = StateLook();
    if (!l.own || l.on != ScannedOn::FORK) return;
    UniValue v = ReadStore();
    if (EngineSeesFork(v)) return;
    const bool keep = TakeBack(v, l.fork);
    LogPrintf("Yugen account: the state does not hold this chain above block %d; scanning again from block %d\n", l.fork, (keep ? l.fork : ActivationHeight() - 1) + 1);
}

// The engine reads the blocks after the node has searched them (PrepareScan). If block `to` is another one now, the engine may
// have scanned blocks that were not searched for one-time addresses and own outgoing tags: the state goes back to `from`, and
// the next run searches the blocks that are there then. If it is the same block, the state is of the searched chain or
// CompareWithChain sees the difference. Called with engineMutex held, after every engine run and before the next.
static void DropUnsearched()
{
    const Searched s = ReadSearched();
    if (s.hash.IsNull()) return;
    bool off;
    {
        LOCK(cs_main);
        off = OffSearched(s);
    }
    UniValue v;
    if (off) v = ReadStore();
    if (!off || !OwnState(v, AccountFp()) || ScannedOf(v) <= s.from) {
        fs::remove(SearchedFile());
        return;
    }
    bool keep = false;
    try {
        keep = TakeBack(v, s.from);
    } catch (const std::exception&) {   // no size for that block
        ClearChainState(v);
    }
    tookBack = true;
    // the file stays: an answer made from the state as it was is not final (StatusOf)
    LogPrintf("Yugen account: the chain changed above block %d during an engine run; scanning again from block %d\n", s.from, (keep ? s.from : ActivationHeight() - 1) + 1);
}

// Another host pair than the one host_synced is about: payments at the new pair are read from the start.
static void FollowHosts()
{
    const std::string hosts = GetArg("-yugenhosts", "");
    const auto lines = ReadLines(HostsFile());
    if (hosts.empty() || (!lines.empty() && lines[0] == hosts)) return;
    UniValue v = ReadStore();
    if (find_value(v, "host_synced").isNum()) {
        for (const char* k : {"host_synced", "host_read", "host_lists"}) if (v.exists(k)) v.pushKV(k, NullUniValue);
        WritePrivate(StoreFile(), v.write(1), false);
    }
    WritePrivate(HostsFile(), hosts + "\n", false);
}

// The last block of a scan step after block `from`: ScanStep() blocks at most, and the first ones that hold STEP_TRANSFERS.
static int StepEnd(int from)
{
    LOCK(cs_main);
    const yugen::PoolState& pool = yugen::Current(Params());
    const int tip = chainActive.Height(), to = std::min(tip, from + ScanStep());
    size_t transfers = 0;
    for (auto it = pool.blocks.upper_bound(from); it != pool.blocks.end() && it->first < to; ++it)
        if ((transfers += it->second.transfers.size()) >= STEP_TRANSFERS) return it->first;
    return std::max(from, to);
}

// Before every engine run, with engineMutex held: makes the state one the engine can go on from. Returns the last block the
// engine may be shown: the state is prepared for the blocks up to there only. Throws ChainMoved if the blocks changed
// during the search.
static int SearchAndPrepare(const CKeyingMaterial& seed, bool step)
{
    DropUnsearched();
    FollowReorg();
    FollowHosts();
    const std::string account = AccountFp();
    FirstScan first = ReadFirstScan(account);
    UniValue v = ReadStore();
    if (!first.done && ScannedOf(v) > first.to) {
        LogPrintf("Yugen account: scanning again from block %d: the one-time addresses given out before are not known\n", ActivationHeight());
        ClearChainState(v);
        first = FirstScan();
        v = ReadStore();
    }
    const int tip = Tip(), from = std::max(ScannedOf(v), ActivationHeight() - 1);
    const int to = first.done && !step ? std::max(from, tip) : StepEnd(from);
    const TagKeys keys(seed, NetworkId());
    searching = Searched();
    if (to > from) {
        LOCK(cs_main);
        if (chainActive[to] == nullptr) throw ChainMoved();
        searching = Searched{from, to, chainActive[to]->GetBlockHash()};
    }
    if (RaiseOutgoingTags(v, keys, from + 1, to)) WritePrivate(StoreFile(), v.write(1), false);
    if (!first.fresh) ListRequests(v, keys, first.done, from, to, tip);
    // before the engine can save: also after a crash its state is not taken for one of other blocks than the searched ones
    if (searching.hash.IsNull()) RemoveDurably(SearchedFile());
    else WritePrivate(SearchedFile(), strprintf("%d %d %s\n", from, to, searching.hash.GetHex()), false);
    if (first.done) return to;
    WritePrivate(FirstScanFile(), strprintf("%s %d %s\n", first.fresh ? "new" : "scan", to, account), false);
    return to;
}

static int PrepareScan(const CKeyingMaterial& seed, bool step)
{
    for (int i = 0; i < 5; i++) {
        try {
            return SearchAndPrepare(seed, step);
        } catch (const ChainMoved&) {
        }
    }
    throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the chain changed during the search of the new blocks");
}

// After an engine run, whatever its result: the state may have been saved before it failed.
static void FinishRun()
try {
    DropUnsearched();
    const auto tip = [] { LOCK(cs_main); return chainActive.Tip() == nullptr ? uint256() : chainActive.Tip()->GetBlockHash(); };
    for (int i = 0; i < 5; i++) {   // the spends of the chain the state holds, not of another: again if a block came in between
        const uint256 before = tip();
        UniValue v = ReadStore();
        int fork;
        if (!OwnState(v, AccountFp()) || CompareWithChain(v, fork) != ScannedOn::CHAIN || !Settle(v)) break;
        if (tip() != before) continue;
        WritePrivate(StoreFile(), v.write(1), false);
        break;
    }
    const Look l = StateLook();
    if (!l.own || l.scanned < 0 || l.on != ScannedOn::CHAIN || Tip() - l.scanned > SCAN_LAG) return;
    const std::string account = AccountFp();
    const FirstScan first = ReadFirstScan(account);
    if (first.done || l.scanned > first.to) return;
    WritePrivate(FirstScanFile(), "done " + account + "\n", false);
    LogPrintf("Yugen account: first scan finished at block %d\n", l.scanned);
} catch (const UniValue& e) {   // the engine's answer stands; the next run comes here again
    LogPrintf("Yugen account: after the engine run: %s\n", find_value(e, "message").getValStr());
} catch (const std::exception& e) {
    LogPrintf("Yugen account: after the engine run: %s\n", e.what());
}

static std::string ForeignState()
{
    return "the account state in " + Dir().string() + " belongs to another wallet, or cannot be read; move that directory aside to scan for this wallet";
}

// The transfers the running engine handed over (EngineSubmit), so that a run which fails afterwards is not taken for a payment
// that was not made.
static std::mutex submitMutex;
static bool submitOpen = false;                 // an engine run is on
static std::vector<Handover> submitted;         // sent, or not known yet
static std::set<std::string> submittedBefore;   // the transfers the state held as submitted when the run began
static std::atomic<bool> unrecorded{false};     // a session with the hosts sent a payment that its state does not hold

EngineSubmit::EngineSubmit(const CTransaction& tx) : txid(tx.GetHash().GetHex())
{
    std::lock_guard<std::mutex> g(submitMutex);
    if (!submitOpen) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the engine run is over; not sent");
    const auto t = tx.GetYugenTransfer();
    submitted.push_back({txid, t ? HexStr(t->nf[0].begin(), t->nf[0].end()) : "", (int)tx.nExpiryHeight, false, submittedBefore.count(txid) > 0});
}

void EngineSubmit::Done(bool sent)
{
    std::lock_guard<std::mutex> g(submitMutex);
    const auto it = std::find_if(submitted.begin(), submitted.end(), [&](const Handover& s) { return s.txid == txid; });
    if (it == submitted.end()) return;   // its run is over
    if (sent) it->sent = true;
    else submitted.erase(it);
}

// The start of an engine run on the account state `state`. The engine submits a transfer of its `submitted` list again when the
// node no longer knows it (yew yewd/yugen/wallet/src/engine.rs follow_submitted, in every chain scan): such a handover is
// marked `resent`, and is no payment of this run.
void OpenSubmits(const UniValue& state)
{
    std::lock_guard<std::mutex> g(submitMutex);
    submitOpen = true;
    submitted.clear();
    submittedBefore.clear();
    const UniValue& list = find_value(state, "submitted");
    if (list.isArray()) for (const auto& s : list.getValues())
        if (s.isObject() && s["txid"].isStr()) submittedBefore.insert(s["txid"].get_str());
}

// The end of an engine run: nothing it asked for is sent from now on.
std::vector<Handover> CloseSubmits()
{
    std::lock_guard<std::mutex> g(submitMutex);
    submitOpen = false;
    submittedBefore.clear();
    return std::exchange(submitted, {});
}

const Handover* OwnPayment(const std::vector<Handover>& handed)
{
    for (auto it = handed.rbegin(); it != handed.rend(); ++it)
        if (!it->resent) return &*it;
    return nullptr;
}

std::vector<std::string> FailUnrecorded(UniValue& state, const std::vector<Handover>& handed)
{
    std::vector<std::string> lost;
    const UniValue& sends = find_value(state, "pending_sends");
    std::set<std::string> known;
    if (sends.isArray()) for (const auto& p : sends.getValues()) known.insert(p["txid"].getValStr());
    for (const auto& t : handed)
        if (!t.resent && !known.count(t.txid)) lost.push_back(t.txid);
    if (lost.empty() || !sends.isArray()) return lost;
    UniValue out(UniValue::VARR);
    for (UniValue p : sends.getValues()) {
        if (p["state"].getValStr() == "waiting") {
            p.pushKV("state", "failed");
            p.pushKV("error", "the engine stopped during the payments");
        }
        out.push_back(p);
    }
    state.pushKV("pending_sends", out);
    return lost;
}

bool FollowQueued(UniValue& state)
{
    const UniValue& sends = find_value(state, "pending_sends");
    const UniValue& list = find_value(state, "submitted");
    if (!sends.isArray() || !list.isArray()) return false;
    bool changed = false;
    UniValue out(UniValue::VARR);
    for (UniValue p : sends.getValues()) {
        if (p.isObject() && p["state"].getValStr() == "waiting" && p["id"].isNum()) {
            // of several records of one payment: a mined one before a submitted one, then the latest
            const UniValue* best = nullptr;
            for (const auto& t : list.getValues()) {
                if (!t.isObject() || !t["queued"].isNum() || t["queued"].getValStr() != p["id"].getValStr() || !t["txid"].isStr()) continue;
                const std::string ts = t["state"].getValStr();
                if (ts != "submitted" && ts != "mined") continue;   // "unmined": not paid, it is sent again
                if (!best || ts == "mined" || (*best)["state"].getValStr() != "mined") best = &t;
            }
            if (best) {
                p.pushKV("state", (*best)["state"]);
                p.pushKV("txid", (*best)["txid"]);
                p.pushKV("expiry", (*best)["expiry"]);
                changed = true;
            }
        }
        out.push_back(p);
    }
    if (changed) state.pushKV("pending_sends", out);
    return changed;
}

bool UnrecordedTransfer()
{
    return unrecorded;
}

// After a session with the hosts, which sends the queued payments. A payment whose transfer the state does not hold would be
// queued still and sent again: nothing stays queued then.
static void NoteUnrecorded(const std::vector<Handover>& handed)
try {
    if (handed.empty()) return;
    UniValue st = ReadStore();
    const std::vector<std::string> lost = FailUnrecorded(st, handed);
    if (lost.empty()) return;
    unrecorded = true;
    for (const auto& txid : lost) LogPrintf("Yugen account: the state does not say that transfer %s of a queued payment was sent\n", txid);
    if (find_value(st, "pending_sends").isArray()) WritePrivate(StoreFile(), st.write(1), false);
} catch (const UniValue& e) {
    LogPrintf("Yugen account: the queued payments: %s\n", find_value(e, "message").getValStr());
}

// The engine was stopped at its time limit.
struct EngineTimeout : public std::runtime_error { using std::runtime_error::runtime_error; };

// The answer of an engine run; throws what it failed with.
static UniValue EngineAnswer(const std::string& out, int status, bool timedOut, int64_t timeoutSecs)
{
    if (timedOut && !ShutdownRequested()) throw EngineTimeout(strprintf("Yugen account: the wallet engine was stopped after %d s", timeoutSecs));
    if (timedOut) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the wallet engine timed out (-yugenprovetimeout) or the node is shutting down");
    UniValue v;
    std::string line = out.substr(0, out.find('\n'));
    if (!v.read(line))
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Yugen account: the wallet engine failed (exit %d; is -yugenprover the yewd-yugen binary?)",
                                                       WIFEXITED(status) ? WEXITSTATUS(status) : -1));
    if (v.isObject() && !find_value(v, "error").isNull() && find_value(v, "error").isStr())
        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: " + find_value(v, "error").get_str());
    if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0))
        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the wallet engine failed");
    return v;
}

static const int64_t LEAF_FEE = 100000 + 155600;  // BASE_FEE + LEAF_PROOF_FEE (spec 0.5.2 §2, §16.1)

// One engine run; engineMutex held, no other lock. With `step` it is shown at most ScanStep() blocks more than it has scanned.
static UniValue CallLocked(const std::string& method, const UniValue& params, int64_t timeoutSecs, bool step = false)
{
    if (!Configured()) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: set -yugenprover (or -yugenwallet) to the yewd-yugen binary; Yugen needs a height");
    fs::create_directories(Dir());
    std::vector<std::string> argv{Binary(), "-datadir=" + Dir().string(), "-network=" + NetworkName(),
                                  strprintf("-node=127.0.0.1:%d", GetArg("-rpcport", BaseParams().RPCPort()))};
    // No secret on the command line (it is visible to every local user): the engine gets a per-call RPC credential (valid while that engine call runs) for
    // this call in a 0600 cookie-format file removed after the call, never the node's own rpcpassword or cookie.
    // doc/yugen-bundler-first.md rule 4: a request authorised by it is the engine's, so the node hands the transfers
    // the engine submits (submittransfer) to a bundler first (wallet/rpcwallet.cpp YugenEngineSubmitTransfer).
    const std::string cred = "__yugenengine:" + GetRandHash().GetHex();
    const fs::path credFile = Dir() / strprintf(".rpccred-%s", GetRandHash().GetHex().substr(0, 16));
    {
        int cfd = open(credFile.string().c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (cfd < 0) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: cannot write the engine's credential file");
        const bool ok = write(cfd, cred.data(), cred.size()) == (ssize_t)cred.size();
        close(cfd);
        if (!ok) { fs::remove(credFile); throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: cannot write the engine's credential file"); }
        argv.push_back("-rpccookiefile=" + credFile.string());
    }
    AddYugenEngineCredential(cred);
    struct CredGuard {
        const std::string& c; const fs::path& f;
        ~CredGuard() { RemoveYugenEngineCredential(c); boost::system::error_code ec; fs::remove(f, ec); }
    } credGuard{cred, credFile};
    if (!GetArg("-yugenhosts", "").empty()) argv.push_back("-yugenhosts=" + GetArg("-yugenhosts", ""));
    if (mapArgs.count("-yugenbundlerwait")) argv.push_back(strprintf("-yugenbundlerwait=%d", GetArg("-yugenbundlerwait", 8)));
    // N-A5: the seed lives in wallet.dat only; the engine gets it per call on fd 3, never argv, env or a file.
    CKeyingMaterial seed = AccountSeed();
    UniValue before = ReadStore();
    if (!OwnState(before, AccountFp()))
        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: " + ForeignState());
    // before the engine can send such a payment a second time
    if (FollowQueued(before)) {
        LogPrintf("Yugen account: a queued payment whose transfer was recorded but not its payment (a run that stopped) follows that transfer\n");
        WritePrivate(StoreFile(), before.write(1), false);
    }
    if (method != "sync" && method != "syncstatus") RemoveDurably(UnusedFile());   // before it can give an address out
    struct Cap { explicit Cap(int c) { engineTipCap = c; } ~Cap() { engineTipCap = -1; } } cap(PrepareScan(seed, step));
    argv.push_back("-seedfd=3");
    argv.push_back(method);
    argv.push_back(params.write());
    if (timeoutSecs <= 0) timeoutSecs = GetArg("-yugenprovetimeout", 1800);
    int status = 0;
    bool timedOut = false;
    OpenSubmits(before);
    std::string out = RunProcess(argv, timeoutSecs, status, timedOut, &seed);
    const auto handed = CloseSubmits();
    FinishRun();
    const bool payment = method == "send" || method == "withdraw";
    if (!payment) NoteUnrecorded(handed);
    try {
        return EngineAnswer(out, status, timedOut, timeoutSecs);
    } catch (...) {
        // its own transfer, never one of an earlier payment that this run's scan submitted again
        const Handover* own = payment ? OwnPayment(handed) : nullptr;
        if (!own) throw;
        const Handover& tx = *own;
        if (!tx.sent)
            throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Yugen account: it is not known whether the payment was sent (transaction %s). It can be mined up to block %d; "
                                                           "pay again only if listtransactions does not show it after that block", tx.txid, tx.expiry));
        LogPrintf("Yugen account: the engine failed after the transfer %s was sent\n", tx.txid);
        UniValue r(UniValue::VOBJ);
        r.pushKV("txid", tx.txid);
        r.pushKV("nf1", tx.nf1);
        r.pushKV("fee", ValueFromAmount(LEAF_FEE));
        return r;
    }
}

// -1: nothing yet.
static int ScannedHeight() { return StateLook().scanned; }

// More blocks are left than one background step takes, or the first scan is not finished: read paths do not wait for it.
static bool FarBehind()
{
    return !ReadFirstScan(AccountFp()).done || StepEnd(std::max(ScannedHeight(), ActivationHeight() - 1)) < Tip();
}

// An RPC call that waits for the engine. Only half of the workers may.
struct RpcWaiter {
    RpcWaiter() { allowed = ++rpcWaiters <= std::max<int>(1, GetArg("-rpcthreads", DEFAULT_HTTP_THREADS) / 2); }
    ~RpcWaiter() { rpcWaiters--; }
    bool allowed;
};

// Takes the engine, for at most `secs`; the background scan starts no new run meanwhile. The number of RPC calls that wait is
// limited, so that others are always answered; the engine's own calls into this node have a worker of their own
// (httpserver.cpp). Nothing else blocks on engineMutex in an RPC worker.
static bool LockEngine(std::unique_lock<std::timed_mutex>& g, int secs, const std::function<bool()>& needed = nullptr)
{
    g = std::unique_lock<std::timed_mutex>(engineMutex, std::defer_lock);
    const auto got = [&]() {
        if (engineHolds == 0) return true;
        g.unlock();
        return false;
    };
    if (g.try_lock() && got()) return true;
    if (secs <= 0) return false;
    RpcWaiter waiter;
    if (!waiter.allowed) return false;
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(secs);
    while (std::chrono::steady_clock::now() < end && !ShutdownRequested() && (!needed || needed())) {
        if (engineHolds > 0) MilliSleep(100);
        else if (g.try_lock_for(std::chrono::milliseconds(250)) && got()) return true;
    }
    return false;
}

int ReleasePendingSpend(const std::string& txid)
{
    // doc/yugen-bundler-first.md "Account transfers": the engine (yew 43b8245b) clears a note's pending spend only
    // when the note's nullifier is mined or its own record ends (expiry and 100 more blocks scanned), and has no call
    // to release one; the node, which knows the transfer can no
    // longer be mined, clears it in the state file, between engine runs (engineMutex), as the engine writes it.
    std::unique_lock<std::timed_mutex> g(engineMutex, std::try_to_lock);
    if (!g.owns_lock()) return -1;
    if (!fs::exists(StoreFile())) return 0;
    UniValue v = ReadStoreSecure();
    if (!find_value(v, "seed").isNull()) {
        CleanseStr(find_value(v, "seed").get_str());
        return -1;   // a legacy state file (its seed not yet moved into wallet.dat): left to the migration first
    }
    const UniValue& notes = find_value(v, "notes");
    if (!notes.isArray()) return 0;
    UniValue out(UniValue::VARR);
    int n = 0;
    for (const UniValue& note : notes.getValues()) {
        UniValue c = note;
        const UniValue& pend = find_value(note, "pending");
        if (note.isObject() && pend.isStr() && pend.get_str() == txid && find_value(note, "spent_in").isNull()) {
            c.pushKV("pending", NullUniValue);
            n++;
        }
        out.push_back(c);
    }
    if (n == 0) return 0;
    v.pushKV("notes", out);
    WritePrivate(StoreFile(), v.write(1), false);
    LogPrintf("Yugen account: %d note(s) held by transfer %s are spendable again (it can no longer be mined)\n", n, txid);
    return n;
}

UniValue Call(const std::string& method, const UniValue& params)
{
    // the operation thread of z_sendmany, never an RPC worker: it may wait for a running proof
    std::unique_lock<std::timed_mutex> g(engineMutex, std::defer_lock);
    while (!g.try_lock_for(std::chrono::milliseconds(500)) || engineHolds > 0) {
        if (g.owns_lock()) { g.unlock(); MilliSleep(100); }
        if (ShutdownRequested()) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the node is shutting down");
    }
    // the engine would scan the rest in this one call, and could spend no note it has not found
    if (Exists() && FarBehind())
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Yugen account: scanned to block %d of %d; send when z_gettotalbalance no longer reports yugen_status \"scanning\"",
                                                       std::max(ScannedHeight(), ActivationHeight() - 1), Tip()));
    try {
        return CallLocked(method, params, 0);
    } catch (const EngineTimeout& e) {
        throw JSONRPCError(RPC_WALLET_ERROR, std::string(e.what()) + " (-yugenprovetimeout)");
    }
}

// The state is more than SCAN_LAG blocks behind the tip, or does not hold this chain.
static bool Stale()
{
    const Look l = StateLook();
    return l.on != ScannedOn::CHAIN || Tip() - l.scanned > SCAN_LAG;
}

// Brings the state up to the tip if that takes at most about READ_WAIT seconds (twice that with `wait`: first for a running
// engine call); then the state file is read as it stands (atomic renames keep it whole). More is left to the background scan
// (N-A6). A locked wallet has no seed to scan with: the state as of the last unlocked call is read (it holds no secret).
static void Scan(bool wait)
{
    if (WalletLocked() || !Exists() || !StateLook().own || readsWait || FarBehind()) return;
    std::unique_lock<std::timed_mutex> g;
    if (!LockEngine(g, wait ? READ_WAIT : 0, Stale)) return;
    try {
        CallLocked("syncstatus", UniValue(UniValue::VARR), READ_WAIT, true);
    } catch (const EngineTimeout&) {
        readsWait = true;
        Wake();
    }
}

UniValue State(bool scan)
{
    if (scan) Scan(true);
    return ReadOwnStore();
}

std::vector<std::string> Addresses()
{
    if (fs::exists(StoreFile()) && !StateLook().own) return {};
    std::lock_guard<std::mutex> g(addrMutex);
    return ReadLines(AddrFile());
}

bool IsOwnAddress(const std::string& s)
{
    for (const auto& a : Addresses()) if (a == s) return true;
    return false;
}

std::string NewAddress(bool onetime)
{
    UniValue p(UniValue::VARR);
    UniValue o(UniValue::VOBJ);
    o.pushKV("onetime", onetime);
    p.push_back(o);
    std::unique_lock<std::timed_mutex> g;
    if (!LockEngine(g, CALL_WAIT)) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the engine is busy with a scan or a payment; try again");
    UniValue a;
    try {
        a = CallLocked("getaddress", p, CALL_TIMEOUT);
    } catch (const EngineTimeout& e) {
        throw JSONRPCError(RPC_WALLET_ERROR, e.what());
    }
    if (!a.isStr()) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: getaddress returned no address");
    if (onetime) {   // a restore must find it (PaidRequests)
        UniValue st = ReadStore();
        std::vector<UniValue> issued = find_value(st, "requests").getValues();
        const UniValue last = issued.empty() ? UniValue() : issued.back();
        const auto day = Height(last[0]);
        const auto number = Int(last[1], 0xffff);
        if (!day.has_value() || !number.has_value()) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: getaddress did not save its number");
        if (*number > Highest(PaidOf(st, Tip() - REQUEST_PAID_DEPTH), *day) + REQUEST_SEARCH) {
            issued.pop_back();   // not given out
            UniValue out(UniValue::VARR);
            out.push_backV(issued);
            st.pushKV("requests", out);
            WritePrivate(StoreFile(), st.write(1), false);
            throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Yugen account: the last %d one-time addresses of today are not paid yet, and a restore of the wallet searches no "
                                                           "further: use the short address, or try again after a payment to one of them has %d confirmations, or in "
                                                           "at most %d blocks", REQUEST_SEARCH, REQUEST_PAID_DEPTH, REQUEST_DAY_BLOCKS));
        }
    }
    std::lock_guard<std::mutex> ga(addrMutex);
    auto have = ReadLines(AddrFile());
    if (std::find(have.begin(), have.end(), a.get_str()) == have.end()) {
        const std::string line = a.get_str() + "\n";
        int fd = open(AddrFile().string().c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (fd < 0) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: cannot write the address file");
        const bool ok = write(fd, line.data(), line.size()) == (ssize_t)line.size() && fsync(fd) == 0;
        close(fd);
        if (!ok) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: cannot write the address file");
    }
    return a.get_str();
}

void NoteNewWallet(const CWallet* wallet)
{
    if (ActivationHeight() == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) return;
    auto own = DerivedSeedOf(wallet);
    if (!own.has_value()) return;
    const CKeyingMaterial seed(own->begin(), own->end());
    memory_cleanse(own->data(), own->size());
    WritePrivate(UnusedFile(), FingerprintHex(seed) + "\n", false);
}

// Nobody can have an address of this account: its recovery phrase was made with this data directory (NoteNewWallet), no
// engine call but the scan has run for it, an earlier release gave no address out, and the scanned chain holds no note of it
// (the phrase, or a copy of the directory, could be in use elsewhere). Only then may an import replace it.
static bool UnusedAccount()
{
    const auto lines = ReadLines(UnusedFile());
    const std::string account = AccountFp();
    if (account.empty() || lines.empty() || lines[0] != account) return false;
    if (!fs::exists(StoreFile()) || !Addresses().empty()) return false;
    const UniValue st = ReadOwnStore();
    if (!find_value(st, "notes").isArray() || !find_value(st, "notes").empty()) return false;
    const std::string status = GetScanStatus().status;
    return status == "complete" || status == "incomplete";
}

static SecureString HexOf(const CKeyingMaterial& s)
{
    static const char hexd[] = "0123456789abcdef";
    SecureString h;
    h.reserve(s.size() * 2);
    for (unsigned char c : s) { h.push_back(hexd[c >> 4]); h.push_back(hexd[c & 15]); }
    return h;
}

SecureString SeedHex(bool& unused)
{
    unused = false;
    if (pwalletMain == nullptr) return SecureString();
    // A seed held in wallet.dat is dumped whether or not this node runs Yugen (-yugenprover): a backup never
    // depends on the node's configuration.
    if (!Configured()) {
        if (!pwalletMain->HaveYugenSeed()) return SecureString();
        auto s = pwalletMain->GetYugenSeed();
        if (!s.has_value()) {
            if (WalletLocked()) ThrowUnlockNeeded();
            throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the wallet holds a Yugen seed that cannot be read; the backup would not restore it");
        }
        return HexOf(s.value());
    }
    // callers hold cs_main/cs_wallet, which a running engine's RPC callbacks need: never wait for the engine here
    std::unique_lock<std::timed_mutex> g(engineMutex, std::try_to_lock);
    std::string err;
    if (g.owns_lock()) MigrateLegacyLocked(err);
    const bool account = fs::exists(StoreFile());
    if (!pwalletMain->HaveYugenSeed() && !account) return SecureString();  // no Yugen account
    unused = UnusedAccount();
    auto s = pwalletMain->GetYugenSeed();
    // a backup that silently leaves out the seed of an existing account loses its funds: refuse instead
    if (!s.has_value()) {
        if (WalletLocked()) ThrowUnlockNeeded();
        std::string why;
        if (!err.empty()) why = err;
        else if (!g.owns_lock()) why = "the Yugen engine is busy; retry when the Yugen engine is idle";
        else why = "the wallet holds no Yugen seed for the existing account state; restore it (importwallet)";
        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the account exists but its seed is not available (" + why +
                                             "); the backup would not restore it");
    }
    return HexOf(s.value());
}

// An import must not take the place of the account of this wallet's recovery phrase, which is not made yet: that may be in use
// elsewhere (unless the phrase was made here), or be used later.
static bool TakesPhraseAccount(const CKeyingMaterial& given, bool unused)
{
    auto own = DerivedSeed();
    if (!own.has_value()) return false;
    const CKeyingMaterial seed(own->begin(), own->end());
    memory_cleanse(own->data(), own->size());
    if (SeedEqual(seed, given)) return false;
    const auto lines = ReadLines(UnusedFile());
    return unused || lines.empty() || lines[0] != FingerprintHex(seed);
}

static const char* const OTHER_SEED = "another seed exists: this wallet has a Yugen account of its own, which may have been used; restore the other one in a new wallet";

// A seed into wallet.dat without the engine (a node without -yugenprover): kept for a later Yugen start.
static Restored StoreSeedOnly(const CKeyingMaterial& given, bool unused, std::string& err)
{
    if (WalletLocked()) { err = "the wallet is locked"; return Restored::FAILED; }
    if (pwalletMain->HaveYugenSeed()) {
        auto held = pwalletMain->GetYugenSeed();
        if (held.has_value() && SeedEqual(held.value(), given)) {
            if (!pwalletMain->fYugenSeedUnconfirmed || pwalletMain->YugenSeedDurable()) return Restored::OK;
            err = "the Yugen seed could not be confirmed on disk in wallet.dat";
            return Restored::FAILED;
        }
        err = OTHER_SEED;
        return Restored::OTHER;
    }
    if (TakesPhraseAccount(given, unused)) { err = OTHER_SEED; return Restored::OTHER; }
    if (!pwalletMain->SetYugenSeed(given)) { err = "cannot store the Yugen seed in the wallet"; return Restored::FAILED; }
    if (!pwalletMain->YugenSeedDurable()) { err = "the Yugen seed could not be confirmed on disk in wallet.dat"; return Restored::FAILED; }
    LogPrintf("Yugen account: seed stored in the wallet (this node has no -yugenprover; a Yugen-configured start uses it)\n");
    return Restored::OK;
}

Restored RestoreSeed(const SecureString& seedHex, bool unused, std::string& err)
{
    CKeyingMaterial given;
    if (!SeedFromHex(seedHex.data(), seedHex.size(), given)) { err = strprintf("bad Yugen seed (%d hex characters, need 64 to 128)", seedHex.size()); return Restored::FAILED; }
    if (pwalletMain == nullptr) { err = "no wallet"; return Restored::FAILED; }
    if (!Configured()) return StoreSeedOnly(given, unused, err);
    std::unique_lock<std::timed_mutex> g(engineMutex, std::try_to_lock);
    if (!g.owns_lock()) { err = "the Yugen engine is busy; retry"; return Restored::FAILED; }
    if (!MigrateLegacyLocked(err)) return Restored::FAILED;
    if (WalletLocked()) { err = "the wallet is locked"; return Restored::FAILED; }
    const bool file = fs::exists(StoreFile());
    if (pwalletMain->HaveYugenSeed()) {
        auto held = pwalletMain->GetYugenSeed();
        if (held.has_value() && SeedEqual(held.value(), given)) {
            if (pwalletMain->fYugenSeedUnconfirmed && !pwalletMain->YugenSeedDurable()) { err = "the Yugen seed could not be confirmed on disk in wallet.dat"; return Restored::FAILED; }
            RemoveDurably(UnusedFile());   // another copy of this account exists
            if (!file) WriteNewStore(given);
            Wake();
            return Restored::OK;
        }
        if (unused || !UnusedAccount()) { err = OTHER_SEED; return Restored::OTHER; }
        // state file last: after a crash in between, EnsureAccount makes this wallet's own account again
        if (!pwalletMain->DropYugenSeed()) { err = "cannot replace the wallet's unused Yugen account"; return Restored::FAILED; }
        RemoveDurably(StoreFile());
        LogPrintf("Yugen account: this wallet's own account was never used; the imported one takes its place\n");
    } else if (TakesPhraseAccount(given, unused)) {
        err = OTHER_SEED;
        return Restored::OTHER;
    } else if (file) {
        const UniValue fp = find_value(ReadStore(), "seed_fp");
        if (!fp.isStr() || fp.get_str() != FingerprintHex(given)) { err = ForeignState(); return Restored::OTHER; }
    }
    if (!pwalletMain->SetYugenSeed(given)) { err = "cannot store the Yugen seed in the wallet"; return Restored::FAILED; }
    if (!pwalletMain->YugenSeedDurable()) { err = "the Yugen seed could not be confirmed on disk in wallet.dat"; return Restored::FAILED; }
    if (!fs::exists(StoreFile())) WriteNewStore(given);
    Wake();
    return Restored::OK;
}

bool MigrateLegacySeed(std::string& err)
{
    if (!Configured()) return true;
    // never waits for a running engine (its RPC callbacks need the locks callers may hold)
    std::unique_lock<std::timed_mutex> g(engineMutex, std::try_to_lock);
    if (!g.owns_lock()) { err = "the Yugen engine is busy; retry"; return false; }
    if (MigrateLegacyLocked(err)) return true;
    WarnLegacyWhileLocked();
    return false;
}

bool Locked()
{
    return WalletLocked();
}

bool ResetChainState(std::string& err)
{
    std::lock_guard<std::timed_mutex> g(engineMutex);
    if (!fs::exists(StoreFile())) return true;
    // A seed left in the state file by an earlier version moves into wallet.dat first; if it cannot (a locked
    // wallet), the rescan is refused and the file is left as it is: the seed is never dropped here (N-A5).
    if (!MigrateLegacyLocked(err)) return false;
    UniValue v = ReadStoreSecure();
    if (!v.isObject() || v.getKeys().empty()) return true;
    if (v.exists("seed")) { CleanseStr(find_value(v, "seed").get_str()); err = "the account state still holds a seed"; return false; }
    ClearChainState(v);
    LogPrintf("Yugen account: chain state cleared for a rescan\n");
    return true;
}

std::string RescanRecovery(const std::string& err)
{
    const std::string pre = "The account state file of an earlier version still holds the Yugen seed, which must move into the wallet first: ";
    if (err.find("locked") != std::string::npos)
        return pre + "start without -rescan, unlock the wallet once (walletpassphrase), then restart with -rescan.";
    if (err.find("another seed") != std::string::npos)
        return "The seed in the account state file is not the wallet's Yugen seed: keep both files, move the yugenwallet "
               "directory aside only after backing it up (it holds that seed), and restore the account whose funds you need "
               "with importwallet.";
    if (err.find("malformed") != std::string::npos)
        return "The seed in the account state file cannot be read: restore the Yugen account from a wallet backup "
               "(importwallet) after moving the yugenwallet directory aside; do not delete it.";
    if (err.find("on disk") != std::string::npos || err.find("cannot store") != std::string::npos)
        return pre + "wallet.dat could not be written and confirmed on disk; check the disk (space, permissions, errors) and "
               "restart; the state file keeps the seed until then.";
    return pre + "start without -rescan and check debug.log, then restart with -rescan.";
}

static std::string MemoText(const UniValue& memoHex)
{
    if (!memoHex.isStr()) return "";
    auto b = ParseHex(memoHex.get_str());
    while (!b.empty() && b.back() == 0) b.pop_back();
    return utf8::is_valid(b.begin(), b.end()) ? std::string(b.begin(), b.end()) : "";   // the payer's bytes
}

static bool IsChangeKind(const UniValue& n) { return n["d"].isStr() && n["d"].get_str().compare(0, 2, "02") == 0; }

// The nullifiers of `notes` that the chain, a transaction in the mempool or a transfer this node follows (rpcwallet.cpp) spends.
static std::set<std::string> HeldNullifiers(const UniValue& notes)
{
    std::set<std::string> r = YugenOpenTransferNullifiers();
    if (!notes.isArray()) return r;
    LOCK2(cs_main, mempool.cs);
    const yugen::PoolState& pool = yugen::Current(Params());
    for (const auto& n : notes.getValues()) {
        const std::string hex = n["nf"].getValStr();
        const std::vector<unsigned char> b = ParseHex(hex);
        std::array<uint8_t, 32> nf;
        if (b.size() != nf.size()) continue;
        std::copy(b.begin(), b.end(), nf.begin());
        if (pool.nullifiers.count(nf) || mempool.yugenNullifierExists(nf)) r.insert(hex);
    }
    return r;
}

static UniValue NoteRowsOf(const UniValue& st, bool unspentOnly, int minconf, bool includeChange)
{
    const UniValue& notes = find_value(st, "notes");
    const int tip = Tip();
    // spec §8.3: the wallet's anchor (tip - 3, down to the grid); a note at or below it is spendable
    const int ha = tip < 3 ? -1 : (tip - 3) / 16 * 16;
    const auto addrs = Addresses();
    const std::string addr = addrs.empty() ? "" : addrs.front();
    // spends the engine does not know of: it was scanned again, or the block with the spend left the chain
    const std::set<std::string> held = HeldNullifiers(notes);
    std::set<std::string> spentIn;
    if (notes.isArray())
        for (const auto& n : notes.getValues()) if (n["spent_in"].isStr()) spentIn.insert(n["spent_in"].get_str());
    UniValue out(UniValue::VARR);
    LogPrint("yugen", "Yugen account: %d notes in state (%s), tip %d\n", notes.isArray() ? (int)notes.size() : -1, StoreFile().string(), tip);
    if (!notes.isArray()) return out;
    for (const auto& n : notes.getValues()) {
        const bool spent = n["spent_in"].isStr();
        const bool change = IsChangeKind(n) && spentIn.count(n["txid"].get_str());
        const bool pending = !spent && (!n["pending"].isNull() || held.count(n["nf"].getValStr()));
        const int64_t v = n["v"].get_int64();
        const int height = n["height"].get_int();
        const int conf = height > 0 ? tip - height + 1 : 0;
        if (unspentOnly && (spent || v == 0)) continue;
        if (!includeChange && change) continue;
        if (conf < minconf) continue;
        UniValue r(UniValue::VOBJ);
        r.pushKV("txid", n["txid"]);
        r.pushKV("pool", "yugen");
        r.pushKV("outindex", n["pos"]);
        r.pushKV("confirmations", conf);
        r.pushKV("blockheight", height);
        r.pushKV("spendable", !spent && n["applied"].isTrue() && !pending && height <= ha);
        r.pushKV("address", addr);
        r.pushKV("amount", ValueFromAmount(v));
        r.pushKV("amountZat", v);
        r.pushKV("memo", n["memo"].isStr() ? n["memo"].get_str() : "f6");
        const std::string mt = MemoText(n["memo"]);
        if (!mt.empty()) r.pushKV("memoStr", mt);
        r.pushKV("change", change);
        if (!unspentOnly) r.pushKV("spent", spent);
        r.pushKV("pending", pending);
        out.push_back(r);
    }
    return out;
}

UniValue NoteRows(bool unspentOnly, int minconf, bool includeChange)
{
    return NoteRowsOf(State(true), unspentOnly, minconf, includeChange);
}

static ScanStatus StatusOf(const UniValue& st);

Balances GetBalances(bool scan, ScanStatus* status)
{
    // From the engine's state after a chain scan (any engine version with `syncstatus`), by the rule of the
    // engine's `balances`: spendable = applied, not pending, unspent, at or below the wallet anchor.
    Balances r;
    if (scan) Scan(false);
    const UniValue st = ReadOwnStore();
    if (status != nullptr) *status = StatusOf(st);
    const UniValue rows = NoteRowsOf(st, true, 0, true);
    for (const auto& n : rows.getValues()) {
        const int64_t v = n["amountZat"].get_int64();
        if (n["spendable"].isTrue()) r.spendable += v;
        else if (!n["pending"].isTrue()) r.pending += v;
    }
    const UniValue& ps = find_value(st, "pending_sends");
    if (ps.isArray())
        for (const auto& p : ps.getValues())
            if (p["state"].getValStr() == "waiting") r.outgoing += Int(p["amount"], MAX_MONEY).value_or(0);
    return r;
}

// The block's time; without a block, the wallet transaction's, else that of the block of a note it spends.
static void PushTime(UniValue& r, const std::string& txid, int h, int spentHeight)
{
    LOCK2(cs_main, pwalletMain->cs_wallet);
    if (h > 0 && h <= chainActive.Height()) {
        const int64_t t = chainActive[h]->GetBlockTime();
        r.pushKV("blocktime", t);
        r.pushKV("time", t);
        return;
    }
    const auto it = pwalletMain->mapWallet.find(uint256S(txid));
    if (it != pwalletMain->mapWallet.end()) r.pushKV("time", it->second.GetTxTime());
    else r.pushKV("time", chainActive[std::max(0, std::min(spentHeight, chainActive.Height()))]->GetBlockTime());
}

UniValue TxRows()
{
    UniValue st = State(true);
    const UniValue& notes = find_value(st, "notes");
    UniValue out(UniValue::VARR);
    if (!notes.isArray()) return out;
    const int tip = Tip();
    const auto addrs = Addresses();
    const std::string addr = addrs.empty() ? "" : addrs.front();
    std::map<std::string, int64_t> spentSum, changeSum;
    std::map<std::string, int> txHeight, spentHeight;
    std::vector<std::string> order;
    for (const auto& n : notes.getValues()) {
        txHeight[n["txid"].get_str()] = n["height"].get_int();
        if (n["spent_in"].isStr()) {
            const std::string t = n["spent_in"].get_str();
            if (!spentSum.count(t)) order.push_back(t);
            spentSum[t] += n["v"].get_int64();
            spentHeight[t] = std::max(spentHeight[t], n["height"].get_int());
        }
    }
    for (const auto& n : notes.getValues()) {
        const std::string t = n["txid"].get_str();
        const int64_t v = n["v"].get_int64();
        const int h = n["height"].get_int();
        if (spentSum.count(t) && IsChangeKind(n)) { changeSum[t] += v; continue; }
        if (v == 0) continue;
        UniValue r(UniValue::VOBJ);
        r.pushKV("pool", "yugen");
        r.pushKV("address", addr);
        r.pushKV("category", "receive");
        r.pushKV("amount", ValueFromAmount(v));
        r.pushKV("amountZat", v);
        r.pushKV("txid", t);
        r.pushKV("confirmations", h > 0 ? tip - h + 1 : 0);
        r.pushKV("blockheight", h);
        PushTime(r, t, h, h);
        const std::string mt = MemoText(n["memo"]);
        if (!mt.empty()) r.pushKV("memoStr", mt);
        out.push_back(r);
    }
    for (const auto& t : order) {
        const int64_t sent = spentSum[t] - changeSum[t] - LEAF_FEE;
        const int h = txHeight.count(t) ? txHeight[t] : 0;
        UniValue r(UniValue::VOBJ);
        r.pushKV("pool", "yugen");
        r.pushKV("address", addr);
        r.pushKV("category", "send");
        r.pushKV("amount", ValueFromAmount(-sent));
        r.pushKV("amountZat", -sent);
        r.pushKV("fee", ValueFromAmount(-LEAF_FEE));
        r.pushKV("txid", t);
        r.pushKV("confirmations", h > 0 ? tip - h + 1 : 0);
        r.pushKV("blockheight", h);
        PushTime(r, t, h, spentHeight[t]);
        out.push_back(r);
    }
    return out;
}

UniValue TxDetail(const std::string& txid)
{
    UniValue rows = TxRows();
    UniValue d(UniValue::VARR);
    int64_t amount = 0;
    int conf = 0;
    UniValue time;
    for (const auto& r : rows.getValues()) {
        if (r["txid"].get_str() != txid) continue;
        amount += r["amountZat"].get_int64();
        conf = r["confirmations"].get_int();
        time = r["time"];
        d.push_back(r);
    }
    if (d.empty()) return NullUniValue;
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", txid);
    o.pushKV("pool", "yugen");
    o.pushKV("amount", ValueFromAmount(amount));
    o.pushKV("amountZat", amount);
    o.pushKV("confirmations", conf);
    o.pushKV("time", time);
    o.pushKV("status", conf > 0 ? "mined" : "waiting");
    o.pushKV("details", d);
    return o;
}

int EngineTip(int tip)
{
    const int cap = engineTipCap;
    return cap >= 0 && cap < tip ? cap : tip;
}

void Wake()
{
    wakeCv.notify_all();
}

EngineHold::EngineHold(int waitSecs, bool finishScan)
{
    RpcWaiter waiter;
    if (!waiter.allowed) waitSecs = 0;
    for (int i = 0; finishScan && fs::exists(UnusedFile()) && i < waitSecs * 4 && Configured() && !ShutdownRequested(); i++) {
        const ScanStatus s = GetScanStatus();
        if (s.status != "scanning" && !(s.status == "no_account" && Reason().empty())) break;
        MilliSleep(250);
    }
    engineHolds++;
    for (int i = 0; !idle && i <= waitSecs * 10 && !ShutdownRequested(); i++) {
        if (engineMutex.try_lock()) { engineMutex.unlock(); idle = true; }
        else MilliSleep(100);
    }
}

EngineHold::~EngineHold()
{
    engineHolds--;
}

ScanStatus GetScanStatus()
{
    return StatusOf(ReadOwnStore());
}

static ScanStatus StatusOf(const UniValue& st)
{
    ScanStatus r;
    const std::string account = AccountFp();
    const FirstScan first = ReadFirstScan(account);   // after the state: ClearChainState removes the mark before it writes
    const Searched searched = ReadSearched();         // after the state too: it is removed only when the state is right
    int tip, best;
    bool off;
    {
        LOCK(cs_main);
        tip = chainActive.Height();
        best = std::max(tip, pindexBestHeader ? pindexBestHeader->nHeight : 0);
        off = OffSearched(searched);
    }
    const bool locked = WalletLocked();
    const bool nodeBehind = best - tip > SCAN_LAG;
    // a node still downloading cannot tell that Yugen is not active
    const bool inactive = best < ActivationHeight() && !IsInitialBlockDownload(Params().GetConsensus());
    const std::string node = strprintf("the node is at block %d of %d", tip, best);
    if (st.empty()) {   // no state file of this wallet
        const bool foreign = fs::exists(StoreFile());
        if (inactive) { r.status = "inactive"; r.known = true; return r; }
        if (locked && account.empty()) {
            r.status = "locked";
            r.incomplete = "the wallet is locked: the Yugen account is made and scanned at the next walletpassphrase";
            return r;
        }
        r.status = locked && !foreign ? "locked" : "no_account";
        r.incomplete = foreign && !account.empty() ? ForeignState()
                       : best < ActivationHeight() || nodeBehind ? node
                       : Reason().empty() ? "the account is not made yet" : Reason();
        return r;
    }
    const Look l = LookAt(st);
    if (l.scanned >= 0) r.scanned = l.scanned;
    if (inactive && l.scanned < 0) { r.status = "inactive"; r.known = true; return r; }
    const std::string pair = GetArg("-yugenhosts", "");
    const auto read = ReadLines(HostsFile());
    if (pair.empty() || (!read.empty() && read[0] == pair)) r.lastSync = l.synced;   // else host_synced is about another pair
    const UniValue& engine = find_value(st, "sync_incomplete");  // the engine's own word on its last host session (yew #77)
    const int due = tip / SYNC_PERIOD * SYNC_PERIOD;             // the last boundary: a session is due from then on
    const auto hostsTo = [&](int h) { return pair.empty() || due < ActivationHeight() || r.lastSync.value_or(-1) >= h; };
    const bool unsearched = off && l.scanned > searched.from;   // scanned by a run whose search was of other blocks
    const bool chain = !nodeBehind && l.on == ScannedOn::CHAIN && !unsearched && first.done && l.scanned >= 0 && tip - l.scanned <= SCAN_LAG && !engine.isStr();
    r.known = chain && hostsTo(due - SYNC_PERIOD);
    if (chain && hostsTo(due)) {
        r.status = pair.empty() ? "incomplete" : "complete";
        if (pair.empty()) r.incomplete = "no mailbox hosts (-yugenhosts): a payment to a short Yugen address is not found";
        return r;
    }
    r.status = locked ? "locked" : "scanning";
    if (nodeBehind) r.incomplete = node;
    else if (l.on == ScannedOn::FORK) r.incomplete = strprintf("the chain was reorganised above block %d", l.fork);
    else if (unsearched) r.incomplete = strprintf("the chain was reorganised above block %d", searched.from);
    else if (l.on == ScannedOn::AHEAD) r.incomplete = strprintf("the node is at block %d, below the last scanned block %d", tip, l.scanned);
    else if (!first.done || l.scanned < 0 || tip - l.scanned > SCAN_LAG)
        r.incomplete = strprintf("%sscanned to block %d of %d", !first.done && l.scanned > first.to ? "to be scanned again: " : "", std::max(l.scanned, ActivationHeight() - 1), tip);
    else if (engine.isStr()) r.incomplete = engine.get_str();
    else r.incomplete = r.lastSync.has_value() ? strprintf("the mailbox hosts were read to block %d of %d", r.lastSync.value(), tip)
                                               : "the mailbox hosts have not been read yet";
    const std::string why = Reason();
    if (locked) r.incomplete += "; the wallet is locked: the scan goes on at the next walletpassphrase";
    else if (!why.empty()) r.incomplete += "; last error: " + why;
    return r;
}

Balances KnownBalances()
{
    Scan(true);
    ScanStatus s;
    const Balances b = GetBalances(false, &s);
    if (s.known) return b;
    throw JSONRPCError(RPC_WALLET_ERROR, "Yugen account: the balance is not known yet: " + s.incomplete + " (z_gettotalbalance, yugen_status)");
}

// Makes the account once Yugen is active (N-A6). Writes the Yugen seed record and the state file only; hands out no
// address. False when there is none and it cannot be made now (`err`: why, "" for not yet).
static bool EnsureAccount(std::string& err)
{
    if (pwalletMain->HaveYugenSeed() && fs::exists(StoreFile())) {
        if (StateLook().own) return true;
        err = ForeignState();
        return false;
    }
    if (Tip() < ActivationHeight()) return false;
    std::lock_guard<std::timed_mutex> g(engineMutex);
    if (engineHolds > 0) return false;
    if (!pwalletMain->HaveYugenSeed() && fs::exists(StoreFile())) {
        // A legacy file, or a new wallet file in the same data directory: taken over only if it is this phrase's account.
        if (!MigrateLegacyLocked(err)) return false;
        if (pwalletMain->HaveYugenSeed()) return true;
        auto own = DerivedSeed();
        if (!own.has_value()) { err = "the wallet has no recovery phrase"; return false; }
        const CKeyingMaterial seed(own->begin(), own->end());
        memory_cleanse(own->data(), own->size());
        if (!OwnState(ReadStore(), FingerprintHex(seed))) { err = ForeignState(); return false; }
        if (!pwalletMain->SetYugenSeed(seed) || !pwalletMain->YugenSeedDurable()) { err = "cannot store the Yugen seed in the wallet"; return false; }
        return true;
    }
    fs::create_directories(Dir());
    AccountSeed();
    LogPrintf("Yugen account: created from the wallet's recovery phrase; scanning from block %d\n", ActivationHeight());
    return true;
}

int NextScanStep(int blocks, int64_t secs, bool stopped, int most)
{
    if (stopped) return std::max(1, blocks / 4);
    if (secs > STEP_LONG) return std::max(1, blocks / 2);
    return secs < STEP_SHORT ? std::min(most, blocks * 2) : blocks;
}

// One engine call; false when a hold came first. With `step` one scan step, whose size follows the time it takes: a dense
// chain must not make a step that is stopped at the time limit and repeated for ever.
static bool BackgroundCall(const std::string& method, bool step, UniValue& result, int* synced = nullptr)
{
    std::lock_guard<std::timed_mutex> g(engineMutex);
    if (engineHolds > 0) return false;
    const int blocks = ScanStep();
    const auto start = std::chrono::steady_clock::now();
    try {
        result = CallLocked(method, UniValue(UniValue::VARR), step && blocks > 1 ? STEP_TIMEOUT : 0, step);
    } catch (const EngineTimeout&) {
        if (step) scanStep = NextScanStep(blocks, STEP_TIMEOUT, true, ScanChunk());
        throw;
    }
    const int64_t secs = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - start).count();
    if (step) scanStep = NextScanStep(blocks, secs, false, ScanChunk());
    // with the engine still held: no other call's run can take it back before it is read
    if (synced != nullptr) *synced = StateLook().synced.value_or(-1);
    return true;
}

void ThreadScheduledSync()
{
    RenameThread("zcash-yugensync");
    std::optional<int> done;   // the boundary of the last session
    int readTo = -1;           // the hosts were read up to this block after it
    const int64_t maxDelay = GetArg("-yugensyncdelay", 60);
    typedef std::chrono::steady_clock Clock;   // not the wall clock, which can be set back
    Clock::time_point nextWarn = Clock::now(), nextTry = Clock::now();
    int fails = 0;
    const auto failed = [&](const std::string& m) {
        const std::string why = SanitizeString(m).substr(0, 300);   // may hold a host's text
        if (why != Reason()) LogPrintf("Yugen account: background scan failed: %s\n", why);
        SetReason(why);
        nextTry = Clock::now() + std::chrono::seconds(std::min(60, 2 << std::min(fails++, 5)));
    };
    bool more = false;   // a background step finished and the next one is due: no pause
    for (;;) {
        if (!more) {
            boost::unique_lock<boost::mutex> l(wakeMutex);
            wakeCv.wait_for(l, boost::chrono::milliseconds(2000));
        }
        boost::this_thread::interruption_point();
        more = false;
        if (!Configured() || engineHolds > 0 || ShutdownRequested()) continue;
        if (WalletLocked()) {  // no seed while locked: the sync waits for walletpassphrase
            if (Clock::now() >= nextWarn) { WarnLegacyWhileLocked(); nextWarn = Clock::now() + std::chrono::hours(1); }
            nextTry = Clock::now();
            fails = 0;
            continue;
        }
        if (Clock::now() < nextTry) continue;
        if (rpcWaiters > 0) MilliSleep(300);   // a call that waits for the engine goes first
        try {
            std::string err;
            if (!EnsureAccount(err)) {
                if (!err.empty() && err != Reason()) LogPrintf("Yugen account: not created: %s\n", err);
                SetReason(err);
                continue;
            }
            const int h = Tip();
            if (h < ActivationHeight()) continue;
            UniValue r;
            const Look l = StateLook();
            if (l.on == ScannedOn::AHEAD) continue;
            // a reorganisation took it back, maybe in another call's engine run
            if (tookBack.exchange(false) || l.synced.value_or(-1) < readTo) done = std::nullopt;
            const bool first = !ReadFirstScan(AccountFp()).done;
            if (l.on == ScannedOn::FORK || first || StepEnd(std::max(l.scanned, ActivationHeight() - 1)) < h || (readsWait && h > l.scanned)) {
                // in steps: the engine saves its state only at the end of a run
                if (!BackgroundCall("syncstatus", true, r)) continue;
                SetReason("");
                fails = 0;
                const Look now = StateLook();
                more = now.scanned != l.scanned;
                if (h - now.scanned <= SCAN_LAG) readsWait = false;
                LogPrint("yugen", "Yugen account: scanned to block %d of %d\n", now.scanned, h);
                continue;
            }
            const int b = h / SYNC_PERIOD * SYNC_PERIOD;
            // no session yet, also after an import or with another pair of hosts
            if (!GetArg("-yugenhosts", "").empty() && b >= ActivationHeight() && !l.synced.has_value()) done = std::nullopt;
            if (!done.has_value() || done.value() < b) {
                // decision Y-16: a delay drawn afresh from [0, 60] s after the boundary block. The first session has none:
                // an encrypted wallet may be unlocked for a moment only.
                if (maxDelay > 0 && l.synced.has_value()) MilliSleep(1000 * (int64_t)GetRand(maxDelay + 1));
                int read = -1;
                if (!BackgroundCall("sync", false, r, &read)) continue;
                if (find_value(r, "retry").isTrue()) { SetReason("the mailbox hosts have not taken the block of the session yet"); continue; }
                done = b;
                readTo = read;   // can be below `b`: a session reads at most 1,536 blocks
                if (find_value(r, "session").isTrue())
                    LogPrintf("Yugen account: scheduled sync at boundary %d: %s\n", b, r.write());
            }
            SetReason("");
            fails = 0;
        } catch (const UniValue& e) {
            failed(find_value(e, "message").getValStr());
        } catch (const std::exception& e) {
            failed(e.what());
        }
    }
}

// --- Bundle records (the record view) -----------------------------------------------------------------------

void SetRecordView(CTransaction& tx, const std::vector<bool>& applied)
{
    if (!tx.IsYugenBundle() || applied.size() != tx.GetYugenTransfers().size()) return;
    std::vector<CTxIn> vin;
    for (const COutPoint& p : yugen::RecordPrevouts(tx, applied)) vin.push_back(CTxIn(p, CScript(), CTxIn::SEQUENCE_FINAL));
    std::vector<CTxOut> vout = yugen::RecordOutputs(tx, applied);
    for (CTxOut& o : vout)
        if (o.IsNull()) o = CTxOut(0, CScript());
    // vin and vout only: the txid (wtxid) is the bundle's, as CTransaction::operator= assigns them.
    *const_cast<std::vector<CTxIn>*>(&tx.vin) = vin;
    *const_cast<std::vector<CTxOut>*>(&tx.vout) = vout;
}

void ClearRecordView(CTransaction& tx)
{
    if (!tx.IsYugenBundle()) return;
    *const_cast<std::vector<CTxIn>*>(&tx.vin) = std::vector<CTxIn>();
    *const_cast<std::vector<CTxOut>*>(&tx.vout) = std::vector<CTxOut>();
}

bool HasRecordView(const CTransaction& tx)
{
    return tx.IsYugenBundle() && !(tx.vin.empty() && tx.vout.empty());
}

std::string RecordViewHex(const CTransaction& tx)
{
    if (!HasRecordView(tx)) return "";
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << tx.vin << tx.vout;
    return HexStr(ss.begin(), ss.end());
}

bool LoadRecordView(CTransaction& tx, const std::string& hex)
{
    if (!tx.IsYugenBundle() || !IsHex(hex)) return false;
    const std::vector<unsigned char> b = ParseHex(hex);
    std::vector<CTxIn> vin;
    std::vector<CTxOut> vout;
    try {
        CDataStream ss(b, SER_DISK, CLIENT_VERSION);
        ss >> vin >> vout;
        if (!ss.empty()) return false;
    } catch (const std::exception&) {
        return false;
    }
    *const_cast<std::vector<CTxIn>*>(&tx.vin) = vin;
    *const_cast<std::vector<CTxOut>*>(&tx.vout) = vout;
    return true;
}

CTransaction MinedRecordView(const CTransaction& tx, const CBlock* pblock)
{
    CTransaction view(tx);
    if (!tx.IsYugenBundle() || !pblock) return view;
    size_t i = 0;
    while (i < pblock->vtx.size() && pblock->vtx[i].GetHash() != tx.GetHash()) i++;
    if (i == 0 || i == pblock->vtx.size()) return view;
    std::vector<bool> mask;
    {
        LOCK(cs_main);
        auto mi = mapBlockIndex.find(pblock->GetHash());
        CBlockUndo undo;
        if (mi == mapBlockIndex.end() || !mi->second || !mi->second->pprev || !ReadBlockUndo(undo, mi->second) ||
            undo.vtxundo.size() < i) {
            LogPrintf("Yugen wallet: no undo data for bundle %s in block %s; its records are not read\n",
                      tx.GetHash().ToString(), pblock->GetHash().ToString());
            return view;
        }
        mask = yugen::UndoMask(undo.vtxundo[i - 1]);
    }
    SetRecordView(view, mask);
    return view;
}

} // namespace yugenwallet
