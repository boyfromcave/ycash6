// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "yugen/state.h"
#include "yugen/spawn.h"
#include "yugen/verifypool.h"

#include "chain.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/consensus.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "crypto/pq/scheme.h"
#include "hash.h"
#include "keystore.h"
#include "main.h"
#include "primitives/yugen.h"
#include "pubkey.h"
#include "script/interpreter.h"
#include "script/sign.h"
#include "streams.h"
#include "txmempool.h"
#include "undo.h"
#include "util/strencodings.h"
#include "util/system.h"
#include "util/time.h"
#include "vault/act.h"
#include "vault/template.h"
#include "version.h"
#include "warnings.h"

#include <univalue.h>

#include <algorithm>
#include <cstdio>
#include <deque>
#include <fstream>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

extern "C" {
#include "crypto/pq/falcon/fips202.h"
}

namespace yugen {

struct HelperResult {
    enum Kind { FAIL, OK, REJECT } kind{FAIL};
    std::string line;
    std::string all;
    // A bundle REJECT only: the helper had confirmed both proofs hash to the committed hashes (review H-1).
    bool proofsBound{false};
    // A FAIL that is no verdict on the bytes: the helper never ran on them (NOT_RUN: a pipe, fork or exec
    // failure, a temp-file write failure; the line says HELPER_NOT_RUN) or ran out of time (TIMEOUT).
    enum Fault { NONE, NOT_RUN, TIMEOUT } fault{NONE};
};

// The fault of the last helper failure ApplyBlockInner reported (fail()), read by CheckMempoolTx
// after its trial; under cs_main.
static HelperResult::Fault g_lastFault = HelperResult::NONE;

// Review M-2: the helper timeout while a mempool candidate is checked (-yugenmempoolverifytimeout).
static int64_t g_timeoutOverride = 0;
struct MempoolTimeout {
    MempoolTimeout() { g_timeoutOverride = GetArg("-yugenmempoolverifytimeout", DEFAULT_MEMPOOL_VERIFY_TIMEOUT); }
    ~MempoolTimeout() { g_timeoutOverride = 0; }
};

// A bounded set, oldest out first (review M-4).
template <typename K, typename V>
struct BoundedMap {
    size_t max;
    std::map<K, V> map;
    std::deque<K> order;
    explicit BoundedMap(size_t m) : max(m) {}
    void put(const K& k, const V& v)
    {
        if (map.insert_or_assign(k, v).second) order.push_back(k);
        while (order.size() > max) { map.erase(order.front()); order.pop_front(); }
    }
    const V* get(const K& k) const { auto it = map.find(k); return it == map.end() ? nullptr : &it->second; }
    void clear() { map.clear(); order.clear(); }
    void erase(const K& k)
    {
        if (map.erase(k)) order.erase(std::find(order.begin(), order.end(), k));
    }
};

// Node faults per body (block hash, sidecar, leaf proofs), and per block hash the time until which the
// block is not requested (a body of it failed HELPER_RETRIES_MAX times); bounded. cs_main.
static BoundedMap<uint256, int> g_helperBodyFailures(1000);
static BoundedMap<uint256, int64_t> g_helperGaveUp(1000);   // body key -> end of its pause
static BoundedMap<uint256, bool> g_helperBodyScored(1000);  // bodies whose sender was scored (not erased by a pause)
// The block of the last pause's warning (warnings.cpp SetYugenFaultWarning), cleared when it connects.
static uint256 g_faultWarningBlock;
// Template policy: Yugen transactions left out of a template as the likely cause of a failure, until the
// tip moves.
static BoundedMap<uint256, bool> g_templateRefused(REFUSED_CACHE_MAX);
// Review item (4): refusals of mempool candidates by everything they carry, proofs included, and
// the tip they were judged at, so that one copy replayed from many peers is judged once per tip.
// Emptied whenever the tip moves (ConnectBlock, DisconnectBlock): the tip in the key alone would
// bring an entry back after a reorg to the same tip (A, B, A).
static BoundedMap<uint256, std::string> g_refused(REFUSED_CACHE_MAX);

static PoolState g_state;
// Between yugen::DisconnectBlock and EndDisconnect (DisconnectTip resurrects the block's
// transactions before chainActive moves back): the block the state is at, used as the tip.
static const CBlockIndex* g_tipOverride = nullptr;
static const CBlockIndex* ChainTip() { return g_tipOverride ? g_tipOverride : chainActive.Tip(); }
// SHA-256d of request documents that verified; bounded, oldest out first (review L-2).
static std::set<uint256> g_verified;
static std::deque<uint256> g_verifiedOrder;
static const size_t VERIFIED_MAX = 50000;
static std::optional<Root> g_rootCanaryOnly;
static std::optional<std::string> g_regRoot;

std::string HexRoot(const Root& r) { return HexStr(r.begin(), r.end()); }

static std::string Helper() { return GetArg("-yugenverifier", "yugen-leafverify"); }

static fs::path TmpDir()
{
    fs::path d = GetDataDir() / "yugen-tmp";
    fs::create_directories(d);
    return d;
}

// Round 3: at connect time a leaf proof check (and the registry root) gets the timeout it already
// gets as a mempool candidate (at least 120 s, at most -yugenverifytimeout), since relay depends on
// it anyway; a bundle (System B root verification) and the note-tree root keep the full timeout.
static int64_t HelperTimeout(const std::string& cmd)
{
    int64_t timeout = GetArg("-yugenverifytimeout", 600);
    if (g_timeoutOverride > 0) timeout = g_timeoutOverride;
    else if (cmd == "verify" || cmd == "regroot")
        timeout = std::min(timeout, std::max<int64_t>(GetArg("-yugenmempoolverifytimeout", DEFAULT_MEMPOOL_VERIFY_TIMEOUT), 120));
    return timeout;
}

// Runs the helper without a shell (fork/execv), reading stdout with a deadline of
// -yugenverifytimeout seconds (default 600; a System B root verification loads ~9.6 GB of
// verifying systems), -yugenmempoolverifytimeout for a mempool candidate. Exit 0 = OK; exit 10
// with a "REJECT " line = REJECT (a verdict on the input); anything else, including exit 1 (a Rust
// `main` returning `Err`), 101 (a panic), a timeout, a signal or a missing binary, = FAIL (a fault
// of this node, never a verdict: reviews H-1, H-2, M-2). A FAIL where the helper never ran on the
// input (a pipe, fork or exec failure) says HELPER_NOT_RUN. It runs under cs_main, as all block
// validation here does.
static HelperResult RunHelperAt(const std::string& bin, const std::vector<std::string>& args);
static HelperResult RunHelper(const std::vector<std::string>& args) { return RunHelperAt(Helper(), args); }

// RunHelper for another binary (b2verify's start-up probe).
static HelperResult RunHelperAt(const std::string& bin, const std::vector<std::string>& args)
{
    HelperResult r;
    std::vector<std::string> argv{bin};
    argv.insert(argv.end(), args.begin(), args.end());
    std::vector<char*> cargv;
    for (auto& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
    cargv.push_back(nullptr);
    const long maxfd = OpenFdLimit();
    int fd[2];
    pid_t pid;
    {
        std::lock_guard<std::mutex> sg(SpawnMutex());  // no other child inherits this pipe (N-A5)
        if (!PipeCloexec(fd)) { r.line = std::string(HELPER_NOT_RUN) + "pipe failed"; r.fault = HelperResult::NOT_RUN; return r; }
        pid = fork();
    }
    if (pid < 0) { close(fd[0]); close(fd[1]); r.line = std::string(HELPER_NOT_RUN) + "fork failed"; r.fault = HelperResult::NOT_RUN; return r; }
    if (pid == 0) {
        setpgid(0, 0);
        dup2(fd[1], 1);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) dup2(devnull, 2);
        CloseFdsFrom(3, maxfd);
        execve(cargv[0], cargv.data(), environ);
        _exit(127);
    }
    close(fd[1]);
    const int64_t deadline = GetTimeMillis() + 1000 * HelperTimeout(args.empty() ? "" : args[0]);
    bool timedOut = false;
    char buf[4096];
    for (;;) {
        int64_t left = deadline - GetTimeMillis();
        if (left <= 0) { timedOut = true; break; }
        struct pollfd p{fd[0], POLLIN, 0};
        int n = poll(&p, 1, (int)std::min<int64_t>(left, 1000));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (n == 0) continue;
        ssize_t k = read(fd[0], buf, sizeof(buf));
        if (k <= 0) break;
        r.all.append(buf, k);
    }
    close(fd[0]);
    if (timedOut) kill(-pid, SIGKILL);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    size_t nl = r.all.find('\n');
    r.line = r.all.substr(0, nl);
    if (timedOut) { r.line = "timeout"; r.fault = HelperResult::TIMEOUT; return r; }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 127) {   // the child's _exit(127)
        r.line = std::string(HELPER_NOT_RUN) + "exec failed";
        r.fault = HelperResult::NOT_RUN;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) r.kind = HelperResult::OK;
    else if (WIFEXITED(status) && WEXITSTATUS(status) == HELPER_EXIT_REJECT && r.line.rfind("REJECT ", 0) == 0) r.kind = HelperResult::REJECT;
    if (r.kind != HelperResult::OK) LogPrint("yugen", "yugen: helper %s: exit %d: %s\n", args.empty() ? "" : args[0],
                                             WIFEXITED(status) ? WEXITSTATUS(status) : -1, r.line.substr(0, 200));
    return r;
}

static Root ParseRoot(const std::string& hex)
{
    Root r{};
    auto b = ParseHex(hex);
    if (b.size() != 48) throw std::runtime_error("yugen: helper returned no 48-byte root: '" + hex + "' (is -yugenverifier set?)");
    std::copy(b.begin(), b.end(), r.begin());
    return r;
}

// The note-tree root through the helper: the whole commitment list, one helper run (open: the
// review's incremental frontier, doc/yugen-node.md M-4). Run only when a block is applied for good
// or replayed, never for a trial (mempool candidate, template, fJustCheck), whose root nothing reads.
static Root ComputeRoot(const std::vector<std::array<uint8_t, 48>>& cms)
{
    if (cms.empty() && g_rootCanaryOnly) return *g_rootCanaryOnly;
    fs::path p = TmpDir() / "cms.txt";
    {
        std::ofstream o(p.string());
        for (const auto& c : cms) o << HexStr(c.begin(), c.end()) << "\n";
    }
    auto hr = RunHelper({"root", p.string()});
    const std::string& out = hr.line;
    size_t sp = out.find(' ');
    if (hr.kind != HelperResult::OK || sp == std::string::npos) throw std::runtime_error("yugen: root helper failed: " + out);
    Root r = ParseRoot(out.substr(sp + 1));
    if (cms.empty()) g_rootCanaryOnly = r;
    return r;
}

static std::string RegRoot()
{
    if (!g_regRoot) {
        auto hr = RunHelper({"regroot"});
        // The helper's own line (e.g. "FAIL cpu: ...") goes into the error, so the operator sees why.
        if (hr.kind != HelperResult::OK || hr.line.size() != 96) throw std::runtime_error("yugen: regroot helper failed: " + hr.line.substr(0, 300));
        g_regRoot = hr.line;
    }
    return *g_regRoot;
}

bool B2VerifyCpuOk(const std::string& b2verify, std::string& why)
{
    // `b2verify cpu`: OK when this CPU has the features the build was compiled for (doc/yugen-node.md
    // "Helper build"). A b2verify without the subcommand (an older build) prints its usage and fails too.
    auto hr = RunHelperAt(b2verify, {"cpu"});
    if (hr.kind == HelperResult::OK && hr.line == "OK") return true;
    why = hr.line.empty() ? "no answer to 'cpu' (a b2verify older than yugen-proof-b2 15a6d68?)" : hr.line.substr(0, 300);
    return false;
}

bool HelperAvailable()
{
    try { RegRoot(); return true; } catch (const std::exception& e) { LogPrintf("%s\n", e.what()); return false; }
}

static int ActivationHeight(const CChainParams& params)
{
    return params.GetConsensus().vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight;
}

static int NetworkByte(const CChainParams& params)
{
    return params.NetworkIDString() == CBaseChainParams::MAIN ? 0 : params.NetworkIDString() == CBaseChainParams::REGTEST ? 2 : 1;
}

std::string LeafProofRequestHead(const LeafProofRequest& r)
{
    return strprintf(
        "{\"branch_id\":%u,\"network\":%d,\"anchor_height\":%d,\"anchor_root\":\"%s\",\"anchor_block_hash\":\"%s\","
        "\"reg_root\":\"%s\",\"auth_mode\":0}",
        r.branchId, r.network, r.anchorHeight, HexRoot(r.anchorRoot), HexStr(r.anchorHash.begin(), r.anchorHash.end()), r.regRoot);
}

// yugen_checktransfer's "cheap" and "proofs" modes (LeafProofDeferScope): the context of the request
// VerifyProofs would send, kept instead of running the helper; under cs_main.
static std::optional<LeafProofRequest>* g_deferReq = nullptr;

LeafProofDeferScope::LeafProofDeferScope(std::optional<LeafProofRequest>* req) { AssertLockHeld(cs_main); g_deferReq = req; }
LeafProofDeferScope::~LeafProofDeferScope() { g_deferReq = nullptr; }

static std::optional<LeafProofRequest>* g_captureReq = nullptr;
LeafProofCaptureScope::LeafProofCaptureScope(std::optional<LeafProofRequest>* req) { AssertLockHeld(cs_main); g_captureReq = req; }
LeafProofCaptureScope::~LeafProofCaptureScope() { g_captureReq = nullptr; }

std::string LeafProofRequestDoc(const LeafProofRequest& r, const CTransaction& tx)
{
    if (tx.GetHash() != r.txid) return "";
    CDataStream vout(SER_NETWORK, PROTOCOL_VERSION);
    vout << tx.vout;
    return strprintf(
        "{\"branch_id\":%u,\"network\":%d,\"anchor_height\":%d,\"anchor_root\":\"%s\",\"anchor_block_hash\":\"%s\","
        "\"reg_root\":\"%s\",\"vout\":\"%s\",\"auth_mode\":0,\"transfer\":\"%s\",\"proof_a\":\"%s\",\"proof_b\":\"%s\"}",
        r.branchId, r.network, r.anchorHeight, HexRoot(r.anchorRoot), HexStr(r.anchorHash.begin(), r.anchorHash.end()),
        r.regRoot, HexStr(vout.begin(), vout.end()), HexStr(tx.yugen.transfer), HexStr(tx.yugen.proofA), HexStr(tx.yugen.proofB));
}

// §7.9 rules 5 and 6 through the helper.
static HelperResult VerifyProofs(const CTransaction& tx, const Transfer& t, int h, int ha,
                                               const Root& anchorRoot, const uint256& anchorHash,
                                               const CChainParams& params)
{
    LeafProofRequest r{tx.GetHash(), CurrentEpochBranchId(h, params.GetConsensus()), NetworkByte(params), ha, anchorRoot,
                       anchorHash, RegRoot()};
    if (g_captureReq) *g_captureReq = r;   // yugen_checktransfer "all": recorded only
    // A deferred check (yugen_checktransfer "cheap"/"proofs", never a block or the mempool): no verdict here;
    // the caller formats and verifies the request itself, without cs_main, or not at all.
    if (g_deferReq) { *g_deferReq = std::move(r); return HelperResult{HelperResult::OK, "ACCEPT", ""}; }
    std::string doc = LeafProofRequestDoc(r, tx);
    uint256 key = Hash(doc.begin(), doc.end());
    if (g_verified.count(key)) return HelperResult{HelperResult::OK, "ACCEPT", ""};
    fs::path p = TmpDir() / (key.GetHex() + ".json");
    {
        std::ofstream o(p.string());
        if (!(o << doc).flush()) {
            boost::system::error_code ec;
            fs::remove(p, ec);
            return HelperResult{HelperResult::FAIL, std::string(HELPER_NOT_RUN) + "temp file write failed", "", false,
                                HelperResult::NOT_RUN};
        }
    }
    int64_t t0 = GetTimeMillis();
    auto hr = RunHelper({"verify", p.string()});
    fs::remove(p);
    LogPrint("yugen", "yugen: verify %s: %s (%d ms)\n", tx.GetHash().ToString(), hr.line, GetTimeMillis() - t0);
    if (hr.kind == HelperResult::OK && hr.line != "ACCEPT") hr.kind = HelperResult::FAIL;
    if (hr.kind == HelperResult::OK && g_verified.insert(key).second) {
        g_verifiedOrder.push_back(key);
        while (g_verifiedOrder.size() > VERIFIED_MAX) { g_verified.erase(g_verifiedOrder.front()); g_verifiedOrder.pop_front(); }
    }
    return hr;
}

// ------------------------------------------------------------------ proof store (sidecar data)

// An in-memory cache of the proof store (bounded, review M-4); the files are the store.
static BoundedMap<uint256, std::vector<std::vector<unsigned char>>> g_proofs(PROOF_CACHE_MAX);

static fs::path ProofPath(const uint256& txid) { return GetDataDir() / "yugen" / "proofs" / (txid.GetHex() + ".bin"); }

static std::optional<std::vector<std::vector<unsigned char>>> ReadProofFile(const fs::path& path)
{
    CAutoFile f(fsbridge::fopen(path, "rb"), SER_DISK, CLIENT_VERSION);
    if (f.IsNull()) return std::nullopt;
    std::vector<std::vector<unsigned char>> v;
    try { f >> v; } catch (const std::exception&) { return std::nullopt; }
    return v;
}

void PutProofs(const uint256& txid, const std::vector<std::vector<unsigned char>>& proofs)
{
    if (const auto* p = g_proofs.get(txid); p && *p == proofs) return;
    g_proofs.put(txid, proofs);
    // Round 3: a file that already holds these proofs is not written again.
    if (auto onDisk = ReadProofFile(ProofPath(txid)); onDisk && *onDisk == proofs) return;
    fs::create_directories(ProofPath(txid).parent_path());
    CAutoFile f(fsbridge::fopen(ProofPath(txid), "wb"), SER_DISK, CLIENT_VERSION);
    if (!f.IsNull()) f << proofs;
}

static const uint256* g_candidateTxid = nullptr;
static const std::vector<std::vector<unsigned char>>* g_candidateProofs = nullptr;

CandidateProofsScope::CandidateProofsScope(const uint256& txid, const std::vector<std::vector<unsigned char>>* proofs)
{
    if (proofs) { g_candidateTxid = &txid; g_candidateProofs = proofs; m_set = true; }
}
// Clears only what this scope set, so a scope without proofs never wipes another's candidate.
CandidateProofsScope::~CandidateProofsScope() { if (m_set) { g_candidateTxid = nullptr; g_candidateProofs = nullptr; } }

bool RelayProofsWellFormed(const std::vector<std::vector<unsigned char>>& proofs)
{
    if (proofs.size() != 2) return false;
    for (const auto& p : proofs)
        if (p.empty() || p.size() > PROOF_BYTES_MAX) return false;
    return true;
}

std::optional<std::vector<std::vector<unsigned char>>> GetProofs(const uint256& txid)
{
    if (g_candidateTxid && *g_candidateTxid == txid) return *g_candidateProofs;
    if (const auto* p = g_proofs.get(txid)) return *p;
    CAutoFile f(fsbridge::fopen(ProofPath(txid), "rb"), SER_DISK, CLIENT_VERSION);
    if (f.IsNull()) return std::nullopt;
    std::vector<std::vector<unsigned char>> v;
    try { f >> v; } catch (const std::exception&) { return std::nullopt; }
    g_proofs.put(txid, v);
    return v;
}

std::optional<std::pair<size_t, size_t>> GetProofSizes(const uint256& txid)
{
    const std::vector<std::vector<unsigned char>>* p = nullptr;
    if (g_candidateTxid && *g_candidateTxid == txid) p = g_candidateProofs;
    else p = g_proofs.get(txid);
    if (p) {
        if (p->size() != 2) return std::nullopt;
        return std::make_pair((*p)[0].size(), (*p)[1].size());
    }
    // A miss reads the file's lengths only (CompactSize(2), then each proof's CompactSize and bytes).
    FILE* file = fsbridge::fopen(ProofPath(txid), "rb");
    if (!file) return std::nullopt;
    CAutoFile f(file, SER_DISK, CLIENT_VERSION);
    try {
        if (ReadCompactSize(f) != 2) return std::nullopt;
        size_t a = ReadCompactSize(f);
        if (fseek(f.Get(), (long)a, SEEK_CUR) != 0) return std::nullopt;
        size_t b = ReadCompactSize(f);
        if (fseek(f.Get(), 0, SEEK_END) != 0) return std::nullopt;
        return std::make_pair(a, b);
    } catch (const std::exception&) { return std::nullopt; }
}

std::vector<YugenProofEntry> BlockSidecar(const CBlock& block)
{
    if (!block.vYugenProofs.empty()) return block.vYugenProofs;
    std::vector<YugenProofEntry> out;
    bool any = false;
    for (const auto& tx : block.vtx) any = any || tx.IsYugenBundle();
    if (!any) return out;
    CBlock copy;
    *(CBlockHeader*)&copy = *(const CBlockHeader*)&block;
    copy.vtx = block.vtx;
    AttachSidecar(copy);
    return std::move(copy.vYugenProofs);
}

static fs::path SidecarPath(const uint256& block) { return GetDataDir() / "yugen" / "proofs" / ("blk-" + block.GetHex() + ".bin"); }

void DropSidecar(const uint256& block)
{
    boost::system::error_code ec;
    fs::remove(SidecarPath(block), ec);
}

void SaveSidecar(const CBlock& block, int height, const Consensus::Params& consensus, bool fromBlockFiles)
{
    // Before UPGRADE_YUGEN a block has no sidecar: trailing bytes are never stored or re-served.
    if (!consensus.NetworkUpgradeActive(height, Consensus::UPGRADE_YUGEN)) return;
    // Beta6.1: a copy read back from this node's own block files on -reindex (the only caller with a disk
    // position; -loadblock and bootstrap.dat pass none) never carries the sidecar (SER_DISK holds the committed
    // bytes only), so it is no new copy of the sidecar: the stored file stays. Dropping it here lost the only copy of proofs PruneProofStore had already taken out of the store.
    if (fromBlockFiles && block.vYugenProofs.empty()) return;
    // Review C-2: the copy being stored replaces whatever an earlier copy of this block left (a body
    // reset deletes it too, DropSidecar); a copy without a sidecar leaves none.
    DropSidecar(block.GetHash());
    if (block.vYugenProofs.empty()) return;
    fs::create_directories(SidecarPath(block.GetHash()).parent_path());
    CAutoFile f(fsbridge::fopen(SidecarPath(block.GetHash()), "wb"), SER_DISK, CLIENT_VERSION);
    if (!f.IsNull()) f << block.vYugenProofs;
}

static std::optional<std::vector<YugenProofEntry>> ReadSidecarFile(const uint256& block)
{
    CAutoFile f(fsbridge::fopen(SidecarPath(block), "rb"), SER_DISK, CLIENT_VERSION);
    if (f.IsNull()) return std::nullopt;
    std::vector<YugenProofEntry> v;
    try { f >> v; } catch (const std::exception&) { return std::nullopt; }
    return v;
}

// Beta6.1: a bundle's proofs from the sidecar file stored with its block (SaveSidecar), when the copy being
// connected carries none (a block read back from the block files on -reindex is connected as read, without
// AttachSidecar) and the proof store has already pruned them. `cache` holds the file once read.
static std::optional<std::vector<std::vector<unsigned char>>> StoredSidecarProofs(
    const uint256& block, const uint256& txid, std::optional<std::vector<YugenProofEntry>>& cache)
{
    if (!cache) cache = ReadSidecarFile(block).value_or(std::vector<YugenProofEntry>());
    std::optional<std::vector<std::vector<unsigned char>>> out;
    for (const auto& e : *cache) {
        if (e.txid != txid) continue;
        if (out) return std::nullopt;   // more than one entry for the bundle: none is taken (as AttachSidecar)
        out = e.proofs;
    }
    return out;
}

void AttachSidecar(CBlock& block)
{
    // Third fix pass: the sidecar served is the one the block connected with, one entry per bundle. The
    // stored file is the sidecar as received, which may cover only some bundles (connect took the others
    // from the proof store): each bundle gets its stored entry when it has a well-formed one (one per txid,
    // two proofs), else the proof store's; a bundle with neither is left out.
    const std::vector<YugenProofEntry> stored = ReadSidecarFile(block.GetHash()).value_or(std::vector<YugenProofEntry>());
    block.vYugenProofs.clear();
    std::set<uint256> done;
    for (const auto& tx : block.vtx) {
        if (!tx.IsYugenBundle() || !done.insert(tx.GetHash()).second) continue;
        auto it = std::find_if(stored.begin(), stored.end(), [&](const YugenProofEntry& e) { return e.txid == tx.GetHash(); });
        if (it != stored.end() && it->proofs.size() == 2 &&
            std::count_if(stored.begin(), stored.end(), [&](const YugenProofEntry& e) { return e.txid == tx.GetHash(); }) == 1)
            block.vYugenProofs.push_back(*it);
        else if (auto p = GetProofs(tx.GetHash())) block.vYugenProofs.push_back({tx.GetHash(), *p});
    }
}

uint64_t TxProofBytes(const CTransaction& tx)
{
    if (!tx.IsYugenBundle()) return 0;
    uint64_t n = 0;
    if (auto p = GetProofs(tx.GetHash())) for (const auto& x : *p) n += x.size();
    return n;
}

bool FitsTemplateBudget(const CTransaction& tx, uint64_t proofBytes)
{
    if (!tx.IsYugenBundle()) return true;
    const uint64_t size = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
    const uint64_t run = TxRunBytesMax(tx);
    return size + proofBytes + run + TEMPLATE_COINBASE_RESERVE <= BLOCK_WEIGHT_MAX - LEAF_RESERVE &&
           size + run <= BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE;
}

uint64_t TxRunBytesMax(const CTransaction& tx)
{
    // §15.2: the payee table follows the anchor table: LE16(P), then P scripts, each a length byte and
    // its bytes. A run entry is 9 bytes and its script (as ApplyBlockInner sizes it).
    if (!tx.IsYugenBundle()) return 0;
    const auto& b = tx.yugen.transfer;
    if (b.size() < 2) return 0;
    size_t o = 2 + 129 * (size_t)b[1];
    if (o + 2 > b.size()) return 0;
    const size_t P = b[o] | (b[o + 1] << 8);
    o += 2;
    // As the coinbase serializes them (ApplyBlockInner's own 9 + length is W5's measure, never larger): a
    // script of 253 bytes or more has a 3-byte compact size, and 253 outputs or more a 3-byte count.
    uint64_t n = P > 0 ? 2 : 0;
    for (size_t i = 0; i < P && o < b.size(); i++) { n += 8 + (b[o] < 253 ? 1 : 3) + b[o]; o += 1 + b[o]; }
    return n;
}

unsigned int TxRunSigOpsMax(const CTransaction& tx)
{
    // The payee table as TxRunBytesMax reads it. The run pays each distinct script once, so the sum over
    // the table bounds what GetLegacySigOpCount counts for the run's outputs.
    if (!tx.IsYugenBundle()) return 0;
    const auto& b = tx.yugen.transfer;
    if (b.size() < 2) return 0;
    size_t o = 2 + 129 * (size_t)b[1];
    if (o + 2 > b.size()) return 0;
    const size_t P = b[o] | (b[o + 1] << 8);
    o += 2;
    unsigned int n = 0;
    for (size_t i = 0; i < P && o < b.size(); i++) {
        const size_t l = std::min((size_t)b[o], b.size() - o - 1);
        n += CScript(b.begin() + o + 1, b.begin() + o + 1 + l).GetSigOpCount(false);
        o += 1 + b[o];
    }
    return n;
}

bool TxRunScriptsAll(const CTransaction& tx, const std::function<bool(const CScript&)>& pred)
{
    // The payee table as TxRunBytesMax reads it.
    if (!tx.IsYugenBundle()) return true;
    const auto& b = tx.yugen.transfer;
    if (b.size() < 2) return true;
    size_t o = 2 + 129 * (size_t)b[1];
    if (o + 2 > b.size()) return true;
    const size_t P = b[o] | (b[o + 1] << 8);
    o += 2;
    for (size_t i = 0; i < P && o < b.size(); i++) {
        const size_t l = std::min((size_t)b[o], b.size() - o - 1);
        if (!pred(CScript(b.begin() + o + 1, b.begin() + o + 1 + l))) return false;
        o += 1 + b[o];
    }
    return true;
}

std::string PayeePolicyRefusal(const CTransaction& tx, int nextHeight, const Consensus::Params& consensus)
{
    if (!tx.IsYugenBundle()) return "";
    // The PQREADY coinbase rule, step 2 (policy, as N-D20): the record run is coinbase outputs, so a bundle with a
    // payee script that is not post-quantum has no valid block from that height; no template selects it.
    if (IsPQCoinbaseStep2Active(consensus, nextHeight) &&
        !TxRunScriptsAll(tx, [&](const CScript& s) { return IsPQCoinbaseScript(consensus, nextHeight, s); }))
        return "yugen-bundle-payee-not-pq";
    // From step 1 the same for a payee script of a post-quantum scheme that is not active at nextHeight
    // (bad-cb-pq-scheme-inactive refuses the coinbase that would pay it), or not yet used there.
    if (IsPQCoinbaseStep1Active(consensus, nextHeight) &&
        !TxRunScriptsAll(tx, [&](const CScript& s) { return !IsPQCoinbaseSchemeUnusable(consensus, nextHeight, s); }))
        return "yugen-bundle-payee-scheme-inactive";
    return "";
}

std::string RecordRunCoinbaseRefusal(const std::vector<std::pair<CAmount, CScript>>& run, int nHeight,
                                     const Consensus::Params& consensus)
{
    if (IsPQCoinbaseStep2Active(consensus, nHeight))
        for (const auto& r : run)
            if (r.first != 0 && !IsPQCoinbaseScript(consensus, nHeight, r.second)) return "pq-coinbase-record-run-not-pq";
    if (IsPQCoinbaseStep1Active(consensus, nHeight))
        for (const auto& r : run)
            if (r.first != 0 && IsPQCoinbaseSchemeUnusable(consensus, nHeight, r.second)) return "pq-coinbase-record-run-scheme-inactive";
    return "";
}

void TemplateRefuse(const uint256& txid) { g_templateRefused.put(txid, true); }
bool TemplateRefused(const uint256& txid) { return g_templateRefused.get(txid) != nullptr; }

// ------------------------------------------------------------------ bundles (§15.6)

struct AnchorEntry { uint8_t slot; Root root; Root reg; uint256 blockHash; };

static std::vector<AnchorEntry> BundleAnchors(const CTransaction& tx)
{
    std::vector<AnchorEntry> out;
    const auto& b = tx.yugen.transfer;
    if (b.size() < 2) return out;
    for (size_t i = 0, o = 2; i < b[1] && o + 129 <= b.size(); i++, o += 129) {
        AnchorEntry e;
        e.slot = b[o];
        std::copy(b.begin() + o + 1, b.begin() + o + 49, e.root.begin());
        std::copy(b.begin() + o + 49, b.begin() + o + 97, e.reg.begin());
        std::copy(b.begin() + o + 97, b.begin() + o + 129, e.blockHash.begin());
        out.push_back(e);
    }
    return out;
}

struct Pay {
    std::vector<std::pair<std::vector<unsigned char>, uint64_t>> records;   // claimed, preorder
    std::string stmt;                                                       // bstmt hex
    std::vector<std::array<uint8_t, 48>> hashes;                            // transfer hashes, list order (§7.3)
};

// ------------------------------------------------------------------ VB records (§15.1, §15.5; spec 0.5.4)

// §3: H_dom over `parts` (SHAKE256 after the 4-byte prefix "Yg" 0x00 id), 32 bytes; Hvar prefixes LE64(len).
static uint256 YugenHash(uint8_t dom, const std::vector<std::vector<unsigned char>>& parts)
{
    shake256incctx c;
    shake256_inc_init(&c);
    const uint8_t prefix[4] = {'Y', 'g', 0x00, dom};
    shake256_inc_absorb(&c, prefix, 4);
    for (const auto& p : parts) shake256_inc_absorb(&c, p.data(), p.size());
    shake256_inc_finalize(&c);
    uint256 out;
    shake256_inc_squeeze(out.begin(), 32, &c);
    shake256_inc_ctx_release(&c);
    return out;
}
static std::vector<unsigned char> LE(uint64_t v, size_t n)
{
    std::vector<unsigned char> b(n);
    for (size_t i = 0; i < n; i++) b[i] = (v >> (8 * i)) & 0xff;
    return b;
}
static uint256 YugenHashVar(uint8_t dom, const std::vector<unsigned char>& data) { return YugenHash(dom, {LE(data.size(), 8), data}); }
static const uint8_t DOM_DEP_PREVOUTS = 0x87, DOM_DEP_SCRIPT = 0x88, DOM_DEP_SIG = 0x89;

uint256 DepositSighash(uint32_t branchId, uint8_t network, const std::array<uint8_t, 48>& transferHash,
                       const std::vector<COutPoint>& prevouts, uint32_t k, uint64_t amount,
                       const std::vector<unsigned char>& scriptCode)
{
    auto outpoint = [](const COutPoint& p) {
        std::vector<unsigned char> b(p.hash.begin(), p.hash.end());
        auto n = LE(p.n, 4);
        b.insert(b.end(), n.begin(), n.end());
        return b;
    };
    std::vector<unsigned char> all;
    for (const auto& p : prevouts) { auto b = outpoint(p); all.insert(all.end(), b.begin(), b.end()); }
    const uint256 ph = YugenHashVar(DOM_DEP_PREVOUTS, all), sh = YugenHashVar(DOM_DEP_SCRIPT, scriptCode);
    return YugenHash(DOM_DEP_SIG, {LE(branchId, 4), {network}, std::vector<unsigned char>(transferHash.begin(), transferHash.end()),
                                   std::vector<unsigned char>(ph.begin(), ph.end()), LE(k, 4), outpoint(prevouts[k]), LE(amount, 8),
                                   std::vector<unsigned char>(sh.begin(), sh.end())});
}

// §15.5: input k of a deposit, verified by the interpreter with every signature check signing
// dep_sighash under hash type SIGHASH_ALL only; sequence 0xffffffff and lock time 0, so
// CHECKLOCKTIMEVERIFY and CHECKSEQUENCEVERIFY fail; the vault opcodes see no set.
class DepositSignatureChecker : public BaseSignatureChecker
{
    uint8_t network;
    const std::array<uint8_t, 48>& transferHash;
    const std::vector<COutPoint>& prevouts;
    uint32_t k;
    uint64_t amount;
    bool Digest(std::vector<unsigned char>& sig, const CScript& scriptCode, uint32_t branchId, uint256& out) const
    {
        if (sig.empty() || sig.back() != SIGHASH_ALL) return false;
        sig.pop_back();
        out = DepositSighash(branchId, network, transferHash, prevouts, k, amount,
                             std::vector<unsigned char>(scriptCode.begin(), scriptCode.end()));
        return true;
    }
public:
    DepositSignatureChecker(uint8_t networkIn, const std::array<uint8_t, 48>& th, const std::vector<COutPoint>& p, uint32_t kIn, uint64_t a)
        : network(networkIn), transferHash(th), prevouts(p), k(kIn), amount(a) {}
    bool CheckSig(const std::vector<unsigned char>& sigIn, const std::vector<unsigned char>& pubKey, const CScript& scriptCode,
                  uint32_t branchId) const override
    {
        CPubKey pk(pubKey);
        std::vector<unsigned char> sig(sigIn);
        uint256 d;
        return pk.IsValid() && Digest(sig, scriptCode, branchId, d) && pk.Verify(d, sig);
    }
    bool CheckPQSig(uint8_t scheme, const std::vector<unsigned char>& sigIn, const std::vector<unsigned char>& pubKey,
                    const CScript& scriptCode, uint32_t branchId) const override
    {
        std::vector<unsigned char> sig(sigIn);
        uint256 d;
        return Digest(sig, scriptCode, branchId, d) && pq::Verify(scheme, pubKey, sig, d);
    }
};

std::vector<bool> UndoMask(const CTxUndo& undo)
{
    std::vector<bool> m;
    if (undo.vprevout.empty()) return m;
    const CScript& s = undo.vprevout[0].txout.scriptPubKey;
    if (s.empty() || s[0] != OP_RETURN) return m;
    for (auto it = s.begin() + 1; it != s.end(); ++it) m.push_back(*it != 0);
    return m;
}

std::vector<CTxOut> RecordOutputs(const CTransaction& tx, const std::vector<bool>& applied)
{
    std::vector<CTxOut> out;
    const auto ts = tx.GetYugenTransfers();
    for (size_t i = 0; i < ts.size(); i++)
        for (const auto& o : ts[i].vout)
            out.push_back(i < applied.size() && applied[i] ? CTxOut((CAmount)o.value, CScript(o.script.begin(), o.script.end())) : CTxOut());
    return out;
}

static COutPoint Prevout(const RecordIn& in)
{
    uint256 h;
    std::copy(in.txid.begin(), in.txid.end(), h.begin());
    return COutPoint(h, in.index);
}

std::vector<COutPoint> RecordPrevouts(const CTransaction& tx, const std::vector<bool>& applied)
{
    std::vector<COutPoint> out;
    const auto ts = tx.GetYugenTransfers();
    for (size_t i = 0; i < ts.size() && i < applied.size(); i++)
        if (applied[i]) for (const auto& in : ts[i].vin) out.push_back(Prevout(in));
    return out;
}

// The script flags in force at height h (main.cpp ConnectBlock's).
static unsigned int ConsensusScriptFlags(int h, const Consensus::Params& consensus)
{
    return SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | GetVaultScriptFlags(h, consensus);
}

static bool Ensure(const CBlockIndex* pindex, const CChainParams& params, std::string& err);

// The transfer's own failures of the bundle, skipped or not, as pure functions of the transfer (the reject
// reason, or nullptr): N-D12, a
// record output the vault primitive or the YED module would read (an act, a V- or I-shaped script):
// neither sees record outputs, so it pays by a leaf. ConnectBundleCoins's pre-scan and its loop both
// decide by this one function, so the deposits the module is asked about are exactly those the loop
// can reach.
static const char* BundleFailure(const Transfer& t)
{
    for (const auto& o : t.vout) {
        const CScript spk(o.script.begin(), o.script.end());
        vault::VaultParams vp;
        vault::IntentParams ip;
        if (vault::IsActOutput(spk) || vault::MatchVault(spk, vp) != vault::Shape::NONE || vault::MatchIntent(spk, ip) != vault::Shape::NONE)
            return "bad-yugen-bundle-record-output";
    }
    return nullptr;
}

// TEST ONLY (regtest, -yugentestfault; init.cpp refuses it elsewhere): the next n block connects find the
// pool state unavailable where a bundle's coins are decided, or where the chain supply check reads B.
static int g_testCoinsFaults = 0, g_testBalanceFaults = 0, g_testTemplateFaults = 0;
void SetTestConnectFaults(int coins, int balance) { g_testCoinsFaults = coins; g_testBalanceFaults = balance; }
void SetTestTemplateFaults(int n) { g_testTemplateFaults = n; }
static bool TestFault(int& n) { if (n <= 0) return false; n--; return true; }
bool TestTemplateFault() { return TestFault(g_testTemplateFaults); }

// SPEC-234: whether a block of `s` at a height in [h - BUNDLE_ONCE_WINDOW, h - 1] holds the transaction.
// The records' txid sets hold exactly the txids of their transfers (IndexRecord, wherever a record enters
// `blocks`), so this is MinedWithinScan's answer with one lookup per block of the window.
bool MinedWithin(const PoolState& s, const uint256& txid, int h)
{
    for (auto it = s.blocks.lower_bound(h - BUNDLE_ONCE_WINDOW); it != s.blocks.end() && it->first < h; ++it)
        if (it->second.txids.count(txid)) return true;
    return false;
}

bool MinedWithinScan(const PoolState& s, const uint256& txid, int h)
{
    for (auto it = s.blocks.lower_bound(h - BUNDLE_ONCE_WINDOW); it != s.blocks.end() && it->first < h; ++it)
        for (const auto& t : it->second.transfers) if (t.first == txid) return true;
    return false;
}

void IndexRecord(BlockRecord& rec)
{
    rec.txids.clear();
    for (const auto& t : rec.transfers) rec.txids.insert(t.first);
}

ModuleAnswer (*g_moduleTracks)(const std::vector<COutPoint>& outs, const CBlockIndex* pprev, std::vector<bool>& tracked) = nullptr;

bool ConnectBundleCoins(const CTransaction& tx, CCoinsViewCache& view, CTxUndo& undo, const CBlockIndex* pindex,
                        const CChainParams& params, unsigned int flags, BlockCoins& bc, CAmount& transparentDelta,
                        CValidationState& state, const std::vector<bool>* recorded)
{
    if (!tx.IsYugen()) return true;
    const auto ts = tx.GetYugenTransfers();
    if (!tx.IsYugenBundle()) {
        for (const auto& t : ts) {
            for (const auto& nf : t.nf) bc.nfs.insert(nf);
            // SPEC-228: the running debit in range (the turnstile's necessary condition; the block is invalid).
            if (!AddDebit(bc.debited, t.TransparentDelta())) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-turnstile");
        }
        return true;
    }
    std::string err;
    // A refused field (CheckLeafTransferStructure) or a state fault: ConnectBlock reports it.
    if (ts.empty()) return true;
    // The TEST-ONLY fault is consumed by a block connect only: a trial (CoinsAtTip, a template's validity
    // test) passes an index of its own, which has no block hash.
    if ((pindex->phashBlock != nullptr && TestFault(g_testCoinsFaults)) || !Ensure(pindex->pprev, params, err)) { bc.undecided = true; return true; }
    const int h = pindex->nHeight;
    // SPEC-234 (§15.6 B1b): a bundle txid is mined at most once: not earlier in this block, and not in the
    // BUNDLE_ONCE_WINDOW blocks before it (every Yugen transaction of a connected block has a transfer in
    // its record). A function of the chain's txids only, never of an output being spent; before anything
    // of the bundle is decided or applied.
    if (bc.bundles.count(tx.GetHash()) || MinedWithin(g_state, tx.GetHash(), h))
        return state.DoS(100, false, REJECT_INVALID, "bad-yugen-bundle-duplicate");
    const CAmount cap = PoolCap(params.GetConsensus().vYugenPoolCap, h);   // §13.3.6
    BundleCoins& out = bc.bundles[tx.GetHash()];
    out = BundleCoins();
    out.flags = flags;
    // N-D12: the module's answer for the deposit coins, asked once (one lock, one tip read). Only a deposit
    // that can reach the module's test below is asked: one before the first transfer that fails the bundle
    // (a record output: a pure function of the transfer), whose nullifiers are unspent and whose every
    // coin exists, is unspent, mature and older than this block in the view as it stands. The loop only
    // spends coins and adds nullifiers, so a deposit left out here is skipped (or never reached) below
    // whatever the module says, and the decisions are those of asking for every coin; a peer's deposits of
    // missing outpoints cost a coins lookup each, not four module lookups.
    const size_t NOT_ASKED = (size_t)-1;
    std::vector<COutPoint> asked;
    std::vector<size_t> askedAt(ts.size(), NOT_ASKED);   // a deposit's first coin's position in `asked`
    for (size_t j = 0; j < ts.size(); j++) {
        const auto& t = ts[j];
        if (BundleFailure(t)) break;
        if (t.valueBalance >= 0) continue;
        bool eligible = true;
        for (const auto& nf : t.nf) if (g_state.nullifiers.count(nf) || bc.nfs.count(nf)) eligible = false;
        for (size_t k = 0; eligible && k < t.vin.size(); k++) {
            const COutPoint p = Prevout(t.vin[k]);
            const CCoins* c = view.AccessCoins(p.hash);
            if (!c || !c->IsAvailable(p.n) || c->IsCoinBase() || c->nHeight >= h) eligible = false;
        }
        if (!eligible) continue;
        askedAt[j] = asked.size();
        for (const auto& in : t.vin) asked.push_back(Prevout(in));
    }
    std::vector<bool> tracked(asked.size(), false);
    ModuleAnswer answer = ModuleAnswer::KNOWN;
    if (g_moduleTracks && !asked.empty()) answer = g_moduleTracks(asked, pindex->pprev, tracked);
    if (answer == ModuleAnswer::KNOWN && tracked.size() != asked.size()) answer = ModuleAnswer::UNKNOWN;
    std::vector<CTxInUndo> spent;
    for (size_t j = 0; j < ts.size(); j++) {
        const auto& t = ts[j];
        // N-D12's record outputs fail the bundle, skipped or not (BundleFailure).
        if (const char* why = BundleFailure(t)) return state.DoS(100, false, REJECT_INVALID, why);
        // S1: a nullifier spent on chain, earlier in the block or earlier in this bundle.
        bool skip = false;
        for (const auto& nf : t.nf) if (g_state.nullifiers.count(nf) || bc.nfs.count(nf)) skip = true;
        // S2: a deposit input that is not an unspent output spendable at h (on this line: no coinbase coin at all, N-D13);
        // N-D12: or one created in this block, or one the YED module tracks after the parent (a token, a
        // vault, an intent, a bond: the module reads tx.vin only). A coin of this block is skipped whatever
        // it is, so the module's state at the parent decides every other coin exactly.
        if (!skip && t.valueBalance < 0) {
            bool moduleAsked = false;
            for (size_t k = 0; k < t.vin.size(); k++) {
                const COutPoint p = Prevout(t.vin[k]);
                const CCoins* c = view.AccessCoins(p.hash);
                // N-D13 (K-2): a coinbase coin, mature or not, is skipped; it deposits by a leaf.
                if (!c || !c->IsAvailable(p.n) || c->IsCoinBase()) { skip = true; break; }
                if (c->nHeight >= h) { skip = true; break; }
                if (answer == ModuleAnswer::KNOWN) { if (askedAt[j] != NOT_ASKED && tracked[askedAt[j] + k]) { skip = true; break; } }
                else moduleAsked = true;
            }
            // The module could not answer: a re-verified active-chain block takes the decision its undo
            // entry recorded (every other S2 cause is re-decided above, so a skip recorded here was the
            // module's); anything else is a local failure, never a verdict on the block.
            if (!skip && moduleAsked) {
                if (recorded == nullptr || j >= recorded->size())
                    return state.Error("yugen-module-unknown: the YED module cannot say which deposit coins it tracks (its index is stopped, unhealthy or not at the parent)");
                skip = !(*recorded)[j];
            }
        }
        // S3: a deposit that would take B above cap(h) (§13.3.6), B as the earlier transfers left it.
        if (!skip && t.valueBalance < 0 && g_state.balance - bc.debited - t.TransparentDelta() > cap) skip = true;
        out.applied.push_back(!skip);
        out.spent.emplace_back();
        if (skip) { bc.skippedFees += (CAmount)t.Fee(); continue; }
        if (!AddDebit(bc.debited, t.TransparentDelta())) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-turnstile");   // SPEC-228
        for (const auto& nf : t.nf) bc.nfs.insert(nf);
        if (t.valueBalance >= 0) continue;
        // B6, a deposit: each coin P2PKH or TX_PQPKH (§15.5), the values balancing exactly; then spent.
        unsigned __int128 in = 0, owed = (unsigned __int128)(uint64_t)(-t.valueBalance);
        for (const auto& o : t.vout) owed += o.value;
        for (const auto& i : t.vin) {
            const COutPoint p = Prevout(i);
            CCoinsModifier coins = view.ModifyCoins(p.hash);
            const CTxOut prev = coins->vout[p.n];
            if (!DepositScriptOk(std::vector<unsigned char>(prev.scriptPubKey.begin(), prev.scriptPubKey.end())))
                return state.DoS(100, false, REJECT_INVALID, "bad-yugen-bundle-deposit-coin");
            in += (uint64_t)prev.nValue;
            out.spent.back().push_back(prev);
            CTxInUndo u(prev);
            coins->Spend(p.n);
            if (coins->vout.size() == 0) { u.nHeight = coins->nHeight; u.fCoinBase = coins->fCoinBase; u.nVersion = coins->nVersion; }
            spent.push_back(u);
            transparentDelta -= prev.nValue;
        }
        if (in != owed) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-bundle-deposit-balance");
    }
    // §15.5: the outputs at the bundle's txid, indexed across every record in list order; a skipped
    // transfer's are never created (null).
    std::vector<CTxOut> outs = RecordOutputs(tx, out.applied);
    for (const auto& o : outs) if (!o.IsNull()) transparentDelta += o.nValue;
    {
        CCoinsModifier c = view.ModifyCoins(tx.GetHash());
        c->fCoinBase = false;
        c->nVersion = tx.nVersion;
        c->nHeight = h;
        c->vout = outs;
        c->ClearUnspendable();
    }
    // B9: the applied mask (an OP_RETURN entry of one byte per transfer), then the coins spent. The undo
    // script is stored compressed, and a script over MAX_SCRIPT_SIZE reads back as a bare OP_RETURN
    // (compressor.h): a block holds at most BLOCK_BYTES_MAX / FIXED_LEN transfers, so the mask stays under it.
    static_assert(1 + BLOCK_BYTES_MAX / FIXED_LEN <= MAX_SCRIPT_SIZE, "the applied mask must fit one undo script");
    std::vector<unsigned char> m{OP_RETURN};
    for (bool a : out.applied) m.push_back(a ? 1 : 0);
    undo.vprevout.clear();
    undo.vprevout.push_back(CTxInUndo(CTxOut(0, CScript(m.begin(), m.end()))));
    undo.vprevout.insert(undo.vprevout.end(), spent.begin(), spent.end());
    return true;
}

// The decisions for Yugen transactions against the tip's coins (a mempool candidate, a template), in
// the order given: spends within the list are seen by later entries; nothing is written.
static bool CoinsAtTip(const std::vector<CTransaction>& vtx, const CBlockIndex* tip, const CChainParams& params,
                       BundleCoinsMap& out, CValidationState& state, uint256* failed = nullptr)
{
    CCoinsViewCache view(pcoinsTip);
    CBlockIndex next;
    next.pprev = const_cast<CBlockIndex*>(tip);
    next.nHeight = tip->nHeight + 1;
    BlockCoins bc;
    const unsigned int flags = ConsensusScriptFlags(next.nHeight, params.GetConsensus());
    for (const auto& tx : vtx) {
        CTxUndo undo;
        CAmount d = 0;
        if (!ConnectBundleCoins(tx, view, undo, &next, params, flags, bc, d, state)) {
            if (failed) *failed = tx.GetHash();
            return false;
        }
        // The pool state unavailable: no decision was made for this bundle; a node fault, never decisions to use.
        if (bc.undecided) return state.Error("yugen-state-unavailable: a bundle's coins could not be decided");
    }
    out = std::move(bc.bundles);
    return true;
}

// TEST-ONLY stub bundle proofs: regtest only, whatever the startup checks (init.cpp refuses the
// option elsewhere too).
static bool StubProofs()
{
    return Params().NetworkIDString() == CBaseChainParams::REGTEST && GetBoolArg("-yugenteststubproofs", false);
}

// B1, B3 to B5 (and B8's pay for the applied mask) through the helper. `applied` empty: all
// applied, proofs checked; else proofs not checked (they were, for the same bytes) and the pay is
// for the mask. Cached by everything but the height (the resolved anchor heights stand for it).
static BoundedMap<uint256, Pay> g_bundleOk(BUNDLE_OK_MAX);   // bounded (review M-4)

static HelperResult BundleHelper(const CTransaction& tx, const std::vector<std::vector<unsigned char>>& proofs,
                                 int h, const std::vector<int>& anchorHeights, const std::vector<bool>& applied,
                                 const CChainParams& params, Pay& pay)
{
    const auto& consensus = params.GetConsensus();
    std::string mask;
    for (size_t i = 0; i < applied.size(); i++) mask += std::string(i ? "," : "") + (applied[i] ? "true" : "false");
    // Round 3: the verifier configuration (-yugenb2verify, -yugenbplan) is part of the context.
    std::string key_doc = strprintf("%s|%s|%s|%u|%d|%d|%d|%s|%s|%s",
        HexStr(tx.yugen.transfer), HexStr(proofs[0]), HexStr(proofs[1]), CurrentEpochBranchId(h, consensus),
        NetworkByte(params), ActivationHeight(params), StubProofs(), mask, GetArg("-yugenb2verify", ""),
        GetArg("-yugenbplan", ""));
    for (int ha : anchorHeights) key_doc += strprintf("|%d", ha);
    uint256 key = Hash(key_doc.begin(), key_doc.end());
    // A bundle verified once (mempool, template) is not verified again when its block connects: the key
    // is the bundle's committed bytes (roots, block hashes, proof hashes), both proofs and the context.
    if (const Pay* p = g_bundleOk.get(key)) {
        LogPrint("yugen", "yugen: bundle %s: verified before (cached)\n", tx.GetHash().ToString());
        pay = *p;
        return {HelperResult::OK, "ACCEPT", ""};
    }
    std::string doc = strprintf(
        "{\"bundle\":\"%s\",\"proof_a\":\"%s\",\"proof_b\":\"%s\",\"branch_id\":%u,\"network\":%d,\"height\":%d,"
        "\"activation\":%d,\"mode\":0,\"stub\":%s,\"check_proofs\":%s,\"b2verify\":\"%s\",\"b_plan\":\"%s\"%s}",
        HexStr(tx.yugen.transfer), HexStr(proofs[0]), HexStr(proofs[1]), CurrentEpochBranchId(h, consensus),
        NetworkByte(params), h, ActivationHeight(params), StubProofs() ? "true" : "false", applied.empty() ? "true" : "false",
        GetArg("-yugenb2verify", ""), GetArg("-yugenbplan", ""), applied.empty() ? "" : ",\"applied\":[" + mask + "]");
    int64_t t0 = GetTimeMillis();
    HelperResult hr;
    if (BundleWorkers() > 0) {
        // -yugenbundleworkers: the same request and the same answer line on a persistent worker that
        // holds System B's root verifier, instead of a helper and a b2verify (plan reload) per check.
        // The line is mapped as the one-shot's output is below; only the process model differs.
        const PoolAnswer a = PoolBundle(doc, HelperTimeout("bundle"));
        hr.line = a.line;
        hr.all = a.line;
        hr.kind = a.kind == PoolAnswer::OK ? HelperResult::OK : a.kind == PoolAnswer::REJECT ? HelperResult::REJECT : HelperResult::FAIL;
        if (a.fault == PoolAnswer::NOT_RUN) { hr.fault = HelperResult::NOT_RUN; if (hr.line.rfind(HELPER_NOT_RUN, 0) != 0) hr.line = std::string(HELPER_NOT_RUN) + hr.line; }
        if (a.fault == PoolAnswer::TIMEOUT) hr.fault = HelperResult::TIMEOUT;
        if (hr.kind != HelperResult::OK) LogPrint("yugen", "yugen: bundle worker: %s\n", hr.line.substr(0, 200));
    } else {
        fs::path p = TmpDir() / (key.GetHex() + ".json");
        {
            std::ofstream o(p.string());
            if (!(o << doc).flush()) {
                boost::system::error_code ec;
                fs::remove(p, ec);
                return {HelperResult::FAIL, std::string(HELPER_NOT_RUN) + "temp file write failed", "", false, HelperResult::NOT_RUN};
            }
        }
        hr = RunHelper({"bundle", p.string()});
        fs::remove(p);
    }
    LogPrint("yugen", "yugen: bundle %s: %s (%d ms)\n", tx.GetHash().ToString(), hr.line.substr(0, 120), GetTimeMillis() - t0);
    if (hr.kind == HelperResult::REJECT) {
        // `REJECT {"proofs_bound":b,"reason":r}`: a verdict on the block only when bound (review H-1).
        UniValue rj;
        hr.proofsBound = rj.read(hr.line.substr(7)) && rj.isObject() && rj["proofs_bound"].isBool() && rj["proofs_bound"].get_bool();
    }
    if (hr.kind != HelperResult::OK) return hr;
    UniValue v;
    if (hr.line.rfind("ACCEPT ", 0) != 0 || !v.read(hr.line.substr(7)) || !v["records"].isArray()) {
        hr.kind = HelperResult::FAIL;
        return hr;
    }
    // A malformed ACCEPT (a record without a string script or an integer pay) is a helper failure, as
    // a bad exit is: the caller's fail(), never an exception out of the connect or the mempool check.
    try {
        pay.records.clear();
        for (const auto& r : v["records"].getValues())
            pay.records.emplace_back(ParseHex(r["script"].get_str()), (uint64_t)r["pay"].get_int64());
        if (v["stmt"].isStr()) pay.stmt = v["stmt"].get_str();
        pay.hashes.clear();
        if (v["transfers"].isArray())
            for (const auto& t : v["transfers"].getValues()) {
                const auto th = t["transfer_hash"].isStr() ? ParseHex(t["transfer_hash"].get_str()) : std::vector<unsigned char>();
                if (th.size() != 48) { pay.hashes.clear(); break; }
                pay.hashes.emplace_back();
                std::copy(th.begin(), th.end(), pay.hashes.back().begin());
            }
    } catch (const std::exception& e) {
        pay = Pay();
        hr.kind = HelperResult::FAIL;
        hr.line = std::string("malformed ACCEPT: ") + e.what();
        return hr;
    }
    g_bundleOk.put(key, pay);
    return hr;
}

std::optional<std::string> BundleStatement(const CTransaction& tx, int h, const std::vector<bool>& applied,
                                           const CChainParams& params,
                                           const std::vector<std::vector<unsigned char>>* given)
{
    // RPC only (B-RPC-2): bstmt through the helper with proofs unchecked (they were when the block
    // connected); the mask is always given, so the cached entry is never mistaken for a proof check.
    if (!tx.IsYugenBundle() || applied.empty()) return std::nullopt;
    int act = ActivationHeight(params);
    std::vector<int> heights;
    for (const auto& e : BundleAnchors(tx)) heights.push_back(ResolveAnchor(e.slot, h, act));
    static const std::vector<std::vector<unsigned char>> none{{}, {}};
    std::optional<std::vector<std::vector<unsigned char>>> stored;
    const std::vector<std::vector<unsigned char>>* proofs = &none;
    if (given && given->size() == 2) proofs = given;
    else if ((stored = GetProofs(tx.GetHash())) && stored->size() == 2) proofs = &*stored;
    Pay pay;
    auto hr = BundleHelper(tx, *proofs, h, heights, applied, params, pay);
    if (hr.kind != HelperResult::OK || pay.stmt.empty()) return std::nullopt;
    return pay.stmt;
}

// Applies a block's Yugen transfers to `s` (at height h, parent pprev). verify=false on a rebuild
// (proofs, sidecar, weight and coinbase were checked when the block was first connected).
// `res` gets the fees of transfers skipped under §15.6 S1 and the record run.
// `coins`: each bundle's S1/S2 decisions where it stands (ConnectBundleCoins, CoinsAtTip, or a replayed
// block's undo data), and with verify the coins its applied deposits spent.
static bool ApplyBlockInner(PoolState& s, BlockRecord& rec, const CBlock& block, int h, const CBlockIndex* pprev,
                            const CChainParams& params, bool verify, bool trial, CValidationState& state, BlockResult* res,
                            const BundleCoinsMap& coins)
{
    const int act = ActivationHeight(params);
    const CAmount cap = PoolCap(params.GetConsensus().vYugenPoolCap, h);   // §13.3.6
    rec.treeSizeBefore = (h == act ? 0 : 1) + s.cms.size();
    rec.hash = block.GetHash();
    rec.balanceBefore = s.balance;
    size_t before = s.cms.size();
    // §13.3.2 turnstile: B after each transaction stays in [0, MAX_MONEY]. Version 0 seeds B with
    // CANARY_VALUE at activation; the funded canary is not built on this line (§13.2), so B starts
    // at 0 and withdrawals are bounded by deposits (decision N-D6, doc/yugen-node.md).
    auto debit = [&](CAmount d) {
        CAmount nb = s.balance - d;
        if (nb < 0 || nb > MAX_MONEY) return false;
        s.balance = nb;
        return true;
    };
    std::set<std::array<uint8_t, 32>> blockNfs;
    std::vector<Pay> pays;                     // per bundle, block order
    uint64_t w5Weight = 0, w5Bytes = 0, sidecarBytes = 0;
    size_t sidecarUsed = 0;
    std::optional<std::vector<YugenProofEntry>> storedSidecar;   // read at most once (StoredSidecarProofs)
    auto fail = [&](const std::string& why, HelperResult::Fault fault = HelperResult::NONE) {
        g_lastFault = fault;
        return state.Error(std::string(VERIFIER_FAILED) + ": " + why);   // never a verdict on the block (review H-1)
    };
    for (const CTransaction& tx : block.vtx) {
        if (!tx.IsYugen()) continue;
        if (res) res->current = tx.GetHash();   // template policy: which one a refusal names
        if (tx.IsYugenBundle()) {
            std::vector<Transfer> ts;
            std::vector<uint8_t> slots;
            std::vector<std::vector<unsigned char>> raw;
            std::string why;
            if (!DecodeBundleTransfers(tx.yugen.transfer, ts, slots, why, &raw) || ts.empty())
                return state.DoS(100, false, REJECT_INVALID, "bad-yugen-" + why);
            // B2: every table slot resolves at h and names this chain's roots and block hash.
            std::vector<int> heights;
            for (const auto& e : BundleAnchors(tx)) {
                int ha = ResolveAnchor(e.slot, h, act);
                if (ha < 0 || !s.blocks.count(ha)) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-bundle-anchor");
                const CBlockIndex* ai = pprev->GetAncestor(ha);
                if (!ai || e.root != s.blocks.at(ha).rootAfter || HexStr(e.reg.begin(), e.reg.end()) != RegRoot() ||
                    e.blockHash != ai->GetBlockHash())
                    return state.DoS(100, false, REJECT_INVALID, "bad-yugen-bundle-anchor-root");
                heights.push_back(ha);
            }
            // S1 here; a deposit's S2 and S3 as decided where
            // the bundle stands (`coins`), which must agree with S1 for every transfer and with S3 for
            // every applied deposit. B7.
            const auto bcIt = coins.find(tx.GetHash());
            const BundleCoins* bc = bcIt == coins.end() ? nullptr : &bcIt->second;
            if (bc && bc->applied.size() != ts.size()) return state.Error("yugen-bundle-coins: mask length");
            std::vector<bool> applied;
            for (size_t i = 0; i < ts.size(); i++) {
                const Transfer& t = ts[i];
                bool skip = false;
                for (const auto& nf : t.nf) if (s.nullifiers.count(nf) || blockNfs.count(nf)) skip = true;
                if (!skip && t.valueBalance < 0) {
                    if (!bc) return state.Error("yugen-bundle-coins: no decision for a deposit");
                    skip = !bc->applied[i];
                }
                if (bc && bc->applied[i] == skip) return state.Error("yugen-bundle-coins: S1 differs");
                applied.push_back(!skip);
                if (skip) { if (res) res->skippedFees += (CAmount)t.Fee(); continue; }
                for (const auto& nf : t.nf) { blockNfs.insert(nf); s.nullifiers.insert(nf); s.nfHeight[nf] = h; rec.nfsAdded.push_back(nf); }
                for (const auto& cm : t.cm) s.cms.push_back(cm);
                if (!debit(t.TransparentDelta())) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-turnstile");
                if (t.valueBalance < 0 && s.balance > cap) return state.Error("yugen-bundle-coins: S3 differs");
            }
            if (std::find(applied.begin(), applied.end(), true) == applied.end())
                return state.DoS(100, false, REJECT_INVALID, "bad-yugen-bundle-none-applied");
            if (verify) {
                // B5 and §16.2 W1: the sidecar holds this bundle's two proofs (block data, else the proof store,
                // else the sidecar file stored with this block: beta6.1, a block re-connected from the block files).
                std::vector<std::vector<unsigned char>> proofs;
                auto it = std::find_if(block.vYugenProofs.begin(), block.vYugenProofs.end(),
                                       [&](const YugenProofEntry& e) { return e.txid == tx.GetHash(); });
                if (it != block.vYugenProofs.end()) { proofs = it->proofs; sidecarUsed++; }
                else if (auto p = GetProofs(tx.GetHash())) proofs = *p;
                else if (auto q = StoredSidecarProofs(block.GetHash(), tx.GetHash(), storedSidecar)) proofs = *q;
                // The sidecar is bound to the block only through the proof hashes in the transactions,
                // so a missing, malformed or substituted proof is body-replaceable, never a verdict on
                // the block (BodyCorruption::Possible).
                else return state.DoS(10, false, REJECT_INVALID, "bad-yugen-bundle-proofs-missing", BodyCorruption::Possible);
                if (proofs.size() != 2) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-bundle-proof-count", BodyCorruption::Possible);
                for (const auto& p : proofs)
                    if (p.empty() || p.size() > PROOF_BYTES_MAX) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-proof-too-long", BodyCorruption::Possible);
                Pay pay;
                auto hr = BundleHelper(tx, proofs, h, heights, {}, params, pay);
                if (hr.kind == HelperResult::FAIL) return fail(hr.line, hr.fault);
                // Review H-1: a refusal is a verdict on the block only when the helper had confirmed
                // that these are the proofs the bundle commits to; any other refusal may be a relay's
                // substitution of sidecar data (body-replaceable).
                if (hr.kind == HelperResult::REJECT && !hr.proofsBound)
                    return state.DoS(100, error("yugen: bundle %s: %s", tx.GetHash().ToString(), hr.line), REJECT_INVALID,
                                     "bad-yugen-bundle-proof-unbound", BodyCorruption::Possible);
                if (hr.kind == HelperResult::REJECT)
                    return state.DoS(100, error("yugen: bundle %s: %s", tx.GetHash().ToString(), hr.line), REJECT_INVALID, "bad-yugen-bundle-proof");
                // B6: script verification of every input of each applied deposit (§15.5), signing the
                // transfer hash the helper computed (B3), against the coins the inputs spent.
                const auto hashes = pay.hashes;
                for (size_t i = 0; i < ts.size(); i++) {
                    if (!applied[i] || ts[i].valueBalance >= 0) continue;
                    if (hashes.size() != ts.size()) return fail("no transfer hashes from the helper");
                    if (bc->spent[i].size() != ts[i].vin.size()) return state.Error("yugen-bundle-coins: spent coins");
                    std::vector<COutPoint> prevouts;
                    for (const auto& in : ts[i].vin) prevouts.push_back(Prevout(in));
                    const unsigned int flags = bc->flags | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_STRICTENC | SCRIPT_VERIFY_LOW_S |
                                               SCRIPT_VERIFY_SIGPUSHONLY | SCRIPT_VERIFY_MINIMALDATA | SCRIPT_VERIFY_CLEANSTACK;
                    for (uint32_t k = 0; k < prevouts.size(); k++) {
                        const CTxOut& coin = bc->spent[i][k];
                        DepositSignatureChecker checker(NetworkByte(params), hashes[i], prevouts, k, (uint64_t)coin.nValue);
                        ScriptError err;
                        const CScript sig(ts[i].vin[k].scriptSig.begin(), ts[i].vin[k].scriptSig.end());
                        if (!VerifyScript(sig, coin.scriptPubKey, flags, checker, CurrentEpochBranchId(h, params.GetConsensus()), &err))
                            return state.DoS(100, error("yugen: bundle %s: deposit %u input %u: %s", tx.GetHash().ToString(), i, k,
                                                        ScriptErrorString(err)), REJECT_INVALID, "bad-yugen-bundle-deposit-script");
                    }
                }
                if (std::find(applied.begin(), applied.end(), false) != applied.end()) {
                    hr = BundleHelper(tx, proofs, h, heights, applied, params, pay);
                    if (hr.kind != HelperResult::OK) return fail(hr.line, hr.fault);
                }
                if (!trial) PutProofs(tx.GetHash(), proofs);   // round 3: a trial's proofs came from the store
                pays.push_back(pay);
                uint64_t pb = proofs[0].size() + proofs[1].size();
                uint64_t tb = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
                sidecarBytes += pb;
                w5Weight += tb + pb;
                w5Bytes += tb;
            }
            for (size_t i = 0; i < ts.size(); i++) if (applied[i]) rec.transfers.emplace_back(tx.GetHash(), raw[i]);
            continue;
        }
        std::string why;
        auto t = Decode(tx.yugen.transfer, why);
        if (!t) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-transfer-" + why);
        int ha = ResolveAnchor(t->anchorSlot, h, act);
        if (ha < 0 || !s.blocks.count(ha)) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-anchor");
        for (const auto& nf : t->nf) {
            if (s.nullifiers.count(nf) || blockNfs.count(nf))
                return state.DoS(100, false, REJECT_INVALID, "bad-yugen-nullifier-spent");
            blockNfs.insert(nf);
        }
        if (!debit(t->TransparentDelta())) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-turnstile");
        // §13.3.6: a deposit that takes B above cap(h) makes the block invalid.
        if (t->valueBalance < 0 && s.balance > cap) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-value-cap");
        if (verify) {
            const CBlockIndex* anchorIndex = pprev->GetAncestor(ha);
            if (!anchorIndex) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-anchor");
            auto hr = VerifyProofs(tx, *t, h, ha, s.blocks.at(ha).rootAfter, anchorIndex->GetBlockHash(), params);
            if (hr.kind == HelperResult::FAIL) return fail(hr.line, hr.fault);
            if (hr.kind == HelperResult::REJECT)
                return state.DoS(100, error("yugen: %s: %s", tx.GetHash().ToString(), hr.line), REJECT_INVALID, "bad-yugen-proof",
                                 BodyCorruption::Possible);   // the proofs are outside the txid (N-D7)
        }
        for (const auto& nf : t->nf) { s.nullifiers.insert(nf); s.nfHeight[nf] = h; rec.nfsAdded.push_back(nf); }
        for (const auto& cm : t->cm) s.cms.push_back(cm);
        rec.transfers.emplace_back(tx.GetHash(), tx.yugen.transfer);
    }
    if (res) res->current.SetNull();
    if (verify) {
        if (sidecarUsed != block.vYugenProofs.size())
            return state.DoS(100, false, REJECT_INVALID, "bad-yugen-sidecar-entry", BodyCorruption::Possible);
        // §13.3.3/§13.3.12: the record run, scripts in first-paid order, P_s summed. The run is P_s
        // unscaled by design (SPEC-230, spec 0.6.0): the helper's bundle_pay caps each bundle's pays at
        // POT_b = floor(600 * F_b / 1000) of its applied fees, and the includer keeps the rest.
        std::vector<std::pair<std::vector<unsigned char>, uint64_t>> run;
        for (const auto& pay : pays)
            for (const auto& rp : pay.records) {
                const auto& script = rp.first;
                const uint64_t v = rp.second;
                if (v == 0) continue;
                auto it = std::find_if(run.begin(), run.end(), [&](const auto& x) { return x.first == script; });
                if (it != run.end()) it->second += v; else run.emplace_back(script, v);
            }
        if (run.size() > 5460) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-record-run-count");
        uint64_t runBytes = 0;
        for (const auto& r : run) runBytes += 9 + r.first.size();
        // §16.2 W3 and W5 (W2 is the stock MAX_BLOCK_SIZE).
        uint64_t blockBytes = ::GetSerializeSize(block, SER_DISK, CLIENT_VERSION);
        // Leaf proofs and the sidecar are outside the txids, so an over-weight body is replaceable (N-D8).
        if (blockBytes + sidecarBytes > BLOCK_WEIGHT_MAX)
            return state.DoS(100, false, REJECT_INVALID, "bad-yugen-block-weight", BodyCorruption::Possible);
        if (w5Weight + runBytes > BLOCK_WEIGHT_MAX - LEAF_RESERVE || w5Bytes + runBytes > BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE)
            return state.DoS(100, false, REJECT_INVALID, "bad-yugen-bundle-weight-w5");
        if (!block.vtx.empty() && block.vtx[0].IsCoinBase()) {
            const auto& vout = block.vtx[0].vout;
            if (vout.size() < run.size()) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-coinbase-records-missing");
            for (size_t i = 0; i < run.size(); i++) {
                const CTxOut& o = vout[vout.size() - run.size() + i];
                if (std::vector<unsigned char>(o.scriptPubKey.begin(), o.scriptPubKey.end()) != run[i].first ||
                    o.nValue != (CAmount)run[i].second)
                    return state.DoS(100, false, REJECT_INVALID, "bad-yugen-coinbase-record-output");
            }
        }
        if (res) for (const auto& r : run) res->run.emplace_back((CAmount)r.second, CScript(r.first.begin(), r.first.end()));
    }
    if (trial) {
        rec.rootAfter = Root{};   // a trial is undone at once; no anchor reads its own block's root (review M-4)
    } else if (h == act || s.cms.size() != before) {
        rec.rootAfter = ComputeRoot(s.cms);
    } else {
        rec.rootAfter = s.blocks.at(h - 1).rootAfter;
    }
    rec.cmsAdded = s.cms.size() - before;
    rec.balanceAfter = s.balance;
    return true;
}

// Round 3: the proof store keeps a bundle's proofs in a file of their own only while its block may
// still leave the chain; once the block at `h` is MAX_REORG_LENGTH deep, the files of its bundles
// whose proofs the block's sidecar file holds are removed (AttachSidecar and GetProofs' callers then
// read the sidecar file, or find nothing, as for any pruned data).
static void PruneProofStore(int h)
{
    auto it = g_state.blocks.find(h);
    if (it == g_state.blocks.end() || it->second.transfers.empty()) return;
    auto sidecar = ReadSidecarFile(it->second.hash);
    if (!sidecar) return;
    for (const auto& e : *sidecar) {
        boost::system::error_code ec;
        if (fs::remove(ProofPath(e.txid), ec)) LogPrint("yugen", "yugen: proofs of %s pruned (in block %d's sidecar)\n", e.txid.ToString(), h);
    }
}

// ApplyBlockInner, all or nothing: on a refusal or an exception `s` is as it was.
static bool ApplyBlock(PoolState& s, const CBlock& block, int h, const CBlockIndex* pprev,
                       const CChainParams& params, bool verify, CValidationState& state, const BundleCoinsMap& coins,
                       BlockResult* res = nullptr, bool trial = false)
{
    BlockRecord rec;
    const size_t before = s.cms.size();
    const CAmount balanceBefore = s.balance;
    bool ok = false;
    try {
        ok = ApplyBlockInner(s, rec, block, h, pprev, params, verify, trial, state, res, coins);
    } catch (...) {
        for (const auto& nf : rec.nfsAdded) { s.nullifiers.erase(nf); s.nfHeight.erase(nf); }
        s.cms.resize(before);
        s.balance = balanceBefore;
        throw;
    }
    if (!ok) {
        for (const auto& nf : rec.nfsAdded) { s.nullifiers.erase(nf); s.nfHeight.erase(nf); }
        s.cms.resize(before);
        s.balance = balanceBefore;
        return false;
    }
    IndexRecord(rec);
    s.blocks[h] = std::move(rec);
    s.tip = block.GetHash();
    s.tipHeight = h;
    return true;
}

// Reverses the last block of `s` from its undo record (§13.3.2: exactly what the record lists).
static bool UndoTip(PoolState& s)
{
    if (s.blocks.empty()) return false;
    auto it = std::prev(s.blocks.end());
    const BlockRecord& rec = it->second;
    if (rec.hash != s.tip || rec.cmsAdded > s.cms.size()) return false;
    for (const auto& nf : rec.nfsAdded) { s.nullifiers.erase(nf); s.nfHeight.erase(nf); }
    s.cms.resize(s.cms.size() - rec.cmsAdded);
    s.balance = rec.balanceBefore;
    s.blocks.erase(it);
    if (s.blocks.empty()) { s = PoolState(); return true; }
    s.tip = s.blocks.rbegin()->second.hash;
    s.tipHeight = s.blocks.rbegin()->first;
    return true;
}

// Review M-3: the state file. Format: magic "YGST", version, then the state, then SHA-256d of
// everything before it.
// Version 7: the layout of version 1 (6.23.0-beta4). The number moved because the rules did (the pool
// cap schedule, no per-withdrawal maximum, SPEC-219 to 221), and 2 to 6 were used by unpublished
// builds: a file of any other version is not read and the state is replayed from blocks.
// Version 8: the same layout. Version 7 was written by unpublished builds of this line from before rule
// B1b (SPEC-234) too, and a chain validated without that rule is not one this release vouches for; the
// number is what tells such a file apart (init.cpp refuses it), so it moved with the rule, as 2 to 6 did.
static const uint32_t STATE_MAGIC = 0x54534759, STATE_VERSION = 8;
static fs::path StatePath() { return GetDataDir() / "yugen" / "state.dat"; }
static bool g_loaded = false;

template <typename Stream>
static void SerState(Stream& ss, const PoolState& s)
{
    ss << STATE_MAGIC << STATE_VERSION << s.tip << s.tipHeight << s.balance << s.cms << s.nullifiers << s.nfHeight;
    ss << (uint64_t)s.blocks.size();
    for (const auto& [h, r] : s.blocks)
        ss << h << r.treeSizeBefore << r.rootAfter << r.transfers << r.hash << r.nfsAdded << r.cmsAdded
           << r.balanceBefore << r.balanceAfter;
}

bool Flush()
{
    // Before the state is first loaded or built in this process, the file stands as it is.
    if (!g_loaded && g_state.tipHeight < 0) return true;
    try {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        SerState(ss, g_state);
        uint256 sum = Hash(ss.begin(), ss.end());
        ss << sum;
        fs::create_directories(StatePath().parent_path());
        fs::path tmp = StatePath().string() + ".new";
        FILE* f = fsbridge::fopen(tmp, "wb");
        if (!f) return false;
        bool ok = fwrite(ss.data(), 1, ss.size(), f) == ss.size();
        if (ok) FileCommit(f);
        fclose(f);
        return ok && RenameOver(tmp, StatePath());
    } catch (const std::exception& e) {
        LogPrintf("yugen: state save failed: %s\n", e.what());
        return false;
    }
}

uint32_t StateFileVersion() { return STATE_VERSION; }

std::optional<StaleState> StaleStateFile()
{
    std::ifstream in(StatePath().string(), std::ios::binary);
    if (!in) return std::nullopt;
    // The header first: a file of this release's number (the usual case) is not read whole here.
    std::vector<char> buf(8);
    if (!in.read(buf.data(), 8)) return std::nullopt;
    const uint32_t magic = ReadLE32((const unsigned char*)buf.data()), version = ReadLE32((const unsigned char*)buf.data() + 4);
    if (magic != STATE_MAGIC || version == STATE_VERSION) return std::nullopt;
    buf.insert(buf.end(), std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    // Another number under a checksum that holds is another release's file; under one that fails, the
    // field itself may be what is damaged.
    bool sound = buf.size() >= 40;
    if (sound) {
        const uint256 want = Hash(buf.begin(), buf.end() - 32);
        sound = memcmp(want.begin(), buf.data() + buf.size() - 32, 32) == 0;
    }
    return StaleState{version, !sound};
}

bool SetStaleStateFileAside()
{
    const fs::path to = StatePath().string() + ".stale";
    boost::system::error_code ec;
    fs::remove(to, ec);
    fs::rename(StatePath(), to, ec);
    if (ec) LogPrintf("yugen: %s could not be renamed to %s: %s\n", StatePath().string(), to.string(), ec.message());
    else LogPrintf("yugen: %s set aside as %s (the chain is validated again)\n", StatePath().string(), to.string());
    return !ec;
}

static bool Load(PoolState& out)
{
    std::ifstream in(StatePath().string(), std::ios::binary);
    if (!in) {
        LogPrint("yugen", "yugen: no state file %s\n", StatePath().string());
        return false;
    }
    std::vector<char> buf((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (buf.size() < 40) return false;
    try {
        uint256 want = Hash(buf.begin(), buf.end() - 32);
        if (memcmp(want.begin(), buf.data() + buf.size() - 32, 32) != 0) {
            LogPrintf("yugen: %s: checksum mismatch, ignored\n", StatePath().string());
            return false;
        }
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss.write(buf.data(), buf.size() - 32);
        uint32_t magic, version;
        ss >> magic >> version;
        if (magic != STATE_MAGIC || version != STATE_VERSION) {
            LogPrintf("yugen: %s: unknown format, ignored\n", StatePath().string());
            return false;
        }
        PoolState s;
        ss >> s.tip >> s.tipHeight >> s.balance >> s.cms >> s.nullifiers >> s.nfHeight;
        uint64_t n;
        ss >> n;
        for (uint64_t i = 0; i < n; i++) {
            int h;
            BlockRecord r;
            ss >> h >> r.treeSizeBefore >> r.rootAfter >> r.transfers >> r.hash >> r.nfsAdded >> r.cmsAdded
               >> r.balanceBefore >> r.balanceAfter;
            IndexRecord(r);
            s.blocks.emplace(h, std::move(r));
        }
        out = std::move(s);
        return true;
    } catch (const std::exception& e) {
        LogPrintf("yugen: %s: unreadable (%s), ignored\n", StatePath().string(), e.what());
        return false;
    }
}

static bool OnChain(const PoolState& s, const CBlockIndex* pindex)
{
    if (s.tipHeight < 0 || s.tipHeight > pindex->nHeight) return false;
    const CBlockIndex* a = pindex->GetAncestor(s.tipHeight);
    return a && a->GetBlockHash() == s.tip;
}

// Brings g_state to `pindex` (the state after it): loads the saved state once, undoes blocks
// that left the chain from their records, and replays only blocks the state lacks. Never throws;
// on failure the state is cleared (the next call replays from activation) and `err` says why.
static int g_testEnsureFaults = 0;
void SetTestEnsureFaults(int n) { g_testEnsureFaults = n; }


static bool Ensure(const CBlockIndex* pindex, const CChainParams& params, std::string& err)
{
    if (g_testEnsureFaults > 0) {   // TEST ONLY (gtest): a state fault, as a failed replay leaves it
        g_testEnsureFaults--;
        g_state = PoolState();
        err = "test fault";
        return false;
    }
    const int act = ActivationHeight(params);
    if (pindex == nullptr || act == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT || pindex->nHeight < act) {
        g_state = PoolState();
        return true;
    }
    if (g_state.tip == pindex->GetBlockHash()) return true;
    if (!g_loaded) {
        g_loaded = true;
        PoolState f;
        if (Load(f)) {
            g_state = std::move(f);
            LogPrintf("yugen: state loaded at height %d\n", g_state.tipHeight);
        }
    }
    while (g_state.tipHeight >= 0 && !OnChain(g_state, pindex))
        if (!UndoTip(g_state)) g_state = PoolState();
    const int from = g_state.tipHeight < 0 ? act : g_state.tipHeight + 1;
    if (from <= pindex->nHeight)
        LogPrint("yugen", "yugen: replaying blocks %d to %d\n", from, pindex->nHeight);
    try {
        for (int h = from; h <= pindex->nHeight; h++) {
            const CBlockIndex* bi = pindex->GetAncestor(h);
            CBlock block;
            if (!ReadBlockFromDisk(block, bi, params.GetConsensus())) {
                err = "cannot read block " + std::to_string(h);
                g_state = PoolState();
                return false;
            }
            // Each bundle's applied mask, from the block's undo data (B9; ConnectBundleCoins wrote it).
            BundleCoinsMap coins;
            CBlockUndo undo;
            if (std::any_of(block.vtx.begin(), block.vtx.end(), [](const CTransaction& tx) { return tx.IsYugenBundle(); }) &&
                ReadBlockUndo(undo, bi) && undo.vtxundo.size() + 1 == block.vtx.size())
                for (size_t i = 1; i < block.vtx.size(); i++)
                    if (block.vtx[i].IsYugenBundle() && !UndoMask(undo.vtxundo[i - 1]).empty())
                        coins[block.vtx[i].GetHash()].applied = UndoMask(undo.vtxundo[i - 1]);
            CValidationState st;
            if (!ApplyBlock(g_state, block, h, bi->pprev, params, false, st, coins)) {
                err = "replay failed at " + std::to_string(h) + ": " + st.GetRejectReason();
                g_state = PoolState();
                return false;
            }
        }
    } catch (const std::exception& e) {
        err = e.what();
        g_state = PoolState();
        return false;
    }
    return true;
}

const PoolState& Current(const CChainParams& params)
{
    std::string err;
    if (!Ensure(ChainTip(), params, err)) LogPrintf("yugen: state unavailable: %s\n", err);
    return g_state;
}

void TipChanged()
{
    AssertLockHeld(cs_main);
    g_refused.clear();
    g_templateRefused.clear();
}

void DisconnectBlock(const CBlockIndex* pindex)
{
    g_refused.clear();
    g_templateRefused.clear();
    if (g_state.tip == pindex->GetBlockHash() && !UndoTip(g_state)) g_state = PoolState();
    g_tipOverride = pindex->pprev;
}

void EndDisconnect() { g_tipOverride = nullptr; }

std::optional<CAmount> PoolBalanceAfter(const CBlockIndex* pindex, const CChainParams& params, bool fJustCheck)
{
    const int act = ActivationHeight(params);
    if (pindex == nullptr || act == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT || pindex->nHeight < act) return CAmount(0);
    if (!fJustCheck && TestFault(g_testBalanceFaults)) return std::nullopt;
    if (g_state.tip == pindex->GetBlockHash()) return g_state.balance;
    auto it = g_state.blocks.find(pindex->nHeight);
    if (it != g_state.blocks.end() && it->second.hash == pindex->GetBlockHash())
        return it->second.balanceAfter;
    std::string err;
    if (!Ensure(pindex, params, err)) return std::nullopt;
    return g_state.balance;
}

bool DepositsFit(const CTransaction& tx, CAmount balance, CAmount cap)
{
    // As consensus tests it (the leaf rule, S3): a deposit is a transfer with value_balance < 0.
    CAmount d = 0;
    for (const auto& t : tx.GetYugenTransfers()) {
        if (t.valueBalance < 0 && balance - d - t.TransparentDelta() > cap) return false;
        if (!AddDebit(d, t.TransparentDelta())) return false;
    }
    return true;
}

CAmount PoolDebit(const CTransaction& tx)
{
    // Saturates one past the money range (a bundle's transfers may sum beyond 64 bits): every caller
    // tests B - d against [0, MAX_MONEY], which such a sum fails either way.
    CAmount d = 0;
    for (const auto& t : tx.GetYugenTransfers())
        if (!AddDebit(d, t.TransparentDelta())) return d > 0 ? MAX_MONEY + 1 : -MAX_MONEY - 1;
    return d;
}

// Applies `block` to g_state and undoes it again (a check without a copy of the state).
// `nfs` gets the number of nullifiers the block added.
static bool Trial(const CBlock& block, int h, const CBlockIndex* pprev, const CChainParams& params,
                  CValidationState& state, BlockResult* res, const BundleCoinsMap& coins, size_t* nfs = nullptr)
{
    try {
        if (!ApplyBlock(g_state, block, h, pprev, params, true, state, coins, res, true)) return false;
    } catch (const std::exception& e) {
        return state.Error(std::string("yugen-state: ") + e.what());
    }
    if (nfs) *nfs = g_state.blocks.rbegin()->second.nfsAdded.size();
    if (!UndoTip(g_state)) g_state = PoolState();
    return true;
}

// The body key: the block hash, the sidecar and each leaf transfer's txid and inline proofs (all but the
// first lie outside the block hash).
static uint256 BodyKey(const CBlock& block)
{
    CHashWriter hw(SER_GETHASH, 0);
    hw << block.GetHash() << block.vYugenProofs;
    for (const CTransaction& tx : block.vtx)
        if (tx.IsYugen() && !tx.IsYugenBundle()) hw << tx.GetHash() << tx.yugen.proofA << tx.yugen.proofB;
    return hw.GetHash();
}

bool NodeFault(const CBlock& block, int height, CValidationState& state, const std::string& why, bool fJustCheck)
{
    const uint256 hash = block.GetHash();
    // Reviews H-1, H-2: a fault of this node (helper failure, panic, timeout, out of memory, a
    // state fault) is never a verdict. The block is not marked invalid and its body is reset
    // (BodyCorruption::Possible), so the block is fetched again, from any peer, and checked again;
    // a stalled connect would otherwise never retry.
    // A trial (a template's validity test) counts nothing: no peer sent this body.
    if (fJustCheck) return state.DoS(0, false, REJECT_INVALID, "yugen-verifier-failed", BodyCorruption::Possible);
    // Second fix pass: the count is per body. What can make the verifier fail lies outside the block hash
    // (the sidecar, a leaf's inline proofs), so a count per hash let a peer use up a valid block's tries
    // with bodies of its own. One body failing HELPER_RETRIES_MAX times pauses requests for the block for
    // HELPER_GIVEUP_SECONDS (the fault is then this node's, or every peer has that body); the count then
    // starts again. Another body is counted on its own and never pauses the block.
    const uint256 body = BodyKey(block);
    const int n = g_helperBodyFailures.get(body) ? *g_helperBodyFailures.get(body) + 1 : 1;
    g_helperBodyFailures.put(body, n);
    // A verifier failure may follow from the bytes a peer chose: the same body again scores its sender,
    // once (a broken local helper bans no one). A state fault is this node's alone: no score.
    const bool verifier = why.rfind(VERIFIER_FAILED, 0) == 0;
    // Third fix pass: once per body, remembered apart from the count and the pause, so a broken local
    // helper does not score the honest senders of a body again after each pause.
    const bool score = verifier && n >= 2 && !g_helperBodyScored.get(body);
    if (score) g_helperBodyScored.put(body, true);
    const int dos = score ? HELPER_SAME_BODY_DOS : 0;
    const char* what = verifier ? "verifier failure" : "pool state fault";
    if (n >= HELPER_RETRIES_MAX) {
        const int64_t until = GetTime() + HELPER_GIVEUP_SECONDS;
        g_helperGaveUp.put(body, until);
        g_helperBodyFailures.erase(body);
        LogPrintf("yugen: block %s at %d not connected after %d node faults on the same body (last: %s: %s); not "
                  "accepted for %d seconds: %s\n", hash.ToString(), height, n, what, why, (int)HELPER_GIVEUP_SECONDS,
                  verifier ? "check -yugenverifier" : "check the disk and the debug log, or restart with -reindex");
        SetYugenFaultWarning(strprintf("Yugen: block %s at height %d could not be checked by this node (%s, %d times); this body "
                                       "is refused unchecked for %d seconds. See debug.log.", hash.ToString(), height, what, n,
                                       (int)HELPER_GIVEUP_SECONDS), until);
        g_faultWarningBlock = hash;
        return state.DoS(dos, false, REJECT_INVALID, "yugen-verifier-gave-up", BodyCorruption::Possible);
    }
    LogPrintf("yugen: block %s at %d not connected, will retry (%s, %d of %d on this body): %s\n", hash.ToString(),
              height, what, n, HELPER_RETRIES_MAX, why);
    return state.DoS(dos, false, REJECT_INVALID, "yugen-verifier-failed", BodyCorruption::Possible);
}

bool CheckBlockCoinsDecided(const BlockCoins& bc, const CBlock& block, int height, CValidationState& state, bool fJustCheck)
{
    if (bc.undecided) return NodeFault(block, height, state, "yugen-state-unavailable: a bundle's coins could not be decided", fJustCheck);
    return true;
}

void AbandonBlock(const uint256& hash)
{
    if (g_state.tip.IsNull() || g_state.tip != hash) return;
    LogPrintf("yugen: block %s refused after its transfers were applied: undone\n", hash.ToString());
    if (!UndoTip(g_state)) g_state = PoolState();
}

bool ConnectBlock(const CBlock& block, const CBlockIndex* pindex, const CChainParams& params,
                  bool fJustCheck, CValidationState& state, BlockResult& res, const BundleCoinsMap& coins)
{
    g_tipOverride = nullptr;
    if (!params.GetConsensus().NetworkUpgradeActive(pindex->nHeight, Consensus::UPGRADE_YUGEN)) return true;
    std::string err;
    // Third fix pass: a paused body is refused without running the verifier or counting anything; the block
    // hash stays requestable, so another peer's body of it is checked.
    if (!fJustCheck && HelperGaveUp(block))
        return state.DoS(0, false, REJECT_INVALID, "yugen-verifier-gave-up", BodyCorruption::Possible);
    // Inherits the body-commitment flags main.cpp set (CheckBlock, CheckBlockBodyAuthCommitment), so
    // that a Default refusal (a spent nullifier, the turnstile, an anchor, a bound bundle proof) is a
    // verdict on a pinned body and the block is marked failed, not refetched forever.
    CValidationState inner = state;
    bool ok;
    // Review M-3: a state fault is this node's, never a verdict on the block.
    if (!Ensure(pindex->pprev, params, err)) {
        ok = inner.Error("yugen-state-unavailable: " + err);
    } else if (fJustCheck) {
        ok = Trial(block, pindex->nHeight, pindex->pprev, params, inner, &res, coins);
    } else {
        // Applied in place; ApplyBlock leaves the state as it was on a refusal or an exception.
        try {
            ok = ApplyBlock(g_state, block, pindex->nHeight, pindex->pprev, params, true, inner, coins, &res);
        } catch (const std::exception& e) {
            ok = inner.Error(std::string("yugen-state: ") + e.what());
        }
    }
    if (!ok && inner.IsError()) return NodeFault(block, pindex->nHeight, state, inner.GetRejectReason(), fJustCheck);
    if (ok && !fJustCheck) {
        if (g_faultWarningBlock == block.GetHash()) { SetYugenFaultWarning("", 0); g_faultWarningBlock.SetNull(); }
        PruneProofStore(pindex->nHeight - (int)MAX_REORG_LENGTH);
    }
    if (!ok) state = inner;
    return ok;
}

bool HelperGaveUp(const CBlock& block)
{
    const int64_t* until = g_helperGaveUp.get(BodyKey(block));
    return until && GetTime() < *until;
}

// Lead decision (a): a bundle supersedes a pool leaf transfer it carries. True when `leaf` is a
// leaf (not a bundle) and each of its transfers appears, field for field, among the bundle's.
// Mempool policy only; AcceptToMemoryPool evicts the leaf (removeConflicts) before adding the bundle.
static bool SameTransfer(const Transfer& a, const Transfer& b)
{
    return a.feeClass == b.feeClass && a.anchorSlot == b.anchorSlot && a.flags == b.flags && a.nf == b.nf &&
           a.cm == b.cm && a.valueBalance == b.valueBalance;
}
static bool BundleCoversLeaf(const std::vector<Transfer>& bundle, const CTransaction& leaf)
{
    if (!leaf.IsYugen() || leaf.IsYugenBundle()) return false;
    auto lt = leaf.GetYugenTransfers();
    if (lt.empty()) return false;
    for (const auto& t : lt)
        if (std::none_of(bundle.begin(), bundle.end(), [&](const Transfer& b) { return SameTransfer(t, b); })) return false;
    return true;
}

// Review M-1: decode, anchors and nullifiers (chain and the pool's map), no helper.
bool PreCheckMempoolTx(const CTransaction& tx, const CTxMemPool& pool, const CChainParams& params,
                       CValidationState& state)
{
    // §15.5: a coin a pooled bundle's deposit spends is not spent by another pooled transaction.
    for (const CTxIn& in : tx.vin)
        if (pool.yugenDepositTx(in.prevout)) return state.Invalid(false, REJECT_DUPLICATE, "bad-yugen-bundle-deposit-in-mempool");
    if (!tx.IsYugen()) return true;
    const CBlockIndex* tip = ChainTip();
    std::string err;
    if (!Ensure(tip, params, err)) return state.DoS(0, false, REJECT_INVALID, "yugen-state-unavailable");
    const int h = tip->nHeight + 1, act = ActivationHeight(params);
    auto ts = tx.GetYugenTransfers();
    if (ts.empty()) return state.DoS(100, false, REJECT_INVALID, "bad-yugen-transfer");
    std::vector<uint8_t> slots;
    if (tx.IsYugenBundle()) for (const auto& e : BundleAnchors(tx)) slots.push_back(e.slot);
    else slots.push_back(ts[0].anchorSlot);
    for (uint8_t slot : slots) {
        int ha = ResolveAnchor(slot, h, act);
        if (ha < 0 || !g_state.blocks.count(ha)) return state.DoS(0, false, REJECT_INVALID, "bad-yugen-anchor");
    }
    for (const auto& t : ts)
        for (const auto& nf : t.nf) {
            if (g_state.nullifiers.count(nf)) return state.DoS(0, false, REJECT_INVALID, "bad-yugen-nullifier-spent");
            const CTransaction* c = pool.yugenNullifierTx(nf);
            if (c && !(tx.IsYugenBundle() && BundleCoversLeaf(ts, *c)))
                return state.Invalid(false, REJECT_DUPLICATE, "bad-yugen-nullifier-in-mempool");
        }
    // A bundle's deposit coins: not spent in the pool, except by a leaf the bundle supersedes.
    for (const auto& t : ts)
        for (const auto& in : t.vin) {
            const COutPoint p = Prevout(in);
            const CTransaction* c = pool.spenderOf(p);
            const CTransaction* d = pool.yugenDepositTx(p);
            if ((c && !BundleCoversLeaf(ts, *c)) || (d && *d != tx))
                return state.Invalid(false, REJECT_DUPLICATE, "bad-yugen-bundle-deposit-in-mempool");
        }
    // N-D19: a copy that came without its proofs (from a node that does not relay them) must not keep
    // out the copy that brings them, so its wtxid stays out of recentRejects.
    if (tx.IsYugenBundle() && !GetProofs(tx.GetHash()))
        return state.DoS(0, false, REJECT_INVALID, "bad-yugen-bundle-proofs-missing", BodyCorruption::Possible);
    return true;
}

static uint256 RefusalKey(const CTransaction& tx, const std::vector<std::vector<unsigned char>>* proofs)
{
    CHashWriter hw(SER_GETHASH, 0);
    const CBlockIndex* tip = ChainTip();
    hw << (tip ? tip->GetBlockHash() : uint256()) << tx.GetHash() << tx.GetWTxId().ToBytes() << tx.yugen.proofA << tx.yugen.proofB;
    if (proofs) hw << *proofs;
    return hw.GetHash();
}

static std::optional<uint256> CandidateKey(const CTransaction& tx)
{
    if (!tx.IsYugen()) return std::nullopt;
    std::optional<std::vector<std::vector<unsigned char>>> p;
    if (tx.IsYugenBundle()) p = GetProofs(tx.GetHash());
    return RefusalKey(tx, p ? &*p : nullptr);
}

bool KnownRefused(const CTransaction& tx)
{
    auto k = CandidateKey(tx);
    return k && g_refused.get(*k);
}

bool VerifyBudget::Take(int64_t nowMicros, int64_t perMinute, int64_t peer)
{
    if (perMinute <= 0) return true;
    static const int64_t MINUTE = 60 * 1000000;
    const double cap = (double)perMinute;
    if (last == 0) tokens = cap;
    else tokens = std::min(cap, tokens + cap * (double)(nowMicros - last) / 60e6);
    last = nowMicros;
    for (auto it = peers.begin(); it != peers.end();)
        it = nowMicros - it->second.lastAsk > MINUTE ? peers.erase(it) : std::next(it);
    Peer& me = peers[peer];
    me.lastAsk = nowMicros;
    if (nowMicros - me.windowStart > MINUTE) { me.windowStart = nowMicros; me.used = 0; }
    // A peer over its share takes a token only while one is left for each other peer that waited.
    int waiting = 0;
    for (const auto& [id, p] : peers)
        if (id != peer && p.lastWait != 0 && nowMicros - p.lastWait <= MINUTE) waiting++;
    const double share = std::max(1.0, cap / (double)peers.size());
    if (tokens < 1.0 || (me.used >= share && tokens < 1.0 + waiting)) {
        me.lastWait = nowMicros;
        return false;
    }
    tokens -= 1.0;
    me.used++;
    return true;
}

static VerifyBudget g_peerBudget;
static int64_t g_scopePeer = -1;
static bool g_scopeJudged = false;

PeerVerifyScope::PeerVerifyScope(int64_t peer) { g_scopePeer = peer; g_scopeJudged = false; }
PeerVerifyScope::~PeerVerifyScope() { g_scopePeer = -1; g_scopeJudged = false; }
bool PeerVerifyScope::Judged() const { return g_scopeJudged; }

int64_t RefusalBackoff(int& refusals, int64_t& lastRefusal, int64_t nowMicros)
{
    static const int64_t BASE = 10 * 1000000, MAX = 600 * 1000000;
    if (lastRefusal != 0 && nowMicros - lastRefusal > 2 * MAX) refusals = 0;
    refusals = std::min(refusals + 1, 30);
    lastRefusal = nowMicros;
    int64_t b = BASE;
    for (int i = 1; i < refusals && b < MAX; i++) b *= 2;
    return nowMicros + std::min(b, MAX);
}

bool CheckLeafPoolCap(const CTransaction& tx, size_t size, const CTxMemPool& pool, CValidationState& state)
{
    if (!tx.IsYugen() || tx.IsYugenBundle()) return true;
    const int64_t cap = GetArg("-yugenleafpoolbytes", DEFAULT_LEAF_POOL_BYTES);
    if (cap <= 0) return true;
    const uint64_t held = pool.YugenLeafBytes();
    if (held + size <= (uint64_t)cap) return true;
    LogPrint("mempool", "Yugen leaf %s refused: %u leaf bytes in the pool, %u more over -yugenleafpoolbytes=%d\n",
             tx.GetHash().ToString(), held, size, cap);
    return state.DoS(0, false, REJECT_INVALID, LEAF_POOL_FULL);
}

// The full rules for the next block (helper included), run just before the pool accepts the tx.
// Every refusal here is DoS 0 (review M-3): each depends on the state at the tip (anchors, the
// nullifier set, the turnstile, and the proofs, which verify against the anchor's root and block
// hash), which a peer on another tip need not share; the structure was judged (DoS 100) before. A
// helper failure is DoS 0 too (review H-1); one that is a verdict on the bytes is remembered at
// this tip as a refusal is (item 4).
bool CheckMempoolTx(const CTransaction& tx, const CTxMemPool& pool, const CChainParams& params,
                    CValidationState& state)
{
    if (!tx.IsYugen()) return true;
    const CBlockIndex* tip = ChainTip();
    std::string err;
    if (!Ensure(tip, params, err)) return state.DoS(0, false, REJECT_INVALID, "yugen-state-unavailable");
    CBlock one;
    one.vtx.push_back(tx);
    if (tx.IsYugenBundle()) {
        auto p = GetProofs(tx.GetHash());
        // Review 2: the proofs are outside the txid and wtxid, so a refusal for them is corruption-possible
        // and keeps no honest copy out of recentRejects (main.cpp, N-D7).
        if (!p) return state.DoS(0, false, REJECT_INVALID, "bad-yugen-bundle-proofs-missing", BodyCorruption::Possible);
        one.vYugenProofs.push_back({tx.GetHash(), *p});
        // N-D20: a bundle no template would select is refused here, loudly, for submitbundle too.
        uint64_t pb = 0;
        for (const auto& x : *p) pb += x.size();
        if (!FitsTemplateBudget(tx, pb)) return state.DoS(0, false, REJECT_INVALID, "yugen-bundle-over-template-budget",
                                                    BodyCorruption::Possible);
        // The PQREADY coinbase rule (policy, as N-D20): a bundle whose payee table has no valid block at the next
        // height. After a tip change StaleInPool asks the same of the bundles already in the mempool.
        if (tip) {
            const std::string payee = PayeePolicyRefusal(tx, tip->nHeight + 1, params.GetConsensus());
            if (!payee.empty()) return state.DoS(0, false, REJECT_INVALID, payee);
        }
    }
    const uint256 key = RefusalKey(tx, tx.IsYugenBundle() ? &one.vYugenProofs[0].proofs : nullptr);
    // Only a peer's candidate is answered from the cache: the node's own transaction (sendrawtransaction,
    // the wallet's rebroadcast) is always checked, so a failure a peer's copy caused never refuses it.
    if (g_scopePeer >= 0)
        if (const std::string* why = g_refused.get(key)) return state.DoS(0, false, REJECT_INVALID, *why, BodyCorruption::Possible);
    // Round 3: a candidate from a peer spends a token of the shared budget here, after the cheap checks
    // (CheckTransaction, the structure, PreCheckMempoolTx, inputs and scripts) and the refusal cache.
    if (g_scopePeer >= 0 && !g_peerBudget.Take(GetTimeMicros(), GetArg("-yugenpeerverifyrate", DEFAULT_PEER_VERIFY_RATE), g_scopePeer))
        return state.DoS(0, false, REJECT_INVALID, VERIFY_DEFERRED, BodyCorruption::Possible);
    if (g_scopePeer >= 0) g_scopeJudged = true;
    size_t nfs = 0;
    MempoolTimeout shortTimeout;   // review M-2
    CValidationState inner;
    BundleCoinsMap coins;
    // Every refusal from here on may follow from the proofs (a leaf's are outside its txid and wtxid, a
    // bundle's come from the proof store), so it is BodyCorruption::Possible: main.cpp keeps its wtxid
    // out of recentRejects, and a copy with other proofs, from any peer, is judged on its own.
    // The back-off (PeerVerifyScope::Judged): a helper failure or timeout counts as a refusal does, since
    // the peer's proof bytes can make the helper panic, exit badly or run out of time. Only a fault that
    // kept the helper from running on the bytes judged nothing: HELPER_NOT_RUN (a pipe, fork or exec
    // failure, a temp-file write failure), the YED module unable to say which coins it tracks
    // (CoinsAtTip), or the pool state itself (Trial's other IsError()).
    // The refusal cache (until the tip changes) takes a refusal, and a helper failure that is a verdict
    // on the bytes: the helper ran and failed (a panic, a bad exit) or answered malformed. It does not
    // take a timeout or HELPER_NOT_RUN (node-local, retried), nor a helper failure outside a peer scope
    // (sendrawtransaction, the wallet's rebroadcast), so a transient fault never blocks this node's own
    // transaction. The same bytes replayed by other peers then do not run the helper again, and a copy
    // with other proofs has another key. Known trade-off: an attacker who exploits a difference of
    // helper version or hardware (a copy that fails here only) can have honest relayers of those bytes
    // deferred, never banned (DoS 0): each refused copy, first or replayed, is one refusal in the
    // relayer's back-off (RefusalBackoff: 10 s doubling to 10 min, reset after 20 quiet minutes), so
    // for as long as it is fed such bytes, past the next block.
    if (!CoinsAtTip({tx}, tip, params, coins, inner)) {
        if (inner.IsError()) g_scopeJudged = false;
        return state.DoS(0, false, REJECT_INVALID, inner.GetRejectReason(), BodyCorruption::Possible);
    }
    g_lastFault = HelperResult::NONE;
    if (!Trial(one, tip->nHeight + 1, tip, params, inner, nullptr, coins, &nfs)) {
        const std::string& why = inner.GetRejectReason();
        const bool helperFailed = why.rfind(VERIFIER_FAILED, 0) == 0;   // fail() in ApplyBlockInner
        const bool notRun = helperFailed && g_lastFault == HelperResult::NOT_RUN;
        const bool timedOut = helperFailed && g_lastFault == HelperResult::TIMEOUT;
        if (!inner.IsError() || (helperFailed && !notRun && !timedOut && g_scopePeer >= 0))
            g_refused.put(key, why.substr(0, REFUSED_REASON_MAX));
        if (inner.IsError() && (!helperFailed || notRun)) g_scopeJudged = false;
        return state.DoS(0, false, REJECT_INVALID, why, BodyCorruption::Possible);
    }
    if (tx.IsYugenBundle() && nfs != 2 * tx.GetYugenTransfers().size()) {   // every transfer must apply in the pool
        g_refused.put(key, "bad-yugen-bundle-skips");                        // depends on the tip and the bytes only
        return state.DoS(0, false, REJECT_INVALID, "bad-yugen-bundle-skips", BodyCorruption::Possible);
    }
    return true;
}

bool StaleInPool(const CTransaction& tx, int nextHeight, int disconnectedHeight, const CChainParams& params,
                 const CBlockIndex* tip)
{
    if (!tx.IsYugen()) return false;
    // The PQREADY coinbase rule (policy): a bundle accepted while its payee table had a valid block, which the
    // next block can no longer pay (the tip crossed step 2; a reorg left a payee's scheme inactive). It would
    // hold its nullifiers until it expires and refuse a corrected bundle over the same transfers
    // (bad-yugen-nullifier-in-mempool); removed here, with its descendants, it frees them.
    {
        const std::string payee = PayeePolicyRefusal(tx, nextHeight, params.GetConsensus());
        if (!payee.empty()) {
            LogPrintf("yugen: bundle %s has no valid block at height %d (%s): stale in the mempool\n", tx.GetHash().ToString(), nextHeight, payee);
            return true;
        }
    }
    const int act = ActivationHeight(params);
    // `tip`: the block just connected, while chainActive is still at its parent (ConnectTip's sweep): the
    // state after it, which is where the pool state stands; judging against the parent would undo the block
    // from the state, miss what it spent and filled, and replay it afterwards.
    // The state unavailable (a failed Ensure leaves it cleared): nothing is judged stale against an empty
    // state, which would evict every withdrawal; the next sweep, or the next block's rules, judge it.
    std::string err;
    if (!Ensure(tip ? tip : ChainTip(), params, err)) {
        LogPrintf("yugen: state unavailable, %s not judged: %s\n", tx.GetHash().ToString(), err);
        return false;
    }
    const PoolState& st = g_state;
    auto ts = tx.GetYugenTransfers();
    if (ts.empty()) return true;
    std::vector<uint8_t> slots;
    if (tx.IsYugenBundle()) for (const auto& e : BundleAnchors(tx)) slots.push_back(e.slot);
    else slots.push_back(ts[0].anchorSlot);
    for (uint8_t slot : slots) {
        int ha = ResolveAnchor(slot, nextHeight, act);
        if (ha < 0) return true;
        if (disconnectedHeight >= 0 && ha >= disconnectedHeight) return true;   // the anchor block left the chain
    }
    for (const auto& t : ts) for (const auto& nf : t.nf) if (st.nullifiers.count(nf)) return true;
    // §15.6 S2: a deposit whose coin the next block cannot spend would be skipped (the pool takes only
    // bundles whose every transfer applies); N-D13: a coinbase coin is always skipped.
    for (const auto& t : ts)
        for (const auto& in : t.vin) {
            const COutPoint p = Prevout(in);
            const CCoins* c = pcoinsTip->AccessCoins(p.hash);
            if (!c || !c->IsAvailable(p.n) || c->IsCoinBase()) return true;
        }
    // §13.3.2: after a reorganisation the pool may no longer hold what the transaction takes.
    // §13.3.6: a deposit that would pass cap(nextHeight): a leaf's is invalid, a bundle's would be skipped
    // (S3; review M-2: the pool holds only bundles whose every transfer applies, as it accepted them).
    if (!DepositsFit(tx, st.balance, PoolCap(params.GetConsensus().vYugenPoolCap, nextHeight))) return true;
    CAmount nb = st.balance - PoolDebit(tx);
    return nb < 0 || nb > MAX_MONEY;
}

CoinbaseTail TemplateCoinbaseTail(const std::vector<CTransaction>& vtx, int h, const CChainParams& params)
{
    CoinbaseTail tail;
    if (!params.GetConsensus().NetworkUpgradeActive(h, Consensus::UPGRADE_YUGEN)) return tail;
    CBlock b;
    CMutableTransaction cb;
    b.vtx.push_back(CTransaction(cb));   // no coinbase check (not a coinbase)
    for (const auto& tx : vtx) if (tx.IsYugen()) b.vtx.push_back(tx);
    if (b.vtx.size() == 1) return tail;   // no Yugen transaction: nothing to try
    // A failed trial is reported; the caller leaves the transactions out (a coinbase over them would be
    // refused whatever its tail). A refusal names its transaction only when it is a verdict.
    auto failed = [&](const CValidationState& st, const uint256& named) {
        tail = CoinbaseTail();
        tail.ok = false;
        tail.reason = st.GetRejectReason().empty() ? std::string("yugen-state: unknown") : st.GetRejectReason();
        if (!st.IsError() && st.IsInvalid()) tail.refused = named;
        else tail.suspect = named;
        LogPrintf("yugen: template trial failed: %s%s\n", tail.reason,
                  tail.refused.IsNull() ? "" : " (" + tail.refused.ToString() + ")");
        return tail;
    };
    const CBlockIndex* tip = ChainTip();
    std::string err;
    CValidationState st;
    if (!Ensure(tip, params, err)) { st.Error("yugen-state: " + err); return failed(st, uint256()); }
    AttachSidecar(b);
    BlockResult res;
    BundleCoinsMap coins;
    uint256 named;
    if (!CoinsAtTip(std::vector<CTransaction>(b.vtx.begin() + 1, b.vtx.end()), tip, params, coins, st, &named))
        return failed(st, named);
    if (!Trial(b, h, tip, params, st, &res, coins)) return failed(st, res.current);
    tail.run = res.run;
    // The skipped transfers' fees are in their transactions' fees but not the block's (ConnectBlock takes
    // skippedFees off the coinbase limit), so the template withholds them.
    tail.withheldFees = res.skippedFees;
    // Per bundle (getblocktemplate's fee of a bundle is its applied transfers' fees): the block pass took
    // the coins pass's mask (it fails where they differ).
    for (size_t i = 1; i < b.vtx.size(); i++) {
        const auto it = coins.find(b.vtx[i].GetHash());
        if (it == coins.end()) continue;
        const auto ts = b.vtx[i].GetYugenTransfers();
        CAmount skipped = 0;
        for (size_t j = 0; j < ts.size() && j < it->second.applied.size(); j++)
            if (!it->second.applied[j]) skipped += (CAmount)ts[j].Fee();
        if (skipped) tail.withheldByTx[b.vtx[i].GetHash()] = skipped;
    }
    return tail;
}

// ------------------------------------------------------------------ the bundler route (doc/yugen-bundler-first.md)
// Additive: nothing here is called by block connection or the mempool; yugen_checktransfer and the
// wallet's bundler route only. The rules are the ones ConnectBundleCoins and ApplyBlockInner apply.

bool LeafTransferHash(const CTransaction& tx, const CChainParams& params, std::array<uint8_t, 48>& out, std::string& err)
{
    if (!tx.IsYugen() || tx.IsYugenBundle()) { err = "not a leaf Yugen transaction"; return false; }
    const CBlockIndex* tip = ChainTip();
    if (!Ensure(tip, params, err)) return false;
    const int h = tip->nHeight + 1, act = ActivationHeight(params);
    std::string why;
    auto t = Decode(tx.yugen.transfer, why);
    if (!t) { err = "bad-yugen-transfer-" + why; return false; }
    const int ha = ResolveAnchor(t->anchorSlot, h, act);
    const CBlockIndex* anchorIndex = ha < 0 ? nullptr : tip->GetAncestor(ha);
    if (ha < 0 || !g_state.blocks.count(ha) || !anchorIndex) { err = "bad-yugen-anchor"; return false; }
    CDataStream vout(SER_NETWORK, PROTOCOL_VERSION);
    vout << tx.vout;
    const uint256 bh = anchorIndex->GetBlockHash();
    // The context of VerifyProofs (§7.2), so the hash is the one the proofs commit to.
    std::string doc = strprintf(
        "{\"branch_id\":%u,\"network\":%d,\"anchor_height\":%d,\"anchor_root\":\"%s\",\"anchor_block_hash\":\"%s\","
        "\"vout\":\"%s\",\"transfer\":\"%s\"}",
        CurrentEpochBranchId(h, params.GetConsensus()), NetworkByte(params), ha, HexRoot(g_state.blocks.at(ha).rootAfter),
        HexStr(bh.begin(), bh.end()), HexStr(vout.begin(), vout.end()), HexStr(tx.yugen.transfer));
    fs::path p = TmpDir() / (Hash(doc.begin(), doc.end()).GetHex() + ".th.json");
    {
        std::ofstream o(p.string());
        if (!(o << doc).flush()) {
            boost::system::error_code ec;
            fs::remove(p, ec);
            err = std::string(VERIFIER_FAILED) + ": " + HELPER_NOT_RUN + "temp file write failed";
            return false;
        }
    }
    auto hr = RunHelper({"transferhash", p.string()});
    fs::remove(p);
    if (hr.kind == HelperResult::REJECT) { err = "bad-yugen-transfer"; return false; }
    const auto b = ParseHex(hr.line);
    if (hr.kind != HelperResult::OK || b.size() != 48 || !IsHex(hr.line)) {
        err = std::string(VERIFIER_FAILED) + ": transferhash: " + hr.line.substr(0, REFUSED_REASON_MAX);
        return false;
    }
    std::copy(b.begin(), b.end(), out.begin());
    return true;
}

bool CheckDepositInputs(const CTransaction& tx, const CCoinsViewCache& view, const std::array<uint8_t, 48>& transferHash,
                        int h, const CChainParams& params, CValidationState& state)
{
    std::string why;
    auto t = tx.IsYugen() && !tx.IsYugenBundle() ? Decode(tx.yugen.transfer, why) : std::nullopt;
    if (!t) return state.DoS(0, false, REJECT_INVALID, "bad-yugen-transfer" + (why.empty() ? "" : "-" + why));
    if (t->valueBalance >= 0 || tx.vin.empty()) return state.DoS(0, false, REJECT_INVALID, "bad-yugen-not-a-deposit");
    std::vector<COutPoint> prevouts;
    for (const auto& in : tx.vin) prevouts.push_back(in.prevout);
    // As ConnectBundleCoins B6 and S2: P2PKH or TX_PQPKH, no coinbase coin (N-D13), the values balancing exactly.
    const unsigned int flags = ConsensusScriptFlags(h, params.GetConsensus()) | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_STRICTENC |
                               SCRIPT_VERIFY_LOW_S | SCRIPT_VERIFY_SIGPUSHONLY | SCRIPT_VERIFY_MINIMALDATA | SCRIPT_VERIFY_CLEANSTACK;
    const uint32_t branchId = CurrentEpochBranchId(h, params.GetConsensus());
    unsigned __int128 in = 0, owed = (unsigned __int128)(uint64_t)(-t->valueBalance);
    for (const auto& o : tx.vout) {
        if (o.nValue < 0) return state.DoS(0, false, REJECT_INVALID, "bad-yugen-bundle-deposit-balance");
        owed += (uint64_t)o.nValue;
    }
    for (uint32_t k = 0; k < prevouts.size(); k++) {
        const CCoins* c = view.AccessCoins(prevouts[k].hash);
        if (!c || !c->IsAvailable(prevouts[k].n)) return state.Invalid(false, REJECT_DUPLICATE, "bad-txns-inputs-spent");
        const CTxOut& coin = c->vout[prevouts[k].n];
        if (c->IsCoinBase() || !DepositScriptOk(std::vector<unsigned char>(coin.scriptPubKey.begin(), coin.scriptPubKey.end())))
            return state.DoS(0, false, REJECT_INVALID, "bad-yugen-bundle-deposit-coin");
        DepositSignatureChecker checker(NetworkByte(params), transferHash, prevouts, k, (uint64_t)coin.nValue);
        ScriptError err;
        if (!VerifyScript(tx.vin[k].scriptSig, coin.scriptPubKey, flags, checker, branchId, &err))
            return state.DoS(0, false, REJECT_INVALID, "bad-yugen-bundle-deposit-script", BodyCorruption::Default,
                             strprintf("input %u: %s", k, ScriptErrorString(err)));
        in += (uint64_t)coin.nValue;
    }
    if (in != owed) return state.DoS(0, false, REJECT_INVALID, "bad-yugen-bundle-deposit-balance");
    return true;
}

// §15.5 signer: input k signs dep_sighash under SIGHASH_ALL (ECC or post-quantum), checked by DepositSignatureChecker.
namespace {
class DepositSignatureCreator : public BaseSignatureCreator
{
    DepositSignatureChecker checker;
    uint8_t network;
    const std::array<uint8_t, 48>& transferHash;
    const std::vector<COutPoint>& prevouts;
    uint32_t k;
    uint64_t amount;
    uint256 Digest(const CScript& scriptCode, uint32_t branchId) const
    {
        return DepositSighash(branchId, network, transferHash, prevouts, k, amount,
                              std::vector<unsigned char>(scriptCode.begin(), scriptCode.end()));
    }
public:
    DepositSignatureCreator(const CKeyStore* ks, uint8_t networkIn, const std::array<uint8_t, 48>& th,
                            const std::vector<COutPoint>& p, uint32_t kIn, uint64_t a)
        : BaseSignatureCreator(ks), checker(networkIn, th, p, kIn, a), network(networkIn), transferHash(th), prevouts(p), k(kIn), amount(a) {}
    const BaseSignatureChecker& Checker() const override { return checker; }
    bool CreateSig(std::vector<unsigned char>& vchSig, const CKeyID& keyid, const CScript& scriptCode, uint32_t branchId) const override
    {
        CKey key;
        if (!keystore->GetKey(keyid, key) || !key.Sign(Digest(scriptCode, branchId), vchSig)) return false;
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        return true;
    }
    bool CreatePQSig(std::vector<unsigned char>& vchSig, std::vector<unsigned char>& vchPubKey, const CPQKeyID& id,
                     const CScript& scriptCode, uint32_t branchId) const override
    {
        CPQKey key;
        if (!keystore->GetPQKey(id, key) || !key.Sign(Digest(scriptCode, branchId), vchSig)) return false;
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        vchPubKey = key.PubKey();
        return true;
    }
};
} // namespace

bool SignDepositInputs(const CKeyStore& keystore, CMutableTransaction& mtx, const std::vector<CTxOut>& coins,
                       const std::array<uint8_t, 48>& transferHash, uint32_t branchId, const CChainParams& params,
                       unsigned int flags)
{
    if (coins.size() != mtx.vin.size()) return false;
    std::vector<COutPoint> prevouts;
    for (const auto& in : mtx.vin) prevouts.push_back(in.prevout);
    for (uint32_t k = 0; k < prevouts.size(); k++) {
        DepositSignatureCreator creator(&keystore, NetworkByte(params), transferHash, prevouts, k, (uint64_t)coins[k].nValue);
        SignatureData sigdata;
        if (!ProduceSignature(creator, coins[k].scriptPubKey, sigdata, branchId, flags)) return false;
        mtx.vin[k].scriptSig = sigdata.scriptSig;
    }
    return true;
}

} // namespace yugen
