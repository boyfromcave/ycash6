// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Yugen read RPCs (doc/yugen-node.md). rpcversion 15 (decision Y-6; 13: 6.23.0-beta5 free movement; 14: the PQREADY
// coinbase rule, 15: the post-quantum features of 6.25.0-beta7, both with no yugen_* shape change: the constant follows yed_getinfo.rpcversion).

#include "chainparams.h"
#include "consensus/upgrades.h"
#include "coins.h"
#include "consensus/validation.h"
#include "core_io.h"
#include "httprpc.h"
#include "key_io.h"
#include "main.h"
#include "policy/policy.h"
#include "txmempool.h"
#include "rpc/server.h"
#include <optional>
#include "rpc/yugen_json.h"
#include "script/standard.h"
#include "sync.h"
#include "util/strencodings.h"
#include "vault/node.h"
#include "yugen/state.h"
#include "yugen/verifypool.h"
#ifdef ENABLE_WALLET
#include "wallet/rpcwallet.h"
#include "wallet/yugenaccount.h"
#endif

#include <map>
#include "crypto/sha256.h"
#include "consensus/consensus.h"
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <mutex>

#include <univalue.h>

static const int YUGEN_RPC_VERSION = 15;

static int YugenNetworkByte(const CChainParams& p)
{
    if (p.NetworkIDString() == CBaseChainParams::MAIN) return 0;
    if (p.NetworkIDString() == CBaseChainParams::REGTEST) return 2;
    return 1;
}

UniValue yugen_getinfo(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw std::runtime_error(
            "yugen_getinfo\n"
            "\nYugen upgrade state: rpcversion, activation height, branch id, whether the next block is under Yugen.\n"
            "\nResult:\n"
            "{ \"rpcversion\": 15, \"active\": bool, \"activation_height\": n (-1 if none), \"branch_id\": n,\n"
            "  \"network\": n, \"tip_height\": n, \"anchor_window\": 96, \"anchor_grid\": 16, \"pool_cap_zat\": n,\n"
            "  \"pool_cap_next_zat\": n }\n"
            "pool_cap_zat is the pool cap in force at the tip, pool_cap_next_zat the cap for the next block (they differ\n"
            "only when the next height raises the cap): a deposit in the next block has room pool_cap_next_zat - pool_balance_zat.\n");
    const CChainParams& chainparams = Params();
    const auto& consensus = chainparams.GetConsensus();
    LOCK(cs_main);
    const int tip = chainActive.Height();
    UniValue o(UniValue::VOBJ);
    o.pushKV("rpcversion", YUGEN_RPC_VERSION);
    o.pushKV("active", consensus.NetworkUpgradeActive(tip + 1, Consensus::UPGRADE_YUGEN));
    o.pushKV("activation_height", consensus.vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight);
    o.pushKV("branch_id", (int64_t)NetworkBranchId(Consensus::UPGRADE_YUGEN, consensus));
    o.pushKV("network", YugenNetworkByte(chainparams));
#ifdef ENABLE_WALLET
    // a background scan step shows the wallet's engine the chain up to the step's end (doc/yugen-node.md N-A6)
    o.pushKV("tip_height", IsYugenEngineRequest() ? yugenwallet::EngineTip(tip) : tip);
#else
    o.pushKV("tip_height", tip);
#endif
    o.pushKV("anchor_window", 96);
    o.pushKV("anchor_grid", 16);
    // §13.3.6: the pool cap in force at the tip (the room left for deposits is pool_cap_zat - pool_balance_zat).
    o.pushKV("pool_cap_zat", yugen::PoolCap(consensus.vYugenPoolCap, std::max(tip, 0)));
    o.pushKV("pool_cap_next_zat", yugen::PoolCap(consensus.vYugenPoolCap, tip + 1));   // what a deposit in the next block is tested against
    const auto& st = yugen::Current(chainparams);
    if (st.tipHeight >= 0) {
        o.pushKV("tree_size", (int64_t)(1 + st.cms.size()));
        o.pushKV("root", yugen::HexRoot(st.blocks.at(st.tipHeight).rootAfter));
        o.pushKV("pool_balance", ValueFromAmount(st.balance));      // B, the turnstile (§13.3.2)
        o.pushKV("pool_balance_zat", st.balance);
    }
    return o;
}

static const yugen::BlockRecord& RecordAt(const UniValue& hv, int& h)
{
    h = hv.get_int();
    const auto& st = yugen::Current(Params());
    auto it = st.blocks.find(h);
    if (it == st.blocks.end())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "no Yugen state at that height (below activation or above the tip)");
    return it->second;
}

UniValue yugen_getblockdata(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw std::runtime_error(
            "yugen_getblockdata height\n"
            "\nThe block's applied Yugen transfers (spec 0.5.1 §7.8), in block order; commitments are appended\n"
            "cm_1 then cm_2 per transfer after tree_size_before leaves (cm* is leaf 0 from activation).\n"
            "\nResult: { \"height\", \"hash\" (RPC byte order), \"tree_size_before\", \"root_after\" (hex48),\n"
            "  \"transfers\": [ { \"txid\", \"index_in_block\", \"transfer\" (hex, spec §7.1) } ],\n"
            "  \"bundles\": [ { \"txid\", \"stmt\" (bstmt hex32, null if unknown), \"proof_hash_a\", \"proof_hash_b\",\n"
            "    \"transfers\" (n in the bundle), \"applied\", \"transfer_indexes\" (into \"transfers\"), \"nf1\" (per applied\n"
            "    transfer), \"proof_a_bytes\", \"proof_b_bytes\" (null if not held), \"fee_zat\", \"skipped_fee_zat\" } ] }\n");
    LOCK(cs_main);
    int h;
    const auto& rec = RecordAt(params[0], h);
    UniValue o(UniValue::VOBJ);
    o.pushKV("height", h);
    o.pushKV("hash", chainActive[h]->GetBlockHash().GetHex());
    o.pushKV("tree_size_before", (int64_t)rec.treeSizeBefore);
    o.pushKV("root_after", yugen::HexRoot(rec.rootAfter));
    o.pushKV("pool_balance_before_zat", rec.balanceBefore);
    o.pushKV("pool_balance_after_zat", rec.balanceAfter);
    UniValue a(UniValue::VARR);
    int i = 0;
    for (const auto& [txid, bytes] : rec.transfers) {
        UniValue t(UniValue::VOBJ);
        t.pushKV("txid", txid.GetHex());
        t.pushKV("index_in_block", i++);
        t.pushKV("transfer", HexStr(bytes));
        a.push_back(t);
    }
    o.pushKV("transfers", a);
    // B-RPC-2: the block's bundles, in block order (RPC only; read from the block on disk).
    UniValue bs(UniValue::VARR);
    CBlock block;
    if (!ReadBlockFromDisk(block, chainActive[h], Params().GetConsensus()))
        throw JSONRPCError(RPC_INTERNAL_ERROR, "can't read block from disk");
    for (const CTransaction& tx : block.vtx) {
        if (!tx.IsYugenBundle()) continue;
        std::vector<yugen::Transfer> ts;
        std::vector<uint8_t> slots;
        std::vector<std::vector<unsigned char>> raw;
        std::string why;
        if (!yugen::DecodeBundleTransfers(tx.yugen.transfer, ts, slots, why, &raw)) continue;
        std::vector<bool> applied(ts.size(), false);
        UniValue idx(UniValue::VARR), nfs(UniValue::VARR);
        CAmount fee = 0, skipped = 0;
        size_t napplied = 0;
        for (size_t k = 0; k < ts.size(); k++) {
            for (size_t j = 0; j < rec.transfers.size(); j++) {
                if (rec.transfers[j].first == tx.GetHash() && rec.transfers[j].second == raw[k]) {
                    applied[k] = true;
                    idx.push_back((int64_t)j);
                    nfs.push_back(HexStr(ts[k].nf[0].begin(), ts[k].nf[0].end()));
                    break;
                }
            }
            if (applied[k]) { fee += (CAmount)ts[k].Fee(); napplied++; } else skipped += (CAmount)ts[k].Fee();
        }
        const auto& b = tx.yugen.transfer;
        UniValue e(UniValue::VOBJ);
        e.pushKV("txid", tx.GetHash().GetHex());
        auto stmt = yugen::BundleStatement(tx, h, applied, Params());
        e.pushKV("stmt", stmt ? UniValue(*stmt) : NullUniValue);
        e.pushKV("proof_hash_a", HexStr(b.end() - 64, b.end() - 32));
        e.pushKV("proof_hash_b", HexStr(b.end() - 32, b.end()));
        e.pushKV("transfers", (int64_t)ts.size());
        e.pushKV("applied", (int64_t)napplied);
        e.pushKV("transfer_indexes", idx);
        e.pushKV("nf1", nfs);
        auto proofs = yugen::GetProofs(tx.GetHash());
        bool held = proofs && proofs->size() == 2;
        e.pushKV("proof_a_bytes", held ? UniValue((int64_t)(*proofs)[0].size()) : NullUniValue);
        e.pushKV("proof_b_bytes", held ? UniValue((int64_t)(*proofs)[1].size()) : NullUniValue);
        e.pushKV("fee_zat", fee);
        e.pushKV("skipped_fee_zat", skipped);
        bs.push_back(e);
    }
    o.pushKV("bundles", bs);
    return o;
}

UniValue yugen_getanchor(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw std::runtime_error(
            "yugen_getanchor height\n"
            "\nThe note-tree root after block `height` and that block's hash in internal byte order (as the\n"
            "transfer hash binds it, spec §7.2).\n"
            "\nResult: { \"height\", \"root\" (hex48), \"block_hash\" (hex32, internal order), \"grid\": bool }\n");
    LOCK(cs_main);
    int h;
    const auto& rec = RecordAt(params[0], h);
    uint256 bh = chainActive[h]->GetBlockHash();
    UniValue o(UniValue::VOBJ);
    o.pushKV("height", h);
    o.pushKV("root", yugen::HexRoot(rec.rootAfter));
    o.pushKV("block_hash", HexStr(bh.begin(), bh.end()));
    o.pushKV("grid", h % 16 == 0);
    return o;
}

UniValue gettransferstatus(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw std::runtime_error(
            "gettransferstatus nf\n"
            "\nThe state of the transfer that spends nullifier nf (either of its two spends).\n"
            "\nResult: { \"state\": \"mempool\" | \"mined\" | \"unknown\", \"height\" (when mined), \"txid\" (when known) }\n");
    auto b = ParseHex(params[0].get_str());
    if (b.size() != 32) throw JSONRPCError(RPC_INVALID_PARAMETER, "nf1: 32 bytes hex");
    std::array<uint8_t, 32> nf;
    std::copy(b.begin(), b.end(), nf.begin());
    LOCK2(cs_main, mempool.cs);
    UniValue o(UniValue::VOBJ);
    const auto& st = yugen::Current(Params());
    auto it = st.nfHeight.find(nf);
    if (it != st.nfHeight.end()) {
        o.pushKV("state", "mined");
        o.pushKV("height", it->second);
        return o;
    }
    for (const auto& e : mempool.mapTx) {
        if (auto t = e.GetTx().GetYugenTransfer()) {
            if (t->nf[0] == nf || t->nf[1] == nf) {  // either spend: a dummy can be the second
                o.pushKV("state", "mempool");
                o.pushKV("txid", e.GetTx().GetHash().GetHex());
                return o;
            }
        }
    }
    o.pushKV("state", "unknown");
    return o;
}

UniValue sendrawtransaction(const UniValue& params, bool fHelp);

static UniValue SubmitLeaf(const UniValue& txHex)
{
#ifdef ENABLE_WALLET
    // doc/yugen-bundler-first.md rule 4: the wallet's own Yugen engine (its per-call credential, wallet/yugenaccount.cpp)
    // submits through here; its transfers go to the -yugenbundler list first, the leaf only as the fallback.
    if (IsYugenEngineRequest() && txHex.isStr()) {
        if (auto r = YugenEngineSubmitTransfer(txHex.get_str())) return *r;
    }
#endif
    UniValue p(UniValue::VARR);
    p.push_back(txHex);
    UniValue txid = sendrawtransaction(p, false);
    CTransaction tx;
    DecodeHexTx(tx, txHex.get_str());
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", txid);
    if (auto t = tx.GetYugenTransfer()) o.pushKV("nf1", HexStr(t->nf[0].begin(), t->nf[0].end()));
    return o;
}

UniValue submittransfer(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1 || !params[0].isObject())
        throw std::runtime_error(
            "submittransfer {\"tx\": hex, \"route\": \"leaf\"}\n"
            "\nSubmits a Yugen leaf transaction (the leaf route; \"bundle\" arrives with M2).\n"
            "\nResult: { \"txid\", \"nf1\" }\n");
    const UniValue& req = params[0];
    std::string route = req.exists("route") ? req["route"].get_str() : "leaf";
    if (route != "leaf") throw JSONRPCError(RPC_INVALID_PARAMETER, "only the leaf route is served on this node");
#ifdef ENABLE_WALLET
    if (IsYugenEngineRequest() && req["tx"].isStr()) {
        CTransaction tx;
        DecodeHexTx(tx, req["tx"].get_str());
        yugenwallet::EngineSubmit submit(tx);
        try {
            const UniValue r = SubmitLeaf(req["tx"]);
            submit.Done(true);
            return r;
        } catch (const UniValue&) {   // refused
            submit.Done(false);
            throw;
        }
    }
#endif
    return SubmitLeaf(req["tx"]);
}

UniValue submitbundle(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1 || !params[0].isObject())
        throw std::runtime_error(
            "submitbundle {\"tx\": hex, \"proofs\": [proof_a hex, proof_b hex]}\n"
            "\nSubmits a finished Yugen bundle (spec 0.5.1 §15): the bundle transaction (its Yugen field\n"
            "holds the §15.1 encoding, both inline proof fields empty) and its two root proofs, which are\n"
            "kept as block sidecar data. The node verifies the bundle before it enters the mempool.\n"
            "\nResult: { \"accepted\": true, \"txid\", \"transfers\": n }; the identical transaction already in the\n"
            "mempool is answered the same way (a retry); a refusal is an error.\n");
    const UniValue& req = params[0];
    CTransaction tx;
    if (!req["tx"].isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, "tx: hex");
    DecodeHexTx(tx, req["tx"].get_str());
    if (!tx.IsYugenBundle()) throw JSONRPCError(RPC_INVALID_PARAMETER, "not a Yugen bundle transaction");
    if (!req["proofs"].isArray() || req["proofs"].size() != 2)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "proofs: two hex strings (System A, System B)");
    std::vector<std::vector<unsigned char>> proofs;
    for (const auto& p : req["proofs"].getValues()) {
        if (!p.isStr() || !IsHex(p.get_str())) throw JSONRPCError(RPC_INVALID_PARAMETER, "proof is not hex");
        proofs.push_back(ParseHex(p.get_str()));
        if (proofs.back().size() > yugen::PROOF_BYTES_MAX) throw JSONRPCError(RPC_INVALID_PARAMETER, "proof too long");
    }
    bool alreadyPooled = false;
    {
        LOCK(cs_main);
        // Idempotent: the identical transaction already pooled (e.g. a retry after a lost reply) is
        // accepted again; a different one spending the same nullifiers is still refused below.
        alreadyPooled = mempool.exists(tx.GetHash());
        if (!alreadyPooled) yugen::PutProofs(tx.GetHash(), proofs);
    }
    UniValue txid(tx.GetHash().GetHex());
    if (!alreadyPooled) {
        UniValue p(UniValue::VARR);
        p.push_back(req["tx"]);
        // allowhighfees: a bundle's fee is the sum of its transfers' fees, each checked against its fee
        // class (bad-yugen-bundle-transfer-fee-class), so -maxtxfee (a guard on one sender's own
        // transaction) does not apply to it: 100 transfers would pass any single-transaction cap.
        p.push_back(true);
        txid = sendrawtransaction(p, false);
    }
    UniValue o(UniValue::VOBJ);
    o.pushKV("accepted", true);
    o.pushKV("txid", txid);
    o.pushKV("transfers", (int64_t)tx.GetYugenTransfers().size());
    return o;
}

// doc/yugen-bundler-first.md rule 3: the checks a bundler asks its node for before it admits a submitted
// transfer. Read-only: nothing enters the mempool, nothing is relayed, no refusal is cached against a peer.
// One check at a time (the proofs are seconds of CPU); a second caller meanwhile is answered "busy".
static std::mutex g_checkTransferMutex;

// A yugen_checktransfer budget: `rate` checks per minute, a token bucket with a burst of the same.
struct CheckBucket { std::mutex m; double tokens{-1}; int64_t last{0}; };
static CheckBucket g_checkBucketAll, g_checkBucketCheap;
static bool TakeCheckToken(CheckBucket& b, int64_t perMinute)
{
    std::lock_guard<std::mutex> g(b.m);
    const double rate = std::max<int64_t>(1, perMinute);
    const int64_t now = GetTimeMicros();
    if (b.tokens < 0) b.tokens = rate;
    b.tokens = std::min(rate, b.tokens + (now - b.last) * rate / 60e6);
    b.last = now;
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
}

// The shared refusal codes (doc/yugen-bundler-first.md, "Refusal codes"; kogany crates/kogany-rpc/src/yugen.rs
// refusal_code, the bundler's TransferRefusal): an explicit table from the node's reject reason; any reason not
// listed is `malformed`.
std::string YugenRefusalCode(const std::string& reason)
{
    static const std::map<std::string, std::string> codes = {
        {"bad-yugen-tx-before-activation", "not-active"},
        {"yugen-state-unavailable", "node-fault"},
        {"yugen-verifier-failed", "node-fault"},
        {"yugen-verifier-gave-up", "node-fault"},
        {"yugen-verify-deferred", "node-fault"},
        {"yugen-verify-root", "node-fault"},
        {"yugen-stale-in-pool", "node-fault"},
        {"bad-yugen-leaf-without-leaffee", "wrong-route"},
        {"not-a-deposit", "wrong-route"},
        {"bad-yugen-not-a-deposit", "wrong-route"},
        {"bad-yugen-transfer-fee-class", "fee-too-low"},
        {"bad-yugen-bundle-transfer-fee-class", "fee-too-low"},
        {"bad-yugen-anchor", "anchor-window"},
        {"bad-yugen-leaf-expiry", "anchor-window"},
        {"bad-yugen-bundle-anchor", "anchor-window"},
        {"bad-yugen-bundle-anchor-root", "anchor-window"},
        {"bad-yugen-bundle-expiry", "anchor-window"},
        {"tx-expiring-soon", "anchor-window"},
        // expired at the next block: a deposit the wallet kept retrying past its expiry is stale, not malformed
        {"tx-overwinter-expired", "anchor-window"},
        {"bad-yugen-nullifier-spent", "spent"},
        {"bad-yugen-bundle-deposit-missing", "spent"},
        {"bad-txns-inputs-missingorspent", "spent"},
        {"bad-txns-inputs-spent", "spent"},
        {"bad-yugen-nullifier-in-mempool", "conflict"},
        {"bad-yugen-bundle-deposit-in-mempool", "conflict"},
        {"txn-mempool-conflict", "conflict"},
        {"txn-already-in-mempool", "duplicate"},
        {"bad-yugen-proof", "bad-proof"},
        {"bad-yugen-bundle-proof", "bad-proof"},
        {"bad-yugen-bundle-deposit-unconfirmed", "deposit-unconfirmed"},
        {"bad-yugen-bundle-deposit-coin", "deposit-coin"},
        {"bad-yugen-bundle-deposit-script", "deposit-script"},
        {"bad-yugen-bundle-deposit-balance", "deposit-balance"},
        {"bad-yugen-leaf-deposit-balance", "deposit-balance"},
        // Lead architect's ruling 2 (2026-12-02): the pool's value cap and a full note tree are temporary capacity
        // refusals (the wallet waits and retries), not verdicts on the transfer.
        {"bad-yugen-value-cap", "capacity"},
        {"bad-yugen-tree-full", "capacity"},
    };
    auto it = codes.find(reason);
    return it == codes.end() ? "malformed" : it->second;
}

// A yugen_checktransfer refusal: message `<code>: <reason>[ (<detail>)]`; -27 duplicate, else -26 (busy, -25, is
// answered before any check).
static UniValue Refusal(const std::string& reason, const std::string& detail = "")
{
    const std::string code = YugenRefusalCode(reason);
    const std::string m = code + ": " + (reason.empty() ? "rejected" : reason) + (detail.empty() ? "" : " (" + detail + ")");
    return JSONRPCError(code == "duplicate" ? RPC_VERIFY_ALREADY_IN_CHAIN : RPC_VERIFY_REJECTED, m);
}

static UniValue CheckTransferRefusal(const CValidationState& state)
{
    return Refusal(state.GetRejectReason(), state.GetDebugMessage());
}

// yugen_checktransfer's "txfile" (a caller on the same host, doc/yugen-bundler-first.md): the transaction's
// serialized bytes in a file named `txfile` directly inside -yugencheckdir, whose SHA-256 is `sha256` (hex, as
// sha256sum prints it). Only a plain name is taken (letters, digits, '.', '_', '-'; not starting with '.'), so no
// path leaves the directory; the file is opened without following a symbolic link or blocking (a FIFO), must be a regular file of at most
// MAX_TX_SIZE_AFTER_SAPLING bytes, and is read once: the bytes checked are the bytes hashed. Any failure is false.
static bool ReadCheckFile(const UniValue& req, std::vector<unsigned char>& raw, std::string& why)
{
    const std::string dir = GetArg("-yugencheckdir", "");
    if (dir.empty()) { why = "txfile: -yugencheckdir is not set"; return false; }
    if (!req["txfile"].isStr() || !req["sha256"].isStr()) { why = "txfile: name and sha256"; return false; }
    const std::string name = req["txfile"].get_str();
    std::string want = req["sha256"].get_str();
    for (char& c : want) c = (c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c;
    if (name.empty() || name.size() > 128 || name[0] == '.' ||
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != std::string::npos) {
        why = "txfile: not a plain file name";
        return false;
    }
    if (want.size() != 64 || !IsHex(want)) { why = "sha256: 64 hex digits"; return false; }
    const std::string path = dir + "/" + name;
    const int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) { why = "txfile: cannot open"; return false; }
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && (uint64_t)st.st_size <= MAX_TX_SIZE_AFTER_SAPLING;
    if (ok) {
        raw.resize(st.st_size);
        size_t off = 0;
        while (ok && off < raw.size()) {
            const ssize_t k = read(fd, raw.data() + off, raw.size() - off);
            if (k < 0 && errno == EINTR) continue;
            if (k <= 0) ok = false; else off += k;
        }
        unsigned char extra;
        if (ok && read(fd, &extra, 1) != 0) ok = false;   // grew while read: not the file that was hashed
    }
    close(fd);
    if (!ok) { why = "txfile: not a regular file of a transaction's size, or changed while read"; return false; }
    unsigned char h[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(raw.data(), raw.size()).Finalize(h);
    if (HexStr(h, h + CSHA256::OUTPUT_SIZE) != want) { why = "txfile: sha256 differs"; return false; }
    return true;
}

// What a yugen_checktransfer pass was checked on (doc/yugen-bundler-first.md, "Combining one-proof passes"): the
// transaction, the hash of each proof verified (SHA-256 of its bytes, keyed "a"/"b"; the proofs are outside the
// txid), the anchor height and registry root of the request, and the tip it ran against. Two one-proof passes
// combine only when txid, anchor_height, reg_root and the tip are equal.
void PushCheckBinding(UniValue& o, const yugen::LeafProofRequest& r, const CTransaction& tx, bool a, bool b,
                      int tipHeight, const uint256& tipHash)
{
    auto sha = [](const std::vector<unsigned char>& v) {
        unsigned char h[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(v.data(), v.size()).Finalize(h);
        return HexStr(h, h + CSHA256::OUTPUT_SIZE);
    };
    o.pushKV("txid", tx.GetHash().GetHex());
    UniValue ph(UniValue::VOBJ);
    if (a) ph.pushKV("a", sha(tx.yugen.proofA));
    if (b) ph.pushKV("b", sha(tx.yugen.proofB));
    o.pushKV("proof_sha256", ph);
    o.pushKV("anchor_height", r.anchorHeight);
    o.pushKV("reg_root", r.regRoot);
    o.pushKV("tip_height", tipHeight);
    o.pushKV("tip_hash", tipHash.GetHex());
}

UniValue yugen_checktransfer(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1 || !params[0].isObject())
        throw std::runtime_error(
            "yugen_checktransfer {\"tx\": hex, \"route\": \"leaf\"|\"deposit\", \"checks\": \"all\"|\"cheap\"|\"proofs\"}\n"
            "\nRuns this node's mempool admission checks for a Yugen leaf transaction against the next block, without\n"
            "adding it to the mempool or relaying it (doc/yugen-bundler-first.md): decode, anchor, nullifiers on chain and\n"
            "in the mempool, both wallet proofs (the verifier helper). Route \"leaf\": the inputs are checked as a leaf's\n"
            "(ZIP-243 scripts). Route \"deposit\": a deposit whose inputs sign dep_sighash (spec §15.5) for a bundle: each\n"
            "coin unspent in the confirmed UTXO set and by the mempool, P2PKH or TX_PQPKH, not coinbase, each scriptSig verified under\n"
            "§15.5, and the inputs paying exactly the deposit and the outputs (SPEC-220).\n"
            "\nResult: { \"ok\": true, \"nf1\": hex }\n"
            "A refusal's message is \"<code>: <reason>\", <code> one of the shared set (doc/yugen-bundler-first.md): error -26\n"
            "(RPC_VERIFY_REJECTED), -27 for \"duplicate\" (already in the mempool), and -25 \"busy\" while another check runs.\n"
            "Route \"deposit\" takes coins of the confirmed UTXO set only (\"deposit-unconfirmed\" for a mempool-only one).\n"
            "\"checks\" (default \"all\", the check above, one at a time under -yugencheckrate): \"cheap\" runs every check but\n"
            "the two wallet proofs (-yugencheckcheaprate per minute, several at once); \"proofs\" runs the same checks and then\n"
            "the proofs on the persistent verifier pool (-yugencheckworkers processes of `yugen-leafverify serve`), outside\n"
            "cs_main; -25 \"busy\" when every worker is in use. \"proof-a\" and \"proof-b\" are \"proofs\" with System A only or\n"
            "System B only. The result echoes \"checks\", and \"systems\" lists the wallet proofs verified ([\"a\",\"b\"], [\"a\"],\n"
            "[\"b\"] or [] for \"cheap\"): only [\"a\",\"b\"] is a full pass. A pass that verified a proof adds \"txid\",\n"
            "\"proof_sha256\" ({\"a\"?, \"b\"?}), \"anchor_height\", \"reg_root\", \"tip_height\" and \"tip_hash\": an \"a\" pass and a \"b\"\n"
            "pass combine only when txid, anchor_height, reg_root, tip_height and tip_hash (display order, as getbestblockhash)\n"
            "are equal and proof_sha256 matches the bytes relayed. \"all\" adds nothing when no proof check was reached.\n"
            "A caller on the same host may pass {\"txfile\": name, \"sha256\": hex} instead of \"tx\": the serialized\n"
            "transaction in the file `name` directly inside -yugencheckdir, with that SHA-256 (no hex on the wire). A file\n"
            "that is missing, outside the directory, a symbolic link, not a regular file, or does not match sha256 is refused (\"malformed\").\n");
    const UniValue& req = params[0];
    const bool fromFile = req.exists("txfile");
    if (fromFile == req.exists("tx")) throw JSONRPCError(RPC_INVALID_PARAMETER, "tx: hex, or txfile and sha256");
    if (!fromFile && !req["tx"].isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, "tx: hex");
    const std::string route = req["route"].isStr() ? req["route"].get_str() : "";
    if (route != "leaf" && route != "deposit") throw JSONRPCError(RPC_INVALID_PARAMETER, "route: \"leaf\" or \"deposit\"");
    CTransaction tx;
    if (fromFile) {
        std::vector<unsigned char> raw;
        std::string why;
        if (!ReadCheckFile(req, raw, why)) throw Refusal("TX decode failed", why);
        try {
            CDataStream ss(raw, SER_NETWORK, PROTOCOL_VERSION);
            ss >> tx;
            if (!ss.empty()) throw std::runtime_error("trailing bytes");
        } catch (const std::exception&) {
            throw Refusal("TX decode failed");
        }
    } else {
        try {
            DecodeHexTx(tx, req["tx"].get_str());
        } catch (const std::exception&) {
            throw Refusal("TX decode failed");
        }
    }
    const auto t = tx.GetYugenTransfer();
    if (!tx.IsYugen() || tx.IsYugenBundle() || !t) throw Refusal("not a Yugen leaf transaction");
    if (route == "deposit" && (t->valueBalance >= 0 || tx.vin.empty())) throw Refusal("not-a-deposit");

    // "Admit first, verify behind" (doc/yugen-bundler-first.md): "all" (the default) is the check as before, one at
    // a time; "cheap" is every check but the two wallet proofs, under its own budget; "proofs" is the same checks
    // and then the proofs on the persistent verifier pool (-yugencheckworkers), outside cs_main, so several run at
    // once. "cheap" and "proofs" never touch the mempool, a block or the node's verdict caches.
    const std::string checks = req["checks"].isNull() ? "all" : req["checks"].isStr() ? req["checks"].get_str() : "";
    // "proof-a" / "proof-b": "proofs" with one wallet proof only (System A, ~2 % of a check; System B, the rest), for
    // a bundler that admits on A and learns B's verdict behind. The result's "systems" says which proofs ran.
    const bool pool = checks == "proofs" || checks == "proof-a" || checks == "proof-b";
    if (checks != "all" && checks != "cheap" && !pool)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "checks: \"all\", \"cheap\", \"proofs\", \"proof-a\" or \"proof-b\"");
    std::unique_lock<std::mutex> one(g_checkTransferMutex, std::defer_lock);
    if (checks == "all") {
        one.try_lock();
        if (!one.owns_lock()) throw JSONRPCError(RPC_VERIFY_ERROR, "busy");   // -25
        // Its own budget (review follow-up): -yugencheckrate checks per minute (a token bucket, burst the same); an
        // empty bucket answers "busy" as the slot does, so a bundler backs off.
        if (!TakeCheckToken(g_checkBucketAll, GetArg("-yugencheckrate", 60))) throw JSONRPCError(RPC_VERIFY_ERROR, "busy");
    } else if (checks == "cheap") {
        if (!TakeCheckToken(g_checkBucketCheap, GetArg("-yugencheckcheaprate", 6000))) throw JSONRPCError(RPC_VERIFY_ERROR, "busy");
    } else if (yugen::PoolWorkers() == 0) {
        throw JSONRPCError(RPC_VERIFY_ERROR, "busy");   // -25: proof checks disabled (-yugencheckworkers=0)
    }
    std::optional<yugen::LeafProofRequest> proofRequest;   // the context of the request the trial would have sent
    int tipHeight = -1;
    uint256 tipHash;
    {

        const CChainParams& chainparams = Params();
        const auto& consensus = chainparams.GetConsensus();
        // Review F3: cs_main is held through the proof step, as AcceptToMemoryPool holds it (the pool state the
        // verifier trial reads is guarded by it, so the tip and the nullifiers cannot move under the check); the
        // mempool lock is released before the proofs, so mempool readers do not wait on them.
        LOCK(cs_main);
        std::optional<DebugLock<decltype(mempool.cs)>> poolLock;
        poolLock.emplace(mempool.cs, "mempool.cs", __FILE__, __LINE__);
        const int h = chainActive.Height() + 1;
        tipHeight = chainActive.Height();
        tipHash = chainActive.Tip()->GetBlockHash();
        if (!consensus.NetworkUpgradeActive(h, Consensus::UPGRADE_YUGEN)) throw Refusal("bad-yugen-tx-before-activation");
        if (mempool.exists(tx.GetHash())) throw Refusal("txn-already-in-mempool");
        const uint32_t branchId = CurrentEpochBranchId(h, consensus);
        CValidationState state;
        auto verifier = ProofVerifier::Strict();
        if (!CheckTransaction(tx, state, verifier) || !ContextualCheckTransaction(tx, state, chainparams, h, false) ||
            !yugen::PreCheckMempoolTx(tx, mempool, chainparams, state))
            throw CheckTransferRefusal(state);
        if (IsExpiringSoonTx(tx, h)) throw Refusal("tx-expiring-soon");
        for (const CTxIn& in : tx.vin)
            if (mempool.mapNextTx.count(in.prevout))
                throw Refusal(route == "deposit" ? "bad-yugen-bundle-deposit-in-mempool" : "txn-mempool-conflict");
        if (route == "deposit") {
            // Item 4 (both nodes): a deposit's coin is unspent in the confirmed UTXO set, never a mempool-only output
            // (a bundle is checked against the coins its block's parent has), and never coinbase (N-D13).
            for (const CTxIn& in : tx.vin) {
                const CCoins* c = pcoinsTip->AccessCoins(in.prevout.hash);
                if (!c || !c->IsAvailable(in.prevout.n))
                    throw Refusal(mempool.exists(in.prevout.hash) ? "bad-yugen-bundle-deposit-unconfirmed" : "bad-yugen-bundle-deposit-missing");
                if (c->IsCoinBase()) throw Refusal("bad-yugen-bundle-deposit-coin");
            }
        }
        {
            CCoinsViewDummy dummy;
            CCoinsViewCache view(&dummy);
            CCoinsViewMemPool viewMemPool(pcoinsTip, mempool);
            if (route == "deposit") view.SetBackend(*pcoinsTip); else view.SetBackend(viewMemPool);
            for (const CTxIn& in : tx.vin)
                if (!view.HaveCoins(in.prevout.hash)) throw Refusal("bad-txns-inputs-missingorspent");
            if (!view.HaveInputs(tx)) throw Refusal("bad-txns-inputs-spent");
            view.GetBestBlock();
            for (const CTxIn& in : tx.vin) view.AccessCoins(in.prevout.hash);   // pull the coins into the cache
            view.SetBackend(dummy);
            if (route == "leaf") {
                std::vector<CTxOut> spent;
                for (const auto& in : tx.vin) spent.push_back(view.GetOutputFor(in));
                PrecomputedTransactionData txdata(tx, spent);
                std::shared_ptr<const vault::SetSnapshot> snap;
                if (consensus.NetworkUpgradeActive(h, Consensus::UPGRADE_VAULT) && vault::g_vaultdb) snap = vault::TipSnapshot();
                if (!ContextualCheckInputs(tx, state, view, true, STANDARD_SCRIPT_VERIFY_FLAGS | GetVaultScriptFlags(h, consensus), false,
                                           txdata, consensus, branchId, nullptr, snap))
                    throw CheckTransferRefusal(state);
            } else {
                std::array<uint8_t, 48> th;
                std::string err;
                if (!yugen::LeafTransferHash(tx, chainparams, th, err)) throw Refusal("yugen-verifier-failed", err);
                if (!yugen::CheckDepositInputs(tx, view, th, h, chainparams, state)) throw CheckTransferRefusal(state);
            }
        }
        // The proofs, last (the expensive check), as AcceptToMemoryPool orders them (review M-1).
        poolLock.reset();
        std::optional<yugen::LeafProofDeferScope> defer;
        if (checks != "all") defer.emplace(&proofRequest);
        std::optional<yugen::LeafProofCaptureScope> capture;
        if (checks == "all") capture.emplace(&proofRequest);   // recorded only, the check runs as before
        if (!yugen::CheckMempoolTx(tx, mempool, chainparams, state)) throw CheckTransferRefusal(state);
    }   // cs_main
    if (pool) {
        // After cs_main is released, and without hex: the request's fields as a line, its four byte fields raw
        // after it (the worker's `verifybin`), from the very transaction checked above.
        if (!proofRequest || proofRequest->txid != tx.GetHash()) throw Refusal("yugen-verifier-failed", "no proof request");
        CDataStream voutStream(SER_NETWORK, PROTOCOL_VERSION);
        voutStream << tx.vout;
        const std::vector<unsigned char> vout(voutStream.begin(), voutStream.end());
        std::string head = yugen::LeafProofRequestHead(*proofRequest);
        std::string expect = "ACCEPT";
        if (checks != "proofs") {
            const std::string sys = checks == "proof-a" ? "a" : "b";
            head.insert(head.size() - 1, ",\"systems\":\"" + sys + "\"");
            expect += " " + sys;
        }
        const auto a = yugen::PoolVerifyBin(head, tx.yugen.transfer, vout, tx.yugen.proofA, tx.yugen.proofB,
                                            GetArg("-yugenmempoolverifytimeout", 120), expect);
        if (a.kind == yugen::PoolAnswer::BUSY) throw JSONRPCError(RPC_VERIFY_ERROR, "busy");   // -25
        if (a.kind == yugen::PoolAnswer::REJECT) throw Refusal("bad-yugen-proof", a.line.substr(0, 200));
        if (a.kind != yugen::PoolAnswer::OK) throw Refusal("yugen-verifier-failed", a.line.substr(0, 200));
    }
    UniValue o(UniValue::VOBJ);
    o.pushKV("ok", true);
    o.pushKV("checks", checks);
    // The wallet proofs this call verified: both for "all" and "proofs", one for "proof-a"/"proof-b", none for "cheap".
    UniValue systems(UniValue::VARR);
    if (checks == "all" || checks == "proofs" || checks == "proof-a") systems.push_back("a");
    if (checks == "all" || checks == "proofs" || checks == "proof-b") systems.push_back("b");
    o.pushKV("systems", systems);
    // A pass that verified a proof says what it was checked on, so two one-proof passes are combined only when
    // they agree. "all" without a recorded context (none reached the proof check) adds nothing.
    if (!systems.empty() && proofRequest && proofRequest->txid == tx.GetHash())
        PushCheckBinding(o, *proofRequest, tx, systems.size() == 2 || checks == "proof-a", systems.size() == 2 || checks == "proof-b",
                         tipHeight, tipHash);
    o.pushKV("nf1", HexStr(t->nf[0].begin(), t->nf[0].end()));
    return o;
}

static const CRPCCommand commands[] =
{ //  category   name              actor (function)   okSafeMode
    { "yugen",   "yugen_getinfo",       &yugen_getinfo,       true  },
    { "yugen",   "yugen_getblockdata",  &yugen_getblockdata,  true  },
    { "yugen",   "yugen_getanchor",     &yugen_getanchor,     true  },
    { "yugen",   "gettransferstatus",   &gettransferstatus,   true  },
    { "yugen",   "submittransfer",      &submittransfer,      false },
    { "yugen",   "submitbundle",        &submitbundle,        false },
    { "yugen",   "yugen_checktransfer", &yugen_checktransfer, true  },
};

void RegisterYugenRPCCommands(CRPCTable &tableRPC)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        tableRPC.appendCommand(commands[vcidx].name, &commands[vcidx]);
}

// ---- The `yugen` object of a verbose transaction (doc/yugen-node.md, Y-RPC-TX) ----
// The same fields as the explorer's decoder (Inzyght src/yugen/YugenDecode.h) and kogany's
// (zakura-rpc methods/types/ycash_yugen.rs); the shared vector is src/test/data/yugen_rpc_decode.json.

static const char* YugenTransferKind(const yugen::Transfer& t)
{
    if (t.flags & (yugen::CANARY | yugen::CANARY_A | yugen::CANARY_B)) return "canary";
    return t.valueBalance < 0 ? "deposit" : t.valueBalance > 0 ? "withdrawal" : "transfer";
}

static void PushYugenTransfer(UniValue& o, const yugen::Transfer& t, const YugenTxContext& ctx)
{
    o.pushKV("fee_class", (int)t.feeClass);
    o.pushKV("fee_zat", (int64_t)t.Fee());
    o.pushKV("value_balance_zat", t.valueBalance);
    // What crosses the pool's edge, where public: a deposit's credit to the pool (its transparent
    // value less the fee), a withdrawal's payout; null for a shielded transfer.
    if (t.valueBalance < 0) o.pushKV("amount_zat", -t.valueBalance - (int64_t)t.Fee());
    else if (t.valueBalance > 0) o.pushKV("amount_zat", t.valueBalance);
    else o.pushKV("amount_zat", NullUniValue);
    // Scheme 0x01, Falcon-512 (yugen-spec §5.1), the only one enabled: SCHEME2 is reserved and no valid transfer sets it.
    o.pushKV("scheme", "FN-DSA-512");
    UniValue nfs(UniValue::VARR);
    for (const auto& nf : t.nf) nfs.push_back(HexStr(nf.begin(), nf.end()));
    o.pushKV("nullifiers", nfs);
    o.pushKV("anchor_slot", (int)t.anchorSlot);
    int ha = ctx.at >= 0 ? yugen::ResolveAnchor(t.anchorSlot, ctx.at, ctx.activation) : -1;
    o.pushKV("anchor_height", ha >= 0 ? UniValue(ha) : NullUniValue);
    int packages = 0, memos = 0;
    for (int j = 0; j < 2; j++) {
        if (!(t.flags & (j == 0 ? yugen::PKG1 : yugen::PKG2))) continue;
        packages++;
        if (t.flags & (j == 0 ? yugen::PKG1_MEMO : yugen::PKG2_MEMO)) memos++;
    }
    o.pushKV("packages", packages);
    o.pushKV("memos", memos);
}

static std::string YugenScriptAddress(const CScript& script)
{
    txnouttype type;
    std::vector<CTxDestination> dests;
    int nRequired;
    if (!ExtractDestinations(script, type, dests, nRequired) || dests.size() != 1) return "";
    return KeyIO(Params()).EncodeDestination(dests[0]);
}

static UniValue YugenInvalid(const std::string& why, size_t fieldBytes)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("kind", "invalid");
    o.pushKV("reason", why);
    o.pushKV("field_bytes", (int64_t)fieldBytes);
    return o;
}

UniValue YugenTxToJSONCore(const CTransaction& tx, const YugenTxContext& ctx)
{
    if (!tx.IsYugen()) return NullUniValue;
    const uint64_t txBytes = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
    const auto& b = tx.yugen.transfer;
    UniValue o(UniValue::VOBJ);

    if (!tx.IsYugenBundle()) {
        std::string why;
        auto t = yugen::Decode(b, why);
        if (!t) return YugenInvalid(why, b.size());
        o.pushKV("kind", std::string("leaf-") + YugenTransferKind(*t));
        o.pushKV("field_bytes", (int64_t)b.size());
        PushYugenTransfer(o, *t, ctx);
        o.pushKV("proof_a_bytes", (int64_t)tx.yugen.proofA.size());
        o.pushKV("proof_b_bytes", (int64_t)tx.yugen.proofB.size());
        o.pushKV("weight", (int64_t)txBytes);   // a leaf's proofs travel inline
        return o;
    }

    std::vector<yugen::Transfer> ts;
    std::vector<uint8_t> slots;
    std::string why;
    if (!yugen::DecodeBundleTransfers(b, ts, slots, why)) return YugenInvalid(why, b.size());
    // DecodeBundleTransfers read the payee count at po and the 64-byte trailer.
    const size_t po = 2 + 129 * slots.size();
    if (b.size() < po + 2 || b.size() < 64) return YugenInvalid("bundle-encoding", b.size());
    const bool known = ctx.mask && ctx.mask->size() == ts.size();
    o.pushKV("kind", "bundle");
    o.pushKV("field_bytes", (int64_t)b.size());
    o.pushKV("statement", known && ctx.statement ? UniValue(*ctx.statement) : NullUniValue);
    o.pushKV("anchors", (int64_t)slots.size());
    o.pushKV("payees", (int64_t)(b[po] | (b[po + 1] << 8)));
    o.pushKV("transfers", (int64_t)ts.size());
    int64_t fee = 0, skipped = 0, napplied = 0;
    UniValue recs(UniValue::VARR);
    for (size_t k = 0; k < ts.size(); k++) {
        const auto& t = ts[k];
        const bool applied = !known || (*ctx.mask)[k];
        UniValue r(UniValue::VOBJ);
        r.pushKV("index", (int64_t)k);
        r.pushKV("kind", YugenTransferKind(t));
        r.pushKV("applied", known ? UniValue(applied) : NullUniValue);
        PushYugenTransfer(r, t, ctx);
        if (applied) { fee += (int64_t)t.Fee(); napplied++; } else skipped += (int64_t)t.Fee();
        UniValue outs(UniValue::VARR);
        for (const auto& out : t.vout) {
            UniValue e(UniValue::VOBJ);
            e.pushKV("value_zat", (int64_t)out.value);
            e.pushKV("script", HexStr(out.script.begin(), out.script.end()));
            std::string a = YugenScriptAddress(CScript(out.script.begin(), out.script.end()));
            e.pushKV("address", a.empty() ? NullUniValue : UniValue(a));
            outs.push_back(e);
        }
        r.pushKV("outputs", outs);
        UniValue ins(UniValue::VARR);
        for (const auto& in : t.vin) {
            uint256 prev;
            std::copy(in.txid.begin(), in.txid.end(), prev.begin());
            UniValue e(UniValue::VOBJ);
            e.pushKV("txid", prev.GetHex());
            e.pushKV("vout", (int64_t)in.index);
            e.pushKV("scriptsig_bytes", (int64_t)in.scriptSig.size());
            auto c = ctx.coins.find({prev, in.index});
            const bool found = c != ctx.coins.end();
            e.pushKV("address", found && !c->second.first.empty() ? UniValue(c->second.first) : NullUniValue);
            e.pushKV("value_zat", found ? UniValue(c->second.second) : NullUniValue);
            ins.push_back(e);
        }
        r.pushKV("inputs", ins);
        recs.push_back(r);
    }
    o.pushKV("applied", known ? UniValue(napplied) : NullUniValue);
    o.pushKV("fee_zat", fee);
    o.pushKV("skipped_fee_zat", known ? UniValue(skipped) : NullUniValue);
    o.pushKV("proof_hash_a", HexStr(b.end() - 64, b.end() - 32));
    o.pushKV("proof_hash_b", HexStr(b.end() - 32, b.end()));
    o.pushKV("proof_a_bytes", ctx.proofs ? UniValue((int64_t)ctx.proofs->first) : NullUniValue);
    o.pushKV("proof_b_bytes", ctx.proofs ? UniValue((int64_t)ctx.proofs->second) : NullUniValue);
    // W5's weight of the bundle: its bytes and its two sidecar proofs (null while the proofs are not known).
    o.pushKV("weight", ctx.proofs ? UniValue((int64_t)(txBytes + ctx.proofs->first + ctx.proofs->second)) : NullUniValue);
    o.pushKV("records", recs);
    return o;
}

// The most deposit coins one call looks up (each a transaction-index read).
static const size_t YUGEN_RPC_COIN_LOOKUPS_MAX = 64;

// Statements already computed, by (txid, height): the helper runs at most once per mined bundle
// (bounded; cleared when full). Under cs_main.
static std::map<std::pair<uint256, int>, std::optional<std::string>> g_statements;

UniValue YugenTxToJSON(const CTransaction& tx, int height, bool inActiveChain, bool chain,
                       const std::vector<YugenProofEntry>* sidecar)
{
    if (!tx.IsYugen()) return NullUniValue;
    YugenTxContext ctx;
    if (!chain) return YugenTxToJSONCore(tx, ctx);
    LOCK(cs_main);
    const CChainParams& params = Params();
    const int act = params.GetConsensus().vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight;
    if (act != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT) {
        ctx.activation = act;
        ctx.at = height >= 0 ? height : chainActive.Height() + 1;   // a pooled transaction: the next block
    }
    if (!tx.IsYugenBundle()) return YugenTxToJSONCore(tx, ctx);
    std::vector<yugen::Transfer> ts;
    std::vector<uint8_t> slots;
    std::vector<std::vector<unsigned char>> raw;
    std::string why;
    if (!yugen::DecodeBundleTransfers(tx.yugen.transfer, ts, slots, why, &raw)) return YugenTxToJSONCore(tx, ctx);
    const uint256 txid = tx.GetHash();
    // The proofs: a mined bundle's from its block's sidecar (they outlive the store's pruning), a
    // pooled one's from the store. Sizes only, unless the statement must be computed.
    const std::vector<std::vector<unsigned char>>* proofs = nullptr;
    std::vector<YugenProofEntry> read;
    auto fromSidecar = [&](const std::vector<YugenProofEntry>& entries) {
        for (const auto& e : entries)
            if (e.txid == txid && e.proofs.size() == 2) { proofs = &e.proofs; return; }
    };
    if (sidecar) fromSidecar(*sidecar);
    if (proofs) ctx.proofs = std::make_pair((*proofs)[0].size(), (*proofs)[1].size());
    else ctx.proofs = yugen::GetProofSizes(txid);
    const CBlockIndex* bi = height >= 0 && inActiveChain && height <= chainActive.Height() ? chainActive[height] : nullptr;
    auto readSidecar = [&]() {
        if (proofs || sidecar || !bi) return;
        CBlock block;
        if (!ReadBlockFromDisk(block, bi, params.GetConsensus())) return;
        read = yugen::BlockSidecar(block);
        fromSidecar(read);
        if (proofs && !ctx.proofs) ctx.proofs = std::make_pair((*proofs)[0].size(), (*proofs)[1].size());
    };
    if (!ctx.proofs) readSidecar();
    // The applied mask of a bundle on the active chain (as yugen_getblockdata reads it), the pool
    // state's transfers of this txid taken once.
    if (height >= 0 && inActiveChain) {
        const auto& st = yugen::Current(params);
        auto it = st.blocks.find(height);
        if (it != st.blocks.end()) {
            std::multiset<std::vector<unsigned char>> mine;
            for (const auto& e : it->second.transfers) if (e.first == txid) mine.insert(e.second);
            std::vector<bool> mask(ts.size(), false);
            for (size_t k = 0; k < ts.size(); k++) {
                auto m = mine.find(raw[k]);
                if (m != mine.end()) { mask[k] = true; mine.erase(m); }
            }
            ctx.mask = mask;
            // The statement does not depend on the mask (the helper computes bstmt before applying it).
            const auto key = std::make_pair(txid, height);
            auto c = g_statements.find(key);
            if (c != g_statements.end()) {
                ctx.statement = c->second;
            } else {
                readSidecar();
                ctx.statement = yugen::BundleStatement(tx, height, mask, params, proofs);
                if (g_statements.size() >= 10000) g_statements.clear();
                g_statements.emplace(key, ctx.statement);
            }
        }
    }
    // A bundled deposit's coins: read through the transaction index (or the mempool) only, never by a
    // block scan, and at most YUGEN_RPC_COIN_LOOKUPS_MAX per call; without -txindex a mined parent is
    // not found and its address and value stay null.
    size_t lookups = 0;
    for (const auto& t : ts) {
        for (const auto& in : t.vin) {
            if (lookups++ >= YUGEN_RPC_COIN_LOOKUPS_MAX) break;
            uint256 prev;
            std::copy(in.txid.begin(), in.txid.end(), prev.begin());
            CTransaction ptx;
            uint256 pblock;
            if (GetTransaction(prev, ptx, params.GetConsensus(), pblock, false) && in.index < ptx.vout.size())
                ctx.coins[{prev, in.index}] = {YugenScriptAddress(ptx.vout[in.index].scriptPubKey), ptx.vout[in.index].nValue};
        }
    }
    return YugenTxToJSONCore(tx, ctx);
}
