// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Yugen read RPCs (doc/yugen-node.md). rpcversion 13 (decision Y-6; 13: 6.23.0-beta5 free movement).

#include "chainparams.h"
#include "consensus/upgrades.h"
#include "coins.h"
#include "consensus/validation.h"
#include "core_io.h"
#include "main.h"
#include "policy/policy.h"
#include "txmempool.h"
#include "rpc/server.h"
#include <optional>
#include "sync.h"
#include "util/strencodings.h"
#include "vault/node.h"
#include "yugen/state.h"

#include <map>
#include <mutex>

#include <univalue.h>

static const int YUGEN_RPC_VERSION = 13;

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
            "{ \"rpcversion\": 13, \"active\": bool, \"activation_height\": n (-1 if none), \"branch_id\": n,\n"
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
    o.pushKV("tip_height", tip);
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
    UniValue p(UniValue::VARR);
    p.push_back(req["tx"]);
    UniValue txid = sendrawtransaction(p, false);
    CTransaction tx;
    DecodeHexTx(tx, req["tx"].get_str());
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", txid);
    if (auto t = tx.GetYugenTransfer()) o.pushKV("nf1", HexStr(t->nf[0].begin(), t->nf[0].end()));
    return o;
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

UniValue yugen_checktransfer(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1 || !params[0].isObject())
        throw std::runtime_error(
            "yugen_checktransfer {\"tx\": hex, \"route\": \"leaf\"|\"deposit\"}\n"
            "\nRuns this node's mempool admission checks for a Yugen leaf transaction against the next block, without\n"
            "adding it to the mempool or relaying it (doc/yugen-bundler-first.md): decode, anchor, nullifiers on chain and\n"
            "in the mempool, both wallet proofs (the verifier helper). Route \"leaf\": the inputs are checked as a leaf's\n"
            "(ZIP-243 scripts). Route \"deposit\": a deposit whose inputs sign dep_sighash (spec §15.5) for a bundle: each\n"
            "coin unspent in the confirmed UTXO set and by the mempool, P2PKH or TX_PQPKH, not coinbase, each scriptSig verified under\n"
            "§15.5, and the inputs paying exactly the deposit and the outputs (SPEC-220).\n"
            "\nResult: { \"ok\": true, \"nf1\": hex }\n"
            "A refusal's message is \"<code>: <reason>\", <code> one of the shared set (doc/yugen-bundler-first.md): error -26\n"
            "(RPC_VERIFY_REJECTED), -27 for \"duplicate\" (already in the mempool), and -25 \"busy\" while another check runs.\n"
            "Route \"deposit\" takes coins of the confirmed UTXO set only (\"deposit-unconfirmed\" for a mempool-only one).\n");
    const UniValue& req = params[0];
    if (!req["tx"].isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, "tx: hex");
    const std::string route = req["route"].isStr() ? req["route"].get_str() : "";
    if (route != "leaf" && route != "deposit") throw JSONRPCError(RPC_INVALID_PARAMETER, "route: \"leaf\" or \"deposit\"");
    CTransaction tx;
    try {
        DecodeHexTx(tx, req["tx"].get_str());
    } catch (const std::exception&) {
        throw Refusal("TX decode failed");
    }
    const auto t = tx.GetYugenTransfer();
    if (!tx.IsYugen() || tx.IsYugenBundle() || !t) throw Refusal("not a Yugen leaf transaction");
    if (route == "deposit" && (t->valueBalance >= 0 || tx.vin.empty())) throw Refusal("not-a-deposit");

    std::unique_lock<std::mutex> one(g_checkTransferMutex, std::try_to_lock);
    if (!one.owns_lock()) throw JSONRPCError(RPC_VERIFY_ERROR, "busy");   // -25

    const CChainParams& chainparams = Params();
    const auto& consensus = chainparams.GetConsensus();
    // Review F3: cs_main is held through the proof step, as AcceptToMemoryPool holds it (the pool state the
    // verifier trial reads is guarded by it, so the tip and the nullifiers cannot move under the check); the
    // mempool lock is released before the proofs, so mempool readers do not wait on them.
    LOCK(cs_main);
    std::optional<DebugLock<decltype(mempool.cs)>> poolLock;
    poolLock.emplace(mempool.cs, "mempool.cs", __FILE__, __LINE__);
    const int h = chainActive.Height() + 1;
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
    if (!yugen::CheckMempoolTx(tx, mempool, chainparams, state)) throw CheckTransferRefusal(state);
    UniValue o(UniValue::VOBJ);
    o.pushKV("ok", true);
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
