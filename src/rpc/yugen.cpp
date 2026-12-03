// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Yugen read RPCs (doc/yugen-node.md). rpcversion 13 (decision Y-6; 13: 6.23.0-beta5 free movement).

#include "chainparams.h"
#include "consensus/upgrades.h"
#include "core_io.h"
#include "key_io.h"
#include "main.h"
#include "txmempool.h"
#include "rpc/server.h"
#include "rpc/yugen_json.h"
#include "script/standard.h"
#include "sync.h"
#include "util/strencodings.h"
#include "yugen/state.h"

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

static const CRPCCommand commands[] =
{ //  category   name              actor (function)   okSafeMode
    { "yugen",   "yugen_getinfo",       &yugen_getinfo,       true  },
    { "yugen",   "yugen_getblockdata",  &yugen_getblockdata,  true  },
    { "yugen",   "yugen_getanchor",     &yugen_getanchor,     true  },
    { "yugen",   "gettransferstatus",   &gettransferstatus,   true  },
    { "yugen",   "submittransfer",      &submittransfer,      false },
    { "yugen",   "submitbundle",        &submitbundle,        false },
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
    o.pushKV("scheme", (t.flags & yugen::SCHEME2) ? "FN-DSA-512" : "SLH-DSA-SHA2-128s");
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
