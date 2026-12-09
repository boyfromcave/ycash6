// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef YCASH_RPC_YUGEN_JSON_H
#define YCASH_RPC_YUGEN_JSON_H

#include "primitives/block.h"
#include "primitives/transaction.h"

#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <univalue.h>

// The read-only `yugen` object of a verbose Yugen transaction (getrawtransaction, decoderawtransaction,
// getblock verbosity 2; doc/yugen-node.md "The yugen object", Y-RPC-TX). `height`: the block the
// transaction is in (-1: none); `inActiveChain`: that block is on the active chain (the applied mask,
// the statement and the skipped fees are read from the pool state); `chain`: false for
// decoderawtransaction, which reads nothing beyond the bytes (no anchor height, no proof store, no
// prevout lookup). A transaction that is not Yugen gets NullUniValue.
// `sidecar`: the block's sidecar when the caller has read it once for the whole block (getblock,
// yugen::BlockSidecar), so it is not read again per transaction.
UniValue YugenTxToJSON(const CTransaction& tx, int height, bool inActiveChain, bool chain,
                       const std::vector<YugenProofEntry>* sidecar = nullptr);

// What the node knows beyond the bytes (kogany's YugenContext): anchors resolve at `at` (-1: none)
// with the activation height; a bundle's applied mask and statement; its two proofs' sizes; the coins
// its deposits spent, by (txid, index): address ("" if none) and value.
struct YugenTxContext {
    int activation{-1};
    int at{-1};
    std::optional<std::vector<bool>> mask;
    std::optional<std::string> statement;
    std::optional<std::pair<size_t, size_t>> proofs;
    std::map<std::pair<uint256, uint32_t>, std::pair<std::string, int64_t>> coins;
};
// The object from the bytes and a context (a pure function; the shared vector's context cases).
UniValue YugenTxToJSONCore(const CTransaction& tx, const YugenTxContext& ctx);



namespace yugen { struct LeafProofRequest; }
//! yugen_checktransfer's binding of a proof pass (rpc/yugen.cpp): txid, proof_sha256, anchor_height, reg_root,
//! tip_height, tip_hash.
void PushCheckBinding(UniValue& o, const yugen::LeafProofRequest& r, const CTransaction& tx, bool a, bool b,
                      int tipHeight, const uint256& tipHash);

#endif
