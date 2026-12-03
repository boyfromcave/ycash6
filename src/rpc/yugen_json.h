// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef YCASH_RPC_YUGEN_JSON_H
#define YCASH_RPC_YUGEN_JSON_H

#include "primitives/transaction.h"

#include <univalue.h>

// The read-only `yugen` object of a verbose Yugen transaction (getrawtransaction, decoderawtransaction,
// getblock verbosity 2; doc/yugen-node.md "The yugen object", Y-RPC-TX). `height`: the block the
// transaction is in (-1: none); `inActiveChain`: that block is on the active chain (the applied mask,
// the statement and the skipped fees are read from the pool state); `chain`: false for
// decoderawtransaction, which reads nothing beyond the bytes (no anchor height, no proof store, no
// prevout lookup). A transaction that is not Yugen gets NullUniValue.
UniValue YugenTxToJSON(const CTransaction& tx, int height, bool inActiveChain, bool chain);

#endif
