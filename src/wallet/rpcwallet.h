// Copyright (c) 2016 The Bitcoin Core developers
// Copyright (c) 2018-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_WALLET_RPCWALLET_H
#define BITCOIN_WALLET_RPCWALLET_H

#include "amount.h"
#include "script/standard.h"

#include <univalue.h>

#include <optional>
#include <set>
#include <string>

class CRPCTable;

void RegisterWalletRPCCommands(CRPCTable &tableRPC);

/** doc/yugen-bundler-first.md "Deposit tracking": follows the bundled Yugen deposits after their z_sendmany operation
 *  ended (the block, the capacity resubmission, the leaf fallback); records in <datadir>/yugen-deposits.json. */
void ThreadYugenDeposits();
/** Reads <datadir>/yugen-deposits.json (if any) and locks the open deposits' coins again; true if one is open. */
bool YugenDepositsInit();
/** The nullifiers (hex) of the account's transfers that are followed there and can still be mined. */
std::set<std::string> YugenOpenTransferNullifiers();
/** doc/yugen-bundler-first.md rule 4: submittransfer from the wallet's Yugen engine (its per-call RPC credential (valid while that engine call runs)): the
 *  transfer goes to the -yugenbundler list first and is followed as a record of kind "transfer" (yugen_depositstatus).
 *  nullopt when it is not routed (no bundler or bundler client configured, not a leaf transfer); throws a refusal. */
std::optional<UniValue> YugenEngineSubmitTransfer(const std::string& txHex);

/**
 * Refuse (RPC_INVALID_ADDRESS_OR_KEY) a payment to a post-quantum destination (sq…/tq…/rq…, D-Q-20) that the
 * next block could not accept as standard: a TX_PQPKH output before UPGRADE_PQREADY is active at the next block,
 * or a scheme-2 (FN-DSA-512) one before IsPQFalconActive (quantum spec A-1). No-op for any other destination.
 * Needs cs_main.
 */
void EnsurePQRecipientPayable(const CTxDestination& dest);

/** The name RPC results print beside a post-quantum scheme number: 1 "SLH-DSA-SHA2-128s", 2 "FN-DSA-512". */
std::string PQSchemeName(uint8_t scheme);

/** Beta2: the output scripts at which the Yellowback index holds a YED token of this wallet (the wallet's YED holder
 *  keys, ECC or post-quantum): what "yed_holder" marks in listreceivedbyaddress, validateaddress and listaddresses.
 *  Read from the outpoints the Yellowback wallet layer holds locked, each looked up in the index (GetToken). Empty
 *  where Yellowback is not live or while its index is unhealthy. Takes cs_wallet, then cs_yellowback (N25). */
std::set<CScript> YedHolderScripts();

/**
 * beta2 D-2, D-6 (reverses quantum spec A-15): refuse a post-quantum from address of z_sendmany / z_mergetoaddress
 * that this wallet cannot spend now: before UPGRADE_PQREADY is active at the next block, a scheme-2 (FN-DSA-512)
 * one before IsPQFalconActive, a key this wallet does not hold, or a locked wallet. No-op for any other
 * destination. Needs cs_main and pwalletMain->cs_wallet.
 */
void EnsurePQSourceSpendable(const CTxDestination& dest);

/**
 * Refuse (RPC_INVALID_PARAMETER) an amount to a post-quantum destination below its dust threshold, priced on the
 * real spend size of its scheme (GetPQDustThreshold), before a transaction is built. No-op for any other destination.
 */
void EnsurePQAmountNotDust(const CTxDestination& dest, CAmount amount);

#endif //BITCOIN_WALLET_RPCWALLET_H
