// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Who a wallet send may pay among the post-quantum forms, at the next block (beta7 00-integration.md IN-8 step 1).
// One place for every send call (sendtoaddress, sendmany, z_sendmany, z_mergetoaddress, the atomic-swap calls), so
// that shared signatures, Falcon multisig and Bonsai meet here and not in each RPC.

#ifndef YCASH_WALLET_PQRECIPIENT_H
#define YCASH_WALLET_PQRECIPIENT_H

#include "amount.h"
#include "script/standard.h"

#include <optional>
#include <string>
#include <vector>

/** Why a payment to a post-quantum destination is refused. */
struct PQRefusal {
    enum class Kind {
        NOT_PAYABLE,   //!< the next block may not hold the output (RPC_INVALID_ADDRESS_OR_KEY)
        DUST,          //!< the amount is below the dust threshold of the output (RPC_INVALID_PARAMETER)
    };
    Kind kind;
    std::string text;
};

/**
 * The refusal of a payment of `amount` (when given) to `dest` in a transaction for the block at nNextHeight, or
 * nothing. Policy, never consensus: "usable" (IsPQFeatureUsable), not "active".
 *  - A TX_PQPKH destination (CPQKeyID): before PQREADY at nNextHeight; scheme 2 before Falcon; scheme 3 (Bonsai)
 *    while Bonsai is not usable, with the text "pq-bonsai-not-yet: …" (00-integration.md §2.4).
 *  - A Falcon multisig destination (CPQMultisigID): while multisig is not usable, "pq-multisig-not-yet: …".
 *  - Then, with an amount, the dust threshold of the output, priced on its real spend size (GetPQDustThreshold).
 * Nothing for every other destination. Reads Params() and ::minRelayTxFee; needs no lock.
 */
std::optional<PQRefusal> PQRecipientRefusal(const CTxDestination& dest, std::optional<CAmount> amount, int nNextHeight);

/** The dust part of PQRecipientRefusal alone (no height): nothing for a destination that is not post-quantum. */
std::optional<PQRefusal> PQAmountDustRefusal(const CTxDestination& dest, CAmount amount);

/** True for the destinations PQRecipientRefusal judges: CPQKeyID and CPQMultisigID. */
bool IsPQRecipientDestination(const CTxDestination& dest);

/**
 * The plain post-quantum schemes the wallet names, counts and exports, in this order: 1 and 2, and 3 (Bonsai) where
 * this node has Bonsai (pq::BonsaiBuilt()). Balance splits and listings loop over this list.
 */
std::vector<uint8_t> WalletPQSchemes();

/**
 * Throw (RPC_INVALID_ADDRESS_OR_KEY) PQRecipientRefusal's refusal of `dest` at the next block, without an amount.
 * No-op for any other destination. Needs cs_main (the tip).
 */
void EnsurePQRecipientPayable(const CTxDestination& dest);

/**
 * Throw (RPC_INVALID_PARAMETER) when `amount` to a post-quantum destination is below its dust threshold, before a
 * transaction is built. No-op for any other destination.
 */
void EnsurePQAmountNotDust(const CTxDestination& dest, CAmount amount);

#endif // YCASH_WALLET_PQRECIPIENT_H
