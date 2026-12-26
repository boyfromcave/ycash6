// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Building and signing of Falcon multisig spends in the wallet (beta7 MS-6b): what pqmultisig_newtx and
// pqmultisig_sign do. Rules: section 4.3 of docs/plans/yellowback-pq-multisig-spec.md in the workspace repository.
// The container is pqmultisig_tx.h.

#ifndef YCASH_WALLET_PQMULTISIGSPEND_H
#define YCASH_WALLET_PQMULTISIGSPEND_H

#include "amount.h"
#include "pqmultisig_tx.h"
#include "primitives/transaction.h"

#include <optional>
#include <string>
#include <vector>

class CWallet;

/** expirydelta of pqmultisig_newtx: the default (a day at 75 seconds) and the range (spec 4.3). */
static const int PQ_MULTISIG_EXPIRY_DELTA_DEFAULT = 1152;
static const int PQ_MULTISIG_EXPIRY_DELTA_MIN = 4;
static const int PQ_MULTISIG_EXPIRY_DELTA_MAX = 34560;
/** The most inputs of one spend, whatever k: MAX_PQ_INPUTS_PER_TX. */
static const size_t PQ_MULTISIG_MAX_INPUTS = 100;
/** The policy sigops a transaction may carry (MAX_STANDARD_TX_SIGOPS) and those of one signer (pq::SIGOP_COST). */
static const size_t PQ_MULTISIG_TX_SIGOPS = 4000;
static const size_t PQ_MULTISIG_SIGNER_SIGOPS = 20;

/** The most inputs a k-of-n spend may have: min(100, floor(4000 / 20k)), the last column of spec 3.4. */
size_t PQMultisigMaxInputs(size_t k);

/** One payment of pqmultisig_newtx. */
struct PQMultisigPayment {
    CScript script;
    CAmount amount = 0;
};

/** What pqmultisig_newtx was asked for. */
struct PQMultisigSpendRequest {
    std::vector<unsigned char> policy;      // a saved policy of the wallet
    std::vector<PQMultisigPayment> payments;
    std::optional<CAmount> fee;             // nothing: the fee of spec 4.3
    int minconf = 1;
    int expirydelta = PQ_MULTISIG_EXPIRY_DELTA_DEFAULT;
    bool subtractfee = false;               // take the fee from the payments, in equal parts (the rest from the first)
    std::optional<std::vector<COutPoint>> inputs;   // nothing: the wallet chooses, largest coins first
};

/** What pqmultisig_newtx built. */
struct PQMultisigSpendResult {
    pqmultisig::Container container;
    CAmount fee = 0;
    CAmount change = 0;                     // 0: no change output
};

/**
 * The fee of a k-of-n spend with these outputs and nInputs inputs: max(PlainPQFeeRate() x size, the ZIP-317
 * conventional fee), the size with k real-size signer records in every scriptSig (spec 3.4).
 */
CAmount PQMultisigSpendFee(const PQMultisigPolicy& policy, const std::vector<unsigned char>& policyBytes,
                           size_t nInputs, const std::vector<CTxOut>& outputs, uint32_t nExpiryHeight);

/**
 * pqmultisig_newtx after its address and policy checks: the expiry, the coins, the fee, the change (the last output,
 * to the same address) and the container, every error in the order of spec 4.3. Locks the coins it takes until they
 * are spent, the tip reaches the expiry height, lockunspent frees them, or the node stops. Throws a JSON-RPC error.
 * cs_main and cs_wallet held.
 */
PQMultisigSpendResult BuildPQMultisigSpend(CWallet& wallet, const PQMultisigSpendRequest& request);

/**
 * "checked" when every input's coin is in the coin set or the mempool with the container's amount and the policy's
 * script, "unknown" when one is not found; a coin that is found and differs throws pqmultisig-amount-mismatch.
 */
std::string CheckPQMultisigAmounts(const pqmultisig::Container& c);

/**
 * pqmultisig_sign after its checks: a signer record for each key of the policy this wallet holds that has no valid
 * record yet (an invalid one of such a key is replaced; the others' are left alone). Every signature is verified
 * before it is kept. Signs every input or none. Returns the number of records added. Throws a JSON-RPC error
 * (pqmultisig-no-key, a locked wallet). cs_wallet held.
 */
size_t SignPQMultisig(CWallet& wallet, pqmultisig::Container& c);

/** Free the coin locks of pqmultisig_newtx that have ended at this tip height (from CWallet::ChainTip). */
void ReleasePQMultisigLocks(CWallet& wallet, int nTipHeight);

#endif // YCASH_WALLET_PQMULTISIGSPEND_H
