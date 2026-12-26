// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Falcon multisig policies and co-signer keys of the wallet (beta7 MS-6a).
//
// The wallet keeps a policy in a "pqmultisig" record, by policy hash (CWallet::AddPQMultisigPolicy), and watches its
// script (TX_PQMULTISIG, watch-only: never in the spendable balance). It keeps a co-signer key in a "pqkey2" /
// "cpqkey2" record with role 1 (CWallet::AddPQKey2), never as "pqkey", so a co-signer key never moves the receive
// counter, here or in 6.25.0-beta6 (beta7 00-integration.md §2.6). Rules: sections 4.1 to 4.3 of
// docs/plans/yellowback-pq-multisig-spec.md in the workspace repository.
//
// Co-signer keys have a derivation of their own (spec 4.1):
//   seed = HKDF-SHA256(IKM = the wallet seed, salt = "", L = 48, info = "Ycash PQ multisig key" || 0x02 || index:4 BE)
// with an index of their own from 0. `next` is the number of co-signer keys handed out (pqmultisig_newkey, or found
// by pqmultisig_import's key search, or paid on the chain). An unlocked wallet holds the keys 0 .. next + 19, so a
// rescan finds coins somebody paid to one of them. `next` is kept in a "pqissued" record under the reserved byte
// PQ_COSIGNER_ISSUED (a scheme byte no wallet uses; 6.25.0-beta6 loads it into its issued map and never reads it).

#ifndef YCASH_WALLET_PQMULTISIG_H
#define YCASH_WALLET_PQMULTISIG_H

#include "pqkey.h"
#include "script/pqmultisig.h"
#include "script/script.h"
#include "uint256.h"

#include <cstdint>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

class CWallet;

/** The HKDF info label of co-signer keys (spec 4.1). */
static const char PQ_COSIGNER_INFO[] = "Ycash PQ multisig key";
/** How many co-signer keys past `next` an unlocked wallet holds. */
static const uint32_t PQ_COSIGNER_LOOKAHEAD = 20;
/** The "pqissued" key byte of the co-signer counter `next`. */
static const uint8_t PQ_COSIGNER_ISSUED = 0x82;
/** pqmultisig_import's keysearch: the default and the most (spec 4.3). */
static const int64_t PQ_KEYSEARCH_DEFAULT = 100;
static const int64_t PQ_KEYSEARCH_MAX = 10000;

/** The keygen seed of co-signer key `index` (48 bytes), from the wallet's raw seed. */
CPQKey::Secret DerivePQCosignerSeed(const unsigned char* hdSeed, size_t hdSeedLen, uint32_t index);

/** The number of co-signer keys handed out (`next`). cs_wallet held. */
uint32_t PQCosignerIssued(const CWallet& wallet);

/**
 * Hold the co-signer keys 0 .. next + PQ_COSIGNER_LOOKAHEAD - 1 of this wallet's seed. Nothing while the wallet is
 * locked, has no seed, or the node has no Falcon multisig forms (PQMultisigFormsBuilt). From CWallet::TopUpPQKeys.
 */
void TopUpPQCosignerKeys(CWallet& wallet);

/** A co-signer key of this wallet's seed received coins: it counts as handed out. From CWallet::MarkPQKeyUsed. */
void NotePQCosignerKeyUsed(CWallet& wallet, const CPQKeyID& id);

/**
 * pqmultisig_newkey: the co-signer key at `next`, stored (pqkey2, role 1) and counted as handed out. False with
 * `error` set for a locked wallet or one without a seed. cs_wallet held.
 */
bool GetNewPQCosignerKey(CWallet& wallet, CPQKeyID& idOut, uint32_t& indexOut, std::string& error);

/** The keys of a policy (by place in the policy) that this wallet can sign with. */
std::vector<size_t> PQMultisigWalletSeats(const CWallet& wallet, const PQMultisigPolicy& policy);

/**
 * pqmultisig_import's key search (spec 4.1): derive the co-signer keys from 0 up to next + count - 1 and store each one
 * that holds a seat of `policy`; each found key counts as handed out. Returns the number found. The wallet must be
 * unlocked and have a seed (false otherwise). cs_wallet held.
 */
bool SearchPQCosignerSeats(CWallet& wallet, const PQMultisigPolicy& policy, uint32_t count, size_t& found);

/**
 * Save a policy (k || n || keyHashes, well formed) with its label and birth height and watch its script. An existing
 * record keeps its label and birth height, unless `label` is not empty. False when the wallet cannot write it.
 * cs_wallet held.
 */
bool SavePQMultisigPolicy(CWallet& wallet, const std::vector<unsigned char>& policy, const std::string& label, int nBirthHeight);

/**
 * z_exportwallet: write the wallet's policies and co-signer keys. True when this build exports them (z_exportwallet
 * then writes no warning about them); false when it has no multisig wallet. cs_main and cs_wallet held, unlocked.
 *
 * Lines (each read back by ImportPQMultisig; older nodes skip them):
 *   pqmultisignext=<next>
 *   pqmultisigkey=2:<index>:<seed hex> <time> # addr=<sqf…>            (index "-" for a key of another seed)
 *   pqmultisig=<policy hex> <birth height> label=<label, %-encoded> # addr=<sqk…>
 */
bool ExportPQMultisig(const CWallet& wallet, std::ostream& file);

/**
 * z_importwallet, for each line of the file: nothing when `line` is not a policy or co-signer key line; true when it
 * was imported or was already present; false when it is one and is refused. Lowers nTimeBegin to the time from which
 * the chain must be scanned again. cs_main and cs_wallet held, wallet unlocked.
 */
std::optional<bool> ImportPQMultisig(CWallet& wallet, const std::string& line, int64_t& nTimeBegin);

#endif // YCASH_WALLET_PQMULTISIG_H
