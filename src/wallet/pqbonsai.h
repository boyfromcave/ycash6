// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Bonsai keys of the wallet and their signature counters.
//
// The wallet keeps a Bonsai key in a "pqkey2" / "cpqkey2" record (role 0, its mode; CWallet::AddPQKey2) and its
// signature counter in a "pqsigcount" record (CWallet::SetPQSigCount); beta7 00-integration.md §2.6, bonsai.md §4.3.
// The functions below are the calls the wallet (IN-8) makes into Bonsai (BZ-4). Each does nothing while
// pq::BonsaiBuilt() is false: a feature that is not built writes nothing and reads nothing.

#ifndef YCASH_WALLET_PQBONSAI_H
#define YCASH_WALLET_PQBONSAI_H

#include "pqkey.h"

#include <cstdint>
#include <optional>
#include <ostream>
#include <string>

class CWallet;

/**
 * Rebuild the signing key of a Bonsai key (scheme 3) in `mode` (PQKEY2_MODE_*) from its 60-byte seed, at `index`.
 * The wallet checks the result against the record's id and public key. False while this node has no Bonsai signer.
 */
bool SetPQBonsaiKey(CPQKey& key, uint8_t mode, const CPQKey::Secret& seed, uint32_t index);

/**
 * getnewaddress "pqbonsai": derive the wallet's next Bonsai key in `mode` and store it (CWallet::AddPQKey2, role 0).
 * The caller has refused the call while Bonsai is not usable at the next block. False, with `error`, on any failure.
 */
bool GetNewPQBonsaiKey(CWallet& wallet, uint8_t mode, CPQKeyID& idOut, std::string& error);

/** The Bonsai look-ahead of a wallet restored from its seed (CWallet::TopUpPQKeys calls it). cs_wallet held. */
void TopUpPQBonsaiKeys(CWallet& wallet);

/** A Bonsai key of this wallet is paid or spent on the chain (CWallet::MarkPQKeyUsed calls it). cs_wallet held. */
void NotePQBonsaiKeyUsed(CWallet& wallet, const CPQKeyID& id);

/**
 * z_exportwallet: write the wallet's Bonsai keys and signature counters. True when this build exports them (z_exportwallet
 * then writes no warning about them); false when it has no Bonsai. cs_main and cs_wallet held, wallet unlocked.
 */
bool ExportPQBonsai(const CWallet& wallet, std::ostream& file);

/**
 * z_importwallet (each line of the file) and z_importpqkey (its argument): nothing when `line` is not a Bonsai key;
 * true when it was imported or was already present (`idOut` set when given); false when it is one and is refused.
 * Lowers nTimeBegin to the key's creation time (the rescan's start). cs_main and cs_wallet held, wallet unlocked.
 */
std::optional<bool> ImportPQBonsai(CWallet& wallet, const std::string& line, int64_t& nTimeBegin, CPQKeyID* idOut = nullptr);

#endif // YCASH_WALLET_PQBONSAI_H
