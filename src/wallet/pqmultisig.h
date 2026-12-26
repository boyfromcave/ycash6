// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Falcon multisig policies and co-signer keys of the wallet.
//
// The wallet keeps a policy in a "pqmultisig" record, by policy hash (CWallet::AddPQMultisigPolicy), and a co-signer
// key in a "pqkey2" / "cpqkey2" record with role 1 (CWallet::AddPQKey2), never as "pqkey": beta7 00-integration.md
// §2.6, falcon-multisig.md §4.1, §4.2. The functions below are the calls the wallet (IN-8) makes into multisig
// (MS-6a). Until the wallet has multisig (MS-6a), each does nothing: a feature that is not built writes nothing.

#ifndef YCASH_WALLET_PQMULTISIG_H
#define YCASH_WALLET_PQMULTISIG_H

#include <cstdint>
#include <optional>
#include <ostream>
#include <string>

class CWallet;

/**
 * z_exportwallet: write the wallet's policies and co-signer keys. True when this build exports them (z_exportwallet
 * then writes no warning about them); false when it has no multisig wallet. cs_main and cs_wallet held, unlocked.
 */
bool ExportPQMultisig(const CWallet& wallet, std::ostream& file);

/**
 * z_importwallet, for each line of the file: nothing when `line` is not a policy or co-signer key line; true when it
 * was imported or was already present; false when it is one and is refused. Lowers nTimeBegin to the time from which
 * the chain must be scanned again. cs_main and cs_wallet held, wallet unlocked.
 */
std::optional<bool> ImportPQMultisig(CWallet& wallet, const std::string& line, int64_t& nTimeBegin);

#endif // YCASH_WALLET_PQMULTISIG_H
