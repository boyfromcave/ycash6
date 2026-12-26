// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The wallet's calls into Falcon multisig while this node does not have it (PQMultisigBuilt() is false): each does
// nothing, as wallet/pqmultisig.h says. MS-6a replaces these bodies when it builds the feature.

#include "wallet/pqmultisig.h"

void ExportPQMultisig(const CWallet&, std::ostream&) {}

std::optional<bool> ImportPQMultisig(CWallet&, const std::string&, int64_t&)
{
    return std::nullopt;
}
