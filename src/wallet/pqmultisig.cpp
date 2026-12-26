// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The wallet's calls into Falcon multisig while the wallet has no multisig (before MS-6a): each does nothing, as
// wallet/pqmultisig.h says. MS-6a replaces these bodies.

#include "wallet/pqmultisig.h"

bool ExportPQMultisig(const CWallet&, std::ostream&)
{
    return false;
}

std::optional<bool> ImportPQMultisig(CWallet&, const std::string&, int64_t&)
{
    return std::nullopt;
}
