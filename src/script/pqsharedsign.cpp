// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Not implemented yet: nothing calls it.

#include "script/pqsharedsign.h"

bool SignPQSharedGroups(const CKeyStore&, CMutableTransaction&, const std::vector<CTxOut>&, uint32_t, unsigned int,
                        std::vector<bool>&, std::string& error)
{
    error = "shared signatures are not implemented";
    return false;
}

size_t PQGroupInputBytes(const std::vector<CScript>&) { return 0; }
