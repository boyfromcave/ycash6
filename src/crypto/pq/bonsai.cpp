// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Bonsai is not implemented yet: nothing verifies.

#include "crypto/pq/bonsai.h"

namespace pq {

bool BonsaiBuilt() { return false; }

bool BonsaiVerify(const std::vector<unsigned char>&, const uint256&, const std::vector<unsigned char>&) { return false; }

bool BonsaiKeyGen(const std::vector<unsigned char>&, BonsaiMode, std::vector<unsigned char>&) { return false; }

bool BonsaiSign(const std::vector<unsigned char>&, BonsaiMode, const uint256&, std::vector<unsigned char>& sig, std::string& error)
{
    sig.clear();
    error = "pqbonsai-not-active";
    return false;
}

} // namespace pq
