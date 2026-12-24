// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Bonsai, OP_CHECKPQSIG scheme 0x03: 40-byte public key, 7,812-byte signature, context "YcashT".
// BonsaiVerify is consensus code. Key generation and signing are for the wallet only.

#ifndef YCASH_CRYPTO_PQ_BONSAI_H
#define YCASH_CRYPTO_PQ_BONSAI_H

#include "uint256.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pq {

static const size_t BONSAI_SEED_SIZE = 60;   // 40 bytes secret, 20 bytes public seed

// Part of the key: one seed gives another public key in each mode.
enum class BonsaiMode : uint8_t { REGULAR = 0, CUSTODY = 1 };   // at most 2^21 | 2^28 signatures

// True when this node has Bonsai. While false scheme 3 is SCRIPT_ERR_PQ_SCHEME with every script flag, and nothing offers it.
bool BonsaiBuilt();

// msg = the 32 bytes of the sighash in memory order, as pq::Verify. False for any other length of pk or sig.
bool BonsaiVerify(const std::vector<unsigned char>& pk, const uint256& msg, const std::vector<unsigned char>& sig);

// False for a seed that is not BONSAI_SEED_SIZE bytes.
bool BonsaiKeyGen(const std::vector<unsigned char>& seed, BonsaiMode mode, std::vector<unsigned char>& pk);

// The caller counts the signature and stores the count BEFORE it calls. On false `sig` is empty and `error` says why.
bool BonsaiSign(const std::vector<unsigned char>& seed, BonsaiMode mode, const uint256& msg,
                std::vector<unsigned char>& sig, std::string& error);

} // namespace pq

#endif // YCASH_CRYPTO_PQ_BONSAI_H
