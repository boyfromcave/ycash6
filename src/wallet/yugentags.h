// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_WALLET_YUGENTAGS_H
#define BITCOIN_WALLET_YUGENTAGS_H

#include "keystore.h"

#include <array>
#include <cstdint>
#include <vector>

namespace yugenwallet {

//! The few hashes of the Yugen specification (§3 SHAKE256 domains) that tell which outputs of a transfer are this account's.
typedef std::array<uint8_t, 32> Hash32;

//! §4.1: the two viewing keys of account 0 that make the public tags. Erased when dropped.
struct TagKeys {
    Hash32 ovk{};   //!< ovk_view: outgoing tags
    Hash32 ivk{};   //!< ivk_req: one-time addresses
    TagKeys(const CKeyingMaterial& seed, uint8_t network);
    ~TagKeys();
    TagKeys(const TagKeys&) = delete;
    TagKeys& operator=(const TagKeys&) = delete;
};

//! §7.5: the tag of the account's `c`th own output in a period of 8,064 blocks.
std::array<uint8_t, 8> OutgoingTag(const Hash32& ovk, uint32_t period, uint32_t c);
//! §9.1: the key of one-time address `c` of `day`; the 7-byte form of its identifier is (1, LE32 day, LE16 c).
Hash32 RequestKey(const Hash32& ivk, uint32_t day, uint16_t c);
//! §7.6: the public digest of output `j` (1 or 2) of a transfer, and the tag a payment to a one-time address has there.
std::array<uint8_t, 8> OutputNonce(const Hash32& nf1, uint8_t j);
std::array<uint8_t, 6> RequestTag(const Hash32& key, const std::array<uint8_t, 8>& nonce);
//! §6: the commitment of a YEC note; empty if a field has the wrong length.
std::vector<unsigned char> NoteCommitment(uint64_t v, const std::vector<unsigned char>& auth, const std::vector<unsigned char>& nkc,
                                          const std::vector<unsigned char>& rho, const std::vector<unsigned char>& rcm);

} // namespace yugenwallet

#endif // BITCOIN_WALLET_YUGENTAGS_H
