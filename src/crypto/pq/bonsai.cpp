// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Bonsai through the zpq-blake2-160 crate (src/rust/src/bonsai.rs), always with the context "YcashT".
// Not switched on: BonsaiBuilt() is false, so no script, relay or wallet path calls these yet.

#include "crypto/pq/bonsai.h"

#include "crypto/pq/scheme.h"
#include "streams.h"   // types that rust/bridge.h names
#include "support/cleanse.h"

#include <rust/bridge.h>

namespace pq {

bool BonsaiBuilt() { return false; }

bool BonsaiVerify(const std::vector<unsigned char>& pk, const uint256& msg, const std::vector<unsigned char>& sig)
{
    if (pk.size() != PubKeySize(SCHEME_BONSAI) || sig.size() != SigSize(SCHEME_BONSAI)) return false;
    return bonsai::verify({pk.data(), pk.size()}, msg.GetRawBytes(), {sig.data(), sig.size()});
}

bool BonsaiKeyGen(const std::vector<unsigned char>& seed, BonsaiMode mode, std::vector<unsigned char>& pk)
{
    pk.clear();
    std::array<uint8_t, 40> out{};
    if (seed.size() != BONSAI_SEED_SIZE || !bonsai::keygen({seed.data(), seed.size()}, (uint8_t)mode, out)) return false;
    pk.assign(out.begin(), out.end());
    return true;
}

bool BonsaiSign(const std::vector<unsigned char>& seed, BonsaiMode mode, const uint256& msg,
                std::vector<unsigned char>& sig, std::string& error)
{
    sig.assign(SigSize(SCHEME_BONSAI), 0);
    const uint8_t status = seed.size() == BONSAI_SEED_SIZE ?
        bonsai::sign({seed.data(), seed.size()}, (uint8_t)mode, msg.GetRawBytes(), {sig.data(), sig.size()}) : 1;
    if (status == 0) {
        error.clear();
        return true;
    }
    // The signer writes only a released signature. Wipe all the same before the buffer is given back.
    memory_cleanse(sig.data(), sig.size());
    sig.clear();
    error = "pqbonsai-signer-fault";
    return false;
}

} // namespace pq
