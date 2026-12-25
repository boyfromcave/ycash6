// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "policy/pqmultisigpolicy.h"

#include "crypto/pq/scheme.h"
#include "policy/pqfeatures.h"
#include "script/pqmultisig.h"

#include <algorithm>
#include <optional>

bool HasPQMultisigInput(const CTransaction& tx, const std::vector<CTxOut>& spent)
{
    return PQMultisigBuilt() && AnyInputOpcode(tx, spent, [](opcodetype op, opcodetype) { return op == OP_CHECKPQMULTISIG; });
}

/** The bytes of pushing `size` bytes of data. */
static size_t PushSize(size_t size)
{
    return size + (size < OP_PUSHDATA1 ? 1 : size <= 0xff ? 2 : 3);
}

size_t PQMultisigSpendInputSize(size_t k, size_t n)
{
    if (k < 1 || k > n || n > MAX_PQ_MULTISIG_KEYS) return 0;
    // One signer: the signature with its hash type, then the key, each cut at pq::MAX_CHUNK.
    size_t signer = 0;
    for (const size_t item : {pq::SigSize(pq::SCHEME_FN_DSA_512) + 1, pq::PubKeySize(pq::SCHEME_FN_DSA_512)}) {
        for (size_t left = item; left > 0; left -= std::min(left, pq::MAX_CHUNK))
            signer += PushSize(std::min(left, pq::MAX_CHUNK));
    }
    const size_t ss = signer * k + PushSize(2 + pq::KEYHASH_SIZE * n);
    // outpoint (36) + nSequence (4) + the scriptSig's compact size (3 above 252 bytes)
    return 40 + (ss > 252 ? 3 : 1) + ss;
}

bool IsStandardPQMultisigInput(const std::vector<std::vector<unsigned char>>& stack)
{
    if (!PQMultisigFormsBuilt() || stack.empty()) return false;
    const std::optional<PQMultisigPolicy> policy = ParsePQMultisigPolicy(stack.back());
    return policy && stack.size() == 4 * policy->k + 1;
}

size_t PQMultisigDustInputSize()
{
    return PQMultisigFormsBuilt() ? PQMultisigSpendInputSize(MAX_STANDARD_PQ_MULTISIG_K, MAX_PQ_MULTISIG_KEYS) : 0;
}

unsigned int PQMultisigOpcodeSigOps()
{
    return PQMultisigFormsBuilt() ? pq::SIGOP_COST * MAX_PQ_MULTISIG_KEYS : 0;
}

unsigned int PQMultisigInputSigOps(const CScript& scriptSig)
{
    // The data of the last push, if the scriptSig has only pushes. An OP_n leaves it empty: no policy.
    std::vector<unsigned char> last;
    opcodetype opcode;
    CScript::const_iterator pc = scriptSig.begin();
    bool pushOnly = PQMultisigFormsBuilt();
    while (pushOnly && pc < scriptSig.end())
        pushOnly = scriptSig.GetOp(pc, opcode, last) && opcode <= OP_16;
    const std::optional<PQMultisigPolicy> policy = pushOnly ? ParsePQMultisigPolicy(last) : std::nullopt;
    return policy ? pq::SIGOP_COST * policy->k : PQMultisigOpcodeSigOps();
}
