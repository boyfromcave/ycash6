// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "script/pqmultisig.h"

#include "crypto/pq/scheme.h"
#include "crypto/sha256.h"
#include "script/interpreter.h"

#include <algorithm>

typedef std::vector<unsigned char> valtype;

// A signer's stack items, deepest first: the signature with its hash type (667 bytes) and the key (897), each cut at 520.
static const size_t CHUNKS_PER_SIGNER = 4;
static const size_t CHUNK_SIZES[CHUNKS_PER_SIGNER] = {520, 147, 520, 377};

bool PQMultisigBuilt() { return true; }
static bool fPQMultisigForms = true;    // the switch (beta7 MS-3: on)
bool PQMultisigFormsBuilt() { return fPQMultisigForms; }
void SetPQMultisigFormsBuiltForTest(bool built) { fPQMultisigForms = built; }

std::optional<PQMultisigPolicy> ParsePQMultisigPolicy(const valtype& policy)
{
    const size_t HASH = pq::KEYHASH_SIZE;
    if (policy.size() < 2 + HASH) return std::nullopt;
    const size_t k = policy[0], n = policy[1];
    if (n < 1 || n > MAX_PQ_MULTISIG_KEYS || k < 1 || k > n || policy.size() != 2 + HASH * n) return std::nullopt;
    PQMultisigPolicy out;
    out.k = k;
    for (size_t i = 0; i < n; i++) {
        const auto begin = policy.begin() + 2 + HASH * i;
        const uint256 hash(valtype(begin, begin + HASH));
        // uint256's operator< compares the bytes in memory order.
        if (i > 0 && !(out.keyHashes.back() < hash)) return std::nullopt;
        out.keyHashes.push_back(hash);
    }
    return out;
}

uint256 PQMultisigPolicyHash(const valtype& policy)
{
    static const unsigned char TAG[] = {'Y', 'c', 'a', 's', 'h', 'P', 'Q', 'M', 'u', 'l', 't', 'i', 's', 'i', 'g', '1', pq::SCHEME_FN_DSA_512};
    uint256 hash;
    CSHA256().Write(TAG, sizeof(TAG)).Write(policy.data(), policy.size()).Finalize(hash.begin());
    return hash;
}

static bool Fail(ScriptError* serror, ScriptError err)
{
    if (serror) *serror = err;
    return false;
}

static valtype Join(const valtype& a, const valtype& b)
{
    valtype out(a);
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

// The order of the steps is consensus: it decides which error a spend with two faults has. The numbers are the specification's.
bool EvalPQMultisig(std::vector<valtype>& stack, const CScript& script, unsigned int flags,
                    const BaseSignatureChecker& checker, uint32_t consensusBranchId, ScriptError* serror)
{
    // 2. (chunks of k signers) policy policyHash scheme
    const size_t size = stack.size();
    if (size < 3) return Fail(serror, SCRIPT_ERR_INVALID_STACK_OPERATION);
    const valtype& vchScheme = stack[size - 1];
    const valtype& vchPolicyHash = stack[size - 2];
    const valtype& vchPolicy = stack[size - 3];

    // 3. Falcon only.
    if (vchScheme.size() != 1 || vchScheme[0] != pq::SCHEME_FN_DSA_512 || !(flags & SCRIPT_VERIFY_PQ_FALCON))
        return Fail(serror, SCRIPT_ERR_PQ_SCHEME);

    // 4.
    if (vchPolicyHash.size() != pq::KEYHASH_SIZE) return Fail(serror, SCRIPT_ERR_PQ_SIZE);

    // 5, 6.
    const std::optional<PQMultisigPolicy> policy = ParsePQMultisigPolicy(vchPolicy);
    if (!policy) return Fail(serror, SCRIPT_ERR_PQ_MULTISIG_POLICY);
    if (PQMultisigPolicyHash(vchPolicy) != uint256(vchPolicyHash)) return Fail(serror, SCRIPT_ERR_PQ_MULTISIG_HASH);

    // 7.
    const size_t nChunks = CHUNKS_PER_SIGNER * policy->k;
    if (size < 3 + nChunks) return Fail(serror, SCRIPT_ERR_INVALID_STACK_OPERATION);
    const size_t base = size - 3 - nChunks;

    // 8. All signers' chunks before any hash type.
    for (size_t i = 0; i < nChunks; i++) {
        if (stack[base + i].size() != CHUNK_SIZES[i % CHUNKS_PER_SIGNER]) return Fail(serror, SCRIPT_ERR_PQ_CHUNK);
    }

    // 9. SIGHASH_ALL only, whatever the flags say.
    for (size_t j = 0; j < policy->k; j++) {
        if (stack[base + CHUNKS_PER_SIGNER * j + 1].back() != SIGHASH_ALL) return Fail(serror, SCRIPT_ERR_SIG_HASHTYPE);
    }

    // 10. One signer at a time, the first failure ends it. `next` is the first policy position a signer may still have:
    // it keeps the signers in ascending order, so no key counts twice.
    auto next = policy->keyHashes.begin();
    for (size_t j = 0; j < policy->k; j++) {
        const valtype* const chunk = &stack[base + CHUNKS_PER_SIGNER * j];
        const valtype vchPubKey = Join(chunk[2], chunk[3]);
        next = std::find(next, policy->keyHashes.end(), pq::KeyHash(pq::SCHEME_FN_DSA_512, vchPubKey));
        if (next == policy->keyHashes.end()) return Fail(serror, SCRIPT_ERR_PQ_MULTISIG_KEY);
        ++next;
        if (!checker.CheckPQSig(pq::SCHEME_FN_DSA_512, Join(chunk[0], chunk[1]), vchPubKey, script, consensusBranchId))
            return Fail(serror, SCRIPT_ERR_PQ_MULTISIG_SIG);
    }

    // 11.
    stack.resize(base);
    stack.push_back(valtype(1, 1));
    return true;
}
