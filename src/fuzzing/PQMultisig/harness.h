// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef YCASH_FUZZING_PQMULTISIG_HARNESS_H
#define YCASH_FUZZING_PQMULTISIG_HARNESS_H

// The body of the PQMultisig fuzz target, also run by test/pq_multisig_tests.cpp. Header-only, no Boost.
//
// The input describes a stack for OP_CHECKPQMULTISIG and the changes to it, so 6,000 bytes of keys and signatures
// cost a few bytes. The keys are 20 fixed byte strings (no Falcon keys), numbered in ascending order of their hashes.
//
//   byte 0   bit 0 without PQ_FALCON, bit 1 without PQ, bit 2 STRICTENC, bit 3 MINIMALDATA, bit 4 the output has
//            another policy hash, bit 5 the opcode twice, bit 6 one item under the arguments
//   byte 1   the scheme element: 0xff empty, else the one byte
//   byte 2   k, byte 3  n: the policy's first bytes; the policy has the hashes of keys 0 .. min(n, 20) - 1
//   byte 4   the number of signers on the stack (at most 24): keys 0, 1, ..
//   byte 5   the signer the recording checker refuses, if there is one
//   then     changes of 3 bytes, at most 64: op % 8, a, b
//            0 chunk a: b (signed) bytes longer    1 hash type of signer a is b    2 signer a has key b % 20
//            3 policy: swap hashes a and b         4 policy: hash a is hash of key b % 20
//            5 policy: b (signed) bytes longer     6 output: a policy hash of b % 64 bytes
//            7 b even: chunk a is left out; b odd: a second byte in the scheme element
//
// The result (error, final stack, every call of the checker) is compared with a model of the specification, 3.3,
// written here. Negative return codes: -1 the error differs, -2 the stack or the calls differ, -3 with the checker of
// a real transaction the error differs (no signature here is valid).

#include "crypto/sha256.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/script_error.h"

#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace pq_multisig_fuzz {

typedef std::vector<unsigned char> valtype;

static const uint32_t BRANCH = 0x50515231;

inline valtype Sha(const valtype& data)
{
    valtype out(32);
    CSHA256().Write(data.data(), data.size()).Finalize(out.data());
    return out;
}

inline valtype Cat(const valtype& a, const valtype& b)
{
    valtype out(a);
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

/** (hash, key) of 20 made-up keys, in ascending order of the hashes. */
inline const std::vector<std::pair<valtype, valtype>>& Keys()
{
    static const std::vector<std::pair<valtype, valtype>> keys = [] {
        std::vector<std::pair<valtype, valtype>> out;
        for (int i = 0; i < 20; i++) {
            const valtype pk(897, (unsigned char)(0x40 + i));
            out.emplace_back(Sha(Cat({2}, pk)), pk);
        }
        std::sort(out.begin(), out.end());
        return out;
    }();
    return keys;
}

struct Call {
    uint8_t scheme;
    valtype sig, pk;
    CScript script;
    uint32_t branch;
    bool operator==(const Call& o) const
    {
        return scheme == o.scheme && sig == o.sig && pk == o.pk && script == o.script && branch == o.branch;
    }
};

/** Records each call; refuses the call with number `refuse`, from 0. */
class RecordingChecker : public BaseSignatureChecker
{
public:
    int refuse = -1;
    mutable std::vector<Call> calls;

    bool CheckPQSig(uint8_t scheme, const valtype& sig, const valtype& pk, const CScript& script, uint32_t branch) const override
    {
        calls.push_back({scheme, sig, pk, script, branch});
        return (int)calls.size() - 1 != refuse;
    }
};

struct Model {
    ScriptError err;
    std::vector<Call> calls;
    std::vector<valtype> stack;   // when err is SCRIPT_ERR_OK
};

/** Specification 3.3 for one OP_CHECKPQMULTISIG; the checker refuses call number `refuse`. */
inline Model RunModel(const std::vector<valtype>& stack, const CScript& script, unsigned int flags, int refuse)
{
    Model m;
    const auto fail = [&m](ScriptError e) { m.err = e; return m; };
    std::vector<valtype> st = stack;
    const auto pop = [&st] { const valtype top = st.back(); st.pop_back(); return top; };

    if (!(flags & SCRIPT_VERIFY_PQ)) return fail(SCRIPT_ERR_BAD_OPCODE);
    if (st.size() < 3) return fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
    const valtype scheme = pop(), policyHash = pop(), policy = pop();
    if (scheme != valtype{2} || !(flags & SCRIPT_VERIFY_PQ_FALCON)) return fail(SCRIPT_ERR_PQ_SCHEME);
    if (policyHash.size() != 32) return fail(SCRIPT_ERR_PQ_SIZE);

    std::map<valtype, int> position;   // of each key hash
    if (policy.size() < 34 || policy[1] == 0 || policy[1] > 16 || policy[0] == 0 || policy[0] > policy[1]) return fail(SCRIPT_ERR_PQ_MULTISIG_POLICY);
    const int k = policy[0], n = policy[1];
    if ((int)policy.size() != 2 + 32 * n) return fail(SCRIPT_ERR_PQ_MULTISIG_POLICY);
    for (int i = 0; i < n; i++) {
        const valtype hash(policy.begin() + 2 + 32 * i, policy.begin() + 34 + 32 * i);
        if (i > 0 && position.rbegin()->first >= hash) return fail(SCRIPT_ERR_PQ_MULTISIG_POLICY);
        position[hash] = i;
    }
    const std::string tag = "YcashPQMultisig1\x02";
    if (Sha(Cat(valtype(tag.begin(), tag.end()), policy)) != policyHash) return fail(SCRIPT_ERR_PQ_MULTISIG_HASH);

    if ((int)st.size() < 4 * k) return fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
    const std::vector<valtype> items(st.end() - 4 * k, st.end());
    st.resize(st.size() - 4 * k);
    for (int j = 0; j < k; j++) {
        if (items[4 * j].size() != 520 || items[4 * j + 1].size() != 147 || items[4 * j + 2].size() != 520 || items[4 * j + 3].size() != 377)
            return fail(SCRIPT_ERR_PQ_CHUNK);
    }
    for (int j = 0; j < k; j++) {
        if (items[4 * j + 1][146] != 1) return fail(SCRIPT_ERR_SIG_HASHTYPE);
    }
    int last = -1;
    for (int j = 0; j < k; j++) {
        const valtype pk = Cat(items[4 * j + 2], items[4 * j + 3]);
        const auto it = position.find(Sha(Cat({2}, pk)));
        if (it == position.end() || it->second <= last) return fail(SCRIPT_ERR_PQ_MULTISIG_KEY);
        last = it->second;
        m.calls.push_back({2, Cat(items[4 * j], items[4 * j + 1]), pk, script, BRANCH});
        if (j == refuse) return fail(SCRIPT_ERR_PQ_MULTISIG_SIG);
    }
    st.push_back(valtype{1});
    m.err = SCRIPT_ERR_OK;
    m.stack = st;
    return m;
}

/** On return *result is the interpreter's error, if it was reached. */
inline int Run(const std::vector<unsigned char>& data, ScriptError* result = nullptr)
{
    if (data.size() < 6) return 0;
    const uint8_t f = data[0], k = data[2], n = data[3];
    const unsigned int flags = (f & 1 ? 0 : SCRIPT_VERIFY_PQ_FALCON) | (f & 2 ? 0 : SCRIPT_VERIFY_PQ) |
                               (f & 4 ? SCRIPT_VERIFY_STRICTENC : 0) | (f & 8 ? SCRIPT_VERIFY_MINIMALDATA : 0);
    valtype scheme = data[1] == 0xff ? valtype() : valtype{data[1]};

    const auto& keys = Keys();
    std::vector<valtype> hashes;
    for (size_t i = 0; i < std::min<size_t>(n, keys.size()); i++) hashes.push_back(keys[i].first);
    const size_t signers = std::min<size_t>(data[4], 24);
    std::vector<size_t> signerKey(signers);
    std::vector<unsigned char> hashType(signers, 1);
    for (size_t j = 0; j < signers; j++) signerKey[j] = j % keys.size();
    std::map<size_t, int> longer;      // by chunk
    std::map<size_t, bool> leftOut;
    int policyLonger = 0, hashSize = 32;

    for (size_t i = 6; i + 3 <= data.size() && i < 6 + 3 * 64; i += 3) {
        const size_t a = data[i + 1];
        const uint8_t b = data[i + 2];
        switch (data[i] % 8) {
        case 0: if (signers) longer[a % (4 * signers)] = (int8_t)b; break;
        case 1: if (signers) hashType[a % signers] = b; break;
        case 2: if (signers) signerKey[a % signers] = b % keys.size(); break;
        case 3: if (!hashes.empty()) std::swap(hashes[a % hashes.size()], hashes[b % hashes.size()]); break;
        case 4: if (!hashes.empty()) hashes[a % hashes.size()] = keys[b % keys.size()].first; break;
        case 5: policyLonger = (int8_t)b; break;
        case 6: hashSize = b % 64; break;
        case 7:
            if (b & 1) scheme.push_back(b);
            else if (signers) leftOut[a % (4 * signers)] = true;
            break;
        }
    }

    std::vector<valtype> stack;
    if (f & 64) stack.push_back(valtype{7, 7});
    for (size_t j = 0; j < signers; j++) {
        valtype sig(667, (unsigned char)(0x80 + j));
        sig[666] = hashType[j];
        const valtype& pk = keys[signerKey[j]].second;
        const valtype chunks[4] = {valtype(sig.begin(), sig.begin() + 520), valtype(sig.begin() + 520, sig.end()),
                                   valtype(pk.begin(), pk.begin() + 520), valtype(pk.begin() + 520, pk.end())};
        for (size_t c = 0; c < 4; c++) {
            if (leftOut.count(4 * j + c)) continue;
            valtype chunk = chunks[c];
            if (longer.count(4 * j + c)) chunk.resize(std::max(0, (int)chunk.size() + longer[4 * j + c]), 1);
            stack.push_back(chunk);
        }
    }
    valtype policy{k, n};
    for (const valtype& h : hashes) policy = Cat(policy, h);
    policy.resize(std::max(0, (int)policy.size() + policyLonger), 0xee);
    const std::string tag = "YcashPQMultisig1\x02";
    valtype policyHash = Sha(Cat(valtype(tag.begin(), tag.end()), policy));
    if (f & 16) policyHash[31] ^= 1;
    policyHash.resize(hashSize, 0);
    stack.push_back(policy);
    stack.push_back(policyHash);
    stack.push_back(scheme);

    CScript script = CScript() << OP_NOP << OP_CHECKPQMULTISIG;
    if (f & 32) script << OP_CHECKPQMULTISIG;
    const auto expect = [&](int refuse) {
        Model m = RunModel(stack, script, flags, refuse);
        if ((f & 32) && m.err == SCRIPT_ERR_OK) m.err = SCRIPT_ERR_PQ_COUNT;
        return m;
    };

    const Model m = expect(data[5]);
    RecordingChecker checker;
    checker.refuse = data[5];
    std::vector<valtype> st = stack;
    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    const bool ok = EvalScript(st, script, flags, checker, BRANCH, &err);
    if (result) *result = err;
    if (err != m.err || ok != (err == SCRIPT_ERR_OK)) return -1;
    if (ok && st != m.stack) return -2;
    if (!(checker.calls == m.calls)) return -2;

    // No signature here verifies, so the first check fails.
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.vin.resize(1);
    mtx.vout.resize(1);
    mtx.vout[0].nValue = 0;
    const CTransaction tx(mtx);
    const PrecomputedTransactionData txdata(tx, {CTxOut(0, CScript())});
    TransactionSignatureChecker real(&tx, txdata, 0, 0);
    st = stack;
    EvalScript(st, script, flags, real, BRANCH, &err);
    return err == expect(0).err ? 0 : -3;
}

} // namespace pq_multisig_fuzz

#endif // YCASH_FUZZING_PQMULTISIG_HARNESS_H
