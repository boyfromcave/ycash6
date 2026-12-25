// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef YCASH_FUZZING_PQBONSAI_HARNESS_H
#define YCASH_FUZZING_PQBONSAI_HARNESS_H

// The body of the PQBonsai fuzz target, also run by test/pq_bonsai_rule_tests.cpp. Header-only, no Boost.
//
// The input describes the stack of one OP_CHECKPQSIG of scheme 0x03 and the changes to it. The stack starts as a
// valid spend: one fixed key, and the signature that the node's own signer makes for the script, the hash type and
// the PQREADY branch ID. So 7,900 bytes cost a few, and a fuzzer reaches the verifier with a signature that verifies.
//
//   byte 0   bit 0 without PQ_BONSAI, bit 1 without PQ, bit 2 STRICTENC, bit 3 MINIMALDATA, bit 4 without PQ_FALCON,
//            bit 5 the check twice, bit 6 the check in a branch that is not taken, bit 7 verified under the Vault branch ID
//   byte 1   the scheme element: 0xff empty, else the one byte. bit 0 of byte 3: pushed as data (01 nn), not as OP_n
//   byte 2   the hash type the spend is signed for
//   byte 3   bit 0 as above; bit 1 one item under the arguments
//   then     changes of 3 bytes, at most 32: op % 8, a, b. An item is a chunk or a count; 19 at the start.
//            0 item a: bit b of byte (a * 7 + b) flipped     1 item a: b (signed) bytes longer
//            2 item a left out                               3 item a twice
//            4 the count of the signature (a even) or of the key (a odd) is b, 0xff empty
//            5 the key hash of the output: b % 4 = 0 31 bytes, 1 33 bytes, 2 bit a flipped, 3 of the key now on the stack
//            6 the hash type byte is b (the signature stays)
//            7 a second byte in the scheme element
//
// The result (error, final stack) is compared with the rule as written here (quantum spec 2.1a; plan beta7, Bonsai 4.2):
// without pq::BonsaiBuilt() or without bit 14 an executed check of scheme 3 is SCRIPT_ERR_PQ_SCHEME; a signature is
// valid exactly when it is the signer's own for that script, hash type and branch ID.
// This model is narrower than the rule: consensus also accepts signatures that the signer never makes (another
// counter in a layer: the vector rows second-counter, second-counter-layer-1, -layer-2). An input here changes at
// most 32 bits of the signer's signature and cannot reach one; an input that did would be reported as error -2.
// The spend carries the signer's signature whatever key hash the output holds, so that the comparison of the key
// hash alone decides such an input.
// Negative return codes: -1 the error differs, -2 the final stack differs, -3 a scheme-3 check passed without bit 14
// or without the build switch, -4 the signer or the key generation failed.

#include "crypto/pq/bonsai.h"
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

namespace pq_bonsai_fuzz {

typedef std::vector<unsigned char> valtype;

static const uint32_t PQREADY_BRANCH = 0x50515231, VAULT_BRANCH = 0x6d5b7a31;
static const CAmount AMOUNT = 123456789;
static const size_t PK = 40, SIG = 7812, CHUNK = 520;   // the lengths as the specification gives them

inline valtype Sha(const valtype& data)
{
    valtype out(32);
    CSHA256().Write(data.data(), data.size()).Finalize(out.data());
    return out;
}

inline const valtype& Seed()
{
    static const valtype seed = [] {
        valtype s(pq::BONSAI_SEED_SIZE);
        for (size_t i = 0; i < s.size(); i++) s[i] = (unsigned char)(0xb0 + i);
        return s;
    }();
    return seed;
}

/** The fixed key; empty when the key generation failed. */
inline const valtype& Key()
{
    static const valtype pk = [] {
        valtype out;
        if (!pq::BonsaiKeyGen(Seed(), pq::BonsaiMode::REGULAR, out)) out.clear();
        return out;
    }();
    return pk;
}

inline const CTransaction& Tx()
{
    static const CTransaction tx = [] {
        CMutableTransaction m;
        m.fOverwintered = true;
        m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
        m.nVersion = SAPLING_TX_VERSION;
        m.vin.resize(1);
        m.vin[0].prevout = COutPoint(uint256S("b0"), 3);
        m.vout.push_back(CTxOut(AMOUNT - 1000, CScript() << OP_TRUE));
        return CTransaction(m);
    }();
    return tx;
}

/** The signer's signature of the spend under `script`, `hashType` and `branch`; empty when the signer failed. Kept. */
inline valtype Signature(const CScript& script, uint8_t hashType, uint32_t branch)
{
    static std::map<std::pair<valtype, std::pair<uint8_t, uint32_t>>, valtype> made;
    const auto key = std::make_pair(valtype(script.begin(), script.end()), std::make_pair(hashType, branch));
    const auto it = made.find(key);
    if (it != made.end()) return it->second;
    valtype sig;
    try {
        const PrecomputedTransactionData txdata(Tx(), {CTxOut(AMOUNT, script)});
        const uint256 digest = SignatureHash(script, Tx(), 0, hashType, AMOUNT, branch, txdata);
        std::string error;
        if (!pq::BonsaiSign(Seed(), pq::BonsaiMode::REGULAR, digest, sig, error)) sig.clear();
    } catch (const std::logic_error&) {
        sig.clear();   // no digest for this hash type: no signature verifies
    }
    if (made.size() < 4096) made[key] = sig;
    return sig;
}

struct Outcome {
    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    std::vector<valtype> stack;   // when err is SCRIPT_ERR_OK
    bool valid = false;           // the check was reached and pushed true
};

/** One executed <keyHash> <scheme> OP_CHECKPQSIG over `stack` (the two script pushes not yet on it). */
inline Outcome Rule(std::vector<valtype> st, const valtype& keyHash, const valtype& scheme, const CScript& script, unsigned int flags, uint32_t branch)
{
    Outcome o;
    const auto fail = [&o](ScriptError e) { o.err = e; return o; };
    if (!(flags & SCRIPT_VERIFY_PQ)) return fail(SCRIPT_ERR_BAD_OPCODE);
    if (scheme.size() != 1 || scheme[0] < 1 || scheme[0] > 3) return fail(SCRIPT_ERR_PQ_SCHEME);
    if (scheme[0] == 2 && !(flags & SCRIPT_VERIFY_PQ_FALCON)) return fail(SCRIPT_ERR_PQ_SCHEME);
    if (scheme[0] == 3 && (!(flags & SCRIPT_VERIFY_PQ_BONSAI) || !pq::BonsaiBuilt())) return fail(SCRIPT_ERR_PQ_SCHEME);
    if (keyHash.size() != 32) return fail(SCRIPT_ERR_PQ_SIZE);
    static const size_t pkSize[4] = {0, 32, 897, 40}, sigSize[4] = {0, 7856, 666, 7812};
    const size_t lens[2] = {pkSize[scheme[0]], sigSize[scheme[0]] + 1};
    valtype parts[2];
    std::vector<std::vector<valtype>> chunks(2);
    // The key's count and chunks are on top, the signature's under them. Counts first, then the chunk sizes.
    for (int part = 0; part < 2; part++) {
        if (st.empty()) return fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
        const valtype count = st.back();
        st.pop_back();
        if (count.size() != 1 || count[0] < 1 || count[0] > (lens[part] + CHUNK - 1) / CHUNK) return fail(SCRIPT_ERR_PQ_CHUNK);
        if (st.size() < count[0]) return fail(SCRIPT_ERR_INVALID_STACK_OPERATION);
        chunks[part].assign(st.end() - count[0], st.end());
        st.resize(st.size() - count[0]);
    }
    for (int part = 0; part < 2; part++) {
        for (size_t k = 0; k < chunks[part].size(); k++) {
            const size_t n = chunks[part][k].size();
            if (n > CHUNK || (k + 1 < chunks[part].size() && n != CHUNK)) return fail(SCRIPT_ERR_PQ_CHUNK);
        }
    }
    for (int part = 0; part < 2; part++) {
        for (const valtype& c : chunks[part]) parts[part].insert(parts[part].end(), c.begin(), c.end());
        if (parts[part].size() != lens[part]) return fail(SCRIPT_ERR_PQ_SIZE);
    }
    const valtype& pk = parts[0];
    valtype sig = parts[1];
    const uint8_t hashType = sig.back();
    sig.pop_back();
    if ((flags & SCRIPT_VERIFY_STRICTENC) && ((hashType & 0x7f) < 1 || (hashType & 0x7f) > 3)) return fail(SCRIPT_ERR_SIG_HASHTYPE);
    valtype preimage(1, scheme[0]);
    preimage.insert(preimage.end(), pk.begin(), pk.end());
    // Only scheme 3 has a signer here: nothing made up for the other two verifies.
    o.valid = scheme[0] == 3 && Sha(preimage) == keyHash && pk == Key() && !sig.empty() && sig == Signature(script, hashType, branch);
    st.push_back(o.valid ? valtype{1} : valtype());
    o.err = SCRIPT_ERR_OK;
    o.stack = st;
    return o;
}

/** On return *result is the interpreter's outcome, if it was reached. */
inline int Run(const std::vector<unsigned char>& data, Outcome* result = nullptr)
{
    if (data.size() < 4) return 0;
    if (Key().size() != PK) return -4;
    const uint8_t f = data[0];
    const unsigned int flags = (f & 1 ? 0 : SCRIPT_VERIFY_PQ_BONSAI) | (f & 2 ? 0 : SCRIPT_VERIFY_PQ) | (f & 4 ? SCRIPT_VERIFY_STRICTENC : 0) |
                               (f & 8 ? SCRIPT_VERIFY_MINIMALDATA : 0) | (f & 16 ? 0 : SCRIPT_VERIFY_PQ_FALCON);
    const uint32_t branch = f & 128 ? VAULT_BRANCH : PQREADY_BRANCH;
    valtype scheme = data[1] == 0xff ? valtype() : valtype{data[1]};
    const bool asData = data[3] & 1;
    uint8_t hashType = data[2];

    // The changes that touch the script come first: the signature is made for the script.
    valtype keyPre(1, 3);
    keyPre.insert(keyPre.end(), Key().begin(), Key().end());
    valtype keyHash = Sha(keyPre);
    bool hashOfStack = false;
    const size_t end = std::min(data.size(), (size_t)4 + 3 * 32);
    for (size_t i = 4; i + 3 <= end; i += 3) {
        const uint8_t a = data[i + 1], b = data[i + 2];
        if (data[i] % 8 == 5) {
            hashOfStack = false;
            if (b % 4 == 0) keyHash.resize(31);
            else if (b % 4 == 1) keyHash.resize(33, 0x33);
            else if (b % 4 == 2) { if (!keyHash.empty()) keyHash[(a / 8) % keyHash.size()] ^= 1 << (a % 8); }
            else hashOfStack = true;
        } else if (data[i] % 8 == 7) {
            scheme.push_back(b);
        }
    }

    // The items without the signature, to find the key that op 5 commits to; then the script; then the signature.
    const auto build = [&](const valtype& sigWithType) {
        std::vector<valtype> items;
        for (size_t at = 0; at < sigWithType.size(); at += CHUNK)
            items.push_back(valtype(sigWithType.begin() + at, sigWithType.begin() + std::min(sigWithType.size(), at + CHUNK)));
        items.push_back(valtype{(unsigned char)items.size()});
        items.push_back(Key());
        items.push_back(valtype{1});
        size_t sigCount = items.size() - 3;   // moves with the items in front of it
        for (size_t i = 4; i + 3 <= end; i += 3) {
            const uint8_t a = data[i + 1], b = data[i + 2];
            if (items.empty()) break;
            const size_t at = a % items.size();
            switch (data[i] % 8) {
            case 0: if (!items[at].empty()) items[at][(a * 7 + b) % items[at].size()] ^= 1 << (b % 8); break;
            case 1: items[at].resize(std::max(0, (int)items[at].size() + (int8_t)b), 0x21); break;
            case 2: items.erase(items.begin() + at); if (at < sigCount) sigCount--; break;
            case 3: items.insert(items.begin() + at, items[at]); if (at <= sigCount) sigCount++; break;
            case 4: {
                const size_t which = a % 2 ? items.size() - 1 : std::min(sigCount, items.size() - 1);
                items[which] = b == 0xff ? valtype() : valtype{b};
                break;
            }
            case 6: {
                const size_t last = sigCount > 0 && sigCount <= items.size() ? sigCount - 1 : 0;
                if (!items[last].empty()) items[last].back() = b;
                break;
            }
            default: break;
            }
        }
        return items;
    };
    if (hashOfStack) {
        const std::vector<valtype> probe = build(valtype(SIG + 1, 0));
        valtype pre(1, scheme.empty() ? 3 : scheme[0]);
        if (probe.size() >= 2) pre.insert(pre.end(), probe[probe.size() - 2].begin(), probe[probe.size() - 2].end());
        keyHash = Sha(pre);
    }

    CScript check;
    check << keyHash;
    if (asData || scheme.size() != 1 || scheme[0] < 1 || scheme[0] > 16) check << scheme;   // a data push, 01 nn for one byte
    else check << CScript::EncodeOP_N(scheme[0]);
    check << OP_CHECKPQSIG;
    CScript script;
    if (f & 64) script << OP_0 << OP_IF;
    script += check;
    if (f & 32) script += check;
    if (f & 64) script << OP_ENDIF << OP_1;

    // Signed for the script wherever the scheme element is 3, also when the output holds another key hash: only the
    // comparison of the key hash then stands between the spend and a signature that verifies.
    valtype sig;
    if (scheme == valtype{3}) sig = Signature(script, hashType, PQREADY_BRANCH);
    if (sig.size() != SIG) sig.assign(SIG, 0x5a);
    sig.push_back(hashType);
    std::vector<valtype> stack = build(sig);
    if (data[3] & 2) stack.insert(stack.begin(), valtype{7, 7});

    // The rule.
    Outcome want;
    const bool minimalFails = (flags & SCRIPT_VERIFY_MINIMALDATA) && scheme.size() == 1 && ((asData && scheme[0] >= 1 && scheme[0] <= 16) || scheme[0] == 0x81);
    if (f & 64) {
        want.err = SCRIPT_ERR_OK;
        want.stack = stack;
        want.stack.push_back(valtype{1});
    } else if (minimalFails) {
        want.err = SCRIPT_ERR_MINIMALDATA;
    } else {
        want = Rule(stack, keyHash, scheme, script, flags, branch);
        // The second check: a count over one, where the opcode is known at all.
        if ((f & 32) && want.err == SCRIPT_ERR_OK) want.err = SCRIPT_ERR_PQ_COUNT;
    }

    const PrecomputedTransactionData txdata(Tx(), {CTxOut(AMOUNT, script)});
    const TransactionSignatureChecker checker(&Tx(), txdata, 0, AMOUNT);
    Outcome got;
    got.stack = stack;
    const bool ok = EvalScript(got.stack, script, flags, checker, branch, &got.err);
    got.valid = ok && !(f & 64) && !got.stack.empty() && got.stack.back() == valtype{1};
    if (result) *result = got;
    if (got.err != want.err || ok != (got.err == SCRIPT_ERR_OK)) return -1;
    if (ok && got.stack != want.stack) return -2;
    if (got.valid && !(f & 32) && scheme == valtype{3} && (!(flags & SCRIPT_VERIFY_PQ_BONSAI) || !pq::BonsaiBuilt())) return -3;
    return 0;
}

} // namespace pq_bonsai_fuzz

#endif // YCASH_FUZZING_PQBONSAI_HARNESS_H
