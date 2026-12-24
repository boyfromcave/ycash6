// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef YCASH_TEST_PQ_FUZZ_HARNESS_H
#define YCASH_TEST_PQ_FUZZ_HARNESS_H

// The body of the PQScript fuzz target (src/fuzzing/PQScript/fuzz.cpp), shared with the Boost
// replay in vault_fuzz_tests.cpp so `make check` runs every seed without a fuzzing build.
// Header-only, no Boost.
//
// OP_CHECKPQSIG (docs/plans/yellowback-quantum-plan.md §4.2) is run over a stack the input
// describes compactly, so a 7,857-byte SLH-DSA signature costs a few input bytes:
//
//   byte 0   flags: bit 0 STRICTENC, bit 1 PQ_FALCON, bit 2 VAULT, bit 3 the key hash is
//            SHA256(scheme ‖ the reassembled key) (else 32 bytes of 0x5a), bits 4-5 the key-hash
//            length (0: 32, 1: 31, 2: 33, 3: 0), bit 6 the mock checker answers true,
//            bit 7 the script is OP_CHECKPQSIG OP_CHECKPQSIG (a second execution is SCRIPT_ERR_PQ_COUNT, R-B1)
//   byte 1   the scheme element: 0xff = empty, else the one byte
//   then     items of 3 bytes, bottom of the stack first: u16 LE v, fill.
//            v & 0x8000: the one-byte element {v & 0xff} (a count);
//            else an element of (v & 0x7ff) bytes, byte i = fill + i.
//   (at most 400 items; a trailing partial item is ignored)
//
// The interpreter's result (error, final stack, what the checker was asked) is compared with an
// independent model of §4.2 written here. Properties (negative return codes):
//   -1  the error differs from the model's
//   -2  the final stack, or the checker call, differs from the model's
//   -3  the real TransactionSignatureChecker (pq::Verify over a fixed transaction) disagrees with
//       the model on the error, or accepts a signature (no valid one can be built from the grammar)

#include "crypto/pq/scheme.h"
#include "hash.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/script_error.h"
#include "uint256.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

namespace pq_fuzz {

typedef std::vector<unsigned char> valtype;

class RecordingChecker : public BaseSignatureChecker
{
public:
    bool answer = false;
    mutable int calls = 0;
    mutable uint8_t scheme = 0;
    mutable valtype sig, pk;

    bool CheckPQSig(uint8_t s, const valtype& vchSig, const valtype& vchPubKey,
                    const CScript&, uint32_t) const override
    {
        calls++;
        scheme = s;
        sig = vchSig;
        pk = vchPubKey;
        return answer;
    }
};

struct Model {
    ScriptError err = SCRIPT_ERR_OK;
    bool checkerCalled = false;
    uint8_t scheme = 0;
    valtype pk, sig;
    std::vector<valtype> stack;   // the final stack when err == OK (result on top, checker answer assumed)
};

/** A count element: one byte 1..maxChunks, else 0. */
inline int ModelCount(const valtype& c, size_t len)
{
    const size_t maxChunks = len / 520 + (len % 520 ? 1 : 0);
    return (c.size() == 1 && c[0] >= 1 && c[0] <= maxChunks) ? c[0] : 0;
}

/**
 * §4.2 with the frozen error order (QUANTUM-SPEC A-7), read with plain indices from the bottom:
 * counts (both), then canonical chunks (both), then sizes (both). `top` indexes the key's count.
 */
inline bool ModelArgs(const std::vector<valtype>& st, long top, const size_t lens[2], valtype out[2],
                      long& rest, ScriptError& err)
{
    long first[2], count[2];
    long pos = top;
    for (int part = 0; part < 2; part++) {
        if (pos < 0) { err = SCRIPT_ERR_INVALID_STACK_OPERATION; return false; }
        count[part] = ModelCount(st[pos], lens[part]);
        if (count[part] == 0) { err = SCRIPT_ERR_PQ_CHUNK; return false; }
        first[part] = pos - count[part];
        if (first[part] < 0) { err = SCRIPT_ERR_INVALID_STACK_OPERATION; return false; }
        pos = first[part] - 1;
    }
    for (int part = 0; part < 2; part++) {
        for (long j = first[part]; j < first[part] + count[part]; j++) {
            const bool last = (j == first[part] + count[part] - 1);
            if (st[j].size() > 520 || (!last && st[j].size() != 520)) { err = SCRIPT_ERR_PQ_CHUNK; return false; }
        }
    }
    for (int part = 0; part < 2; part++) {
        for (long j = first[part]; j < first[part] + count[part]; j++)
            out[part].insert(out[part].end(), st[j].begin(), st[j].end());
        if (out[part].size() != lens[part]) { err = SCRIPT_ERR_PQ_SIZE; return false; }
    }
    rest = pos;   // index of the highest item left under the arguments (-1: none)
    return true;
}

inline Model RunModel(const std::vector<valtype>& st, unsigned int flags, bool answer)
{
    Model m;
    if (!(flags & SCRIPT_VERIFY_PQ)) { m.err = SCRIPT_ERR_BAD_OPCODE; return m; }
    const long n = (long)st.size();
    if (n < 2) { m.err = SCRIPT_ERR_INVALID_STACK_OPERATION; return m; }
    const valtype& sch = st[n - 1];
    if (sch.size() != 1 || (sch[0] != 1 && !(sch[0] == 2 && (flags & SCRIPT_VERIFY_PQ_FALCON)))) {
        m.err = SCRIPT_ERR_PQ_SCHEME;
        return m;
    }
    m.scheme = sch[0];
    const valtype& kh = st[n - 2];
    if (kh.size() != 32) { m.err = SCRIPT_ERR_PQ_SIZE; return m; }
    const size_t lens[2] = {m.scheme == 1 ? 32u : 897u, (m.scheme == 1 ? 7856u : 666u) + 1};
    valtype out[2];
    long rest;
    if (!ModelArgs(st, n - 3, lens, out, rest, m.err)) return m;
    m.pk = out[0];
    m.sig = out[1];
    if (flags & SCRIPT_VERIFY_STRICTENC) {
        const unsigned char ht = m.sig.back() & 0x7f;
        if (ht < 1 || ht > 3) { m.err = SCRIPT_ERR_SIG_HASHTYPE; return m; }
    }
    const uint256 h = pq::KeyHash(m.scheme, m.pk);
    const bool match = valtype(h.begin(), h.end()) == kh;
    m.checkerCalled = match;
    m.stack.assign(st.begin(), st.begin() + (rest + 1));
    m.stack.push_back(match && answer ? valtype(1, 1) : valtype());
    return m;
}

inline int RunPQScript(const std::vector<unsigned char>& data)
{
    if (data.size() < 2) return 0;
    const uint8_t f = data[0];
    unsigned int flags = 0;
    if (f & 0x01) flags |= SCRIPT_VERIFY_STRICTENC;
    if (f & 0x02) flags |= SCRIPT_VERIFY_PQ_FALCON;
    if (f & 0x04) flags |= SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_VAULT | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY;
    const bool hashRight = f & 0x08;
    const int khLenSel = (f >> 4) & 3;
    const bool answer = f & 0x40;
    const bool twice = f & 0x80;

    std::vector<valtype> stack;
    for (size_t i = 2; i + 3 <= data.size() && stack.size() < 400; i += 3) {
        const uint16_t v = (uint16_t)(data[i] | (data[i + 1] << 8));
        const uint8_t fill = data[i + 2];
        if (v & 0x8000) {
            stack.push_back(valtype(1, (unsigned char)v));
        } else {
            valtype e(v & 0x7ff);
            for (size_t k = 0; k < e.size(); k++) e[k] = (unsigned char)(fill + k);
            stack.push_back(e);
        }
    }
    const valtype scheme = data[1] == 0xff ? valtype() : valtype(1, data[1]);

    // The key hash: the right one needs the key the model reassembles from this stack.
    valtype kh(32, 0x5a);
    if (hashRight && scheme.size() == 1 && (scheme[0] == 1 || scheme[0] == 2)) {
        std::vector<valtype> probe = stack;
        probe.push_back(valtype(32, 0));
        probe.push_back(scheme);
        const Model probeModel = RunModel(probe, SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON, false);
        if (probeModel.err == SCRIPT_ERR_OK) {
            const uint256 h = pq::KeyHash(scheme[0], probeModel.pk);
            kh.assign(h.begin(), h.end());
        }
    }
    static const size_t KH_LEN[4] = {32, 31, 33, 0};
    kh.resize(KH_LEN[khLenSel], 0x5a);
    stack.push_back(kh);
    stack.push_back(scheme);

    Model m = RunModel(stack, flags, answer);
    CScript script = CScript() << OP_CHECKPQSIG;
    int expectCallsOnError = 0;   // the first check's call, when the second is the error
    if (twice) {
        // the first runs as modelled; if it succeeds, the second fails before reading the stack
        script << OP_CHECKPQSIG;
        if (m.err == SCRIPT_ERR_OK) {
            expectCallsOnError = m.checkerCalled ? 1 : 0;
            m.err = SCRIPT_ERR_PQ_COUNT;
            m.stack.clear();
        }
    }

    RecordingChecker checker;
    checker.answer = answer;
    std::vector<valtype> st = stack;
    ScriptError err;
    EvalScript(st, script, flags, checker, 0x6d5b7a31, &err);
    if (err != m.err) return -1;
    if (err == SCRIPT_ERR_OK) {
        if (st != m.stack) return -2;
        if ((checker.calls == 1) != m.checkerCalled || checker.calls > 1) return -2;
        if (checker.calls == 1 && (checker.scheme != m.scheme || checker.pk != m.pk || checker.sig != m.sig)) return -2;
    } else if (checker.calls != expectCallsOnError) {
        return -2;
    }

    // The real checker: pq::Verify on whatever the grammar built, over a fixed v4 transaction.
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.vin.resize(1);
    mtx.vout.resize(1);
    mtx.vout[0].nValue = 0;   // 6.20.0: CTransaction parses through Rust, which refuses the default -1
    const CTransaction tx(mtx);
    const PrecomputedTransactionData txdata(tx, {CTxOut(0, CScript())});
    TransactionSignatureChecker real(&tx, txdata, 0, 0);
    std::vector<valtype> st2 = stack;
    ScriptError err2;
    EvalScript(st2, script, flags, real, 0x6d5b7a31, &err2);
    if (err2 != m.err) return -3;
    if (err2 == SCRIPT_ERR_OK && st2.back() != valtype()) return -3;
    return 0;
}

// ---- Shared signatures (script/pqshared.h) ----
//
// The same input read as a transaction of up to 12 inputs, each with a coin and a scriptSig of a fixed list:
//
//   byte 0   bits 0-2: 0-3 v4, 4 v4 of the Yugen version group, 5 v3, 6 one coin is null, 7 one coin too few;
//            bit 3 STRICTENC, bit 4 without PQ, bit 5 without PQ_FALCON
//   then     one byte per input: bits 0-2 the coin (SharedCoin), bits 3-7 the scriptSig (SharedSig; above the list: empty)
//
// Signatures are fake: the checker accepts one whose first 32 bytes are the message. Roles, the shared message and the
// verdicts are compared with a model written from the contract, pair by pair. Negative return codes:
//   -11 the roles or hashSpentCoins differ    -12 the shared message differs
//   -13 a verdict differs                     -14 an input without a role is not judged as without shared signatures
//   -15 a member caused a signature check

enum SharedCoin { COIN_FALCON_A, COIN_FALCON_B, COIN_SLH, COIN_BONSAI, COIN_SCHEME_4, COIN_DATA_PUSH, COIN_P2SH, COIN_ANYONE };
enum SharedSig { SIG_OP_0 = 0, SIG_SHARED, SIG_ORDINARY, SIG_SHARED_01, SIG_ORDINARY_11, SIG_SHARED_91, SIG_SHARED_NOT_PUSH, SIG_SHARED_AGAIN, SIG_END };

/** Accepts a signature that begins with the message. */
class MessageChecker : public TransactionSignatureChecker
{
public:
    mutable int calls = 0;
    using TransactionSignatureChecker::TransactionSignatureChecker;
    bool VerifyPQSignature(uint8_t, const valtype& vchSig, const valtype&, const uint256& sighash) const override
    {
        calls++;
        return vchSig.size() >= 32 && memcmp(vchSig.data(), sighash.begin(), 32) == 0;
    }
};

inline uint256 Blake(const char* person, const valtype& data, uint32_t branch = 0)
{
    unsigned char p[16] = {};
    memcpy(p, person, strlen(person));
    if (branch) for (int i = 0; i < 4; i++) p[12 + i] = branch >> (8 * i);
    CBLAKE2bWriter w(SER_GETHASH, 0, p);
    w.write((const char*)data.data(), data.size());
    return w.GetHash();
}

inline void PutLE(valtype& b, uint64_t v, int n) { for (int i = 0; i < n; i++) b.push_back(v >> (8 * i)); }
inline void Put(valtype& b, const uint256& h) { b.insert(b.end(), h.begin(), h.end()); }
inline void PutScript(valtype& b, const CScript& s) { b.push_back(s.size()); b.insert(b.end(), s.begin(), s.end()); }   // < 253 bytes

/** The shared message of a transaction of this grammar: no shielded part but the Yugen transfer. */
inline uint256 ModelSharedDigest(const CTransaction& tx, const std::vector<CTxOut>& spent, const CScript& script, uint32_t branch, uint256& hashSpentCoins)
{
    valtype prevouts, coins, sequences, outputs, m;
    for (const CTxIn& in : tx.vin) { Put(prevouts, in.prevout.hash); PutLE(prevouts, in.prevout.n, 4); PutLE(sequences, in.nSequence, 4); }
    for (const CTxOut& o : spent) { PutLE(coins, o.nValue, 8); PutScript(coins, o.scriptPubKey); }
    for (const CTxOut& o : tx.vout) { PutLE(outputs, o.nValue, 8); PutScript(outputs, o.scriptPubKey); }
    hashSpentCoins = Blake("YcashPQSpentCoin", coins);
    PutLE(m, 0x80000004, 4);
    PutLE(m, tx.nVersionGroupId, 4);
    Put(m, Blake("ZcashPrevoutHash", prevouts));
    Put(m, hashSpentCoins);
    Put(m, Blake("ZcashSequencHash", sequences));
    Put(m, Blake("ZcashOutputsHash", outputs));
    m.insert(m.end(), 96, 0);
    PutLE(m, tx.nLockTime, 4);
    PutLE(m, tx.nExpiryHeight, 4);
    PutLE(m, 0, 8);
    if (tx.nVersionGroupId == YUGEN_VERSION_GROUP_ID) Put(m, Blake("ZcashYugenTxHash", tx.yugen.transfer));
    PutLE(m, 0x11, 4);
    PutScript(m, script);
    return Blake("YcashPQShare", m, branch);
}

inline void PushChunks(CScript& s, const valtype& data)
{
    int n = 0;
    for (size_t i = 0; i < data.size(); i += 520, n++) s << valtype(data.begin() + i, data.begin() + std::min(data.size(), i + 520));
    s << (int64_t)n;
}

/** `groups`, if given, counts the inputs whose transaction has a group. */
inline int RunPQShared(const std::vector<unsigned char>& data, int* groups = nullptr)
{
    if (data.size() < 2) return 0;
    const uint32_t branch = 0x50515231;
    const int kind = data[0] & 7;
    unsigned int flags = SCRIPT_VERIFY_P2SH;
    if (data[0] & 0x08) flags |= SCRIPT_VERIFY_STRICTENC;
    if (!(data[0] & 0x10)) flags |= SCRIPT_VERIFY_PQ;
    if (!(data[0] & 0x20)) flags |= SCRIPT_VERIFY_PQ_FALCON;

    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersion = kind == 5 ? OVERWINTER_TX_VERSION : SAPLING_TX_VERSION;
    mtx.nVersionGroupId = kind == 4 ? YUGEN_VERSION_GROUP_ID : kind == 5 ? OVERWINTER_VERSION_GROUP_ID : SAPLING_VERSION_GROUP_ID;
    if (kind == 4) mtx.yugen.transfer.assign(40, data[1]);
    mtx.nLockTime = 7;
    mtx.nExpiryHeight = 1000 + data[1];
    mtx.vout.push_back(CTxOut(5, CScript() << OP_TRUE));

    const size_t n = std::min<size_t>(data.size() - 1, 12);
    std::vector<CTxOut> spent;
    std::vector<valtype> pks;
    std::vector<int> sigs;
    std::vector<uint8_t> schemes;     // 0: not a coin that can share
    for (size_t i = 0; i < n; i++) {
        const int coin = data[1 + i] & 7, sig = data[1 + i] >> 3;
        const uint8_t scheme = coin == COIN_SLH ? 1 : coin == COIN_BONSAI ? 3 : 2;
        const valtype pk(scheme == 1 ? 32 : scheme == 3 ? 40 : 897, coin == COIN_FALCON_B ? 0xb0 : 0xa0);
        const uint256 h = pq::KeyHash(scheme, pk);
        const valtype kh(h.begin(), h.end());
        CScript spk = CScript() << kh << (int64_t)(coin == COIN_SCHEME_4 ? 4 : scheme) << OP_CHECKPQSIG;
        if (coin == COIN_DATA_PUSH) spk = CScript() << kh << valtype(1, 2) << OP_CHECKPQSIG;
        if (coin == COIN_P2SH) {
            const uint160 redeem = Hash160(spk.begin(), spk.end());
            spk = CScript() << OP_HASH160 << valtype(redeem.begin(), redeem.end()) << OP_EQUAL;
        }
        if (coin == COIN_ANYONE) spk = CScript() << OP_TRUE;
        spent.push_back(CTxOut(100 + i, spk));
        pks.push_back(pk);
        sigs.push_back(sig);
        schemes.push_back(coin <= COIN_BONSAI ? scheme : 0);
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("77"), i), CScript(), 0xfffffff0 + i));
        if (sig < SIG_END) mtx.vin[i].scriptSig = CScript() << OP_0;   // for now: not empty
    }
    const std::vector<CTxOut> all = spent;
    if (kind == 6) spent[data[1] % n].SetNull();
    if (kind == 7) spent.pop_back();

    const CTransaction unsignedTx(mtx);
    const PrecomputedTransactionData unsignedData(unsignedTx, spent);
    for (size_t i = 0; i < n; i++) {
        if (sigs[i] == SIG_OP_0 || sigs[i] >= SIG_END) continue;
        const bool ordinary = sigs[i] == SIG_ORDINARY || sigs[i] == SIG_ORDINARY_11;
        const unsigned char last = sigs[i] == SIG_SHARED_01 || sigs[i] == SIG_ORDINARY ? 0x01 : sigs[i] == SIG_SHARED_91 ? 0x91 : 0x11;
        uint256 unused;
        const uint256 msg = ordinary ? SignatureHash(all[i].scriptPubKey, unsignedTx, i, last, all[i].nValue, branch, unsignedData)
                                     : ModelSharedDigest(unsignedTx, all, all[i].scriptPubKey, branch, unused);
        valtype sig(schemes[i] == 1 ? 7856 : schemes[i] == 3 ? 7812 : 666, 0);
        memcpy(sig.data(), msg.begin(), 32);
        sig.push_back(last);
        CScript s;
        if (sigs[i] == SIG_SHARED_NOT_PUSH) s << OP_NOP;
        PushChunks(s, sig);
        PushChunks(s, pks[i]);
        mtx.vin[i].scriptSig = s;
    }
    const CTransaction tx(mtx);

    // The roles, pair by pair.
    std::vector<PQShareRole> roles(n, PQShareRole::NONE);
    bool any = false;
    for (size_t i = 0; i < n && kind < 5; i++) {
        if (!schemes[i]) continue;
        size_t lowest = n, others = 0, emptyOthers = 0;
        for (size_t j = 0; j < n; j++) {
            if (all[j].scriptPubKey != all[i].scriptPubKey) continue;
            if (lowest == n) lowest = j;
            else { others++; emptyOthers += tx.vin[j].scriptSig.empty(); }
        }
        if (others == 0 || emptyOthers != others || tx.vin[lowest].scriptSig.empty()) continue;
        roles[i] = i == lowest ? PQShareRole::LEADER : PQShareRole::MEMBER;
        any = true;
    }
    if (groups && any) ++*groups;
    PrecomputedTransactionData txdata(tx, spent), without(tx, spent);
    without.pqShared.reset();
    uint256 hashSpentCoins;
    ModelSharedDigest(tx, all, all[0].scriptPubKey, branch, hashSpentCoins);
    if (txdata.pqShared.has_value() != any) return -11;
    if (any && (txdata.pqShared->roles != roles || txdata.pqShared->hashSpentCoins != hashSpentCoins)) return -11;

    for (size_t i = 0; i < n; i++) {
        const CScript &scriptSig = tx.vin[i].scriptSig, &spk = all[i].scriptPubKey;
        const MessageChecker checker(&tx, txdata, i, all[i].nValue), old(&tx, without, i, all[i].nValue);
        ScriptError err, oldErr;
        const bool ok = VerifyScript(scriptSig, spk, flags, checker, branch, &err);
        VerifyScript(scriptSig, spk, flags, old, branch, &oldErr);
        if (ok != (err == SCRIPT_ERR_OK)) return -13;
        if (roles[i] == PQShareRole::LEADER && PQSharedDigest(tx, txdata, spk, branch) != ModelSharedDigest(tx, all, spk, branch, hashSpentCoins)) return -12;
        if (!schemes[i] || (roles[i] == PQShareRole::NONE && !scriptSig.empty())) {
            if (err != oldErr) return -14;
            if (ok && schemes[i] && sigs[i] != SIG_ORDINARY && sigs[i] != SIG_ORDINARY_11) return -14;
            continue;
        }
        if (roles[i] == PQShareRole::MEMBER && checker.calls) return -15;
        ScriptError expect;
        if (!(flags & SCRIPT_VERIFY_PQ)) expect = SCRIPT_ERR_BAD_OPCODE;
        else if (roles[i] == PQShareRole::MEMBER) expect = SCRIPT_ERR_OK;
        else if (roles[i] == PQShareRole::NONE) expect = SCRIPT_ERR_PQ_SHARED;
        else if (sigs[i] == SIG_SHARED_NOT_PUSH) expect = SCRIPT_ERR_SIG_PUSHONLY;
        else if (schemes[i] == 3 || (schemes[i] == 2 && !(flags & SCRIPT_VERIFY_PQ_FALCON))) expect = SCRIPT_ERR_PQ_SCHEME;
        else if (sigs[i] == SIG_OP_0) expect = SCRIPT_ERR_PQ_CHUNK;
        else expect = sigs[i] == SIG_SHARED || sigs[i] == SIG_SHARED_AGAIN ? SCRIPT_ERR_OK : SCRIPT_ERR_EVAL_FALSE;
        if (err != expect) return -13;
    }
    return 0;
}

} // namespace pq_fuzz

#endif // YCASH_TEST_PQ_FUZZ_HARNESS_H
