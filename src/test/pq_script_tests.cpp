// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// OP_CHECKPQSIG (0xc2), docs/plans/yellowback-quantum-plan.md §4.1, §4.2, §4.8: the activation
// gate, the scheme registry and SCRIPT_VERIFY_PQ_FALCON, canonical chunking, exact sizes, the key
// hash, hashtypes, the failure semantics, the error order, the policy sigop count and the flag plumbing, against a mock
// checker (the real one is TransactionSignatureChecker::CheckPQSig over pq::Verify).

#include "chainparams.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "key.h"
#include "main.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/script_error.h"
#include "script/standard.h"
#include "test/data/pq_vectors.json.h"
#include "test/test_bitcoin.h"
#include "util/strencodings.h"
#include "uint256.h"
#include "util/system.h"
#include "vault/checker.h"
#include "vault/node.h"
#include "vault/template.h"
#include "valuepools.h"
#include "yugen/state.h"

#include <boost/test/unit_test.hpp>

#include <univalue.h>

#include <string>
#include <vector>

typedef std::vector<unsigned char> valtype;

namespace {

const uint32_t VAULT_BRANCH_ID = 0x6d5b7a31;
const uint8_t SLH = pq::SCHEME_SLH_DSA_SHA2_128S;
const uint8_t FALCON = pq::SCHEME_FN_DSA_512;
const unsigned int PQ_FLAGS = SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_VAULT | SCRIPT_VERIFY_PQ;
const unsigned int PQ_FALCON_FLAGS = PQ_FLAGS | SCRIPT_VERIFY_PQ_FALCON;

/** A checker whose answer the test sets, recording what the interpreter hands it. */
class MockPQChecker : public BaseSignatureChecker
{
public:
    bool ok = true;
    mutable int calls = 0;
    mutable uint8_t lastScheme = 0;
    mutable valtype lastSig, lastPubKey;
    mutable CScript lastScriptCode;
    mutable uint32_t lastBranch = 0;

    bool CheckPQSig(uint8_t scheme, const valtype& vchSig, const valtype& vchPubKey,
                    const CScript& scriptCode, uint32_t consensusBranchId) const override
    {
        calls++;
        lastScheme = scheme;
        lastSig = vchSig;
        lastPubKey = vchPubKey;
        lastScriptCode = scriptCode;
        lastBranch = consensusBranchId;
        return ok;
    }
};

/** n bytes, byte i = seed + i (so a chunk out of order or a dropped byte shows). */
valtype Pattern(size_t n, unsigned char seed)
{
    valtype v(n);
    for (size_t i = 0; i < n; i++) v[i] = (unsigned char)(seed + i * 7);
    return v;
}

/** A public key of the registry size for `scheme`. */
valtype PubKey(uint8_t scheme, unsigned char seed = 0x11) { return Pattern(pq::PubKeySize(scheme), seed); }

/** A signature of the registry size plus the hashtype byte. */
valtype Sig(uint8_t scheme, unsigned char hashType = SIGHASH_ALL, unsigned char seed = 0x22)
{
    valtype v = Pattern(pq::SigSize(scheme), seed);
    v.push_back(hashType);
    return v;
}

valtype KeyHashBytes(uint8_t scheme, const valtype& pk)
{
    const uint256 h = pq::KeyHash(scheme, pk);
    return valtype(h.begin(), h.end());
}

/** Canonical chunks of `data`: 520-byte pushes, the last one the remainder. */
std::vector<valtype> Chunks(const valtype& data)
{
    std::vector<valtype> out;
    for (size_t i = 0; i < data.size(); i += pq::MAX_CHUNK)
        out.emplace_back(data.begin() + i, data.begin() + std::min(data.size(), i + pq::MAX_CHUNK));
    return out;
}

/** Push the chunks then their count as OP_N (or as the raw element `count` when given). */
void PushSeq(CScript& s, const std::vector<valtype>& chunks, const valtype* count = nullptr)
{
    for (const valtype& c : chunks) s << c;
    if (count)
        s << *count;
    else
        s << (int64_t)chunks.size();
}

/** The scriptSig of plan §4.3: <sig_1>..<sig_s> <s> <pk_1>..<pk_p> <p>. */
CScript ScriptSig(const std::vector<valtype>& sigChunks, const std::vector<valtype>& pkChunks)
{
    CScript s;
    PushSeq(s, sigChunks);
    PushSeq(s, pkChunks);
    return s;
}

/** TX_PQPKH (plan §4.3): <keyHash:32> <schemeId> OP_CHECKPQSIG, the scheme as OP_N (MINIMALDATA). */
CScript PQPKH(const valtype& keyHash, uint8_t scheme)
{
    return CScript() << keyHash << (int64_t)scheme << OP_CHECKPQSIG;
}

CScript Cat(const CScript& a, const CScript& b)
{
    CScript s(a);
    s.insert(s.end(), b.begin(), b.end());
    return s;
}

ScriptError Eval(const CScript& script, unsigned int flags, const BaseSignatureChecker& checker,
                 std::vector<valtype>* stackOut = nullptr)
{
    std::vector<valtype> stack;
    ScriptError err;
    EvalScript(stack, script, flags, checker, VAULT_BRANCH_ID, &err);
    if (stackOut) *stackOut = stack;
    return err;
}

/** Evaluate scriptSig ‖ OP_CHECKPQSIG over a well-formed key/sig of `scheme`, the key hash right. */
ScriptError EvalGood(uint8_t scheme, unsigned int flags, const BaseSignatureChecker& checker,
                     std::vector<valtype>* stackOut = nullptr, unsigned char hashType = SIGHASH_ALL)
{
    const valtype pk = PubKey(scheme);
    CScript s = Cat(ScriptSig(Chunks(Sig(scheme, hashType)), Chunks(pk)), PQPKH(KeyHashBytes(scheme, pk), scheme));
    return Eval(s, flags, checker, stackOut);
}

bool IsTrue(const std::vector<valtype>& stack) { return stack.size() == 1 && stack[0] == valtype(1, 1); }
bool IsFalse(const std::vector<valtype>& stack) { return stack.size() == 1 && stack[0].empty(); }

CMutableTransaction SaplingTx()
{
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(uint256S("01"), 0);
    mtx.vout.resize(1);
    mtx.vout[0].nValue = 1;
    return mtx;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_script_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(pq_constants)
{
    BOOST_CHECK_EQUAL((int)OP_CHECKPQSIG, 0xc2);
    BOOST_CHECK_EQUAL(std::string(GetOpName(OP_CHECKPQSIG)), "OP_CHECKPQSIG");
    BOOST_CHECK_EQUAL(pq::MAX_CHUNK, (size_t)MAX_SCRIPT_ELEMENT_SIZE);
    BOOST_CHECK_EQUAL(pq::KEYHASH_SIZE, 32U);
    BOOST_CHECK_EQUAL(pq::SIGOP_COST, 20U);
    BOOST_CHECK_EQUAL(pq::PubKeySize(SLH), 32U);
    BOOST_CHECK_EQUAL(pq::SigSize(SLH), 7856U);
    BOOST_CHECK_EQUAL(pq::PubKeySize(FALCON), 897U);
    BOOST_CHECK_EQUAL(pq::SigSize(FALCON), 666U);
    // The chunk counts of plan §4.2: SLH-DSA p=1, s=16 (15x520 + 57); Falcon p=2 (520+377), s=2 (520+147).
    BOOST_CHECK_EQUAL(Chunks(PubKey(SLH)).size(), 1U);
    BOOST_CHECK_EQUAL(Chunks(Sig(SLH)).size(), 16U);
    BOOST_CHECK_EQUAL(Chunks(Sig(SLH)).back().size(), 57U);
    BOOST_CHECK_EQUAL(Chunks(PubKey(FALCON)).size(), 2U);
    BOOST_CHECK_EQUAL(Chunks(PubKey(FALCON)).back().size(), 377U);
    BOOST_CHECK_EQUAL(Chunks(Sig(FALCON)).size(), 2U);
    BOOST_CHECK_EQUAL(Chunks(Sig(FALCON)).back().size(), 147U);
    // The flag is its own bit.
    BOOST_CHECK_EQUAL(SCRIPT_VERIFY_PQ_FALCON & (STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_VAULT | SCRIPT_VERIFY_PQ), 0U);
    BOOST_CHECK_EQUAL(SCRIPT_VERIFY_PQ & (STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_VAULT | SCRIPT_VERIFY_PQ_FALCON), 0U);
    for (ScriptError e : {SCRIPT_ERR_PQ_SCHEME, SCRIPT_ERR_PQ_CHUNK, SCRIPT_ERR_PQ_SIZE, SCRIPT_ERR_PQ_COUNT})
        BOOST_CHECK(std::string(ScriptErrorString(e)) != "unknown error");
    // SHA256(scheme || pk): the scheme byte is bound into the hash.
    const valtype pk = PubKey(SLH);
    BOOST_CHECK(pq::KeyHash(SLH, pk) != pq::KeyHash(FALCON, pk));
    // The TX_PQPKH shape with the scheme as OP_N is 35 bytes.
    BOOST_CHECK_EQUAL(PQPKH(KeyHashBytes(SLH, pk), SLH).size(), 35U);
}

BOOST_AUTO_TEST_CASE(pq_pre_activation_bad_opcode)
{
    MockPQChecker checker;
    for (unsigned int flags : {0U, (unsigned int)SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY,
                               (unsigned int)SCRIPT_VERIFY_CHECKSEQUENCEVERIFY, STANDARD_SCRIPT_VERIFY_FLAGS,
                               (unsigned int)SCRIPT_VERIFY_PQ_FALCON}) {
        BOOST_CHECK_EQUAL(EvalGood(SLH, flags, checker), SCRIPT_ERR_BAD_OPCODE);
        BOOST_CHECK_EQUAL(Eval(CScript() << OP_CHECKPQSIG, flags, checker), SCRIPT_ERR_BAD_OPCODE);
        // Unexecuted, it is skipped, as any unknown byte is today.
        std::vector<valtype> stack;
        BOOST_CHECK_EQUAL(Eval(CScript() << OP_0 << OP_IF << OP_CHECKPQSIG << OP_ENDIF << OP_1, flags, checker, &stack), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(stack.size(), 1U);
    }
    BOOST_CHECK_EQUAL(checker.calls, 0);
    // With the vault flag it is an opcode (an empty stack is now a stack error, not BAD_OPCODE);
    // 0xc4 and up stay BAD_OPCODE (0xc3: pq_multisig_tests).
    BOOST_CHECK_EQUAL(Eval(CScript() << OP_CHECKPQSIG, PQ_FLAGS, checker), SCRIPT_ERR_INVALID_STACK_OPERATION);
    for (int op = 0xc4; op <= 0xc8; op++)
        BOOST_CHECK_EQUAL(Eval(CScript() << (opcodetype)op, PQ_FALCON_FLAGS, checker), SCRIPT_ERR_BAD_OPCODE);
}

BOOST_AUTO_TEST_CASE(pq_good_shapes)
{
    // SLH-DSA: the interpreter reassembles exactly the key and the signature, in push order,
    // hands the checker the scheme, the executing script and the branch, and leaves one true.
    {
        MockPQChecker checker;
        const valtype pk = PubKey(SLH);
        const valtype sig = Sig(SLH);
        const CScript spk = PQPKH(KeyHashBytes(SLH, pk), SLH);
        const CScript s = Cat(ScriptSig(Chunks(sig), Chunks(pk)), spk);
        std::vector<valtype> stack;
        BOOST_CHECK_EQUAL(Eval(s, PQ_FLAGS, checker, &stack), SCRIPT_ERR_OK);
        BOOST_CHECK(IsTrue(stack));
        BOOST_CHECK_EQUAL(checker.calls, 1);
        BOOST_CHECK_EQUAL(checker.lastScheme, SLH);
        BOOST_CHECK(checker.lastPubKey == pk);
        BOOST_CHECK(checker.lastSig == sig);
        BOOST_CHECK(checker.lastScriptCode == s);
        BOOST_CHECK_EQUAL(checker.lastBranch, VAULT_BRANCH_ID);

        // Through VerifyScript (scriptSig, then the scriptPubKey) under the standard flags.
        BOOST_CHECK_EQUAL(checker.calls, 1);
        ScriptError err;
        BOOST_CHECK(VerifyScript(ScriptSig(Chunks(sig), Chunks(pk)), spk, STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FLAGS,
                                 checker, VAULT_BRANCH_ID, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
        BOOST_CHECK(checker.lastScriptCode == spk);
    }
    // Falcon, with the flag.
    {
        MockPQChecker checker;
        std::vector<valtype> stack;
        BOOST_CHECK_EQUAL(EvalGood(FALCON, PQ_FALCON_FLAGS, checker, &stack), SCRIPT_ERR_OK);
        BOOST_CHECK(IsTrue(stack));
        BOOST_CHECK_EQUAL(checker.lastScheme, FALCON);
        BOOST_CHECK(checker.lastPubKey == PubKey(FALCON));
        BOOST_CHECK(checker.lastSig == Sig(FALCON));
    }
    // Items under the arguments are left alone.
    {
        MockPQChecker checker;
        const valtype pk = PubKey(SLH);
        CScript s = CScript() << valtype{0xaa, 0xbb};
        s = Cat(s, Cat(ScriptSig(Chunks(Sig(SLH)), Chunks(pk)), PQPKH(KeyHashBytes(SLH, pk), SLH)));
        std::vector<valtype> stack;
        BOOST_CHECK_EQUAL(Eval(s, PQ_FLAGS, checker, &stack), SCRIPT_ERR_OK);
        BOOST_REQUIRE_EQUAL(stack.size(), 2U);
        BOOST_CHECK(stack[0] == (valtype{0xaa, 0xbb}));
        BOOST_CHECK(stack[1] == valtype(1, 1));
    }
    // The scheme pushed as a one-byte data push (not OP_N) is the same element and works without
    // MINIMALDATA; with it, the push itself fails (a template must use OP_1 / OP_2).
    {
        MockPQChecker checker;
        const valtype pk = PubKey(SLH);
        const CScript spk = CScript() << KeyHashBytes(SLH, pk) << valtype(1, SLH) << OP_CHECKPQSIG;
        BOOST_CHECK_EQUAL(spk.size(), 36U);
        const CScript s = Cat(ScriptSig(Chunks(Sig(SLH)), Chunks(pk)), spk);
        BOOST_CHECK_EQUAL(Eval(s, PQ_FLAGS, checker), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(Eval(s, PQ_FLAGS | SCRIPT_VERIFY_MINIMALDATA, checker), SCRIPT_ERR_MINIMALDATA);
    }
}

BOOST_AUTO_TEST_CASE(pq_scheme_errors)
{
    MockPQChecker checker;
    const valtype pk = PubKey(SLH);
    const CScript ss = ScriptSig(Chunks(Sig(SLH)), Chunks(pk));
    const valtype kh = KeyHashBytes(SLH, pk);
    auto withScheme = [&](const valtype& scheme) {
        return Cat(ss, CScript() << kh << scheme << OP_CHECKPQSIG);
    };
    for (const valtype& bad : {valtype{}, valtype{0x00}, valtype{0x03}, valtype{0x7f}, valtype{0x81}, valtype{0xff},
                               valtype{0x01, 0x00}, valtype{0x02, 0x00}, valtype{0x00, 0x01}})
        BOOST_CHECK_EQUAL(Eval(withScheme(bad), PQ_FALCON_FLAGS, checker), SCRIPT_ERR_PQ_SCHEME);
    // Falcon without SCRIPT_VERIFY_PQ_FALCON is an unknown scheme, whatever the stack below.
    BOOST_CHECK_EQUAL(EvalGood(FALCON, PQ_FLAGS, checker), SCRIPT_ERR_PQ_SCHEME);
    BOOST_CHECK_EQUAL(EvalGood(FALCON, PQ_FLAGS | STANDARD_SCRIPT_VERIFY_FLAGS, checker), SCRIPT_ERR_PQ_SCHEME);
    BOOST_CHECK_EQUAL(Eval(CScript() << kh << OP_2 << OP_CHECKPQSIG, PQ_FLAGS, checker), SCRIPT_ERR_PQ_SCHEME);
    BOOST_CHECK_EQUAL(checker.calls, 0);
    // The flag admits only 0x02: SLH-DSA is active either way.
    BOOST_CHECK_EQUAL(EvalGood(SLH, PQ_FLAGS, checker), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(EvalGood(SLH, PQ_FALCON_FLAGS, checker), SCRIPT_ERR_OK);
    // Too few items for the scheme and the key hash.
    BOOST_CHECK_EQUAL(Eval(CScript() << OP_1 << OP_CHECKPQSIG, PQ_FLAGS, checker), SCRIPT_ERR_INVALID_STACK_OPERATION);
}

BOOST_AUTO_TEST_CASE(pq_keyhash_size)
{
    MockPQChecker checker;
    const valtype pk = PubKey(SLH);
    const CScript ss = ScriptSig(Chunks(Sig(SLH)), Chunks(pk));
    valtype kh = KeyHashBytes(SLH, pk);
    for (size_t n : {0, 1, 20, 31, 33, 64}) {
        valtype bad = kh;
        bad.resize(n, 0x00);
        BOOST_CHECK_EQUAL(Eval(Cat(ss, PQPKH(bad, SLH)), PQ_FLAGS, checker), SCRIPT_ERR_PQ_SIZE);
    }
    // The key hash is checked before the count below it.
    BOOST_CHECK_EQUAL(Eval(CScript() << valtype(31, 1) << OP_1 << OP_CHECKPQSIG, PQ_FLAGS, checker), SCRIPT_ERR_PQ_SIZE);
    BOOST_CHECK_EQUAL(Eval(CScript() << kh << OP_1 << OP_CHECKPQSIG, PQ_FLAGS, checker), SCRIPT_ERR_INVALID_STACK_OPERATION);
    BOOST_CHECK_EQUAL(checker.calls, 0);
}

BOOST_AUTO_TEST_CASE(pq_canonical_chunking)
{
    MockPQChecker checker;
    const valtype spk_pk = PubKey(FALCON);
    const valtype kh = KeyHashBytes(FALCON, spk_pk);
    const CScript spk = PQPKH(kh, FALCON);
    const std::vector<valtype> sigChunks = Chunks(Sig(FALCON));
    const std::vector<valtype> pkChunks = Chunks(spk_pk);
    auto run = [&](const CScript& sigPart, const CScript& pkPart) {
        return Eval(Cat(Cat(sigPart, pkPart), spk), PQ_FALCON_FLAGS, checker);
    };
    auto seq = [](const std::vector<valtype>& chunks, const valtype* count = nullptr) {
        CScript s;
        PushSeq(s, chunks, count);
        return s;
    };
    const CScript goodSig = seq(sigChunks), goodPk = seq(pkChunks);
    BOOST_CHECK_EQUAL(run(goodSig, goodPk), SCRIPT_ERR_OK);

    // --- the key's count p: a minimal number 1..ceil(897/520) = 2
    for (const valtype& p : {valtype{}, valtype{0x00}, valtype{0x03}, valtype{0x10}, valtype{0x11}, valtype{0x81},
                             valtype{0xff}, valtype{0x02, 0x00}, valtype{0x01, 0x00}, valtype{0x02, 0x80}}) {
        BOOST_CHECK_EQUAL(run(goodSig, seq(pkChunks, &p)), SCRIPT_ERR_PQ_CHUNK);
    }
    // p = 1 with the whole key cannot be pushed (over 520 bytes)
    BOOST_CHECK_EQUAL(run(goodSig, CScript() << spk_pk << OP_1), SCRIPT_ERR_PUSH_SIZE);
    // p = 1 with the first chunk alone: canonical, but 520 bytes is not the key's size
    BOOST_CHECK_EQUAL(run(goodSig, CScript() << pkChunks[0] << OP_1), SCRIPT_ERR_PQ_SIZE);
    // p = 2 with a short non-last chunk (519 + 378)
    {
        std::vector<valtype> c = {valtype(spk_pk.begin(), spk_pk.begin() + 519), valtype(spk_pk.begin() + 519, spk_pk.end())};
        BOOST_CHECK_EQUAL(run(goodSig, seq(c)), SCRIPT_ERR_PQ_CHUNK);
    }
    // a key one byte long or short (the last chunk 378 / 376)
    {
        std::vector<valtype> c = pkChunks;
        c.back().push_back(0x00);
        BOOST_CHECK_EQUAL(run(goodSig, seq(c)), SCRIPT_ERR_PQ_SIZE);
        c = pkChunks;
        c.back().pop_back();
        BOOST_CHECK_EQUAL(run(goodSig, seq(c)), SCRIPT_ERR_PQ_SIZE);
    }
    // an oversize chunk is refused at the push
    {
        std::vector<valtype> c = {valtype(521, 0x01), valtype(376, 0x02)};
        BOOST_CHECK_EQUAL(run(goodSig, seq(c)), SCRIPT_ERR_PUSH_SIZE);
    }
    // p = 2 with only one item under it
    BOOST_CHECK_EQUAL(Eval(CScript() << pkChunks[1] << OP_2 << kh << OP_2 << OP_CHECKPQSIG, PQ_FALCON_FLAGS, checker),
                      SCRIPT_ERR_INVALID_STACK_OPERATION);

    // --- the signature's count s: 1..ceil(667/520) = 2
    for (const valtype& s : {valtype{}, valtype{0x00}, valtype{0x03}, valtype{0x81}, valtype{0x02, 0x00}}) {
        BOOST_CHECK_EQUAL(run(seq(sigChunks, &s), goodPk), SCRIPT_ERR_PQ_CHUNK);
    }
    {
        std::vector<valtype> c = sigChunks;
        c[0].pop_back();                                   // 519 + 147
        BOOST_CHECK_EQUAL(run(seq(c), goodPk), SCRIPT_ERR_PQ_CHUNK);
        c = sigChunks;
        c.back().push_back(SIGHASH_ALL);                   // 668 bytes
        BOOST_CHECK_EQUAL(run(seq(c), goodPk), SCRIPT_ERR_PQ_SIZE);
        c = sigChunks;
        c.back().pop_back();                               // 666 bytes: the hashtype byte is not optional
        BOOST_CHECK_EQUAL(run(seq(c), goodPk), SCRIPT_ERR_PQ_SIZE);
    }
    // no s at all: the key's chunks then nothing
    BOOST_CHECK_EQUAL(run(CScript(), goodPk), SCRIPT_ERR_INVALID_STACK_OPERATION);
    // s = 2 with one chunk under it
    BOOST_CHECK_EQUAL(run(CScript() << sigChunks[1] << OP_2, goodPk), SCRIPT_ERR_INVALID_STACK_OPERATION);
    BOOST_CHECK_EQUAL(checker.calls, 1);

    // --- SLH-DSA: p must be 1, s must be 16, the last signature chunk 57 bytes
    {
        MockPQChecker c2;
        const valtype pk = PubKey(SLH);
        const CScript spk2 = PQPKH(KeyHashBytes(SLH, pk), SLH);
        const std::vector<valtype> sc = Chunks(Sig(SLH));
        auto run2 = [&](const CScript& sigPart, const CScript& pkPart) {
            return Eval(Cat(Cat(sigPart, pkPart), spk2), PQ_FLAGS, c2);
        };
        BOOST_CHECK_EQUAL(run2(seq(sc), seq({pk})), SCRIPT_ERR_OK);
        const valtype two{0x02}, seventeen{0x11};
        BOOST_CHECK_EQUAL(run2(seq(sc), seq({valtype(pk.begin(), pk.begin() + 16), valtype(pk.begin() + 16, pk.end())}, &two)),
                          SCRIPT_ERR_PQ_CHUNK);
        BOOST_CHECK_EQUAL(run2(seq(sc), seq({valtype(31, 1)})), SCRIPT_ERR_PQ_SIZE);
        BOOST_CHECK_EQUAL(run2(seq(sc), seq({valtype(33, 1)})), SCRIPT_ERR_PQ_SIZE);
        BOOST_CHECK_EQUAL(run2(seq(sc, &seventeen), seq({pk})), SCRIPT_ERR_PQ_CHUNK);
        std::vector<valtype> c = sc;
        c.pop_back();                                      // 15 x 520 = 7800 bytes
        BOOST_CHECK_EQUAL(run2(seq(c), seq({pk})), SCRIPT_ERR_PQ_SIZE);
        c = sc;
        c[7].pop_back();                                   // a short middle chunk
        BOOST_CHECK_EQUAL(run2(seq(c), seq({pk})), SCRIPT_ERR_PQ_CHUNK);
        c = sc;                                            // the 57 bytes split as 56 + 1: s = 17
        c.back().pop_back();
        c.push_back(valtype(1, SIGHASH_ALL));
        BOOST_CHECK_EQUAL(run2(seq(c), seq({pk})), SCRIPT_ERR_PQ_CHUNK);
        BOOST_CHECK_EQUAL(c2.calls, 1);
    }
}

BOOST_AUTO_TEST_CASE(pq_keyhash_mismatch_pushes_false)
{
    MockPQChecker checker;
    const valtype pk = PubKey(SLH);
    const CScript ss = ScriptSig(Chunks(Sig(SLH)), Chunks(pk));
    valtype wrong = KeyHashBytes(SLH, pk);
    wrong[31] ^= 0x01;
    std::vector<valtype> stack;
    BOOST_CHECK_EQUAL(Eval(Cat(ss, PQPKH(wrong, SLH)), PQ_FLAGS, checker, &stack), SCRIPT_ERR_OK);
    BOOST_CHECK(IsFalse(stack));
    // the key hash of the other scheme over the same key does not match either
    BOOST_CHECK_EQUAL(Eval(Cat(ss, PQPKH(KeyHashBytes(FALCON, pk), SLH)), PQ_FLAGS, checker, &stack), SCRIPT_ERR_OK);
    BOOST_CHECK(IsFalse(stack));
    // the checker is never asked about a key that does not hash to the committed hash
    BOOST_CHECK_EQUAL(checker.calls, 0);
    // false composes: OP_NOT / OP_IF branches see it, OP_VERIFY fails, VerifyScript is EVAL_FALSE
    BOOST_CHECK_EQUAL(Eval(Cat(ss, PQPKH(wrong, SLH) << OP_NOT), PQ_FLAGS, checker, &stack), SCRIPT_ERR_OK);
    BOOST_CHECK(IsTrue(stack));
    BOOST_CHECK_EQUAL(Eval(Cat(ss, PQPKH(wrong, SLH) << OP_IF << OP_0 << OP_ELSE << OP_1 << OP_ENDIF), PQ_FLAGS, checker, &stack), SCRIPT_ERR_OK);
    BOOST_CHECK(IsTrue(stack));
    BOOST_CHECK_EQUAL(Eval(Cat(ss, PQPKH(wrong, SLH) << OP_VERIFY), PQ_FLAGS, checker), SCRIPT_ERR_VERIFY);
    ScriptError err;
    BOOST_CHECK(!VerifyScript(ss, PQPKH(wrong, SLH), STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FLAGS, checker, VAULT_BRANCH_ID, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_EVAL_FALSE);
    BOOST_CHECK_EQUAL(checker.calls, 0);
}

BOOST_AUTO_TEST_CASE(pq_failed_signature_semantics)
{
    // Ycash has no NULLFAIL flag: OP_CHECKSIG with a signature that does not verify pushes false and
    // the script goes on. OP_CHECKPQSIG does the same, under the standard flags too.
    MockPQChecker checker;
    checker.ok = false;
    const valtype pk = PubKey(SLH);
    const CScript ss = ScriptSig(Chunks(Sig(SLH)), Chunks(pk));
    const CScript spk = PQPKH(KeyHashBytes(SLH, pk), SLH);
    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FLAGS;
    std::vector<valtype> stack;
    BOOST_CHECK_EQUAL(Eval(Cat(ss, spk), flags, checker, &stack), SCRIPT_ERR_OK);
    BOOST_CHECK(IsFalse(stack));
    BOOST_CHECK_EQUAL(checker.calls, 1);
    BOOST_CHECK_EQUAL(Eval(Cat(ss, CScript(spk) << OP_NOT), flags, checker, &stack), SCRIPT_ERR_OK);
    BOOST_CHECK(IsTrue(stack));
    ScriptError err;
    BOOST_CHECK(!VerifyScript(ss, spk, flags, checker, VAULT_BRANCH_ID, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_EVAL_FALSE);

    // The same construct with OP_CHECKSIG and a non-verifying (empty) signature, for comparison.
    BaseSignatureChecker base;
    const valtype ecKey = ParseHex("031183c51c1afcff31c73cf5031b7015683cb723ff6f4a61e7795e8d4c5adefcb8");
    BOOST_CHECK_EQUAL(Eval(CScript() << OP_0 << ecKey << OP_CHECKSIG << OP_NOT, flags, base, &stack), SCRIPT_ERR_OK);
    BOOST_CHECK(IsTrue(stack));
    // The base checker refuses every PQ signature.
    BOOST_CHECK_EQUAL(EvalGood(SLH, PQ_FLAGS, base, &stack), SCRIPT_ERR_OK);
    BOOST_CHECK(IsFalse(stack));
}

BOOST_AUTO_TEST_CASE(pq_hashtypes)
{
    // The hashtype is the signature's last byte. Without STRICTENC any byte reaches the checker
    // (as for OP_CHECKSIG); with it, only 1..3 with or without ANYONECANPAY.
    for (int ht = 0; ht < 256; ht++) {
        const bool defined = ((ht & ~SIGHASH_ANYONECANPAY) >= SIGHASH_ALL && (ht & ~SIGHASH_ANYONECANPAY) <= SIGHASH_SINGLE);
        for (uint8_t scheme : {SLH, FALCON}) {
            MockPQChecker checker;
            std::vector<valtype> stack;
            BOOST_CHECK_EQUAL(EvalGood(scheme, PQ_FALCON_FLAGS, checker, &stack, (unsigned char)ht), SCRIPT_ERR_OK);
            BOOST_CHECK_EQUAL(checker.calls, 1);
            BOOST_CHECK_EQUAL(checker.lastSig.back(), ht);
            BOOST_CHECK(IsTrue(stack));
            const ScriptError strict = EvalGood(scheme, PQ_FALCON_FLAGS | SCRIPT_VERIFY_STRICTENC, checker, &stack, (unsigned char)ht);
            BOOST_CHECK_EQUAL(strict, defined ? SCRIPT_ERR_OK : SCRIPT_ERR_SIG_HASHTYPE);
            BOOST_CHECK_EQUAL(checker.calls, defined ? 2 : 1);
        }
    }
    // An undefined hashtype under STRICTENC fails the script even when the key hash does not
    // match (OP_CHECKSIG checks its encodings before it verifies; so does OP_CHECKPQSIG).
    MockPQChecker checker;
    const valtype pk = PubKey(SLH);
    valtype wrong = KeyHashBytes(SLH, pk);
    wrong[0] ^= 0x80;
    const CScript ss = ScriptSig(Chunks(Sig(SLH, 0x00)), Chunks(pk));
    BOOST_CHECK_EQUAL(Eval(Cat(ss, PQPKH(wrong, SLH)), PQ_FLAGS | SCRIPT_VERIFY_STRICTENC, checker), SCRIPT_ERR_SIG_HASHTYPE);
    std::vector<valtype> stack;
    BOOST_CHECK_EQUAL(Eval(Cat(ss, PQPKH(wrong, SLH)), PQ_FLAGS, checker, &stack), SCRIPT_ERR_OK);
    BOOST_CHECK(IsFalse(stack));
    BOOST_CHECK_EQUAL(checker.calls, 0);
}

BOOST_AUTO_TEST_CASE(pq_transaction_checker)
{
    // TransactionSignatureChecker::CheckPQSig: an empty signature, or one that does not verify, is
    // false (never an exception); an input index out of range is false.
    CMutableTransaction mtx = SaplingTx();
    const CTransaction tx(mtx);
    const valtype pk = PubKey(SLH);
    const CScript spk = PQPKH(KeyHashBytes(SLH, pk), SLH);
    const PrecomputedTransactionData txdata(tx, {CTxOut(1, CScript())});
    TransactionSignatureChecker checker(&tx, txdata, 0, 1);
    BOOST_CHECK(!checker.CheckPQSig(SLH, valtype(), pk, spk, VAULT_BRANCH_ID));
    BOOST_CHECK(!checker.CheckPQSig(SLH, Sig(SLH), pk, spk, VAULT_BRANCH_ID));
    BOOST_CHECK(!checker.CheckPQSig(FALCON, Sig(FALCON), PubKey(FALCON), spk, VAULT_BRANCH_ID));
    BOOST_CHECK(!checker.CheckPQSig(0x07, Sig(SLH), pk, spk, VAULT_BRANCH_ID));
    TransactionSignatureChecker outOfRange(&tx, txdata, 5, 1);
    BOOST_CHECK(!outOfRange.CheckPQSig(SLH, Sig(SLH), pk, spk, VAULT_BRANCH_ID));
    // Through the interpreter: a well-formed garbage signature is false, not an error.
    std::vector<valtype> stack;
    BOOST_CHECK_EQUAL(EvalGood(SLH, STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FLAGS, checker, &stack), SCRIPT_ERR_OK);
    BOOST_CHECK(IsFalse(stack));
    BOOST_CHECK_EQUAL(EvalGood(FALCON, STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FALCON_FLAGS, checker, &stack), SCRIPT_ERR_OK);
    BOOST_CHECK(IsFalse(stack));
}

BOOST_AUTO_TEST_CASE(pq_sigops)
{
    // Consensus does not count OP_CHECKPQSIG (QUANTUM-SPEC F-5 as decided: a context-free count would
    // reprice historical blocks; 0xc2 is uncounted as OP_CHECKSETSIG is). Policy counts
    // pq::SIGOP_COST per OP_CHECKPQSIG a spend executes (GetPQSigOpCount), in the mempool and the
    // block template.
    const valtype pk = PubKey(SLH);
    const CScript spk = PQPKH(KeyHashBytes(SLH, pk), SLH);
    BOOST_CHECK_EQUAL(spk.GetSigOpCount(false), 0U);
    BOOST_CHECK_EQUAL(spk.GetSigOpCount(true), 0U);
    const CScript mixed = CScript() << OP_CHECKSIG << OP_CHECKPQSIG << OP_CHECKSIGVERIFY << OP_CHECKPQSIG;
    BOOST_CHECK_EQUAL(mixed.GetSigOpCount(false), 2U);
    BOOST_CHECK_EQUAL(mixed.GetSigOpCount(true), 2U);

    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    CMutableTransaction fund = SaplingTx();
    fund.vin[0].prevout = COutPoint(uint256S("02"), 0);
    fund.vout.resize(4);
    fund.vout[0].scriptPubKey = spk;                                           // TX_PQPKH
    fund.vout[1].scriptPubKey = GetScriptForDestination(CScriptID(spk));       // P2SH of it
    fund.vout[2].scriptPubKey = CScript() << OP_TRUE;                          // anything
    fund.vout[3].scriptPubKey = mixed;                                         // two PQ ops among ECDSA ones
    for (auto& o : fund.vout) o.nValue = 1;
    const CTransaction fundTx(fund);
    // Creating PQ outputs costs no consensus sigops beyond OP_CHECKSIG's.
    BOOST_CHECK_EQUAL(GetLegacySigOpCount(fundTx), 2U);
    view.ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);

    const CScript ss = ScriptSig(Chunks(Sig(SLH)), Chunks(pk));
    auto spend = [&](uint32_t n, const CScript& scriptSig) {
        CMutableTransaction mtx = SaplingTx();
        mtx.vin[0].prevout = COutPoint(fundTx.GetHash(), n);
        mtx.vin[0].scriptSig = scriptSig;
        return CTransaction(mtx);
    };
    // the prevout's script holds one: 20; the chunk bytes (0xc2 inside pushes) count nothing
    const CScript ssC2 = ScriptSig(Chunks(valtype(pq::SigSize(SLH) + 1, 0xc2)), Chunks(valtype(32, 0xc2)));
    BOOST_CHECK_EQUAL(GetPQSigOpCount(spend(0, ss), view), pq::SIGOP_COST);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(spend(0, ssC2), view), pq::SIGOP_COST);
    // P2SH: the redeem script (the scriptSig's last push) counts; consensus P2SH counting does not
    CScript p2shSig = ss;
    p2shSig << ToByteVector(spk);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(spend(1, p2shSig), view), pq::SIGOP_COST);
    BOOST_CHECK_EQUAL(GetP2SHSigOpCount(spend(1, p2shSig), view), 0U);
    // an OP_CHECKPQSIG executed from the scriptSig counts too; two in the prevout count 40
    BOOST_CHECK_EQUAL(GetPQSigOpCount(spend(2, CScript() << OP_CHECKPQSIG << OP_CHECKPQSIG), view), 2 * pq::SIGOP_COST);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(spend(2, CScript() << OP_1), view), 0U);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(spend(3, CScript()), view), 2 * pq::SIGOP_COST);
    // a coinbase counts nothing
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vin[0].prevout.SetNull();
    cb.vin[0].scriptSig = CScript() << OP_CHECKPQSIG << OP_1;
    cb.vout.resize(1);
    cb.vout[0].nValue = 0;   // 6.20.0: CTransaction parses through Rust, which refuses the default -1
    BOOST_CHECK(CTransaction(cb).IsCoinBase());
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CTransaction(cb), view), 0U);
    // the standard per-transaction budget (4,000) holds 200 PQ checks
    BOOST_CHECK_EQUAL(MAX_STANDARD_TX_SIGOPS / pq::SIGOP_COST, 200U);
}

BOOST_AUTO_TEST_CASE(pq_p2sh_policy)
{
    // Quantum spec R-B2: AreInputsStandard counts OP_CHECKPQSIG's 20 policy sigops toward a P2SH
    // redeem script's MAX_P2SH_SIGOPS (15), so a redeem script holding one is non-standard.
    const valtype pk = PubKey(SLH);
    const CScript pqpkh = PQPKH(KeyHashBytes(SLH, pk), SLH);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(pqpkh), pq::SIGOP_COST);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CScript() << valtype(1, OP_CHECKPQSIG)), 0U);   // inside a push
    CScript fifteen;
    for (int j = 0; j < 15; j++) fifteen << OP_CHECKSIG;
    const CScript fifteenPlusPQ = CScript(fifteen) << OP_CHECKPQSIG;
    const CScript plain = CScript() << OP_DROP << OP_1;   // no sigops, not a Solver type

    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    CMutableTransaction fund = SaplingTx();
    fund.vin[0].prevout = COutPoint(uint256S("03"), 0);
    const std::vector<CScript> redeems = {pqpkh, plain, fifteen, fifteenPlusPQ};
    fund.vout.resize(redeems.size());
    for (size_t i = 0; i < redeems.size(); i++) {
        fund.vout[i].scriptPubKey = GetScriptForDestination(CScriptID(redeems[i]));
        fund.vout[i].nValue = 1;
    }
    const CTransaction fundTx(fund);
    view.ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);
    auto spend = [&](uint32_t n, const CScript& scriptSig) {
        CMutableTransaction mtx = SaplingTx();
        mtx.vin[0].prevout = COutPoint(fundTx.GetHash(), n);
        mtx.vin[0].scriptSig = scriptSig;
        return CTransaction(mtx);
    };
    CScript ssPQ = ScriptSig(Chunks(Sig(SLH)), Chunks(pk));
    ssPQ << ToByteVector(pqpkh);
    BOOST_CHECK(!AreInputsStandard(spend(0, ssPQ), view, VAULT_BRANCH_ID));
    BOOST_CHECK(AreInputsStandard(spend(1, CScript() << OP_1 << ToByteVector(plain)), view, VAULT_BRANCH_ID));
    BOOST_CHECK(AreInputsStandard(spend(2, CScript() << ToByteVector(fifteen)), view, VAULT_BRANCH_ID));
    BOOST_CHECK(!AreInputsStandard(spend(3, CScript() << ToByteVector(fifteenPlusPQ)), view, VAULT_BRANCH_ID));
    // the transaction-level count sees the same redeem script
    BOOST_CHECK_EQUAL(GetPQSigOpCount(spend(0, ssPQ), view), pq::SIGOP_COST);
}

BOOST_AUTO_TEST_CASE(pq_error_order)
{
    // The frozen order (QUANTUM-SPEC A-7): scheme -> registered/Falcon gate -> key hash 32 bytes ->
    // p/s counts -> canonical chunks -> total sizes -> (STRICTENC hashtype) -> key-hash compare (false)
    // -> verify. Each case carries two faults; the earlier one is reported.
    MockPQChecker checker;
    const valtype pk = PubKey(FALCON);
    const valtype kh = KeyHashBytes(FALCON, pk);
    const std::vector<valtype> sc = Chunks(Sig(FALCON)), pc = Chunks(pk);
    auto seqS = [](const std::vector<valtype>& chunks, const valtype* count = nullptr) {
        CScript s;
        PushSeq(s, chunks, count);
        return s;
    };
    auto run = [&](const CScript& sigPart, const CScript& pkPart, const valtype& khv, const valtype& scheme, unsigned int flags) {
        return Eval(Cat(Cat(sigPart, pkPart), CScript() << khv << scheme << OP_CHECKPQSIG), flags, checker);
    };
    const valtype two{0x02}, three{0x03};
    std::vector<valtype> shortChunk = sc, longPk = pc;
    shortChunk[0].pop_back();                 // a canonical-chunking fault in the signature
    longPk.back().push_back(0);               // a size fault in the key
    // unregistered / gated scheme before a bad key hash
    BOOST_CHECK_EQUAL(run(seqS(sc), seqS(pc), valtype(31, 0), valtype{0x03}, PQ_FALCON_FLAGS), SCRIPT_ERR_PQ_SCHEME);
    BOOST_CHECK_EQUAL(run(seqS(sc), seqS(pc), valtype(31, 0), two, PQ_FLAGS), SCRIPT_ERR_PQ_SCHEME);
    // key hash size before the counts
    BOOST_CHECK_EQUAL(run(seqS(sc), seqS(pc, &three), valtype(31, 0), two, PQ_FALCON_FLAGS), SCRIPT_ERR_PQ_SIZE);
    // the signature's count before the key's chunking and size
    BOOST_CHECK_EQUAL(run(seqS(sc, &three), seqS(longPk), kh, two, PQ_FALCON_FLAGS), SCRIPT_ERR_PQ_CHUNK);
    BOOST_CHECK_EQUAL(run(CScript() << OP_2, seqS(longPk), kh, two, PQ_FALCON_FLAGS), SCRIPT_ERR_INVALID_STACK_OPERATION);
    // the signature's chunking before the key's size
    BOOST_CHECK_EQUAL(run(seqS(shortChunk), seqS(longPk), kh, two, PQ_FALCON_FLAGS), SCRIPT_ERR_PQ_CHUNK);
    // the key's size before the signature's
    std::vector<valtype> longSig = sc;
    longSig.back().push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(run(seqS(longSig), seqS(longPk), kh, two, PQ_FALCON_FLAGS), SCRIPT_ERR_PQ_SIZE);
    // sizes before the hashtype; the hashtype before the key-hash compare
    std::vector<valtype> badHt = sc;
    badHt.back().back() = 0x00;
    BOOST_CHECK_EQUAL(run(seqS(badHt), seqS(longPk), kh, two, PQ_FALCON_FLAGS | SCRIPT_VERIFY_STRICTENC), SCRIPT_ERR_PQ_SIZE);
    valtype wrong = kh;
    wrong[5] ^= 1;
    BOOST_CHECK_EQUAL(run(seqS(badHt), seqS(pc), wrong, two, PQ_FALCON_FLAGS | SCRIPT_VERIFY_STRICTENC), SCRIPT_ERR_SIG_HASHTYPE);
    BOOST_CHECK_EQUAL(checker.calls, 0);
    // the key-hash compare before the verifier: false, checker not asked
    std::vector<valtype> stack;
    BOOST_CHECK_EQUAL(Eval(Cat(Cat(seqS(sc), seqS(pc)), CScript() << wrong << two << OP_CHECKPQSIG), PQ_FALCON_FLAGS, checker, &stack), SCRIPT_ERR_OK);
    BOOST_CHECK(IsFalse(stack));
    BOOST_CHECK_EQUAL(checker.calls, 0);
    BOOST_CHECK_EQUAL(run(seqS(sc), seqS(pc), kh, two, PQ_FALCON_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(checker.calls, 1);
}

BOOST_AUTO_TEST_CASE(pq_flag_plumbing)
{
    const int NONE = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
    // Falcon from day one (quantum plan D-Q-2, owner 2026-10-10): pqFalconHeight is 0 on mainnet and
    // testnet, so Falcon is active exactly with UPGRADE_VAULT; regtest leaves it unset without
    // -pqfalcon / -pqfalconheight, so a test chooses the regime.
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::MAIN).GetConsensus().pqFalconHeight, 0);
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::TESTNET).GetConsensus().pqFalconHeight, 0);
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::REGTEST).GetConsensus().pqFalconHeight, NONE);
    // The re-forked testnet (testnet plan §2.1) has the ceremony's placeholder vault height, 510,400: Falcon with it.
    {
        const Consensus::Params& test = Params(CBaseChainParams::TESTNET).GetConsensus();
        BOOST_CHECK(!IsPQFalconActive(test, 510399));
        BOOST_CHECK(IsPQFalconActive(test, 510400));
        BOOST_CHECK(GetVaultScriptFlags(510400, test) & SCRIPT_VERIFY_PQ_FALCON);
    }
    for (const std::string& net : {CBaseChainParams::MAIN}) {
        // No vault height is set on mainnet yet (P8): no Falcon, no vault flags, at any height.
        Consensus::Params pub = Params(net).GetConsensus();
        BOOST_CHECK_EQUAL(pub.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight, NONE);
        BOOST_CHECK(!IsPQFalconActive(pub, 0));
        BOOST_CHECK(!IsPQFalconActive(pub, 10000000));
        BOOST_CHECK_EQUAL(GetVaultScriptFlags(10000000, pub), 0U);
        // Once P8 sets the vault height, Falcon (SCRIPT_VERIFY_PQ_FALCON) comes with it, at the same block.
        pub.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 3000000;
        pub.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight = 3000000;
        BOOST_CHECK(!IsPQFalconActive(pub, 2999999));
        BOOST_CHECK_EQUAL(GetVaultScriptFlags(2999999, pub), 0U);
        BOOST_CHECK(IsPQFalconActive(pub, 3000000));
        BOOST_CHECK(GetVaultScriptFlags(3000000, pub) & SCRIPT_VERIFY_VAULT);
        BOOST_CHECK(GetVaultScriptFlags(3000000, pub) & SCRIPT_VERIFY_PQ_FALCON);
        BOOST_CHECK(GetVaultScriptFlags(3000001, pub) & SCRIPT_VERIFY_PQ_FALCON);
    }

    // IsPQFalconActive and GetVaultScriptFlags: the vault upgrade at 100, Falcon from pqFalconHeight
    // (quantum spec R-A2); a Falcon height below the upgrade's waits for the upgrade.
    Consensus::Params params = Params(CBaseChainParams::REGTEST).GetConsensus();
    params.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 100;
    params.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight = 100;
    struct Row { int falconHeight; int height; bool falcon; };
    for (const Row& r : std::vector<Row>{{NONE, 99, false}, {NONE, 100, false}, {NONE, 100000, false},
                                         {0, 99, false}, {0, 100, true}, {50, 100, true},
                                         {150, 100, false}, {150, 149, false}, {150, 150, true}, {150, 151, true}}) {
        params.pqFalconHeight = r.falconHeight;
        BOOST_CHECK_EQUAL(IsPQFalconActive(params, r.height), r.falcon);
        const unsigned int f = GetVaultScriptFlags(r.height, params);
        if (r.height < 100) {
            BOOST_CHECK_EQUAL(f, 0U);
        } else {
            BOOST_CHECK(f & SCRIPT_VERIFY_VAULT);
            BOOST_CHECK(f & SCRIPT_VERIFY_CHECKSEQUENCEVERIFY);
        }
        BOOST_CHECK_EQUAL((f & SCRIPT_VERIFY_PQ_FALCON) != 0, r.falcon);
    }
    // without the vault upgrade at all, never
    params.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = NONE;
    params.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight = NONE;
    params.pqFalconHeight = 0;
    BOOST_CHECK(!IsPQFalconActive(params, 1000000));

    // Regtest flags, read by SelectParams: -pqfalcon=1 is height 0, -pqfalconheight=<h> sets it (and
    // wins over -pqfalcon); neither reaches mainnet (init.cpp refuses them there, R-B3).
    mapArgs["-pqfalcon"] = "1";
    SelectParams(CBaseChainParams::REGTEST);
    BOOST_CHECK_EQUAL(Params().GetConsensus().pqFalconHeight, 0);
    SelectParams(CBaseChainParams::MAIN);
    BOOST_CHECK_EQUAL(Params().GetConsensus().pqFalconHeight, 0);                // mainnet's own value
    mapArgs["-pqfalconheight"] = "250";
    SelectParams(CBaseChainParams::MAIN);
    BOOST_CHECK_EQUAL(Params().GetConsensus().pqFalconHeight, 0);                // regtest flags never reach it
    mapArgs.erase("-pqfalconheight");
    mapArgs["-pqfalconheight"] = "250";
    SelectParams(CBaseChainParams::REGTEST);
    BOOST_CHECK_EQUAL(Params().GetConsensus().pqFalconHeight, 250);
    mapArgs.erase("-pqfalcon");
    SelectParams(CBaseChainParams::REGTEST);
    BOOST_CHECK_EQUAL(Params().GetConsensus().pqFalconHeight, 250);
    mapArgs["-pqfalcon"] = "0";
    mapArgs.erase("-pqfalconheight");
    SelectParams(CBaseChainParams::REGTEST);
    BOOST_CHECK_EQUAL(Params().GetConsensus().pqFalconHeight, NONE);
    mapArgs.erase("-pqfalcon");
    SelectParams(CBaseChainParams::REGTEST);
    BOOST_CHECK_EQUAL(Params().GetConsensus().pqFalconHeight, NONE);
    SelectParams(CBaseChainParams::MAIN);
}

namespace {

struct PQKey {
    uint8_t scheme;
    valtype pk, sk;
};

PQKey MakeKey(uint8_t scheme, unsigned char seedByte)
{
    PQKey k{scheme, {}, {}};
    BOOST_REQUIRE(pq::KeyGen(scheme, valtype(pq::SeedSize(scheme), seedByte), k.pk, k.sk));
    BOOST_REQUIRE_EQUAL(k.pk.size(), pq::PubKeySize(scheme));
    return k;
}

/** A signature over SignatureHash(scriptCode, tx, 0, hashType, amount, branch) plus the hashtype byte. */
valtype SignPQ(const PQKey& k, const CScript& scriptCode, const CTransaction& tx, int hashType,
               CAmount amount, uint32_t branch, unsigned char entropyByte = 0x33)
{
    const PrecomputedTransactionData txdata(tx, {CTxOut(amount, scriptCode)});
    const uint256 sighash = SignatureHash(scriptCode, tx, 0, hashType, amount, branch, txdata);
    valtype sig;
    const valtype entropy = k.scheme == FALCON ? valtype(pq::FALCON_SIGN_ENTROPY_SIZE, entropyByte) : valtype();
    BOOST_REQUIRE(pq::SignWithEntropy(k.scheme, k.sk, sighash, entropy, sig));
    BOOST_REQUIRE_EQUAL(sig.size(), pq::SigSize(k.scheme));
    sig.push_back((unsigned char)hashType);
    return sig;
}

ScriptError VerifyPQ(const CScript& scriptSig, const CScript& spk, const CTransaction& tx, CAmount amount,
                     unsigned int flags, uint32_t branch = VAULT_BRANCH_ID)
{
    const PrecomputedTransactionData txdata(tx, {CTxOut(amount, spk)});
    TransactionSignatureChecker checker(&tx, txdata, 0, amount);
    ScriptError err;
    VerifyScript(scriptSig, spk, flags, checker, branch, &err);
    return err;
}

} // namespace

BOOST_AUTO_TEST_CASE(pq_valid_signatures)
{
    // Real keys and signatures (crypto/pq/sign.h, the wallet side) verified by the interpreter through
    // TransactionSignatureChecker::CheckPQSig and pq::Verify over the ZIP-243 sighash.
    const CAmount amount = 123456;
    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FALCON_FLAGS;
    for (uint8_t scheme : {SLH, FALCON}) {
        const PQKey key = MakeKey(scheme, scheme == SLH ? 0x41 : 0x42);
        const CScript spk = PQPKH(KeyHashBytes(scheme, key.pk), scheme);
        CMutableTransaction mtx = SaplingTx();
        mtx.vout.resize(2);
        mtx.vout[1].nValue = 2;
        const CTransaction tx(mtx);

        const valtype sig = SignPQ(key, spk, tx, SIGHASH_ALL, amount, VAULT_BRANCH_ID);
        const CScript ss = ScriptSig(Chunks(sig), Chunks(key.pk));
        BOOST_CHECK_EQUAL(VerifyPQ(ss, spk, tx, amount, flags), SCRIPT_ERR_OK);
        // without PQ_FALCON, Falcon is an unknown scheme; SLH-DSA does not need it
        BOOST_CHECK_EQUAL(VerifyPQ(ss, spk, tx, amount, STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FLAGS),
                          scheme == SLH ? SCRIPT_ERR_OK : SCRIPT_ERR_PQ_SCHEME);
        // before the upgrade it is BAD_OPCODE
        BOOST_CHECK_EQUAL(VerifyPQ(ss, spk, tx, amount, STANDARD_SCRIPT_VERIFY_FLAGS), SCRIPT_ERR_BAD_OPCODE);
        // the size of the scriptSig of §2.1 (QUANTUM-SPEC): SLH 7,938 B, Falcon 1,577 B
        BOOST_CHECK_EQUAL(ss.size(), scheme == SLH ? 7938U : 1577U);

        // anything the sighash binds breaks it: a signature byte, the amount, the branch, the
        // hashtype byte, an output; and the key hash binds the key
        valtype bad = sig;
        bad[10] ^= 0x01;
        BOOST_CHECK_EQUAL(VerifyPQ(ScriptSig(Chunks(bad), Chunks(key.pk)), spk, tx, amount, flags), SCRIPT_ERR_EVAL_FALSE);
        BOOST_CHECK_EQUAL(VerifyPQ(ss, spk, tx, amount + 1, flags), SCRIPT_ERR_EVAL_FALSE);
        BOOST_CHECK_EQUAL(VerifyPQ(ss, spk, tx, amount, flags, NetworkUpgradeInfo[Consensus::UPGRADE_NU5].nBranchId), SCRIPT_ERR_EVAL_FALSE);
        bad = sig;
        bad.back() = SIGHASH_NONE;
        BOOST_CHECK_EQUAL(VerifyPQ(ScriptSig(Chunks(bad), Chunks(key.pk)), spk, tx, amount, flags), SCRIPT_ERR_EVAL_FALSE);
        CMutableTransaction mtx2 = mtx;
        mtx2.vout[1].nValue = 3;
        const CTransaction tx2(mtx2);
        BOOST_CHECK_EQUAL(VerifyPQ(ss, spk, tx2, amount, flags), SCRIPT_ERR_EVAL_FALSE);
        const PQKey other = MakeKey(scheme, 0x7e);
        BOOST_CHECK_EQUAL(VerifyPQ(ScriptSig(Chunks(sig), Chunks(other.pk)), spk, tx, amount, flags), SCRIPT_ERR_EVAL_FALSE);
        // another key's script with this key's signature: the key hash does not match
        const CScript spkOther = PQPKH(KeyHashBytes(scheme, other.pk), scheme);
        BOOST_CHECK_EQUAL(VerifyPQ(ss, spkOther, tx, amount, flags), SCRIPT_ERR_EVAL_FALSE);
        // the signature is over the executing script: signing another scriptCode fails
        const valtype sigOther = SignPQ(key, spkOther, tx, SIGHASH_ALL, amount, VAULT_BRANCH_ID);
        BOOST_CHECK_EQUAL(VerifyPQ(ScriptSig(Chunks(sigOther), Chunks(key.pk)), spk, tx, amount, flags), SCRIPT_ERR_EVAL_FALSE);

        // SIGHASH_NONE | ANYONECANPAY: the outputs are free, the signature still binds this input
        const int htNone = SIGHASH_NONE | SIGHASH_ANYONECANPAY;
        const valtype sigNone = SignPQ(key, spk, tx, htNone, amount, VAULT_BRANCH_ID);
        const CScript ssNone = ScriptSig(Chunks(sigNone), Chunks(key.pk));
        BOOST_CHECK_EQUAL(VerifyPQ(ssNone, spk, tx, amount, flags), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(VerifyPQ(ssNone, spk, tx2, amount, flags), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(VerifyPQ(ssNone, spk, tx, amount - 1, flags), SCRIPT_ERR_EVAL_FALSE);
        // with an undefined hashtype the signature verifies by consensus, not under STRICTENC
        const valtype sigOdd = SignPQ(key, spk, tx, 0x04, amount, VAULT_BRANCH_ID);
        const CScript ssOdd = ScriptSig(Chunks(sigOdd), Chunks(key.pk));
        BOOST_CHECK_EQUAL(VerifyPQ(ssOdd, spk, tx, amount, PQ_FALCON_FLAGS), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(VerifyPQ(ssOdd, spk, tx, amount, flags), SCRIPT_ERR_SIG_HASHTYPE);
        // the vault primitive's checker (the one blocks and the mempool use under UPGRADE_VAULT)
        // answers OP_CHECKPQSIG by inheritance, without a set snapshot
        PrecomputedTransactionData txdata(tx, {CTxOut(amount, spk)});
        vault::SetSigChecker vaultChecker(&tx, 0, amount, false, txdata, nullptr, 1);
        ScriptError err;
        BOOST_CHECK(VerifyScript(ss, spk, flags, vaultChecker, VAULT_BRANCH_ID, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
        BOOST_CHECK(VerifyScript(ssNone, spk, flags, vaultChecker, VAULT_BRANCH_ID, &err));
    }
}

BOOST_AUTO_TEST_CASE(pq_hashtype_matrix_real)
{
    // 6.20.0 (the 6.20.0 port of q/op): OP_CHECKPQSIG computes the sighash through the C++ SignatureHash
    // that OP_CHECKSIG uses; for a v4 (Sapling) transaction that is the ZIP-243 branch, which accepts
    // every hashtype byte (ZIP-244's strict hashtype parse applies only to v5). So with real keys and
    // signatures an undefined hashtype (0x00, 0x04, 0x41, 0xff) is consensus-valid and only STRICTENC
    // (policy) rejects it, exactly as on ycash-dd, and exactly as OP_CHECKSIG behaves on this line
    // (consensus review B's hashtype matrix).
    const CAmount amount = 5000;
    const unsigned int consensusFlags = PQ_FALCON_FLAGS;
    const unsigned int policyFlags = STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FALCON_FLAGS;
    const std::vector<int> hashtypes = {0x00, 0x01, 0x03, 0x04, 0x41, 0x83, 0xff};
    CMutableTransaction mtx = SaplingTx();
    mtx.vout.resize(2);
    mtx.vout[1].nValue = 2;
    const CTransaction tx(mtx);

    const CKey ecKey = CKey::TestOnlyRandomKey(true);
    const CScript p2pkh = GetScriptForDestination(ecKey.GetPubKey().GetID());
    for (int ht : hashtypes) {
        const bool defined = ((ht & ~SIGHASH_ANYONECANPAY) >= SIGHASH_ALL && (ht & ~SIGHASH_ANYONECANPAY) <= SIGHASH_SINGLE);
        // the OP_CHECKSIG reference on this line
        const PrecomputedTransactionData txdata(tx, {CTxOut(amount, p2pkh)});
        const uint256 sighash = SignatureHash(p2pkh, tx, 0, ht, amount, VAULT_BRANCH_ID, txdata);
        valtype ecSig;
        BOOST_REQUIRE(ecKey.Sign(sighash, ecSig));
        ecSig.push_back((unsigned char)ht);
        const CScript ecSS = CScript() << ecSig << ToByteVector(ecKey.GetPubKey());
        BOOST_CHECK_EQUAL(VerifyPQ(ecSS, p2pkh, tx, amount, consensusFlags), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(VerifyPQ(ecSS, p2pkh, tx, amount, policyFlags), defined ? SCRIPT_ERR_OK : SCRIPT_ERR_SIG_HASHTYPE);

        for (uint8_t scheme : {SLH, FALCON}) {
            const PQKey key = MakeKey(scheme, scheme == SLH ? 0x51 : 0x52);
            const CScript spk = PQPKH(KeyHashBytes(scheme, key.pk), scheme);
            const valtype sig = SignPQ(key, spk, tx, ht, amount, VAULT_BRANCH_ID);
            const CScript ss = ScriptSig(Chunks(sig), Chunks(key.pk));
            BOOST_CHECK_EQUAL(VerifyPQ(ss, spk, tx, amount, consensusFlags), SCRIPT_ERR_OK);
            BOOST_CHECK_EQUAL(VerifyPQ(ss, spk, tx, amount, policyFlags), defined ? SCRIPT_ERR_OK : SCRIPT_ERR_SIG_HASHTYPE);
            // the hashtype byte is bound: the same signature under another hashtype byte is false
            valtype other = sig;
            other.back() = (unsigned char)(ht ^ 0x02);
            BOOST_CHECK_EQUAL(VerifyPQ(ScriptSig(Chunks(other), Chunks(key.pk)), spk, tx, amount, consensusFlags), SCRIPT_ERR_EVAL_FALSE);
        }
    }

    // A v5 (ZIP-225) transaction is not covered here: OP_CHECKPQSIG (like the set opcodes) is defined
    // over the ZIP-243 sighash of v4 transactions only, and under Vault a v5 transaction is invalid
    // at the transaction layer (quantum spec R-A3; pq_v5_invalid_under_vault below). The script
    // layer alone cannot see that rule, so no v5 behaviour of the opcode is asserted as expected.
}

namespace {

/** Verifies OP_CHECKPQSIG over a fixed message (a golden vector's msg), as CheckPQSig does over the sighash. */
class FixedMsgChecker : public BaseSignatureChecker
{
public:
    uint256 msg;
    bool CheckPQSig(uint8_t scheme, const valtype& vchSig, const valtype& vchPubKey,
                    const CScript&, uint32_t) const override
    {
        if (vchSig.empty()) return false;
        return pq::Verify(scheme, vchPubKey, valtype(vchSig.begin(), vchSig.end() - 1), msg);
    }
};

} // namespace

BOOST_AUTO_TEST_CASE(pq_golden_spends)
{
    // src/test/data/pq_vectors.json "spends": whole TX_PQPKH scriptPubKeys and chunked scriptSigs
    // (byte-identical on both node lines, YEW and the Python framework) through the interpreter.
    UniValue doc;
    BOOST_REQUIRE(doc.read(std::string(json_tests::pq_vectors, json_tests::pq_vectors + sizeof(json_tests::pq_vectors))));
    const UniValue& keys = doc["keys"];
    const UniValue& spends = doc["spends"];
    BOOST_REQUIRE_EQUAL(spends.size(), 2U);
    for (size_t i = 0; i < spends.size(); i++) {
        const UniValue& sp = spends[i];
        const UniValue& key = keys[sp["key"].get_int()];
        const uint8_t scheme = sp["scheme"].get_int();
        BOOST_REQUIRE_EQUAL(key["scheme"].get_int(), scheme);
        const valtype spkBytes = ParseHex(sp["scriptPubKey"].get_str());
        const valtype ssBytes = ParseHex(sp["scriptSig"].get_str());
        const CScript spk(spkBytes.begin(), spkBytes.end());
        const CScript ss(ssBytes.begin(), ssBytes.end());
        const valtype pk = ParseHex(key["pk"].get_str());
        valtype sig = ParseHex(key["sig"].get_str());
        sig.push_back((unsigned char)sp["hashtype"].get_int());
        BOOST_CHECK_EQUAL(ss.size(), (size_t)sp["scriptSigSize"].get_int());
        // this file's builders produce the vector's bytes
        BOOST_CHECK(PQPKH(KeyHashBytes(scheme, pk), scheme) == spk);
        BOOST_CHECK(ParseHex(key["keyhash"].get_str()) == KeyHashBytes(scheme, pk));
        BOOST_CHECK(ScriptSig(Chunks(sig), Chunks(pk)) == ss);
        BOOST_CHECK_EQUAL(Chunks(sig).size(), (size_t)sp["sigChunks"].get_int());
        BOOST_CHECK_EQUAL(Chunks(pk).size(), (size_t)sp["pkChunks"].get_int());

        FixedMsgChecker checker;
        const valtype msg = ParseHex(key["msg"].get_str());
        checker.msg = uint256(msg);
        const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FALCON_FLAGS;
        ScriptError err;
        BOOST_CHECK(VerifyScript(ss, spk, flags, checker, VAULT_BRANCH_ID, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
        // Falcon is rejected without the flag; SLH-DSA is not
        VerifyScript(ss, spk, STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FLAGS, checker, VAULT_BRANCH_ID, &err);
        BOOST_CHECK_EQUAL(err, scheme == SLH ? SCRIPT_ERR_OK : SCRIPT_ERR_PQ_SCHEME);
        VerifyScript(ss, spk, STANDARD_SCRIPT_VERIFY_FLAGS, checker, VAULT_BRANCH_ID, &err);
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_BAD_OPCODE);
        // one bit of the signature (inside the first chunk), or another message, is false
        valtype bad = ssBytes;
        bad[3 + 100] ^= 0x01;
        BOOST_CHECK(!VerifyScript(CScript(bad.begin(), bad.end()), spk, flags, checker, VAULT_BRANCH_ID, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_EVAL_FALSE);
        checker.msg = uint256S("01");
        BOOST_CHECK(!VerifyScript(ss, spk, flags, checker, VAULT_BRANCH_ID, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_EVAL_FALSE);
    }
}

namespace {

/** The argument items of one OP_CHECKPQSIG (sig chunks, s, pk chunks, p, keyHash, scheme) as a script. */
CScript ArgItems(uint8_t scheme)
{
    const valtype pk = PubKey(scheme);
    return Cat(ScriptSig(Chunks(Sig(scheme)), Chunks(pk)), CScript() << KeyHashBytes(scheme, pk) << (int64_t)scheme);
}

/** `copies` x (<n-1> OP_PICK x n, OP_CHECKPQSIG, OP_DROP): re-checks the n items on top `copies` times. */
CScript Amplify(int n, int copies)
{
    CScript s;
    for (int c = 0; c < copies; c++) {
        for (int j = 0; j < n; j++) s << (int64_t)(n - 1) << OP_PICK;
        s << OP_CHECKPQSIG << OP_DROP;
    }
    return s;
}

} // namespace

BOOST_AUTO_TEST_CASE(pq_one_per_evaluation)
{
    // Quantum spec R-B1: at most one executed OP_CHECKPQSIG per EvalScript under SCRIPT_VERIFY_VAULT,
    // else SCRIPT_ERR_PQ_COUNT (the OP_CHECKSETSIG precedent). It bounds PQ verifications to three
    // per input (scriptSig, scriptPubKey, P2SH redeem script).
    MockPQChecker checker;
    const unsigned int flags = PQ_FALCON_FLAGS;

    // Reviewer B's amplification: the scriptSig pushes the 21 items of an SLH-DSA check, then
    // re-picks and re-checks them; the scriptPubKey repeats it and ends OP_CHECKPQSIG OP_NOT.
    const CScript items = ArgItems(SLH);
    {
        int n = 0;
        std::vector<valtype> st;
        BOOST_CHECK_EQUAL(Eval(items, flags, checker, &st), SCRIPT_ERR_OK);
        n = st.size();
        BOOST_REQUIRE_EQUAL(n, 21);
        const CScript scriptSig = Cat(items, Amplify(21, 3));
        BOOST_CHECK_EQUAL(Eval(scriptSig, flags, checker), SCRIPT_ERR_PQ_COUNT);
        const CScript spk = Cat(Amplify(21, 3), CScript() << OP_CHECKPQSIG << OP_NOT);
        ScriptError err;
        BOOST_CHECK(!VerifyScript(scriptSig, spk, flags, checker, VAULT_BRANCH_ID, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_COUNT);
        // a push-only scriptSig moves the loop into the scriptPubKey: the same error there
        BOOST_CHECK(!VerifyScript(items, spk, flags, checker, VAULT_BRANCH_ID, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_COUNT);
        // exactly one copy is fine
        BOOST_CHECK_EQUAL(Eval(Cat(items, Amplify(21, 1)), flags, checker), SCRIPT_ERR_OK);
        // and under SCRIPT_VERIFY_PQ alone (a PQREADY-only height: no CSV, no set opcodes)
        BOOST_CHECK_EQUAL(Eval(Cat(items, Amplify(21, 1)), SCRIPT_VERIFY_PQ, checker), SCRIPT_ERR_OK);
    }
    // Reviewer A's: 16 items (8 filler + a Falcon check's 8), 16 x OP_PICK per copy, 11 copies
    // (198 ops, under the 201 limit).
    {
        CScript s;
        for (int j = 0; j < 8; j++) s << valtype(1, (unsigned char)(0x40 + j));
        s = Cat(s, ArgItems(FALCON));
        std::vector<valtype> st;
        BOOST_CHECK_EQUAL(Eval(s, flags, checker, &st), SCRIPT_ERR_OK);
        BOOST_REQUIRE_EQUAL(st.size(), 16U);
        const int callsBefore = checker.calls;
        BOOST_CHECK_EQUAL(Eval(Cat(s, Amplify(16, 11)), flags, checker), SCRIPT_ERR_PQ_COUNT);
        BOOST_CHECK_EQUAL(checker.calls, callsBefore + 1);   // the second never reaches the verifier
    }
    // Without SCRIPT_VERIFY_PQ the opcode is BAD_OPCODE before any count; the set opcodes' flag does not admit it.
    BOOST_CHECK_EQUAL(Eval(Cat(items, Amplify(21, 2)), SCRIPT_VERIFY_P2SH, checker), SCRIPT_ERR_BAD_OPCODE);
    BOOST_CHECK_EQUAL(Eval(Cat(items, Amplify(21, 2)), SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_VAULT | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_PQ_FALCON, checker), SCRIPT_ERR_BAD_OPCODE);
    // Unexecuted branches do not count.
    {
        const CScript s = Cat(items, CScript() << OP_0 << OP_IF << OP_CHECKPQSIG << OP_CHECKPQSIG << OP_ENDIF
                                               << OP_CHECKPQSIG << OP_0 << OP_IF << OP_CHECKPQSIG << OP_ENDIF);
        std::vector<valtype> st;
        BOOST_CHECK_EQUAL(Eval(s, flags, checker, &st), SCRIPT_ERR_OK);
        BOOST_CHECK(IsTrue(st));
    }
    // One in the scriptSig and one in the scriptPubKey are two evaluations: both run (documented
    // behaviour; the scriptSig is not push-only, so this is non-standard under SIGPUSHONLY policy).
    {
        MockPQChecker c2;
        const CScript scriptSig = Cat(items, CScript() << OP_CHECKPQSIG);
        const CScript spk = Cat(items, CScript() << OP_CHECKPQSIG << OP_BOOLAND);
        ScriptError err;
        BOOST_CHECK(VerifyScript(scriptSig, spk, flags, c2, VAULT_BRANCH_ID, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(c2.calls, 2);
    }
}

BOOST_AUTO_TEST_CASE(pq_p2sh_wrapped_real_signature)
{
    // A PQPKH script as a P2SH redeem script with a real SLH-DSA signature: one OP_CHECKPQSIG in the
    // redeem evaluation, so R-B1 lets it pass (consensus; R-B2 makes it non-standard).
    const CAmount amount = 5000;
    const PQKey key = MakeKey(SLH, 0x51);
    const CScript redeem = PQPKH(KeyHashBytes(SLH, key.pk), SLH);
    const CScript p2sh = GetScriptForDestination(CScriptID(redeem));
    const CTransaction tx(SaplingTx());
    const valtype sig = SignPQ(key, redeem, tx, SIGHASH_ALL, amount, VAULT_BRANCH_ID);
    CScript ss = ScriptSig(Chunks(sig), Chunks(key.pk));
    ss << ToByteVector(redeem);
    BOOST_CHECK_EQUAL(VerifyPQ(ss, p2sh, tx, amount, STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(VerifyPQ(ss, p2sh, tx, amount + 1, STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FLAGS), SCRIPT_ERR_EVAL_FALSE);
}

namespace {
bool InIBD(const Consensus::Params&) { return true; }
bool NotInIBD(const Consensus::Params&) { return false; }
} // namespace

BOOST_AUTO_TEST_CASE(pq_v5_invalid_under_vault)
{
    // Quantum spec R-A3: under UPGRADE_VAULT a transaction whose nVersionGroupId is not the Sapling
    // group is invalid (bad-vault-tx-version-group-id), mempool and block alike; its DoS level is
    // "potentially relaxing" like the neighbouring version-group rules (block 100, mempool 10, 0 in IBD). NU5 at 5 and Vault at
    // 10 are set directly here (a regtest node refuses -nuparams scheduling both, init.cpp).
    SelectParams(CBaseChainParams::REGTEST);
    for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_YCASH,
                     Consensus::UPGRADE_BLOSSOM, Consensus::UPGRADE_HEARTWOOD, Consensus::UPGRADE_CANOPY}) {
        UpdateNetworkUpgradeParameters(idx, 1);
    }
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU5, 5);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 10);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, 10);
    const CChainParams& chainparams = Params();
    BOOST_CHECK_EQUAL(CurrentEpochBranchId(8, chainparams.GetConsensus()), NetworkUpgradeInfo[Consensus::UPGRADE_NU5].nBranchId);
    BOOST_CHECK_EQUAL(CurrentEpochBranchId(10, chainparams.GetConsensus()), VAULT_BRANCH_ID);

    CMutableTransaction mtx4 = SaplingTx();
    mtx4.vout[0].scriptPubKey = CScript() << OP_TRUE;
    const CTransaction tx4(mtx4);
    auto v5 = [&](uint32_t branch) {
        CMutableTransaction m = mtx4;
        m.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
        m.nVersion = ZIP225_TX_VERSION;
        m.nConsensusBranchId = branch;
        return CTransaction(m);
    };
    const CTransaction tx5nu5 = v5(NetworkUpgradeInfo[Consensus::UPGRADE_NU5].nBranchId);
    const CTransaction tx5vault = v5(VAULT_BRANCH_ID);

    for (bool isMined : {false, true}) {
        // NotInIBD: the default IsInitialBlockDownload would depend on the fixture's chain state.
        auto check = [&](const CTransaction& t, CValidationState& st, int h) {
            return ContextualCheckTransaction(t, st, chainparams, h, isMined, NotInIBD);
        };
        // NU5 epoch (height 8): v5 passes the version-group rules, v4 passes.
        CValidationState s8;
        BOOST_CHECK(check(tx5nu5, s8, 8));
        BOOST_CHECK(s8.GetRejectReason() != "bad-vault-tx-version-group-id");
        CValidationState s8v4;
        BOOST_CHECK(check(tx4, s8v4, 8));
        // Vault epoch (height 10, 11): v5 is invalid whatever branch id it carries; v4 passes.
        for (int h : {10, 11}) {
            for (const CTransaction* t : {&tx5nu5, &tx5vault}) {
                CValidationState s;
                BOOST_CHECK(!check(*t, s, h));
                BOOST_CHECK_EQUAL(s.GetRejectReason(), "bad-vault-tx-version-group-id");
                int dos = 0;
                BOOST_CHECK(s.IsInvalid(dos));
                BOOST_CHECK_EQUAL(dos, isMined ? 100 : 10);
                // Potentially relaxing (U-26): no ban score for a mempool transaction during IBD.
                CValidationState sIbd;
                BOOST_CHECK(!ContextualCheckTransaction(*t, sIbd, chainparams, h, isMined, InIBD));
                BOOST_CHECK(sIbd.IsInvalid(dos));
                BOOST_CHECK_EQUAL(dos, isMined ? 100 : 0);
            }
            CValidationState sv4;
            BOOST_CHECK(check(tx4, sv4, h));
        }
    }

    for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_YCASH,
                     Consensus::UPGRADE_BLOSSOM, Consensus::UPGRADE_HEARTWOOD, Consensus::UPGRADE_CANOPY,
                     Consensus::UPGRADE_NU5, Consensus::UPGRADE_PQREADY, Consensus::UPGRADE_VAULT}) {
        UpdateNetworkUpgradeParameters(idx, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    }
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(pqready_flags_by_height)
{
    // PQREADY at 100, Vault at 200: OP_CHECKPQSIG's flag from 100, CSV and the set opcodes' flag from 200,
    // Falcon from max(100, pqFalconHeight). With both at one height the flags are the pre-split union plus
    // SCRIPT_VERIFY_PQ.
    const int NONE = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
    const unsigned int VAULT_BITS = SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_VAULT;
    Consensus::Params params = Params(CBaseChainParams::REGTEST).GetConsensus();
    params.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 100;
    params.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight = 200;
    struct Row { int falconHeight; int height; unsigned int flags; };
    for (const Row& r : std::vector<Row>{
             {NONE, 99, 0U}, {NONE, 100, SCRIPT_VERIFY_PQ}, {NONE, 199, SCRIPT_VERIFY_PQ}, {NONE, 200, SCRIPT_VERIFY_PQ | VAULT_BITS},
             {0, 99, 0U}, {0, 100, SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON}, {0, 199, SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON},
             {0, 200, SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON | VAULT_BITS},
             {150, 149, SCRIPT_VERIFY_PQ}, {150, 150, SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON},
             {250, 200, SCRIPT_VERIFY_PQ | VAULT_BITS}, {250, 250, SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON | VAULT_BITS}}) {
        params.pqFalconHeight = r.falconHeight;
        BOOST_CHECK_MESSAGE(GetVaultScriptFlags(r.height, params) == r.flags, strprintf("falcon %d height %d", r.falconHeight, r.height));
        BOOST_CHECK_EQUAL(IsPQFalconActive(params, r.height), (r.flags & SCRIPT_VERIFY_PQ_FALCON) != 0);
    }
    // One height for both.
    params.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 200;
    params.pqFalconHeight = 0;
    BOOST_CHECK_EQUAL(GetVaultScriptFlags(199, params), 0U);
    BOOST_CHECK_EQUAL(GetVaultScriptFlags(200, params), SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON | VAULT_BITS);
    // PQREADY alone: never the set opcodes' flag, never CSV. Falcon follows PQREADY, not Vault.
    params.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight = NONE;
    BOOST_CHECK_EQUAL(GetVaultScriptFlags(1000000, params), SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON);
    BOOST_CHECK(IsPQFalconActive(params, 200));
    // Vault without PQREADY is not a schedule (init.cpp refuses it). The helper composes the two parts
    // independently, so CSV and the set opcodes stay with the other Vault rules (BIP68, the vault state)
    // and only OP_CHECKPQSIG and Falcon are refused.
    params.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = NONE;
    params.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight = 200;
    BOOST_CHECK_EQUAL(GetVaultScriptFlags(199, params), 0U);
    BOOST_CHECK_EQUAL(GetVaultScriptFlags(200, params), VAULT_BITS);
    BOOST_CHECK_EQUAL(GetVaultScriptFlags(1000000, params), VAULT_BITS);
    BOOST_CHECK(!IsPQFalconActive(params, 1000000));
    // The fast testnet: both at 510,400, the flags of the pre-split binary plus SCRIPT_VERIFY_PQ.
    const Consensus::Params& fast = Params(CBaseChainParams::TESTNET).GetConsensus();
    BOOST_CHECK_EQUAL(fast.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight, 510400);
    BOOST_CHECK_EQUAL(GetVaultScriptFlags(510399, fast), 0U);
    // Bonsai from 510,400 too (BZ-3).
    BOOST_CHECK_EQUAL(GetVaultScriptFlags(510400, fast), SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON | SCRIPT_VERIFY_PQ_BONSAI | VAULT_BITS);
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::MAIN).GetConsensus().vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight, NONE);
}

BOOST_AUTO_TEST_CASE(pq_v5_invalid_from_pqready)
{
    // R-A3 (v4 only) at a PQREADY-only height (10..19, Vault at 20), in a schedule a node accepts: no NU5.
    // The rule a node runs there is the one every epoch since Sapling has had: a non-Sapling version
    // group is refused with bad-sapling-tx-version-group-id (the `!nu5Active` rule of
    // ContextualCheckTransaction). The arm that names bad-vault-tx-version-group-id sits under
    // `if (nu5Active)` and is not reached; it is exercised by the case after this one.
    SelectParams(CBaseChainParams::REGTEST);
    for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_YCASH,
                     Consensus::UPGRADE_BLOSSOM, Consensus::UPGRADE_HEARTWOOD, Consensus::UPGRADE_CANOPY}) {
        UpdateNetworkUpgradeParameters(idx, 1);
    }
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 10);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, 20);
    const CChainParams& chainparams = Params();
    BOOST_CHECK(!chainparams.GetConsensus().NetworkUpgradeActive(1000000, Consensus::UPGRADE_NU5));
    BOOST_CHECK_EQUAL(CurrentEpochBranchId(10, chainparams.GetConsensus()), PQREADY_BRANCH_ID);
    BOOST_CHECK_EQUAL(CurrentEpochBranchId(19, chainparams.GetConsensus()), PQREADY_BRANCH_ID);
    BOOST_CHECK_EQUAL(CurrentEpochBranchId(20, chainparams.GetConsensus()), VAULT_BRANCH_ID);

    CMutableTransaction mtx4 = SaplingTx();
    mtx4.vout[0].scriptPubKey = CScript() << OP_TRUE;
    const CTransaction tx4(mtx4);
    CMutableTransaction m5 = mtx4;
    m5.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
    m5.nVersion = ZIP225_TX_VERSION;
    m5.nConsensusBranchId = PQREADY_BRANCH_ID;
    const CTransaction tx5(m5);
    for (bool isMined : {false, true}) {
        // 9 is the Canopy epoch: the same rule, the same reason, before PQREADY as after it.
        for (int h : {9, 10, 15, 19, 20}) {
            CValidationState s;
            BOOST_CHECK(!ContextualCheckTransaction(tx5, s, chainparams, h, isMined, NotInIBD));
            BOOST_CHECK_EQUAL(s.GetRejectReason(), "bad-sapling-tx-version-group-id");
            int dos = 0;
            BOOST_CHECK(s.IsInvalid(dos));
            BOOST_CHECK_EQUAL(dos, isMined ? 100 : 10);
            CValidationState sv4;
            BOOST_CHECK(ContextualCheckTransaction(tx4, sv4, chainparams, h, isMined, NotInIBD));
        }
    }
    for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_YCASH,
                     Consensus::UPGRADE_BLOSSOM, Consensus::UPGRADE_HEARTWOOD, Consensus::UPGRADE_CANOPY,
                     Consensus::UPGRADE_PQREADY, Consensus::UPGRADE_VAULT}) {
        UpdateNetworkUpgradeParameters(idx, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    }
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(pq_v5_invalid_from_pqready_nu5_scheduled_arm)
{
    // NOT A SCHEDULE A NODE ACCEPTS: NU5 (at 5) together with PQREADY is refused at start-up (init.cpp),
    // on every network and for -nuparams; the parameters are set by hand here. It is the only way to
    // reach the arm of R-A3 under `if (nu5Active)`: there the rule starts at PQREADY (10..19, Vault at
    // 20) with the reject reason bad-vault-tx-version-group-id, and is silent before PQREADY.
    SelectParams(CBaseChainParams::REGTEST);
    for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_YCASH,
                     Consensus::UPGRADE_BLOSSOM, Consensus::UPGRADE_HEARTWOOD, Consensus::UPGRADE_CANOPY}) {
        UpdateNetworkUpgradeParameters(idx, 1);
    }
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU5, 5);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 10);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, 20);
    const CChainParams& chainparams = Params();
    BOOST_CHECK_EQUAL(CurrentEpochBranchId(10, chainparams.GetConsensus()), PQREADY_BRANCH_ID);
    BOOST_CHECK_EQUAL(CurrentEpochBranchId(19, chainparams.GetConsensus()), PQREADY_BRANCH_ID);
    BOOST_CHECK_EQUAL(CurrentEpochBranchId(20, chainparams.GetConsensus()), VAULT_BRANCH_ID);

    CMutableTransaction mtx4 = SaplingTx();
    mtx4.vout[0].scriptPubKey = CScript() << OP_TRUE;
    const CTransaction tx4(mtx4);
    CMutableTransaction m5 = mtx4;
    m5.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
    m5.nVersion = ZIP225_TX_VERSION;
    m5.nConsensusBranchId = PQREADY_BRANCH_ID;
    const CTransaction tx5(m5);
    for (bool isMined : {false, true}) {
        CValidationState s9;
        ContextualCheckTransaction(tx5, s9, chainparams, 9, isMined, NotInIBD);
        BOOST_CHECK(s9.GetRejectReason() != "bad-vault-tx-version-group-id");
        for (int h : {10, 15, 19, 20}) {
            CValidationState s;
            BOOST_CHECK(!ContextualCheckTransaction(tx5, s, chainparams, h, isMined, NotInIBD));
            BOOST_CHECK_EQUAL(s.GetRejectReason(), "bad-vault-tx-version-group-id");
            CValidationState sv4;
            BOOST_CHECK(ContextualCheckTransaction(tx4, sv4, chainparams, h, isMined, NotInIBD));
        }
    }
    for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_YCASH,
                     Consensus::UPGRADE_BLOSSOM, Consensus::UPGRADE_HEARTWOOD, Consensus::UPGRADE_CANOPY,
                     Consensus::UPGRADE_NU5, Consensus::UPGRADE_PQREADY, Consensus::UPGRADE_VAULT}) {
        UpdateNetworkUpgradeParameters(idx, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    }
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(pq_rechecks_refuse_v5)
{
    // Quantum spec R-A3: the mempool/miner rechecks build their sighash data with placeholder coins for
    // inputs the view cannot see, inert only for a v4 (ZIP-243) sighash. A non-v4 transaction with a PQ
    // input (RecheckPQScripts) or a template input (RecheckTemplateScripts) is refused explicitly.
    SelectParams(CBaseChainParams::REGTEST);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, 1);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, 1);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 10);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, 10);
    const Consensus::Params& params = Params().GetConsensus();

    const PQKey key = MakeKey(SLH, 0x51);
    const CScript pqspk = PQPKH(KeyHashBytes(SLH, key.pk), SLH);
    vault::VaultParams vp;
    vp.tag = {'T', 'E', 'S', 'T'};
    vp.setId = uint256S("0x11");
    vp.cancelSetId = uint256S("0x22");
    vp.delay = 5;
    vp.ownerHeight = 1000;
    vp.owner = CPQKeyID(SLH, uint256S("0x33"));
    const CScript vspk = vault::BuildVault(vp);

    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    CMutableTransaction fund = SaplingTx();
    fund.vin[0].prevout = COutPoint(uint256S("02"), 0);
    fund.vout.resize(3);
    fund.vout[0].scriptPubKey = pqspk;
    fund.vout[1].scriptPubKey = vspk;
    fund.vout[2].scriptPubKey = CScript() << OP_TRUE;
    for (auto& o : fund.vout) o.nValue = 5000;
    const CTransaction fundTx(fund);
    view.ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);

    auto spend = [&](uint32_t n, bool v5) {
        CMutableTransaction m = SaplingTx();
        m.vin[0].prevout = COutPoint(fundTx.GetHash(), n);
        if (v5) {
            m.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
            m.nVersion = ZIP225_TX_VERSION;
            m.nConsensusBranchId = VAULT_BRANCH_ID;
        }
        return CTransaction(m);
    };
    const std::string R_A3 = "non-v4 transaction (R-A3)";
    // PQ input: v5 refused before any digest; v4 reaches the script (an empty scriptSig fails there).
    std::optional<std::string> pq5 = vault::RecheckPQScripts(spend(0, true), view, 10, nullptr, params);
    BOOST_REQUIRE(pq5);
    BOOST_CHECK_EQUAL(*pq5, R_A3);
    std::optional<std::string> pq4 = vault::RecheckPQScripts(spend(0, false), view, 10, nullptr, params);
    BOOST_REQUIRE(pq4);
    BOOST_CHECK(*pq4 != R_A3);
    // Template input: the same.
    std::optional<std::string> t5 = vault::RecheckTemplateScripts(spend(1, true), view, 10, nullptr, params);
    BOOST_REQUIRE(t5);
    BOOST_CHECK_EQUAL(*t5, R_A3);
    std::optional<std::string> t4 = vault::RecheckTemplateScripts(spend(1, false), view, 10, nullptr, params);
    BOOST_REQUIRE(t4);
    BOOST_CHECK(*t4 != R_A3);
    // The vault template carries OP_CHECKPQSIG (its owner selectors), so a v5 spend of it is refused
    // by both rechecks; neither refuses a transaction that does not reach it (no PQ, no template input).
    BOOST_CHECK(vault::RecheckPQScripts(spend(1, true), view, 10, nullptr, params) == R_A3);
    BOOST_CHECK(!vault::RecheckTemplateScripts(spend(0, true), view, 10, nullptr, params));
    BOOST_CHECK(!vault::RecheckPQScripts(spend(2, true), view, 10, nullptr, params));
    // The miner's call (forTemplate) skips the template inputs Try has just verified: the v4 vault
    // spend's only input is one, so nothing is left to check; the R-A3 refusal still applies.
    BOOST_CHECK(vault::RecheckPQScripts(spend(1, false), view, 10, nullptr, params));
    BOOST_CHECK(!vault::RecheckPQScripts(spend(1, false), view, 10, nullptr, params, /*forTemplate=*/true));
    BOOST_CHECK(vault::RecheckPQScripts(spend(1, true), view, 10, nullptr, params, /*forTemplate=*/true) == R_A3);
    BOOST_CHECK(vault::RecheckPQScripts(spend(0, false), view, 10, nullptr, params, /*forTemplate=*/true));
    BOOST_CHECK(!vault::RecheckTemplateScripts(spend(2, true), view, 10, nullptr, params));

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    SelectParams(CBaseChainParams::MAIN);
}

// ---- The PQREADY coinbase rule (PQREADY plan PQ-D4..PQ-D6, PQ-D11..PQ-D13, PQ-D22; doc/pqready.md) ----

/** IsPQCoinbaseScript where no Bonsai height is set, so at any height. */
static bool Eligible(const CScript& script) { return IsPQCoinbaseScript(Params(CBaseChainParams::MAIN).GetConsensus(), 4000000, script); }

static CScript PQCoinbaseShape(opcodetype schemeOp, size_t hashLen = 32, opcodetype last = OP_CHECKPQSIG)
{
    CScript s;
    s << std::vector<unsigned char>(hashLen, 0x42);
    s << schemeOp << last;
    return s;
}

BOOST_AUTO_TEST_CASE(pq_coinbase_script_predicate)
{
    // Each registered scheme, as GetScriptForDestination writes it.
    for (uint8_t scheme : {pq::SCHEME_SLH_DSA_SHA2_128S, pq::SCHEME_FN_DSA_512}) {
        CPQKeyID id;
        id.scheme = scheme;
        id.hash = uint256S("0x4242424242424242424242424242424242424242424242424242424242424242");
        const CScript spk = GetScriptForDestination(CTxDestination(id));
        BOOST_CHECK_EQUAL(spk.size(), 35U);
        BOOST_CHECK(Eligible(spk));
    }
    // The predicate asks the registry, not two opcode literals: for every scheme number a script can
    // name as OP_n it agrees with pq::IsKnownScheme, so registering a scheme is all a later one needs.
    for (int n = 1; n <= 16; n++) {
        const CScript spk = PQCoinbaseShape(CScript::EncodeOP_N(n));
        BOOST_CHECK_EQUAL(spk.size(), 35U);
        BOOST_CHECK_MESSAGE(Eligible(spk) == pq::IsKnownScheme((uint8_t)n), "scheme " << n);
    }
    BOOST_CHECK(!Eligible(PQCoinbaseShape(OP_3)));            // an unknown scheme byte
    BOOST_CHECK(!Eligible(PQCoinbaseShape(OP_16)));
    BOOST_CHECK(!Eligible(PQCoinbaseShape(OP_0)));
    BOOST_CHECK(!Eligible(PQCoinbaseShape(OP_1NEGATE)));
    BOOST_CHECK(!Eligible(PQCoinbaseShape(OP_NOP)));
    {
        // the scheme as a one-byte push (01 01), not OP_1: 36 bytes
        CScript s;
        s << std::vector<unsigned char>(32, 0x42);
        s << std::vector<unsigned char>{0x01} << OP_CHECKPQSIG;
        BOOST_CHECK(!Eligible(s));
    }
    // Wrong lengths: a 31- and a 33-byte key hash, a trailing byte, a missing opcode, the empty script.
    BOOST_CHECK(!Eligible(PQCoinbaseShape(OP_1, 31)));
    BOOST_CHECK(!Eligible(PQCoinbaseShape(OP_1, 33)));
    BOOST_CHECK(!Eligible(PQCoinbaseShape(OP_1) << OP_NOP));
    {
        const CScript good = PQCoinbaseShape(OP_1);
        BOOST_CHECK(!Eligible(CScript(good.begin(), good.end() - 1)));
        // 35 bytes whose first byte is not the 32-byte push
        std::vector<unsigned char> raw(good.begin(), good.end());
        raw[0] = 0x21;
        BOOST_CHECK(!Eligible(CScript(raw.begin(), raw.end())));
    }
    BOOST_CHECK(!Eligible(CScript()));
    // The right bytes with another last opcode.
    BOOST_CHECK(!Eligible(PQCoinbaseShape(OP_1, 32, OP_CHECKSIG)));
    BOOST_CHECK(!Eligible(PQCoinbaseShape(OP_1, 32, OP_CHECKSETSIG)));
    // Every other kind of output script: P2PKH, P2SH, P2PK, a data output, TX_PQCHANNEL.
    const CKey key = CKey::TestOnlyRandomKey(true);
    BOOST_CHECK(!Eligible(GetScriptForDestination(CTxDestination(key.GetPubKey().GetID()))));
    BOOST_CHECK(!Eligible(GetScriptForDestination(CTxDestination(CScriptID(CScript() << OP_TRUE)))));
    BOOST_CHECK(!Eligible(CScript() << ToByteVector(key.GetPubKey()) << OP_CHECKSIG));
    BOOST_CHECK(!Eligible(CScript() << OP_RETURN << std::vector<unsigned char>(32, 0x42)));
    {
        CPQKeyID client;
        client.scheme = pq::SCHEME_SLH_DSA_SHA2_128S;
        client.hash = uint256S("0x42");
        const CScript channel = GetScriptForPQChannel(client, key.GetPubKey(), 100);
        BOOST_CHECK(!channel.empty());
        BOOST_CHECK(!Eligible(channel));
    }
}

BOOST_AUTO_TEST_CASE(pq_coinbase_step_heights)
{
    // Step 1 from nPQCoinbaseHeight (with PQREADY active), step 2 from nPQCoinbaseOnlyHeight; either unset
    // is never. The waiver CheckTxInputs asks: from step 2 every coinbase output, from step 1 a post-quantum one.
    const int NONE = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
    const CScript pqSlh = PQCoinbaseShape(OP_1), pqFalcon = PQCoinbaseShape(OP_2), unknown = PQCoinbaseShape(OP_3);
    const CKey key = CKey::TestOnlyRandomKey(true);
    const CScript p2pkh = GetScriptForDestination(CTxDestination(key.GetPubKey().GetID()));
    Consensus::Params params = Params(CBaseChainParams::REGTEST).GetConsensus();
    params.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 100;
    // The compiled default: neither height.
    BOOST_CHECK_EQUAL(params.nPQCoinbaseHeight, NONE);
    BOOST_CHECK_EQUAL(params.nPQCoinbaseOnlyHeight, NONE);
    for (int h : {0, 99, 100, 1000000}) {
        BOOST_CHECK(!IsPQCoinbaseStep1Active(params, h));
        BOOST_CHECK(!IsPQCoinbaseStep2Active(params, h));
        BOOST_CHECK(!IsCoinbaseShieldingWaived(params, h, pqSlh));
        BOOST_CHECK(!IsCoinbaseShieldingWaived(params, h, p2pkh));
    }
    // Mainnet has neither height; the default testnet profile (fast) has both (PQ-D29;
    // testnet_params_tests/pq_coinbase_heights_fast_only checks every profile).
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::MAIN).GetConsensus().nPQCoinbaseHeight, NONE);
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::MAIN).GetConsensus().nPQCoinbaseOnlyHeight, NONE);
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::TESTNET).GetConsensus().nPQCoinbaseHeight, 527008);
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::TESTNET).GetConsensus().nPQCoinbaseOnlyHeight, 535072);
    // Step 1 at 120, no step 2: never enforced, at any height.
    params.nPQCoinbaseHeight = 120;
    for (int h : {119, 120, 121, 1000000}) {
        BOOST_CHECK_EQUAL(IsPQCoinbaseStep1Active(params, h), h >= 120);
        BOOST_CHECK(!IsPQCoinbaseStep2Active(params, h));
        BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(params, h, pqSlh), h >= 120);
        BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(params, h, pqFalcon), h >= 120);     // the waiver does not ask Falcon's height:
                                                                                         // the script check of the spend does
        BOOST_CHECK(!IsCoinbaseShieldingWaived(params, h, unknown));
        BOOST_CHECK(!IsCoinbaseShieldingWaived(params, h, p2pkh));
        BOOST_CHECK(!IsCoinbaseShieldingWaived(params, h, CScript()));
    }
    // Step 2 at 200: from it every coinbase output is released.
    params.nPQCoinbaseOnlyHeight = 200;
    for (int h : {119, 120, 199, 200, 201}) {
        BOOST_CHECK_EQUAL(IsPQCoinbaseStep2Active(params, h), h >= 200);
        BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(params, h, pqSlh), h >= 120);
        BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(params, h, p2pkh), h >= 200);
        BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(params, h, unknown), h >= 200);
    }
    // Step 1 needs PQREADY active: a height below it (start-up refuses the schedule) exempts nothing early.
    params.nPQCoinbaseHeight = 50;
    params.nPQCoinbaseOnlyHeight = NONE;
    BOOST_CHECK(!IsPQCoinbaseStep1Active(params, 99));
    BOOST_CHECK(IsPQCoinbaseStep1Active(params, 100));
}

BOOST_AUTO_TEST_CASE(pq_coinbase_step2_contextual)
{
    // Step 2 in ContextualCheckTransaction: from nPQCoinbaseOnlyHeight every coinbase output that carries
    // value pays a coinbase-eligible post-quantum script; an output of value zero is not examined.
    // Falcon is active from genesis here (the scheme rule is pq_coinbase_scheme_inactive's subject).
    mapArgs["-pqfalcon"] = "1";
    SelectParams(CBaseChainParams::REGTEST);
    mapArgs.erase("-pqfalcon");
    const std::vector<Consensus::UpgradeIndex> upgrades = {
        Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_YCASH,
        Consensus::UPGRADE_BLOSSOM, Consensus::UPGRADE_HEARTWOOD, Consensus::UPGRADE_CANOPY};
    for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, 1);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 10);
    UpdateRegtestPQCoinbaseHeights(10, 20);
    const CChainParams& chainparams = Params();

    const CKey key = CKey::TestOnlyRandomKey(true);
    const CScript pqSlh = PQCoinbaseShape(OP_1), pqFalcon = PQCoinbaseShape(OP_2), unknown = PQCoinbaseShape(OP_3);
    const CScript p2pkh = GetScriptForDestination(CTxDestination(key.GetPubKey().GetID()));
    const CScript p2sh = GetScriptForDestination(CTxDestination(CScriptID(CScript() << OP_TRUE)));
    const CScript p2pk = CScript() << ToByteVector(key.GetPubKey()) << OP_CHECKSIG;
    const CScript data = CScript() << OP_RETURN << std::vector<unsigned char>(40, 0x59);

    auto coinbase = [&](int h, const std::vector<CTxOut>& outs) {
        CMutableTransaction m = CreateNewContextualCMutableTransaction(chainparams.GetConsensus(), h, false);
        m.vin.resize(1);
        m.vin[0].prevout.SetNull();
        m.vin[0].scriptSig = CScript() << h << OP_0;
        m.nExpiryHeight = 0;
        m.vout = outs;
        const CTransaction tx(m);
        BOOST_CHECK(tx.IsCoinBase());
        return tx;
    };
    auto reason = [&](int h, const std::vector<CTxOut>& outs) {
        CValidationState st;
        const bool ok = ContextualCheckTransaction(coinbase(h, outs), st, chainparams, h, true, NotInIBD);
        if (ok) return std::string("");
        int dos = 0;
        BOOST_CHECK(st.IsInvalid(dos));
        BOOST_CHECK_EQUAL(dos, 100);
        return st.GetRejectReason();
    };
    const std::string NOT_PQ = "bad-cb-pq-only-output-not-pq";
    const CAmount V = 5 * COIN;

    // Below the height (the grace period, 19): every kind is a valid coinbase output.
    for (const CScript& s : {pqSlh, pqFalcon, unknown, p2pkh, p2sh, p2pk, data})
        BOOST_CHECK_EQUAL(reason(19, {CTxOut(V, s)}), "");
    BOOST_CHECK_EQUAL(reason(19, {CTxOut(V, p2pkh), CTxOut(V, pqSlh)}), "");

    for (int h : {20, 21, 500}) {
        // each scheme; two post-quantum outputs (a miner and a fund paid at a post-quantum script)
        BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, pqSlh)}), "");
        BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, pqFalcon)}), "");
        BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, pqSlh), CTxOut(V / 20, pqFalcon)}), "");
        // a zero-value data output beside them, in any position; a zero-value output of any script
        BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, pqSlh), CTxOut(0, data)}), "");
        BOOST_CHECK_EQUAL(reason(h, {CTxOut(0, data), CTxOut(V, pqFalcon)}), "");
        BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, pqSlh), CTxOut(0, p2pkh)}), "");
        BOOST_CHECK_EQUAL(reason(h, {CTxOut(0, data)}), "");
        // a value-carrying output of any other kind, alone or mixed, first or last
        for (const CScript& s : {p2pkh, p2sh, p2pk, unknown, data, CScript()}) {
            BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, s)}), NOT_PQ);
            BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, pqSlh), CTxOut(1, s)}), NOT_PQ);
            BOOST_CHECK_EQUAL(reason(h, {CTxOut(1, s), CTxOut(V, pqSlh)}), NOT_PQ);
        }
    }
    // A transaction that is no coinbase is not examined by the rule.
    {
        CMutableTransaction m = CreateNewContextualCMutableTransaction(chainparams.GetConsensus(), 25, false);
        m.vin.resize(1);
        m.vin[0].prevout = COutPoint(uint256S("0x01"), 0);
        m.nExpiryHeight = 0;
        m.vout.push_back(CTxOut(V, p2pkh));
        CValidationState st;
        BOOST_CHECK(ContextualCheckTransaction(CTransaction(m), st, chainparams, 25, true, NotInIBD));
    }
    // With no step 2 height the rule is never enforced.
    UpdateRegtestPQCoinbaseHeights(10, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    for (int h : {20, 500, 1000000})
        BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, p2pkh), CTxOut(V, p2pk)}), "");

    UpdateRegtestPQCoinbaseHeights(Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    SelectParams(CBaseChainParams::REGTEST);   // Falcon's regtest height back to none
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(pq_coinbase_scheme_inactive)
{
    // From step 1 a coinbase output that carries value may not pay a coinbase-eligible script whose scheme
    // is not active at the block's height: bad-cb-pq-scheme-inactive. Before step 1 nothing changes. In
    // step 2 this reason is given, over every output, before bad-cb-pq-only-output-not-pq.
    const int NONE = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
    const std::vector<Consensus::UpgradeIndex> upgrades = {
        Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_YCASH,
        Consensus::UPGRADE_BLOSSOM, Consensus::UPGRADE_HEARTWOOD, Consensus::UPGRADE_CANOPY};
    const CKey key = CKey::TestOnlyRandomKey(true);
    const CScript pqSlh = PQCoinbaseShape(OP_1), pqFalcon = PQCoinbaseShape(OP_2), unknown = PQCoinbaseShape(OP_3);
    const CScript p2pkh = GetScriptForDestination(CTxDestination(key.GetPubKey().GetID()));
    const std::string INACTIVE = "bad-cb-pq-scheme-inactive", NOT_PQ = "bad-cb-pq-only-output-not-pq";
    const CAmount V = 5 * COIN;

    // The predicate: scheme 0x01 from PQREADY, scheme 0x02 from pqFalconHeight; a script that is not
    // coinbase-eligible is never "inactive" (an unknown scheme byte is another script).
    {
        Consensus::Params params = Params(CBaseChainParams::REGTEST).GetConsensus();
        params.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 10;
        params.pqFalconHeight = NONE;
        for (int h : {0, 9, 10, 1000000}) {
            BOOST_CHECK_EQUAL(IsPQCoinbaseSchemeInactive(params, h, pqSlh), h < 10);
            BOOST_CHECK(IsPQCoinbaseSchemeInactive(params, h, pqFalcon));
            for (const CScript& s : {unknown, p2pkh, CScript(), PQCoinbaseShape(OP_1, 31)})
                BOOST_CHECK(!IsPQCoinbaseSchemeInactive(params, h, s));
        }
        params.pqFalconHeight = 15;
        for (int h : {9, 10, 14, 15, 16})
            BOOST_CHECK_EQUAL(IsPQCoinbaseSchemeInactive(params, h, pqFalcon), h < 15);
        params.pqFalconHeight = 0;   // Falcon needs PQREADY as scheme 0x01 does
        BOOST_CHECK(IsPQCoinbaseSchemeInactive(params, 9, pqFalcon));
        BOOST_CHECK(!IsPQCoinbaseSchemeInactive(params, 10, pqFalcon));
    }

    // PQREADY 10, step 1 at 12, step 2 at 20; Falcon: never, then from 15.
    for (int falcon : {NONE, 15}) {
        if (falcon != NONE) mapArgs["-pqfalconheight"] = strprintf("%d", falcon);
        SelectParams(CBaseChainParams::REGTEST);
        mapArgs.erase("-pqfalconheight");
        for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, 1);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 10);
        UpdateRegtestPQCoinbaseHeights(12, 20);
        const CChainParams& chainparams = Params();
        BOOST_CHECK_EQUAL(chainparams.GetConsensus().pqFalconHeight, falcon);
        auto coinbase = [&](int h, const std::vector<CTxOut>& outs) {
            CMutableTransaction m = CreateNewContextualCMutableTransaction(chainparams.GetConsensus(), h, false);
            m.vin.resize(1);
            m.vin[0].prevout.SetNull();
            m.vin[0].scriptSig = CScript() << h << OP_0;
            m.nExpiryHeight = 0;
            m.vout = outs;
            return m;
        };
        auto reasonOf = [&](const CMutableTransaction& m, int h) {
            CValidationState st;
            if (ContextualCheckTransaction(CTransaction(m), st, chainparams, h, true, NotInIBD)) return std::string("");
            int dos = 0;
            BOOST_CHECK(st.IsInvalid(dos));
            BOOST_CHECK_EQUAL(dos, 100);
            return st.GetRejectReason();
        };
        auto reason = [&](int h, const std::vector<CTxOut>& outs) { return reasonOf(coinbase(h, outs), h); };
        for (int h : {9, 10, 11, 12, 14, 15, 19, 20, 21, 500}) {
            const bool step1 = h >= 12, step2 = h >= 20;
            const bool falconInactive = falcon == NONE || h < falcon;
            const std::string falconReason = step1 && falconInactive ? INACTIVE : "";
            // an SLH-DSA output is never refused by the scheme rule
            BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, pqSlh)}), "");
            // a Falcon output: valid before step 1 whatever Falcon's height, refused from step 1 until Falcon is active
            BOOST_CHECK_MESSAGE(reason(h, {CTxOut(V, pqFalcon)}) == falconReason, "falcon " << falcon << " h " << h);
            BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, pqSlh), CTxOut(1, pqFalcon)}), falconReason);
            BOOST_CHECK_EQUAL(reason(h, {CTxOut(1, pqFalcon), CTxOut(V, pqSlh)}), falconReason);
            // an output of value zero is not examined
            BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, pqSlh), CTxOut(0, pqFalcon)}), "");
            // an unknown scheme byte is not a post-quantum script: the scheme rule is silent, step 2 refuses it
            BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, unknown)}), step2 ? NOT_PQ : "");
            // the order across outputs: the scheme reason before the step 2 output reason, wherever the outputs are
            const std::string both = step1 && falconInactive ? INACTIVE : step2 ? NOT_PQ : "";
            BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, p2pkh), CTxOut(V, pqFalcon)}), both);
            BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, pqFalcon), CTxOut(V, p2pkh)}), both);
        }
        // A transaction that is no coinbase may pay a Falcon script at any height (it always could).
        {
            CMutableTransaction m = CreateNewContextualCMutableTransaction(chainparams.GetConsensus(), 13, false);
            m.vin.resize(1);
            m.vin[0].prevout = COutPoint(uint256S("0x01"), 0);
            m.nExpiryHeight = 0;
            m.vout.push_back(CTxOut(V, pqFalcon));
            CValidationState st;
            BOOST_CHECK(ContextualCheckTransaction(CTransaction(m), st, chainparams, 13, true, NotInIBD));
        }
        // With no step 1 height the rule is never enforced.
        UpdateRegtestPQCoinbaseHeights(NONE, NONE);
        for (int h : {12, 20, 1000000}) BOOST_CHECK_EQUAL(reason(h, {CTxOut(V, pqFalcon)}), "");
        for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, NONE);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, NONE);
    }
    SelectParams(CBaseChainParams::REGTEST);
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(pq_coinbase_predicate_agrees_with_solver_and_pools)
{
    // Three places know the TX_PQPKH shape: the consensus predicate (the registry, OP_1..OP_16), Solver and the
    // value-pool classifier (both OP_1 | OP_2 literals). They agree for every scheme byte today. A third
    // registered scheme would be a coinbase-eligible script that Solver does not call TX_PQPKH and the pools
    // do not count as transparent_pq: this test then fails, which is the reminder to move the two literals.
    for (int n = 0; n <= 16; n++) {
        const CScript spk = PQCoinbaseShape(CScript::EncodeOP_N(n));
        txnouttype type;
        std::vector<std::vector<unsigned char>> solutions;
        const bool solver = Solver(spk, type, solutions) && type == TX_PQPKH;
        const bool pools = valuepools::ClassifyTransparentScript(spk).cls == valuepools::PoolClass::TRANSPARENT_PQ;
        if (n == 3) {   // Bonsai (BZ-D9a): Solver and the pools name OP_3 TX_PQPKH everywhere, eligibility follows its height
            BOOST_CHECK_MESSAGE(solver && pools, "Bonsai, scheme " << n);
            continue;
        }
        BOOST_CHECK_MESSAGE(Eligible(spk) == solver, "Solver, scheme " << n);
        BOOST_CHECK_MESSAGE(Eligible(spk) == pools, "value pools, scheme " << n);
    }
    for (const CScript& s : {PQCoinbaseShape(OP_1, 31), PQCoinbaseShape(OP_1, 33), PQCoinbaseShape(OP_1) << OP_NOP,
                             PQCoinbaseShape(OP_1, 32, OP_CHECKSIG), CScript()}) {
        txnouttype type;
        std::vector<std::vector<unsigned char>> solutions;
        BOOST_CHECK(!(Solver(s, type, solutions) && type == TX_PQPKH));
        BOOST_CHECK(valuepools::ClassifyTransparentScript(s).cls != valuepools::PoolClass::TRANSPARENT_PQ);
        BOOST_CHECK(!Eligible(s));
    }
}

BOOST_AUTO_TEST_CASE(pq_coinbase_record_run_refusal)
{
    // getcoinbasetemplatefor's refusal of a record run (yugen::RecordRunCoinbaseRefusal). Since the mempool sweeps a
    // bundle whose payee table has no valid block at the next height (StaleInPool), no functional test can name one
    // to the RPC; the reasons are checked here. PQREADY 10, step 1 at 12, step 2 at 20, Falcon from 15.
    const CScript pqSlh = PQCoinbaseShape(OP_1), pqFalcon = PQCoinbaseShape(OP_2);
    const CKey key = CKey::TestOnlyRandomKey(true);
    const CScript p2pkh = GetScriptForDestination(CTxDestination(key.GetPubKey().GetID()));
    const std::string NOT_PQ = "pq-coinbase-record-run-not-pq", INACTIVE = "pq-coinbase-record-run-scheme-inactive";
    Consensus::Params params = Params(CBaseChainParams::REGTEST).GetConsensus();
    params.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 10;
    params.nPQCoinbaseHeight = 12;
    params.nPQCoinbaseOnlyHeight = 20;
    params.pqFalconHeight = 15;
    const CAmount V = COIN;
    using Run = std::vector<std::pair<CAmount, CScript>>;
    for (int h : {9, 11, 12, 14, 15, 19, 20, 21}) {
        // an empty run, and a post-quantum payee of an active scheme, are never refused
        BOOST_CHECK_EQUAL(yugen::RecordRunCoinbaseRefusal({}, h, params), "");
        BOOST_CHECK_EQUAL(yugen::RecordRunCoinbaseRefusal(Run{{V, pqSlh}}, h, params), "");
        // a P2PKH payee: refused from step 2 only
        BOOST_CHECK_EQUAL(yugen::RecordRunCoinbaseRefusal(Run{{V, pqSlh}, {V, p2pkh}}, h, params), h >= 20 ? NOT_PQ : "");
        // an FN-DSA-512 payee below the Falcon height: refused from step 1 only
        BOOST_CHECK_EQUAL(yugen::RecordRunCoinbaseRefusal(Run{{V, pqFalcon}}, h, params), (h >= 12 && h < 15) ? INACTIVE : "");
        // an entry of value zero is not examined
        BOOST_CHECK_EQUAL(yugen::RecordRunCoinbaseRefusal(Run{{0, p2pkh}, {0, pqFalcon}}, h, params), "");
    }
    // both in one run, in either order: not-pq is checked over the whole run first
    params.pqFalconHeight = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
    BOOST_CHECK_EQUAL(yugen::RecordRunCoinbaseRefusal(Run{{V, pqFalcon}, {V, p2pkh}}, 20, params), NOT_PQ);
    BOOST_CHECK_EQUAL(yugen::RecordRunCoinbaseRefusal(Run{{V, p2pkh}, {V, pqFalcon}}, 20, params), NOT_PQ);
    BOOST_CHECK_EQUAL(yugen::RecordRunCoinbaseRefusal(Run{{V, pqFalcon}, {V, p2pkh}}, 19, params), INACTIVE);
    // neither step height set: nothing is refused
    params.nPQCoinbaseHeight = params.nPQCoinbaseOnlyHeight = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
    BOOST_CHECK_EQUAL(yugen::RecordRunCoinbaseRefusal(Run{{V, p2pkh}, {V, pqFalcon}}, 1000000, params), "");
}

BOOST_AUTO_TEST_CASE(pq_coinbase_run_scripts_all)
{
    // yugen::TxRunScriptsAll, the template and mempool policy's walk of a bundle's payee table:
    // version, count n, n * 129 bytes, payee count (2 bytes, little endian), then <len> <script> per payee.
    const CScript pqSlh = PQCoinbaseShape(OP_1), pqFalcon = PQCoinbaseShape(OP_2);
    const CKey key = CKey::TestOnlyRandomKey(true);
    const CScript p2pkh = GetScriptForDestination(CTxDestination(key.GetPubKey().GetID()));
    auto bundle = [](const std::vector<unsigned char>& transfer) {
        CMutableTransaction m;
        m.fOverwintered = true;
        m.nVersionGroupId = YUGEN_VERSION_GROUP_ID;
        m.nVersion = SAPLING_TX_VERSION;
        m.yugen.transfer = transfer;
        return CTransaction(m);
    };
    auto table = [](const std::vector<CScript>& payees) {
        std::vector<unsigned char> b{yugen::BUNDLE_VERSION, 0x01, 0x02};
        b.insert(b.end(), 128, 0xaa);
        b.push_back(payees.size() & 0xff);
        b.push_back(payees.size() >> 8);
        for (const CScript& s : payees) { b.push_back((uint8_t)s.size()); b.insert(b.end(), s.begin(), s.end()); }
        return b;
    };
    int seen = 0;
    const auto count = [&](const CScript&) { seen++; return true; };
    BOOST_CHECK(bundle(table({pqSlh})).IsYugenBundle());
    // every payee post-quantum; a mixed table in either order; zero payees
    BOOST_CHECK(yugen::TxRunScriptsAll(bundle(table({pqSlh, pqFalcon})), Eligible));
    BOOST_CHECK(!yugen::TxRunScriptsAll(bundle(table({pqSlh, p2pkh})), Eligible));
    BOOST_CHECK(!yugen::TxRunScriptsAll(bundle(table({p2pkh, pqSlh})), Eligible));
    BOOST_CHECK(yugen::TxRunScriptsAll(bundle(table({})), Eligible));
    BOOST_CHECK(yugen::TxRunScriptsAll(bundle(table({})), [](const CScript&) { return false; }));
    BOOST_CHECK(yugen::TxRunScriptsAll(bundle(table({pqSlh, p2pkh, pqFalcon})), count));
    BOOST_CHECK_EQUAL(seen, 3);
    // a predicate with state (the scheme-active test at a height)
    BOOST_CHECK(!yugen::TxRunScriptsAll(bundle(table({pqSlh, pqFalcon})), [&](const CScript& s) { return s != pqFalcon; }));
    // truncated tables: after the version byte, inside the 129-byte entries, before the payee count
    for (size_t len : {(size_t)1, (size_t)2, (size_t)60, (size_t)131, (size_t)132}) {
        std::vector<unsigned char> b = table({p2pkh});
        b.resize(len);
        seen = 0;
        BOOST_CHECK_MESSAGE(yugen::TxRunScriptsAll(bundle(b), [](const CScript&) { return false; }), "length " << len);
    }
    // the payee count says two, the bytes hold one: the one is read, nothing past the end
    {
        std::vector<unsigned char> b = table({pqSlh});
        b[131] = 2;
        seen = 0;
        BOOST_CHECK(yugen::TxRunScriptsAll(bundle(b), count));
        BOOST_CHECK_EQUAL(seen, 1);
    }
    // a length byte that runs past the end: the script is what is left (and is not post-quantum)
    {
        std::vector<unsigned char> b = table({pqSlh});
        b[133] = 200;
        CScript got;
        BOOST_CHECK(yugen::TxRunScriptsAll(bundle(b), [&](const CScript& s) { got = s; return true; }));
        BOOST_CHECK(got == pqSlh);
        BOOST_CHECK(!yugen::TxRunScriptsAll(bundle(std::vector<unsigned char>(b.begin(), b.end() - 5)), Eligible));
        b.resize(134);   // the length byte is the last byte: an empty script
        BOOST_CHECK(yugen::TxRunScriptsAll(bundle(b), [&](const CScript& s) { got = s; return true; }));
        BOOST_CHECK(got.empty());
    }
    // a transaction that is no bundle passes whatever the predicate
    BOOST_CHECK(yugen::TxRunScriptsAll(CTransaction(CMutableTransaction()), [](const CScript&) { return false; }));
}

BOOST_AUTO_TEST_SUITE_END()
