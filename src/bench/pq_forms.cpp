// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Measurements of all post-quantum input forms side by side (beta7 TR-10, doc/pqready.md "Measurements"). Beside
// pq_shared.cpp (SLH-DSA and Falcon, 1, 10 and 50 coins) and pq_bonsai.cpp (one verification and one input of each
// scheme, Bonsai signing):
//   PQFormSizes          the sizes and fees of shared-signatures.md §1 and falcon-multisig.md §3.4, asserted exactly
//   PQSign*              one signature of each scheme; a multisig input is k Falcon signatures
//   PQOrdinaryBonsai*,   the inputs of 1, 10 and 50 Bonsai coins, one by one and as a group
//   PQSharedBonsai*
//   PQMultisig*          one input of 2-of-3, 3-of-5 and 5-of-16
//   PQBlock*             the script checks of a whole 2 MB block of one form, one thread. Beta6 forms: valid inputs
//                        of 41 bytes that each cost one full Falcon or SLH-DSA verification returning false (key and
//                        signature over another message in the spent output, OP_CHECKPQSIG OP_DROP OP_1). New forms: the same with Bonsai; 6-of-6 multisig
//                        inputs (the most verifications per byte with the keys in the scriptSig); Falcon groups of two.
// Each run asserts every verdict, so a broken check stops the run instead of timing a failure.
// PQ_BENCH_EXPORT=<dir>: PQFormSizes also writes one signed spend of one coin of each scheme and one 2-of-3 multisig
// spend to <dir>/<form>.txt ("<value> <spent script hex> <transaction hex>"), the inputs of kogany's bench pq_forms.

#include "bench.h"

#include "consensus/consensus.h"
#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "crypto/sha256.h"
#include "amount.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqmultisig.h"
#include "script/pqshared.h"
#include "script/standard.h"
#include "streams.h"
#include "util/strencodings.h"
#include "uint256.h"
#include "version.h"
#include "zip317.h"

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> valtype;

const uint32_t BRANCH = 0x50515231;   // PQREADY
const unsigned int FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON | SCRIPT_VERIFY_PQ_BONSAI;

struct Key {
    uint8_t scheme;
    valtype seed, pk, sk;
    CScript spk;   // TX_PQPKH
};

Key MakeKey(uint8_t scheme, unsigned char fill)
{
    Key k;
    k.scheme = scheme;
    if (scheme == pq::SCHEME_BONSAI) {
        k.seed = valtype(pq::BONSAI_SEED_SIZE, fill);
        assert(pq::BonsaiKeyGen(k.seed, pq::BonsaiMode::REGULAR, k.pk));
    } else {
        k.seed = valtype(pq::SeedSize(scheme), fill);
        assert(pq::KeyGen(scheme, k.seed, k.pk, k.sk));
    }
    const uint256 h = pq::KeyHash(scheme, k.pk);
    k.spk = CScript() << valtype(h.begin(), h.end()) << CScript::EncodeOP_N(scheme) << OP_CHECKPQSIG;
    return k;
}

valtype Sign(const Key& k, const uint256& msg)
{
    valtype sig;
    std::string error;
    if (k.scheme == pq::SCHEME_BONSAI) assert(pq::BonsaiSign(k.seed, pq::BonsaiMode::REGULAR, msg, sig, error));
    else assert(pq::Sign(k.scheme, k.sk, msg, sig));
    return sig;
}

/** The chunks of `data`, at most 520 bytes each, then their number. */
void PushChunks(CScript& s, const valtype& data)
{
    int n = 0;
    for (size_t i = 0; i < data.size(); i += 520, n++) s << valtype(data.begin() + i, data.begin() + std::min(data.size(), i + 520));
    s << (int64_t)n;
}

/** OP_CHECKPQSIG's arguments: the signature (with its hashtype byte) and the key. */
CScript PQArgs(const valtype& sigWithType, const valtype& pk)
{
    CScript s;
    PushChunks(s, sigWithType);
    PushChunks(s, pk);
    return s;
}

CMutableTransaction Tx()
{
    CMutableTransaction m;
    m.fOverwintered = true;
    m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    m.nVersion = SAPLING_TX_VERSION;
    return m;
}

size_t Size(const CMutableTransaction& m) { return GetSerializeSize(CTransaction(m), SER_NETWORK, PROTOCOL_VERSION); }

CAmount Zip317Fee(const CMutableTransaction& m) { return CalculateConventionalFee(CalculateLogicalActionCount(m.vin, m.vout, 0, 0, 0, 0)); }

/** n coins of one key with one post-quantum output; dummy bytes of the exact sizes (sizes do not depend on them). */
CMutableTransaction SizeTx(uint8_t scheme, size_t n, bool shared)
{
    CMutableTransaction m = Tx();
    const CScript args = PQArgs(valtype(pq::SigSize(scheme) + 1, 0x11), valtype(pq::PubKeySize(scheme), 0x22));
    for (size_t i = 0; i < n; i++) m.vin.push_back(CTxIn(COutPoint(uint256S("71"), i), shared && i > 0 ? CScript() : args));
    m.vout.push_back(CTxOut(1000, CScript() << valtype(32, 0x33) << OP_2 << OP_CHECKPQSIG));
    return m;
}

/** A k-of-n policy over n Falcon keys: the keys in policy order, the policy, the output. */
struct Multisig {
    std::vector<Key> keys;
    valtype policy;
    CScript spk;
};

Multisig MakeMultisig(size_t k, size_t n)
{
    Multisig ms;
    for (size_t i = 0; i < n; i++) ms.keys.push_back(MakeKey(pq::SCHEME_FN_DSA_512, 0x50 + i));
    std::sort(ms.keys.begin(), ms.keys.end(), [](const Key& a, const Key& b) {
        const uint256 ha = pq::KeyHash(2, a.pk), hb = pq::KeyHash(2, b.pk);
        return std::lexicographical_compare(ha.begin(), ha.end(), hb.begin(), hb.end());
    });
    ms.policy = {(unsigned char)k, (unsigned char)n};
    for (const Key& key : ms.keys) {
        const uint256 h = pq::KeyHash(2, key.pk);
        ms.policy.insert(ms.policy.end(), h.begin(), h.end());
    }
    const uint256 ph = PQMultisigPolicyHash(ms.policy);
    ms.spk = CScript() << valtype(ph.begin(), ph.end()) << OP_2 << OP_CHECKPQMULTISIG;
    return ms;
}

/** The scriptSig of the first k signers: per signer sig 520 | 147, key 520 | 377, then the policy. */
CScript MultisigScriptSig(const Multisig& ms, size_t k, const std::vector<valtype>& sigsWithType)
{
    CScript s;
    for (size_t j = 0; j < k; j++) {
        const valtype &sig = sigsWithType[j], &pk = ms.keys[j].pk;
        s << valtype(sig.begin(), sig.begin() + 520) << valtype(sig.begin() + 520, sig.end());
        s << valtype(pk.begin(), pk.begin() + 520) << valtype(pk.begin() + 520, pk.end());
    }
    s << ms.policy;
    return s;
}

/** Inputs of one form: the transactions, each input's coin, and the inputs per transaction. */
struct Block {
    std::vector<CTransaction> txs;
    std::vector<std::vector<CTxOut>> coins;
    size_t bytes = 0, inputs = 0, verifications = 0;
};

void Check(benchmark::State& state, const Block& b, const char* report = nullptr)
{
    if (report) fprintf(stderr, "%s: %zu transactions, %zu bytes, %zu inputs, %zu verifications\n", report, b.txs.size(), b.bytes, b.inputs, b.verifications);
    while (state.KeepRunning()) {
        for (size_t t = 0; t < b.txs.size(); t++) {
            const CTransaction& tx = b.txs[t];
            const PrecomputedTransactionData txdata(tx, b.coins[t]);
            for (size_t i = 0; i < tx.vin.size(); i++) {
                ScriptError err;
                bool ok = VerifyScript(tx.vin[i].scriptSig, b.coins[t][i].scriptPubKey, FLAGS, TransactionSignatureChecker(&tx, txdata, i, b.coins[t][i].nValue), BRANCH, &err);
                assert(ok && err == SCRIPT_ERR_OK);
            }
        }
    }
}

/** One transaction of 2 MB of valid 41-byte inputs, each one full verification of the scheme that returns false. */
Block BareBlock(uint8_t scheme)
{
    const Key k = MakeKey(scheme, 0x61);
    const valtype other = Sign(k, uint256S("99"));   // valid, but over another message: a full verification that fails
    valtype sig = other;
    sig.push_back(SIGHASH_ALL);
    const uint256 h = pq::KeyHash(scheme, k.pk);
    CScript spk = PQArgs(sig, k.pk);
    spk << valtype(h.begin(), h.end()) << CScript::EncodeOP_N(scheme) << OP_CHECKPQSIG << OP_DROP << OP_1;
    CMutableTransaction m = Tx();
    m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    Block b;
    while (Size(m) + 41 <= MAX_BLOCK_SIZE - 1000) m.vin.push_back(CTxIn(COutPoint(uint256S("72"), m.vin.size())));
    b.txs.emplace_back(m);
    b.coins.emplace_back(m.vin.size(), CTxOut(1000, spk));
    b.bytes = Size(m);
    b.inputs = b.verifications = m.vin.size();
    return b;
}

/** Transactions of one 6-of-6 multisig input each, as many as fill 2 MB. */
Block MultisigBlock()
{
    const Multisig ms = MakeMultisig(6, 6);
    Block b;
    for (size_t t = 0; b.bytes + 10000 <= MAX_BLOCK_SIZE - 1000; t++) {
        CMutableTransaction m = Tx();
        m.vin.push_back(CTxIn(COutPoint(uint256S("73"), t)));
        m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        const std::vector<CTxOut> coins{CTxOut(100000, ms.spk)};
        const CTransaction u(m);
        const PrecomputedTransactionData d(u, coins);
        const uint256 msg = SignatureHash(ms.spk, u, 0, SIGHASH_ALL, 100000, BRANCH, d);
        std::vector<valtype> sigs;
        for (const Key& key : ms.keys) { sigs.push_back(Sign(key, msg)); sigs.back().push_back(SIGHASH_ALL); }
        m.vin[0].scriptSig = MultisigScriptSig(ms, 6, sigs);
        b.txs.emplace_back(m);
        b.coins.push_back(coins);
        b.bytes += Size(m);
        b.inputs++;
        b.verifications += 6;
    }
    return b;
}

/** Transactions of one coin of the scheme each n coins (n >= 2: one group), as many as fill `limit` bytes. */
Block GroupBlock(uint8_t scheme, size_t n, bool shared, size_t limit)
{
    const Key k = MakeKey(scheme, 0x62);
    Block b;
    for (size_t t = 0;; t++) {
        CMutableTransaction m = Tx();
        std::vector<CTxOut> coins;
        for (size_t i = 0; i < n; i++) {
            m.vin.push_back(CTxIn(COutPoint(uint256S("74"), t * 64 + i)));
            coins.push_back(CTxOut(100000 + i, k.spk));
        }
        m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        if (shared) {
            m.vin[0].scriptSig = CScript() << OP_1;   // the group exists only with a leader
            const CTransaction u(m);
            valtype sig = Sign(k, PQSharedDigest(u, PrecomputedTransactionData(u, coins), k.spk, BRANCH));
            sig.push_back(SIGHASH_PQ_SHARED);
            m.vin[0].scriptSig = PQArgs(sig, k.pk);
            b.verifications++;
        } else {
            const CTransaction u(m);
            const PrecomputedTransactionData d(u, coins);
            for (size_t i = 0; i < n; i++) {
                valtype sig = Sign(k, SignatureHash(k.spk, u, i, SIGHASH_ALL, coins[i].nValue, BRANCH, d));
                sig.push_back(SIGHASH_ALL);
                m.vin[i].scriptSig = PQArgs(sig, k.pk);
                b.verifications++;
            }
        }
        b.txs.emplace_back(m);
        b.coins.push_back(coins);
        b.bytes += Size(m);
        b.inputs += n;
        if (b.bytes + 2 * Size(m) > limit) break;   // limit 0: one transaction
    }
    return b;
}

void MultisigInput(benchmark::State& state, size_t k, size_t n)
{
    const Multisig ms = MakeMultisig(k, n);
    CMutableTransaction m = Tx();
    m.vin.push_back(CTxIn(COutPoint(uint256S("75"), 0)));
    m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    const std::vector<CTxOut> coins{CTxOut(100000, ms.spk)};
    const CTransaction u(m);
    const uint256 msg = SignatureHash(ms.spk, u, 0, SIGHASH_ALL, 100000, BRANCH, PrecomputedTransactionData(u, coins));
    std::vector<valtype> sigs;
    for (size_t j = 0; j < k; j++) { sigs.push_back(Sign(ms.keys[j], msg)); sigs.back().push_back(SIGHASH_ALL); }
    m.vin[0].scriptSig = MultisigScriptSig(ms, k, sigs);
    Block b;
    b.txs.emplace_back(m);
    b.coins.push_back(coins);
    Check(state, b);
}

void SignOne(benchmark::State& state, uint8_t scheme)
{
    const Key k = MakeKey(scheme, 0x63);
    uint256 msg;
    uint64_t i = 0;
    while (state.KeepRunning()) {
        memcpy(msg.begin(), &i, sizeof(i));
        i++;
        assert(Sign(k, msg).size() == pq::SigSize(scheme));
    }
}

void Export(const char* dir, const char* name, const CTransaction& tx, const CTxOut& coin)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << tx;
    std::ofstream f(std::string(dir) + "/" + name + ".txt");
    f << coin.nValue << " " << HexStr(coin.scriptPubKey.begin(), coin.scriptPubKey.end()) << " " << HexStr(ss.begin(), ss.end()) << "\n";
    assert(f.good());
}

/** One coin of each scheme and one 2-of-3 multisig coin, each spent by a one-input transaction. */
void ExportSpends(const char* dir)
{
    const std::pair<const char*, uint8_t> forms[] = {{"slhdsa", pq::SCHEME_SLH_DSA_SHA2_128S}, {"falcon", pq::SCHEME_FN_DSA_512}, {"bonsai", pq::SCHEME_BONSAI}};
    for (const auto& form : forms) {
        const Block b = GroupBlock(form.second, 1, false, 0);
        Export(dir, form.first, b.txs[0], b.coins[0][0]);
    }
    const Multisig ms = MakeMultisig(2, 3);
    CMutableTransaction m = Tx();
    m.vin.push_back(CTxIn(COutPoint(uint256S("77"), 0)));
    m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    const CTxOut coin(100000, ms.spk);
    const CTransaction u(m);
    const uint256 msg = SignatureHash(ms.spk, u, 0, SIGHASH_ALL, coin.nValue, BRANCH, PrecomputedTransactionData(u, {coin}));
    std::vector<valtype> sigs;
    for (size_t j = 0; j < 2; j++) { sigs.push_back(Sign(ms.keys[j], msg)); sigs.back().push_back(SIGHASH_ALL); }
    m.vin[0].scriptSig = MultisigScriptSig(ms, 2, sigs);
    Export(dir, "multisig2of3", CTransaction(m), coin);
}

} // namespace

static void PQFormSizes(benchmark::State& state)
{
    if (const char* dir = getenv("PQ_BENCH_EXPORT")) ExportSpends(dir);
    while (state.KeepRunning()) {
        // shared-signatures.md §1: bytes and ZIP-317 fees, today and shared.
        struct Row { size_t n; size_t slh, slhFee, slhShared, slhSharedFee, falcon, falconFee, falconShared, falconSharedFee; };
        const Row rows[] = {
            {1, 8054, 27000, 8054, 27000, 1693, 5500, 1693, 5500},
            {2, 16035, 53500, 8095, 27000, 3313, 11000, 1734, 6000},
            {10, 79883, 266500, 8423, 28000, 16273, 54000, 2062, 7000},
            {50, 399123, 1330500, 10063, 33500, 81073, 270000, 3702, 12500},
            {100, 798173, 2660500, 12113, 40500, 162073, 540000, 5752, 19000}};
        for (const Row& r : rows) {
            const CMutableTransaction s = SizeTx(1, r.n, false), ss = SizeTx(1, r.n, true), f = SizeTx(2, r.n, false), fs = SizeTx(2, r.n, true);
            assert(Size(s) == r.slh && Zip317Fee(s) == (CAmount)r.slhFee);
            assert(Size(ss) == r.slhShared && Zip317Fee(ss) == (CAmount)r.slhSharedFee);
            assert(Size(f) == r.falcon && Zip317Fee(f) == (CAmount)r.falconFee);
            assert(Size(fs) == r.falconShared && Zip317Fee(fs) == (CAmount)r.falconSharedFee);
        }
        // Bonsai (00-integration X-1, bonsai.md): the leader's input 7,945 bytes, a member's 41; ten coins 8,314 bytes of
        // inputs.
        const CMutableTransaction b1 = SizeTx(pq::SCHEME_BONSAI, 1, true), b10 = SizeTx(pq::SCHEME_BONSAI, 10, true);
        const size_t leader = GetSerializeSize(b1.vin[0], SER_NETWORK, PROTOCOL_VERSION);
        const size_t member = GetSerializeSize(b10.vin[1], SER_NETWORK, PROTOCOL_VERSION);
        assert(b1.vin[0].scriptSig.size() == 7902 && leader == 7945 && member == 41);
        assert(leader + 9 * member == 8314 && Size(b10) == Size(b1) + 9 * 41);
        // falcon-multisig.md §3.4: the input, a transaction of one input and two post-quantum outputs, its fee at
        // 5,000 zat/kB.
        struct MRow { size_t k, n, input, tx; CAmount fee; };
        const MRow mrows[] = {{2, 3, 3293, 3410, 17050}, {3, 5, 4932, 5049, 25245}, {5, 9, 8211, 8328, 41640}, {5, 16, 8435, 8552, 42760}};
        for (const MRow& r : mrows) {
            Multisig ms;
            ms.keys.assign(r.n, Key{2, {}, valtype(897, 0x22), {}, {}});
            ms.policy = {(unsigned char)r.k, (unsigned char)r.n};
            ms.policy.resize(2 + 32 * r.n, 0x44);
            CMutableTransaction m = Tx();
            m.vin.push_back(CTxIn(COutPoint(uint256S("76"), 0), MultisigScriptSig(ms, r.k, std::vector<valtype>(r.k, valtype(667, 0x11)))));
            const CScript pqOut = CScript() << valtype(32, 0x33) << OP_2 << OP_CHECKPQSIG;
            m.vout = {CTxOut(1000, pqOut), CTxOut(1000, pqOut)};
            assert(m.vin[0].scriptSig.size() + 43 == r.input);
            assert(Size(m) == r.tx && CFeeRate(5000).GetFee(Size(m)) == r.fee);
        }
    }
}

static void PQSignSLHDSA(benchmark::State& state) { SignOne(state, pq::SCHEME_SLH_DSA_SHA2_128S); }
static void PQSignFalcon(benchmark::State& state) { SignOne(state, pq::SCHEME_FN_DSA_512); }

static void PQOrdinaryBonsai1(benchmark::State& state) { Check(state, GroupBlock(pq::SCHEME_BONSAI, 1, false, 0)); }
static void PQOrdinaryBonsai10(benchmark::State& state) { Check(state, GroupBlock(pq::SCHEME_BONSAI, 10, false, 0)); }
static void PQOrdinaryBonsai50(benchmark::State& state) { Check(state, GroupBlock(pq::SCHEME_BONSAI, 50, false, 0)); }
static void PQSharedBonsai10(benchmark::State& state) { Check(state, GroupBlock(pq::SCHEME_BONSAI, 10, true, 0)); }
static void PQSharedBonsai50(benchmark::State& state) { Check(state, GroupBlock(pq::SCHEME_BONSAI, 50, true, 0)); }

static void PQMultisig2of3(benchmark::State& state) { MultisigInput(state, 2, 3); }
static void PQMultisig3of5(benchmark::State& state) { MultisigInput(state, 3, 5); }
static void PQMultisig5of16(benchmark::State& state) { MultisigInput(state, 5, 16); }

static void PQBlockBeta6Falcon(benchmark::State& state) { Check(state, BareBlock(pq::SCHEME_FN_DSA_512), "PQBlockBeta6Falcon"); }
static void PQBlockBeta6SLHDSA(benchmark::State& state) { Check(state, BareBlock(pq::SCHEME_SLH_DSA_SHA2_128S), "PQBlockBeta6SLHDSA"); }
static void PQBlockBonsai(benchmark::State& state) { Check(state, BareBlock(pq::SCHEME_BONSAI), "PQBlockBonsai"); }
static void PQBlockMultisig6of6(benchmark::State& state) { Check(state, MultisigBlock(), "PQBlockMultisig6of6"); }
static void PQBlockSharedFalcon2(benchmark::State& state) { Check(state, GroupBlock(pq::SCHEME_FN_DSA_512, 2, true, MAX_BLOCK_SIZE - 20000), "PQBlockSharedFalcon2"); }

BENCHMARK(PQFormSizes);
BENCHMARK(PQSignSLHDSA);
BENCHMARK(PQSignFalcon);
BENCHMARK(PQOrdinaryBonsai1);
BENCHMARK(PQOrdinaryBonsai10);
BENCHMARK(PQOrdinaryBonsai50);
BENCHMARK(PQSharedBonsai10);
BENCHMARK(PQSharedBonsai50);
BENCHMARK(PQMultisig2of3);
BENCHMARK(PQMultisig3of5);
BENCHMARK(PQMultisig5of16);
BENCHMARK(PQBlockBeta6Falcon);
BENCHMARK(PQBlockBeta6SLHDSA);
BENCHMARK(PQBlockBonsai);
BENCHMARK(PQBlockMultisig6of6);
BENCHMARK(PQBlockSharedFalcon2);
