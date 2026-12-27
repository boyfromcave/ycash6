// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The beta6 forms, measured the same way on 6.25.0-beta6 and on beta7 (beta7 TR-10, doc/pqready.md "Measurements").
// It uses only interfaces that 6.25.0-beta6 has, so contrib/devtools/pq-bench-compare.sh builds it into a beta6
// tree unchanged:
//   PQCmpSize            the sizes and ZIP-317 fees of 1, 10 and 50 coins of each scheme, asserted
//   PQCmpSign*           one signature
//   PQCmp{Falcon,SLHDSA}{1,10,50}   the inputs of 1, 10 and 50 coins of one key, each signed on its own
//   PQCmpBlock*          one 2 MB transaction of 41-byte inputs, each one Falcon or SLH-DSA verification that
//                        returns false (key and signature in the spent output, OP_CHECKPQSIG OP_DROP OP_1)

#include "bench.h"

#include "amount.h"
#include "consensus/consensus.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "streams.h"
#include "uint256.h"
#include "version.h"
#include "zip317.h"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <vector>

namespace {

typedef std::vector<unsigned char> valtype;

const uint32_t BRANCH = 0x50515231;   // PQREADY
const unsigned int FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON;
const uint8_t SLH = 1, FALCON = 2;

struct Key {
    uint8_t scheme;
    valtype pk, sk;
    CScript spk;
};

Key MakeKey(uint8_t scheme, unsigned char fill)
{
    Key k;
    k.scheme = scheme;
    assert(pq::KeyGen(scheme, valtype(pq::SeedSize(scheme), fill), k.pk, k.sk));
    const uint256 h = pq::KeyHash(scheme, k.pk);
    k.spk = CScript() << valtype(h.begin(), h.end()) << CScript::EncodeOP_N(scheme) << OP_CHECKPQSIG;
    return k;
}

valtype SignWithType(const Key& k, const uint256& msg)
{
    valtype sig;
    assert(pq::Sign(k.scheme, k.sk, msg, sig));
    sig.push_back(SIGHASH_ALL);
    return sig;
}

void PushChunks(CScript& s, const valtype& data)
{
    int n = 0;
    for (size_t i = 0; i < data.size(); i += 520, n++) s << valtype(data.begin() + i, data.begin() + std::min(data.size(), i + 520));
    s << (int64_t)n;
}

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

struct Spend {
    CTransaction tx;
    std::vector<CTxOut> coins;
};

/** n coins of one key to one post-quantum output, each input signed on its own. */
Spend Coins(uint8_t scheme, size_t n)
{
    const Key k = MakeKey(scheme, 0x64);
    CMutableTransaction m = Tx();
    std::vector<CTxOut> coins;
    for (size_t i = 0; i < n; i++) {
        m.vin.push_back(CTxIn(COutPoint(uint256S("81"), i)));
        coins.push_back(CTxOut(100000 + i, k.spk));
    }
    m.vout.push_back(CTxOut(1000, CScript() << valtype(32, 0x33) << OP_2 << OP_CHECKPQSIG));
    const CTransaction u(m);
    const PrecomputedTransactionData d(u, coins);
    for (size_t i = 0; i < n; i++)
        m.vin[i].scriptSig = PQArgs(SignWithType(k, SignatureHash(k.spk, u, i, SIGHASH_ALL, coins[i].nValue, BRANCH, d)), k.pk);
    return {CTransaction(m), coins};
}

Spend BareBlock(uint8_t scheme)
{
    const Key k = MakeKey(scheme, 0x65);
    const uint256 h = pq::KeyHash(scheme, k.pk);
    CScript spk = PQArgs(SignWithType(k, uint256S("99")), k.pk);   // a signature over another message: verifies false
    spk << valtype(h.begin(), h.end()) << CScript::EncodeOP_N(scheme) << OP_CHECKPQSIG << OP_DROP << OP_1;
    CMutableTransaction m = Tx();
    m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    while (Size(m) + 41 <= MAX_BLOCK_SIZE - 1000) m.vin.push_back(CTxIn(COutPoint(uint256S("82"), m.vin.size())));
    return {CTransaction(m), std::vector<CTxOut>(m.vin.size(), CTxOut(1000, spk))};
}

void Verify(benchmark::State& state, const Spend& s)
{
    while (state.KeepRunning()) {
        const PrecomputedTransactionData txdata(s.tx, s.coins);
        for (size_t i = 0; i < s.tx.vin.size(); i++) {
            ScriptError err;
            bool ok = VerifyScript(s.tx.vin[i].scriptSig, s.coins[i].scriptPubKey, FLAGS,
                                   TransactionSignatureChecker(&s.tx, txdata, i, s.coins[i].nValue), BRANCH, &err);
            assert(ok && err == SCRIPT_ERR_OK);
        }
    }
}

void SignOne(benchmark::State& state, uint8_t scheme)
{
    const Key k = MakeKey(scheme, 0x66);
    uint256 msg;
    uint64_t i = 0;
    while (state.KeepRunning()) {
        memcpy(msg.begin(), &i, sizeof(i));
        i++;
        assert(SignWithType(k, msg).size() == pq::SigSize(k.scheme) + 1);
    }
}

} // namespace

static void PQCmpSize(benchmark::State& state)
{
    // shared-signatures.md §1, the rows without sharing.
    struct Row { uint8_t scheme; size_t n, bytes; CAmount fee; };
    const Row rows[] = {{SLH, 1, 8054, 27000}, {SLH, 10, 79883, 266500}, {SLH, 50, 399123, 1330500},
                        {FALCON, 1, 1693, 5500}, {FALCON, 10, 16273, 54000}, {FALCON, 50, 81073, 270000}};
    while (state.KeepRunning()) {
        for (const Row& r : rows) {
            CMutableTransaction m = Tx();
            const CScript args = PQArgs(valtype(pq::SigSize(r.scheme) + 1, 0x11), valtype(pq::PubKeySize(r.scheme), 0x22));
            for (size_t i = 0; i < r.n; i++) m.vin.push_back(CTxIn(COutPoint(uint256S("83"), i), args));
            m.vout.push_back(CTxOut(1000, CScript() << valtype(32, 0x33) << OP_2 << OP_CHECKPQSIG));
            assert(Size(m) == r.bytes);
            assert(CalculateConventionalFee(CalculateLogicalActionCount(m.vin, m.vout, 0, 0, 0, 0)) == r.fee);
        }
    }
}

static void PQCmpSignSLHDSA(benchmark::State& state) { SignOne(state, SLH); }
static void PQCmpSignFalcon(benchmark::State& state) { SignOne(state, FALCON); }
static void PQCmpFalcon1(benchmark::State& state) { Verify(state, Coins(FALCON, 1)); }
static void PQCmpFalcon10(benchmark::State& state) { Verify(state, Coins(FALCON, 10)); }
static void PQCmpFalcon50(benchmark::State& state) { Verify(state, Coins(FALCON, 50)); }
static void PQCmpSLHDSA1(benchmark::State& state) { Verify(state, Coins(SLH, 1)); }
static void PQCmpSLHDSA10(benchmark::State& state) { Verify(state, Coins(SLH, 10)); }
static void PQCmpSLHDSA50(benchmark::State& state) { Verify(state, Coins(SLH, 50)); }
static void PQCmpBlockFalcon(benchmark::State& state) { Verify(state, BareBlock(FALCON)); }
static void PQCmpBlockSLHDSA(benchmark::State& state) { Verify(state, BareBlock(SLH)); }

BENCHMARK(PQCmpSize);
BENCHMARK(PQCmpSignSLHDSA);
BENCHMARK(PQCmpSignFalcon);
BENCHMARK(PQCmpFalcon1);
BENCHMARK(PQCmpFalcon10);
BENCHMARK(PQCmpFalcon50);
BENCHMARK(PQCmpSLHDSA1);
BENCHMARK(PQCmpSLHDSA10);
BENCHMARK(PQCmpSLHDSA50);
BENCHMARK(PQCmpBlockFalcon);
BENCHMARK(PQCmpBlockSLHDSA);
