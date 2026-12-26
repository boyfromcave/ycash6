// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Benchmarks of shared signatures (beta7 SS-12 step 6): the script checks of every input of a
// transaction that spends 1, 10 or 50 coins of one address, signed one by one or (10 and 50) as one
// shared group (one coin is never a group), for SLH-DSA and Falcon; and the cost of the precomputed data when the spent coins carry
// large scripts (hashSpentCoins, 00-integration.md: every spent script, up to 10,000 bytes each).
// Each run asserts every verdict, so a broken check stops the run instead of timing a failure.

#include "bench.h"

#include "consensus/upgrades.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqshared.h"
#include "script/sign.h"
#include "script/standard.h"
#include "uint256.h"

#include <cassert>
#include <vector>

namespace {

typedef std::vector<unsigned char> valtype;

const uint32_t BRANCH = 0x50515231;   // PQREADY
const unsigned int FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON;

struct Spend {
    CMutableTransaction m;
    std::vector<CTxOut> coins;
    CScript spk;
};

/** n coins of one address of the scheme, each signed on its own (shared false) or as one group. */
Spend Make(uint8_t scheme, size_t n, bool shared)
{
    valtype pk, sk;
    assert(pq::KeyGen(scheme, valtype(pq::SeedSize(scheme), 0x41), pk, sk));
    const uint256 keyHash = pq::KeyHash(scheme, pk);
    Spend s;
    s.spk = CScript() << valtype(keyHash.begin(), keyHash.end()) << CScript::EncodeOP_N(scheme) << OP_CHECKPQSIG;
    s.m.fOverwintered = true;
    s.m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    s.m.nVersion = SAPLING_TX_VERSION;
    s.m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    for (size_t i = 0; i < n; i++) {
        s.m.vin.push_back(CTxIn(COutPoint(uint256S("78"), i)));
        s.coins.push_back(CTxOut(100000 + i, s.spk));
    }
    if (shared) {
        s.m.vin[0].scriptSig = CScript() << OP_1;   // the group exists only with a leader
        const CTransaction tx(s.m);
        valtype sig;
        assert(pq::Sign(scheme, sk, PQSharedDigest(tx, PrecomputedTransactionData(tx, s.coins), s.spk, BRANCH), sig));
        sig.push_back(SIGHASH_PQ_SHARED);
        s.m.vin[0].scriptSig = PQScriptSig(sig, pk);
    } else {
        const CTransaction tx(s.m);
        const PrecomputedTransactionData txdata(tx, {});
        for (size_t i = 0; i < n; i++) {
            valtype sig;
            assert(pq::Sign(scheme, sk, SignatureHash(s.spk, tx, i, SIGHASH_ALL, s.coins[i].nValue, BRANCH, txdata), sig));
            sig.push_back(SIGHASH_ALL);
            s.m.vin[i].scriptSig = PQScriptSig(sig, pk);
        }
    }
    return s;
}

/** The checks a block makes: the precomputed data, then every input. */
void VerifyAll(benchmark::State& state, uint8_t scheme, size_t n, bool shared)
{
    const Spend s = Make(scheme, n, shared);
    const CTransaction tx(s.m);
    while (state.KeepRunning()) {
        const PrecomputedTransactionData txdata(tx, s.coins);
        assert(txdata.pqShared.has_value() == shared);
        for (size_t i = 0; i < n; i++) {
            ScriptError err;
            bool ok = VerifyScript(tx.vin[i].scriptSig, s.spk, FLAGS, TransactionSignatureChecker(&tx, txdata, i, s.coins[i].nValue), BRANCH, &err);
            assert(ok && err == SCRIPT_ERR_OK);
        }
    }
}

} // namespace

static void PQOrdinaryFalcon1(benchmark::State& state) { VerifyAll(state, pq::SCHEME_FN_DSA_512, 1, false); }
static void PQSharedFalcon10(benchmark::State& state) { VerifyAll(state, pq::SCHEME_FN_DSA_512, 10, true); }
static void PQSharedFalcon50(benchmark::State& state) { VerifyAll(state, pq::SCHEME_FN_DSA_512, 50, true); }
static void PQOrdinaryFalcon10(benchmark::State& state) { VerifyAll(state, pq::SCHEME_FN_DSA_512, 10, false); }
static void PQOrdinaryFalcon50(benchmark::State& state) { VerifyAll(state, pq::SCHEME_FN_DSA_512, 50, false); }
static void PQOrdinarySLHDSA1(benchmark::State& state) { VerifyAll(state, pq::SCHEME_SLH_DSA_SHA2_128S, 1, false); }
static void PQSharedSLHDSA10(benchmark::State& state) { VerifyAll(state, pq::SCHEME_SLH_DSA_SHA2_128S, 10, true); }
static void PQSharedSLHDSA50(benchmark::State& state) { VerifyAll(state, pq::SCHEME_SLH_DSA_SHA2_128S, 50, true); }
static void PQOrdinarySLHDSA10(benchmark::State& state) { VerifyAll(state, pq::SCHEME_SLH_DSA_SHA2_128S, 10, false); }
static void PQOrdinarySLHDSA50(benchmark::State& state) { VerifyAll(state, pq::SCHEME_SLH_DSA_SHA2_128S, 50, false); }

/** The precomputed data of a transaction with a group of two post-quantum coins and 98 other coins that carry
 * 10,000-byte scripts: hashSpentCoins reads every byte of them. */
static void PQSharedLargeSpentScripts(benchmark::State& state)
{
    Spend s = Make(pq::SCHEME_FN_DSA_512, 2, true);
    const CScript large = CScript() << valtype(9990, 0x01) << OP_DROP << OP_TRUE;
    assert(large.size() <= 10000);
    for (size_t i = 2; i < 100; i++) {
        s.m.vin.push_back(CTxIn(COutPoint(uint256S("79"), i), CScript() << OP_TRUE));
        s.coins.push_back(CTxOut(1000, large));
    }
    const CTransaction tx(s.m);
    while (state.KeepRunning()) {
        const PrecomputedTransactionData txdata(tx, s.coins);
        assert(txdata.pqShared.has_value());
    }
}

BENCHMARK(PQOrdinaryFalcon1);
BENCHMARK(PQSharedFalcon10);
BENCHMARK(PQSharedFalcon50);
BENCHMARK(PQOrdinaryFalcon10);
BENCHMARK(PQOrdinaryFalcon50);
BENCHMARK(PQOrdinarySLHDSA1);
BENCHMARK(PQSharedSLHDSA10);
BENCHMARK(PQSharedSLHDSA50);
BENCHMARK(PQOrdinarySLHDSA10);
BENCHMARK(PQOrdinarySLHDSA50);
BENCHMARK(PQSharedLargeSpentScripts);
