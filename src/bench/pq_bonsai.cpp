// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Benchmarks of Bonsai (scheme 0x03) beside the two registered schemes (beta7 BZ-6 step 5): one
// signature check of each scheme, one Bonsai signing, and one OP_CHECKPQSIG input of each scheme
// through VerifyScript with the PQREADY flags. Each run asserts its result, so a broken scheme stops
// the run instead of timing a failure.

#include "bench.h"

#include "consensus/upgrades.h"
#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/sign.h"
#include "script/standard.h"
#include "uint256.h"

#include <cassert>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> valtype;

const uint32_t BRANCH = 0x50515231;   // PQREADY
const unsigned int FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON | SCRIPT_VERIFY_PQ_BONSAI;

struct Signed {
    valtype pk;
    valtype sig;   // without the hashtype byte
    uint256 msg;
};

Signed Make(uint8_t scheme)
{
    Signed s;
    s.msg = uint256S("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a");
    if (scheme == pq::SCHEME_BONSAI) {
        const valtype seed(pq::BONSAI_SEED_SIZE, 0x31);
        std::string error;
        assert(pq::BonsaiKeyGen(seed, pq::BonsaiMode::REGULAR, s.pk));
        assert(pq::BonsaiSign(seed, pq::BonsaiMode::REGULAR, s.msg, s.sig, error));
    } else {
        valtype sk;
        assert(pq::KeyGen(scheme, valtype(pq::SeedSize(scheme), 0x31), s.pk, sk));
        assert(pq::Sign(scheme, sk, s.msg, s.sig));
    }
    assert(pq::Verify(scheme, s.pk, s.sig, s.msg));
    return s;
}

void VerifyOne(benchmark::State& state, uint8_t scheme)
{
    const Signed s = Make(scheme);
    while (state.KeepRunning()) {
        bool ok = pq::Verify(scheme, s.pk, s.sig, s.msg);
        assert(ok);
    }
}

/** One TX_PQPKH input of the scheme, signed with SIGHASH_ALL and checked by the interpreter. */
void VerifyInput(benchmark::State& state, uint8_t scheme)
{
    valtype pk, sig, sk;
    const valtype seed = scheme == pq::SCHEME_BONSAI ? valtype(pq::BONSAI_SEED_SIZE, 0x32) : valtype(pq::SeedSize(scheme), 0x32);
    if (scheme == pq::SCHEME_BONSAI) assert(pq::BonsaiKeyGen(seed, pq::BonsaiMode::REGULAR, pk));
    else assert(pq::KeyGen(scheme, seed, pk, sk));
    const uint256 keyHash = pq::KeyHash(scheme, pk);
    const CScript spk = CScript() << valtype(keyHash.begin(), keyHash.end()) << CScript::EncodeOP_N(scheme) << OP_CHECKPQSIG;
    const CAmount value = 100000;

    CMutableTransaction m;
    m.fOverwintered = true;
    m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    m.nVersion = SAPLING_TX_VERSION;
    m.vin.push_back(CTxIn(COutPoint(uint256S("71"), 0)));
    m.vout.push_back(CTxOut(value - 10000, CScript() << OP_TRUE));
    const std::vector<CTxOut> coins{CTxOut(value, spk)};
    {
        const CTransaction unsigned_tx(m);
        const PrecomputedTransactionData txdata(unsigned_tx, coins);
        const uint256 hash = SignatureHash(spk, unsigned_tx, 0, SIGHASH_ALL, value, BRANCH, txdata);
        std::string error;
        if (scheme == pq::SCHEME_BONSAI) assert(pq::BonsaiSign(seed, pq::BonsaiMode::REGULAR, hash, sig, error));
        else assert(pq::Sign(scheme, sk, hash, sig));
        sig.push_back(SIGHASH_ALL);
        m.vin[0].scriptSig = PQScriptSig(sig, pk);
    }
    const CTransaction tx(m);
    const PrecomputedTransactionData txdata(tx, coins);
    while (state.KeepRunning()) {
        ScriptError err;
        bool ok = VerifyScript(tx.vin[0].scriptSig, spk, FLAGS, TransactionSignatureChecker(&tx, txdata, 0, value), BRANCH, &err);
        assert(ok && err == SCRIPT_ERR_OK);
    }
}

} // namespace

static void PQVerifySLHDSA(benchmark::State& state) { VerifyOne(state, pq::SCHEME_SLH_DSA_SHA2_128S); }
static void PQVerifyFalcon(benchmark::State& state) { VerifyOne(state, pq::SCHEME_FN_DSA_512); }
static void PQVerifyBonsai(benchmark::State& state) { VerifyOne(state, pq::SCHEME_BONSAI); }

static void PQInputSLHDSA(benchmark::State& state) { VerifyInput(state, pq::SCHEME_SLH_DSA_SHA2_128S); }
static void PQInputFalcon(benchmark::State& state) { VerifyInput(state, pq::SCHEME_FN_DSA_512); }
static void PQInputBonsai(benchmark::State& state) { VerifyInput(state, pq::SCHEME_BONSAI); }

static void PQSignBonsai(benchmark::State& state)
{
    const valtype seed(pq::BONSAI_SEED_SIZE, 0x33);
    uint256 msg;
    uint64_t n = 0;
    while (state.KeepRunning()) {
        memcpy(msg.begin(), &n, sizeof(n));
        n++;
        valtype sig;
        std::string error;
        bool ok = pq::BonsaiSign(seed, pq::BonsaiMode::REGULAR, msg, sig, error);
        assert(ok && sig.size() == pq::SigSize(pq::SCHEME_BONSAI));
    }
}

BENCHMARK(PQVerifySLHDSA);
BENCHMARK(PQVerifyFalcon);
BENCHMARK(PQVerifyBonsai);
BENCHMARK(PQInputSLHDSA);
BENCHMARK(PQInputFalcon);
BENCHMARK(PQInputBonsai);
BENCHMARK(PQSignBonsai);
