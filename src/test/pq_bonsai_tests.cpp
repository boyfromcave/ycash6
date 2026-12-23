// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Bonsai, the primitive: not implemented yet, so nothing verifies.

#include "chainparams.h"
#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "main.h"
#include "policy/pqfeatures.h"
#include "script/interpreter.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pq_bonsai_tests, BasicTestingSetup)

typedef std::vector<unsigned char> valtype;

BOOST_AUTO_TEST_CASE(registry)
{
    BOOST_CHECK_EQUAL(pq::SCHEME_BONSAI, 0x03);
    BOOST_CHECK_EQUAL(pq::PubKeySize(pq::SCHEME_BONSAI), 40U);
    BOOST_CHECK_EQUAL(pq::SigSize(pq::SCHEME_BONSAI), 7812U);
    for (int s = 0; s < 256; s++) BOOST_CHECK_EQUAL(pq::IsPlainScheme((uint8_t)s), s >= 1 && s <= 3);
    BOOST_CHECK(!pq::IsKnownScheme(pq::SCHEME_BONSAI));   // no vault owner, tag or channel
}

BOOST_AUTO_TEST_CASE(not_built)
{
    BOOST_CHECK(!pq::BonsaiBuilt());
    valtype out{1};
    std::string error;
    BOOST_CHECK(!pq::BonsaiVerify(valtype(40), uint256(), valtype(7812)));
    BOOST_CHECK(!pq::Verify(pq::SCHEME_BONSAI, valtype(40), valtype(7812), uint256()));
    BOOST_CHECK(!pq::BonsaiKeyGen(valtype(pq::BONSAI_SEED_SIZE), pq::BonsaiMode::REGULAR, out));
    BOOST_CHECK(!pq::BonsaiSign(valtype(pq::BONSAI_SEED_SIZE), pq::BonsaiMode::REGULAR, uint256(), out, error));
    BOOST_CHECK(out.empty() && !error.empty());
    const CScript spk = CScript() << valtype(32, 1) << OP_3 << OP_CHECKPQSIG;
    BOOST_CHECK(!HasPQBonsaiInput({CTxOut(1, spk)}));
    // With a height but without the code the coinbase list stays as it is.
    Consensus::Params p = Params(CBaseChainParams::REGTEST).GetConsensus();
    p.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 10;
    p.pqBonsaiHeight = 10;
    BOOST_CHECK(IsPQBonsaiActive(p, 10));
    BOOST_CHECK(!IsPQCoinbaseScript(p, 10, spk));
    BOOST_CHECK(!IsPQCoinbaseSchemeUnusable(p, 10, spk));
}

BOOST_AUTO_TEST_CASE(scheme_flag_and_sizes)
{
    // The scheme needs both flags. Then 16 signature chunks (15 of 520 bytes, one of 13) and one key chunk.
    const auto eval = [](size_t sigBytes, size_t pkBytes, unsigned int flags) {
        const valtype sig(sigBytes, 1), pk(pkBytes, 1);
        CScript s;
        int n = 0;
        for (size_t i = 0; i < sig.size(); i += 520, n++) s << valtype(sig.begin() + i, sig.begin() + std::min(sig.size(), i + 520));
        s << (int64_t)n << pk << OP_1 << valtype(32, 1) << OP_3 << OP_CHECKPQSIG;
        std::vector<valtype> stack;
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        BOOST_CHECK_EQUAL(EvalScript(stack, s, flags, BaseSignatureChecker(), 1, &err), err == SCRIPT_ERR_OK);
        if (err == SCRIPT_ERR_OK) BOOST_CHECK(stack.size() == 1 && stack[0].empty());   // false: nothing verifies yet
        return err;
    };
    const unsigned int without = SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON | SCRIPT_VERIFY_VAULT, with = without | SCRIPT_VERIFY_PQ_BONSAI;
    BOOST_CHECK_EQUAL(eval(7813, 40, without), SCRIPT_ERR_PQ_SCHEME);
    BOOST_CHECK_EQUAL(eval(7813, 40, SCRIPT_VERIFY_PQ_BONSAI), SCRIPT_ERR_BAD_OPCODE);
    BOOST_CHECK_EQUAL(eval(7813, 40, with), SCRIPT_ERR_OK);
    for (const size_t n : {7812, 7814, 8320}) BOOST_CHECK_EQUAL(eval(n, 40, with), SCRIPT_ERR_PQ_SIZE);
    BOOST_CHECK_EQUAL(eval(8321, 40, with), SCRIPT_ERR_PQ_CHUNK);
    for (const size_t n : {39, 41}) BOOST_CHECK_EQUAL(eval(7813, n, with), SCRIPT_ERR_PQ_SIZE);
}

BOOST_AUTO_TEST_SUITE_END()
