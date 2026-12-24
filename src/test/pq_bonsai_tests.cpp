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
    CMutableTransaction m;
    m.vin.resize(1);
    BOOST_CHECK(!HasPQBonsaiInput(CTransaction(m), {CTxOut(1, spk)}));
    // With a height but without the code the coinbase list stays as it is.
    Consensus::Params p = Params(CBaseChainParams::REGTEST).GetConsensus();
    p.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 10;
    p.pqBonsaiHeight = 10;
    BOOST_CHECK(IsPQBonsaiActive(p, 10));
    BOOST_CHECK(!IsPQCoinbaseScript(p, 10, spk));
    BOOST_CHECK(!IsPQCoinbaseSchemeUnusable(p, 10, spk));
}

BOOST_AUTO_TEST_CASE(refused_with_and_without_the_flag)
{
    // A well-formed check of the scheme fails the script; it does not push false for the OP_NOT.
    CScript s;
    for (int i = 0; i < 15; i++) s << valtype(520, 1);
    s << valtype(13, 1) << OP_16 << valtype(40, 1) << OP_1 << valtype(32, 1) << OP_3 << OP_CHECKPQSIG << OP_NOT;
    const unsigned int pq = SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON | SCRIPT_VERIFY_VAULT;
    for (const unsigned int flags : {pq, pq | SCRIPT_VERIFY_PQ_BONSAI}) {
        std::vector<valtype> stack;
        ScriptError err = SCRIPT_ERR_OK;
        BOOST_CHECK(!EvalScript(stack, s, flags, BaseSignatureChecker(), 1, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_SCHEME);
    }
}

BOOST_AUTO_TEST_SUITE_END()
