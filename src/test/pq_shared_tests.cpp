// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Shared post-quantum signatures, the consensus rule: not implemented yet.

#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqshared.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pq_shared_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(not_built)
{
    BOOST_CHECK(!PQSharedBuilt());
    CMutableTransaction m;
    m.vin.resize(2);
    const CTransaction tx(m);
    const std::vector<CTxOut> spent(2, CTxOut(1, CScript() << std::vector<unsigned char>(32, 1) << OP_2 << OP_CHECKPQSIG));
    BOOST_CHECK(!ComputePQShared(tx, spent));
    const PrecomputedTransactionData txdata(tx, spent);
    BOOST_CHECK(!txdata.pqShared);
    BOOST_CHECK_THROW(PQSharedDigest(tx, txdata, spent[0].scriptPubKey, 1), std::logic_error);
    // The coins are not even decoded: these bytes are none.
    const unsigned char bytes[] = {0xff, 0xff};
    BOOST_CHECK_NO_THROW(PrecomputedTransactionData(tx, bytes, sizeof(bytes)));
    // An empty scriptSig on a post-quantum coin fails as an empty stack, whatever the role.
    for (const PQShareRole r : {PQShareRole::NONE, PQShareRole::LEADER, PQShareRole::MEMBER})
        BOOST_CHECK(PQSharedPrecheck(CScript(), spent[0].scriptPubKey, SCRIPT_VERIFY_PQ, r, nullptr) == PQPrecheck::CONTINUE);
    ScriptError err;
    BOOST_CHECK(!VerifyScript(CScript(), spent[0].scriptPubKey, SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON, TransactionSignatureChecker(&tx, txdata, 1, 1), 1, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_INVALID_STACK_OPERATION);
    BOOST_CHECK_EQUAL(std::string(ScriptErrorString(SCRIPT_ERR_PQ_SHARED)), "OP_CHECKPQSIG shared signature group not valid");
}

BOOST_AUTO_TEST_SUITE_END()
