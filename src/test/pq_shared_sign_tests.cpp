// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Shared post-quantum signatures, signing: not implemented yet.

#include "keystore.h"
#include "primitives/transaction.h"
#include "script/pqsharedsign.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pq_shared_sign_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(not_built)
{
    CMutableTransaction m;
    std::vector<bool> done;
    std::string error;
    BOOST_CHECK(!SignPQSharedGroups(CBasicKeyStore(), m, {}, 1, 0, done, error));
    BOOST_CHECK(!error.empty());
    BOOST_CHECK_EQUAL(PQGroupInputBytes({}), 0U);
}

BOOST_AUTO_TEST_SUITE_END()
