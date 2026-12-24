// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Falcon multisig, relay policy: the test of an input's form only.

#include "policy/pqmultisigpolicy.h"
#include "primitives/transaction.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pq_multisig_policy_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(input_form)
{
    CMutableTransaction m;
    m.vin.resize(1);
    BOOST_CHECK(HasPQMultisigInput(CTransaction(m), {CTxOut(1, CScript() << std::vector<unsigned char>(32, 1) << OP_2 << OP_CHECKPQMULTISIG)}));
}

BOOST_AUTO_TEST_SUITE_END()
