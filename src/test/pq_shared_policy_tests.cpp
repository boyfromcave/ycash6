// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Shared post-quantum signatures, relay policy: not implemented yet.

#include "chainparams.h"
#include "coins.h"
#include "main.h"
#include "policy/pqfeatures.h"
#include "policy/pqsharedpolicy.h"
#include "primitives/transaction.h"

#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pq_shared_policy_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(not_built)
{
    CMutableTransaction m;
    m.vin.resize(2);
    BOOST_CHECK(!HasPQSharedGroup(CTransaction(m), std::vector<CTxOut>(2)));
}

BOOST_AUTO_TEST_CASE(relay_reads_no_coin_for_a_feature_that_is_not_built)
{
    struct View : public CCoinsViewDummy {
        mutable int reads = 0;
        bool GetCoins(const uint256&, CCoins&) const { reads++; return false; }
    } base;
    CCoinsViewCache view(&base);
    CMutableTransaction m;
    m.vin.resize(1);
    if (!IsPQFeatureBuilt(PQFeature::SHARED) && !IsPQFeatureBuilt(PQFeature::MULTISIG) && !IsPQFeatureBuilt(PQFeature::BONSAI)) {
        BOOST_CHECK(!PQFeatureRelayRefusal(CTransaction(m), view, Params().GetConsensus(), 1));
        BOOST_CHECK_EQUAL(base.reads, 0);
    }
}

BOOST_AUTO_TEST_SUITE_END()
