// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "addressindex.h"
#include "coins.h"
#include "random.h"
#include "script/script.h"
#include "test/test_bitcoin.h"
#include "txdb.h"
#include "util/system.h"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <set>
#include <string>
#include <utility>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(insight_index_tests, TestingSetup)

namespace {

typedef std::pair<uint256, size_t> Outpoint;
const uint160 ADDRESS(std::vector<unsigned char>(20, 1));

CAddressUnspentDbEntry Created(const Outpoint& o, int height)
{
    return {CAddressUnspentKey(CScript::P2PKH, ADDRESS, o.first, o.second), CAddressUnspentValue(1000, CScript() << OP_TRUE, height)};
}

CAddressUnspentDbEntry Spent(const Outpoint& o)
{
    return {CAddressUnspentKey(CScript::P2PKH, ADDRESS, o.first, o.second), CAddressUnspentValue()};
}

std::set<Outpoint> Listed(CInsightExplorerDB& db)
{
    std::vector<CAddressUnspentDbEntry> rows;
    BOOST_REQUIRE(db.ReadAddressUnspentIndex(ADDRESS, CScript::P2PKH, rows));
    std::set<Outpoint> listed;
    for (const auto& row : rows) listed.insert({row.first.txhash, row.first.index});
    return listed;
}

/** A coin set on disk, so that a test can damage a record of it. */
const std::string COINS_DB = "insight_index_tests_coins";
class DiskCoins : public CCoinsViewDB
{
public:
    DiskCoins() : CCoinsViewDB(COINS_DB, 1 << 20) {}
};

} // namespace

// Coins created and spent in one block: two entries of one key, whose order decides what the index lists.
BOOST_AUTO_TEST_CASE(same_block_spends_leave_no_unspent_row)
{
    for (size_t pairs : {1, 2, 5, 10, 20, 50, 200, 1000}) {
        CInsightExplorerDB db(1 << 20, true);
        std::vector<Outpoint> gone, kept;
        for (size_t i = 0; i < pairs; ++i) gone.push_back({GetRandHash(), i % 3});
        for (size_t i = 0; i < pairs / 5 + 1; ++i) kept.push_back({GetRandHash(), i % 3});
        // An older coin that the block spends.
        const Outpoint old(GetRandHash(), 0);
        BOOST_REQUIRE(db.UpdateAddressUnspentIndex({Created(old, 1)}));

        // The order of ConnectBlock (created, then spent) and of DisconnectBlock (restored, then removed).
        std::vector<CAddressUnspentDbEntry> connect, disconnect;
        for (const auto& o : gone) connect.push_back(Created(o, 2));
        for (const auto& o : kept) connect.push_back(Created(o, 2));
        for (const auto& o : gone) connect.push_back(Spent(o));
        connect.push_back(Spent(old));
        disconnect.push_back(Created(old, 1));
        for (const auto& o : gone) disconnect.push_back(Created(o, 2));
        for (const auto& o : kept) disconnect.push_back(Spent(o));
        for (const auto& o : gone) disconnect.push_back(Spent(o));

        const std::set<Outpoint> connected(kept.begin(), kept.end()), disconnected{old};
        for (int round = 0; round < 2; ++round) {
            BOOST_REQUIRE(db.UpdateAddressUnspentIndex(connect));
            BOOST_CHECK_MESSAGE(Listed(db) == connected, "connected, " << pairs << " pairs, round " << round);
            BOOST_REQUIRE(db.UpdateAddressUnspentIndex(disconnect));
            BOOST_CHECK_MESSAGE(Listed(db) == disconnected, "disconnected, " << pairs << " pairs, round " << round);
        }
    }
}

BOOST_AUTO_TEST_CASE(erase_spent_unspent_rows)
{
    CInsightExplorerDB db(1 << 20, true);
    std::set<Outpoint> unspent;
    std::vector<CAddressUnspentDbEntry> rows;
    {
        DiskCoins disk;
        CCoinsViewCache cache(&disk);
        for (int i = 0; i < 2000; ++i) {
            // Transactions with every coin unspent, with some and with none.
            const uint256 txid = GetRandHash();
            CCoins coins;
            for (size_t n = 0; n < 4; ++n) {
                const Outpoint o(txid, n);
                rows.push_back(Created(o, i));
                coins.vout.push_back(CTxOut());
                if (i % 3 == 0 || (i % 3 == 1 && n % 2 == 1)) {
                    coins.vout[n] = CTxOut(1000, CScript() << OP_TRUE);
                    unspent.insert(o);
                }
            }
            coins.nHeight = i;
            coins.nVersion = 1;
            coins.Cleanup();
            if (!coins.IsPruned()) *cache.ModifyCoins(txid) = coins;
        }
        BOOST_REQUIRE(cache.Flush());
    }
    BOOST_REQUIRE(db.UpdateAddressUnspentIndex(rows));
    BOOST_REQUIRE(db.WriteFlag("insightexplorer", true));
    BOOST_REQUIRE_EQUAL(Listed(db).size(), rows.size());
    const auto never = [] { return false; };
    size_t erased = 1;
    const auto keepsUnspent = [&] {
        const std::set<Outpoint> listed = Listed(db);
        return std::includes(listed.begin(), listed.end(), unspent.begin(), unspent.end());
    };

    // A record of the coin set that cannot be read stops the check: no row goes.
    const auto badKey = std::make_pair('c', GetRandHash());
    {
        CDBWrapper raw(GetDataDir() / COINS_DB, 1 << 20);
        BOOST_REQUIRE(raw.Write(badKey, std::string("bad")));
    }
    {
        DiskCoins disk;
        BOOST_CHECK(!db.EraseSpentAddressUnspentIndex(disk, never, erased));
        BOOST_CHECK_EQUAL(Listed(db).size(), rows.size());
    }
    {
        CDBWrapper raw(GetDataDir() / COINS_DB, 1 << 20);
        BOOST_REQUIRE(raw.Erase(badKey));
    }

    DiskCoins disk;
    // Stopped at the start and in the middle: no row of an unspent coin goes, and the next check ends the work.
    BOOST_CHECK(!db.EraseSpentAddressUnspentIndex(disk, [] { return true; }, erased));
    BOOST_CHECK_EQUAL(Listed(db).size(), rows.size());
    int calls = 0;
    BOOST_CHECK(!db.EraseSpentAddressUnspentIndex(disk, [&] { return ++calls > 5; }, erased));
    BOOST_CHECK(erased > 0);
    BOOST_CHECK_EQUAL(Listed(db).size(), rows.size() - erased);
    BOOST_CHECK(Listed(db).size() > unspent.size());
    BOOST_CHECK(keepsUnspent());

    const size_t left = Listed(db).size() - unspent.size();
    BOOST_CHECK(db.EraseSpentAddressUnspentIndex(disk, never, erased));
    BOOST_CHECK_EQUAL(erased, left);
    BOOST_CHECK(Listed(db) == unspent);
    BOOST_CHECK(db.EraseSpentAddressUnspentIndex(disk, never, erased));
    BOOST_CHECK_EQUAL(erased, 0U);
    BOOST_CHECK(Listed(db) == unspent);
    bool flag = false;
    BOOST_CHECK(db.ReadFlag("insightexplorer", flag) && flag);
}

BOOST_AUTO_TEST_SUITE_END()
