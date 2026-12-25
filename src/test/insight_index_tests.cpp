// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "addressindex.h"
#include "chain.h"
#include "coins.h"
#include "main.h"
#include "random.h"
#include "script/script.h"
#include "test/test_bitcoin.h"
#include "timestampindex.h"
#include "txdb.h"
#include "util/system.h"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <fstream>
#include <iterator>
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

/** 2000 transactions of four coins, each with a row in `db`: every coin unspent, some or none. Returns the number of rows. */
size_t Fill(CInsightExplorerDB& db, std::set<Outpoint>& unspent)
{
    std::vector<CAddressUnspentDbEntry> rows;
    DiskCoins disk;
    CCoinsViewCache cache(&disk);
    for (int i = 0; i < 2000; ++i) {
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
    BOOST_REQUIRE(db.UpdateAddressUnspentIndex(rows));
    BOOST_REQUIRE_EQUAL(Listed(db).size(), rows.size());
    return rows.size();
}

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
    const size_t created = Fill(db, unspent);
    BOOST_REQUIRE(db.WriteFlag("insightexplorer", true));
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
        BOOST_CHECK_EQUAL(Listed(db).size(), created);
    }
    {
        CDBWrapper raw(GetDataDir() / COINS_DB, 1 << 20);
        BOOST_REQUIRE(raw.Erase(badKey));
    }

    DiskCoins disk;
    // Stopped at the start and in the middle: no row of an unspent coin goes, and the next check ends the work.
    BOOST_CHECK(!db.EraseSpentAddressUnspentIndex(disk, [] { return true; }, erased));
    BOOST_CHECK_EQUAL(Listed(db).size(), created);
    int calls = 0;
    BOOST_CHECK(!db.EraseSpentAddressUnspentIndex(disk, [&] { return ++calls > 5; }, erased));
    BOOST_CHECK(erased > 0);
    BOOST_CHECK_EQUAL(Listed(db).size(), created - erased);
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

// LevelDB's scan passes over a damaged block of a table without an error, so the coins of that block are missing in it.
// Their rows stay: the check reads each coin again before its row goes, and stops there.
BOOST_AUTO_TEST_CASE(damaged_coin_table_erases_no_unspent_row)
{
    CInsightExplorerDB db(1 << 20, true);
    std::set<Outpoint> unspent;
    Fill(db, unspent);
    const auto countCoins = [](bool& complete) {
        DiskCoins disk;
        size_t n = 0;
        complete = disk.ForEachCoins([&](const uint256&, const CCoins&) { ++n; return true; });
        return n;
    };
    bool complete = false;
    const size_t all = countCoins(complete);   // opening the database writes its log to a table
    BOOST_REQUIRE(complete);

    // Eight bytes in the key of a coin in the middle of the table.
    auto it = unspent.begin();
    std::advance(it, unspent.size() / 2);
    const std::string key(it->first.begin() + 4, it->first.end());
    int damaged = 0;
    for (const auto& entry : fs::directory_iterator(GetDataDir() / COINS_DB)) {
        if (entry.path().extension() != ".ldb") continue;
        std::fstream file(entry.path().string(), std::ios::in | std::ios::out | std::ios::binary);
        const std::string bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        const size_t at = bytes.find(key);
        if (at == std::string::npos) continue;
        file.clear();
        file.seekp(at);
        file.write("\0\0\0\0\0\0\0\0", 8);
        BOOST_REQUIRE(file.good());
        ++damaged;
    }
    BOOST_REQUIRE_EQUAL(damaged, 1);
    const size_t seen = countCoins(complete);
    BOOST_REQUIRE(complete);   // no error, and yet
    BOOST_REQUIRE(seen > 0 && seen < all);

    DiskCoins disk;
    size_t erased = 0;
    bool passed = false;
    try {
        passed = db.EraseSpentAddressUnspentIndex(disk, [] { return false; }, erased);
    } catch (const dbwrapper_error&) {
    }
    BOOST_CHECK(!passed);
    const std::set<Outpoint> listed = Listed(db);
    BOOST_CHECK(std::includes(listed.begin(), listed.end(), unspent.begin(), unspent.end()));
}

// The timestamp rows show whether an insight database has every block of the chain, whatever else it holds.
BOOST_AUTO_TEST_CASE(insight_database_has_every_block)
{
    LOCK(cs_main);
    const int height = 50;
    std::vector<uint256> hashes(height + 1);
    std::vector<CBlockIndex> blocks(height + 1);
    const auto add = [](const uint256& hash, CBlockIndex& block, CBlockIndex* prev) {
        block.pprev = prev;
        block.nHeight = prev ? prev->nHeight + 1 : 0;
        block.phashBlock = &mapBlockIndex.emplace(hash, &block).first->first;
    };
    for (int h = 0; h <= height; ++h) {
        hashes[h] = GetRandHash();
        add(hashes[h], blocks[h], h ? &blocks[h - 1] : nullptr);
    }
    const uint256 forkHash = GetRandHash();
    CBlockIndex fork;
    add(forkHash, fork, &blocks[height - 1]);

    CChain chain;
    for (int missing : {0, 1, 25, height}) {
        CInsightExplorerDB db(1 << 20, true);
        chain.SetTip(nullptr);
        BOOST_CHECK(db.HasEveryBlock(chain));
        chain.SetTip(&blocks[0]);
        BOOST_CHECK(db.HasEveryBlock(chain));
        chain.SetTip(&blocks[height]);
        BOOST_CHECK(!db.HasEveryBlock(chain));
        // A block of another branch, a block the block tree does not have, and rows with other prefixes.
        BOOST_REQUIRE(db.WriteTimestampBlockIndex(CTimestampBlockIndexKey(forkHash), CTimestampBlockIndexValue(1)));
        BOOST_REQUIRE(db.WriteTimestampBlockIndex(CTimestampBlockIndexKey(GetRandHash()), CTimestampBlockIndexValue(1)));
        BOOST_REQUIRE(db.WriteFlag("insightexplorer", true));
        for (int h = 1; h <= height; ++h) {
            BOOST_REQUIRE(db.WriteTimestampIndex(CTimestampIndexKey(h, hashes[h])));
            if (h != missing)
                BOOST_REQUIRE(db.WriteTimestampBlockIndex(CTimestampBlockIndexKey(hashes[h]), CTimestampBlockIndexValue(h)));
        }
        BOOST_CHECK_EQUAL(db.HasEveryBlock(chain), missing == 0);
        // The branch without the last block.
        chain.SetTip(&blocks[height - 1]);
        BOOST_CHECK_EQUAL(db.HasEveryBlock(chain), missing == 0 || missing == height);
    }
    for (const auto& hash : hashes) mapBlockIndex.erase(hash);
    mapBlockIndex.erase(forkHash);
}

// The record of a run without the insight database survives until it is erased, and is no record of another kind.
BOOST_AUTO_TEST_CASE(insight_index_stop_record)
{
    CBlockTreeDB tree(1 << 20, true);
    uint256 tip;
    BOOST_CHECK(!tree.ReadInsightIndexStop(tip));
    for (const uint256& hash : {uint256(), GetRandHash()}) {
        BOOST_REQUIRE(tree.WriteInsightIndexStop(hash));
        tip = GetRandHash();
        BOOST_CHECK(tree.ReadInsightIndexStop(tip) && tip == hash);
    }
    BOOST_REQUIRE(tree.EraseInsightIndexStop());
    BOOST_CHECK(!tree.ReadInsightIndexStop(tip));
}

BOOST_AUTO_TEST_SUITE_END()
