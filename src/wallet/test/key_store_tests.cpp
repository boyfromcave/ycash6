// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// What the wallet holds, and so can hand out, is in its file. Each way to make, derive or import a key, viewing key,
// script or address runs with every one of its database writes failing in turn (that write alone, then that write and
// all after it), and after each failure a second wallet loaded from the file must hold what the first one holds.

#include "chainparams.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "key_io.h"
#include "main.h"
#include "miner.h"
#include "pqkey.h"
#include "random.h"
#include "rpc/server.h"
#include "script/standard.h"
#include "test/test_bitcoin.h"
#include "util/system.h"
#include "vault/act.h"
#include "wallet/db.h"
#include "wallet/rpcwallet.h"
#include "wallet/wallet.h"
#include "wallet/walletdb.h"
#include "wallet/yugenaccount.h"

#include <functional>
#include <set>

#include <boost/test/unit_test.hpp>

extern UniValue CallRPC(std::string args);

namespace {

/** The wallet's database handle, with writes (and reads) that fail on request, as on a full or failing disk. */
class FailingDb : public Db
{
public:
    static int nWrites;           //!< writes seen since Arm
    static int nFailed;
    static int nFailFrom;         //!< the first write that fails; -1: none
    static bool fOnlyOne;         //!< that write alone, else it and every later one
    static std::string strOnly;   //!< count and fail only records of this type
    static bool fFailReads;
    static bool fDropWrites;      //!< writes succeed and are discarded

    static void Arm(int from, bool only, const std::string& type = "")
    {
        nWrites = nFailed = 0; nFailFrom = from; fOnlyOne = only; strOnly = type;
    }
    static void Disarm() { nFailFrom = -1; fFailReads = false; }

    explicit FailingDb(DbEnv* env) : Db(env, 0) {}

    int put(DbTxn* txn, Dbt* key, Dbt* value, u_int32_t flags) override
    {
        if (fDropWrites) return 0;
        if (nFailFrom >= 0 && (strOnly.empty() || Type(key) == strOnly)) {
            const int n = nWrites++;
            if (fOnlyOne ? n == nFailFrom : n >= nFailFrom) { nFailed++; return ENOSPC; }
        }
        return Db::put(txn, key, value, flags);
    }
    int get(DbTxn* txn, Dbt* key, Dbt* value, u_int32_t flags) override
    {
        return fFailReads ? EIO : Db::get(txn, key, value, flags);
    }

    static std::string Type(const Dbt* key)
    {
        const char* p = (const char*)key->get_data();
        std::string type;
        CDataStream ss(p, p + key->get_size(), SER_DISK, CLIENT_VERSION);
        ss >> type;
        return type;
    }

    /** Replaces the open handle of the wallet file. */
    static void Install(const std::string& file)
    {
        LOCK(bitdb.cs_db);
        BOOST_REQUIRE_EQUAL(bitdb.mapFileUseCount[file], 0);
        bitdb.CloseDb(file);
        FailingDb* db = new FailingDb(bitdb.dbenv);
        BOOST_REQUIRE_EQUAL(db->open(nullptr, file.c_str(), "main", DB_BTREE, DB_CREATE | DB_THREAD, 0), 0);
        bitdb.mapDb[file] = db;
    }
};
int FailingDb::nWrites = 0;
int FailingDb::nFailed = 0;
int FailingDb::nFailFrom = -1;
bool FailingDb::fOnlyOne = false;
std::string FailingDb::strOnly;
bool FailingDb::fFailReads = false;
bool FailingDb::fDropWrites = false;

/** A data directory with a real wallet file (no mock environment); each case uses its own file. */
struct KeyStoreSetup : public TestingSetup
{
    KeyStoreSetup() : TestingSetup(CBaseChainParams::REGTEST)
    {
        bitdb.Flush(true);
        bitdb.Reset();
        mapArgs["-keypool"] = "3";
        FailingDb::Disarm();
    }
    ~KeyStoreSetup()
    {
        mapArgs.erase("-keypool");
        CloseEnv();
    }
    static void CloseEnv() { bitdb.Flush(true); bitdb.Reset(); }
};

std::unique_ptr<CWallet> Load(const std::string& file)
{
    std::unique_ptr<CWallet> w(new CWallet(Params(), file));
    bool fFirstRun;
    BOOST_REQUIRE_EQUAL(w->LoadWallet(fFirstRun), DB_LOAD_OK);
    return w;
}

/** A new wallet with a seed, its lookaheads and key pool, encrypted and unlocked on request. */
std::unique_ptr<CWallet> Create(const std::string& file, bool encrypted)
{
    std::unique_ptr<CWallet> w = Load(file);
    w->GenerateNewSeed();
    w->TopUpPQKeys();
    w->TopUpLegacyTKeys();
    w->TopUpKeyPool();
    if (encrypted) BOOST_REQUIRE(w->EncryptWallet("pass") && w->Unlock("pass"));
    FailingDb::Install(file);
    return w;
}

typedef std::function<bool(const CWallet&)> Held;   //!< the wallet holds what a call handed out

/** One way to a key. make(w, k) returns the test for what the wallet handed out; it throws when the wallet refuses.
 *  k counts the successes: an import repeats the same key until it is in. */
struct Way
{
    const char* name;
    std::function<Held(CWallet&, unsigned)> make;
};

/** What the calls of the wallet other than the lookahead's can hand out, compared by content. */
struct Content
{
    std::set<CKeyID> keys;
    std::set<CPQKeyID> pq;
    std::set<libzcash::SproutPaymentAddress> sprout;
    std::set<libzcash::SaplingPaymentAddress> sapling;

    explicit Content(const CWallet& w)
    {
        LOCK(w.cs_wallet);
        for (const CKeyID& id : w.GetKeys()) {
            if (w.IsHeldLegacyTKey(id)) continue;   // derived again from the seed at every start
            keys.insert(id);
        }
        pq = w.GetPQKeys();
        w.GetSproutPaymentAddresses(sprout);
        w.GetSaplingPaymentAddresses(sapling);
    }
};

template <typename T>
bool Within(const std::set<T>& a, const std::set<T>& b)
{
    return std::includes(b.begin(), b.end(), a.begin(), a.end());
}

/** The file holds everything the wallet holds, and the counters of the two agree. */
void CheckFileHolds(CWallet& w, const std::string& file, const std::vector<Held>& issued, const std::string& where)
{
    FailingDb::fDropWrites = true;   // a load completes some records: the file stays as the first wallet left it
    std::unique_ptr<CWallet> f = Load(file);
    FailingDb::fDropWrites = false;
    const Content mem(w), disk(*f);
    BOOST_CHECK_MESSAGE(Within(mem.keys, disk.keys), where << ": a transparent key is not in the file");
    BOOST_CHECK_MESSAGE(Within(mem.pq, disk.pq), where << ": a post-quantum key is not in the file");
    BOOST_CHECK_MESSAGE(Within(mem.sprout, disk.sprout), where << ": a Sprout address is not in the file");
    BOOST_CHECK_MESSAGE(Within(mem.sapling, disk.sapling), where << ": a Sapling address is not in the file");
    LOCK2(w.cs_wallet, f->cs_wallet);
    BOOST_CHECK_MESSAGE(SerializeHash(w.GetMnemonicHDChain().value()) == SerializeHash(f->GetMnemonicHDChain().value()), where << ": the counters differ");
    BOOST_CHECK_MESSAGE(w.mapPQIssued == f->mapPQIssued, where << ": the post-quantum indices differ");
    for (size_t i = 0; i < issued.size(); i++)
        BOOST_CHECK_MESSAGE(issued[i](w) && issued[i](*f), where << ": number " << i << " handed out is not in the file");
}

void RunWay(const Way& way, bool encrypted)
{
    const std::string file = std::string("key_store_") + way.name + (encrypted ? "_crypted.dat" : ".dat");
    std::vector<Held> issued;
    int refused = 0;
    {
        std::unique_ptr<CWallet> w = Create(file, encrypted);
        LOCK2(cs_main, w->cs_wallet);
        for (bool only : {true, false}) {
            for (int from = 0;; from++) {
                BOOST_REQUIRE(from < 60);
                const std::string where = strprintf("%s%s, write %d%s", way.name, encrypted ? " (encrypted)" : "", from, only ? "" : " and later");
                FailingDb::Arm(from, only);
                try {
                    issued.push_back(way.make(*w, issued.size()));
                } catch (const std::runtime_error&) {
                    refused++;
                }
                const bool reached = FailingDb::nFailed > 0;
                FailingDb::Disarm();
                CheckFileHolds(*w, file, issued, where);
                // the same wallet goes on when the file takes writes again
                try {
                    issued.push_back(way.make(*w, issued.size()));
                } catch (const std::runtime_error& e) {
                    BOOST_ERROR(where << ", next call: " << e.what());
                }
                CheckFileHolds(*w, file, issued, where + ", next call");
                if (!reached) break;
            }
        }
    }
    BOOST_CHECK_MESSAGE(refused > 0, way.name << ": no write failure reached the caller");
    // a restart
    KeyStoreSetup::CloseEnv();
    std::unique_ptr<CWallet> w = Load(file);
    if (encrypted) BOOST_REQUIRE(w->Unlock("pass"));
    for (size_t i = 0; i < issued.size(); i++)
        BOOST_CHECK_MESSAGE(issued[i](*w), way.name << ": number " << i << " handed out is gone after a restart");
}

void Require(bool ok)
{
    if (!ok) throw std::runtime_error("refused");
}

CKey TestKey(unsigned k)
{
    std::vector<unsigned char> b(32, 0x11);
    b[30] = k >> 8; b[31] = k & 0xff;
    CKey key;
    key.Set(b.begin(), b.end(), true);
    return key;
}

libzcash::SaplingExtendedSpendingKey TestSaplingKey(unsigned k)
{
    std::vector<unsigned char, secure_allocator<unsigned char>> raw(32, 0x22);
    raw[0] = k & 0xff;
    HDSeed seed(raw);
    return libzcash::SaplingExtendedSpendingKey::Master(seed);
}

libzcash::SproutSpendingKey TestSproutKey(unsigned k)
{
    uint256 a;
    a.begin()[0] = k & 0xff;
    a.begin()[1] = 0x33;
    return libzcash::SproutSpendingKey(uint252(a));
}

Held HasKey(const CKeyID& id)
{
    return [id](const CWallet& w) { CKey k; return w.HaveKey(id) && (w.IsLocked() || (w.GetKey(id, k) && k.GetPubKey().GetID() == id)); };
}
Held HasPQKey(const CPQKeyID& id)
{
    return [id](const CWallet& w) { CPQKey k; return w.HavePQKey(id) && (w.IsLocked() || (w.GetPQKey(id, k) && k.GetID() == id)); };
}
Held HasSaplingAddress(const libzcash::SaplingPaymentAddress& addr)
{
    return [addr](const CWallet& w) {
        libzcash::SaplingExtendedSpendingKey sk;
        return w.HaveSaplingIncomingViewingKey(addr) && (w.IsLocked() || w.GetSaplingExtendedSpendingKey(addr, sk));
    };
}
Held HasSproutAddress(const libzcash::SproutPaymentAddress& addr)
{
    return [addr](const CWallet& w) { libzcash::SproutSpendingKey sk; return w.HaveSproutSpendingKey(addr) && (w.IsLocked() || w.GetSproutSpendingKey(addr, sk)); };
}

const Way WAYS[] = {
    {"pq_slh", [](CWallet& w, unsigned) { CPQKeyID id; Require(w.GetNewPQKey(pq::SCHEME_SLH_DSA_SHA2_128S, id)); return HasPQKey(id); }},
    {"pq_falcon", [](CWallet& w, unsigned) { CPQKeyID id; Require(w.GetNewPQKey(pq::SCHEME_FN_DSA_512, id)); return HasPQKey(id); }},
    {"pq_import", [](CWallet& w, unsigned k) {
        CPQKey::Secret s(pq::SeedSize(pq::SCHEME_FN_DSA_512), 0x44);
        s[0] = k & 0xff;
        CPQKey key;
        BOOST_REQUIRE(key.Set(pq::SCHEME_FN_DSA_512, s, CPQKey::PQ_INDEX_NONE));
        Require(w.AddPQKeyWithTime(key, 1));
        return HasPQKey(key.GetID());
    }},
    {"transparent", [](CWallet& w, unsigned) { return HasKey(w.GenerateNewKey(true).GetID()); }},
    {"transparent_pool", [](CWallet& w, unsigned) {
        CReserveKey reserve(&w);
        CPubKey k;
        Require(reserve.GetReservedKey(k));
        reserve.KeepKey();
        return HasKey(k.GetID());
    }},
    {"transparent_import", [](CWallet& w, unsigned k) {
        const CKey key = TestKey(k);
        w.mapKeyMetadata[key.GetPubKey().GetID()].nCreateTime = 1;
        Require(w.AddKeyPubKey(key, key.GetPubKey()));
        return HasKey(key.GetPubKey().GetID());
    }},
    {"sapling", [](CWallet& w, unsigned) { return HasSaplingAddress(w.GenerateNewLegacySaplingZKey()); }},
    {"sapling_import", [](CWallet& w, unsigned k) {
        Require(AddSpendingKeyToWallet(&w, Params().GetConsensus())(TestSaplingKey(k)) != KeyNotAdded);
        BOOST_CHECK(AddSpendingKeyToWallet(&w, Params().GetConsensus())(TestSaplingKey(k)) == KeyAlreadyExists);   // again: no write
        return HasSaplingAddress(TestSaplingKey(k).ToXFVK().DefaultAddress());
    }},
    {"sapling_viewing_key", [](CWallet& w, unsigned k) {
        const auto fvk = TestSaplingKey(k).ToXFVK();
        Require(AddViewingKeyToWallet(&w, true)(fvk) != KeyNotAdded);
        BOOST_CHECK(AddViewingKeyToWallet(&w, true)(fvk) == KeyAlreadyExists);
        const auto addr = fvk.DefaultAddress();
        return Held([addr](const CWallet& x) {
            libzcash::SaplingIncomingViewingKey ivk;
            libzcash::SaplingExtendedFullViewingKey f;
            return x.GetSaplingIncomingViewingKey(addr, ivk) && x.GetSaplingFullViewingKey(ivk, f);
        });
    }},
    {"sapling_address", [](CWallet& w, unsigned k) {
        // another address of a key, or an incoming viewing key alone
        const auto ivk = TestSaplingKey(k).ToXFVK().ToIncomingViewingKey();
        const auto addr = TestSaplingKey(k).ToXFVK().DefaultAddress();
        Require(w.AddSaplingPaymentAddress(ivk, addr));
        return Held([addr](const CWallet& x) { return x.HaveSaplingIncomingViewingKey(addr); });
    }},
    {"sprout", [](CWallet& w, unsigned) { return HasSproutAddress(w.GenerateNewSproutZKey()); }},
    {"sprout_import", [](CWallet& w, unsigned k) {
        Require(AddSpendingKeyToWallet(&w, Params().GetConsensus())(TestSproutKey(k)) != KeyNotAdded);
        return HasSproutAddress(TestSproutKey(k).address());
    }},
    {"sprout_viewing_key", [](CWallet& w, unsigned k) {
        Require(AddViewingKeyToWallet(&w, true)(TestSproutKey(k).viewing_key()) != KeyNotAdded);
        const auto addr = TestSproutKey(k).address();
        return Held([addr](const CWallet& x) { return x.HaveSproutViewingKey(addr); });
    }},
    {"watch_only", [](CWallet& w, unsigned k) {
        const CScript s = GetScriptForDestination(TestKey(k).GetPubKey().GetID());
        Require(w.HaveWatchOnly(s) || w.AddWatchOnly(s));
        return Held([s](const CWallet& x) { return x.HaveWatchOnly(s); });
    }},
    {"script", [](CWallet& w, unsigned k) {
        const CScript s = GetScriptForDestination(TestKey(k).GetPubKey().GetID());
        Require(w.HaveCScript(CScriptID(s)) || w.AddCScript(s));
        return Held([s](const CWallet& x) { return x.HaveCScript(CScriptID(s)); });
    }},
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(key_store_tests, KeyStoreSetup)

BOOST_AUTO_TEST_CASE(every_write_failing_in_turn)
{
    for (const Way& way : WAYS) RunWay(way, false);
}

BOOST_AUTO_TEST_CASE(every_write_failing_in_turn_encrypted)
{
    for (const Way& way : WAYS) RunWay(way, true);
}

BOOST_AUTO_TEST_CASE(failed_call_uses_no_index)
{
    // The next call hands out the index the failed one did not, so failures leave no gap a restore from the seed
    // would have to bridge.
    const std::string file = "key_store_index.dat";
    std::unique_ptr<CWallet> w = Create(file, false);
    LOCK2(cs_main, w->cs_wallet);
    CPQKeyID id;
    const uint32_t next = w->mapPQIssued.at(pq::SCHEME_FN_DSA_512);
    FailingDb::Arm(0, false, "pqissued");
    for (int i = 0; i < 25; i++) BOOST_CHECK_THROW(w->GetNewPQKey(pq::SCHEME_FN_DSA_512, id), std::runtime_error);
    FailingDb::Disarm();
    BOOST_REQUIRE(w->GetNewPQKey(pq::SCHEME_FN_DSA_512, id));
    std::vector<unsigned char> pk;
    uint32_t index;
    BOOST_REQUIRE(w->GetPQKeyInfo(id, pk, index));
    BOOST_CHECK_EQUAL(index, next);
    // The transparent chain likewise, when the key itself is refused.
    auto counter = [&] { CHDChain c = w->GetMnemonicHDChain().value(); return c.GetLegacyTKeyCounter(true); };
    const uint32_t before = counter();
    for (const char* type : {"keymeta", "key"}) {
        FailingDb::Arm(0, false, type);
        for (int i = 0; i < 3; i++) BOOST_CHECK_THROW(w->GenerateNewKey(true), std::runtime_error);
        FailingDb::Disarm();
        BOOST_CHECK_EQUAL(counter(), before);
    }
    const CKeyID t = w->GenerateNewKey(true).GetID();
    BOOST_CHECK_EQUAL(counter(), before + 1);
    BOOST_CHECK(ParseLegacyTKeyPath(w->mapKeyMetadata.at(t).hdKeypath, Params().BIP44CoinType()) == std::make_optional(std::make_pair(true, before)));
    // A legacy Sapling key whose address was refused is handed out by the next call.
    const uint32_t zBefore = w->GetMnemonicHDChain().value().GetLegacySaplingKeyCounter();
    FailingDb::Arm(0, false, "sapzaddr");
    BOOST_CHECK_THROW(w->GenerateNewLegacySaplingZKey(), std::runtime_error);
    FailingDb::Disarm();
    w->GenerateNewLegacySaplingZKey();
    BOOST_CHECK_EQUAL(w->GetMnemonicHDChain().value().GetLegacySaplingKeyCounter(), zBefore + 1);
}

BOOST_AUTO_TEST_CASE(lookahead_used_up_while_the_file_takes_no_keys)
{
    // With no write for new keys the lookahead is handed out to its last stored key, then calls are refused.
    const std::string file = "key_store_lookahead.dat";
    std::vector<Held> issued;
    std::unique_ptr<CWallet> w = Create(file, false);
    LOCK2(cs_main, w->cs_wallet);
    FailingDb::Arm(0, false, "pqkey");
    CPQKeyID id;
    for (uint32_t i = 0; i < PQ_KEY_LOOKAHEAD; i++) {
        BOOST_REQUIRE(w->GetNewPQKey(pq::SCHEME_FN_DSA_512, id));
        issued.push_back(HasPQKey(id));
    }
    for (int i = 0; i < 3; i++) BOOST_CHECK_THROW(w->GetNewPQKey(pq::SCHEME_FN_DSA_512, id), std::runtime_error);
    FailingDb::Disarm();
    BOOST_REQUIRE(w->GetNewPQKey(pq::SCHEME_FN_DSA_512, id));
    issued.push_back(HasPQKey(id));
    CheckFileHolds(*w, file, issued, "lookahead");
    BOOST_CHECK_EQUAL(w->mapPQIssued.at(pq::SCHEME_FN_DSA_512), PQ_KEY_LOOKAHEAD + 1);
}

BOOST_AUTO_TEST_CASE(first_index_record_fails)
{
    // Without the record of the next index there is no lookahead: its keys would count as issued at the next start.
    const std::string file = "key_store_record.dat";
    std::unique_ptr<CWallet> w = Load(file);
    w->GenerateNewSeed();
    FailingDb::Install(file);
    LOCK2(cs_main, w->cs_wallet);
    FailingDb::Arm(0, false, "pqissued");
    w->TopUpPQKeys();
    CPQKeyID id;
    BOOST_CHECK_THROW(w->GetNewPQKey(pq::SCHEME_FN_DSA_512, id), std::runtime_error);
    FailingDb::Disarm();
    BOOST_CHECK(w->GetPQKeys().empty());
    std::unique_ptr<CWallet> f = Load(file);
    LOCK(f->cs_wallet);
    BOOST_REQUIRE(f->GetNewPQKey(pq::SCHEME_FN_DSA_512, id));
    std::vector<unsigned char> pk;
    uint32_t index;
    BOOST_REQUIRE(f->GetPQKeyInfo(id, pk, index));
    BOOST_CHECK_EQUAL(index, 0U);
}

BOOST_AUTO_TEST_CASE(paid_key_is_not_issued_when_its_mark_fails)
{
    const std::string file = "key_store_mark.dat";
    std::unique_ptr<CWallet> w = Create(file, false);
    LOCK2(cs_main, w->cs_wallet);
    std::optional<CPQKeyID> paid;
    for (const CPQKeyID& id : w->GetPQKeys()) {
        std::vector<unsigned char> pk;
        uint32_t index;
        if (id.scheme == pq::SCHEME_FN_DSA_512 && w->GetPQKeyInfo(id, pk, index) && index == 4) paid = id;
    }
    BOOST_REQUIRE(paid.has_value());
    FailingDb::Arm(0, false, "pqissued");
    w->MarkPQKeyUsed(paid.value());
    BOOST_CHECK(FailingDb::nFailed > 0);
    FailingDb::Disarm();
    CPQKeyID id;
    BOOST_REQUIRE(w->GetNewPQKey(pq::SCHEME_FN_DSA_512, id));
    std::vector<unsigned char> pk;
    uint32_t index;
    BOOST_REQUIRE(w->GetPQKeyInfo(id, pk, index));
    BOOST_CHECK_EQUAL(index, 5U);
    CheckFileHolds(*w, file, {HasPQKey(id)}, "mark");
}

BOOST_AUTO_TEST_CASE(mining_address_without_a_new_key)
{
    // The miner's thread asks for the address without a handler: a failed write is no throw, the wallet offers its
    // key pool address (refused by name where only post-quantum addresses can be paid) and makes the key later.
    const std::string file = "key_store_mining.dat";
    std::unique_ptr<CWallet> w = Create(file, false);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 0);
    UpdateRegtestPQCoinbaseHeights(0, 1);
    auto script = [&] {
        std::optional<MinerAddress> a;
        w->GetAddressForMining(a);
        return std::visit([](const auto& p) -> CScript {
            if constexpr (std::is_same_v<std::decay_t<decltype(p)>, boost::shared_ptr<CReserveScript>>) return p ? p->reserveScript : CScript();
            return CScript();
        }, a.value());
    };
    CTxDestination dest;
    FailingDb::Arm(0, false, "pqissued");
    BOOST_CHECK_NO_THROW(BOOST_CHECK(ExtractDestination(script(), dest) && std::holds_alternative<CKeyID>(dest)));
    BOOST_CHECK(FailingDb::nFailed > 0);
    // Nor when the key pool needs a new key and none can be written: there is no address then.
    { CReserveKey used(w.get()); CPubKey k; BOOST_REQUIRE(used.GetReservedKey(k)); used.KeepKey(); }
    FailingDb::Arm(0, false);
    BOOST_CHECK_NO_THROW(BOOST_CHECK(script().empty()));
    BOOST_CHECK(FailingDb::nFailed > 0);
    FailingDb::Disarm();
    BOOST_REQUIRE(ExtractDestination(script(), dest) && std::holds_alternative<CPQKeyID>(dest));
    CheckFileHolds(*w, file, {HasPQKey(std::get<CPQKeyID>(dest))}, "mining");
    UpdateRegtestPQCoinbaseHeights(Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
}

BOOST_AUTO_TEST_CASE(passphrase_changes_with_its_record)
{
    const std::string file = "key_store_passphrase.dat";
    std::unique_ptr<CWallet> w = Create(file, true);
    auto opens = [&](const char* pass) {
        std::unique_ptr<CWallet> f = Load(file);
        w->Lock();
        const bool mem = w->Unlock(pass);
        BOOST_CHECK_EQUAL(f->Unlock(pass), mem);   // the wallet and its file agree
        return mem;
    };
    for (bool locked : {false, true}) {
        if (locked) w->Lock();
        FailingDb::Arm(0, false, "mkey");
        BOOST_CHECK_THROW(w->ChangeWalletPassphrase("pass", "new"), std::runtime_error);
        BOOST_CHECK_EQUAL(FailingDb::nFailed, 1);
        FailingDb::Disarm();
        BOOST_CHECK_EQUAL(w->IsLocked(), locked);
        BOOST_CHECK(!opens("new"));
        BOOST_CHECK(opens("pass"));
    }
    BOOST_CHECK(w->ChangeWalletPassphrase("pass", "new"));
    BOOST_CHECK(!opens("pass"));
    BOOST_CHECK(opens("new"));
}

BOOST_AUTO_TEST_CASE(imported_key_joins_a_set_with_its_marker)
{
    const std::string file = "key_store_join.dat";
    std::unique_ptr<CWallet> w = Create(file, false);
    LOCK2(cs_main, w->cs_wallet);
    const CPubKey member = TestKey(6).GetPubKey();
    BOOST_REQUIRE(MarkVaultKeyImported(*w, member));
    vault::Act join;
    join.type = vault::ACT_SET_JOIN;
    join.join.setId = uint256S("06");
    join.join.memberKey = member;
    CMutableTransaction mtx;
    mtx.vout.push_back(CTxOut(0, vault::EncodeAct(join)));
    const CBlock block;
    const std::set<CKeyID> set = {TestKey(7).GetPubKey().GetID(), member.GetID()};   // the wallet may hold several members
    // the file has the marker, or the key is pending and its first signature is refused
    auto check = [&](bool marker) {
        std::unique_ptr<CWallet> f = Load(file);
        BOOST_CHECK_EQUAL(CWalletDB(file).ReadVaultSignRestored(), marker);
        BOOST_CHECK_EQUAL(f->setVaultPendingKeys.count(member.GetID()), marker ? 0U : 1U);
        BOOST_CHECK(f->setVaultPendingKeys == w->setVaultPendingKeys);
    };
    FailingDb::Arm(0, false, "vaultsignrestored");
    for (int i = 0; i < 2; i++) w->VaultCheckJoins(CTransaction(mtx), &block);
    BOOST_CHECK_EQUAL(FailingDb::nFailed, 2);
    check(false);
    BOOST_CHECK(!w->VaultSignHistoryMissing({TestKey(7).GetPubKey().GetID()}));
    BOOST_CHECK(w->VaultSignHistoryMissing(set));
    check(false);
    FailingDb::Disarm();
    BOOST_CHECK(w->VaultSignHistoryMissing(set));   // written now
    check(true);
    BOOST_CHECK(w->VaultSignHistoryMissing(set));
    // acknowledged: the key signs, and a repeated join block does not mark it again
    BOOST_REQUIRE(CWalletDB(file).EraseVaultSignRestored());
    w->VaultCheckJoins(CTransaction(mtx), &block);
    BOOST_CHECK(!w->VaultSignHistoryMissing(set));
}

BOOST_AUTO_TEST_CASE(import_completed_by_a_second_call_is_new)
{
    // The rescan "whenkeyisnew" goes by this result: the key counts as new until its address is there too.
    std::unique_ptr<CWallet> w = Create("key_store_import.dat", false);
    LOCK2(cs_main, w->cs_wallet);
    auto check = [&](const std::function<KeyAddResult()>& import) {
        FailingDb::Arm(0, false, "sapzaddr");
        BOOST_CHECK(import() == KeyNotAdded);
        BOOST_CHECK(import() == KeyNotAdded);
        FailingDb::Disarm();
        BOOST_CHECK(import() == KeyAdded);
        BOOST_CHECK(import() == KeyAlreadyExists);
    };
    check([&] { return AddSpendingKeyToWallet(w.get(), Params().GetConsensus())(TestSaplingKey(1)); });
    check([&] { return AddViewingKeyToWallet(w.get(), true)(TestSaplingKey(2).ToXFVK()); });
    // the address alone was there first
    const auto fvk = TestSaplingKey(3).ToXFVK();
    BOOST_REQUIRE(w->AddSaplingPaymentAddress(fvk.ToIncomingViewingKey(), fvk.DefaultAddress()));
    BOOST_CHECK(AddViewingKeyToWallet(w.get(), true)(fvk) == KeyAdded);
    // the address was there with another viewing key (an earlier z_importivk took any pair): never a success
    const auto wrong = TestSaplingKey(9).ToXFVK().ToIncomingViewingKey();
    for (unsigned k : {4, 5}) BOOST_REQUIRE(w->AddSaplingPaymentAddress(wrong, TestSaplingKey(k).ToXFVK().DefaultAddress()));
    for (int i = 0; i < 2; i++) {
        BOOST_CHECK(AddSpendingKeyToWallet(w.get(), Params().GetConsensus())(TestSaplingKey(4)) == KeyNotAdded);
        BOOST_CHECK(AddViewingKeyToWallet(w.get(), true)(TestSaplingKey(5).ToXFVK()) == KeyNotAdded);
    }
}

BOOST_AUTO_TEST_CASE(seed_enters_the_wallet_with_its_record)
{
    const std::string file = "key_store_seed.dat";
    std::unique_ptr<CWallet> w = Load(file);
    FailingDb::Install(file);
    FailingDb::Arm(0, false, "mnemonicphrase");
    BOOST_CHECK_THROW(w->GenerateNewSeed(), std::runtime_error);
    BOOST_CHECK_EQUAL(FailingDb::nFailed, 1);
    FailingDb::Disarm();
    BOOST_CHECK(!w->HaveMnemonicSeed());
    w->GenerateNewSeed();
    BOOST_CHECK(w->HaveMnemonicSeed());
    std::unique_ptr<CWallet> f = Load(file);
    BOOST_CHECK(f->GetMnemonicSeed().value().Fingerprint() == w->GetMnemonicSeed().value().Fingerprint());
}

BOOST_AUTO_TEST_CASE(encryption_needs_its_master_key_record)
{
    const std::string file = "key_store_encrypt.dat";
    std::unique_ptr<CWallet> w = Create(file, false);
    std::vector<Held> issued;
    {
        LOCK2(cs_main, w->cs_wallet);
        for (const Way& way : WAYS) issued.push_back(way.make(*w, issued.size()));   // another key for each way
    }
    FailingDb::Arm(0, false, "mkey");
    BOOST_CHECK(!w->EncryptWallet("pass"));
    BOOST_CHECK_EQUAL(FailingDb::nFailed, 1);
    FailingDb::Disarm();
    BOOST_CHECK(!w->IsCrypted());
    BOOST_CHECK(w->mapMasterKeys.empty());
    {
        LOCK2(cs_main, w->cs_wallet);
        issued.push_back(WAYS[0].make(*w, 1));
        CheckFileHolds(*w, file, issued, "refused encryption");
    }
    BOOST_REQUIRE(w->EncryptWallet("pass"));
    w.reset();
    CloseEnv();
    w = Load(file);
    BOOST_CHECK(w->IsCrypted());
    BOOST_REQUIRE(w->Unlock("pass"));
    for (size_t i = 0; i < issued.size(); i++) BOOST_CHECK_MESSAGE(issued[i](*w), "number " << i << " is gone");
}

/** The calls below use the node's wallet. */
struct RPCKeyStoreSetup : public KeyStoreSetup
{
    const std::string file = "key_store_rpc.dat";
    RPCKeyStoreSetup()
    {
        RegisterWalletRPCCommands(tableRPC);
        pwalletMain = Create(file, false).release();
        BOOST_REQUIRE(pwalletMain->VerifyMnemonicSeed(pwalletMain->GetMnemonicSeed().value().GetMnemonic()));
    }
    ~RPCKeyStoreSetup() { delete pwalletMain; pwalletMain = nullptr; }
    //! The call fails while records of this type are refused, and succeeds after.
    std::string FailsThenWorks(const std::string& call, const std::string& type)
    {
        for (int i = 0; i < 2; i++) {
            FailingDb::Arm(0, false, type);
            BOOST_CHECK_THROW(CallRPC(call), std::runtime_error);
            BOOST_CHECK_MESSAGE(FailingDb::nFailed > 0, call << " wrote no " << type);
            FailingDb::Disarm();
        }
        std::string s;
        BOOST_CHECK_NO_THROW(s = CallRPC(call).get_str());
        return s;
    }
};

BOOST_FIXTURE_TEST_CASE(rpc_calls_report_the_failure, RPCKeyStoreSetup)
{
    KeyIO keyIO(Params());
    const std::string pub1 = HexStr(TestKey(1).GetPubKey()), pub2 = HexStr(TestKey(2).GetPubKey());
    const std::string multisig = "addmultisigaddress 1 [\"" + pub1 + "\",\"" + pub2 + "\"]";
    const std::string ms = FailsThenWorks(multisig, "cscript");
    BOOST_CHECK_EQUAL(CallRPC(multisig).get_str(), ms);   // again: the script is there

    const std::string wif = keyIO.EncodeSecret(TestKey(3));
    FailingDb::Arm(0, false, "key");
    for (int i = 0; i < 2; i++) BOOST_CHECK_THROW(CallRPC("importprivkey " + wif + " \"\" false"), std::runtime_error);
    FailingDb::Disarm();
    BOOST_CHECK_NO_THROW(CallRPC("importprivkey " + wif + " \"\" false"));

    // An imported key is in the wallet only with its sign-once mark, in the file as in memory.
    const CKeyID marked = TestKey(4).GetPubKey().GetID();
    const std::string dump = (GetDataDir() / "keys.txt").string();
    { fs::ofstream o(GetDataDir() / "keys.txt"); o << keyIO.EncodeSecret(TestKey(5)) << " 2026-01-01T00:00:00Z label=\n"; }
    for (const std::string& call : {"importprivkey " + keyIO.EncodeSecret(TestKey(4)) + " \"\" false", "importwallet " + dump}) {
        const CKeyID id = call[6] == 'p' ? marked : TestKey(5).GetPubKey().GetID();
        FailingDb::Arm(0, false, "vaultpendingkey");
        for (int i = 0; i < 2; i++) BOOST_CHECK_THROW(CallRPC(call), std::runtime_error);
        BOOST_CHECK_EQUAL(FailingDb::nFailed, 2);
        FailingDb::Disarm();
        BOOST_CHECK(!pwalletMain->HaveKey(id) && !pwalletMain->setVaultPendingKeys.count(id));
        BOOST_CHECK_NO_THROW(CallRPC(call));
        std::unique_ptr<CWallet> g = Load(file);
        BOOST_CHECK(g->HaveKey(id) && g->setVaultPendingKeys.count(id));
    }

    // The recipient of a vault intent.
    {
        LOCK(pwalletMain->cs_wallet);
        const CScript dest = GetScriptForDestination(marked);
        FailingDb::Arm(0, false, "vaultrecipient");
        for (int i = 0; i < 2; i++) BOOST_CHECK(!pwalletMain->SetVaultRecipient(uint256S("01"), dest));
        FailingDb::Disarm();
        BOOST_CHECK(pwalletMain->mapVaultRecipients.empty());
        BOOST_CHECK(pwalletMain->SetVaultRecipient(uint256S("01"), dest));
        BOOST_CHECK(Load(file)->mapVaultRecipients == pwalletMain->mapVaultRecipients);
    }

    // An incoming viewing key is taken with an address of its own only.
    {
        const std::string ivk = keyIO.EncodeIVK(TestSaplingKey(7).ToXFVK().ToIncomingViewingKey());
        auto address = [](unsigned k) { return TestSaplingKey(k).ToXFVK().DefaultAddress(); };
        auto zaddr = [&](unsigned k) { return keyIO.EncodePaymentAddress(address(k)); };
        auto call = [&](unsigned k) { return CallRPC("z_importivk " + ivk + " " + zaddr(k) + " no"); };
        BOOST_CHECK_EXCEPTION(call(8), std::runtime_error, [](const std::runtime_error& e) {
            return std::string(e.what()) == "Zaddr and viewing key are not consistent.";
        });
        BOOST_CHECK(!pwalletMain->HaveSaplingIncomingViewingKey(address(8)));
        BOOST_CHECK_NO_THROW(call(7));
        BOOST_CHECK(pwalletMain->HaveSaplingIncomingViewingKey(address(7)));
    }

    const std::string z = CallRPC("z_getnewaddress sapling").get_str();
    const std::string zdiv = FailsThenWorks("z_getnewdiversifiedaddress " + z, "sapzaddr");

    std::unique_ptr<CWallet> f = Load(file);
    LOCK(f->cs_wallet);
    BOOST_CHECK(f->HaveCScript(std::get<CScriptID>(keyIO.DecodeDestination(ms))));
    BOOST_CHECK(f->HaveKey(TestKey(3).GetPubKey().GetID()));
    for (const std::string& a : {z, zdiv})
        BOOST_CHECK(HasSaplingAddress(std::get<libzcash::SaplingPaymentAddress>(keyIO.DecodePaymentAddress(a).value()))(*f));
}

BOOST_AUTO_TEST_CASE(yugen_seed_enters_an_encrypted_wallet_with_its_record)
{
    const std::string file = "key_store_yugen_crypted.dat";
    std::unique_ptr<CWallet> w = Create(file, true);
    const CKeyingMaterial seed(64, 0x55);
    FailingDb::Arm(0, false, "cyugenseed");
    for (int i = 0; i < 2; i++) BOOST_CHECK(!w->SetYugenSeed(seed));
    BOOST_CHECK_EQUAL(FailingDb::nFailed, 2);
    FailingDb::Disarm();
    BOOST_CHECK(!w->HaveYugenSeed());
    BOOST_CHECK(w->SetYugenSeed(seed));
    std::unique_ptr<CWallet> f = Load(file);
    BOOST_REQUIRE(f->Unlock("pass"));
    BOOST_CHECK(f->GetYugenSeed() == std::make_optional(seed));
}

BOOST_FIXTURE_TEST_CASE(external_import_flag_is_in_the_file, RPCKeyStoreSetup)
{
    // The partial-backup warning: a repeated call writes the flag the first one could not.
    KeyIO keyIO(Params());
    const std::string wif = "importprivkey " + keyIO.EncodeSecret(TestKey(8)) + " \"\" false";
    const std::string pq = "z_importpqkey 2:" + std::string(96, '7') + " false";
    for (const std::string& call : {wif, pq}) {
        pwalletMain->LoadHasExternalImports(false);
        BOOST_REQUIRE(CWalletDB(file).WriteHasExternalImports(false));
        FailingDb::Arm(0, false, "hasexternalimports");
        for (int i = 0; i < 2; i++) {
            BOOST_CHECK_THROW(CallRPC(call), std::runtime_error);
            BOOST_CHECK(!pwalletMain->HasExternalImports());
        }
        BOOST_CHECK_EQUAL(FailingDb::nFailed, 2);
        FailingDb::Arm(1, false, "hasexternalimports");
        BOOST_CHECK_NO_THROW(CallRPC(call));
        BOOST_CHECK_EQUAL(FailingDb::nWrites, 1);
        FailingDb::Disarm();
        BOOST_CHECK(pwalletMain->HasExternalImports());
    }
}

BOOST_FIXTURE_TEST_CASE(yugen_seed_is_used_only_from_disk, RPCKeyStoreSetup)
{
    // the account of this wallet's recovery phrase: an import may not take its place with another seed
    auto own = yugenwallet::DerivedSeed();
    BOOST_REQUIRE(own.has_value());
    const std::string hex = HexStr(own.value());
    const SecureString seed(hex.begin(), hex.end());
    std::string err;
    auto inFile = [&] {
        std::unique_ptr<CWallet> f = Load(file);
        return f->HaveYugenSeed() && f->GetYugenSeed() == pwalletMain->GetYugenSeed();
    };
    // no engine configured: the seed goes into the wallet only
    FailingDb::Arm(0, false, "yugenseed");
    for (int i = 0; i < 2; i++) BOOST_CHECK(yugenwallet::RestoreSeed(seed, false, err) != yugenwallet::Restored::OK);
    BOOST_CHECK_EQUAL(FailingDb::nFailed, 2);
    FailingDb::Disarm();
    BOOST_CHECK(!pwalletMain->HaveYugenSeed());
    // written, but not confirmed by reading it back
    FailingDb::fFailReads = true;
    for (int i = 0; i < 2; i++) {
        BOOST_CHECK(yugenwallet::RestoreSeed(seed, false, err) != yugenwallet::Restored::OK);
        BOOST_CHECK(err.find("could not be confirmed on disk") != std::string::npos);
    }

    // with an engine: neither a restore nor a new address uses it, also when the account state is there
    const fs::path engine = GetDataDir() / "engine.sh";
    {
        fs::ofstream o(engine);
        o << "#!/bin/sh\necho '\"yqrftest\"'\n";
    }
    fs::permissions(engine, fs::owner_all);
    mapArgs["-yugenprover"] = engine.string();
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_YUGEN, 1);
    BOOST_REQUIRE(yugenwallet::Configured());
    BOOST_CHECK(yugenwallet::RestoreSeed(seed, false, err) != yugenwallet::Restored::OK);
    BOOST_CHECK(err.find("could not be confirmed on disk") != std::string::npos);
    fs::create_directories(GetDataDir() / "yugenwallet");
    {
        // an account state of this seed, as the node writes it
        const uint256 fp = CCryptoKeyStore::YugenSeedFingerprint(CKeyingMaterial(own->begin(), own->end()));
        fs::ofstream o(GetDataDir() / "yugenwallet" / "wallet.json");
        o << "{\"seed_fp\":\"" << HexStr(fp.begin(), fp.end()) << "\",\"network\":2,\"scanned\":null,\"leaves\":[],\"sizes\":{},"
             "\"requests\":[],\"next_change\":16777216,\"otag_counters\":{},\"notes\":[],\"deposit_utxos\":[]}\n";
    }
    auto address = [&]() -> std::string {
        try { return yugenwallet::NewAddress(false); }
        catch (const UniValue& e) { return find_value(e, "message").get_str(); }
    };
    BOOST_CHECK(address().find("could not be confirmed on disk") != std::string::npos);
    FailingDb::Disarm();
    BOOST_CHECK_EQUAL(address(), "yqrftest");
    BOOST_CHECK(!pwalletMain->fYugenSeedUnconfirmed);
    BOOST_CHECK(yugenwallet::RestoreSeed(seed, false, err) == yugenwallet::Restored::OK);
    BOOST_CHECK(inFile());
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_YUGEN, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    mapArgs.erase("-yugenprover");
}

BOOST_AUTO_TEST_SUITE_END()
