// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The wait of a send for the wallet notifier (WaitForWalletNotified). A validation interface that blocks
// inside the notification of a block holds ThreadNotifyWallets back, so nothing here depends on its timing.

#include "chainparams.h"
#include "consensus/validation.h"
#include "core_io.h"
#include "key_io.h"
#include "main.h"
#include "rpc/server.h"
#include "test/test_bitcoin.h"
#include "transaction_builder.h"
#include "txmempool.h"
#include "util/system.h"
#include "validationinterface.h"
#include "wallet/asyncrpcoperation_mergetoaddress.h"
#include "wallet/asyncrpcoperation_sendmany.h"
#include "wallet/asyncrpcoperation_shieldcoinbase.h"
#include "wallet/db.h"
#include "wallet/wallet.h"
#include "wallet/walletdb.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <future>
#include <mutex>

#include <rust/init.h>

#include <boost/signals2/connection.hpp>
#include <boost/test/unit_test.hpp>
#include <boost/thread.hpp>

extern std::atomic<bool> fTestShutdownRequested;   // test_bitcoin.cpp
extern std::function<void()> testOnShutdownPoll;    // test_bitcoin.cpp; the wait reads the shutdown flag at each poll

namespace {

typedef std::chrono::steady_clock Clock;
const std::string UNLOCK_NEEDED = "Please enter the wallet passphrase";

/** Blocks the notifier at the first transaction of a connected block until Release(). */
class HoldNotifier : public CValidationInterface
{
    std::mutex mutex;
    std::condition_variable cond;
    bool held = false;
    bool released = false;
    bool disconnected = false;
    bool holdDisconnects = false;

protected:
    void SyncTransaction(const CTransaction& tx, const CBlock* pblock, const int nHeight) override
    {
        std::unique_lock<std::mutex> lock(mutex);
        if (pblock == nullptr) {   // a disconnected block's transaction: the mempool is empty in these tests
            disconnected = true;
            cond.notify_all();
            if (holdDisconnects) cond.wait(lock, [this] { return released; });
            return;
        }
        held = true;
        cond.notify_all();
        cond.wait(lock, [this] { return released; });
    }

public:
    bool WaitHeld()
    {
        std::unique_lock<std::mutex> lock(mutex);
        return cond.wait_for(lock, std::chrono::seconds(60), [this] { return held; });
    }
    bool WaitDisconnected()
    {
        std::unique_lock<std::mutex> lock(mutex);
        return cond.wait_for(lock, std::chrono::seconds(60), [this] { return disconnected; });
    }
    /** Hold the next block too, or already the next block that is disconnected. */
    void Rearm(bool disconnects = false)
    {
        std::lock_guard<std::mutex> lock(mutex);
        held = released = disconnected = false;
        holdDisconnects = disconnects;
    }
    void Release()
    {
        std::lock_guard<std::mutex> lock(mutex);
        released = true;
        cond.notify_all();
    }
};

/** A wallet that locks just before it reads a key, once, as the timer of walletpassphrase can (it takes no cs_wallet). */
class LocksAtRead : public CWallet
{
public:
    enum Read { NONE, TRANSPARENT, SAPLING, SPROUT, NEW_KEY, PQ };
    mutable std::atomic<Read> lockAt{NONE};
    mutable std::atomic<int> nSkip{0};   // reads of that kind that come first
    using CWallet::CWallet;
    void Step(Read read) const
    {
        if (lockAt != read || nSkip-- > 0) return;
        nSkip = 0;
        Read expected = read;
        if (lockAt.compare_exchange_strong(expected, NONE)) const_cast<LocksAtRead*>(this)->Lock();
    }
    bool GetKey(const CKeyID& id, CKey& keyOut) const override
    {
        Step(TRANSPARENT);
        return CWallet::GetKey(id, keyOut);
    }
    bool GetPQKey(const CPQKeyID& id, CPQKey& keyOut) const override
    {
        Step(PQ);
        return CWallet::GetPQKey(id, keyOut);
    }
    bool GetSaplingSpendingKey(const libzcash::SaplingExtendedFullViewingKey& extfvk,
                               libzcash::SaplingExtendedSpendingKey& skOut) const override
    {
        Step(SAPLING);
        return CWallet::GetSaplingSpendingKey(extfvk, skOut);
    }
    bool GetSproutSpendingKey(const libzcash::SproutPaymentAddress& address, libzcash::SproutSpendingKey& skOut) const override
    {
        Step(SPROUT);
        return CWallet::GetSproutSpendingKey(address, skOut);
    }
    std::optional<MnemonicSeed> GetMnemonicSeed() const override
    {
        Step(NEW_KEY);
        return CWallet::GetMnemonicSeed();
    }
};

/** Regtest, 101 blocks, an encrypted wallet without coins, and the notifier held at block 101. */
struct HeldNotifierSetup : public TestChain100Setup
{
    const SecureString pass = "hello";
    CKeyID key;
    std::string taddr;   // of key
    HoldNotifier hold;
    LocksAtRead* wallet;   // pwalletMain
    boost::thread notifier;
    fs::path cwd = fs::current_path();

    HeldNotifierSetup()
    {
        bitdb.MakeMock();
        bool fFirstRun;
        pwalletMain = wallet = new LocksAtRead(Params(), "notify_wait_test.dat");
        pwalletMain->LoadWallet(fFirstRun);
        if (!pwalletMain->HaveMnemonicSeed()) {
            pwalletMain->GenerateNewSeed();
            pwalletMain->VerifyMnemonicSeed(pwalletMain->GetMnemonicSeed().value().GetMnemonic());
        }
        RegisterWalletRPCCommands(tableRPC);
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            key = pwalletMain->GenerateNewKey(true).GetID();   // Unlock() checks the passphrase on a key
        }
        fs::current_path(GetArg("-datadir", ""));
        BOOST_REQUIRE(pwalletMain->EncryptWallet(pass));
        BOOST_REQUIRE(pwalletMain->IsLocked());
        taddr = KeyIO(Params()).EncodeDestination(key);

        RegisterValidationInterface(&hold);
        notifier = boost::thread(&ThreadNotifyWallets, chainActive.Tip());
        while (!WaitForWalletNotified()) MilliSleep(10);   // false until the thread runs
        CreateAndProcessBlock({}, CScript() << OP_TRUE);
        BOOST_REQUIRE(hold.WaitHeld());
    }

    ~HeldNotifierSetup()
    {
        hold.Release();
        notifier.interrupt();
        notifier.join();
        UnregisterValidationInterface(&hold);
        delete pwalletMain;
        pwalletMain = nullptr;
        bitdb.Flush(true);
        bitdb.Reset();
        fs::current_path(cwd);
    }

    /** A coin of key or of script, confirmed 52 times in the wallet's view. */
    COutPoint AddCoin(CAmount value, const CScript& script = CScript())
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        CMutableTransaction mtx;
        mtx.vin.push_back(CTxIn(COutPoint(GetRandHash(), 0)));
        mtx.vout.push_back(CTxOut(value, script.empty() ? GetScriptForDestination(key) : script));
        return COutPoint(AddConfirmed(CWalletTx(pwalletMain, CTransaction(mtx))), 0);
    }

    uint256 AddConfirmed(CWalletTx wtx, int nHeight = 50)
    {
        wtx.hashBlock = chainActive[nHeight]->GetBlockHash();
        wtx.nIndex = 0;
        CWalletDB walletdb(pwalletMain->strWalletFile);
        BOOST_REQUIRE(pwalletMain->AddToWallet(wtx, &walletdb));
        return wtx.GetHash();
    }

    bool Unlock()
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        return pwalletMain->Unlock(pass);
    }
};

UniValue Arr(std::initializer_list<UniValue> items)
{
    UniValue a(UniValue::VARR);
    for (const UniValue& v : items) a.push_back(v);
    return a;
}

UniValue Num(const std::string& s) { return UniValue(UniValue::VNUM, s); }

CBlockIndex* InvalidateTip()
{
    LOCK(cs_main);
    CBlockIndex* pindex = chainActive.Tip();
    pindex->nCachedBranchId = CurrentEpochBranchId(pindex->nHeight, Params().GetConsensus());   // the block index is not loaded here
    CValidationState state;
    BOOST_REQUIRE(InvalidateBlock(state, Params(), pindex));
    return pindex;
}

/** The error message of the call, or "" if it succeeds. */
std::string Error(const std::string& method, const UniValue& params)
{
    try {
        tableRPC[method]->actor(params, false);
        return "";
    } catch (const UniValue& e) {
        return find_value(e, "message").get_str();
    } catch (const std::exception& e) {
        return std::string("exception: ") + e.what();
    }
}

/** Counts the polls of WaitForWalletNotified while it lives, and calls onPoll at each. */
struct Polls
{
    std::atomic<int> n{0};
    explicit Polls(std::function<void()> onPoll = nullptr)
    {
        testOnShutdownPoll = [this, onPoll] { n++; if (onPoll) onPoll(); };
    }
    ~Polls() { testOnShutdownPoll = nullptr; }
};

/** Locks the wallet from another thread, holding both locks. False if a caller keeps one of them for 20 s. */
bool LockWalletUnderBothLocks()
{
    return std::async(std::launch::async, [] {
        for (int i = 0; i < 400; i++) {
            {
                TRY_LOCK(cs_main, lockMain);
                if (lockMain) {
                    TRY_LOCK(pwalletMain->cs_wallet, lockWallet);
                    if (lockWallet) return pwalletMain->Lock();
                }
            }
            MilliSleep(50);
        }
        return false;
    }).get();
}

/** The wallet locks while a transaction is committed. */
struct LocksInCommit
{
    boost::signals2::scoped_connection connection{pwalletMain->NotifyTransactionChanged.connect(
        [](CWallet* w, const uint256&, ChangeType) { w->Lock(); })};
};

/** The code of the error the step ends with, or 0. */
int ErrorCode(const std::function<void()>& step)
{
    try {
        step();
        return 0;
    } catch (const UniValue& e) {
        return find_value(e, "code").get_int();
    }
}

bool Contains(const std::string& s, const std::string& part) { return s.find(part) != std::string::npos; }

/** The notifier is held and the wallet locked: the operation waits, then asks for the passphrase. */
void CheckOperationWaits(std::shared_ptr<AsyncRPCOperation> operation)
{
    const auto start = Clock::now();
    operation->main();
    BOOST_CHECK(Clock::now() - start >= std::chrono::milliseconds(WALLET_NOTIFIED_TIMEOUT_MILLIS));
    BOOST_CHECK(operation->isFailed());
    BOOST_CHECK_MESSAGE(Contains(operation->getErrorMessage(), UNLOCK_NEEDED), operation->getErrorMessage());
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(notify_wait_tests, HeldNotifierSetup)

BOOST_AUTO_TEST_CASE(wait_is_bounded)
{
    const auto start = Clock::now();
    BOOST_CHECK(!WaitForWalletNotified(300));
    BOOST_CHECK(Clock::now() - start >= std::chrono::milliseconds(300));

    hold.Release();
    BOOST_CHECK(WaitForWalletNotified(60000));

    // The notifier ends (shutdown): nothing to wait for.
    notifier.interrupt();
    notifier.join();
    BOOST_CHECK(!WaitForWalletNotified(60000));
}

BOOST_AUTO_TEST_CASE(shutdown_ends_the_wait)
{
    std::future<bool> wait = std::async(std::launch::async, WaitForWalletNotified, 60000);
    BOOST_CHECK(wait.wait_for(std::chrono::milliseconds(300)) == std::future_status::timeout);
    fTestShutdownRequested = true;
    BOOST_CHECK(wait.wait_for(std::chrono::seconds(20)) == std::future_status::ready);
    fTestShutdownRequested = false;
    hold.Release();
    BOOST_CHECK(!wait.get());
}

BOOST_AUTO_TEST_CASE(reorganisation_ends_the_wait)
{
    std::future<bool> wait = std::async(std::launch::async, WaitForWalletNotified, 60000);
    BOOST_CHECK(wait.wait_for(std::chrono::milliseconds(300)) == std::future_status::timeout);
    InvalidateTip();
    BOOST_CHECK(wait.wait_for(std::chrono::seconds(20)) == std::future_status::ready);
    BOOST_CHECK(WaitForWalletNotified(300));   // the tip is block 100 again
    hold.Release();
    BOOST_CHECK(!wait.get());
}

BOOST_AUTO_TEST_CASE(a_disconnected_block_is_no_longer_known)
{
    hold.Release();
    BOOST_REQUIRE(WaitForWalletNotified(60000));
    CBlockIndex* pindex = InvalidateTip();
    BOOST_REQUIRE(hold.WaitDisconnected());
    hold.Rearm();
    CValidationState state;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(ReconsiderBlock(state, pindex));
    }
    BOOST_REQUIRE(ActivateBestChain(state, Params()));
    BOOST_REQUIRE(hold.WaitHeld());
    BOOST_CHECK(!WaitForWalletNotified(300));
    hold.Release();
    BOOST_CHECK(WaitForWalletNotified(60000));
}

BOOST_AUTO_TEST_CASE(no_wait_in_initial_block_download)
{
    fReindex = true;
    const bool ibd = TestSetIBD(true);
    Polls polls;
    BOOST_CHECK(!WaitForWalletNotified());
    BOOST_CHECK_EQUAL(polls.n, 0);
    fReindex = false;
    TestSetIBD(ibd);
}

BOOST_AUTO_TEST_CASE(a_block_of_the_same_height_is_not_the_tip)
{
    hold.Release();
    BOOST_REQUIRE(WaitForWalletNotified(60000));
    // The notifier stays at the old block 101 while the chain has another one.
    hold.Rearm(true);
    CBlockIndex* pindexOld = InvalidateTip();
    BOOST_REQUIRE(hold.WaitDisconnected());
    CreateAndProcessBlock({}, CScript() << OP_TRUE << OP_DROP << OP_TRUE);
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(chainActive.Height(), pindexOld->nHeight);
        BOOST_REQUIRE(chainActive.Tip() != pindexOld);
    }
    BOOST_CHECK(!WaitForWalletNotified(300));
    hold.Release();
    BOOST_CHECK(WaitForWalletNotified(60000));
}

BOOST_AUTO_TEST_CASE(coin_of_an_unconfirmed_transaction_is_not_spent)
{
    // The coin's transaction is in the mempool, so never in the coin set. Its spender is in the wallet, but in neither
    // the mempool nor a block: the coin can be spent again.
    CMutableTransaction parent, child;
    parent.vin.push_back(CTxIn(COutPoint(uint256S("0x55"), 0)));
    parent.vout.push_back(CTxOut(COIN, GetScriptForDestination(key)));
    const CTransaction tx(parent);
    child.vin.push_back(CTxIn(COutPoint(tx.GetHash(), 0)));
    child.vout.push_back(CTxOut(COIN, GetScriptForDestination(key)));
    LOCK2(cs_main, pwalletMain->cs_wallet);
    LOCK(mempool.cs);
    CWalletDB walletdb(pwalletMain->strWalletFile);
    BOOST_REQUIRE(pwalletMain->AddToWallet(CWalletTx(pwalletMain, CTransaction(child)), &walletdb));
    TestMemPoolEntryHelper entry;
    mempool.addUnchecked(tx.GetHash(), entry.FromTx(parent));
    BOOST_CHECK(!pwalletMain->IsSpent(tx.GetHash(), 0, std::nullopt));
    std::list<CTransaction> removed;
    mempool.remove(tx, removed);   // not clear(): the notifier reads the recently added ones
    BOOST_CHECK(pwalletMain->IsSpent(tx.GetHash(), 0, std::nullopt));
}

BOOST_AUTO_TEST_CASE(sprout_note_spent_before_the_notification)
{
    // The spender is in the wallet, but in neither the mempool nor a block the wallet knows.
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    JSDescription js;
    js.nullifiers[0] = uint256S("0x51");
    js.nullifiers[1] = uint256S("0x52");
    mtx.vJoinSplit.push_back(js);
    const CTransaction tx(mtx);
    LOCK2(cs_main, pwalletMain->cs_wallet);
    CWalletDB walletdb(pwalletMain->strWalletFile);
    BOOST_REQUIRE(pwalletMain->AddToWallet(CWalletTx(pwalletMain, tx), &walletdb));
    BOOST_CHECK(!pwalletMain->IsSproutSpent(js.nullifiers[0], std::nullopt));
    pcoinsTip->SetNullifiers(tx, true);
    BOOST_CHECK(pwalletMain->IsSproutSpent(js.nullifiers[0], std::nullopt));
    BOOST_CHECK(!pwalletMain->IsSproutSpent(uint256S("0x53"), std::nullopt));
    pcoinsTip->SetNullifiers(tx, false);
}

BOOST_AUTO_TEST_CASE(locked_wallet_does_not_wait)
{
    UniValue amounts(UniValue::VOBJ);
    amounts.pushKV(taddr, Num("1"));
    Polls polls;
    BOOST_CHECK(Contains(Error("sendtoaddress", Arr({taddr, Num("1")})), UNLOCK_NEEDED));
    BOOST_CHECK(Contains(Error("sendfrom", Arr({"", taddr, Num("1")})), UNLOCK_NEEDED));
    BOOST_CHECK(Contains(Error("sendmany", Arr({"", amounts})), UNLOCK_NEEDED));
    BOOST_CHECK_EQUAL(polls.n, 0);
}

BOOST_AUTO_TEST_CASE(every_send_waits_without_locks_and_checks_the_lock_again)
{
    UniValue amounts(UniValue::VOBJ);
    amounts.pushKV(taddr, Num("1"));
    UniValue recipient(UniValue::VOBJ);
    recipient.pushKV("address", taddr);
    recipient.pushKV("amount", Num("1"));
    std::vector<std::pair<std::string, UniValue>> calls = {
        {"sendtoaddress", Arr({taddr, Num("1")})},
        {"sendfrom", Arr({"", taddr, Num("1")})},
        {"sendmany", Arr({"", amounts})},
        {"z_sendmany", Arr({"ANY_TADDR", Arr({recipient})})},
        {"z_shieldcoinbase", Arr({"*", taddr})},
        {"z_mergetoaddress", Arr({Arr({"ANY_TADDR"}), taddr})},
    };
    CMutableTransaction mtx;
    mtx.vout.push_back(CTxOut(COIN, GetScriptForDestination(key)));

    calls.push_back({"fundrawtransaction", Arr({EncodeHexTx(CTransaction(mtx))})});

    for (const auto& c : calls) {
        // At the first poll both locks are free, the wallet locks, and the wait ends.
        BOOST_REQUIRE(Unlock());
        bool locked = false;
        Polls polls([&] {
            if (polls.n > 1) return;
            locked = LockWalletUnderBothLocks();
            fTestShutdownRequested = true;
        });
        const std::string error = Error(c.first, c.second);
        fTestShutdownRequested = false;
        BOOST_CHECK_MESSAGE(polls.n > 0, c.first << " does not wait");
        BOOST_CHECK_MESSAGE(locked, c.first << " holds a lock while it waits");
        BOOST_CHECK_MESSAGE(Contains(error, c.first == "fundrawtransaction" ? "nsufficient funds" : UNLOCK_NEEDED), c.first << ": " << error);
    }
}

BOOST_AUTO_TEST_CASE(benchmark_does_not_wait)
{
    // zcbenchmark holds cs_main: a wait there would hold the notifier back.
    BOOST_REQUIRE(Unlock());
    Polls polls;
    const std::string error = Error("zcbenchmark", Arr({"sendtoaddress", 1, Num("1")}));
    BOOST_CHECK_MESSAGE(Contains(error, "nsufficient funds"), error);
    BOOST_CHECK_EQUAL(polls.n, 0);
}

BOOST_AUTO_TEST_CASE(operations_check_the_lock_after_their_wait)
{
    {
        LOCK(cs_main);
        const int next = chainActive.Height() + 1;
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, next);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, next);
    }
    // Not through z_sendmany: that would leave an id in the process-wide operation queue.
    TransactionStrategy strategy(PrivacyPolicy::AllowFullyTransparent);
    const ZTXOSelector selector = [&] {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        return pwalletMain->ZTXOSelectorForAddress(
            key, true, TransparentCoinbasePolicy::Disallow, strategy.PermittedAccountSpendingPolicy()).value();
    }();
    std::vector<Payment> recipients = {Payment(key, COIN, std::nullopt)};
    CheckOperationWaits(std::shared_ptr<AsyncRPCOperation>(new AsyncRPCOperation_sendmany(
        WalletTxBuilder(Params(), minRelayTxFee), selector, recipients, 1, 1, strategy, std::nullopt)));
    // Without its own check the merge would go on to a signing error.
    CMutableTransaction funding;
    funding.vout.push_back(CTxOut(COIN, GetScriptForDestination(key)));
    const CWalletTx coin(pwalletMain, CTransaction(funding));
    SpendableInputs inputs;
    inputs.utxos.push_back(COutput(&coin, 0, CTxDestination(key), 1, true));
    TransactionEffects effects(1, inputs, Payments({ResolvedPayment(std::nullopt, key, COIN, std::nullopt, false)}),
                               std::nullopt, 0, uint256(), uint256(), 101);
    CheckOperationWaits(std::make_shared<AsyncRPCOperation_mergetoaddress>(
        *pwalletMain, TransactionStrategy(PrivacyPolicy::NoPrivacy), effects));

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
}

/** The wallet locks after an operation selected its notes: the steps that read a spending key fail with an error. */
BOOST_AUTO_TEST_CASE(a_lock_before_the_keys_are_read_is_an_error)
{
    hold.Release();
    BOOST_REQUIRE(Unlock());
    libzcash::SaplingPaymentAddress sapling;
    libzcash::SproutPaymentAddress sprout;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, chainActive.Height() + 1);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, chainActive.Height() + 1);
        sapling = pwalletMain->GenerateNewLegacySaplingZKey();
        sprout = pwalletMain->GenerateNewSproutZKey();
    }
    const TransactionStrategy strategy(PrivacyPolicy::NoPrivacy);
    SpendableInputs saplingNote, sproutNote;
    saplingNote.saplingNoteEntries.push_back(SaplingNoteEntry{SaplingOutPoint(uint256S("0x61"), 0), sapling,
        libzcash::SaplingNote(sapling, 2 * COIN, libzcash::Zip212Enabled::BeforeZip212), std::nullopt, 1});
    sproutNote.sproutNoteEntries.push_back(SproutNoteEntry{JSOutPoint(uint256S("0x62"), 0, 0), sprout,
        libzcash::SproutNote(sprout.a_pk, 2 * COIN, uint256(), uint256()), std::nullopt, 1});
    BOOST_REQUIRE(pwalletMain->Lock());

    const auto check = [](const std::function<void()>& step) {
        try {
            step();
            BOOST_ERROR("no error");
        } catch (const UniValue& e) {
            BOOST_CHECK_EQUAL(find_value(e, "code").get_int(), RPC_WALLET_UNLOCK_NEEDED);
            BOOST_CHECK(Contains(find_value(e, "message").get_str(), "The wallet was locked"));
        }
    };
    // The outgoing viewing key of a send from a Sapling address
    check([&] {
        const ZTXOSelector selector = [&] {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            return pwalletMain->ZTXOSelectorForAddress(
                sapling, true, TransparentCoinbasePolicy::Disallow, strategy.PermittedAccountSpendingPolicy()).value();
        }();
        (void)WalletTxBuilder(Params(), minRelayTxFee).PrepareTransaction(
            *pwalletMain, selector, saplingNote, std::vector<Payment>{Payment(key, COIN, std::nullopt)},
            chainActive, strategy, std::nullopt, 1);
    });
    // The outgoing viewing key of a send from a transparent address
    const COutPoint coin = AddCoin(COIN);
    check([&] {
        SpendableInputs coins;
        const ZTXOSelector selector = [&] {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            coins.utxos.push_back(COutput(&pwalletMain->mapWallet.at(coin.hash), 0, CTxDestination(key), 52, true));
            return pwalletMain->ZTXOSelectorForAddress(
                key, true, TransparentCoinbasePolicy::Disallow, strategy.PermittedAccountSpendingPolicy()).value();
        }();
        (void)WalletTxBuilder(Params(), minRelayTxFee).PrepareTransaction(
            *pwalletMain, selector, coins, std::vector<Payment>{Payment(key, COIN, std::nullopt)},
            chainActive, strategy, 0, 1);
    });
    // The seed, which the outgoing viewing key of a Yellowback transaction comes from
    try {
        (void)pwalletMain->GetHDSeedForRPC();
        BOOST_ERROR("no error");
    } catch (const UniValue& e) {
        BOOST_CHECK_EQUAL(find_value(e, "code").get_int(), RPC_WALLET_UNLOCK_NEEDED);
    }
    // The spending keys of the notes
    for (const SpendableInputs& notes : {saplingNote, sproutNote}) {
        const TransactionEffects effects(1, notes, Payments({ResolvedPayment(std::nullopt, key, COIN, std::nullopt, false)}),
                                         std::nullopt, 0, uint256(), uint256(), chainActive.Height());
        check([&] { effects.ApproveAndBuild(Params(), *pwalletMain, chainActive, strategy); });
    }
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
}

BOOST_AUTO_TEST_CASE(a_send_that_cannot_sign_asks_for_the_passphrase)
{
    hold.Release();
    BOOST_REQUIRE(WaitForWalletNotified(60000));
    COutPoint coin = AddCoin(2 * COIN);
    UniValue amounts(UniValue::VOBJ);
    amounts.pushKV(taddr, Num("1"));
    const auto transactions = [] {
        LOCK(pwalletMain->cs_wallet);
        return pwalletMain->mapWallet.size();
    };
    const size_t before = transactions();
    // An unlocked wallet keeps the error of the step: its only coin is reserved.
    BOOST_REQUIRE(Unlock());
    {
        LOCK(pwalletMain->cs_wallet);
        pwalletMain->LockCoin(coin);
    }
    BOOST_CHECK_EQUAL(ErrorCode([&] { tableRPC["sendtoaddress"]->actor(Arr({taddr, Num("1")}), false); }), RPC_WALLET_ERROR);
    BOOST_CHECK_EQUAL(ErrorCode([&] { tableRPC["sendmany"]->actor(Arr({"", amounts}), false); }), RPC_WALLET_INSUFFICIENT_FUNDS);
    {
        LOCK(pwalletMain->cs_wallet);
        pwalletMain->UnlockCoin(coin);
    }
    // At the signature, then at the top-up of the key pool for the change key
    for (const LocksAtRead::Read read : {LocksAtRead::TRANSPARENT, LocksAtRead::NEW_KEY}) {
        if (read == LocksAtRead::NEW_KEY) mapArgs["-keypool"] = strprintf("%d", GetArg("-keypool", DEFAULT_KEYPOOL_SIZE) + 5);
        for (const bool many : {false, true}) {
            BOOST_REQUIRE(Unlock());
            wallet->lockAt = read;
            BOOST_CHECK_EQUAL(ErrorCode([&] {
                many ? tableRPC["sendmany"]->actor(Arr({"", amounts}), false)
                     : tableRPC["sendtoaddress"]->actor(Arr({taddr, Num("1")}), false);
            }), RPC_WALLET_UNLOCK_NEEDED);
            BOOST_CHECK(wallet->lockAt == LocksAtRead::NONE);
            BOOST_CHECK(pwalletMain->IsLocked());
        }
    }
    mapArgs.erase("-keypool");
    // The change address of z_sendmany from a transparent address
    BOOST_REQUIRE(Unlock());
    wallet->lockAt = LocksAtRead::NEW_KEY;
    BOOST_CHECK_EQUAL(ErrorCode([&] {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        (void)pwalletMain->GenerateChangeAddressForAccount(ZCASH_LEGACY_ACCOUNT, {OutputPool::Transparent});
    }), RPC_WALLET_UNLOCK_NEEDED);
    BOOST_CHECK_EQUAL(transactions(), before);
}

/** A merge that fails after its inputs were locked: the wallet locks at the signature, or a note has no witness. */
BOOST_AUTO_TEST_CASE(a_failed_merge_leaves_nothing_locked)
{
    hold.Release();
    BOOST_REQUIRE(WaitForWalletNotified(60000));
    {
        LOCK(cs_main);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, chainActive.Height() + 1);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, chainActive.Height() + 1);
    }
    BOOST_REQUIRE(Unlock());
    const COutPoint coin = AddCoin(COIN);
    const SaplingOutPoint noteId(uint256S("0x61"), 0);
    libzcash::SaplingPaymentAddress sapling;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        sapling = pwalletMain->GenerateNewLegacySaplingZKey();
    }
    for (const bool withNote : {false, true}) {
        BOOST_REQUIRE(Unlock());
        SpendableInputs inputs;
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            inputs.utxos.push_back(COutput(&pwalletMain->mapWallet.at(coin.hash), 0, CTxDestination(key), 52, true));
        }
        if (withNote) {
            inputs.saplingNoteEntries.push_back(SaplingNoteEntry{noteId, sapling,
                libzcash::SaplingNote(sapling, COIN, libzcash::Zip212Enabled::BeforeZip212), std::nullopt, 52});
        }
        const TransactionEffects effects(1, inputs,
            Payments({ResolvedPayment(std::nullopt, key, withNote ? 2 * COIN : COIN, std::nullopt, false)}),
            std::nullopt, 0, uint256(), uint256(), chainActive.Height());
        effects.LockSpendable(*pwalletMain);   // as z_mergetoaddress does
        const auto operation = std::make_shared<AsyncRPCOperation_mergetoaddress>(
            *pwalletMain, TransactionStrategy(PrivacyPolicy::NoPrivacy), effects);
        const auto locked = [&] {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            return std::make_pair(pwalletMain->IsLockedCoin(coin.hash, 0), pwalletMain->IsLockedNote(noteId));
        };
        BOOST_CHECK(locked() == std::make_pair(true, withNote));
        if (!withNote) wallet->lockAt = LocksAtRead::TRANSPARENT;
        operation->main();
        BOOST_CHECK(operation->isFailed());
        BOOST_CHECK(wallet->lockAt == LocksAtRead::NONE);
        BOOST_CHECK_MESSAGE(Contains(operation->getErrorMessage(), withNote ? "itness" : "The wallet was locked"), operation->getErrorMessage());
        BOOST_CHECK_EQUAL(operation->getErrorCode(), withNote ? RPC_WALLET_ERROR : RPC_WALLET_UNLOCK_NEEDED);
        BOOST_CHECK(locked() == std::make_pair(false, false));
    }
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
}

/**
 * The operations of z_sendmany, z_mergetoaddress and z_shieldcoinbase end with the unlock error wherever the wallet locks
 * before the commit, and with their own error once the commit began.
 */
BOOST_AUTO_TEST_CASE(an_operation_reports_the_lock_until_it_commits)
{
    hold.Release();
    BOOST_REQUIRE(WaitForWalletNotified(60000));
    {
        LOCK(cs_main);
        for (const auto upgrade : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_PQREADY})
            UpdateNetworkUpgradeParameters(upgrade, chainActive.Height() + 1);
    }
    pwalletMain->SetBroadcastTransactions(true);
    BOOST_REQUIRE(Unlock());
    init::zksnark_params((ZC_GetParamsDir() / "sprout-groth16.params").string(), true);   // the fixture loads no proving keys
    const auto anchorConfirmations = nAnchorConfirmations;
    nAnchorConfirmations = 1;
    const TransactionStrategy strategy(PrivacyPolicy::NoPrivacy);
    typedef std::function<std::shared_ptr<AsyncRPCOperation>()> Make;
    const Make sendmany = [&] {
        AddCoin(2 * COIN);
        LOCK2(cs_main, pwalletMain->cs_wallet);
        return std::make_shared<AsyncRPCOperation_sendmany>(WalletTxBuilder(Params(), minRelayTxFee),
            pwalletMain->ZTXOSelectorForAddress(key, true, TransparentCoinbasePolicy::Disallow, strategy.PermittedAccountSpendingPolicy()).value(),
            std::vector<Payment>{Payment(key, COIN, std::nullopt)}, 1, 1, strategy, std::nullopt);
    };
    const auto mergeOf = [&](const std::vector<COutPoint>& coins, const CTxDestination& source) {
        SpendableInputs inputs;
        LOCK2(cs_main, pwalletMain->cs_wallet);
        for (const COutPoint& c : coins)
            inputs.utxos.push_back(COutput(&pwalletMain->mapWallet.at(c.hash), c.n, source, 52, true));
        const TransactionEffects effects(1, inputs,
            Payments({ResolvedPayment(std::nullopt, key, (CAmount)coins.size() * COIN - 1000, std::nullopt, false)}),
            std::nullopt, 1000, uint256(), uint256(), chainActive.Height());
        effects.LockSpendable(*pwalletMain);   // as z_mergetoaddress does
        return std::make_shared<AsyncRPCOperation_mergetoaddress>(*pwalletMain, strategy, effects);
    };
    const Make merge = [&] { return mergeOf({AddCoin(COIN)}, key); };
    const Make shield = [&] {
        CMutableTransaction mtx;
        mtx.vin.resize(1);
        mtx.vin[0].scriptSig = CScript() << 1 << ToByteVector(GetRandHash());
        mtx.vout.push_back(CTxOut(COIN, GetScriptForDestination(key)));
        CWalletTx wtx(pwalletMain, CTransaction(mtx));
        LOCK2(cs_main, pwalletMain->cs_wallet);
        AddConfirmed(wtx, 1);
        const auto operation = std::make_shared<AsyncRPCOperation_shieldcoinbase>(WalletTxBuilder(Params(), minRelayTxFee),
            CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Require),
            pwalletMain->GenerateNewLegacySaplingZKey(), std::nullopt, strategy, 0, std::nullopt);
        operation->prepare(*pwalletMain);
        return operation;
    };
    CPQKeyID pq;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        BOOST_REQUIRE(pwalletMain->GetNewPQKey(1, pq));
    }
    const Make sendmanyPQ = [&] {
        for (int i = 0; i < 2; i++) AddCoin(COIN, GetScriptForPQKey(pq));
        LOCK2(cs_main, pwalletMain->cs_wallet);
        return std::make_shared<AsyncRPCOperation_sendmany>(WalletTxBuilder(Params(), minRelayTxFee),
            pwalletMain->ZTXOSelectorForAddress(key, true, TransparentCoinbasePolicy::Disallow, strategy.PermittedAccountSpendingPolicy()).value(),
            std::vector<Payment>{Payment(key, 3 * COIN / 2, std::nullopt)}, 1, 1, strategy, std::nullopt, NullUniValue, pq);
    };
    const Make mergePQ = [&] { return mergeOf({AddCoin(COIN, GetScriptForPQKey(pq)), AddCoin(COIN, GetScriptForPQKey(pq))}, pq); };
    CPQKeyID pq2;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        BOOST_REQUIRE(pwalletMain->GetNewPQKey(1, pq2));
    }
    // Two coins at each of two post-quantum addresses: two shared signatures (beta7 shared-signatures.md §2.2).
    const Make mergeTwoGroups = [&] {
        return mergeOf({AddCoin(COIN, GetScriptForPQKey(pq)), AddCoin(COIN, GetScriptForPQKey(pq)),
                        AddCoin(COIN, GetScriptForPQKey(pq2)), AddCoin(COIN, GetScriptForPQKey(pq2))}, pq);
    };
    const auto fails = [&](const std::shared_ptr<AsyncRPCOperation>& operation, int code) {
        operation->main();
        BOOST_CHECK(operation->isFailed());
        BOOST_CHECK_MESSAGE(operation->getErrorCode() == code, operation->getErrorCode() << ": " << operation->getErrorMessage());
        BOOST_CHECK(wallet->lockAt == LocksAtRead::NONE);
        BOOST_CHECK_MESSAGE(pwalletMain->IsLocked(), operation->getErrorMessage());
        std::vector<COutPoint> locked;
        LOCK2(cs_main, pwalletMain->cs_wallet);
        pwalletMain->ListLockedCoins(locked);
        BOOST_CHECK(locked.empty());
    };
    for (const auto& make : {sendmany, merge, shield}) {
        BOOST_REQUIRE(Unlock());
        {
            // The mempool does not know the coin and refuses the transaction, which the wallet already holds.
            const auto operation = make();
            LocksInCommit locks;
            fails(operation, RPC_WALLET_ERROR);
            BOOST_CHECK_MESSAGE(Contains(operation->getErrorMessage(), "SendTransaction: "), operation->getErrorMessage());
        }
        BOOST_REQUIRE(Unlock());
        const auto operation = make();
        wallet->lockAt = LocksAtRead::TRANSPARENT;
        fails(operation, RPC_WALLET_UNLOCK_NEEDED);
    }
    // Beta7 (shared-signatures.md SS-4): from the first-use height (on regtest, PQREADY) the two coins of one post-quantum
    // address share one signature, so the key is read once. The wallet locks at that read ...
    for (const auto& make : {sendmanyPQ, mergePQ}) {
        BOOST_REQUIRE(Unlock());
        const auto operation = make();
        wallet->lockAt = LocksAtRead::PQ;
        fails(operation, RPC_WALLET_UNLOCK_NEEDED);
    }
    // ... and a lock at a second read never comes: the operation signs and goes on past the signature, to the commit,
    // which the mempool refuses (it does not know the coins), or, for the merge whose fee this test fixes at 1,000 zat,
    // to the check of the signed size against that fee. The wallet stays unlocked and no coin stays locked.
    const std::vector<std::pair<Make, std::string>> pastTheSignature = {
        {sendmanyPQ, "SendTransaction: "}, {mergePQ, "fell short of the"}};
    for (const auto& [make, after] : pastTheSignature) {
        BOOST_REQUIRE(Unlock());
        const auto operation = make();
        wallet->nSkip = 1;
        wallet->lockAt = LocksAtRead::PQ;
        operation->main();
        BOOST_CHECK(operation->isFailed());
        BOOST_CHECK_MESSAGE(operation->getErrorCode() == RPC_WALLET_ERROR, operation->getErrorCode() << ": " << operation->getErrorMessage());
        BOOST_CHECK_MESSAGE(Contains(operation->getErrorMessage(), after), operation->getErrorMessage());
        BOOST_CHECK(wallet->lockAt == LocksAtRead::PQ);   // one read of the key: the second one this lock waits for is not made
        BOOST_CHECK(!pwalletMain->IsLocked());
        wallet->lockAt = LocksAtRead::NONE;
        wallet->nSkip = 0;
        std::vector<COutPoint> locked;
        LOCK2(cs_main, pwalletMain->cs_wallet);
        pwalletMain->ListLockedCoins(locked);
        BOOST_CHECK(locked.empty());
    }
    // Between two shared signatures: two addresses, two coins each
    {
        BOOST_REQUIRE(Unlock());
        const auto operation = mergeTwoGroups();
        wallet->nSkip = 1;
        wallet->lockAt = LocksAtRead::PQ;
        fails(operation, RPC_WALLET_UNLOCK_NEEDED);
    }
    // Between two post-quantum signatures, one by one as before the first-use height (-pqsharesigs=0)
    mapArgs["-pqsharesigs"] = "0";
    for (const auto& make : {sendmanyPQ, mergePQ}) {
        BOOST_REQUIRE(Unlock());
        const auto operation = make();
        wallet->nSkip = 1;
        wallet->lockAt = LocksAtRead::PQ;
        fails(operation, RPC_WALLET_UNLOCK_NEEDED);
    }
    mapArgs.erase("-pqsharesigs");
    // At the top-up of an empty key pool, for the change key
    BOOST_REQUIRE(Unlock());
    {
        LOCK(pwalletMain->cs_wallet);
        pwalletMain->setKeyPool.clear();
    }
    const auto operation = sendmany();
    wallet->lockAt = LocksAtRead::NEW_KEY;
    fails(operation, RPC_WALLET_UNLOCK_NEEDED);

    nAnchorConfirmations = anchorConfirmations;
    for (const auto upgrade : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_PQREADY})
        UpdateNetworkUpgradeParameters(upgrade, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
}

/** z_mergetoaddress while the wallet locks at the read of a note's spending key, with real notes in the wallet. */
BOOST_AUTO_TEST_CASE(merge_call_whose_note_keys_cannot_be_read)
{
    hold.Release();
    BOOST_REQUIRE(WaitForWalletNotified(60000));
    {
        LOCK(cs_main);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, chainActive.Height() + 1);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, chainActive.Height() + 1);
    }
    BOOST_REQUIRE(Unlock());
    init::zksnark_params((ZC_GetParamsDir() / "sprout-groth16.params").string(), true);   // the fixture loads no proving keys
    const auto anchorConfirmations = nAnchorConfirmations;
    nAnchorConfirmations = 1;
    TransactionBuilder builder(Params(), 102, std::nullopt, SaplingMerkleTree::empty_root(), pwalletMain);
    libzcash::SaplingPaymentAddress sapling;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        sapling = pwalletMain->GenerateNewLegacySaplingZKey();
    }
    builder.SetFee(0);
    builder.AddTransparentInput(COutPoint(uint256S("0x63"), 0), GetScriptForDestination(key), COIN);
    builder.AddSaplingOutput(uint256(), sapling, COIN, std::nullopt);
    CWalletTx wtx(pwalletMain, builder.Build().GetTxOrThrow());
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        auto notes = pwalletMain->FindMySaplingNotes(Params(), wtx, 102).first;
        BOOST_REQUIRE_EQUAL(notes.size(), 1U);
        wtx.SetSaplingNoteData(notes);
    }
    const SaplingOutPoint note(AddConfirmed(wtx), 0);
    std::vector<std::pair<std::string, LocksAtRead::Read>> sources = {{"ANY_SAPLING", LocksAtRead::SAPLING}};
    for (const auto& source : sources) {
        BOOST_REQUIRE(Unlock());
        wallet->lockAt = source.second;
        BOOST_CHECK_EQUAL(ErrorCode([&] {
            tableRPC["z_mergetoaddress"]->actor(Arr({Arr({source.first}), taddr, Num("0"), Num("50"), Num("50"), "", "NoPrivacy"}), false);
        }), RPC_WALLET_UNLOCK_NEEDED);
        BOOST_CHECK(wallet->lockAt == LocksAtRead::NONE);
        BOOST_CHECK(pwalletMain->IsLocked());
    }
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        BOOST_CHECK(!pwalletMain->IsLockedNote(note));
    }
    nAnchorConfirmations = anchorConfirmations;
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
}

BOOST_AUTO_TEST_CASE(a_scan_during_which_the_wallet_locks_keeps_the_lookahead_flag)
{
    hold.Release();
    BOOST_REQUIRE(WaitForWalletNotified(60000));
    BOOST_REQUIRE(Unlock());
    CKeyID ahead;   // a key the wallet holds but has not issued
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        for (const auto& [id, position] : pwalletMain->mapLegacyTKeyHeld) {
            if (position.first) ahead = id;
        }
    }
    BOOST_REQUIRE(!ahead.IsNull());
    CreateAndProcessBlock({}, GetScriptForDestination(ahead));
    LOCK2(cs_main, pwalletMain->cs_wallet);
    pwalletMain->SetLegacyTKeyLookaheadIncomplete(50);
    wallet->lockAt = LocksAtRead::NEW_KEY;
    BOOST_CHECK(pwalletMain->ScanForWalletTransactions(chainActive.Genesis(), true, false).has_value());
    BOOST_CHECK(wallet->lockAt == LocksAtRead::NONE);
    BOOST_CHECK(pwalletMain->IsLocked());
    BOOST_CHECK(pwalletMain->fLegacyTKeyLookaheadIncomplete);
    // Unlocked throughout, the scan clears it.
    BOOST_REQUIRE(pwalletMain->Unlock(pass));
    BOOST_CHECK(pwalletMain->ScanForWalletTransactions(chainActive.Genesis(), true, false).has_value());
    BOOST_CHECK(!pwalletMain->fLegacyTKeyLookaheadIncomplete);
}

BOOST_AUTO_TEST_SUITE_END()
