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
#include "validationinterface.h"
#include "wallet/asyncrpcoperation_mergetoaddress.h"
#include "wallet/asyncrpcoperation_sendmany.h"
#include "wallet/db.h"
#include "wallet/wallet.h"
#include "wallet/walletdb.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <future>
#include <mutex>

#include <boost/test/unit_test.hpp>
#include <boost/thread.hpp>

extern std::atomic<bool> fTestShutdownRequested;   // test_bitcoin.cpp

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

protected:
    void SyncTransaction(const CTransaction& tx, const CBlock* pblock, const int nHeight) override
    {
        std::unique_lock<std::mutex> lock(mutex);
        if (pblock == nullptr) {   // a disconnected block's transaction: the mempool is empty in these tests
            disconnected = true;
            cond.notify_all();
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
    /** Hold the next block too. */
    void Rearm()
    {
        std::lock_guard<std::mutex> lock(mutex);
        held = released = false;
    }
    void Release()
    {
        std::lock_guard<std::mutex> lock(mutex);
        released = true;
        cond.notify_all();
    }
};

/** Regtest, 101 blocks, an encrypted wallet without coins, and the notifier held at block 101. */
struct HeldNotifierSetup : public TestChain100Setup
{
    const SecureString pass = "hello";
    CKeyID key;
    std::string taddr;   // of key
    HoldNotifier hold;
    boost::thread notifier;
    fs::path cwd = fs::current_path();

    HeldNotifierSetup()
    {
        bitdb.MakeMock();
        bool fFirstRun;
        pwalletMain = new CWallet(Params(), "notify_wait_test.dat");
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
    const auto start = Clock::now();
    BOOST_CHECK(!WaitForWalletNotified());
    BOOST_CHECK(Clock::now() - start < std::chrono::milliseconds(WALLET_NOTIFIED_TIMEOUT_MILLIS));
    fReindex = false;
    TestSetIBD(ibd);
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
    const auto start = Clock::now();
    BOOST_CHECK(Contains(Error("sendtoaddress", Arr({taddr, Num("1")})), UNLOCK_NEEDED));
    BOOST_CHECK(Contains(Error("sendfrom", Arr({"", taddr, Num("1")})), UNLOCK_NEEDED));
    BOOST_CHECK(Contains(Error("sendmany", Arr({"", amounts})), UNLOCK_NEEDED));
    // Three waits would take nine seconds.
    BOOST_CHECK(Clock::now() - start < std::chrono::milliseconds(WALLET_NOTIFIED_TIMEOUT_MILLIS));
}

BOOST_AUTO_TEST_CASE(every_send_waits_without_locks_and_checks_the_lock_again)
{
    UniValue amounts(UniValue::VOBJ);
    amounts.pushKV(taddr, Num("1"));
    UniValue recipient(UniValue::VOBJ);
    recipient.pushKV("address", taddr);
    recipient.pushKV("amount", Num("1"));
    const std::vector<std::pair<std::string, UniValue>> calls = {
        {"sendtoaddress", Arr({taddr, Num("1")})},
        {"sendfrom", Arr({"", taddr, Num("1")})},
        {"sendmany", Arr({"", amounts})},
        {"z_sendmany", Arr({"ANY_TADDR", Arr({recipient})})},
        {"z_shieldcoinbase", Arr({"*", taddr})},
        {"z_mergetoaddress", Arr({Arr({"ANY_TADDR"}), taddr})},
    };
    CMutableTransaction mtx;
    mtx.vout.push_back(CTxOut(COIN, GetScriptForDestination(key)));

    BOOST_REQUIRE(Unlock());
    const auto start = Clock::now();
    std::vector<std::future<std::string>> results;
    for (const auto& c : calls) {
        results.push_back(std::async(std::launch::async, Error, c.first, c.second));
    }
    std::future<std::string> fund = std::async(std::launch::async, Error, "fundrawtransaction", Arr({EncodeHexTx(CTransaction(mtx))}));

    MilliSleep(500);
    {
        // Both locks are free while the calls wait, and the wallet locks under them.
        LOCK2(cs_main, pwalletMain->cs_wallet);
        BOOST_CHECK(pwalletMain->Lock());
    }
    std::vector<bool> waiting;
    for (auto& r : results) waiting.push_back(r.wait_for(std::chrono::seconds(0)) == std::future_status::timeout);
    const bool fundWaiting = fund.wait_for(std::chrono::seconds(0)) == std::future_status::timeout;
    const bool inTime = Clock::now() - start < std::chrono::milliseconds(WALLET_NOTIFIED_TIMEOUT_MILLIS);
    BOOST_REQUIRE_MESSAGE(inTime, "machine too slow for this test: the waits may have ended");

    hold.Release();
    for (size_t i = 0; i < calls.size(); i++) {
        BOOST_CHECK_MESSAGE(waiting[i], calls[i].first << " does not wait");
        const std::string error = results[i].get();
        BOOST_CHECK_MESSAGE(Contains(error, UNLOCK_NEEDED), calls[i].first << ": " << error);
    }
    BOOST_CHECK_MESSAGE(fundWaiting, "fundrawtransaction does not wait");
    const std::string error = fund.get();
    BOOST_CHECK_MESSAGE(Contains(error, "nsufficient funds"), "fundrawtransaction: " << error);
}

BOOST_AUTO_TEST_CASE(benchmark_does_not_wait)
{
    // zcbenchmark holds cs_main: a wait there would hold the notifier back.
    BOOST_REQUIRE(Unlock());
    const auto start = Clock::now();
    const std::string error = Error("zcbenchmark", Arr({"sendtoaddress", 1, Num("1")}));
    BOOST_CHECK_MESSAGE(Contains(error, "nsufficient funds"), error);
    BOOST_CHECK(Clock::now() - start < std::chrono::milliseconds(WALLET_NOTIFIED_TIMEOUT_MILLIS));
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

BOOST_AUTO_TEST_SUITE_END()
