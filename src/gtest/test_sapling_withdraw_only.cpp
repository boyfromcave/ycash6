// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Sapling withdraw-only (doc/yugen-node.md, "Sapling withdraw-only"; PQREADY plan PQ-D8, PQ-D13):
// one vector per numbered rule of the cross-line contract.

#include "chainparams.h"
#include "consensus/params.h"
#include "consensus/validation.h"
#include "main.h"
#include "transaction_builder.h"
#include "txmempool.h"
#include "gtest/utils.h"
#include "util/test.h"

#include <gtest/gtest.h>

namespace {

const int W = 20;   // the withdraw-only height of these vectors

struct WithdrawOnlyTxs {
    CTransaction deposit;      // transparent -> Sapling: value balance negative
    CTransaction withdraw;     // Sapling -> transparent, Sapling change: value balance positive
    CTransaction transfer;     // Sapling -> Sapling, Sapling change: value balance = fee
    CTransaction transparent;  // no Sapling part: value balance 0
};

WithdrawOnlyTxs BuildTxs()
{
    CBasicKeyStore keystore;
    CKey tsk = AddTestCKeyToKeyStore(keystore);
    const CScript tscript = GetScriptForDestination(tsk.GetPubKey().GetID());

    auto sk = GetTestMasterSaplingSpendingKey();
    auto extfvk = sk.ToXFVK();
    auto pa = extfvk.DefaultAddress();
    auto ovk = extfvk.fvk.ovk;

    WithdrawOnlyTxs r;
    {
        auto b = TransactionBuilder(Params(), W - 1, std::nullopt, SaplingMerkleTree::empty_root(), &keystore);
        b.AddTransparentInput(COutPoint(uint256S("1234"), 0), tscript, 50000);
        b.AddSaplingOutput(ovk, pa, 40000, {});
        b.SetFee(10000);
        r.deposit = b.Build().GetTxOrThrow();
    }
    {
        auto note = GetTestSaplingNote(pa, 40000);
        auto b = TransactionBuilder(Params(), W - 1, std::nullopt, note.tree.root(), nullptr);
        b.AddSaplingSpend(sk, note.note, note.tree.witness());
        b.AddTransparentOutput(tsk.GetPubKey().GetID(), 10000);
        b.SendChangeTo(pa, ovk);
        b.SetFee(1000);
        r.withdraw = b.Build().GetTxOrThrow();
    }
    {
        auto note = GetTestSaplingNote(pa, 40000);
        auto b = TransactionBuilder(Params(), W - 1, std::nullopt, note.tree.root(), nullptr);
        b.AddSaplingSpend(sk, note.note, note.tree.witness());
        b.AddSaplingOutput(ovk, pa, 10000, {});
        b.SendChangeTo(pa, ovk);
        b.SetFee(1000);
        r.transfer = b.Build().GetTxOrThrow();
    }
    {
        auto b = TransactionBuilder(Params(), W - 1, std::nullopt, SaplingMerkleTree::empty_root(), &keystore);
        b.AddTransparentInput(COutPoint(uint256S("5678"), 0), tscript, 50000);
        b.AddTransparentOutput(tsk.GetPubKey().GetID(), 40000);
        b.SetFee(10000);
        r.transparent = b.Build().GetTxOrThrow();
    }
    return r;
}

class SaplingWithdrawOnly : public ::testing::Test {
protected:
    void SetUp() override {
        LoadProofParameters();
        RegtestActivateSapling();
    }
    void TearDown() override {
        UpdateRegtestSaplingWithdrawOnlyHeight(Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
        RegtestDeactivateSapling();
    }
};

bool Check(const CTransaction& tx, int height, bool isMined, CValidationState& state)
{
    return ContextualCheckTransaction(tx, state, Params(), height, isMined);
}

} // namespace

// Rule 1 and 2: from W a transaction with a negative Sapling value balance is invalid, with
// bad-txns-sapling-withdraw-only; DoS 100 in a block, 10 in the mempool (a constricting rule).
TEST_F(SaplingWithdrawOnly, DepositRefusedFromTheHeight)
{
    auto txs = BuildTxs();
    ASSERT_LT(txs.deposit.GetValueBalanceSapling(), 0);
    UpdateRegtestSaplingWithdrawOnlyHeight(W);

    for (int h : {W, W + 1, W + 15}) {
        CValidationState mined, pool;
        EXPECT_FALSE(Check(txs.deposit, h, true, mined)) << h;
        EXPECT_EQ(mined.GetRejectReason(), "bad-txns-sapling-withdraw-only");
        int dos = 0;
        EXPECT_TRUE(mined.IsInvalid(dos));
        EXPECT_EQ(dos, 100);
        EXPECT_FALSE(Check(txs.deposit, h, false, pool)) << h;
        EXPECT_EQ(pool.GetRejectReason(), "bad-txns-sapling-withdraw-only");
        EXPECT_TRUE(pool.IsInvalid(dos));
        EXPECT_EQ(dos, 10);
    }
}

// Rule 3: below W (and with no height at all) a deposit is valid as before.
TEST_F(SaplingWithdrawOnly, DepositValidBelowTheHeightOrWithoutOne)
{
    auto txs = BuildTxs();
    for (int h : {1, W - 1}) {
        CValidationState s;
        EXPECT_TRUE(Check(txs.deposit, h, true, s)) << s.GetRejectReason();
    }
    UpdateRegtestSaplingWithdrawOnlyHeight(W);
    for (int h : {1, W - 1}) {
        CValidationState s;
        EXPECT_TRUE(Check(txs.deposit, h, true, s)) << s.GetRejectReason();
    }
    UpdateRegtestSaplingWithdrawOnlyHeight(Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    CValidationState s;
    EXPECT_TRUE(Check(txs.deposit, W + 1, true, s)) << s.GetRejectReason();
    EXPECT_FALSE(IsSaplingWithdrawOnlyActive(Params().GetConsensus(), 1000000));
}

// Rule 4: Sapling spends with Sapling outputs the spends cover (change, a Sapling-to-Sapling
// payment), and transactions with no Sapling part, stay valid from W.
TEST_F(SaplingWithdrawOnly, WithdrawalsTransfersAndTransparentValid)
{
    auto txs = BuildTxs();
    ASSERT_GT(txs.withdraw.GetValueBalanceSapling(), 0);
    ASSERT_GT(txs.withdraw.GetSaplingOutputsCount(), 0);   // Sapling change
    ASSERT_GE(txs.transfer.GetValueBalanceSapling(), 0);
    ASSERT_EQ(txs.transparent.GetValueBalanceSapling(), 0);
    UpdateRegtestSaplingWithdrawOnlyHeight(W);
    for (const CTransaction* tx : {&txs.withdraw, &txs.transfer, &txs.transparent}) {
        for (int h : {W - 1, W, W + 1}) {
            for (bool isMined : {true, false}) {
                CValidationState s;
                EXPECT_TRUE(Check(*tx, h, isMined, s)) << h << " " << s.GetRejectReason();
            }
        }
    }
}

// The height predicate.
TEST_F(SaplingWithdrawOnly, Predicate)
{
    const auto& c = Params().GetConsensus();
    EXPECT_FALSE(IsSaplingWithdrawOnlyActive(c, 0));
    UpdateRegtestSaplingWithdrawOnlyHeight(W);
    EXPECT_FALSE(IsSaplingWithdrawOnlyActive(Params().GetConsensus(), W - 1));
    EXPECT_TRUE(IsSaplingWithdrawOnlyActive(Params().GetConsensus(), W));
    EXPECT_TRUE(IsSaplingWithdrawOnlyActive(Params().GetConsensus(), W + 1));
}

// Rule 6 (mempool): removeSaplingDeposits takes out exactly the transactions with a negative
// Sapling value balance (the boundary call in ConnectTip; removeForReorg calls it from W).
TEST_F(SaplingWithdrawOnly, MempoolRemovesDepositsOnly)
{
    auto txs = BuildTxs();
    const uint32_t branch = CurrentEpochBranchId(W, Params().GetConsensus());
    CTxMemPool pool(::minRelayTxFee);
    for (const CTransaction* tx : {&txs.deposit, &txs.withdraw, &txs.transfer, &txs.transparent}) {
        pool.addUnchecked(tx->GetHash(), CTxMemPoolEntry(*tx, 1000, 0, W - 1, true, false, 1, branch));
    }
    ASSERT_EQ(pool.size(), 4u);
    pool.removeSaplingDeposits();
    EXPECT_EQ(pool.size(), 3u);
    EXPECT_FALSE(pool.exists(txs.deposit.GetHash()));
    EXPECT_TRUE(pool.exists(txs.withdraw.GetHash()));
    EXPECT_TRUE(pool.exists(txs.transfer.GetHash()));
    EXPECT_TRUE(pool.exists(txs.transparent.GetHash()));
}
