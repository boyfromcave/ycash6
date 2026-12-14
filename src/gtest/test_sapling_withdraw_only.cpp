// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Sapling withdraw-only (doc/yugen-node.md, "Sapling withdraw-only"; PQREADY plan PQ-D8, PQ-D13):
// one vector per numbered rule of the cross-line contract, and the shared boundary vectors
// src/test/data/sapling_withdraw_only_vectors.json (raw transactions, heights and verdicts that kogany
// checks byte-identical and replays). To write that file again (it changes only with the rule; the
// proofs are randomised, so every run gives new bytes):
//   SAPLING_WITHDRAW_ONLY_VECTORS_WRITE=src/test/data/sapling_withdraw_only_vectors.json \
//     src/ycash-gtest --gtest_filter=SaplingWithdrawOnly.WriteSharedVectors

#include "chainparams.h"
#include "consensus/params.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "core_io.h"
#include "main.h"
#include "test/data/sapling_withdraw_only_vectors.json.h"
#include "transaction_builder.h"
#include "txmempool.h"
#include "gtest/utils.h"
#include "util/test.h"

#include <gtest/gtest.h>
#include <univalue.h>

#include <cstdlib>
#include <fstream>

namespace {

const int W = 20;   // the withdraw-only height of these vectors

struct WithdrawOnlyTxs {
    CTransaction deposit;      // transparent -> Sapling: value balance negative
    CTransaction withdraw;     // Sapling -> transparent, Sapling change: value balance positive
    CTransaction transfer;     // Sapling -> Sapling, Sapling change: value balance = fee
    CTransaction transparent;  // no Sapling part: value balance 0
    CTransaction vbZero;       // Sapling 40000 + transparent 10000 -> Sapling 40000, fee 10000: value balance 0, Sapling outputs
    CTransaction vbMinusOne;   // Sapling 40000 + transparent 10001 -> Sapling 40001, fee 10000: value balance -1
    CTransaction vbPlusOne;    // Sapling 40000 + transparent 9999 -> Sapling 39999, fee 10000: value balance +1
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
    // The boundary of the sign: a Sapling spend and a transparent input that pays the fee and, for -1, one
    // zatoshi more into Sapling than the spend brings out of it (no change: inputs = outputs + fee).
    auto boundary = [&](CAmount tIn, CAmount saplingOut, const char* prevout) {
        auto note = GetTestSaplingNote(pa, 40000);
        auto b = TransactionBuilder(Params(), W - 1, std::nullopt, note.tree.root(), &keystore);
        b.AddSaplingSpend(sk, note.note, note.tree.witness());
        b.AddTransparentInput(COutPoint(uint256S(prevout), 0), tscript, tIn);
        b.AddSaplingOutput(ovk, pa, saplingOut, {});
        b.SetFee(10000);
        return b.Build().GetTxOrThrow();
    };
    r.vbZero = boundary(10000, 40000, "9a01");
    r.vbMinusOne = boundary(10001, 40001, "9a02");
    r.vbPlusOne = boundary(9999, 39999, "9a03");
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
// bad-txns-sapling-withdraw-only; DoS 100 in a block. In the mempool the refusal scores no peer
// (DoS 0) at any height from W: a peer a block behind W relays a deposit honestly.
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
        dos = -1;
        EXPECT_TRUE(pool.IsInvalid(dos));
        EXPECT_EQ(dos, 0);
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

// Rule 1 at the sign's boundary: vb = 0 with Sapling outputs is valid, vb = -1 is not, vb = +1 is.
TEST_F(SaplingWithdrawOnly, SignBoundary)
{
    auto txs = BuildTxs();
    ASSERT_EQ(txs.vbZero.GetValueBalanceSapling(), 0);
    ASSERT_GT(txs.vbZero.GetSaplingOutputsCount(), 0u);
    ASSERT_EQ(txs.vbMinusOne.GetValueBalanceSapling(), -1);
    ASSERT_EQ(txs.vbPlusOne.GetValueBalanceSapling(), 1);
    UpdateRegtestSaplingWithdrawOnlyHeight(W);
    for (bool isMined : {true, false}) {
        for (int h : {W - 1, W, W + 1}) {
            CValidationState z, m, p;
            EXPECT_TRUE(Check(txs.vbZero, h, isMined, z)) << h << " " << z.GetRejectReason();
            EXPECT_TRUE(Check(txs.vbPlusOne, h, isMined, p)) << h << " " << p.GetRejectReason();
            EXPECT_EQ(Check(txs.vbMinusOne, h, isMined, m), h < W) << h;
            if (h >= W) EXPECT_EQ(m.GetRejectReason(), "bad-txns-sapling-withdraw-only");
        }
    }
}

// Rule 6 (mempool): a deposit's descendant goes with it; an unrelated transaction stays.
TEST_F(SaplingWithdrawOnly, MempoolRemovesADepositWithItsChild)
{
    auto txs = BuildTxs();
    const uint32_t branch = CurrentEpochBranchId(W, Params().GetConsensus());
    // The deposit's child: the mempool links parent and child by prevout alone, so a bare spend of
    // (deposit, 0) is enough (the deposit has no transparent output; the link is all that is tested).
    CMutableTransaction child;
    child.fOverwintered = true;
    child.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    child.nVersion = SAPLING_TX_VERSION;
    child.vin.push_back(CTxIn(COutPoint(txs.deposit.GetHash(), 0)));
    child.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    const CTransaction childTx(child);
    CTxMemPool pool(::minRelayTxFee);
    pool.addUnchecked(txs.deposit.GetHash(), CTxMemPoolEntry(txs.deposit, 1000, 0, W - 1, true, false, 1, branch));
    pool.addUnchecked(childTx.GetHash(), CTxMemPoolEntry(childTx, 1000, 0, W - 1, true, false, 1, branch));
    pool.addUnchecked(txs.transparent.GetHash(), CTxMemPoolEntry(txs.transparent, 1000, 0, W - 1, true, false, 1, branch));
    ASSERT_EQ(pool.size(), 3u);
    pool.removeSaplingDeposits();
    EXPECT_EQ(pool.size(), 1u);
    EXPECT_FALSE(pool.exists(txs.deposit.GetHash()));
    EXPECT_FALSE(pool.exists(childTx.GetHash()));
    EXPECT_TRUE(pool.exists(txs.transparent.GetHash()));
}

namespace {

UniValue VectorCase(const char* name, const CTransaction& tx, const char* note)
{
    UniValue c(UniValue::VOBJ);
    c.pushKV("name", name);
    c.pushKV("note", note);
    c.pushKV("hex", EncodeHexTx(tx));
    c.pushKV("valueBalanceSapling", (int64_t)tx.GetValueBalanceSapling());
    c.pushKV("saplingSpends", (int64_t)tx.GetSaplingSpendsCount());
    c.pushKV("saplingOutputs", (int64_t)tx.GetSaplingOutputsCount());
    UniValue checks(UniValue::VARR);
    for (int h : {W - 1, W, W + 1}) {
        UniValue k(UniValue::VOBJ);
        const bool valid = !(h >= W && tx.GetValueBalanceSapling() < 0);
        k.pushKV("height", h);
        k.pushKV("valid", valid);
        if (!valid) k.pushKV("reason", "bad-txns-sapling-withdraw-only");
        checks.push_back(k);
    }
    c.pushKV("checks", checks);
    return c;
}

} // namespace

// Writes src/test/data/sapling_withdraw_only_vectors.json (see the head of this file); does nothing unless
// SAPLING_WITHDRAW_ONLY_VECTORS_WRITE names the file.
TEST_F(SaplingWithdrawOnly, WriteSharedVectors)
{
    const char* path = std::getenv("SAPLING_WITHDRAW_ONLY_VECTORS_WRITE");
    if (path == nullptr) return;
    auto txs = BuildTxs();
    UniValue doc(UniValue::VOBJ);
    doc.pushKV("format", "ycash-sapling-withdraw-only-vectors-1");
    doc.pushKV("about",
        "Sapling withdraw-only (doc/yugen-node.md, cross-line contract rule 1): each case is a raw v4 Sapling "
        "transaction, its valueBalanceSapling field as serialized (zatoshi; spends minus outputs), and the rule's "
        "verdict at heights withdrawOnlyHeight-1, withdrawOnlyHeight and withdrawOnlyHeight+1, the same in a block "
        "and in the mempool. The verdict is this rule's alone: the inputs are not real coins and the Sapling "
        "anchors are test trees, so only a contextual transaction check (ycashd ContextualCheckTransaction) "
        "applies. With no withdraw-only height every case is valid at every height. Proofs and signatures are "
        "made under consensusBranchId at those heights. Schedule assumed: regtest with Overwinter and Sapling active "
        "and no later upgrade at heights 19 to 21 (consensusBranchId 76b809bb, the Sapling epoch), and the "
        "withdraw-only height set alone, with no step 2 or Yugen height. Cross-line contract rule 5 refuses that "
        "schedule at start-up, so a replay calls the rule directly (a contextual check at the given height) rather "
        "than starting a node with it.");
    doc.pushKV("network", "regtest");
    doc.pushKV("withdrawOnlyHeight", W);
    doc.pushKV("consensusBranchId", strprintf("%08x", CurrentEpochBranchId(W, Params().GetConsensus())));
    UniValue cases(UniValue::VARR);
    cases.push_back(VectorCase("deposit", txs.deposit, "transparent 50000 -> Sapling 40000, fee 10000"));
    cases.push_back(VectorCase("vb-minus-one", txs.vbMinusOne, "Sapling 40000 + transparent 10001 -> Sapling 40001, fee 10000"));
    cases.push_back(VectorCase("vb-zero-sapling-outputs", txs.vbZero, "Sapling 40000 + transparent 10000 -> Sapling 40000, fee 10000"));
    cases.push_back(VectorCase("vb-plus-one", txs.vbPlusOne, "Sapling 40000 + transparent 9999 -> Sapling 39999, fee 10000"));
    cases.push_back(VectorCase("withdraw-with-sapling-change", txs.withdraw, "Sapling 40000 -> transparent 10000 + Sapling change 29000, fee 1000"));
    cases.push_back(VectorCase("sapling-to-sapling", txs.transfer, "Sapling 40000 -> Sapling 10000 + Sapling change 29000, fee 1000"));
    cases.push_back(VectorCase("transparent-only", txs.transparent, "transparent 50000 -> transparent 40000, fee 10000: no Sapling part"));
    doc.pushKV("cases", cases);
    std::ofstream out(path);
    out << doc.write(2) << "\n";
    ASSERT_TRUE(out.good()) << path;
}

// The shared vectors: every case decodes, its value balance and Sapling counts are as recorded, and
// ContextualCheckTransaction gives the recorded verdict at each height, in a block and in the mempool;
// with no height every case is valid.
TEST_F(SaplingWithdrawOnly, SharedVectors)
{
    UniValue doc;
    ASSERT_TRUE(doc.read(std::string(json_tests::sapling_withdraw_only_vectors,
                                     json_tests::sapling_withdraw_only_vectors + sizeof(json_tests::sapling_withdraw_only_vectors))));
    ASSERT_TRUE(doc.isObject());
    ASSERT_EQ(doc["format"].get_str(), "ycash-sapling-withdraw-only-vectors-1");
    ASSERT_EQ(doc["network"].get_str(), "regtest");
    const int w = doc["withdrawOnlyHeight"].get_int();
    ASSERT_EQ(w, W);
    ASSERT_EQ(doc["consensusBranchId"].get_str(), strprintf("%08x", CurrentEpochBranchId(W, Params().GetConsensus())));
    const UniValue& cases = doc["cases"];
    ASSERT_GE(cases.size(), 7u);
    bool sawZeroWithOutputs = false, sawMinusOne = false, sawPositive = false;
    for (size_t i = 0; i < cases.size(); i++) {
        const UniValue& c = cases[i];
        const std::string name = c["name"].get_str();
        CTransaction tx;
        ASSERT_NO_THROW(DecodeHexTx(tx, c["hex"].get_str())) << name;
        EXPECT_EQ(EncodeHexTx(tx), c["hex"].get_str()) << name;
        const CAmount vb = tx.GetValueBalanceSapling();
        EXPECT_EQ(vb, c["valueBalanceSapling"].get_int64()) << name;
        EXPECT_EQ((int64_t)tx.GetSaplingSpendsCount(), c["saplingSpends"].get_int64()) << name;
        EXPECT_EQ((int64_t)tx.GetSaplingOutputsCount(), c["saplingOutputs"].get_int64()) << name;
        sawZeroWithOutputs |= vb == 0 && tx.GetSaplingOutputsCount() > 0;
        sawMinusOne |= vb == -1;
        sawPositive |= vb > 0;
        const UniValue& checks = c["checks"];
        ASSERT_EQ(checks.size(), 3u) << name;
        UpdateRegtestSaplingWithdrawOnlyHeight(w);
        for (size_t k = 0; k < checks.size(); k++) {
            const int h = checks[k]["height"].get_int();
            const bool valid = checks[k]["valid"].get_bool();
            EXPECT_EQ(valid, !(h >= w && vb < 0)) << name << " " << h;   // the rule as the contract words it
            for (bool isMined : {true, false}) {
                CValidationState s;
                EXPECT_EQ(Check(tx, h, isMined, s), valid) << name << " " << h << " " << s.GetRejectReason();
                if (!valid) EXPECT_EQ(s.GetRejectReason(), checks[k]["reason"].get_str()) << name << " " << h;
            }
        }
        UpdateRegtestSaplingWithdrawOnlyHeight(Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
        for (int h : {w - 1, w, w + 1}) {
            CValidationState s;
            EXPECT_TRUE(Check(tx, h, true, s)) << name << " " << h << " " << s.GetRejectReason();
        }
    }
    EXPECT_TRUE(sawZeroWithOutputs);
    EXPECT_TRUE(sawMinusOne);
    EXPECT_TRUE(sawPositive);
}
