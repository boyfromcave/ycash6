// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Sapling no-deposit (doc/yugen-node.md, "Sapling no-deposit"; PQREADY plan PQ-D8, PQ-D13):
// one vector per numbered rule of the cross-line contract, and the shared boundary vectors
// src/test/data/sapling_no_deposit_vectors.json (raw transactions, heights and verdicts that kogany
// checks byte-identical and replays). To write that file again (it changes only with the rule; the
// proofs are randomised, so every run gives new bytes):
//   SAPLING_NO_DEPOSIT_VECTORS_WRITE=src/test/data/sapling_no_deposit_vectors.json \
//     src/ycash-gtest --gtest_filter=SaplingNoDeposit.WriteSharedVectors

#include "chainparams.h"
#include "consensus/params.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "core_io.h"
#include "main.h"
#include "test/data/sapling_no_deposit_vectors.json.h"
#include "transaction_builder.h"
#include "txmempool.h"
#include "gtest/utils.h"
#include "util/test.h"

#include <gtest/gtest.h>
#include <univalue.h>

#include <cstdlib>
#include <fstream>
#include <map>
#include <set>

namespace {

const int W = 20;   // the no-deposit height of these vectors

// A vector object holds exactly these fields: one the replay does not know is refused, not passed over.
void ExpectFields(const UniValue& o, const std::set<std::string>& want, const std::string& where)
{
    ASSERT_TRUE(o.isObject()) << where;
    EXPECT_EQ(o.getKeys().size(), want.size()) << where;
    EXPECT_EQ(std::set<std::string>(o.getKeys().begin(), o.getKeys().end()), want) << where;
}

struct NoDepositTxs {
    CTransaction deposit;      // transparent -> Sapling: value balance negative
    CTransaction withdraw;     // Sapling -> transparent, Sapling change: value balance positive
    CTransaction transfer;     // Sapling -> Sapling, Sapling change: value balance = fee
    CTransaction transparent;  // no Sapling part: value balance 0
    CTransaction vbZero;       // Sapling 40000 + transparent 10000 -> Sapling 40000, fee 10000: value balance 0, Sapling outputs
    CTransaction vbMinusOne;   // Sapling 40000 + transparent 10001 -> Sapling 40001, fee 10000: value balance -1
    CTransaction vbPlusOne;    // Sapling 40000 + transparent 9999 -> Sapling 39999, fee 10000: value balance +1
};

NoDepositTxs BuildTxs()
{
    CBasicKeyStore keystore;
    CKey tsk = AddTestCKeyToKeyStore(keystore);
    const CScript tscript = GetScriptForDestination(tsk.GetPubKey().GetID());

    auto sk = GetTestMasterSaplingSpendingKey();
    auto extfvk = sk.ToXFVK();
    auto pa = extfvk.DefaultAddress();
    auto ovk = extfvk.fvk.ovk;

    NoDepositTxs r;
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

class SaplingNoDeposit : public ::testing::Test {
protected:
    void SetUp() override {
        LoadProofParameters();
        RegtestActivateSapling();
    }
    void TearDown() override {
        UpdateRegtestSaplingNoDepositHeight(Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
        RegtestDeactivateSapling();
    }
};

bool Check(const CTransaction& tx, int height, bool isMined, CValidationState& state)
{
    return ContextualCheckTransaction(tx, state, Params(), height, isMined);
}

} // namespace

// Rule 1 and 2: from W a transaction with a negative Sapling value balance is invalid, with
// bad-txns-sapling-no-deposit; DoS 100 in a block. In the mempool the refusal scores no peer
// (DoS 0) at any height from W: a peer a block behind W relays a deposit honestly.
TEST_F(SaplingNoDeposit, DepositRefusedFromTheHeight)
{
    auto txs = BuildTxs();
    ASSERT_LT(txs.deposit.GetValueBalanceSapling(), 0);
    UpdateRegtestSaplingNoDepositHeight(W);

    for (int h : {W, W + 1, W + 15}) {
        CValidationState mined, pool;
        EXPECT_FALSE(Check(txs.deposit, h, true, mined)) << h;
        EXPECT_EQ(mined.GetRejectReason(), "bad-txns-sapling-no-deposit");
        int dos = 0;
        EXPECT_TRUE(mined.IsInvalid(dos));
        EXPECT_EQ(dos, 100);
        EXPECT_FALSE(Check(txs.deposit, h, false, pool)) << h;
        EXPECT_EQ(pool.GetRejectReason(), "bad-txns-sapling-no-deposit");
        dos = -1;
        EXPECT_TRUE(pool.IsInvalid(dos));
        EXPECT_EQ(dos, 0);
    }
}

// Rule 3: below W (and with no height at all) a deposit is valid as before.
TEST_F(SaplingNoDeposit, DepositValidBelowTheHeightOrWithoutOne)
{
    auto txs = BuildTxs();
    for (int h : {1, W - 1}) {
        CValidationState s;
        EXPECT_TRUE(Check(txs.deposit, h, true, s)) << s.GetRejectReason();
    }
    UpdateRegtestSaplingNoDepositHeight(W);
    for (int h : {1, W - 1}) {
        CValidationState s;
        EXPECT_TRUE(Check(txs.deposit, h, true, s)) << s.GetRejectReason();
    }
    UpdateRegtestSaplingNoDepositHeight(Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    CValidationState s;
    EXPECT_TRUE(Check(txs.deposit, W + 1, true, s)) << s.GetRejectReason();
    EXPECT_FALSE(IsSaplingNoDepositActive(Params().GetConsensus(), 1000000));
}

// Rule 4: Sapling spends with Sapling outputs the spends cover (change, a Sapling-to-Sapling
// payment), and transactions with no Sapling part, stay valid from W.
TEST_F(SaplingNoDeposit, WithdrawalsTransfersAndTransparentValid)
{
    auto txs = BuildTxs();
    ASSERT_GT(txs.withdraw.GetValueBalanceSapling(), 0);
    ASSERT_GT(txs.withdraw.GetSaplingOutputsCount(), 0);   // Sapling change
    ASSERT_GE(txs.transfer.GetValueBalanceSapling(), 0);
    ASSERT_EQ(txs.transparent.GetValueBalanceSapling(), 0);
    UpdateRegtestSaplingNoDepositHeight(W);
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
TEST_F(SaplingNoDeposit, Predicate)
{
    const auto& c = Params().GetConsensus();
    EXPECT_FALSE(IsSaplingNoDepositActive(c, 0));
    UpdateRegtestSaplingNoDepositHeight(W);
    EXPECT_FALSE(IsSaplingNoDepositActive(Params().GetConsensus(), W - 1));
    EXPECT_TRUE(IsSaplingNoDepositActive(Params().GetConsensus(), W));
    EXPECT_TRUE(IsSaplingNoDepositActive(Params().GetConsensus(), W + 1));
}

// Rule 6 (mempool): removeSaplingDeposits takes out exactly the transactions with a negative
// Sapling value balance (the boundary call in ConnectTip; removeForReorg calls it from W).
TEST_F(SaplingNoDeposit, MempoolRemovesDepositsOnly)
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
TEST_F(SaplingNoDeposit, SignBoundary)
{
    auto txs = BuildTxs();
    ASSERT_EQ(txs.vbZero.GetValueBalanceSapling(), 0);
    ASSERT_GT(txs.vbZero.GetSaplingOutputsCount(), 0u);
    ASSERT_EQ(txs.vbMinusOne.GetValueBalanceSapling(), -1);
    ASSERT_EQ(txs.vbPlusOne.GetValueBalanceSapling(), 1);
    UpdateRegtestSaplingNoDepositHeight(W);
    for (bool isMined : {true, false}) {
        for (int h : {W - 1, W, W + 1}) {
            CValidationState z, m, p;
            EXPECT_TRUE(Check(txs.vbZero, h, isMined, z)) << h << " " << z.GetRejectReason();
            EXPECT_TRUE(Check(txs.vbPlusOne, h, isMined, p)) << h << " " << p.GetRejectReason();
            EXPECT_EQ(Check(txs.vbMinusOne, h, isMined, m), h < W) << h;
            if (h >= W) EXPECT_EQ(m.GetRejectReason(), "bad-txns-sapling-no-deposit");
        }
    }
}

// Rule 6 (mempool): a deposit's descendant goes with it; an unrelated transaction stays.
TEST_F(SaplingNoDeposit, MempoolRemovesADepositWithItsChild)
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
        if (!valid) k.pushKV("reason", "bad-txns-sapling-no-deposit");
        checks.push_back(k);
    }
    c.pushKV("checks", checks);
    return c;
}

} // namespace

// Writes src/test/data/sapling_no_deposit_vectors.json (see the head of this file); does nothing unless
// SAPLING_NO_DEPOSIT_VECTORS_WRITE names the file.
TEST_F(SaplingNoDeposit, WriteSharedVectors)
{
    const char* path = std::getenv("SAPLING_NO_DEPOSIT_VECTORS_WRITE");
    if (path == nullptr) return;
    auto txs = BuildTxs();
    UniValue doc(UniValue::VOBJ);
    doc.pushKV("format", "ycash-sapling-no-deposit-vectors-1");
    doc.pushKV("about",
        "Sapling no-deposit (doc/yugen-node.md, cross-line contract rule 1): each case is a raw v4 Sapling "
        "transaction, its valueBalanceSapling field as serialized (zatoshi; spends minus outputs), and the rule's "
        "verdict at heights noDepositHeight-1, noDepositHeight and noDepositHeight+1, the same in a block "
        "and in the mempool. The verdict is this rule's alone: the inputs are not real coins and the Sapling "
        "anchors are test trees, so only a contextual transaction check (ycashd ContextualCheckTransaction) "
        "applies. With no no-deposit height every case is valid at every height. Proofs and signatures are "
        "made under consensusBranchId at those heights. Schedule assumed: regtest with Overwinter and Sapling active "
        "and no later upgrade at heights 19 to 21 (consensusBranchId 76b809bb, the Sapling epoch), and the "
        "no-deposit height set alone, with no step 2 or Yugen height. Cross-line contract rule 5 refuses that "
        "schedule at start-up, so a replay calls the rule directly (a contextual check at the given height) rather "
        "than starting a node with it.");
    doc.pushKV("network", "regtest");
    doc.pushKV("noDepositHeight", W);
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
TEST_F(SaplingNoDeposit, SharedVectors)
{
    UniValue doc;
    ASSERT_TRUE(doc.read(std::string(json_tests::sapling_no_deposit_vectors,
                                     json_tests::sapling_no_deposit_vectors + sizeof(json_tests::sapling_no_deposit_vectors))));
    ExpectFields(doc, {"format", "about", "network", "noDepositHeight", "consensusBranchId", "cases"}, "the file");
    ASSERT_EQ(doc["format"].get_str(), "ycash-sapling-no-deposit-vectors-1");
    ASSERT_EQ(doc["network"].get_str(), "regtest");
    const int w = doc["noDepositHeight"].get_int();
    ASSERT_EQ(w, W);
    ASSERT_EQ(doc["consensusBranchId"].get_str(), strprintf("%08x", CurrentEpochBranchId(W, Params().GetConsensus())));
    const UniValue& cases = doc["cases"];
    ASSERT_GE(cases.size(), 7u);
    bool sawZeroWithOutputs = false, sawMinusOne = false, sawPositive = false;
    for (size_t i = 0; i < cases.size(); i++) {
        const UniValue& c = cases[i];
        const std::string name = c["name"].get_str();
        ExpectFields(c, {"name", "note", "hex", "valueBalanceSapling", "saplingSpends", "saplingOutputs", "checks"}, name);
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
        UpdateRegtestSaplingNoDepositHeight(w);
        for (size_t k = 0; k < checks.size(); k++) {
            const int h = checks[k]["height"].get_int();
            const bool valid = checks[k]["valid"].get_bool();
            ExpectFields(checks[k], valid ? std::set<std::string>{"height", "valid"} : std::set<std::string>{"height", "valid", "reason"}, name);
            EXPECT_EQ(valid, !(h >= w && vb < 0)) << name << " " << h;   // the rule as the contract words it
            for (bool isMined : {true, false}) {
                CValidationState s;
                EXPECT_EQ(Check(tx, h, isMined, s), valid) << name << " " << h << " " << s.GetRejectReason();
                if (!valid) EXPECT_EQ(s.GetRejectReason(), checks[k]["reason"].get_str()) << name << " " << h;
            }
        }
        UpdateRegtestSaplingNoDepositHeight(Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
        for (int h : {w - 1, w, w + 1}) {
            CValidationState s;
            EXPECT_TRUE(Check(tx, h, true, s)) << name << " " << h << " " << s.GetRejectReason();
        }
    }
    EXPECT_TRUE(sawZeroWithOutputs);
    EXPECT_TRUE(sawMinusOne);
    EXPECT_TRUE(sawPositive);
}

// ---------------------------------------------------------------------------------------------------
// The second shared vector file, src/test/data/sapling_no_deposit_vectors_2.json (format
// ycash-sapling-no-deposit-vectors-2): the cases the first file cannot hold, because they need a
// schedule rule 5 accepts (Yugen, step 2 and W set together) and checks before this rule's. Each
// line records its own reject reason where they differ (contract rule 7). To write it again (a case the
// file already has keeps its bytes, since proofs are randomised; to make one anew, delete it first):
//   SAPLING_NO_DEPOSIT_VECTORS_2_WRITE=src/test/data/sapling_no_deposit_vectors_2.json \
//     src/ycash-gtest --gtest_filter=SaplingNoDepositV2.WriteSharedVectors
// ---------------------------------------------------------------------------------------------------

#include "test/data/sapling_no_deposit_vectors_2.json.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "gtest/test_transaction_builder.h"
#include "pqkey.h"
#include "policy/policy.h"
#include "primitives/yugen.h"
#include "script/interpreter.h"
#include "vault/template.h"

namespace {

// The schedule of the second file (rule 5 accepts it: B <= W, Y <= W; step 1 at or above PQREADY).
const int V2_PQREADY = 10, V2_VAULT = 10, V2_YUGEN = 16, V2_STEP1 = 12, V2_STEP2 = 20;

void SetV2Schedule(bool withW)
{
    SelectParams(CBaseChainParams::REGTEST);
    for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_BLOSSOM,
                     Consensus::UPGRADE_HEARTWOOD, Consensus::UPGRADE_CANOPY}) {
        UpdateNetworkUpgradeParameters(idx, 1);
    }
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, V2_PQREADY);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, V2_VAULT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_YUGEN, V2_YUGEN);
    UpdateRegtestPQCoinbaseHeights(V2_STEP1, V2_STEP2);
    UpdateRegtestSaplingNoDepositHeight(withW ? W : Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
}

void ClearV2Schedule()
{
    const int never = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
    UpdateRegtestSaplingNoDepositHeight(never);
    UpdateRegtestPQCoinbaseHeights(never, never);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_YUGEN, never);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, never);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, never);
    RegtestDeactivateCanopy();
}

class SaplingNoDepositV2 : public ::testing::Test {
protected:
    void SetUp() override {
        LoadProofParameters();
        SetV2Schedule(true);
    }
    void TearDown() override {
        ClearV2Schedule();
    }
};

// One case of the second file: the transaction's bytes and what each line is expected to say.
struct V2Case {
    std::string name;
    std::string note;
    std::string hex;
    bool coinbase;
    bool parsesYcashd;
    bool parsesKogany;
    // The verdict at W - 1, W and W + 1 (both lines), with W and without it, and each line's reason.
    std::array<bool, 3> valid;
    std::array<bool, 3> validWithoutW;
    std::array<std::string, 3> ycashd;
    std::array<std::string, 3> kogany;
    CAmount unparsedVb = 0;    // the valueBalance field of a case no parser accepts
};

std::string HexOf(const CMutableTransaction& m) { return EncodeHexTx(CTransaction(m)); }

/** A failed step of the case builder is an exception, not an abort. */
void Require(bool ok) { if (!ok) throw std::logic_error("a vector case could not be built as described"); }

// A post-quantum-owned YED vault coin and its owner's spend (selector 2, from ownerHeight on).
const CAmount VAULT_VALUE = 50000;

CPQKey VaultOwnerKey()
{
    CPQKey key;
    Require(key.Set(pq::SCHEME_SLH_DSA_SHA2_128S, CPQKey::Secret(pq::SeedSize(pq::SCHEME_SLH_DSA_SHA2_128S), 0x41)));
    return key;
}

CScript OwnedVaultScript()
{
    vault::VaultParams vp;
    vp.tag = {'Y', 'E', 'D', 0};
    vp.cancelSetId = uint256S("c1");
    vp.delay = 144;
    vp.setId = uint256S("5e");
    vp.ownerHeight = V2_VAULT;
    vp.owner = VaultOwnerKey().GetID();
    vp.appHeight = 0;
    const CScript spk = vault::BuildVault(vp);
    Require(!spk.empty());
    return spk;
}

/** Input 0 of `tx`, against OwnedVaultScript() and VAULT_VALUE: the script as a block at W - 1 runs it. */
bool VaultSpendVerifies(const CTransaction& tx)
{
    const CScript spk = OwnedVaultScript();
    const PrecomputedTransactionData txdata(tx, {CTxOut(VAULT_VALUE, spk)});
    TransactionSignatureChecker checker(&tx, txdata, 0, VAULT_VALUE);
    ScriptError err;
    return VerifyScript(tx.vin[0].scriptSig, spk, STANDARD_SCRIPT_VERIFY_FLAGS | GetVaultScriptFlags(W - 1, Params().GetConsensus()), checker,
                        CurrentEpochBranchId(W - 1, Params().GetConsensus()), &err);
}

/** Signs input 0 of `unsignedTx` (an input of OwnedVaultScript()) with the owner's key. */
CTransaction SignVaultSpend(const CTransaction& unsignedTx)
{
    const CScript spk = OwnedVaultScript();
    const CPQKey key = VaultOwnerKey();
    const PrecomputedTransactionData txdata(unsignedTx, {CTxOut(VAULT_VALUE, spk)});
    const uint256 sighash = SignatureHash(spk, unsignedTx, 0, SIGHASH_ALL, VAULT_VALUE,
                                          CurrentEpochBranchId(W - 1, Params().GetConsensus()), txdata);
    std::vector<unsigned char> sig;
    Require(key.Sign(sighash, sig));
    sig.push_back(SIGHASH_ALL);
    CScript ss;
    auto push = [&](const std::vector<unsigned char>& data) {
        for (size_t i = 0; i < data.size(); i += pq::MAX_CHUNK)
            ss << std::vector<unsigned char>(data.begin() + i, data.begin() + std::min(data.size(), i + pq::MAX_CHUNK));
        ss << (int64_t)((data.size() + pq::MAX_CHUNK - 1) / pq::MAX_CHUNK);
    };
    push(sig);   // OP_CHECKPQSIG takes the chunks and then their count
    push(key.PubKey());
    ss << (int64_t)vault::SEL_OWNER;
    CMutableTransaction m(unsignedTx);
    m.vin[0].scriptSig = ss;
    const CTransaction tx(m);
    Require(VaultSpendVerifies(tx));
    return tx;
}

std::vector<V2Case> BuildV2Cases()
{
    CBasicKeyStore keystore;
    CKey tsk = AddTestCKeyToKeyStore(keystore);
    const CScript tscript = GetScriptForDestination(tsk.GetPubKey().GetID());
    auto sk = GetTestMasterSaplingSpendingKey();
    auto extfvk = sk.ToXFVK();
    auto pa = extfvk.DefaultAddress();
    auto ovk = extfvk.fvk.ovk;
    const int h = W - 1;   // every transaction is built (and signed) for the block at W - 1
    const std::string ND = "bad-txns-sapling-no-deposit";
    std::vector<V2Case> cases;

    // 1. A coinbase with a Sapling output (decryptable under the all-zero ovk, ZIP 212 as Canopy asks).
    auto coinbaseWithSapling = [&](CAmount value) {
        auto anchor = SaplingMerkleTree::empty_root().GetRawBytes();
        auto builder = sapling::new_builder(*Params().RustNetwork(), h, anchor, true);
        builder->add_recipient(uint256().GetRawBytes(), pa.GetRawBytes(), value, libzcash::Memo::ToBytes(std::nullopt));
        CMutableTransaction m;
        m.fOverwintered = true;
        m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
        m.nVersion = SAPLING_TX_VERSION;
        m.vin.resize(1);
        m.vin[0].prevout.SetNull();
        m.vin[0].scriptSig = CScript() << h << OP_0;
        m.vout.push_back(CTxOut(500000, tscript));
        m.nExpiryHeight = 0;
        m.saplingBundle = sapling::apply_bundle_signatures(sapling::build_bundle(std::move(builder)), {});
        return HexOf(m);
    };
    {
        cases.push_back({"coinbase-sapling-output",
            "coinbase: transparent 500000 + Sapling 100000 (all-zero ovk); a block's transaction only. The binding "
            "signature is not over the sighash (no check here reads it)",
            coinbaseWithSapling(100000), true, true, true,
            {true, false, false}, {true, false, false},
            {"", "bad-cb-pq-only-shielded-output", "bad-cb-pq-only-shielded-output"},
            {"", "CoinbaseHasShieldedOutputPqStep2", "CoinbaseHasShieldedOutputPqStep2"}});
    }

    // A deposit, for its Sapling bundle (Yugen case) and as a model.
    CTransaction deposit;
    {
        auto b = TransactionBuilder(Params(), h, std::nullopt, SaplingMerkleTree::empty_root(), &keystore);
        b.AddTransparentInput(COutPoint(uint256S("b201"), 0), tscript, 50000);
        b.AddSaplingOutput(ovk, pa, 40000, {});
        b.SetFee(10000);
        deposit = b.Build().GetTxOrThrow();
    }

    // 2. A Yugen-group v4 transaction (an honest leaf: no transparent part, LEAFFEE, anchor slot of
    //    height 16) carrying a deposit's Sapling bundle (vb < 0). Below W the Yugen envelope refuses it
    //    (no Sapling part); from W this rule comes first on both lines.
    auto yugenWithSapling = [&](const CTransaction& from) {
        std::vector<unsigned char> t(yugen::FIXED_LEN, 0);
        t[1] = (V2_YUGEN / 16) & 0xff;
        t[2] = yugen::LEAFFEE;
        t[4] = 1;
        CMutableTransaction m;
        m.fOverwintered = true;
        m.nVersion = SAPLING_TX_VERSION;
        m.nVersionGroupId = YUGEN_VERSION_GROUP_ID;
        m.yugen.transfer = t;
        m.yugen.proofA.assign(100, 1);
        m.yugen.proofB.assign(100, 2);
        m.nLockTime = 0;
        m.nExpiryHeight = V2_YUGEN + yugen::ANCHOR_WINDOW;
        m.saplingBundle = CMutableTransaction(from).saplingBundle;
        return HexOf(m);
    };
    {
        cases.push_back({"yugen-group-sapling-deposit",
            "Yugen leaf (version group 59474e47) carrying a Sapling bundle of one output 40000 (vb -40000); "
            "the bundle is a deposit's, so its binding signature is not over this transaction",
            yugenWithSapling(deposit), false, true, true,
            {false, false, false}, {false, false, false},
            {"bad-yugen-tx-shielded-parts", ND, ND},
            {"bad-yugen-tx-shielded-parts", "SaplingNoDeposit", "SaplingNoDeposit"}});
    }

    // A YED vault output (the vault template, tag YED\0, a post-quantum owner).
    vault::VaultParams vp;
    vp.tag = {'Y', 'E', 'D', 0};
    vp.cancelSetId = uint256S("c1");
    vp.delay = 144;
    vp.setId = uint256S("5e");
    vp.ownerHeight = 1000;
    vp.owner = CPQKeyID(0x01, uint256S("0a"));
    vp.appHeight = 0;
    const CScript vaultSpk = vault::BuildVault(vp);
    assert(!vaultSpk.empty());

    // 3. A vault/YED transaction that also deposits into Sapling (vb < 0).
    {
        auto b = TransactionBuilder(Params(), h, std::nullopt, SaplingMerkleTree::empty_root(), &keystore);
        b.AddTransparentInput(COutPoint(uint256S("b203"), 0), tscript, 50000);
        b.AddTransparentOutput(vaultSpk, 10000);
        b.AddSaplingOutput(ovk, pa, 30000, {});
        b.SetFee(10000);
        cases.push_back({"vault-yed-deposit",
            "transparent 50000 -> YED vault 10000 + Sapling 30000, fee 10000 (vb -30000)",
            EncodeHexTx(b.Build().GetTxOrThrow()), false, true, true,
            {true, false, false}, {true, true, true},
            {"", ND, ND}, {"", "SaplingNoDeposit", "SaplingNoDeposit"}});
    }

    // 4. A vault/YED transaction funded from Sapling with Sapling change (vb > 0).
    {
        auto note = GetTestSaplingNote(pa, 40000);
        auto b = TransactionBuilder(Params(), h, std::nullopt, note.tree.root(), nullptr);
        b.AddSaplingSpend(sk, note.note, note.tree.witness());
        b.AddTransparentOutput(vaultSpk, 10000);
        b.SendChangeTo(pa, ovk);
        b.SetFee(1000);
        cases.push_back({"vault-yed-from-sapling",
            "Sapling 40000 -> YED vault 10000 + Sapling change 29000, fee 1000 (vb +11000)",
            EncodeHexTx(b.Build().GetTxOrThrow()), false, true, true,
            {true, true, true}, {true, true, true}, {"", "", ""}, {"", "", ""}});
    }

    // 5. vb != 0 with no Sapling spend and no Sapling output: a transparent transaction whose
    //    valueBalance field is -10000. Both lines refuse to parse it (protocol §7.1: the field MUST be 0
    //    then): ycashd's Sapling bundle parser before CheckTransaction's bad-txns-valuebalance-nonzero
    //    could see it, kogany's with BadTransactionBalance. Invalid at every height. Its twin with +10000
    //    is case 14.
    V2Case positiveNoParts;
    {
        auto b = TransactionBuilder(Params(), h, std::nullopt, SaplingMerkleTree::empty_root(), &keystore);
        b.AddTransparentInput(COutPoint(uint256S("b205"), 0), tscript, 50000);
        b.AddTransparentOutput(tsk.GetPubKey().GetID(), 40000);
        b.SetFee(10000);
        std::string hex = EncodeHexTx(b.Build().GetTxOrThrow());
        // The v4 tail: valueBalance (8 bytes), nSpendsSapling, nOutputsSapling, nJoinSplit (one byte each, 0).
        const std::string tail = "0000000000000000" "000000";
        assert(hex.size() > tail.size() && hex.compare(hex.size() - tail.size(), tail.size(), tail) == 0);
        hex.replace(hex.size() - tail.size(), 16, "f0d8ffffffffffff");   // -10000, little-endian
        const std::string vbnz = "parse:nonzero valueBalanceSapling has no sources or sinks";
        const std::string parse = "parse:BadTransactionBalance";
        cases.push_back({"vb-nonzero-no-sapling-parts",
            "transparent 50000 -> transparent 40000, fee 10000, with valueBalance -10000 and no Sapling spend or output",
            hex, false, false, false,
            {false, false, false}, {false, false, false},
            {vbnz, vbnz, vbnz}, {parse, parse, parse}, -10000});
        hex.replace(hex.size() - tail.size(), 16, "1027000000000000");   // +10000
        positiveNoParts = {"vb-positive-no-sapling-parts",
            "transparent 50000 -> transparent 40000, fee 10000, with valueBalance +10000 and no Sapling spend or output",
            hex, false, false, false,
            {false, false, false}, {false, false, false},
            {vbnz, vbnz, vbnz}, {parse, parse, parse}, 10000};
    }

    // 6. vb exactly 0 with a Sapling output and no Sapling spend (an output of value 0).
    {
        auto b = TransactionBuilder(Params(), h, std::nullopt, SaplingMerkleTree::empty_root(), &keystore);
        b.AddTransparentInput(COutPoint(uint256S("b206"), 0), tscript, 50000);
        b.AddTransparentOutput(tsk.GetPubKey().GetID(), 40000);
        b.AddSaplingOutput(ovk, pa, 0, {});
        b.SetFee(10000);
        cases.push_back({"vb-zero-outputs-no-spends",
            "transparent 50000 -> transparent 40000 + Sapling 0, fee 10000 (vb 0, no Sapling spend)",
            EncodeHexTx(b.Build().GetTxOrThrow()), false, true, true,
            {true, true, true}, {true, true, true}, {"", "", ""}, {"", "", ""}});
    }

    // 7. A coinbase whose Sapling output has value 0 (vb 0): this rule alone passes it, the PQREADY
    //    coinbase rule refuses any Sapling output from step 2 (= W here), with W or without it.
    cases.push_back({"coinbase-sapling-zero-output",
        "coinbase: transparent 500000 + Sapling 0 (all-zero ovk), vb 0; a block's transaction only. The binding "
        "signature is not over the sighash (no check here reads it)",
        coinbaseWithSapling(0), true, true, true,
        {true, false, false}, {true, false, false},
        {"", "bad-cb-pq-only-shielded-output", "bad-cb-pq-only-shielded-output"},
        {"", "CoinbaseHasShieldedOutputPqStep2", "CoinbaseHasShieldedOutputPqStep2"}});

    // 8. A JoinSplit whose vpub_new funds a Sapling output: Sprout to Sapling is a deposit like any other.
    {
        auto sproutSk = libzcash::SproutSpendingKey::random();
        auto wtx = GetValidSproutReceive(sproutSk, 40000, true);
        auto note = GetSproutNote(sproutSk, wtx, 0, 1);
        SproutMerkleTree tree;
        for (int i = 0; i < ZC_NUM_JS_OUTPUTS; i++) tree.append(wtx.vJoinSplit[0].commitments[i]);
        TransactionBuilderCoinsViewDB fakeDB;
        fakeDB.sproutTrees.insert({tree.root(), tree});
        CCoinsViewCache view(&fakeDB);
        auto b = TransactionBuilder(Params(), h, std::nullopt, SaplingMerkleTree::empty_root(), nullptr, &view);
        b.AddSproutInput(sproutSk, note, tree.witness());
        b.AddSaplingOutput(ovk, pa, 30000, {});
        b.SetFee(10000);
        const CTransaction tx = b.Build().GetTxOrThrow();
        Require(tx.vin.empty() && tx.vout.empty() && !tx.vJoinSplit.empty() && tx.vJoinSplit.back().vpub_new == 40000);
        for (const JSDescription& js : tx.vJoinSplit) Require(js.vpub_old == 0);
        cases.push_back({"joinsplit-vpub-new-to-sapling",
            "Sprout 40000 (vpub_new) -> Sapling 30000, fee 10000 (vb -30000), no transparent part",
            EncodeHexTx(tx), false, true, true,
            {true, false, false}, {true, true, true},
            {"", ND, ND}, {"", "SaplingNoDeposit", "SaplingNoDeposit"}});
    }

    // 9. vpub_old > 0 and a Sapling deposit together: both lines test Canopy's closed Sprout pool first.
    {
        auto b = TransactionBuilder(Params(), h, std::nullopt, SaplingMerkleTree::empty_root(), &keystore);
        b.AddTransparentInput(COutPoint(uint256S("b209"), 0), tscript, 50000);
        b.AddSproutOutput(libzcash::SproutSpendingKey::random().address(), 10000, std::nullopt);
        b.AddSaplingOutput(ovk, pa, 30000, {});
        b.SetFee(10000);
        const CTransaction tx = b.Build().GetTxOrThrow();
        Require(tx.vJoinSplit.size() == 1 && tx.vJoinSplit[0].vpub_old == 10000 && tx.vJoinSplit[0].vpub_new == 0);
        const std::string yc = "bad-txns-vpub_old-nonzero", kg = "DisabledAddToSproutPool";
        cases.push_back({"joinsplit-vpub-old-and-deposit",
            "transparent 50000 -> Sprout 10000 (vpub_old) + Sapling 30000, fee 10000 (vb -30000): refused from Canopy "
            "for vpub_old, which both lines test before this rule",
            EncodeHexTx(tx), false, true, true,
            {false, false, false}, {false, false, false}, {yc, yc, yc}, {kg, kg, kg}});
    }

    // 10, 11. A Yugen group with a Sapling part and vb = 0 or vb > 0: this rule passes it, so the envelope's
    //         reason (no Sapling part) stands at every height.
    {
        const std::string parts = "bad-yugen-tx-shielded-parts";
        auto note = GetTestSaplingNote(pa, 40000);
        auto b = TransactionBuilder(Params(), h, std::nullopt, note.tree.root(), &keystore);
        b.AddSaplingSpend(sk, note.note, note.tree.witness());
        b.AddTransparentInput(COutPoint(uint256S("b210"), 0), tscript, 10000);
        b.AddSaplingOutput(ovk, pa, 40000, {});
        b.SetFee(10000);
        cases.push_back({"yugen-group-sapling-vb-zero",
            "Yugen leaf (version group 59474e47) carrying a Sapling bundle of a spend and an output of 40000 (vb 0); "
            "the bundle's signatures are not over this transaction",
            yugenWithSapling(b.Build().GetTxOrThrow()), false, true, true,
            {false, false, false}, {false, false, false}, {parts, parts, parts}, {parts, parts, parts}});
    }
    {
        const std::string parts = "bad-yugen-tx-shielded-parts";
        auto note = GetTestSaplingNote(pa, 40000);
        auto b = TransactionBuilder(Params(), h, std::nullopt, note.tree.root(), nullptr);
        b.AddSaplingSpend(sk, note.note, note.tree.witness());
        b.AddTransparentOutput(tsk.GetPubKey().GetID(), 10000);
        b.SendChangeTo(pa, ovk);
        b.SetFee(1000);
        cases.push_back({"yugen-group-sapling-withdraw",
            "Yugen leaf (version group 59474e47) carrying a withdrawal's Sapling bundle, a spend of 40000 and change "
            "of 29000 (vb +11000); the bundle's signatures are not over this transaction",
            yugenWithSapling(b.Build().GetTxOrThrow()), false, true, true,
            {false, false, false}, {false, false, false}, {parts, parts, parts}, {parts, parts, parts}});
    }

    // 12, 13. Real spends of a YED vault coin by its post-quantum owner (the script verifies), into Sapling and
    //         to a transparent address.
    auto vaultSpend = [&](const char* prevout, bool toSapling) {
        // Built by hand: the owner's branch needs nLockTime, which the binding signature covers too.
        CMutableTransaction m = CreateNewContextualCMutableTransaction(Params().GetConsensus(), h, false);
        m.nLockTime = V2_VAULT;
        m.vin.push_back(CTxIn(COutPoint(uint256S(prevout), 0), CScript(), 0xFFFFFFFE));
        auto builder = sapling::new_builder(*Params().RustNetwork(), h, SaplingMerkleTree::empty_root().GetRawBytes(), false);
        if (toSapling) builder->add_recipient(ovk.GetRawBytes(), pa.GetRawBytes(), 40000, libzcash::Memo::ToBytes(std::nullopt));
        else m.vout.push_back(CTxOut(40000, tscript));
        auto bundle = sapling::build_bundle(std::move(builder));
        const uint256 sighash = ProduceShieldedSignatureHash(CurrentEpochBranchId(h, Params().GetConsensus()), m,
            {CTxOut(VAULT_VALUE, OwnedVaultScript())}, *bundle, std::nullopt);
        m.saplingBundle = sapling::apply_bundle_signatures(std::move(bundle), sighash.GetRawBytes());
        return EncodeHexTx(SignVaultSpend(CTransaction(m)));
    };
    cases.push_back({"vault-spend-to-sapling",
        "YED vault coin of 50000, spent by its post-quantum owner (selector 2) -> Sapling 40000, fee 10000 (vb -40000)",
        vaultSpend("b212", true), false, true, true,
        {true, false, false}, {true, true, true},
        {"", ND, ND}, {"", "SaplingNoDeposit", "SaplingNoDeposit"}});
    cases.push_back({"vault-spend-to-transparent",
        "YED vault coin of 50000, spent by its post-quantum owner (selector 2) -> transparent 40000, fee 10000: no "
        "Sapling part",
        vaultSpend("b213", false), false, true, true,
        {true, true, true}, {true, true, true}, {"", "", ""}, {"", "", ""}});

    // 14. Case 5 with a positive field.
    cases.push_back(positiveNoParts);
    return cases;
}

// ycashd's verdict on a vector: the non-contextual checks (CheckTransactionWithoutProofVerification)
// and then ContextualCheckTransaction at `height`; "" when both pass, else the first reject reason.
std::string YcashdVerdict(const CTransaction& tx, int height, bool isMined)
{
    CValidationState s;
    if (!CheckTransactionWithoutProofVerification(tx, s)) return s.GetRejectReason();
    if (!ContextualCheckTransaction(tx, s, Params(), height, isMined)) return s.GetRejectReason();
    return "";
}

} // namespace

// Writes src/test/data/sapling_no_deposit_vectors_2.json; does nothing unless
// SAPLING_NO_DEPOSIT_VECTORS_2_WRITE names the file.
TEST_F(SaplingNoDepositV2, WriteSharedVectors)
{
    const char* path = std::getenv("SAPLING_NO_DEPOSIT_VECTORS_2_WRITE");
    if (path == nullptr) return;
    // The bytes of the cases the file has already.
    std::map<std::string, std::string> kept;
    UniValue old;
    ASSERT_TRUE(old.read(std::string(json_tests::sapling_no_deposit_vectors_2,
                                     json_tests::sapling_no_deposit_vectors_2 + sizeof(json_tests::sapling_no_deposit_vectors_2))));
    for (size_t i = 0; i < old["cases"].size(); i++)
        kept[old["cases"][i]["name"].get_str()] = old["cases"][i]["hex"].get_str();
    UniValue doc(UniValue::VOBJ);
    doc.pushKV("format", "ycash-sapling-no-deposit-vectors-2");
    doc.pushKV("about",
        "Sapling no-deposit (doc/yugen-node.md, cross-line contract rules 1, 4 and 7), the cases "
        "ycash-sapling-no-deposit-vectors-1 cannot hold: a coinbase with a Sapling output, a Yugen-group v4 "
        "transaction, vault/YED transactions, a value balance that is not 0 with no Sapling spend or output, "
        "a value balance of exactly 0 with a Sapling output and no spend, and JoinSplits beside a deposit. The first file stays as it is; this one "
        "adds to it. The schedule is one the start-up refusals (rule 5) accept, so the full transaction checks "
        "run, not the rule alone: on ycashd CheckTransactionWithoutProofVerification and then "
        "ContextualCheckTransaction at the height (in a block, and in the mempool unless the case is a coinbase); "
        "on kogany the parse, for a coinbase the block verifier's PQ coinbase and decryption rules, then the "
        "transaction verifier's quick checks and the Yugen check, in that order. No proof or signature is "
        "verified, and the inputs are not real coins. Each check gives the verdict at noDepositHeight-1, "
        "noDepositHeight and noDepositHeight+1 (the same on both lines), the verdict with the same schedule "
        "and no no-deposit height (validWithoutW), and where a case is invalid each line's first reason "
        "(ycashd: the reject reason, or parse:<the parser's message>; kogany: the TransactionError variant, a Yugen "
        "reject reason, or parse:<the SerializationError>). "
        "parses says whether each line's parser accepts the bytes; valueBalanceSapling, saplingSpends and "
        "saplingOutputs are the fields as serialized.");
    doc.pushKV("network", "regtest");
    UniValue sched(UniValue::VOBJ);
    sched.pushKV("overwinter", 1);
    sched.pushKV("sapling", 1);
    sched.pushKV("blossom", 1);
    sched.pushKV("heartwood", 1);
    sched.pushKV("canopy", 1);
    sched.pushKV("pqready", V2_PQREADY);
    sched.pushKV("vault", V2_VAULT);
    sched.pushKV("yugen", V2_YUGEN);
    sched.pushKV("pqCoinbaseStep1", V2_STEP1);
    sched.pushKV("pqCoinbaseStep2", V2_STEP2);
    sched.pushKV("saplingNoDeposit", W);
    doc.pushKV("schedule", sched);
    doc.pushKV("noDepositHeight", W);
    doc.pushKV("consensusBranchId", strprintf("%08x", CurrentEpochBranchId(W, Params().GetConsensus())));
    UniValue cases(UniValue::VARR);
    for (auto& v : BuildV2Cases()) {
        if (kept.count(v.name)) v.hex = kept[v.name];
        UniValue c(UniValue::VOBJ);
        c.pushKV("name", v.name);
        c.pushKV("note", v.note);
        c.pushKV("hex", v.hex);
        c.pushKV("coinbase", v.coinbase);
        UniValue parses(UniValue::VOBJ);
        parses.pushKV("ycashd", v.parsesYcashd);
        parses.pushKV("kogany", v.parsesKogany);
        c.pushKV("parses", parses);
        if (v.parsesYcashd) {
            CTransaction tx;
            DecodeHexTx(tx, v.hex);
            c.pushKV("valueBalanceSapling", (int64_t)tx.GetValueBalanceSapling());
            c.pushKV("saplingSpends", (int64_t)tx.GetSaplingSpendsCount());
            c.pushKV("saplingOutputs", (int64_t)tx.GetSaplingOutputsCount());
        } else {
            // The fields as serialized (the v4 tail of cases 5 and 14), which no parser returns.
            c.pushKV("valueBalanceSapling", (int64_t)v.unparsedVb);
            c.pushKV("saplingSpends", (int64_t)0);
            c.pushKV("saplingOutputs", (int64_t)0);
        }
        UniValue checks(UniValue::VARR);
        for (int k = 0; k < 3; k++) {
            UniValue o(UniValue::VOBJ);
            o.pushKV("height", W - 1 + k);
            o.pushKV("valid", v.valid[k]);
            o.pushKV("validWithoutW", v.validWithoutW[k]);
            if (!v.valid[k]) {
                UniValue r(UniValue::VOBJ);
                r.pushKV("ycashd", v.ycashd[k]);
                r.pushKV("kogany", v.kogany[k]);
                o.pushKV("reason", r);
            }
            checks.push_back(o);
        }
        c.pushKV("checks", checks);
        cases.push_back(c);
    }
    doc.pushKV("cases", cases);
    std::ofstream out(path);
    out << doc.write(2) << "\n";
    ASSERT_TRUE(out.good()) << path;
}

// The second file: every case decodes (ycashd parses them all), its fields are as recorded, and
// ycashd's verdict and first reason at each height are the file's, in a block and (but for the
// coinbase) in the mempool; without a no-deposit height the verdict is validWithoutW. A field the
// replay does not know is refused, and a parser's message is compared whole.
TEST_F(SaplingNoDepositV2, SharedVectors)
{
    UniValue doc;
    ASSERT_TRUE(doc.read(std::string(json_tests::sapling_no_deposit_vectors_2,
                                     json_tests::sapling_no_deposit_vectors_2 + sizeof(json_tests::sapling_no_deposit_vectors_2))));
    ExpectFields(doc, {"format", "about", "network", "schedule", "noDepositHeight", "consensusBranchId", "cases"}, "the file");
    ExpectFields(doc["schedule"], {"overwinter", "sapling", "blossom", "heartwood", "canopy", "pqready", "vault", "yugen",
                                   "pqCoinbaseStep1", "pqCoinbaseStep2", "saplingNoDeposit"}, "schedule");
    ASSERT_EQ(doc["format"].get_str(), "ycash-sapling-no-deposit-vectors-2");
    ASSERT_EQ(doc["network"].get_str(), "regtest");
    ASSERT_EQ(doc["noDepositHeight"].get_int(), W);
    const UniValue& sched = doc["schedule"];
    const auto& c0 = Params().GetConsensus();
    EXPECT_EQ(sched["pqready"].get_int(), c0.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight);
    EXPECT_EQ(sched["vault"].get_int(), c0.vUpgrades[Consensus::UPGRADE_VAULT].nActivationHeight);
    EXPECT_EQ(sched["yugen"].get_int(), c0.vUpgrades[Consensus::UPGRADE_YUGEN].nActivationHeight);
    EXPECT_EQ(sched["canopy"].get_int(), c0.vUpgrades[Consensus::UPGRADE_CANOPY].nActivationHeight);
    EXPECT_EQ(sched["pqCoinbaseStep1"].get_int(), c0.nPQCoinbaseHeight);
    EXPECT_EQ(sched["pqCoinbaseStep2"].get_int(), c0.nPQCoinbaseOnlyHeight);
    EXPECT_EQ(sched["saplingNoDeposit"].get_int(), c0.nSaplingNoDepositHeight);
    ASSERT_EQ(doc["consensusBranchId"].get_str(), strprintf("%08x", CurrentEpochBranchId(W, c0)));
    const UniValue& cases = doc["cases"];
    std::vector<std::string> names;
    for (size_t i = 0; i < cases.size(); i++) {
        const UniValue& c = cases[i];
        const std::string name = c["name"].get_str();
        names.push_back(name);
        ExpectFields(c, {"name", "note", "hex", "coinbase", "parses", "valueBalanceSapling", "saplingSpends",
                         "saplingOutputs", "checks"}, name);
        ExpectFields(c["parses"], {"ycashd", "kogany"}, name);
        const UniValue& checks = c["checks"];
        ASSERT_EQ(checks.size(), 3u) << name;
        for (size_t k = 0; k < checks.size(); k++) {
            std::set<std::string> fields{"height", "valid", "validWithoutW"};
            if (!checks[k]["valid"].get_bool()) {
                fields.insert("reason");
                ExpectFields(checks[k]["reason"], {"ycashd", "kogany"}, name);
            }
            ExpectFields(checks[k], fields, name);
        }
        CTransaction tx;
        if (!c["parses"]["ycashd"].get_bool()) {
            // Refused at parse: every check is invalid with the parser's message.
            std::string what;
            try { DecodeHexTx(tx, c["hex"].get_str()); } catch (const std::exception& e) { what = e.what(); }
            for (size_t k = 0; k < checks.size(); k++) {
                EXPECT_FALSE(checks[k]["valid"].get_bool()) << name;
                EXPECT_FALSE(checks[k]["validWithoutW"].get_bool()) << name;
                const std::string want = checks[k]["reason"]["ycashd"].get_str();
                ASSERT_EQ(want.rfind("parse:", 0), 0u) << name;
                // The whole text, as the bundle reader throws it (the standard library adds its own suffix).
                EXPECT_EQ(what, std::ios_base::failure("Failed to parse v4 Sapling bundle: " + want.substr(6)).what()) << name;
            }
            continue;
        }
        ASSERT_NO_THROW(DecodeHexTx(tx, c["hex"].get_str())) << name;
        EXPECT_EQ(EncodeHexTx(tx), c["hex"].get_str()) << name;
        EXPECT_EQ(tx.IsCoinBase(), c["coinbase"].get_bool()) << name;
        EXPECT_EQ(tx.GetValueBalanceSapling(), c["valueBalanceSapling"].get_int64()) << name;
        EXPECT_EQ((int64_t)tx.GetSaplingSpendsCount(), c["saplingSpends"].get_int64()) << name;
        EXPECT_EQ((int64_t)tx.GetSaplingOutputsCount(), c["saplingOutputs"].get_int64()) << name;
        if (name.rfind("vault-spend-", 0) == 0) EXPECT_TRUE(VaultSpendVerifies(tx)) << name;   // a real spend
        for (bool withW : {true, false}) {
            SetV2Schedule(withW);
            for (size_t k = 0; k < checks.size(); k++) {
                const int h = checks[k]["height"].get_int();
                ASSERT_EQ(h, W - 1 + (int)k) << name;
                const bool valid = checks[k][withW ? "valid" : "validWithoutW"].get_bool();
                std::vector<bool> contexts{true};
                if (!tx.IsCoinBase()) contexts.push_back(false);
                for (bool isMined : contexts) {
                    const std::string got = YcashdVerdict(tx, h, isMined);
                    EXPECT_EQ(got.empty(), valid) << name << " " << h << (withW ? "" : " (no W)") << " " << got;
                    if (withW && !valid) EXPECT_EQ(got, checks[k]["reason"]["ycashd"].get_str()) << name << " " << h;
                }
            }
        }
        SetV2Schedule(true);
    }
    EXPECT_EQ(names, (std::vector<std::string>{
        "coinbase-sapling-output", "yugen-group-sapling-deposit", "vault-yed-deposit",
        "vault-yed-from-sapling", "vb-nonzero-no-sapling-parts", "vb-zero-outputs-no-spends",
        "coinbase-sapling-zero-output", "joinsplit-vpub-new-to-sapling", "joinsplit-vpub-old-and-deposit",
        "yugen-group-sapling-vb-zero", "yugen-group-sapling-withdraw", "vault-spend-to-sapling",
        "vault-spend-to-transparent", "vb-positive-no-sapling-parts"}));
}
