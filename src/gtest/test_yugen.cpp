// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Yugen format (doc/yugen-node.md): the spec's transfer vectors decode or are refused as the
// reference does, and a Yugen transaction round-trips byte for byte.

#include <gtest/gtest.h>

#include "hash.h"
#include "primitives/transaction.h"
#include "primitives/yugen.h"
#include "consensus/validation.h"
#include "yugen/leaf.h"
#include "streams.h"
#include "util/strencodings.h"
#include "version.h"

#include <univalue.h>

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <sstream>

// The spec vector files come from the environment (YUGEN_TRANSFER_VECTORS, YUGEN_BUNDLE_VECTORS,
// YUGEN_SAFETY_VECTORS). Without them a vector test is skipped; with YUGEN_VECTORS_REQUIRED set (CI) it
// fails instead, so that a run cannot pass with the vectors silently unread.
#define YUGEN_VECTORS_MISSING(msg) \
    do { \
        if (std::getenv("YUGEN_VECTORS_REQUIRED")) FAIL() << msg << " (YUGEN_VECTORS_REQUIRED is set)"; \
        else GTEST_SKIP() << msg; \
    } while (0)

TEST(Yugen, TransferVectors) {
    const char* path = std::getenv("YUGEN_TRANSFER_VECTORS");   // yugen-spec d25a89c vectors/transfer.json
    if (!path) YUGEN_VECTORS_MISSING("YUGEN_TRANSFER_VECTORS not set");
    std::ifstream f(path);
    std::stringstream ss; ss << f.rdbuf();
    UniValue doc;
    ASSERT_TRUE(doc.read(ss.str()));
    const UniValue& v = doc["vectors"];
    int accepted = 0, refused = 0;
    for (size_t i = 0; i < v.size(); i++) {
        const std::string kind = v[i]["kind"].get_str();
        if (kind == "transfer-hash-binds-48") continue;
        auto bytes = ParseHex(v[i]["encoding"].get_str());
        std::string why;
        auto t = yugen::Decode(bytes, why);
        if (kind == "decode-reject") {
            EXPECT_FALSE(t.has_value()) << v[i]["name"].get_str();
            refused++;
        } else {
            ASSERT_TRUE(t.has_value()) << kind << " " << why;
            if (v[i].exists("fee")) EXPECT_EQ(std::to_string(t->Fee()), v[i]["fee"].get_str());
            accepted++;
        }
    }
    EXPECT_EQ(accepted, 13);
    EXPECT_EQ(refused, 16);
}

TEST(Yugen, TransactionRoundTrip) {
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.nVersionGroupId = YUGEN_VERSION_GROUP_ID;
    mtx.nExpiryHeight = 0;
    mtx.yugen.transfer.assign(232, 7);
    mtx.yugen.proofA.assign(1000, 1);
    mtx.yugen.proofB.assign(70000, 2);
    CDataStream s1(SER_NETWORK, PROTOCOL_VERSION);
    s1 << mtx;
    std::vector<unsigned char> b1(s1.begin(), s1.end());
    CTransaction tx;
    s1 >> tx;
    EXPECT_EQ(tx.yugen.transfer, mtx.yugen.transfer);
    EXPECT_EQ(tx.yugen.proofB.size(), 70000u);
    CDataStream s2(SER_NETWORK, PROTOCOL_VERSION);
    s2 << tx;
    EXPECT_EQ(std::vector<unsigned char>(s2.begin(), s2.end()), b1);
    // A Sapling v4 transaction carries no Yugen field.
    mtx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    CDataStream s3(SER_NETWORK, PROTOCOL_VERSION);
    s3 << mtx;
    EXPECT_EQ(s3.size() + 1 + 232 + 3 + 1000 + 5 + 70000, b1.size());
}

TEST(Yugen, ResolveAnchor) {
    // Activation 4096 as in the reference; block 4100 may use 4096 only.
    EXPECT_EQ(yugen::ResolveAnchor((4096 / 16) & 0xff, 4100, 4096), 4096);
    EXPECT_EQ(yugen::ResolveAnchor((4096 / 16) & 0xff, 4096, 4096), -1);   // h - ha >= 1
    EXPECT_EQ(yugen::ResolveAnchor((4112 / 16) & 0xff, 4200, 4096), 4112);
    EXPECT_EQ(yugen::ResolveAnchor((4096 / 16) & 0xff, 4096 + 97, 4096), -1);   // window 96
}

// Review M-4, decision N-D7: the txid does not cover the proofs; it covers the transfer.
TEST(Yugen, TxidExcludesProofs) {
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.nVersionGroupId = YUGEN_VERSION_GROUP_ID;
    mtx.yugen.transfer.assign(232, 7);
    mtx.yugen.proofA.assign(1000, 1);
    mtx.yugen.proofB.assign(70000, 2);
    CTransaction a(mtx);
    mtx.yugen.proofB.assign(69999, 3);
    CTransaction b(mtx);
    EXPECT_EQ(a.GetHash(), b.GetHash());
    mtx.yugen.proofA.clear();
    mtx.yugen.proofB.clear();
    CTransaction c(mtx);   // the bundle form: the hash of the whole serialization, as before
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << c;
    EXPECT_EQ(c.GetHash(), Hash(ss.begin(), ss.end()));
    EXPECT_EQ(a.GetHash(), c.GetHash());
    mtx.yugen.transfer[5] ^= 1;
    CTransaction d(mtx);
    EXPECT_NE(d.GetHash(), c.GetHash());
}

// A leaf transaction with flag VB and value balance vb (proofs of one byte each), outputs of these values.
static CMutableTransaction LeafWithVb(int64_t vb, const std::vector<CAmount>& outs)
{
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.nVersionGroupId = YUGEN_VERSION_GROUP_ID;
    std::vector<unsigned char> b(yugen::FIXED_LEN, 0);
    b[2] = yugen::VB | yugen::LEAFFEE;
    b[4] = 1;   // nf_1 != nf_2
    uint64_t u = (uint64_t)vb;
    for (int i = 0; i < 8; i++) b.push_back((u >> (8 * i)) & 0xff);
    mtx.yugen.transfer = b;
    mtx.yugen.proofA.assign(1, 1);
    mtx.yugen.proofB.assign(1, 2);
    for (CAmount v : outs) mtx.vout.push_back(CTxOut(v, CScript() << OP_TRUE));
    return mtx;
}

// Review L-3: |vb| + fee beyond MAX_MONEY is refused by structure, before any value sum.
TEST(Yugen, ValueBalanceRange) {
    auto make = [](int64_t vb) { return CTransaction(LeafWithVb(vb, vb > 0 ? std::vector<CAmount>{vb} : std::vector<CAmount>{})); };
    const int64_t fee = yugen::BASE_FEE + yugen::LEAF_PROOF_FEE;
    CValidationState s1, s2, s3;
    EXPECT_FALSE(yugen::CheckLeafTransferStructure(make(MAX_MONEY), s1));
    EXPECT_EQ(s1.GetRejectReason(), "bad-yugen-vb-range");
    EXPECT_FALSE(yugen::CheckLeafTransferStructure(make(-MAX_MONEY), s2));
    EXPECT_EQ(s2.GetRejectReason(), "bad-yugen-vb-range");
    EXPECT_TRUE(yugen::CheckLeafTransferStructure(make(MAX_MONEY - fee), s3)) << s3.GetRejectReason();
}

// §7.9 rule 1b (SPEC-219; the lead architect, 2026-11-29): a leaf withdrawal's outputs sum to exactly
// value_balance and it has no transparent input, so its transaction's fee is exactly the declared
// fee, as a bundled withdrawal's (one shape for both). A verdict
// (DoS 100, the fields are in the txid) in a block and in the pool (both run ContextualCheckTransaction).
TEST(Yugen, LeafWithdrawalOutputsSumToValueBalance) {
    const CAmount vb = 200 * COIN;
    auto reason = [](const CMutableTransaction& m, int* dos = nullptr, bool* corruption = nullptr) {
        CValidationState st;
        st.SetMerkleRootChecked(); st.SetBlockCommitmentsChecked();   // in a block whose body is pinned
        if (yugen::CheckLeafTransferStructure(CTransaction(m), st)) return std::string("ok");
        if (dos) st.IsInvalid(*dos);
        if (corruption) *corruption = st.CorruptionPossible();
        return st.GetRejectReason();
    };
    EXPECT_EQ(reason(LeafWithVb(vb, {vb})), "ok");                          // exact
    EXPECT_EQ(reason(LeafWithVb(vb, {150 * COIN, 50 * COIN})), "ok");       // exact over two outputs
    EXPECT_EQ(reason(LeafWithVb(vb, {vb - 1, 0})), "bad-yugen-leaf-withdrawal-outputs");   // surplus of 1 zat
    int dos = 0;
    bool corruption = true;
    EXPECT_EQ(reason(LeafWithVb(vb, {COIN}), &dos, &corruption), "bad-yugen-leaf-withdrawal-outputs");   // 199 YEC surplus
    EXPECT_EQ(dos, 100);
    EXPECT_FALSE(corruption);
    EXPECT_EQ(reason(LeafWithVb(vb, {})), "bad-yugen-leaf-withdrawal-outputs");        // no output (rule 1a allows it with VB)
    EXPECT_EQ(reason(LeafWithVb(vb, {vb + 1})), "bad-yugen-leaf-withdrawal-outputs");   // above vb (within the fee)
    EXPECT_EQ(reason(LeafWithVb(vb, {MAX_MONEY, MAX_MONEY})), "bad-yugen-leaf-withdrawal-outputs");   // sum above MAX_MONEY
    CMutableTransaction withInput = LeafWithVb(vb, {vb});
    withInput.vin.resize(1);
    withInput.vin[0].prevout = COutPoint(uint256S("05"), 0);
    EXPECT_EQ(reason(withInput, &dos), "bad-yugen-leaf-withdrawal-inputs");   // its value would be fee only
    EXPECT_EQ(dos, 100);
    // A deposit (vb < 0) keeps its transparent inputs and change; the rule reads withdrawals only.
    CMutableTransaction deposit = LeafWithVb(-vb, {COIN});
    deposit.vin.resize(1);
    deposit.vin[0].prevout = COutPoint(uint256S("05"), 0);
    EXPECT_EQ(reason(deposit), "ok");
    // The fee of an exact withdrawal is the declared fee: vb + fee in (GetShieldedValueIn), vb out.
    const CTransaction exact(LeafWithVb(vb, {vb}));
    EXPECT_EQ(exact.GetShieldedValueIn() - exact.GetValueOut(), (CAmount)exact.GetYugenTransfer()->Fee());
}

// §7.9 rule 1c (SPEC-220; the lead architect, 2026-11-29): a leaf deposit's transparent inputs are exactly
// its outputs plus the deposited amount vb_in, as rule B1 for a bundled deposit, so its transaction's fee is
// the declared fee. Before it, a deposit with vb_in below the fee took fee - vb_in to its change (the pool
// paid it, unclassified), and any deposit could route its fee into its own change. A verdict (DoS 100), in
// Consensus::CheckTxInputs, which blocks and the pool both run.
#include "coins.h"
#include "main.h"
TEST(Yugen, LeafDepositInputsAreOutputsPlusDeposit) {
    const CAmount fee = yugen::BASE_FEE + yugen::LEAF_PROOF_FEE;
    auto reason = [](const CMutableTransaction& m, CAmount in, int* dos = nullptr) {
        CValidationState st;
        if (yugen::CheckLeafDepositBalance(CTransaction(m), in, st)) return std::string("ok");
        if (dos) st.IsInvalid(*dos);
        return st.GetRejectReason();
    };
    const CAmount d = 5 * COIN;
    EXPECT_EQ(reason(LeafWithVb(-d, {}), d), "ok");                          // no change
    EXPECT_EQ(reason(LeafWithVb(-d, {COIN}), d + COIN), "ok");               // change
    EXPECT_EQ(reason(LeafWithVb(-d, {COIN - fee}), d + COIN), "bad-yugen-leaf-deposit-balance");   // fee into change
    int dos = 0;
    EXPECT_EQ(reason(LeafWithVb(-d, {COIN}), d + COIN + 1, &dos), "bad-yugen-leaf-deposit-balance");   // surplus to the miner
    EXPECT_EQ(dos, 100);
    EXPECT_EQ(reason(LeafWithVb(-d, {COIN + 1}), d + COIN), "bad-yugen-leaf-deposit-balance");   // short
    // vb_in below the fee: before the rule, fee - vb_in reached the change.
    const CAmount small = 100000;
    ASSERT_LT(small, fee);
    EXPECT_EQ(reason(LeafWithVb(-small, {COIN - small}), COIN), "ok");
    EXPECT_EQ(reason(LeafWithVb(-small, {COIN - small + (fee - small)}), COIN), "bad-yugen-leaf-deposit-balance");
    // Withdrawals and transfers without VB are rule 1b's and 1a's.
    EXPECT_EQ(reason(LeafWithVb(d, {d}), 0), "ok");
    // Through Consensus::CheckTxInputs, with the input coin in a view: the fee is the declared fee exactly.
    SelectParams(CBaseChainParams::REGTEST);
    CCoinsViewDummy base;
    CCoinsViewCache view(&base);
    const uint256 prev = uint256S("0a");
    {
        CCoinsModifier c = view.ModifyCoins(prev);
        c->vout.resize(1);
        c->vout[0] = CTxOut(COIN, CScript() << OP_TRUE);
        c->nHeight = 1;
    }
    auto checked = [&](CMutableTransaction m, CAmount* txfee) {
        m.vin.resize(1);
        m.vin[0].prevout = COutPoint(prev, 0);
        const CTransaction tx(m);
        CValidationState st;
        if (!Consensus::CheckTxInputs(tx, st, view, 10, Params().GetConsensus())) return st.GetRejectReason();
        *txfee = view.GetValueIn(tx) - tx.GetValueOut();
        return std::string("ok");
    };
    CAmount txfee = 0;
    EXPECT_EQ(checked(LeafWithVb(-small, {COIN - small}), &txfee), "ok");
    EXPECT_EQ(txfee, fee);
    EXPECT_EQ(checked(LeafWithVb(-d / 10, {COIN - d / 10}), &txfee), "ok");
    EXPECT_EQ(txfee, fee);
    EXPECT_EQ(checked(LeafWithVb(-small, {COIN - small + (fee - small)}), &txfee), "bad-yugen-leaf-deposit-balance");
    EXPECT_EQ(checked(LeafWithVb(-d / 10, {COIN - d / 10 - fee}), &txfee), "bad-yugen-leaf-deposit-balance");
}

// F-4 (559025d04): the node's PQ script recheck (RecheckPQScripts, run by the miner's template trial and the
// mempool recheck) accepts a Yugen-group v4 transaction (ZIP-243 + hashYugen, N-TX) whose PQ input is correctly
// signed. Before the fix it answered "non-v4 transaction (R-A3)": PQ-funded Yugen deposits were relayed but never
// mined. A bad signature still fails at the script, and a v5 transaction is still refused under R-A3.
#include "chainparams.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "script/interpreter.h"
#include "vault/node.h"
#include "vault/template.h"
#include "yellowback/params.h"
#include "yellowback/script.h"
#include "yellowback/state.h"
#include "yellowback/view.h"

TEST(Yugen, PQRecheckAcceptsYugenGroup) {
    SelectParams(CBaseChainParams::REGTEST);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, 1);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, 1);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 10);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, 10);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_YUGEN, 16);
    const Consensus::Params& params = Params().GetConsensus();
    const int height = 20;
    const uint32_t branch = CurrentEpochBranchId(height, params);
    ASSERT_EQ(branch, 0x59474e30u);

    const uint8_t SLH = pq::SCHEME_SLH_DSA_SHA2_128S;
    std::vector<unsigned char> pk, sk;
    ASSERT_TRUE(pq::KeyGen(SLH, std::vector<unsigned char>(pq::SeedSize(SLH), 0x5a), pk, sk));
    const uint256 kh = pq::KeyHash(SLH, pk);
    const CScript spk = CScript() << std::vector<unsigned char>(kh.begin(), kh.end()) << (int64_t)SLH << OP_CHECKPQSIG;
    const CAmount amount = 500000;

    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    CMutableTransaction fund;
    fund.fOverwintered = true;
    fund.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    fund.nVersion = SAPLING_TX_VERSION;
    fund.vin.resize(1);
    fund.vin[0].prevout = COutPoint(uint256S("03"), 0);
    fund.vout.push_back(CTxOut(amount, spk));
    const CTransaction fundTx(fund);
    view.ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);

    auto build = [&](uint32_t group, bool goodSig) {
        CMutableTransaction m;
        m.fOverwintered = true;
        m.nVersionGroupId = group;
        m.nVersion = group == ZIP225_VERSION_GROUP_ID ? ZIP225_TX_VERSION : SAPLING_TX_VERSION;
        if (group == ZIP225_VERSION_GROUP_ID) m.nConsensusBranchId = branch;
        m.nExpiryHeight = 100;
        m.vin.resize(1);
        m.vin[0].prevout = COutPoint(fundTx.GetHash(), 0);
        m.vout.push_back(CTxOut(amount - 30000, CScript() << OP_TRUE));
        if (group == ZIP225_VERSION_GROUP_ID) return CTransaction(m);
        const CTransaction unsigned_(m);
        const PrecomputedTransactionData txdata(unsigned_, {CTxOut(amount, spk)});
        const uint256 sighash = SignatureHash(spk, unsigned_, 0, SIGHASH_ALL, amount, branch, txdata);
        std::vector<unsigned char> sig;
        EXPECT_TRUE(pq::SignWithEntropy(SLH, sk, sighash, {}, sig));
        if (!goodSig) sig[0] ^= 1;
        sig.push_back(SIGHASH_ALL);
        CScript ss;
        for (const auto* d : {&sig, &pk}) {
            size_t n = 0;
            for (size_t i = 0; i < d->size(); i += pq::MAX_CHUNK, n++)
                ss << std::vector<unsigned char>(d->begin() + i, d->begin() + std::min(d->size(), i + pq::MAX_CHUNK));
            ss << (int64_t)n;
        }
        m.vin[0].scriptSig = ss;
        return CTransaction(m);
    };
    const std::string R_A3 = "non-v4 transaction (R-A3)";
    // the Yugen group, signed under the Yugen branch: accepted by the recheck (mempool and template forms)
    EXPECT_EQ(vault::RecheckPQScripts(build(YUGEN_VERSION_GROUP_ID, true), view, height, nullptr, params), std::nullopt);
    EXPECT_EQ(vault::RecheckPQScripts(build(YUGEN_VERSION_GROUP_ID, true), view, height, nullptr, params, true), std::nullopt);
    // the same group with a bad signature: refused by the script, never waved through
    auto bad = vault::RecheckPQScripts(build(YUGEN_VERSION_GROUP_ID, false), view, height, nullptr, params);
    ASSERT_TRUE(bad.has_value());
    EXPECT_NE(*bad, R_A3);
    // a plain Sapling v4 signed under the Yugen branch passes too (unchanged); v5 still refused (R-A3)
    EXPECT_EQ(vault::RecheckPQScripts(build(SAPLING_VERSION_GROUP_ID, true), view, height, nullptr, params), std::nullopt);
    auto v5 = vault::RecheckPQScripts(build(ZIP225_VERSION_GROUP_ID, true), view, height, nullptr, params);
    ASSERT_TRUE(v5.has_value());
    EXPECT_EQ(*v5, R_A3);

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_YUGEN, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    SelectParams(CBaseChainParams::MAIN);
}

// Decision N-D8: a Yugen transaction's kind is read from its transfer bytes (committed by the txid),
// never from the proof fields (not committed): emptying a leaf's proofs or adding one to a bundle
// leaves the kind, and the refusal is body corruption (a replaceable body), not a verdict.
static CMutableTransaction YugenTx(const std::vector<unsigned char>& transfer, size_t proofA, size_t proofB)
{
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.nVersionGroupId = YUGEN_VERSION_GROUP_ID;
    mtx.yugen.transfer = transfer;
    mtx.yugen.proofA.assign(proofA, 1);
    mtx.yugen.proofB.assign(proofB, 2);
    return mtx;
}

static std::vector<unsigned char> MinimalBundle()
{
    // §15.1: bundle_version 0x80 (spec 0.5.3), one anchor entry, an empty payee table, one leaf node
    // of one transfer (k = 1: two 3-byte fields), one 232-byte transfer, the two proof hashes.
    std::vector<unsigned char> b{yugen::BUNDLE_VERSION, 0x01};
    b.insert(b.end(), 129, 0x00);
    b.insert(b.end(), {0x00, 0x00});
    b.insert(b.end(), {0x00, 0x01});
    b.insert(b.end(), 6, 0x00);
    std::vector<unsigned char> t(yugen::FIXED_LEN, 0);
    t[4] = 1;   // nf_1 != nf_2
    b.insert(b.end(), t.begin(), t.end());
    b.insert(b.end(), 64, 0x00);
    return b;
}

TEST(Yugen, KindFromCommittedBytes) {
    // A leaf of fee class 0 begins with 0x00 (a bundle with 0x80 since spec 0.5.3, §15.1).
    std::vector<unsigned char> leaf(yugen::FIXED_LEN, 0);
    leaf[1] = 3;   // anchor slot 3, as n_anchors would read
    leaf[2] = yugen::LEAFFEE;
    leaf[4] = 1;
    const CTransaction honestLeaf(YugenTx(leaf, 10, 10));
    const CTransaction strippedLeaf(YugenTx(leaf, 0, 0));
    EXPECT_FALSE(honestLeaf.IsYugenBundle());
    EXPECT_FALSE(strippedLeaf.IsYugenBundle());
    EXPECT_EQ(honestLeaf.GetHash(), strippedLeaf.GetHash());
    CValidationState s1;
    EXPECT_FALSE(yugen::CheckLeafTransferStructure(strippedLeaf, s1));
    EXPECT_EQ(s1.GetRejectReason(), "bad-yugen-proof-missing");
    EXPECT_TRUE(s1.CorruptionPossible());

    const auto bundle = MinimalBundle();
    const CTransaction honestBundle(YugenTx(bundle, 0, 0));
    const CTransaction paddedBundle(YugenTx(bundle, 1, 0));
    EXPECT_TRUE(honestBundle.IsYugenBundle());
    EXPECT_TRUE(paddedBundle.IsYugenBundle());
    EXPECT_EQ(honestBundle.GetHash(), paddedBundle.GetHash());
    CValidationState s2, s3;
    EXPECT_TRUE(yugen::CheckLeafTransferStructure(honestBundle, s2)) << s2.GetRejectReason();
    EXPECT_FALSE(yugen::CheckLeafTransferStructure(paddedBundle, s3));
    EXPECT_EQ(s3.GetRejectReason(), "bad-yugen-bundle-inline-proofs");
    EXPECT_TRUE(s3.CorruptionPossible());
}

// Spec 0.5.3 §15.1: the kind is the first byte of the Yugen field. 0x80 is a bundle, whatever
// follows (a field that does not parse is a malformed bundle, not a leaf); every other first byte
// is a leaf transfer, including a 0.5.2-format bundle (first byte 0x00) that parses as §15.1.
TEST(Yugen, KindMarkerIsFirstByte) {
    EXPECT_EQ(yugen::BUNDLE_VERSION, 0x80);
    EXPECT_FALSE(yugen::IsBundleEncoding({}));
    for (int first = 0; first < 256; first++) {
        std::vector<unsigned char> b(yugen::FIXED_LEN, 0);
        b[0] = (unsigned char)first;
        EXPECT_EQ(yugen::IsBundleEncoding(b), first == 0x80) << "first byte " << first;
    }
    EXPECT_TRUE(yugen::IsBundleEncoding({0x80}));   // truncated: still a bundle, refused as one

    auto bundle = MinimalBundle();
    std::vector<uint8_t> slots;
    std::vector<yugen::Transfer> ts;
    std::string why;
    EXPECT_TRUE(yugen::IsBundleEncoding(bundle));
    EXPECT_TRUE(yugen::DecodeBundleTransfers(bundle, ts, slots, why)) << why;
    EXPECT_EQ(ts.size(), 1u);

    // The same bytes with the 0.5.2 version byte: a leaf by kind, and no bundle decoder takes them.
    bundle[0] = 0x00;
    EXPECT_FALSE(yugen::IsBundleEncoding(bundle));
    ts.clear(); slots.clear();
    EXPECT_FALSE(yugen::DecodeBundleTransfers(bundle, ts, slots, why));
    EXPECT_EQ(why, "bundle-encoding");
    const CTransaction oldBundle(YugenTx(bundle, 10, 10));
    EXPECT_FALSE(oldBundle.IsYugenBundle());

    // A leaf whose bytes would have parsed as a bundle under the 0.5.2 structural reading stays a
    // leaf: the first byte is its fee class.
    std::vector<unsigned char> leaf(yugen::FIXED_LEN, 0);
    leaf[2] = yugen::LEAFFEE;
    leaf[4] = 1;
    for (uint8_t fc = 0; fc <= 3; fc++) {
        leaf[0] = fc;
        EXPECT_FALSE(CTransaction(YugenTx(leaf, 10, 10)).IsYugenBundle()) << "fee class " << int(fc);
    }
}

// The kind of every spec vector (yugen-spec 0.5.5 e93f977: vectors/transfer.json, vectors/bundle.json).
TEST(Yugen, KindOfSpecVectors) {
    const char* tp = std::getenv("YUGEN_TRANSFER_VECTORS");
    const char* bp = std::getenv("YUGEN_BUNDLE_VECTORS");
    if (!tp || !bp) YUGEN_VECTORS_MISSING("YUGEN_TRANSFER_VECTORS or YUGEN_BUNDLE_VECTORS not set");
    auto load = [](const char* path) {
        std::ifstream f(path);
        std::stringstream ss; ss << f.rdbuf();
        UniValue doc;
        EXPECT_TRUE(doc.read(ss.str()));
        return doc["vectors"];
    };
    int leaves = 0, bundles = 0;
    const UniValue tv = load(tp);
    for (size_t i = 0; i < tv.size(); i++) {
        if (!tv[i].exists("encoding") || tv[i]["kind"].get_str() == "decode-reject") continue;
        auto bytes = ParseHex(tv[i]["encoding"].get_str());
        std::string why;
        if (!yugen::Decode(bytes, why)) continue;
        EXPECT_FALSE(yugen::IsBundleEncoding(bytes)) << "transfer vector " << i;
        leaves++;
    }
    const UniValue bv = load(bp);
    for (size_t i = 0; i < bv.size(); i++) {
        if (bv[i]["kind"].get_str() != "bundle") continue;
        EXPECT_TRUE(yugen::IsBundleEncoding(ParseHex(bv[i]["encoding"].get_str()))) << bv[i]["name"].get_str();
        bundles++;
    }
    EXPECT_EQ(leaves, 13);
    EXPECT_EQ(bundles, 18);
}

// The Yugen signature hash (ZIP-243 with hashYugen after the value balance, doc/yugen-node.md
// N-TX) against an independent vector: the transfer is yugen-spec 0.5.3 (4adaaba; transfer vectors as 0.5.2)
// vectors/transfer.json vector 0; the expected digest was computed with Python's hashlib.blake2b
// from the ZIP-243 field list, not with this code base or the wallet engine.
TEST(Yugen, SighashVector) {
    CMutableTransaction mtx = YugenTx(ParseHex(
        "00e8000015a02ec003d5258de9a0b0a017af7430f81a81253624fa9189c8ce927f6188862f2c0a8dd43404d11be216732bf4bb497555a4d107af"
        "0012e20b81609052634d6506392a06e5bc4158a0f0efbffae268aae06d77105d3590cc616210668919dc5ac2a3fde994c44a5547e3f94e1c29ef"
        "647e3724cf7f338bb95e3d6dcfdd1f0e362611ced8cece9aaa68606cba64bc159564f536142488d804faa2012fcb4c9a4e97e69f0b0fa58db6d5"
        "9965e687f3cf3e08e111251f3f552c2acc7ac4294c38102bf57facb117379b4b2cf3dd50eb2887dbef1373e7778e4f6145b5fa06d86bb479b9c9"),
        100, 200);
    mtx.nExpiryHeight = 100;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(uint256(std::vector<unsigned char>(32, 0x11)), 1);
    const auto p2pkh = [](unsigned char fill) {
        return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, fill) << OP_EQUALVERIFY << OP_CHECKSIG;
    };
    mtx.vout.push_back(CTxOut(123456789, p2pkh(0x22)));
    const CScript scriptCode = p2pkh(0x33);
    const CAmount amount = 500000000;
    const CTransaction tx(mtx);
    const PrecomputedTransactionData txdata(tx, {CTxOut(amount, scriptCode)});
    const uint256 h = SignatureHash(scriptCode, tx, 0, SIGHASH_ALL, amount, 0x59474E30, txdata);
    EXPECT_EQ(HexStr(h.begin(), h.end()), "2f68e5b3f0946ba3df910dffd73d070b3a666728de53598dff0bef93d14df25f");
    // The proofs are not signed; the transfer is.
    mtx.yugen.proofA.assign(7, 9);
    const CTransaction tx2(mtx);
    EXPECT_EQ(SignatureHash(scriptCode, tx2, 0, SIGHASH_ALL, amount, 0x59474E30,
                            PrecomputedTransactionData(tx2, {CTxOut(amount, scriptCode)})), h);
    mtx.yugen.transfer[100] ^= 1;
    const CTransaction tx3(mtx);
    EXPECT_NE(SignatureHash(scriptCode, tx3, 0, SIGHASH_ALL, amount, 0x59474E30,
                            PrecomputedTransactionData(tx3, {CTxOut(amount, scriptCode)})), h);
}

// Review M-1: a leaf's transaction fields that neither its transfer hash nor a signature covers
// are fixed (doc/yugen-node.md N-D9): without VB, no transparent input or output; without a
// transparent input, nLockTime 0 and nExpiryHeight h_a + ANCHOR_WINDOW (what the wallet engine writes).
#include "main.h"

TEST(Yugen, LeafEnvelopeIsFixed) {
    SelectParams(CBaseChainParams::REGTEST);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, 1);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, 1);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 16);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, 16);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_YUGEN, 32);
    const int h = 70, ha = 64;   // the anchor slot 4 resolves to 64 at 70
    auto leaf = [&](bool vb) {
        std::vector<unsigned char> b(yugen::FIXED_LEN, 0);
        b[1] = (ha / 16) & 0xff;
        b[2] = yugen::LEAFFEE | (vb ? yugen::VB : 0);
        b[4] = 1;
        if (vb) { const int64_t v = 50000; for (int i = 0; i < 8; i++) b.push_back((v >> (8 * i)) & 0xff); }
        CMutableTransaction m = YugenTx(b, 100, 100);
        m.nExpiryHeight = ha + yugen::ANCHOR_WINDOW;
        return m;
    };
    auto reason = [&](const CMutableTransaction& m) {
        CValidationState st;
        ContextualCheckTransaction(CTransaction(m), st, Params(), h, true);
        return st.GetRejectReason();
    };
    const std::set<std::string> envelope{"bad-yugen-leaf-transparent-without-vb", "bad-yugen-leaf-locktime", "bad-yugen-leaf-expiry"};
    CMutableTransaction honest = leaf(false);
    EXPECT_EQ(envelope.count(reason(honest)), 0u) << reason(honest);
    CMutableTransaction m = honest;
    m.vout.push_back(CTxOut(100000, CScript() << OP_TRUE));       // a relay pays itself the fee
    EXPECT_EQ(reason(m), "bad-yugen-leaf-transparent-without-vb");
    m = honest;
    m.vin.resize(1);
    m.vin[0].prevout = COutPoint(uint256S("05"), 0);
    EXPECT_EQ(reason(m), "bad-yugen-leaf-transparent-without-vb");
    m = honest;
    m.nLockTime = 1;
    EXPECT_EQ(reason(m), "bad-yugen-leaf-locktime");
    m = honest;
    m.nExpiryHeight = ha + yugen::ANCHOR_WINDOW + 1;
    EXPECT_EQ(reason(m), "bad-yugen-leaf-expiry");
    // A withdrawal (VB) carries the outputs its transfer hash binds; its envelope is still fixed.
    CMutableTransaction w = leaf(true);
    w.vout.push_back(CTxOut(50000, CScript() << OP_TRUE));
    EXPECT_EQ(envelope.count(reason(w)), 0u) << reason(w);
    w.nExpiryHeight = 0;
    EXPECT_EQ(reason(w), "bad-yugen-leaf-expiry");

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_YUGEN, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    SelectParams(CBaseChainParams::MAIN);
}

// Review (low): bad-yugen-leaf-weight is body-replaceable only when the excess is in the proofs,
// which the txid does not cover; an excess in committed bytes is a verdict. (With each proof within
// its LEAF_PROOF_MAX and the rest within LEAF_BYTES_RESERVE the whole is within LEAF_RESERVE, so the
// proof-side excess is a guard.)
static CScript Filler(size_t n)
{
    const std::vector<unsigned char> b(n, OP_TRUE);
    return CScript(b.begin(), b.end());
}

// SPEC-221 (yugen-spec 0.6.0 rule CB-2): a coinbase is never a Yugen transaction, a leaf or a
// bundle (DoS 100, bad-yugen-coinbase): CheckTxInputs skips a coinbase, so a Yugen-leaf coinbase would
// escape rule 1c. An ordinary coinbase, the record run's outputs included, is not a Yugen transaction.
TEST(Yugen, CoinbaseIsNeverYugen) {
    SelectParams(CBaseChainParams::REGTEST);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, 1);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, 1);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 16);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, 16);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_YUGEN, 32);
    const int h = 70, ha = 64;
    auto coinbase = [&](CMutableTransaction m) {
        m.vin.resize(1);
        m.vin[0].prevout.SetNull();
        m.vin[0].scriptSig = CScript() << h << OP_0;
        m.vout.assign(1, CTxOut(625000000, CScript() << OP_TRUE));
        m.nLockTime = 0;
        m.nExpiryHeight = 0;
        return m;
    };
    auto check = [&](const CMutableTransaction& m, int& dos) {
        CValidationState st;
        const bool ok = ContextualCheckTransaction(CTransaction(m), st, Params(), h, true);
        st.IsInvalid(dos);
        return ok ? std::string() : st.GetRejectReason();
    };
    std::vector<unsigned char> b(yugen::FIXED_LEN, 0);
    b[1] = (ha / 16) & 0xff;
    b[2] = yugen::LEAFFEE;
    b[4] = 1;
    CMutableTransaction leaf = coinbase(YugenTx(b, 100, 100));
    ASSERT_TRUE(CTransaction(leaf).IsCoinBase());
    ASSERT_TRUE(CTransaction(leaf).IsYugen());
    ASSERT_FALSE(CTransaction(leaf).IsYugenBundle());
    int dos = 0;
    EXPECT_EQ(check(leaf, dos), "bad-yugen-coinbase");
    EXPECT_EQ(dos, 100);
    CMutableTransaction bundle = coinbase(YugenTx(MinimalBundle(), 0, 0));
    ASSERT_TRUE(CTransaction(bundle).IsYugenBundle());
    dos = 0;
    EXPECT_EQ(check(bundle, dos), "bad-yugen-coinbase");
    EXPECT_EQ(dos, 100);

    // An ordinary coinbase with a miner output and a record run (plain transparent outputs at its end).
    CMutableTransaction plain = coinbase(CMutableTransaction());
    plain.fOverwintered = true;
    plain.nVersion = SAPLING_TX_VERSION;
    plain.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    plain.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    plain.vout.push_back(CTxOut(2000, CScript() << OP_TRUE));
    ASSERT_FALSE(CTransaction(plain).IsYugen());
    dos = 0;
    EXPECT_EQ(check(plain, dos), "");

    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_YUGEN, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_SAPLING, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_OVERWINTER, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    SelectParams(CBaseChainParams::MAIN);
}

TEST(Yugen, LeafWeightClass) {
    std::vector<unsigned char> b(yugen::FIXED_LEN, 0);
    b[2] = yugen::LEAFFEE | yugen::VB;
    b[4] = 1;
    const int64_t v = 50000;
    for (int i = 0; i < 8; i++) b.push_back((v >> (8 * i)) & 0xff);
    CMutableTransaction committed = YugenTx(b, 100, 100);
    committed.vout.push_back(CTxOut(50000, Filler(yugen::LEAF_BYTES_RESERVE + 1)));
    CValidationState s1;
    s1.SetMerkleRootChecked(); s1.SetBlockCommitmentsChecked();   // in a block whose body is pinned
    EXPECT_FALSE(yugen::CheckLeafTransferStructure(CTransaction(committed), s1));
    EXPECT_EQ(s1.GetRejectReason(), "bad-yugen-leaf-weight");
    EXPECT_FALSE(s1.CorruptionPossible());
    CMutableTransaction proofs = YugenTx(b, yugen::LEAF_PROOF_MAX_A, yugen::LEAF_PROOF_MAX_B);
    proofs.vout.push_back(CTxOut(50000, Filler(yugen::LEAF_BYTES_RESERVE - 2000)));
    CValidationState s2;
    s2.SetMerkleRootChecked(); s2.SetBlockCommitmentsChecked();
    // both proofs at their limits and committed bytes within the reserve: within W4
    EXPECT_TRUE(yugen::CheckLeafTransferStructure(CTransaction(proofs), s2)) << s2.GetRejectReason();
}

// Review M-2: the global budget of Yugen verifications for peers: a burst of one minute's tokens,
// then one token per 60/n seconds; 0 is no limit.
#include "yugen/state.h"

TEST(Yugen, PeerVerifyBudget) {
    yugen::VerifyBudget b;
    const int64_t t0 = 1000000000;
    int taken = 0;
    for (int i = 0; i < 20; i++) taken += b.Take(t0, 6, 1);
    EXPECT_EQ(taken, 6);
    EXPECT_FALSE(b.Take(t0 + 9 * 1000000, 6, 1));   // 9 s: 0.9 token
    EXPECT_TRUE(b.Take(t0 + 11 * 1000000, 6, 1));   // 11 s: 1.1 tokens
    EXPECT_FALSE(b.Take(t0 + 11 * 1000000, 6, 1));
    taken = 0;
    for (int i = 0; i < 20; i++) taken += b.Take(t0 + 3600 * 1000000LL, 6, 1);   // refilled to the cap, not beyond
    EXPECT_EQ(taken, 6);
    yugen::VerifyBudget unlimited;
    for (int i = 0; i < 100; i++) EXPECT_TRUE(unlimited.Take(t0, 0, 1));
}

// Round 3, finding 3: the budget is shared fairly. A peer flooding junk that reaches the helper takes
// its share of the minute's tokens while another peer waits, and no more: an honest peer asking every
// 20 s (AskFor-paced) gets through. With one global bucket the flood took every token.
TEST(Yugen, PeerVerifyBudgetFairShare) {
    yugen::VerifyBudget b;
    const int64_t t0 = 1000000000, S = 1000000;
    int honest = 0, junk = 0, asked = 0;
    for (int64_t t = 0; t < 600 * S; t += S / 10) {         // ten minutes, the flood asks ten times a second
        junk += b.Take(t0 + t, 6, 1);
        if (t % (20 * S) == 0) { asked++; honest += b.Take(t0 + t, 6, 2); }
    }
    EXPECT_EQ(asked, 30);
    EXPECT_GE(honest, 20);                                   // at least two in three get through
    EXPECT_LE(junk + honest, 6 + 60);                        // the budget itself is unchanged
    yugen::VerifyBudget alone;                               // a lone peer still gets the whole budget
    int taken = 0;
    for (int i = 0; i < 20; i++) taken += alone.Take(t0, 6, 7);
    EXPECT_EQ(taken, 6);
}

// Round 3, finding 3: a repeat offender's back-off doubles (10 s to 10 min) and starts again after a
// quiet 20 min.
TEST(Yugen, RefusalBackoffDoubles) {
    int n = 0;
    int64_t last = 0, t = 1000000000;
    const int64_t S = 1000000;
    std::vector<int64_t> got;
    for (int i = 0; i < 9; i++) { got.push_back((yugen::RefusalBackoff(n, last, t) - t) / S); t += S; }
    EXPECT_EQ(got, (std::vector<int64_t>{10, 20, 40, 80, 160, 320, 600, 600, 600}));
    t += 1201 * S;
    EXPECT_EQ((yugen::RefusalBackoff(n, last, t) - t) / S, 10);
}

// Round 3, finding 1: MAX_BLOCK_SIZE counts the block without its proof sidecar (W3 bounds both, in
// yugen::ConnectBlock), and a block message carries a W3-sized block and sidecar.
#include "main.h"
#include "net.h"
#include "proof_verifier.h"
#include "chainparams.h"
#include "util/system.h"
#include "util/time.h"
#include "consensus/merkle.h"

static CBlock FillerBlock(size_t blockBytes, size_t sidecarBytes)
{
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vin[0].prevout.SetNull();
    cb.vin[0].scriptSig = CScript() << OP_1 << OP_1;
    cb.vout.resize(1);
    cb.vout[0].nValue = 0;
    CBlock block;
    block.nVersion = 4;
    block.nTime = GetTime();
    block.vtx.push_back(CTransaction(cb));
    const size_t base = ::GetSerializeSize(block, SER_DISK, PROTOCOL_VERSION);
    const std::vector<unsigned char> filler(blockBytes - base - 4, 0x51);
    cb.vout[0].scriptPubKey = CScript(filler.begin(), filler.end());
    block.vtx[0] = CTransaction(cb);
    if (sidecarBytes) block.vYugenProofs.push_back({uint256S("01"), {std::vector<unsigned char>(sidecarBytes, 7), {1}}});
    return block;
}

TEST(Yugen, BlockSizeExcludesSidecar) {
    SelectParams(CBaseChainParams::REGTEST);
    auto verifier = ProofVerifier::Disabled();
    CBlock block = FillerBlock(1990000, 800000);
    ASSERT_GT(::GetSerializeSize(block, SER_DISK, PROTOCOL_VERSION), 1980000u);
    ASSERT_LT(::GetSerializeSize(block, SER_DISK, PROTOCOL_VERSION), (size_t)MAX_BLOCK_SIZE);
    CDataStream net(SER_NETWORK, PROTOCOL_VERSION);
    net << block;
    ASSERT_GT(net.size(), (size_t)MAX_BLOCK_SIZE);           // the message is over 2 MB with the sidecar
    CValidationState state;
    EXPECT_TRUE(CheckBlock(block, state, Params(), verifier, false, false, false)) << state.GetRejectReason();
    CBlock big = FillerBlock(MAX_BLOCK_SIZE + 10, 0);
    CValidationState state2;
    EXPECT_FALSE(CheckBlock(big, state2, Params(), verifier, false, false, false));
    EXPECT_EQ(state2.GetRejectReason(), "bad-blk-length");
    // The message limit carries a block and sidecar at W3, with room for the framing.
    EXPECT_GE((size_t)MAX_PROTOCOL_MESSAGE_LENGTH, yugen::BLOCK_WEIGHT_MAX + 64 * 1024);
    SelectParams(CBaseChainParams::MAIN);
}

// Round 3, findings 2, 4 and 5: yugen::ConnectBlock against a stand-in helper (a shell script that
// answers root, regroot, verify and bundle), at activation 32: block 32 seeds the state, block 33
// is the block under test (its anchor slot 2 is block 32).
namespace {
struct YugenChain {
    fs::path dir;
    CBlock b0, b1;
    uint256 h0, h1;
    CBlockIndex i0, i1, i2;
    static constexpr int ACT = 32;
    explicit YugenChain(const char* verifyMode)
    {
        SelectParams(CBaseChainParams::REGTEST);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_YUGEN, ACT);
        dir = fs::temp_directory_path() / fs::unique_path();
        fs::create_directories(dir);
        mapArgs["-datadir"] = dir.string();
        ClearDatadirCache();
        fs::path helper = dir / "fake-helper";
        {
            std::ofstream o(helper.string());
            o << "#!/bin/sh\n"
                 "echo \"$1\" >> \"$YUGEN_FAKE_LOG\"\n"
                 "case \"$1\" in\n"
                 "root) echo \"ROOT " << std::string(96, 'a') << "\" ;;\n"
                 "regroot) echo " << std::string(96, 'b') << " ;;\n"
                 "verify) [ \"$YUGEN_FAKE_VERIFY\" = fail ] && exit 1; [ \"$YUGEN_FAKE_VERIFY\" = slow ] && sleep 5; echo ACCEPT ;;\n"
                 "bundle) echo \"ACCEPT {\\\"records\\\":[$YUGEN_FAKE_RECORDS],\\\"stmt\\\":\\\"00\\\",\\\"transfers\\\":[$YUGEN_FAKE_TRANSFERS]}\" ;;\n"
                 "*) exit 1 ;;\n"
                 "esac\n";
        }
        fs::permissions(helper, fs::owner_all);
        mapArgs["-yugenverifier"] = helper.string();
        setenv("YUGEN_FAKE_LOG", (dir / "calls").string().c_str(), 1);
        setenv("YUGEN_FAKE_VERIFY", verifyMode, 1);
        b0 = Block({});
        h0 = b0.GetHash();
        i0.nHeight = ACT - 1;
        i1.nHeight = ACT; i1.pprev = &i0; i1.phashBlock = &h0;
    }
    ~YugenChain()
    {
        mapArgs.erase("-yugenverifier");
        mapArgs.erase("-datadir");
        ClearDatadirCache();
        unsetenv("YUGEN_FAKE_VERIFY");
        unsetenv("YUGEN_FAKE_LOG");
        boost::system::error_code ec;
        fs::remove_all(dir, ec);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_YUGEN, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
        UpdateRegtestYugenPoolCap({{0, yugen::POOL_CAP_ACTIVATION}});
        SelectParams(CBaseChainParams::MAIN);
    }
    // The pool cap in force in the test's block (33).
    static CAmount Cap() { return yugen::PoolCap(Params().GetConsensus().vYugenPoolCap, ACT + 1); }
    static CBlock Block(const std::vector<CTransaction>& txs)
    {
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vout.resize(1);
        cb.vout[0].nValue = 0;
        CBlock b;
        b.nVersion = 4;
        b.nNonce = uint256S(std::to_string(txs.size()));
        b.vtx.push_back(CTransaction(cb));
        for (const auto& tx : txs) b.vtx.push_back(tx);
        b.hashMerkleRoot = BlockMerkleRoot(b);
        return b;
    }
    // A leaf transfer anchored at block 32: nullifiers (a, b), a deposit of 0.01 YEC.
    static CTransaction Leaf(uint8_t a, uint8_t b, int64_t vb = -1000000)
    {
        std::vector<unsigned char> t(yugen::FIXED_LEN + 8, 0);
        t[1] = (ACT / 16) & 0xff;
        t[2] = yugen::VB;
        t[4] = a;
        t[4 + 32] = b;
        for (int i = 0; i < 8; i++) t[yugen::FIXED_LEN + i] = (uint8_t)((uint64_t)vb >> (8 * i));
        return CTransaction(YugenTx(t, 10, 10));
    }
    bool ConnectSeed()
    {
        CValidationState st;
        yugen::BlockResult res;
        return yugen::ConnectBlock(b0, &i1, Params(), false, st, res, {});
    }
    // Block 33 with these transactions, its body pinned by both commitments as main.cpp pins it.
    bool Connect(const CBlock& b, bool justCheck, CValidationState& st, const yugen::BundleCoinsMap& coins = {})
    {
        h1 = b.GetHash();
        i2.nHeight = ACT + 1; i2.pprev = &i1; i2.phashBlock = &h1;
        st.SetMerkleRootChecked();
        st.SetBlockCommitmentsChecked();
        yugen::BlockResult res;
        return yugen::ConnectBlock(b, &i2, Params(), justCheck, st, res, coins);
    }
    int Calls(const std::string& cmd) const
    {
        std::ifstream f((dir / "calls").string());
        std::string l;
        int n = 0;
        while (std::getline(f, l)) n += l == cmd;
        return n;
    }
};
} // namespace

TEST(Yugen, DoubleSpendBlockIsAVerdict) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    CBlock b = YugenChain::Block({YugenChain::Leaf(1, 2), YugenChain::Leaf(1, 3)});
    CValidationState st;
    EXPECT_FALSE(c.Connect(b, false, st));
    EXPECT_EQ(st.GetRejectReason(), "bad-yugen-nullifier-spent");
    EXPECT_TRUE(st.IsInvalid());
    EXPECT_FALSE(st.CorruptionPossible());                  // marked BLOCK_FAILED_VALID, not refetched
    CValidationState ok;
    EXPECT_TRUE(c.Connect(YugenChain::Block({YugenChain::Leaf(1, 2)}), true, ok)) << ok.GetRejectReason();
}

TEST(Yugen, HelperFailureRetriesAreBounded) {
    YugenChain c("fail");
    ASSERT_TRUE(c.ConnectSeed());
    CBlock b = YugenChain::Block({YugenChain::Leaf(4, 5)});
    std::vector<std::string> reasons;
    std::vector<int> dos;
    for (int i = 0; i < yugen::HELPER_RETRIES_MAX; i++) {
        CValidationState st;
        EXPECT_FALSE(c.Connect(b, false, st));
        EXPECT_TRUE(st.CorruptionPossible());                // never a verdict
        int d = -1;
        st.IsInvalid(d);
        reasons.push_back(st.GetRejectReason());
        dos.push_back(d);
    }
    EXPECT_EQ(reasons.front(), "yugen-verifier-failed");
    EXPECT_EQ(reasons.back(), "yugen-verifier-gave-up");    // and no longer requested
    EXPECT_TRUE(yugen::HelperGaveUp(b));
    EXPECT_EQ(dos.front(), 0);                               // first failure: the node's fault
    EXPECT_EQ(dos[1], yugen::HELPER_SAME_BODY_DOS);          // the same body again: its sender is scored, once
    EXPECT_EQ(dos.back(), 0);
}

// A bundle at block 33 (the minimal bundle anchored at block 32), funded by a leaf deposit before it.
static CTransaction AnchoredBundle(const uint256& h0)
{
    auto b = MinimalBundle();
    b[2] = (YugenChain::ACT / 16) & 0xff;
    std::fill(b.begin() + 3, b.begin() + 3 + 48, 0xaa);
    std::fill(b.begin() + 3 + 48, b.begin() + 3 + 96, 0xbb);
    std::copy(h0.begin(), h0.end(), b.begin() + 3 + 96);
    b[2 + 129 + 2 + 2 + 6 + 4] = 9;                          // nullifiers (9.., 0..) of its one transfer
    return CTransaction(YugenTx(b, 0, 0));
}

TEST(Yugen, BundleTrialWritesNoProofFile) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    CTransaction bundle = AnchoredBundle(c.h0);
    ASSERT_TRUE(bundle.IsYugenBundle());
    CBlock b = YugenChain::Block({YugenChain::Leaf(6, 7), bundle});
    b.vYugenProofs.push_back({bundle.GetHash(), {{1, 2, 3}, {4, 5}}});
    CValidationState st;
    EXPECT_TRUE(c.Connect(b, true, st)) << st.GetRejectReason();
    EXPECT_EQ(c.Calls("bundle"), 1);
    EXPECT_FALSE(fs::exists(GetDataDir() / "yugen" / "proofs" / (bundle.GetHash().GetHex() + ".bin")));
}

// Third fix pass: a sidecar received for only some of a block's bundles (the others' proofs were in the proof
// store at connect) is re-served whole: each bundle its stored entry, else the store's.
TEST(Yugen, PartialSidecarIsServedWhole) {
    YugenChain c("accept");
    const CTransaction b1 = AnchoredBundle(c.h0);
    CMutableTransaction m(b1);
    m.nExpiryHeight = b1.nExpiryHeight + 1;
    const CTransaction b2(m);
    ASSERT_TRUE(b2.IsYugenBundle());
    ASSERT_NE(b1.GetHash(), b2.GetHash());
    CBlock blk = YugenChain::Block({YugenChain::Leaf(6, 7), b1, b2});
    blk.vYugenProofs.push_back({b1.GetHash(), {{1, 2, 3}, {4, 5}}});   // b2's proofs came from the store
    yugen::PutProofs(b2.GetHash(), {{7}, {8, 9}});
    yugen::SaveSidecar(blk, YugenChain::ACT, Params().GetConsensus());
    CBlock served = blk;
    yugen::AttachSidecar(served);
    ASSERT_EQ(served.vYugenProofs.size(), 2u);
    EXPECT_EQ(served.vYugenProofs[0].txid, b1.GetHash());
    EXPECT_EQ(served.vYugenProofs[0].proofs, (std::vector<std::vector<unsigned char>>{{1, 2, 3}, {4, 5}}));
    EXPECT_EQ(served.vYugenProofs[1].txid, b2.GetHash());
    EXPECT_EQ(served.vYugenProofs[1].proofs, (std::vector<std::vector<unsigned char>>{{7}, {8, 9}}));
}

// Beta6.1: a block read back from the block files on -reindex carries no sidecar. Storing that copy
// keeps the stored sidecar file, and connecting it takes the bundle's proofs from that file when the proof
// store has pruned them; a network copy without a sidecar still leaves none (review C-2).
TEST(Yugen, ReindexedBlockConnectsFromStoredSidecar) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    CMutableTransaction m(AnchoredBundle(c.h0));
    m.nExpiryHeight += 7;                                    // a txid no other test put in the proof store
    const CTransaction bundle(m);
    ASSERT_TRUE(bundle.IsYugenBundle());
    CBlock received = YugenChain::Block({YugenChain::Leaf(6, 7), bundle});
    received.vYugenProofs.push_back({bundle.GetHash(), {{1, 2, 3}, {4, 5}}});
    const auto& consensus = Params().GetConsensus();
    const fs::path file = GetDataDir() / "yugen" / "proofs" / ("blk-" + received.GetHash().GetHex() + ".bin");
    yugen::SaveSidecar(received, YugenChain::ACT, consensus);
    ASSERT_TRUE(fs::exists(file));
    ASSERT_FALSE(yugen::GetProofs(bundle.GetHash()));       // pruned from the store, as MAX_REORG_LENGTH deep

    CBlock fromDisk = received;
    fromDisk.vYugenProofs.clear();
    yugen::SaveSidecar(fromDisk, YugenChain::ACT, consensus, true);
    EXPECT_TRUE(fs::exists(file));
    CValidationState st;
    EXPECT_TRUE(c.Connect(fromDisk, true, st)) << st.GetRejectReason();   // the proofs came from the stored file

    yugen::SaveSidecar(fromDisk, YugenChain::ACT, consensus, false);
    EXPECT_FALSE(fs::exists(file));
    CValidationState st2;
    EXPECT_FALSE(c.Connect(fromDisk, true, st2));
    EXPECT_EQ(st2.GetRejectReason(), "bad-yugen-bundle-proofs-missing");
    EXPECT_TRUE(st2.CorruptionPossible());
}

// N-D19: a candidate's relayed proofs stand in for the store's only while its scope lives, and the
// store is untouched; RelayProofsWellFormed takes two proofs of 1 to PROOF_BYTES_MAX bytes.
TEST(Yugen, CandidateProofsScopeAndRelayForm) {
    YugenChain c("accept");
    const CTransaction b = AnchoredBundle(c.h0);
    yugen::PutProofs(b.GetHash(), {{1}, {2}});
    const std::vector<std::vector<unsigned char>> peer{{7, 7}, {8}};
    {
        yugen::CandidateProofsScope scope(b.GetHash(), &peer);
        EXPECT_EQ(*yugen::GetProofs(b.GetHash()), peer);
        EXPECT_EQ(yugen::TxProofBytes(b), 3u);
    }
    EXPECT_EQ(*yugen::GetProofs(b.GetHash()), (std::vector<std::vector<unsigned char>>{{1}, {2}}));
    { yugen::CandidateProofsScope none(b.GetHash(), nullptr); EXPECT_EQ(yugen::GetProofs(b.GetHash())->size(), 2u); }
    EXPECT_TRUE(yugen::RelayProofsWellFormed(peer));
    EXPECT_FALSE(yugen::RelayProofsWellFormed({{1}}));
    EXPECT_FALSE(yugen::RelayProofsWellFormed({{1}, {}}));
    EXPECT_FALSE(yugen::RelayProofsWellFormed({{1}, std::vector<unsigned char>(yugen::PROOF_BYTES_MAX + 1)}));
}

// N-D20: the template budget is W5 less TEMPLATE_COINBASE_RESERVE, the record run's bound included.
TEST(Yugen, TemplateBudgetKeepsTheCoinbaseReserve) {
    YugenChain c("accept");
    const CTransaction b = AnchoredBundle(c.h0);
    const uint64_t size = ::GetSerializeSize(b, SER_NETWORK, PROTOCOL_VERSION);
    const uint64_t room = yugen::BLOCK_WEIGHT_MAX - yugen::LEAF_RESERVE - yugen::TEMPLATE_COINBASE_RESERVE - size - yugen::TxRunBytesMax(b);
    EXPECT_TRUE(yugen::FitsTemplateBudget(b, room));
    EXPECT_FALSE(yugen::FitsTemplateBudget(b, room + 1));
    EXPECT_FALSE(yugen::FitsTemplateBudget(b, room + yugen::TEMPLATE_COINBASE_RESERVE));   // within W5 alone
    EXPECT_TRUE(yugen::FitsTemplateBudget(YugenChain::Leaf(6, 7), 1u << 30));              // a leaf: not a bundle
}

// A malformed ACCEPT from the bundle helper (a record whose script is not a string) is a helper
// failure (yugen-verifier-failed), not an exception out of the parser.
TEST(Yugen, BundleMalformedAcceptIsAHelperFailure) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    struct Unset { ~Unset() { unsetenv("YUGEN_FAKE_RECORDS"); } } unset;   // even when an assertion fails
    setenv("YUGEN_FAKE_RECORDS", "{\"script\":5,\"pay\":1}", 1);
    CTransaction bundle = AnchoredBundle(c.h0);
    CBlock b = YugenChain::Block({YugenChain::Leaf(6, 7), bundle});
    b.vYugenProofs.push_back({bundle.GetHash(), {{9, 9}, {9}}});
    CValidationState st;
    EXPECT_FALSE(c.Connect(b, true, st));
    EXPECT_EQ(c.Calls("bundle"), 1);
    EXPECT_TRUE(st.CorruptionPossible());                  // never a verdict
    EXPECT_EQ(st.GetRejectReason().rfind(yugen::VERIFIER_FAILED, 0), 0u) << st.GetRejectReason();
}

TEST(Yugen, BundleCacheKeyHasVerifierOptions) {
    YugenChain c("accept");
    CTransaction bundle = AnchoredBundle(c.h0);
    ASSERT_TRUE(yugen::BundleStatement(bundle, YugenChain::ACT + 1, {true}, Params()).has_value());
    ASSERT_TRUE(yugen::BundleStatement(bundle, YugenChain::ACT + 1, {true}, Params()).has_value());
    EXPECT_EQ(c.Calls("bundle"), 1);                         // cached
    mapArgs["-yugenb2verify"] = "other";
    ASSERT_TRUE(yugen::BundleStatement(bundle, YugenChain::ACT + 1, {true}, Params()).has_value());
    EXPECT_EQ(c.Calls("bundle"), 2);
    mapArgs["-yugenbplan"] = "other";
    ASSERT_TRUE(yugen::BundleStatement(bundle, YugenChain::ACT + 1, {true}, Params()).has_value());
    EXPECT_EQ(c.Calls("bundle"), 3);
    mapArgs.erase("-yugenb2verify");
    mapArgs.erase("-yugenbplan");
}

// Spec 0.5.4 (§15.1, as §7.9 rule 1a): a bundle transaction's lock time is 0 and its expiry height is
// h_a + ANCHOR_WINDOW for its first anchor table entry, so no relay can change its txid.
TEST(Yugen, BundleEnvelopeIsFixed) {
    CMutableTransaction mtx(AnchoredBundle(uint256S("01")));
    const int act = YugenChain::ACT, h = act + 1;
    auto check = [&](const CMutableTransaction& m) {
        CValidationState st;
        bool ok = yugen::CheckLeafEnvelope(CTransaction(m), h, act, st);
        return ok ? std::string("ok") : st.GetRejectReason();
    };
    mtx.nExpiryHeight = act + yugen::ANCHOR_WINDOW;
    EXPECT_EQ(check(mtx), "ok");
    mtx.nLockTime = 1;
    EXPECT_EQ(check(mtx), "bad-yugen-bundle-locktime");
    mtx.nLockTime = 0;
    mtx.nExpiryHeight = 0;
    EXPECT_EQ(check(mtx), "bad-yugen-bundle-expiry");
    mtx.nExpiryHeight = act + yugen::ANCHOR_WINDOW + 1;
    EXPECT_EQ(check(mtx), "bad-yugen-bundle-expiry");
}

// ------------------------------------------------------------------ VB records (spec 0.5.4)

#include "key.h"
#include "script/standard.h"
#include "undo.h"

// A vector number, written as a JSON number or a decimal string.
static uint64_t Num(const UniValue& u) { return u.isNum() ? (uint64_t)u.get_int64() : std::stoull(u.get_str()); }

static UniValue LoadVectors(const char* env)
{
    const char* path = std::getenv(env);
    UniValue doc;
    if (!path) return UniValue(UniValue::VARR);
    std::ifstream f(path);
    std::stringstream ss; ss << f.rdbuf();
    EXPECT_TRUE(doc.read(ss.str())) << path;
    return doc["vectors"];
}

// What the node's own decoding of a bundle field gives, as bundle.json names the errors: "ok" when
// it decodes (the rest of rule B1 is the helper's, yugen-ref Bundle::decode).
static std::string NodeDecode(const std::vector<unsigned char>& b)
{
    std::vector<yugen::Transfer> ts;
    std::vector<uint8_t> slots;
    std::string why;
    if (yugen::DecodeBundleTransfers(b, ts, slots, why)) return "ok";
    static const std::map<std::string, std::string> names{
        {"bundle-truncated", "Truncated"}, {"bundle-vout", "Vout"}, {"bundle-vin", "Vin"},
        {"bundle-withdrawal-sum", "WithdrawalSum"}, {"bundle-canary", "CanaryFlag"},
        {"bundle-transfer-fee-class", "Transfer(FeeClass)"}, {"bundle-transfer-reserved-flag", "Transfer(Flags)"}};
    auto it = names.find(why);
    return it == names.end() ? why : it->second;
}

// Every case of yugen-spec 0.5.5 (e93f977) vectors/bundle.json that the node decides: each
// decode-reject the node refuses, with the spec's error wherever the first failure is in a part the
// node decodes (the VB records, the transfers); the rest the node decodes and leaves to the helper,
// listed here by name. Each bundle's record outputs (index, value, script) and expiry height, and the
// deposit sighash of each of its inputs; every envelope case; every deposit-script case.
TEST(Yugen, BundleVectors) {
    const UniValue v = LoadVectors("YUGEN_BUNDLE_VECTORS");
    if (v.empty()) YUGEN_VECTORS_MISSING("YUGEN_BUNDLE_VECTORS not set");
    // Refused by the helper's B1 only (the node's structural reading decodes them).
    const std::set<std::string> helperOnly{
        "anchors-descending", "anchor-slot-repeated", "anchor-span-above-five", "anchor-unused", "anchor-missing",
        "payee-index-beyond-the-table", "payee-table-not-in-first-use-order", "payee-unused", "payee-twice-in-the-table",
        "payee-empty-script", "one-slot-not-a-template",
        "script-of-24-bytes", "script-of-1-byte", "script-of-64-bytes", "p2pkh-wrong-opcode", "p2sh-wrong-push",
        "pqpkh-scheme-3", "pqpkh-checksig", "merge-script-not-a-template", "funded-canary-nullifier"};
    // Refused by the node's structural reading under its own name (the helper names the spec's error).
    const std::set<std::string> nodeGeneric{
        "version-1", "no-anchors", "seven-anchors", "tree-kind-2", "sub-bundle-of-zero", "sub-bundle-of-5",
        "merge-of-zero", "merge-of-5", "payee-table-missing", "merge-of-one-with-record", "truncated", "trailing-byte",
        "two-inputs-four-records", "payee-count-above-the-maximum", "three-inputs-three-records", "anchor-entry-at-0.3-length",
        "depth-six"};   // since review P-1 the node refuses a sixth merge level itself
    int exact = 0, generic = 0, helper = 0, bundles = 0, inputs = 0, envelopes = 0, scripts = 0;
    for (size_t i = 0; i < v.size(); i++) {
        const UniValue& x = v[i];
        const std::string kind = x["kind"].get_str(), name = x.exists("name") ? x["name"].get_str() : "";
        if (kind == "decode-reject") {
            const std::string got = NodeDecode(ParseHex(x["encoding"].get_str()));
            if (helperOnly.count(name)) { EXPECT_EQ(got, "ok") << name; helper++; }
            else if (nodeGeneric.count(name)) { EXPECT_NE(got, "ok") << name; generic++; }
            else { EXPECT_EQ(got, x["error"].get_str()) << name; exact++; }
        } else if (kind == "bundle") {
            const auto enc = ParseHex(x["encoding"].get_str());
            ASSERT_EQ(NodeDecode(enc), "ok") << name;
            CMutableTransaction m = YugenTx(enc, 0, 0);
            m.nExpiryHeight = (uint32_t)Num(x["expiry_height"]);
            const CTransaction tx(m);
            const int h = (int)Num(x["height"]);
            CValidationState st;
            EXPECT_TRUE(yugen::CheckLeafTransferStructure(tx, st) && yugen::CheckLeafEnvelope(tx, h, 4096, st))
                << name << " " << st.GetRejectReason();
            EXPECT_EQ(yugen::ResolveAnchor(enc[2], h, 4096) + yugen::ANCHOR_WINDOW, (int)m.nExpiryHeight) << name;
            const auto ts = tx.GetYugenTransfers();
            const auto outs = yugen::RecordOutputs(tx, std::vector<bool>(ts.size(), true));
            const UniValue& want = x["outputs"];
            ASSERT_EQ(outs.size(), want.size()) << name;
            for (size_t j = 0; j < want.size(); j++) {
                EXPECT_EQ(Num(want[j]["index"]), j);
                EXPECT_EQ((uint64_t)outs[j].nValue, Num(want[j]["value"])) << name;
                EXPECT_EQ(HexStr(outs[j].scriptPubKey.begin(), outs[j].scriptPubKey.end()), want[j]["script"].get_str()) << name;
            }
            EXPECT_EQ(yugen::RecordOutputs(tx, std::vector<bool>(ts.size(), false)).size(), want.size());   // indices never move
            const UniValue& tv = x["transfers"];
            ASSERT_EQ(tv.size(), ts.size()) << name;
            for (size_t t = 0; t < tv.size(); t++) {
                const UniValue& ins = tv[t]["inputs"];
                ASSERT_EQ(ins.size(), ts[t].vin.size()) << name;
                if (ins.empty()) continue;
                const auto th = ParseHex(tv[t]["transfer_hash"].get_str());
                std::array<uint8_t, 48> h48;
                std::copy(th.begin(), th.end(), h48.begin());
                std::vector<COutPoint> prevouts;
                for (size_t k = 0; k < ins.size(); k++) {
                    const auto txid = ParseHex(ins[k]["txid"].get_str());
                    EXPECT_TRUE(std::equal(txid.begin(), txid.end(), ts[t].vin[k].txid.begin())) << name;
                    EXPECT_EQ(HexStr(ts[t].vin[k].scriptSig), ins[k]["script_sig"].get_str()) << name;
                    prevouts.push_back(COutPoint(uint256(txid), (uint32_t)Num(ins[k]["index"])));
                }
                for (size_t k = 0; k < ins.size(); k++) {
                    const uint256 d = yugen::DepositSighash((uint32_t)Num(x["branch_id"]), (uint8_t)Num(x["network"]), h48, prevouts, k,
                                                            Num(ins[k]["amount"]), ParseHex(ins[k]["script_code"].get_str()));
                    EXPECT_EQ(HexStr(d.begin(), d.end()), ins[k]["sighash"].get_str()) << name << " input " << k;
                    inputs++;
                }
            }
            bundles++;
        } else if (kind == "envelope") {
            const UniValue& f = x["fields"];
            CMutableTransaction m = YugenTx(ParseHex(x["encoding"].get_str()), x["tx"].get_str() == "leaf" ? 10 : 0,
                                            x["tx"].get_str() == "leaf" ? 10 : 0);
            m.vin.resize(Num(f["vin"]));
            m.vout.resize(Num(f["vout"]), CTxOut(1, CScript() << OP_TRUE));
            if (f["shielded"].get_bool()) { m.vJoinSplit.resize(1); m.vJoinSplit[0].proof = libzcash::GrothProof(); }
            m.nLockTime = (uint32_t)Num(f["lock_time"]);
            m.nExpiryHeight = (uint32_t)Num(f["expiry_height"]);
            const CTransaction tx(m);
            const int h = (int)Num(x["height"]);
            CValidationState st;
            bool ok = (!tx.IsYugenBundle() || yugen::CheckLeafTransferStructure(tx, st)) && yugen::CheckLeafEnvelope(tx, h, 4096, st);
            std::string got = "ok";
            if (!ok) {
                const std::string r = st.GetRejectReason();
                got = r.find("transparent") != std::string::npos ? "Transparent" : r.find("shielded") != std::string::npos ? "Shielded" :
                      r.find("locktime") != std::string::npos ? "LockTime" : r.find("expiry") != std::string::npos ? "Expiry" : r;
            }
            // `Anchor`: the anchor resolves at no height; rule B2 (§7.9 rule 2 for a leaf) refuses it instead.
            const std::string want = x["result"].get_str();
            EXPECT_EQ(got, want == "Anchor" ? "ok" : want) << name;
            envelopes++;
        } else if (kind == "deposit-script") {
            EXPECT_EQ(yugen::DepositScriptOk(ParseHex(x["script"].get_str())), x["accepted"].get_bool()) << name;
            scripts++;
        }
    }
    EXPECT_EQ(exact + generic + helper, 52);
    EXPECT_EQ(exact, 15);   // the twelve VB rejections, Transfer(FeeClass) and the two canary flags
    EXPECT_EQ(bundles, 18);
    EXPECT_EQ(inputs, 6);
    EXPECT_EQ(envelopes, 35);
    EXPECT_EQ(scripts, 9);
}

// §15.5 and §15.6 B6 at the node: a bundle of a deposit (one P2PKH coin, change) and a withdrawal at
// block 33 of the YugenChain fixture. ConnectBundleCoins spends the coin and creates the outputs at
// the bundle's txid (indices across records); yugen::ConnectBlock verifies the deposit's script
// against dep_sighash with the helper's transfer hash. A missing coin is a skip (S2) whose outputs
// keep their indices; a P2SH coin, a broken signature or an unbalanced deposit is a failure.
namespace {
struct VbBundle {
    CKey key;
    COutPoint coin{uint256S("c0"), 1};
    CAmount coinValue = 3000000, deposit = 2500000, change = 500000, withdrawal = 400000;
    std::array<uint8_t, 48> th0{}, th1{};
    std::vector<unsigned char> sig;
    CScript wOut;   // the withdrawal record's output script (empty: Spk())
    CScript Spk() const { return GetScriptForDestination(key.GetPubKey().GetID()); }
    static void Compact(std::vector<unsigned char>& b, uint64_t n) { b.push_back((uint8_t)n); }   // n < 253
    static void Le(std::vector<unsigned char>& b, uint64_t v, int n) { for (int i = 0; i < n; i++) b.push_back((v >> (8 * i)) & 0xff); }
    std::vector<unsigned char> Transfer(uint8_t nf, int64_t vb) const
    {
        std::vector<unsigned char> t(yugen::FIXED_LEN, 0);
        t[1] = (YugenChain::ACT / 16) & 0xff;
        t[2] = yugen::VB;
        t[4] = nf;
        t[4 + 32] = nf + 1;
        Le(t, (uint64_t)vb, 8);
        return t;
    }
    std::vector<unsigned char> Field(const uint256& h0, const std::vector<unsigned char>& scriptSig, CAmount dep) const
    {
        std::vector<unsigned char> b{yugen::BUNDLE_VERSION, 0x01, (uint8_t)((YugenChain::ACT / 16) & 0xff)};
        b.insert(b.end(), 48, 0xaa);
        b.insert(b.end(), 48, 0xbb);
        b.insert(b.end(), h0.begin(), h0.end());
        b.insert(b.end(), {0x00, 0x00, 0x00, 0x02});   // empty payee table; a leaf node of two transfers
        b.insert(b.end(), 6, 0x00);
        auto t0 = Transfer(20, -dep);
        b.insert(b.end(), t0.begin(), t0.end());
        const CScript s = Spk();
        Compact(b, 1); Le(b, change, 8); Compact(b, s.size()); b.insert(b.end(), s.begin(), s.end());
        Compact(b, 1); b.insert(b.end(), coin.hash.begin(), coin.hash.end()); Le(b, coin.n, 4);
        Compact(b, scriptSig.size()); b.insert(b.end(), scriptSig.begin(), scriptSig.end());
        auto t1 = Transfer(30, withdrawal);
        b.insert(b.end(), t1.begin(), t1.end());
        const CScript w = wOut.empty() ? s : wOut;
        Compact(b, 1); Le(b, withdrawal, 8); Compact(b, w.size()); b.insert(b.end(), w.begin(), w.end());
        b.insert(b.end(), 64, 0x00);
        return b;
    }
    CTransaction Tx(const uint256& h0, bool goodSig = true, CAmount dep = -1) const
    {
        if (dep < 0) dep = deposit;
        const CScript spk = Spk();
        const uint256 d = yugen::DepositSighash(CurrentEpochBranchId(YugenChain::ACT + 1, Params().GetConsensus()), 2, th0, {coin}, 0,
                                                coinValue, std::vector<unsigned char>(spk.begin(), spk.end()));
        std::vector<unsigned char> s;
        EXPECT_TRUE(key.Sign(d, s));
        s.push_back(SIGHASH_ALL);
        if (!goodSig) s[10] ^= 1;
        const CScript scriptSig = CScript() << s << ToByteVector(key.GetPubKey());
        CMutableTransaction m = YugenTx(Field(h0, std::vector<unsigned char>(scriptSig.begin(), scriptSig.end()), dep), 0, 0);
        m.nExpiryHeight = YugenChain::ACT + yugen::ANCHOR_WINDOW;
        return CTransaction(m);
    }
    VbBundle()
    {
        key = CKey::TestOnlyRandomKey(true);
        th0.fill(0x51);
        th1.fill(0x52);
        setenv("YUGEN_FAKE_TRANSFERS", ("{\"transfer_hash\":\"" + HexStr(th0) + "\"},{\"transfer_hash\":\"" + HexStr(th1) + "\"}").c_str(), 1);
    }
    ~VbBundle() { unsetenv("YUGEN_FAKE_TRANSFERS"); }
};
} // namespace

TEST(Yugen, BundleCoinsUndecidedIsANodeFault) {
    // Review M-1: a state fault in ConnectBundleCoins leaves the bundle undecided (no coins entry). The state
    // can be replayed by the next Ensure (a transient fault), so main.cpp must not go on to yugen::ConnectBlock,
    // which accepts a bundle without a coins entry when it has no deposit: CheckBlockCoinsDecided fails the
    // block as a node fault (never a verdict), by the accounting every node fault takes (yugen::NodeFault).
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    VbBundle vb;
    CCoinsViewDummy base;
    c.i2.nHeight = YugenChain::ACT + 1; c.i2.pprev = &c.i1;
    const CTransaction bundle = vb.Tx(c.h0);
    {
        CCoinsViewCache view(&base);
        CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState st;
        yugen::SetTestEnsureFaults(1);
        EXPECT_TRUE(yugen::ConnectBundleCoins(bundle, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st));
        EXPECT_TRUE(bc.undecided);
        EXPECT_EQ(bc.bundles.count(bundle.GetHash()), 0u);
        // One fault path (review M1): the accounting of a helper fault. Never a verdict (the body is reset
        // and fetched again, no BLOCK_FAILED_VALID), bounded by HELPER_RETRIES_MAX.
        const CBlock blk = YugenChain::Block({bundle});
        EXPECT_FALSE(yugen::CheckBlockCoinsDecided(bc, blk, c.i2.nHeight, st));
        EXPECT_FALSE(st.IsError());
        EXPECT_TRUE(st.IsInvalid());
        EXPECT_TRUE(st.CorruptionPossible());
        EXPECT_EQ(st.GetRejectReason(), "yugen-verifier-failed");
        std::string last;
        for (int i = 1; i < yugen::HELPER_RETRIES_MAX; i++) {
            CValidationState again;
            EXPECT_FALSE(yugen::CheckBlockCoinsDecided(bc, blk, c.i2.nHeight, again));
            EXPECT_TRUE(again.CorruptionPossible());
            last = again.GetRejectReason();
        }
        EXPECT_EQ(last, "yugen-verifier-gave-up");
        EXPECT_TRUE(yugen::HelperGaveUp(blk));
    }
    {
        // The fault was transient: the state comes back (a node's Ensure replays it from disk; here the seed
        // block is connected again) and the next pass decides the bundle.
        ASSERT_TRUE(c.ConnectSeed());
        CCoinsViewCache view(&base);
        CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState st;
        EXPECT_TRUE(yugen::ConnectBundleCoins(bundle, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st));
        EXPECT_FALSE(bc.undecided);
        EXPECT_EQ(bc.bundles.count(bundle.GetHash()), 1u);
        EXPECT_TRUE(yugen::CheckBlockCoinsDecided(bc, YugenChain::Block({bundle}), c.i2.nHeight, st));
    }
    yugen::SetTestEnsureFaults(0);
}

// SPEC-234 (§15.6 B1b): a bundle txid is mined at most once: not twice in one block, and not again within
// BUNDLE_ONCE_WINDOW blocks. Decided in the coins pass, before anything of the bundle is decided or applied,
// from the chain's txids only.
TEST(Yugen, BundleMinedOnce) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    const CTransaction leaf = YugenChain::Leaf(1, 2);
    const CTransaction bundle = AnchoredBundle(c.h0);
    CCoinsViewDummy base;
    c.i2.nHeight = YugenChain::ACT + 1; c.i2.pprev = &c.i1;
    yugen::BlockCoins bc33;
    {
        // The same bundle twice in one block: a verdict at the second copy, with nothing of it written.
        CCoinsViewCache view(&base);
        CTxUndo u0, u1, u2; CAmount delta = 0; CValidationState st;
        st.SetMerkleRootChecked(); st.SetBlockCommitmentsChecked();   // as main.cpp pins the body
        ASSERT_TRUE(yugen::ConnectBundleCoins(leaf, view, u0, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc33, delta, st));
        ASSERT_TRUE(yugen::ConnectBundleCoins(bundle, view, u1, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc33, delta, st));
        const yugen::BlockCoins before = bc33;
        EXPECT_FALSE(yugen::ConnectBundleCoins(bundle, view, u2, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc33, delta, st));
        EXPECT_EQ(st.GetRejectReason(), "bad-yugen-bundle-duplicate");
        int dos = 0;
        EXPECT_TRUE(st.IsInvalid(dos));
        EXPECT_EQ(dos, 100);
        EXPECT_FALSE(st.CorruptionPossible());               // a verdict: the txids are in the Merkle root
        EXPECT_TRUE(u2.vprevout.empty());
        EXPECT_EQ(bc33.debited, before.debited);
        EXPECT_EQ(bc33.nfs, before.nfs);
        EXPECT_EQ(bc33.bundles.at(bundle.GetHash()).applied, before.bundles.at(bundle.GetHash()).applied);
    }
    // Block 33 = [coinbase, leaf, bundle] connects (one copy).
    CBlock b = YugenChain::Block({leaf, bundle});
    b.vYugenProofs.push_back({bundle.GetHash(), {{1, 2, 3}, {4, 5}}});
    CValidationState st;
    ASSERT_TRUE(c.Connect(b, false, st, bc33.bundles)) << st.GetRejectReason();
    auto at = [&](int h) {
        CBlockIndex next;
        next.nHeight = h; next.pprev = &c.i2;
        CCoinsViewCache view(&base);
        CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState s2;
        const bool ok = yugen::ConnectBundleCoins(bundle, view, undo, &next, Params(), SCRIPT_VERIFY_P2SH, bc, delta, s2);
        return ok ? std::string("ok") : s2.GetRejectReason();
    };
    // In a later block: refused in each of the next 95 blocks; block 33 + 96 no longer reads block 33 (the
    // envelope and the anchors refuse the copy there, B1a and B2).
    EXPECT_EQ(at(YugenChain::ACT + 2), "bad-yugen-bundle-duplicate");
    EXPECT_EQ(at(YugenChain::ACT + 1 + yugen::BUNDLE_ONCE_WINDOW), "bad-yugen-bundle-duplicate");
    EXPECT_EQ(at(YugenChain::ACT + 2 + yugen::BUNDLE_ONCE_WINDOW), "ok");
    EXPECT_LT(yugen::ResolveAnchor(bundle.yugen.transfer[2], YugenChain::ACT + 2 + yugen::BUNDLE_ONCE_WINDOW, YugenChain::ACT), 0);
    // A leaf of that block is not this rule's matter (its nullifiers refuse a second copy).
    {
        CBlockIndex next;
        next.nHeight = YugenChain::ACT + 2; next.pprev = &c.i2;
        CCoinsViewCache view(&base);
        CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState s2;
        EXPECT_TRUE(yugen::ConnectBundleCoins(leaf, view, undo, &next, Params(), SCRIPT_VERIFY_P2SH, bc, delta, s2));
        CBlockIndex i3;
        uint256 h3 = uint256S("33");
        i3.nHeight = YugenChain::ACT + 2; i3.pprev = &c.i2; i3.phashBlock = &h3;
        CValidationState s4;
        s4.SetMerkleRootChecked(); s4.SetBlockCommitmentsChecked();
        yugen::BlockResult res;
        EXPECT_FALSE(yugen::ConnectBlock(YugenChain::Block({leaf}), &i3, Params(), true, s4, res, {}));
        EXPECT_EQ(s4.GetRejectReason(), "bad-yugen-nullifier-spent");
    }
    // Disconnecting the block removes its txids from the record: the bundle may be mined again.
    yugen::DisconnectBlock(&c.i2);
    yugen::EndDisconnect();
    {
        CCoinsViewCache view(&base);
        CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState s2;
        EXPECT_TRUE(yugen::ConnectBundleCoins(bundle, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, s2)) << s2.GetRejectReason();
    }
}

// yugen-spec 0.6.0 vectors/bundle_rules.json kind bundle-once (SPEC-234): the window over the block records.
TEST(Yugen, BundleOnceVectors) {
    const char* b = std::getenv("YUGEN_BUNDLE_VECTORS");
    if (!b) YUGEN_VECTORS_MISSING("YUGEN_BUNDLE_VECTORS not set");
    const std::string path = (fs::path(b).parent_path() / "bundle_rules.json").string();
    std::ifstream f(path);
    std::stringstream ss; ss << f.rdbuf();
    UniValue doc;
    ASSERT_TRUE(doc.read(ss.str())) << path;
    const UniValue& v = doc["vectors"];
    int n = 0, dups = 0;
    for (size_t i = 0; i < v.size(); i++) {
        if (!v[i]["kind"].isStr() || v[i]["kind"].get_str() != "bundle-once") continue;
        n++;
        const int h = v[i]["h"].get_int();
        EXPECT_EQ(v[i]["window"].get_int(), yugen::BUNDLE_ONCE_WINDOW);
        yugen::PoolState s;
        for (const UniValue& blk : v[i]["chain"].getValues())
            for (const UniValue& t : blk["txids"].getValues())
                s.blocks[blk["height"].get_int()].transfers.emplace_back(uint256S(t.get_str()), std::vector<unsigned char>());
        for (auto& rec : s.blocks) yugen::IndexRecord(rec.second);   // as every record of the node's state is
        std::set<uint256> earlier;
        int index = -1;
        const auto& txs = v[i]["block"].getValues();
        for (size_t k = 0; k < txs.size() && index < 0; k++) {
            const uint256 txid = uint256S(txs[k]["txid"].get_str());
            EXPECT_EQ(yugen::MinedWithin(s, txid, h), yugen::MinedWithinScan(s, txid, h));
            if (txs[k]["bundle"].get_bool() && (earlier.count(txid) || yugen::MinedWithin(s, txid, h))) index = (int)k;
            earlier.insert(txid);
        }
        const std::string name = v[i]["name"].isStr() ? v[i]["name"].get_str() : std::to_string(i);
        EXPECT_EQ(index < 0 ? "ok" : "bad-yugen-bundle-duplicate", v[i]["result"].get_str()) << name;
        if (index >= 0) { dups++; EXPECT_EQ(index, v[i]["index"].get_int()) << name; }
        else EXPECT_TRUE(v[i]["index"].isNull()) << name;
    }
    EXPECT_GE(n, 10);
    EXPECT_GE(dups, 4);
}

// Review M-3: a block refused after yugen::ConnectBlock applied it (the coinbase limit, scripts, the vault
// rules) leaves the state at its parent: AbandonBlock undoes exactly that block, and nothing else.
TEST(Yugen, AbandonedBlockIsUndone) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    const CBlock b = YugenChain::Block({YugenChain::Leaf(1, 2)});
    CValidationState st;
    ASSERT_TRUE(c.Connect(b, false, st)) << st.GetRejectReason();
    EXPECT_EQ(*yugen::PoolBalanceAfter(&c.i2, Params()), 1000000 - (CAmount)yugen::BASE_FEE);
    yugen::AbandonBlock(uint256S("77"));                     // another block: nothing happens
    EXPECT_EQ(*yugen::PoolBalanceAfter(&c.i2, Params()), 1000000 - (CAmount)yugen::BASE_FEE);
    yugen::AbandonBlock(b.GetHash());
    EXPECT_EQ(*yugen::PoolBalanceAfter(&c.i1, Params()), 0);
    yugen::AbandonBlock(b.GetHash());                        // once only
    EXPECT_EQ(*yugen::PoolBalanceAfter(&c.i1, Params()), 0);
    // Its nullifiers are free again: the same transfer connects in another block.
    CValidationState again;
    EXPECT_TRUE(c.Connect(YugenChain::Block({YugenChain::Leaf(1, 2), YugenChain::Leaf(3, 4)}), false, again)) << again.GetRejectReason();
}

// Policy (review M-2 and the deposit test): a deposit is a transfer with value_balance < 0, as consensus
// tests it, and each is tested from the balance the earlier transfers left.
TEST(Yugen, DepositsFitThePoolCap) {
    const CAmount fee = (CAmount)yugen::BASE_FEE;
    const CTransaction dep = YugenChain::Leaf(1, 2, -1000000);          // B += 1,000,000 - fee
    EXPECT_TRUE(yugen::DepositsFit(dep, 0, 1000000 - fee));
    EXPECT_FALSE(yugen::DepositsFit(dep, 0, 1000000 - fee - 1));
    EXPECT_FALSE(yugen::DepositsFit(dep, 1, 1000000 - fee));
    // A deposit smaller than its fee has a positive debit and is still a deposit (the cap is tested).
    const CTransaction tiny = YugenChain::Leaf(1, 2, -1);
    EXPECT_GT(yugen::PoolDebit(tiny), 0);
    EXPECT_FALSE(yugen::DepositsFit(tiny, 200000, 100000));
    EXPECT_TRUE(yugen::DepositsFit(tiny, 199999, 100000));
    // A withdrawal is never refused by the cap.
    EXPECT_TRUE(yugen::DepositsFit(YugenChain::Leaf(1, 2, 500), 1000, 0));
    // The record run a bundle may add: 9 bytes and the script per payee; none for a leaf.
    EXPECT_EQ(yugen::TxRunBytesMax(dep), 0u);
}

TEST(Yugen, BundleVbRecordsConnect) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    VbBundle vb;
    CCoinsViewDummy base;
    auto run = [&](const CTransaction& bundle, CCoinsViewCache& view, CTxUndo& undo, yugen::BlockCoins& bc,
                   CAmount& delta, CValidationState& st) {
        c.i2.nHeight = YugenChain::ACT + 1; c.i2.pprev = &c.i1;
        bc.nfs.clear(); bc.bundles.clear();
        const CTransaction leaf = YugenChain::Leaf(1, 2);   // funds the pool before the bundle
        CTxUndo u0;
        EXPECT_TRUE(yugen::ConnectBundleCoins(leaf, view, u0, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st));
        if (!yugen::ConnectBundleCoins(bundle, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st)) return false;
        CBlock b = YugenChain::Block({leaf, bundle});
        b.vYugenProofs.push_back({bundle.GetHash(), {{1, 2, 3}, {4, 5}}});
        return c.Connect(b, true, st, bc.bundles);
    };
    auto withCoin = [&](CCoinsViewCache& view, const CScript& spk) {
        CCoinsModifier m = view.ModifyCoins(vb.coin.hash);
        m->nHeight = 1;
        m->vout.resize(vb.coin.n + 1);
        m->vout[vb.coin.n] = CTxOut(vb.coinValue, spk);
    };
    {
        // Applied: the coin is spent, the change (index 0) and the withdrawal (index 1) are created.
        const CTransaction bundle = vb.Tx(c.h0);
        CCoinsViewCache view(&base);
        withCoin(view, vb.Spk());
        CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState st;
        st.SetMerkleRootChecked(); st.SetBlockCommitmentsChecked();
        EXPECT_TRUE(run(bundle, view, undo, bc, delta, st)) << st.GetRejectReason();
        EXPECT_EQ(bc.bundles[bundle.GetHash()].applied, std::vector<bool>({true, true}));
        EXPECT_FALSE(view.AccessCoins(vb.coin.hash) && view.AccessCoins(vb.coin.hash)->IsAvailable(vb.coin.n));
        const CCoins* outs = view.AccessCoins(bundle.GetHash());
        ASSERT_TRUE(outs && outs->IsAvailable(0) && outs->IsAvailable(1));
        EXPECT_EQ(outs->vout[0].nValue, vb.change);
        EXPECT_EQ(outs->vout[1].nValue, vb.withdrawal);
        EXPECT_EQ(delta, vb.change + vb.withdrawal - vb.coinValue);
        EXPECT_EQ(yugen::UndoMask(undo), std::vector<bool>({true, true}));
        ASSERT_EQ(undo.vprevout.size(), 2u);
        EXPECT_EQ(undo.vprevout[1].txout.nValue, vb.coinValue);
        EXPECT_EQ(yugen::RecordPrevouts(bundle, yugen::UndoMask(undo)), std::vector<COutPoint>({vb.coin}));
        EXPECT_EQ(GetLegacySigOpCount(bundle), 2u);   // two P2PKH record outputs (§15.5)
        // The undo entry survives its serialization.
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << undo;
        CTxUndo back;
        ss >> back;
        EXPECT_EQ(yugen::UndoMask(back), std::vector<bool>({true, true}));
    }
    {
        // S2: no coin. The deposit is skipped, its change is never created, the withdrawal keeps index 1.
        const CTransaction bundle = vb.Tx(c.h0);
        CCoinsViewCache view(&base);
        CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState st;
        st.SetMerkleRootChecked(); st.SetBlockCommitmentsChecked();
        EXPECT_TRUE(run(bundle, view, undo, bc, delta, st)) << st.GetRejectReason();
        EXPECT_EQ(bc.bundles[bundle.GetHash()].applied, std::vector<bool>({false, true}));
        const CCoins* outs = view.AccessCoins(bundle.GetHash());
        ASSERT_TRUE(outs);
        EXPECT_FALSE(outs->IsAvailable(0));
        EXPECT_TRUE(outs->IsAvailable(1));
        EXPECT_EQ(undo.vprevout.size(), 1u);
    }
    {
        // N-D12 cost: the module is asked only for deposit coins that exist and are otherwise eligible, so a
        // peer's deposits of missing, immature or same-block outpoints cost no module lookups. The decisions
        // are unchanged: a missing or same-block coin is skipped, an existing one is asked once and applied.
        static size_t askedCount;
        askedCount = 0;
        yugen::g_moduleTracks = [](const std::vector<COutPoint>& outs, const CBlockIndex*, std::vector<bool>& t) {
            askedCount += outs.size();
            t.assign(outs.size(), false);
            return yugen::ModuleAnswer::KNOWN;
        };
        {
            const CTransaction bundle = vb.Tx(c.h0);
            CCoinsViewCache view(&base);
            CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState st;
            st.SetMerkleRootChecked(); st.SetBlockCommitmentsChecked();
            EXPECT_TRUE(run(bundle, view, undo, bc, delta, st)) << st.GetRejectReason();
            EXPECT_EQ(bc.bundles[bundle.GetHash()].applied, std::vector<bool>({false, true}));
            EXPECT_EQ(askedCount, 0u);   // no coin: never asked
        }
        {
            const CTransaction bundle = vb.Tx(c.h0);
            CCoinsViewCache view(&base);
            withCoin(view, vb.Spk());
            view.ModifyCoins(vb.coin.hash)->nHeight = YugenChain::ACT + 1;
            CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState st;
            st.SetMerkleRootChecked(); st.SetBlockCommitmentsChecked();
            EXPECT_TRUE(run(bundle, view, undo, bc, delta, st)) << st.GetRejectReason();
            EXPECT_EQ(bc.bundles[bundle.GetHash()].applied, std::vector<bool>({false, true}));
            EXPECT_EQ(askedCount, 0u);   // a coin of the bundle's own block: never asked
        }
        {
            const CTransaction bundle = vb.Tx(c.h0);
            CCoinsViewCache view(&base);
            withCoin(view, vb.Spk());
            CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState st;
            st.SetMerkleRootChecked(); st.SetBlockCommitmentsChecked();
            EXPECT_TRUE(run(bundle, view, undo, bc, delta, st)) << st.GetRejectReason();
            EXPECT_EQ(bc.bundles[bundle.GetHash()].applied, std::vector<bool>({true, true}));
            EXPECT_EQ(askedCount, 1u);   // an eligible coin: asked once
        }
        yugen::g_moduleTracks = nullptr;
    }
    auto refused = [&](const CTransaction& bundle, const CScript& spk) {
        CCoinsViewCache view(&base);
        withCoin(view, spk);
        CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState st;
        st.SetMerkleRootChecked(); st.SetBlockCommitmentsChecked();
        EXPECT_FALSE(run(bundle, view, undo, bc, delta, st));
        EXPECT_TRUE(st.IsInvalid());
        return st.GetRejectReason();
    };
    EXPECT_EQ(refused(vb.Tx(c.h0), GetScriptForDestination(CScriptID(vb.Spk()))), "bad-yugen-bundle-deposit-coin");
    EXPECT_EQ(refused(vb.Tx(c.h0, false), vb.Spk()), "bad-yugen-bundle-deposit-script");
    EXPECT_EQ(refused(vb.Tx(c.h0, true, vb.deposit - 1), vb.Spk()), "bad-yugen-bundle-deposit-balance");
    auto skippedDeposit = [&](int coinHeight) {
        const CTransaction bundle = vb.Tx(c.h0);
        CCoinsViewCache view(&base);
        withCoin(view, vb.Spk());
        view.ModifyCoins(vb.coin.hash)->nHeight = coinHeight;
        CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState st;
        st.SetMerkleRootChecked(); st.SetBlockCommitmentsChecked();
        EXPECT_TRUE(run(bundle, view, undo, bc, delta, st)) << st.GetRejectReason();
        EXPECT_EQ(bc.bundles[bundle.GetHash()].applied, std::vector<bool>({false, true}));
        EXPECT_EQ(yugen::UndoMask(undo), std::vector<bool>({false, true}));
        EXPECT_TRUE(view.AccessCoins(vb.coin.hash)->IsAvailable(vb.coin.n));   // the coin stays unspent
    };
    {
        // N-D12, S2: a coin the YED module tracks after the parent (here: a token) is skipped, never spent.
        static COutPoint tracked;
        tracked = vb.coin;
        yugen::g_moduleTracks = [](const std::vector<COutPoint>& outs, const CBlockIndex*, std::vector<bool>& t) {
            t.clear();
            for (const auto& o : outs) t.push_back(o == tracked);
            return yugen::ModuleAnswer::KNOWN;
        };
        skippedDeposit(1);
        yugen::g_moduleTracks = nullptr;
    }
    {
        // N-D12: the module cannot answer (its index stopped, unhealthy or not at the parent). A block being
        // connected is a local failure (state.IsError, so no BLOCK_FAILED_VALID), never invalid, and nothing is
        // spent; a re-verified active-chain block takes the decision its undo entry recorded.
        yugen::g_moduleTracks = [](const std::vector<COutPoint>& outs, const CBlockIndex*, std::vector<bool>& t) {
            t.assign(outs.size(), false);
            return yugen::ModuleAnswer::UNKNOWN;
        };
        auto once = [&](const std::vector<bool>* recorded, CCoinsViewCache& view, CTxUndo& undo, CValidationState& st) {
            const CTransaction bundle = vb.Tx(c.h0);
            withCoin(view, vb.Spk());
            c.i2.nHeight = YugenChain::ACT + 1; c.i2.pprev = &c.i1;
            yugen::BlockCoins bc; CAmount delta = 0;
            return yugen::ConnectBundleCoins(bundle, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st, recorded);
        };
        {
            CCoinsViewCache view(&base); CTxUndo undo; CValidationState st;
            EXPECT_FALSE(once(nullptr, view, undo, st));
            EXPECT_TRUE(st.IsError());
            EXPECT_FALSE(st.IsInvalid());
            EXPECT_TRUE(view.AccessCoins(vb.coin.hash)->IsAvailable(vb.coin.n));
        }
        {
            const std::vector<bool> skipped{false, true};
            CCoinsViewCache view(&base); CTxUndo undo; CValidationState st;
            EXPECT_TRUE(once(&skipped, view, undo, st)) << st.GetRejectReason();
            EXPECT_EQ(yugen::UndoMask(undo), skipped);
            EXPECT_TRUE(view.AccessCoins(vb.coin.hash)->IsAvailable(vb.coin.n));
        }
        {
            const std::vector<bool> applied{true, true};
            CCoinsViewCache view(&base); CTxUndo undo; CValidationState st;
            EXPECT_TRUE(once(&applied, view, undo, st)) << st.GetRejectReason();
            EXPECT_EQ(yugen::UndoMask(undo), applied);
            EXPECT_FALSE(view.AccessCoins(vb.coin.hash) && view.AccessCoins(vb.coin.hash)->IsAvailable(vb.coin.n));
        }
        yugen::g_moduleTracks = nullptr;
    }
    // N-D12, S2: a coin created in the bundle's own block is skipped (the module's state at the parent
    // cannot tell whether an earlier transaction of the block made it a token).
    skippedDeposit(YugenChain::ACT + 1);
    {
        // S3 (§13.3.6): a deposit that would take B above cap(h) is skipped: its coin stays unspent, its
        // change is never created; the withdrawal after it applies.
        VbBundle big;
        big.coinValue = YugenChain::Cap() + 1000000;
        big.deposit = big.coinValue - big.change;
        const CTransaction bundle = big.Tx(c.h0);
        CCoinsViewCache view(&base);
        {
            CCoinsModifier m = view.ModifyCoins(big.coin.hash);
            m->nHeight = 1;
            m->vout.resize(big.coin.n + 1);
            m->vout[big.coin.n] = CTxOut(big.coinValue, big.Spk());
        }
        CTxUndo undo; yugen::BlockCoins bc; CAmount delta = 0; CValidationState st;
        st.SetMerkleRootChecked(); st.SetBlockCommitmentsChecked();
        EXPECT_TRUE(run(bundle, view, undo, bc, delta, st)) << st.GetRejectReason();
        EXPECT_EQ(bc.bundles[bundle.GetHash()].applied, std::vector<bool>({false, true}));
        ASSERT_TRUE(view.AccessCoins(big.coin.hash));
        EXPECT_TRUE(view.AccessCoins(big.coin.hash)->IsAvailable(big.coin.n));
        const CCoins* outs = view.AccessCoins(bundle.GetHash());
        ASSERT_TRUE(outs);
        EXPECT_FALSE(outs->IsAvailable(0));
        EXPECT_TRUE(outs->IsAvailable(1));
    }
    {
        // N-D12: a record output the vault primitive or the YED module would read (V- or I-shaped, an act)
        // fails the bundle: neither sees record outputs.
        vault::VaultParams v;
        v.tag = yellowback::YED_TAG;
        v.cancelSetId = uint256S("11");
        v.setId = uint256S("22");
        v.delay = 10;
        v.ownerHeight = 500;
        v.appHeight = 500;
        v.owner = CPQKeyID(pq::SCHEME_SLH_DSA_SHA2_128S, uint256S("33"));
        VbBundle shaped;
        shaped.wOut = vault::BuildVault(v);
        ASSERT_FALSE(shaped.wOut.empty());
        EXPECT_EQ(refused(shaped.Tx(c.h0), shaped.Spk()), "bad-yugen-bundle-record-output");
        v.tag = vault::Tag{{0x4e, 0x59, 0x45, 0x43}};   // an unregistered tag: still a vault
        shaped.wOut = vault::BuildVault(v);
        EXPECT_EQ(refused(shaped.Tx(c.h0), shaped.Spk()), "bad-yugen-bundle-record-output");
    }
}

// Prover pay (spec 0.6.0 §13.3.3, §13.3.12): the coinbase's last outputs must be the record run the
// helper's bundle_pay reports, one output per distinct payout script in first-paid order, P_s summed.
// A run off by one zatoshi, a missing output or a merged pair is refused (bad-yugen-coinbase-*).
TEST(Yugen, BundleProverPayRunInCoinbase) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    VbBundle vb;
    CCoinsViewDummy base;
    struct Unset { ~Unset() { unsetenv("YUGEN_FAKE_RECORDS"); } } unset;
    // Two provers: script 51 paid twice (7 + 2), script 52 once (3).
    setenv("YUGEN_FAKE_RECORDS", "{\"script\":\"51\",\"pay\":7},{\"script\":\"52\",\"pay\":3},{\"script\":\"51\",\"pay\":2}", 1);
    const CScript s1 = CScript() << OP_TRUE, s2 = CScript() << OP_2;
    auto connect = [&](const std::vector<CTxOut>& tail, std::string& reason) {
        CCoinsViewCache view(&base);
        {
            CCoinsModifier m = view.ModifyCoins(vb.coin.hash);
            m->nHeight = 1;
            m->vout.resize(vb.coin.n + 1);
            m->vout[vb.coin.n] = CTxOut(vb.coinValue, vb.Spk());
        }
        c.i2.nHeight = YugenChain::ACT + 1; c.i2.pprev = &c.i1;
        yugen::BlockCoins bc; CAmount delta = 0; CValidationState st; CTxUndo u0, undo;
        const CTransaction leaf = YugenChain::Leaf(1, 2);
        const CTransaction bundle = vb.Tx(c.h0);
        EXPECT_TRUE(yugen::ConnectBundleCoins(leaf, view, u0, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st));
        EXPECT_TRUE(yugen::ConnectBundleCoins(bundle, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st));
        CBlock b = YugenChain::Block({leaf, bundle});
        CMutableTransaction cb(b.vtx[0]);
        for (const auto& o : tail) cb.vout.push_back(o);
        b.vtx[0] = CTransaction(cb);
        b.hashMerkleRoot = BlockMerkleRoot(b);
        b.vYugenProofs.push_back({bundle.GetHash(), {{1, 2, 3}, {4, 5}}});
        const bool ok = c.Connect(b, true, st, bc.bundles);
        reason = st.GetRejectReason();
        return ok;
    };
    std::string r;
    // (c) each payout script gets its own output, in first-paid order, with its pays summed.
    EXPECT_TRUE(connect({CTxOut(9, s1), CTxOut(3, s2)}, r)) << r;
    // (b) off by one zatoshi, either way, on either output.
    EXPECT_FALSE(connect({CTxOut(10, s1), CTxOut(3, s2)}, r)); EXPECT_EQ(r, "bad-yugen-coinbase-record-output");
    EXPECT_FALSE(connect({CTxOut(9, s1), CTxOut(2, s2)}, r)); EXPECT_EQ(r, "bad-yugen-coinbase-record-output");
    // The two scripts merged into one output, or swapped, are refused.
    EXPECT_FALSE(connect({CTxOut(12, s1)}, r)); EXPECT_EQ(r, "bad-yugen-coinbase-record-output");
    EXPECT_FALSE(connect({CTxOut(3, s2), CTxOut(9, s1)}, r)); EXPECT_EQ(r, "bad-yugen-coinbase-record-output");
    // (b) the run missing: the coinbase has only its miner output (one output, the run needs two).
    EXPECT_FALSE(connect({}, r)); EXPECT_EQ(r, "bad-yugen-coinbase-records-missing");
}

TEST(Yugen, BundleRecordInputTrackedByModule) {
    // N-D12: a bundle's record inputs are spent outside tx.vin; ConnectBundleCoins skips a deposit of a coin
    // the module tracks (S2, Yugen.BundleVbRecordsConnect), so the module itself never refuses the bundle for it
    // (a refusal would let anyone who makes the coin a token after the bundle is built void the bundle),
    // while a leaf (an ordinary input) spending the coin burns the YED.
    YugenChain c("accept");   // the chain parameters the bundle is built under
    VbBundle vb;
    const CTransaction bundle = vb.Tx(uint256S("01"));
    const yellowback::Params P = yellowback::RegtestParams(1, 15000, 10000, uint256S("aa"));
    yellowback::MemoryStateView view;
    yellowback::State st(view);
    yellowback::TokenRecord tok;
    tok.cents = 500;
    tok.nValue = vb.coinValue;
    tok.scriptPubKey = vb.Spk();
    tok.height = 5;
    st.Put(yellowback::keys::Token(vb.coin), tok);
    const yellowback::TxOutcome out = yellowback::ProcessTx(st, P, bundle, 10);
    EXPECT_FALSE(out.invalid) << out.log.verdict;
    EXPECT_TRUE(st.GetToken(vb.coin).has_value());   // the skipped deposit left the token alone
    CMutableTransaction leaf;
    leaf.vin.push_back(CTxIn(vb.coin));
    leaf.vout.push_back(CTxOut(vb.coinValue - 1000, vb.Spk()));
    const yellowback::TxOutcome burned = yellowback::ProcessTx(st, P, CTransaction(leaf), 10);
    EXPECT_FALSE(burned.invalid) << burned.log.verdict;
    EXPECT_EQ(burned.log.verdict, yellowback::verdict::BURNED);
    EXPECT_FALSE(st.GetToken(vb.coin).has_value());
}

// ConnectBundleCoins over bundles of any shape (one leaf node of one to four transfers, each a deposit
// or a withdrawal with its VB record), against coins in chosen states. The decisions only: no helper,
// no signatures (ConnectBlock checks those).
#include "consensus/consensus.h"

#include <random>

namespace {
struct GenTransfer {
    int64_t vb;
    uint8_t nf0, nf1;
    std::vector<std::pair<uint64_t, CScript>> vout;
    std::vector<COutPoint> vin;
    std::vector<CScript> scriptSigs = {};   // empty where missing
};
CTransaction GenBundle(const uint256& h0, const std::vector<GenTransfer>& ts)
{
    std::vector<unsigned char> b{yugen::BUNDLE_VERSION, 0x01, (uint8_t)((YugenChain::ACT / 16) & 0xff)};
    b.insert(b.end(), 48, 0xaa);
    b.insert(b.end(), 48, 0xbb);
    b.insert(b.end(), h0.begin(), h0.end());
    b.insert(b.end(), {0x00, 0x00, 0x00, (uint8_t)ts.size()});   // empty payee table; one leaf node
    b.insert(b.end(), ts.size() <= 2 ? 6 : 8, 0x00);
    for (const auto& g : ts) {
        std::vector<unsigned char> t(yugen::FIXED_LEN, 0);
        t[1] = (YugenChain::ACT / 16) & 0xff;
        t[2] = yugen::VB;
        t[4] = g.nf0;
        t[4 + 32] = g.nf1;
        VbBundle::Le(t, (uint64_t)g.vb, 8);
        b.insert(b.end(), t.begin(), t.end());
        VbBundle::Compact(b, g.vout.size());
        for (const auto& o : g.vout) {
            VbBundle::Le(b, o.first, 8);
            VbBundle::Compact(b, o.second.size());
            b.insert(b.end(), o.second.begin(), o.second.end());
        }
        if (g.vb > 0) continue;
        VbBundle::Compact(b, g.vin.size());
        for (size_t i = 0; i < g.vin.size(); i++) {
            const COutPoint& p = g.vin[i];
            b.insert(b.end(), p.hash.begin(), p.hash.end());
            VbBundle::Le(b, p.n, 4);
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
            ss << static_cast<const CScriptBase&>(i < g.scriptSigs.size() ? g.scriptSigs[i] : CScript());
            b.insert(b.end(), ss.begin(), ss.end());
        }
    }
    b.insert(b.end(), 64, 0x00);
    CMutableTransaction m = YugenTx(b, 0, 0);
    m.nExpiryHeight = YugenChain::ACT + yugen::ANCHOR_WINDOW;
    const CTransaction tx(m);
    EXPECT_EQ(tx.GetYugenTransfers().size(), ts.size());
    return tx;
}

// A deposit coin's state in the view before the bundle.
enum class CoinState { ABSENT, P2PKH, P2SH, SPENT, COINBASE, SAME_BLOCK };
struct GenCoin {
    COutPoint p;
    CoinState s;
    CAmount value;
};
CScript PayTo(uint8_t b) { return GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, b)))); }
CScript Shaped()
{
    vault::VaultParams v;
    v.tag = yellowback::YED_TAG;
    v.cancelSetId = uint256S("11");
    v.setId = uint256S("22");
    v.delay = 10;
    v.ownerHeight = 500;
    v.appHeight = 500;
    v.owner = CPQKeyID(pq::SCHEME_SLH_DSA_SHA2_128S, uint256S("33"));
    return vault::BuildVault(v);
}
void PutCoin(CCoinsViewCache& view, const GenCoin& c)
{
    if (c.s == CoinState::ABSENT) return;
    CCoinsModifier m = view.ModifyCoins(c.p.hash);
    m->nHeight = c.s == CoinState::SAME_BLOCK ? YugenChain::ACT + 1 : 1;
    m->fCoinBase = c.s == CoinState::COINBASE;
    m->vout.resize(c.p.n + 2);
    m->vout[c.p.n + 1] = CTxOut(1000, PayTo(0x77));   // keeps the entry when the coin itself is spent
    m->vout[c.p.n] = c.s == CoinState::SPENT ? CTxOut() : CTxOut(c.value, c.s == CoinState::P2SH ? GetScriptForDestination(CScriptID(PayTo(0x01))) : PayTo(0x01));
}

// What the module answers (the test's hook) and how many coins it was asked about.
std::set<COutPoint> g_tracked;
bool g_known = true;
size_t g_askedCount = 0;
yugen::ModuleAnswer Hook(const std::vector<COutPoint>& outs, const CBlockIndex*, std::vector<bool>& t)
{
    g_askedCount += outs.size();
    t.clear();
    for (const auto& o : outs) t.push_back(g_tracked.count(o) > 0);
    return g_known ? yugen::ModuleAnswer::KNOWN : yugen::ModuleAnswer::UNKNOWN;
}
struct ModuleHook {
    ModuleHook(bool known = true) { g_tracked.clear(); g_known = known; g_askedCount = 0; yugen::g_moduleTracks = Hook; }
    ~ModuleHook() { yugen::g_moduleTracks = nullptr; g_tracked.clear(); g_known = true; }
};

// A bundle's outcome: the reject reason ("error" for a node-local failure), else the applied mask and the
// deposit coins spent.
struct Outcome {
    std::string fail;
    std::vector<bool> applied;
    std::set<COutPoint> spent;
    bool operator==(const Outcome& o) const { return fail == o.fail && applied == o.applied && spent == o.spent; }
};
std::ostream& operator<<(std::ostream& os, const Outcome& o)
{
    os << "fail=" << o.fail << " applied=";
    for (bool a : o.applied) os << a;
    return os << " spent=" << o.spent.size();
}

Outcome RunConnect(YugenChain& c, const CTransaction& tx, const std::vector<GenCoin>& coins,
                   const std::set<std::array<uint8_t, 32>>& nfs, CAmount debited, const std::vector<bool>* recorded)
{
    CCoinsViewDummy base;
    CCoinsViewCache view(&base);
    for (const auto& k : coins) PutCoin(view, k);
    c.i2.nHeight = YugenChain::ACT + 1; c.i2.pprev = &c.i1;
    yugen::BlockCoins bc;
    bc.nfs = nfs;
    bc.debited = debited;
    CTxUndo undo; CAmount delta = 0; CValidationState st;
    Outcome o;
    if (!yugen::ConnectBundleCoins(tx, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st, recorded)) {
        o.fail = st.IsError() ? "error" : st.GetRejectReason();
        return o;
    }
    o.applied = bc.bundles[tx.GetHash()].applied;
    for (const auto& k : coins) {
        if (k.s == CoinState::ABSENT || k.s == CoinState::SPENT) continue;
        const CCoins* e = view.AccessCoins(k.p.hash);
        if (!e || !e->IsAvailable(k.p.n)) o.spent.insert(k.p);
    }
    return o;
}

std::array<uint8_t, 32> Nf(uint8_t b) { std::array<uint8_t, 32> n{}; n[0] = b; return n; }
} // namespace

TEST(Yugen, BundlePreScanStopsAtFailingTransfer) {
    // N-D12 cost: the module is asked only about deposits before the first transfer that fails the
    // bundle; the bundle fails with that transfer's reason whatever the module says. A withdrawal of any
    // size is no failure of the bundle (no per-withdrawal maximum).
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    const GenCoin a{COutPoint(uint256S("a1"), 0), CoinState::P2PKH, 2000000};
    const uint64_t large = 100000 * (uint64_t)COIN;
    const GenTransfer dep{-1500000, 1, 2, {{500000, PayTo(1)}}, {a.p}};
    const GenTransfer wide{(int64_t)large, 3, 4, {{large, PayTo(2)}}, {}};
    const GenTransfer shaped{400000, 5, 6, {{400000, Shaped()}}, {}};
    const GenTransfer fine{400000, 7, 8, {{400000, PayTo(3)}}, {}};
    ModuleHook hook;
    g_tracked.insert(a.p);   // the module would skip the deposit: the failure still wins
    auto run = [&](const std::vector<GenTransfer>& ts) { g_askedCount = 0; return RunConnect(c, GenBundle(c.h0, ts), {a}, {}, 0, nullptr); };
    EXPECT_EQ(run({shaped, dep}).fail, "bad-yugen-bundle-record-output");
    EXPECT_EQ(g_askedCount, 0u);
    EXPECT_EQ(run({fine, shaped, dep, dep}).fail, "bad-yugen-bundle-record-output");
    EXPECT_EQ(g_askedCount, 0u);
    // A deposit before the failing transfer is asked; the bundle still fails.
    EXPECT_EQ(run({dep, shaped}).fail, "bad-yugen-bundle-record-output");
    EXPECT_EQ(g_askedCount, 1u);
    g_tracked.clear();
    const Outcome ok = run({dep, fine});
    EXPECT_EQ(ok.fail, "");
    EXPECT_EQ(ok.applied, std::vector<bool>({true, true}));
    EXPECT_EQ(g_askedCount, 1u);
    const Outcome free = run({wide, dep});
    EXPECT_EQ(free.fail, "");
    EXPECT_EQ(free.applied, std::vector<bool>({true, true}));
}

// CheckMempoolTx at the test chain's tip (block 32, so a candidate for block 33), with pcoinsTip over
// `coins` and an unlimited peer budget.
namespace {
struct MempoolAtTip {
    CBlockIndex next;
    uint256 nextHash = uint256S("77");
    CCoinsViewDummy base;
    CCoinsViewCache view{&base};
    CCoinsViewCache* saved = pcoinsTip;
    CTxMemPool pool{CFeeRate(0)};
    MempoolAtTip(YugenChain& c, const std::vector<GenCoin>& coins)
    {
        for (const auto& k : coins) PutCoin(view, k);
        pcoinsTip = &view;
        mapArgs["-yugenpeerverifyrate"] = "0";
        next.nHeight = YugenChain::ACT + 1; next.pprev = &c.i1; next.phashBlock = &nextHash;
        yugen::DisconnectBlock(&next);                       // the mempool checks take its parent, block 32
    }
    ~MempoolAtTip() { yugen::EndDisconnect(); pcoinsTip = saved; mapArgs.erase("-yugenpeerverifyrate"); }
    // Peer `peer`'s candidate: whether it was accepted, its reason, and whether the peer was judged.
    std::tuple<bool, std::string, bool> Check(const CTransaction& tx, int64_t peer)
    {
        yugen::PeerVerifyScope scope(peer);
        CValidationState st;
        bool ok = yugen::CheckMempoolTx(tx, pool, Params(), st);
        return {ok, st.GetRejectReason(), scope.Judged()};
    }
};
} // namespace

// A helper failure on a mempool candidate (the peer's proof bytes can cause one) starts the peer's
// back-off and is remembered at this tip: the same bytes from a second peer do not run the helper
// again; the same leaf with other proofs (an honest copy) has another key and is judged on its own.
TEST(Yugen, MempoolHelperFailureIsRemembered) {
    YugenChain c("fail");
    ASSERT_TRUE(c.ConnectSeed());
    MempoolAtTip m(c, {});
    const CTransaction leaf = YugenChain::Leaf(11, 12);
    auto [ok1, why1, judged1] = m.Check(leaf, 1);
    EXPECT_FALSE(ok1);
    EXPECT_EQ(why1.rfind(yugen::VERIFIER_FAILED, 0), 0u) << why1;
    EXPECT_TRUE(judged1);
    const int runs = c.Calls("verify");
    EXPECT_GE(runs, 1);
    EXPECT_TRUE(yugen::KnownRefused(leaf));                 // main.cpp backs a replaying peer off
    auto [ok2, why2, judged2] = m.Check(leaf, 2);
    EXPECT_FALSE(ok2);
    EXPECT_EQ(why2, why1);
    EXPECT_FALSE(judged2);                                   // the cache answered: no token, no helper
    EXPECT_EQ(c.Calls("verify"), runs);
    CMutableTransaction other(leaf);
    other.yugen.proofB.push_back(3);
    const CTransaction copy(other);
    ASSERT_EQ(copy.GetHash(), leaf.GetHash());
    EXPECT_FALSE(yugen::KnownRefused(copy));
    auto [ok3, why3, judged3] = m.Check(copy, 2);
    EXPECT_FALSE(ok3);
    EXPECT_TRUE(judged3);
    EXPECT_GT(c.Calls("verify"), runs);                      // the other copy reached the helper
}

// A node-local fault before the helper (the YED module cannot say which coins it tracks) judged nothing:
// it starts no back-off for the peer and is not remembered.
TEST(Yugen, MempoolModuleFaultIsNotJudged) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    const GenCoin a{COutPoint(uint256S("a9"), 0), CoinState::P2PKH, 2000000};
    MempoolAtTip m(c, {a});
    ModuleHook hook(false);
    const GenTransfer dep{-1500000, 21, 22, {{500000, PayTo(1)}}, {a.p}};
    const CTransaction bundle = GenBundle(c.h0, {dep});
    yugen::PutProofs(bundle.GetHash(), {{1, 2, 3}, {4, 5}});
    auto [ok, why, judged] = m.Check(bundle, 1);
    EXPECT_FALSE(ok);
    EXPECT_EQ(why.rfind("yugen-module-unknown", 0), 0u) << why;
    EXPECT_EQ(g_askedCount, 1u);
    EXPECT_FALSE(judged);
    EXPECT_FALSE(yugen::KnownRefused(bundle));
    EXPECT_EQ(c.Calls("bundle"), 0);
}

// A node-local helper fault is not a verdict on the bytes, so it is not remembered: a helper that never
// ran (a missing binary) starts no back-off either; a timeout starts the back-off (the peer's bytes can
// cause one) but is retried. A helper failure on the node's own transaction (no peer scope) is not
// remembered, so a transient fault never blocks it.
TEST(Yugen, MempoolLocalHelperFaultIsNotRemembered) {
    {
        YugenChain c("accept");
        ASSERT_TRUE(c.ConnectSeed());
        ASSERT_TRUE(yugen::HelperAvailable());               // the registry root is known before the helper goes
        MempoolAtTip m(c, {});
        mapArgs["-yugenverifier"] = (c.dir / "no-such-helper").string();
        const CTransaction leaf = YugenChain::Leaf(13, 14);
        auto [ok, why, judged] = m.Check(leaf, 1);
        EXPECT_FALSE(ok);
        EXPECT_EQ(why, std::string(yugen::VERIFIER_FAILED) + ": " + yugen::HELPER_NOT_RUN + "exec failed");
        EXPECT_FALSE(judged);
        EXPECT_FALSE(yugen::KnownRefused(leaf));
    }
    {
        YugenChain c("slow");
        ASSERT_TRUE(c.ConnectSeed());
        MempoolAtTip m(c, {});
        mapArgs["-yugenmempoolverifytimeout"] = "1";
        const CTransaction leaf = YugenChain::Leaf(15, 16);
        auto [ok, why, judged] = m.Check(leaf, 1);
        mapArgs.erase("-yugenmempoolverifytimeout");
        EXPECT_FALSE(ok);
        EXPECT_EQ(why, std::string(yugen::VERIFIER_FAILED) + ": timeout");
        EXPECT_TRUE(judged);
        EXPECT_FALSE(yugen::KnownRefused(leaf));
    }
    {
        YugenChain c("fail");
        ASSERT_TRUE(c.ConnectSeed());
        MempoolAtTip m(c, {});
        const CTransaction leaf = YugenChain::Leaf(17, 18);
        auto [ok, why, judged] = m.Check(leaf, -1);           // sendrawtransaction, the wallet's rebroadcast
        EXPECT_FALSE(ok);
        EXPECT_EQ(why.rfind(yugen::VERIFIER_FAILED, 0), 0u) << why;
        EXPECT_FALSE(yugen::KnownRefused(leaf));
        auto [ok2, why2, judged2] = m.Check(leaf, 1);         // the same bytes from a peer: a verdict
        EXPECT_FALSE(ok2);
        EXPECT_TRUE(judged2);
        EXPECT_TRUE(yugen::KnownRefused(leaf));
    }
}

// A refusal cached from a peer's copy never refuses the node's own transaction: without a peer scope
// (sendrawtransaction, the wallet's rebroadcast) the cache is not read and the helper runs again. A tip
// change empties the cache.
TEST(Yugen, MempoolOwnTxSkipsRefusalCache) {
    YugenChain c("fail");
    ASSERT_TRUE(c.ConnectSeed());
    MempoolAtTip m(c, {});
    const CTransaction leaf = YugenChain::Leaf(19, 20);
    auto [ok1, why1, judged1] = m.Check(leaf, 1);
    EXPECT_FALSE(ok1);
    EXPECT_TRUE(judged1);
    ASSERT_TRUE(yugen::KnownRefused(leaf));
    const int runs = c.Calls("verify");
    setenv("YUGEN_FAKE_VERIFY", "accept", 1);                // the fault is gone (it was the peer's copy here)
    auto [ok2, why2, judged2] = m.Check(leaf, -1);
    EXPECT_TRUE(ok2) << why2;
    EXPECT_FALSE(judged2);
    EXPECT_GT(c.Calls("verify"), runs);                      // checked, not answered from the cache
    EXPECT_TRUE(yugen::KnownRefused(leaf));                  // a peer's copy is still answered from it
    {
        LOCK(cs_main);
        yugen::TipChanged();
    }
    EXPECT_FALSE(yugen::KnownRefused(leaf));
}

// bad-yugen-bundle-skips depends on the tip and the bytes only, so it is remembered: a second peer's copy
// runs no helper. At tip 33 (a leaf spent nullifier 1), a bundle's withdrawal spending it is skipped.
TEST(Yugen, MempoolBundleSkipsIsRemembered) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    ModuleHook hook;
    CValidationState st;
    ASSERT_TRUE(c.Connect(YugenChain::Block({YugenChain::Leaf(1, 2)}), false, st)) << st.GetRejectReason();
    MempoolAtTip m(c, {});
    m.next.nHeight = YugenChain::ACT + 2; m.next.pprev = &c.i2;
    yugen::DisconnectBlock(&m.next);                          // the candidates are for block 34
    const GenTransfer spent{400000, 1, 50, {{400000, PayTo(3)}}, {}}, fine{400000, 40, 41, {{400000, PayTo(4)}}, {}};
    const CTransaction bundle = GenBundle(c.h0, {spent, fine});
    yugen::PutProofs(bundle.GetHash(), {{1, 2, 3}, {4, 5}});
    auto [ok1, why1, judged1] = m.Check(bundle, 1);
    EXPECT_FALSE(ok1);
    EXPECT_EQ(why1, "bad-yugen-bundle-skips");
    EXPECT_TRUE(judged1);
    const int runs = c.Calls("bundle");
    EXPECT_GE(runs, 1);
    EXPECT_TRUE(yugen::KnownRefused(bundle));
    auto [ok2, why2, judged2] = m.Check(bundle, 2);
    EXPECT_FALSE(ok2);
    EXPECT_EQ(why2, why1);
    EXPECT_FALSE(judged2);                                    // the cache answered: no token, no helper
    EXPECT_EQ(c.Calls("bundle"), runs);
}

TEST(Yugen, BundleDepositSpentNullifier) {
    // S1: a deposit whose nullifier is spent (earlier in the block, or by an earlier transfer of the same
    // bundle) is skipped and its coin stays unspent; a nullifier spent before the bundle costs no module lookup.
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    const GenCoin a{COutPoint(uint256S("a2"), 1), CoinState::P2PKH, 2000000};
    const GenTransfer dep{-2000000, 9, 10, {}, {a.p}};
    ModuleHook hook;
    {
        const Outcome o = RunConnect(c, GenBundle(c.h0, {dep}), {a}, {Nf(10)}, 0, nullptr);
        EXPECT_EQ(o.fail, "");
        EXPECT_EQ(o.applied, std::vector<bool>({false}));
        EXPECT_TRUE(o.spent.empty());
        EXPECT_EQ(g_askedCount, 0u);
    }
    {
        const GenTransfer w{400000, 9, 11, {{400000, PayTo(3)}}, {}};
        const Outcome o = RunConnect(c, GenBundle(c.h0, {w, dep}), {a}, {}, 0, nullptr);
        EXPECT_EQ(o.fail, "");
        EXPECT_EQ(o.applied, std::vector<bool>({true, false}));
        EXPECT_TRUE(o.spent.empty());
    }
    {
        const Outcome o = RunConnect(c, GenBundle(c.h0, {dep}), {a}, {}, 0, nullptr);
        EXPECT_EQ(o.applied, std::vector<bool>({true}));
        EXPECT_EQ(o.spent, std::set<COutPoint>({a.p}));
    }
}

TEST(Yugen, BundleImmatureCoinbaseDeposit) {
    // S2: a coinbase coin short of COINBASE_MATURITY is skipped, never spent and never asked about.
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    ASSERT_LT(YugenChain::ACT + 1 - 1, COINBASE_MATURITY);
    const GenCoin cb{COutPoint(uint256S("cb"), 0), CoinState::COINBASE, 2000000};
    const GenTransfer dep{-2000000, 1, 2, {}, {cb.p}};
    const GenTransfer w{400000, 3, 4, {{400000, PayTo(3)}}, {}};
    ModuleHook hook;
    const Outcome o = RunConnect(c, GenBundle(c.h0, {dep, w}), {cb}, {}, 0, nullptr);
    EXPECT_EQ(o.fail, "");
    EXPECT_EQ(o.applied, std::vector<bool>({false, true}));
    EXPECT_TRUE(o.spent.empty());
    EXPECT_EQ(g_askedCount, 0u);
}

TEST(Yugen, BundleCoinbaseDepositSkipped) {
    // N-D13 (K-2): a coinbase coin is skipped (S2) whatever its maturity: never spent, never asked about,
    // recorded skipped in the undo mask; a recorded mask that says applied does not override it.
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    const GenCoin cb{COutPoint(uint256S("cc"), 0), CoinState::COINBASE, 2000000};
    const GenCoin a{COutPoint(uint256S("cd"), 0), CoinState::P2PKH, 2000000};
    const GenTransfer dep{-2000000, 1, 2, {}, {cb.p}};
    const GenTransfer depA{-2000000, 5, 6, {}, {a.p}};
    const GenTransfer w{400000, 3, 4, {{400000, PayTo(3)}}, {}};
    const CTransaction tx = GenBundle(c.h0, {dep, depA, w});
    for (int age : {COINBASE_MATURITY, COINBASE_MATURITY + 1000}) {
        CCoinsViewDummy base;
        CCoinsViewCache view(&base);
        PutCoin(view, cb);
        PutCoin(view, a);
        view.ModifyCoins(cb.p.hash)->nHeight = YugenChain::ACT + 1 - age;   // mature under the maturity rule
        c.i2.nHeight = YugenChain::ACT + 1; c.i2.pprev = &c.i1;
        ModuleHook hook;
        yugen::BlockCoins bc;
        CTxUndo undo; CAmount delta = 0; CValidationState st;
        ASSERT_TRUE(yugen::ConnectBundleCoins(tx, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st)) << st.GetRejectReason();
        EXPECT_EQ(bc.bundles[tx.GetHash()].applied, std::vector<bool>({false, true, true}));
        EXPECT_TRUE(view.AccessCoins(cb.p.hash)->IsAvailable(cb.p.n));
        EXPECT_FALSE(view.AccessCoins(a.p.hash)->IsAvailable(a.p.n));
        EXPECT_EQ(g_askedCount, 1u);   // only the ordinary coin
        EXPECT_EQ(yugen::UndoMask(undo), std::vector<bool>({false, true, true}));
        EXPECT_EQ(yugen::RecordPrevouts(tx, yugen::UndoMask(undo)), std::vector<COutPoint>({a.p}));
    }
    // An unknown module with a recorded mask that says applied (VerifyDB): the ordinary deposit is asked, so
    // the answer is UNKNOWN and the recorded mask decides it; the mature coinbase deposit is re-decided from
    // the view and skipped whatever the mask says.
    {
        CCoinsViewDummy base;
        CCoinsViewCache view(&base);
        PutCoin(view, cb);
        PutCoin(view, a);
        view.ModifyCoins(cb.p.hash)->nHeight = YugenChain::ACT + 1 - COINBASE_MATURITY;   // mature
        c.i2.nHeight = YugenChain::ACT + 1; c.i2.pprev = &c.i1;
        ModuleHook unknown(false);
        const std::vector<bool> apply{true, true, true};
        yugen::BlockCoins bc;
        CTxUndo undo; CAmount delta = 0; CValidationState st;
        ASSERT_TRUE(yugen::ConnectBundleCoins(tx, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st, &apply)) << st.GetRejectReason();
        EXPECT_EQ(g_askedCount, 1u);   // the ordinary coin was asked: the recorded-mask path is reached
        EXPECT_EQ(bc.bundles[tx.GetHash()].applied, std::vector<bool>({false, true, true}));
        EXPECT_TRUE(view.AccessCoins(cb.p.hash)->IsAvailable(cb.p.n));
        EXPECT_FALSE(view.AccessCoins(a.p.hash)->IsAvailable(a.p.n));
    }
}

TEST(Yugen, BundleUnknownModuleTakesRecordedMask) {
    // N-D12, active-chain re-verify: with the module unable to answer, a deposit that passes every other S2
    // test takes its decision from the recorded mask; every other decision is re-made (a missing or immature
    // coin, a spent nullifier: skipped whatever the mask says; a withdrawal: applied whatever it says), and
    // a mask too short to decide the deposit is a node-local failure.
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    const GenCoin a{COutPoint(uint256S("a3"), 0), CoinState::P2PKH, 2000000};
    const GenTransfer dep{-2000000, 1, 2, {}, {a.p}};
    const GenTransfer w{400000, 3, 4, {{400000, PayTo(3)}}, {}};
    const CTransaction tx = GenBundle(c.h0, {dep, w});
    ModuleHook hook(false);
    auto run = [&](std::vector<GenCoin> coins, const std::vector<bool>* rec, std::set<std::array<uint8_t, 32>> nfs = {}) {
        return RunConnect(c, tx, coins, nfs, 0, rec);
    };
    const std::vector<bool> skip{false, true}, apply{true, true}, applyDepOnly{true, false}, shortMask{};
    EXPECT_EQ(run({a}, &skip).applied, std::vector<bool>({false, true}));
    EXPECT_TRUE(run({a}, &skip).spent.empty());
    EXPECT_EQ(run({a}, &applyDepOnly).applied, std::vector<bool>({true, true}));
    EXPECT_EQ(run({a}, &apply).spent, std::set<COutPoint>({a.p}));
    EXPECT_EQ(run({a}, nullptr).fail, "error");
    EXPECT_EQ(run({a}, &shortMask).fail, "error");
    GenCoin missing = a; missing.s = CoinState::ABSENT;
    GenCoin young = a; young.s = CoinState::COINBASE;
    GenCoin same = a; same.s = CoinState::SAME_BLOCK;
    for (const auto& k : {missing, young, same}) {
        const Outcome o = run({k}, &apply);
        EXPECT_EQ(o.fail, "");
        EXPECT_EQ(o.applied, std::vector<bool>({false, true}));
        EXPECT_EQ(run({k}, nullptr).fail, "");   // never reaches the module: no mask needed
    }
    EXPECT_EQ(run({a}, &apply, {Nf(2)}).applied, std::vector<bool>({false, true}));
    EXPECT_EQ(run({a}, nullptr, {Nf(2)}).fail, "");
}

namespace {
// The decisions of §15.6 B6, S1 to S3 written out directly, asking the module about every deposit coin
// (no pre-scan): the oracle for Yugen.BundleDecisionsMatchAskEveryCoin.
Outcome AskEveryCoin(const std::vector<GenTransfer>& ts, const std::vector<GenCoin>& coins, std::set<std::array<uint8_t, 32>> nfs,
                     CAmount debited, const std::vector<bool>* recorded, const CScript& shaped)
{
    const int h = YugenChain::ACT + 1;
    const CAmount cap = yugen::PoolCap(Params().GetConsensus().vYugenPoolCap, h);
    std::map<COutPoint, GenCoin> byP;
    for (const auto& k : coins) byP[k.p] = k;
    Outcome o;
    for (size_t j = 0; j < ts.size(); j++) {
        const auto& g = ts[j];
        for (const auto& v : g.vout) if (v.second == shaped) return Outcome{"bad-yugen-bundle-record-output", {}, {}};
        bool skip = nfs.count(Nf(g.nf0)) || nfs.count(Nf(g.nf1));
        if (!skip && g.vb < 0) {
            bool tracked = false;
            for (const auto& p : g.vin) {
                const auto it = byP.find(p);
                const CoinState s = it == byP.end() ? CoinState::ABSENT : it->second.s;
                if (s == CoinState::ABSENT || s == CoinState::SPENT || s == CoinState::COINBASE || s == CoinState::SAME_BLOCK || o.spent.count(p)) skip = true;
                tracked = tracked || g_tracked.count(p);
            }
            if (!skip && g_known) skip = tracked;
            else if (!skip) {
                if (!recorded || j >= recorded->size()) return Outcome{"error", {}, {}};
                skip = !(*recorded)[j];
            }
        }
        yugen::Transfer t;
        t.valueBalance = g.vb;   // fee class 0, no flags but VB: the fee GenBundle's transfers carry
        t.flags = yugen::VB;
        const CAmount delta = t.TransparentDelta();
        if (!skip && g.vb < 0 && 0 - debited - delta > cap) skip = true;
        o.applied.push_back(!skip);
        if (skip) continue;
        debited += delta;
        nfs.insert(Nf(g.nf0));
        nfs.insert(Nf(g.nf1));
        if (g.vb > 0) continue;
        int64_t in = 0, owed = -g.vb;
        for (const auto& v : g.vout) owed += v.first;
        for (const auto& p : g.vin) {
            if (byP[p].s == CoinState::P2SH) return Outcome{"bad-yugen-bundle-deposit-coin", {}, {}};
            o.spent.insert(p);
            in += byP[p].value;
        }
        if (in != owed) return Outcome{"bad-yugen-bundle-deposit-balance", {}, {}};
    }
    return o;
}
} // namespace

TEST(Yugen, BundleDecisionsMatchAskEveryCoin) {
    // N-D12: ConnectBundleCoins asks the module only about deposits its pre-scan finds eligible; its decisions
    // must be those of asking about every coin. Randomized bundles (deposits and withdrawals, shared and
    // reused coins, spent nullifiers, coins missing, spent, P2SH, immature, of the same block or tracked,
    // unbalanced deposits, S3's cap, large withdrawals, failing transfers anywhere) under a known module and under an unknown
    // one with a recorded mask (full, short or none), compared outcome for outcome.
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    const CAmount cap = YugenChain::Cap();
    const CScript shaped = Shaped();
    std::mt19937_64 rng(0x59756765ULL);
    auto u = [&](uint64_t lo, uint64_t hi) { return std::uniform_int_distribution<uint64_t>(lo, hi)(rng); };
    auto p = [&](double x) { return std::bernoulli_distribution(x)(rng); };
    ModuleHook hook;
    size_t everyCoin = 0, asked = 0, failures = 0, applied = 0, skipped = 0, errors = 0;
    for (int iter = 0; iter < 3000; iter++) {
        std::vector<GenCoin> coins;
        for (int i = 0; i < 6; i++)
            coins.push_back({COutPoint(uint256S(strprintf("%x", 0x100 * (iter + 1) + i)), (uint32_t)u(0, 1)), (CoinState)u(0, 5), (CAmount)u(100000, 3000000)});
        g_tracked.clear();
        for (const auto& k : coins) if (p(0.3)) g_tracked.insert(k.p);
        std::vector<GenTransfer> ts(u(1, 4));
        for (auto& g : ts) {
            g.nf0 = (uint8_t)u(1, 10);
            do g.nf1 = (uint8_t)u(1, 10); while (g.nf1 == g.nf0);
            if (p(0.55)) {
                const size_t a = u(0, 5), b = u(0, 5);
                g.vin.push_back(coins[a].p);
                if (b != a && p(0.4)) g.vin.push_back(coins[b].p);
                CAmount sum = 0;
                for (const auto& q : g.vin) for (const auto& k : coins) if (k.p == q) sum += k.value;
                const CAmount change = p(0.7) ? (CAmount)u(0, sum / 2) : 0;
                if (change > 0 || p(0.1)) g.vout.push_back({(uint64_t)change, p(0.05) ? shaped : PayTo(4)});
                g.vb = -(sum - change) + (p(0.1) ? (p(0.5) ? 1 : -1) : 0);
            } else {
                g.vb = p(0.07) ? 100000 * COIN : (int64_t)u(1, 2000000);   // any size: no per-withdrawal maximum
                g.vout.push_back({(uint64_t)g.vb, p(0.07) ? shaped : PayTo(5)});
            }
        }
        std::set<std::array<uint8_t, 32>> nfs;
        for (uint8_t i = 1; i <= 10; i++) if (p(0.1)) nfs.insert(Nf(i));
        const CAmount debited = -(cap - (CAmount)u(0, 4000000));
        g_known = p(0.7);
        std::vector<bool> mask;
        const std::vector<bool>* recorded = nullptr;
        if (!g_known && !p(0.25)) {
            for (size_t j = 0; j < ts.size(); j++) mask.push_back(p(0.5));
            if (p(0.33)) mask.pop_back();
            recorded = &mask;
        }
        const CTransaction tx = GenBundle(c.h0, ts);
        const Outcome want = AskEveryCoin(ts, coins, nfs, debited, recorded, shaped);
        g_askedCount = 0;
        const Outcome got = RunConnect(c, tx, coins, nfs, debited, recorded);
        ASSERT_EQ(got, want) << "iteration " << iter;
        size_t depositCoins = 0;
        for (const auto& g : ts) if (g.vb < 0) depositCoins += g.vin.size();
        EXPECT_LE(g_askedCount, depositCoins) << "iteration " << iter;
        everyCoin += depositCoins;
        asked += g_askedCount;
        if (want.fail == "error") errors++;
        else if (!want.fail.empty()) failures++;
        for (bool x : want.applied) (x ? applied : skipped)++;
    }
    // The run covers each outcome, and the pre-scan saves lookups.
    EXPECT_GT(failures, 100u);
    EXPECT_GT(errors, 20u);
    EXPECT_GT(applied, 500u);
    EXPECT_GT(skipped, 500u);
    EXPECT_LT(asked, everyCoin);
}

TEST(Yugen, LeafValueCapAndFreeWithdrawal) {
    // §13.3.6: a leaf deposit that takes B above cap(h) makes the block invalid. A withdrawal has no
    // maximum of its own: the turnstile alone bounds it (§13.3.2).
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    const int64_t cap = YugenChain::Cap(), fee = (int64_t)yugen::BASE_FEE;
    EXPECT_EQ(cap, 1000000 * COIN);   // every network's schedule at activation
    auto reason = [&](const std::vector<CTransaction>& leaves) {
        CValidationState st;
        const bool ok = c.Connect(YugenChain::Block(leaves), true, st);
        return ok ? std::string("ok") : st.GetRejectReason();
    };
    // B after a deposit of vb is |vb| - fee: below, at and one zatoshi above the cap.
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -1000000)}), "ok");
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -(cap + fee))}), "ok");
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -(cap + fee + 1))}), "bad-yugen-value-cap");
    // With B at the cap a withdrawal is valid (the cap reads deposits only), and makes room.
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -(cap + fee)), YugenChain::Leaf(3, 4, 5 * COIN)}), "ok");
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -(cap + fee)), YugenChain::Leaf(3, 4, 5 * COIN), YugenChain::Leaf(5, 6, -5 * COIN)}), "ok");
    // The whole pool leaves in one leaf withdrawal: 100,000 YEC in, then all of it less the two fees.
    const int64_t d = 100000 * COIN;
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -d), YugenChain::Leaf(3, 4, d - 2 * fee)}), "ok");
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -d), YugenChain::Leaf(3, 4, d - 2 * fee + 1)}), "bad-yugen-turnstile");
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, 1)}), "bad-yugen-turnstile");   // an empty pool pays nothing
    // A raise: the same deposit is invalid one block before the raise height and valid at it.
    const int h = YugenChain::ACT + 1;
    UpdateRegtestYugenPoolCap({{0, 10 * COIN}, {h + 1, 20 * COIN}});
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -15 * COIN)}), "bad-yugen-value-cap");
    UpdateRegtestYugenPoolCap({{0, 10 * COIN}, {h, 20 * COIN}});
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -15 * COIN)}), "ok");
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -(20 * COIN + fee + 1))}), "bad-yugen-value-cap");
    // A cap of 21,000,000 YEC is no cap: B reaches exactly MAX_MONEY, and one zatoshi more is the
    // turnstile's, never the value cap's.
    UpdateRegtestYugenPoolCap({{0, MAX_MONEY}});
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -MAX_MONEY), YugenChain::Leaf(3, 4, -2 * fee)}), "ok");
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -MAX_MONEY), YugenChain::Leaf(3, 4, -2 * fee - 1)}), "bad-yugen-turnstile");
    EXPECT_EQ(reason({YugenChain::Leaf(1, 2, -MAX_MONEY), YugenChain::Leaf(3, 4, MAX_MONEY - 2 * fee)}), "ok");
}

TEST(Yugen, BundledDepositAtTheCapAndRunningDebit) {
    // S3 reads the schedule at the block's height; SPEC-228: the block's running debit stays in the money range.
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    const int h = YugenChain::ACT + 1;
    const CAmount fee = (CAmount)yugen::BASE_FEE;
    const GenCoin a{COutPoint(uint256S("a1"), 0), CoinState::P2PKH, 2000000};
    const GenTransfer dep{-1500000, 1, 2, {{500000, PayTo(1)}}, {a.p}};       // B rises by 1,500,000 - fee
    const GenTransfer out{700000, 3, 4, {{700000, PayTo(2)}}, {}};
    const CAmount rise = 1500000 - fee;
    auto applied = [&](CAmount balance) { return RunConnect(c, GenBundle(c.h0, {dep, out}), {a}, {}, -balance, nullptr).applied; };
    const CAmount cap = YugenChain::Cap();
    EXPECT_EQ(applied(cap - rise), std::vector<bool>({true, true}));        // to exactly the cap
    EXPECT_EQ(applied(cap - rise + 1), std::vector<bool>({false, true}));   // one zatoshi above: skipped; the withdrawal applies
    EXPECT_EQ(applied(cap), std::vector<bool>({false, true}));
    UpdateRegtestYugenPoolCap({{0, 10 * COIN}, {h + 1, 21000000 * COIN}});
    EXPECT_EQ(applied(10 * COIN), std::vector<bool>({false, true}));        // one block before the raise
    UpdateRegtestYugenPoolCap({{0, 10 * COIN}, {h, 21000000 * COIN}});
    EXPECT_EQ(applied(10 * COIN), std::vector<bool>({true, true}));         // at the raise height
    EXPECT_EQ(applied(MAX_MONEY - rise), std::vector<bool>({true, true}));  // B to exactly MAX_MONEY
    EXPECT_EQ(applied(MAX_MONEY - rise + 1), std::vector<bool>({false, true}));   // S3 before the turnstile: skipped
    // The running debit: a bundle of withdrawals whose sum passes MAX_MONEY is the turnstile's failure in
    // the coins pass itself (before 64 bits could overflow); so is a leaf's.
    const GenTransfer w1{MAX_MONEY, 1, 2, {{(uint64_t)MAX_MONEY, PayTo(2)}}, {}}, w2{MAX_MONEY, 3, 4, {{(uint64_t)MAX_MONEY, PayTo(2)}}, {}};
    EXPECT_EQ(RunConnect(c, GenBundle(c.h0, {w1, w2}), {}, {}, 0, nullptr).fail, "bad-yugen-turnstile");
    EXPECT_EQ(RunConnect(c, GenBundle(c.h0, {out}), {}, {}, MAX_MONEY - 700000 - fee, nullptr).fail, "");
    EXPECT_EQ(RunConnect(c, GenBundle(c.h0, {out}), {}, {}, MAX_MONEY - 700000 - fee + 1, nullptr).fail, "bad-yugen-turnstile");
    EXPECT_EQ(RunConnect(c, YugenChain::Leaf(1, 2, -MAX_MONEY), {}, {}, -MAX_MONEY, nullptr).fail, "bad-yugen-turnstile");
    EXPECT_EQ(yugen::PoolDebit(GenBundle(c.h0, {w1, w2})), MAX_MONEY + 1);   // saturates
}

TEST(Yugen, PoolCapSchedule) {
    using yugen::CapSchedule;
    const int64_t M = 1000000 * COIN;
    EXPECT_TRUE(yugen::CapScheduleValid(CapSchedule{{0, M}}));
    EXPECT_TRUE(yugen::CapScheduleValid(CapSchedule{{0, M}, {100, M}, {200, MAX_MONEY}}));
    EXPECT_FALSE(yugen::CapScheduleValid(CapSchedule{}));
    EXPECT_FALSE(yugen::CapScheduleValid(CapSchedule{{1, M}}));                    // the first height is 0
    EXPECT_FALSE(yugen::CapScheduleValid(CapSchedule{{0, M}, {100, 2 * M}, {100, 3 * M}}));   // a repeated height
    EXPECT_FALSE(yugen::CapScheduleValid(CapSchedule{{0, M}, {100, M - 1}}));      // a falling cap
    EXPECT_FALSE(yugen::CapScheduleValid(CapSchedule{{0, MAX_MONEY + 1}}));
    EXPECT_FALSE(yugen::CapScheduleValid(CapSchedule{{0, -1}}));
    const CapSchedule s{{0, M}, {600000, MAX_MONEY}};
    EXPECT_EQ(yugen::PoolCap(s, 0), M);
    EXPECT_EQ(yugen::PoolCap(s, 599999), M);
    EXPECT_EQ(yugen::PoolCap(s, 600000), MAX_MONEY);
    EXPECT_EQ(yugen::PoolCap(s, std::numeric_limits<int>::max()), MAX_MONEY);
    // Every network's parameters: 1,000,000 YEC from activation.
    for (const auto& net : {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::REGTEST})
        EXPECT_EQ(Params(net).GetConsensus().vYugenPoolCap, (CapSchedule{{0, M}})) << net;
    // -yugentestvaluecap's form.
    CapSchedule p;
    EXPECT_TRUE(ParseYugenPoolCap("500000000", p));
    EXPECT_EQ(p, (CapSchedule{{0, 500000000}}));
    EXPECT_TRUE(ParseYugenPoolCap("500000000,150:2100000000000000", p));
    EXPECT_EQ(p, (CapSchedule{{0, 500000000}, {150, MAX_MONEY}}));
    for (const char* bad : {"", "abc", "0:5", "5,10", "5,10:4", "5,0:6", "5,10:6,10:7", "2100000000000001", "-1", "5,10:6,", "5,-1:6"})
        EXPECT_FALSE(ParseYugenPoolCap(bad, p)) << bad;
}

TEST(Yugen, PoolCapVectors) {
    // safety.json (spec 0.6.0, kind pool-cap): YUGEN_SAFETY_VECTORS, else next to YUGEN_BUNDLE_VECTORS.
    std::string path;
    if (const char* p = std::getenv("YUGEN_SAFETY_VECTORS")) path = p;
    else if (const char* b = std::getenv("YUGEN_BUNDLE_VECTORS")) path = (fs::path(b).parent_path() / "safety.json").string();
    if (path.empty() || !fs::exists(path)) YUGEN_VECTORS_MISSING("safety.json not found");
    std::ifstream f(path);
    std::stringstream ss; ss << f.rdbuf();
    UniValue doc;
    ASSERT_TRUE(doc.read(ss.str())) << path;
    const UniValue& v = doc["vectors"];
    auto i64 = [](const UniValue& x) { return (int64_t)std::stoll(x.get_str()); };
    auto schedule = [&](const UniValue& x) {
        yugen::CapSchedule s;
        for (size_t k = 0; k < x.size(); k++) s.emplace_back(x[k][0].get_int(), i64(x[k][1]));
        return s;
    };
    int schedules = 0, blocks = 0;
    for (size_t i = 0; i < v.size(); i++) {
        const UniValue& x = v[i];
        if (x["kind"].get_str() != "pool-cap") continue;
        const std::string name = x["name"].get_str();
        bool fits = true;   // an entry beyond the node's types (a height above 2^31 - 1, a cap above 2^63 - 1) is malformed
        for (size_t k = 0; k < x["schedule"].size(); k++) {
            const auto& e = x["schedule"][k];
            if (e[0].get_int64() > std::numeric_limits<int>::max() || e[1].get_str().size() > 18) fits = false;
        }
        if (x["case"].get_str() == "schedule") {
            schedules++;
            if (!fits) { EXPECT_FALSE(x["well_formed"].get_bool()) << name; continue; }
            const auto s = schedule(x["schedule"]);
            EXPECT_EQ(yugen::CapScheduleValid(s), x["well_formed"].get_bool()) << name;
            if (!x["well_formed"].get_bool()) continue;
            for (size_t k = 0; k < x["lookups"].size(); k++) {
                const int64_t h = x["lookups"][k][0].get_int64();
                if (h > std::numeric_limits<int>::max()) continue;   // a block height is an int here
                EXPECT_EQ(yugen::PoolCap(s, (int)h), i64(x["lookups"][k][1])) << name << " at " << h;
            }
            continue;
        }
        // A block: the leaf and bundle deposit rules written with the node's primitives.
        blocks++;
        const auto s = schedule(x["schedule"]);
        ASSERT_TRUE(yugen::CapScheduleValid(s)) << name;
        const int64_t cap = yugen::PoolCap(s, x["h"].get_int());
        EXPECT_EQ(cap, i64(x["cap"])) << name;
        int64_t B = i64(x["balance_before"]), D = 0;
        std::string result = "valid";
        for (size_t k = 0; k < x["transfers"].size() && result == "valid"; k++) {
            const UniValue& t = x["transfers"][k];
            const int64_t vb = i64(t["vb_out"]) - i64(t["vb_in"]), d = vb + i64(t["fee"]);
            std::string step = "applied";
            if (!t["leaf"].get_bool() && vb < 0 && B - d > cap) step = "skipped";                  // S3
            else if (!yugen::AddDebit(D, d) || B - d < 0 || B - d > MAX_MONEY) step = "bad-yugen-turnstile";
            else if (t["leaf"].get_bool() && vb < 0 && B - d > cap) step = "bad-yugen-value-cap";
            else B -= d;
            ASSERT_LT(k, x["steps"].size()) << name;
            EXPECT_EQ(step, x["steps"][k]["result"].get_str()) << name << " step " << k;
            if (step != "applied" && step != "skipped") result = step;
        }
        EXPECT_EQ(result, x["result"].get_str()) << name;
        if (result == "valid") { EXPECT_EQ(B, i64(x["balance_after"])) << name; EXPECT_EQ(D, i64(x["running_debit"])) << name; }
    }
    EXPECT_GT(schedules, 0);
    EXPECT_GT(blocks, 0);
    std::cout << "pool-cap: " << schedules << " schedules, " << blocks << " blocks" << std::endl;
}

TEST(Yugen, DecodeRecordManyInputsIsFast) {
    // Review C-1: a deposit record of ~53,000 inputs (~1.96 MB, a full bundle) decodes in milliseconds;
    // the quadratic duplicate scan it replaces took ~725 ms per decode. A repeated prevout is still `Vin`.
    const size_t N = 53000;
    std::vector<unsigned char> b{0x00, 0xfd, (uint8_t)(N & 0xff), (uint8_t)(N >> 8)};   // no outputs; N inputs
    for (size_t i = 0; i < N; i++) {
        std::array<uint8_t, 32> txid{};
        txid[0] = i & 0xff; txid[1] = (i >> 8) & 0xff; txid[2] = (i >> 16) & 0xff;
        b.insert(b.end(), txid.begin(), txid.end());
        b.insert(b.end(), {0x00, 0x00, 0x00, 0x00, 0x00});   // index 0, an empty scriptSig
    }
    auto decode = [](const std::vector<unsigned char>& buf, yugen::Transfer& t, std::string& why) {
        t.valueBalance = -1000;
        size_t o = 0;
        const bool ok = yugen::DecodeRecord(buf, o, t, why);
        return ok && o == buf.size();
    };
    yugen::Transfer t;
    std::string why;
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_TRUE(decode(b, t, why)) << why;
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    EXPECT_EQ(t.vin.size(), N);
    // A bound safe for debug and sanitizer builds, well under the quadratic scan's cost there.
    EXPECT_LT(ms, 1000) << "decode of " << N << " inputs took " << ms << " ms";
    // The last input repeats the first: refused, as yugen-ref Bundle::decode refuses it.
    std::copy(b.begin() + 4, b.begin() + 4 + 37, b.end() - 37);
    yugen::Transfer d;
    EXPECT_FALSE(decode(b, d, why));
    EXPECT_EQ(why, "bundle-vin");
    // The same outpoint with another index is a different input.
    b[b.size() - 5] = 1;
    yugen::Transfer e;
    EXPECT_TRUE(decode(b, e, why)) << why;
}

// ---------------------------------------------------------------- second fix pass (2026-11-30)
#include "arith_uint256.h"
#include "crypto/common.h"
#include "warnings.h"

namespace {
// The same leaf (same txid, same block hash) with other inline proof bytes: another body.
CTransaction LeafWithProofs(uint8_t a, uint8_t b, uint8_t fill)
{
    CMutableTransaction m(YugenChain::Leaf(a, b));
    std::fill(m.yugen.proofA.begin(), m.yugen.proofA.end(), fill);
    std::fill(m.yugen.proofB.begin(), m.yugen.proofB.end(), fill);
    return CTransaction(m);
}
struct Fault { std::string reason; int dos; };
Fault ConnectFault(YugenChain& c, const CBlock& b, bool justCheck = false)
{
    CValidationState st;
    EXPECT_FALSE(c.Connect(b, justCheck, st));
    EXPECT_TRUE(st.CorruptionPossible());   // never a verdict
    Fault f{st.GetRejectReason(), -1};
    st.IsInvalid(f.dos);
    return f;
}
} // namespace

// A node fault is counted per body: what can make the verifier fail (a leaf's inline proofs, the sidecar) is
// outside the block hash, so bodies of a peer's making must not use up the tries of the block. Only one body
// failing HELPER_RETRIES_MAX times pauses requests for the block, for HELPER_GIVEUP_SECONDS.
TEST(Yugen, NodeFaultsAreCountedPerBody) {
    YugenChain c("fail");
    ASSERT_TRUE(c.ConnectSeed());
    const int64_t t0 = 2000000000;
    FixedClock::SetGlobal();
    FixedClock::Instance()->Set(std::chrono::seconds(t0));
    const CBlock good = YugenChain::Block({LeafWithProofs(40, 41, 0x00)});
    const uint256 hash = good.GetHash();
    // Six other bodies of the same block (same hash), each failing once and one of them four times: no pause.
    for (uint8_t fill = 1; fill <= 6; fill++) {
        const CBlock bad = YugenChain::Block({LeafWithProofs(40, 41, fill)});
        ASSERT_EQ(bad.GetHash(), hash);
        const Fault f = ConnectFault(c, bad);
        EXPECT_EQ(f.reason, "yugen-verifier-failed");
        EXPECT_EQ(f.dos, 0);
    }
    const CBlock bad1 = YugenChain::Block({LeafWithProofs(40, 41, 1)});
    EXPECT_EQ(ConnectFault(c, bad1).dos, yugen::HELPER_SAME_BODY_DOS);   // the same body a second time: its sender, once
    EXPECT_EQ(ConnectFault(c, bad1).dos, 0);
    EXPECT_EQ(ConnectFault(c, bad1).reason, "yugen-verifier-failed");    // its fourth failure
    EXPECT_FALSE(yugen::HelperGaveUp(bad1));                             // ten failures of the hash, none a pause
    EXPECT_EQ(GetWarnings("rpc").first.find("Yugen"), std::string::npos);
    // A trial (fJustCheck: a template's validity test) counts nothing.
    for (int i = 0; i < 2 * yugen::HELPER_RETRIES_MAX; i++) {
        const Fault f = ConnectFault(c, good, true);
        EXPECT_EQ(f.reason, "yugen-verifier-failed");
        EXPECT_EQ(f.dos, 0);
        ConnectFault(c, bad1, true);
    }
    EXPECT_FALSE(yugen::HelperGaveUp(bad1));
    EXPECT_EQ(ConnectFault(c, good).dos, 0);                             // this body's first counted failure
    // The fifth failure of one body pauses that body (not the hash), and the node's warnings say so.
    EXPECT_EQ(ConnectFault(c, bad1).reason, "yugen-verifier-gave-up");
    EXPECT_TRUE(yugen::HelperGaveUp(bad1));
    EXPECT_FALSE(yugen::HelperGaveUp(good));
    EXPECT_NE(GetWarnings("rpc").first.find("could not be checked by this node"), std::string::npos);
    EXPECT_NE(GetWarnings("statusbar").first.find(hash.ToString()), std::string::npos);
    // While paused the body is refused unchecked, counted and scored nothing; another body is still checked.
    for (int i = 0; i < 3; i++) {
        const Fault f = ConnectFault(c, bad1);
        EXPECT_EQ(f.reason, "yugen-verifier-gave-up");
        EXPECT_EQ(f.dos, 0);
    }
    EXPECT_EQ(ConnectFault(c, good).reason, "yugen-verifier-failed");
    // The pause ends: the body is checked again, with a new count; its sender is not scored a second time.
    FixedClock::Instance()->Set(std::chrono::seconds(t0 + yugen::HELPER_GIVEUP_SECONDS - 1));
    EXPECT_TRUE(yugen::HelperGaveUp(bad1));
    FixedClock::Instance()->Set(std::chrono::seconds(t0 + yugen::HELPER_GIVEUP_SECONDS));
    EXPECT_FALSE(yugen::HelperGaveUp(bad1));
    EXPECT_EQ(GetWarnings("rpc").first.find("Yugen"), std::string::npos);
    EXPECT_EQ(ConnectFault(c, bad1).reason, "yugen-verifier-failed");
    EXPECT_EQ(ConnectFault(c, bad1).dos, 0);                             // scored once ever, not once per cycle
    for (int i = 0; i < yugen::HELPER_RETRIES_MAX - 2; i++) ConnectFault(c, bad1);
    EXPECT_TRUE(yugen::HelperGaveUp(bad1));
    EXPECT_NE(GetWarnings("rpc").first.find("could not be checked"), std::string::npos);
    // The good body connects while the bad one is paused, and the warning is cleared.
    setenv("YUGEN_FAKE_VERIFY", "accept", 1);
    CValidationState ok;
    EXPECT_TRUE(c.Connect(good, false, ok)) << ok.GetRejectReason();
    EXPECT_EQ(GetWarnings("rpc").first.find("Yugen"), std::string::npos);
    SystemClock::SetGlobal();
}

// A state fault (the pool state unavailable) takes the same path and scores no one, however often the same
// body meets it.
TEST(Yugen, StateFaultScoresNoPeer) {
    YugenChain c("accept");
    const CBlock b = YugenChain::Block({YugenChain::Leaf(42, 43)});
    for (int i = 0; i < 3; i++) {
        ASSERT_TRUE(c.ConnectSeed());
        yugen::SetTestEnsureFaults(1);
        const Fault f = ConnectFault(c, b);
        EXPECT_EQ(f.reason, "yugen-verifier-failed");
        EXPECT_EQ(f.dos, 0);
    }
    // The supply check's balance read: the TEST-ONLY fault is not consumed by a trial.
    ASSERT_TRUE(c.ConnectSeed());
    yugen::SetTestConnectFaults(0, 1);
    EXPECT_TRUE(yugen::PoolBalanceAfter(&c.i1, Params(), true).has_value());
    EXPECT_FALSE(yugen::PoolBalanceAfter(&c.i1, Params()).has_value());
    EXPECT_TRUE(yugen::PoolBalanceAfter(&c.i1, Params()).has_value());
    yugen::SetTestConnectFaults(0, 0);
    yugen::SetTestEnsureFaults(0);
}

// A mempool sweep that meets a state fault judges nothing stale: the cleared state would make every
// withdrawal look unfunded.
TEST(Yugen, SweepJudgesNothingOnAStateFault) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    CCoinsViewDummy base;
    CCoinsViewCache view(&base);
    CCoinsViewCache* const saved = pcoinsTip;
    pcoinsTip = &view;
    const CTransaction w = YugenChain::Leaf(44, 45, 500000);   // a withdrawal: the pool holds nothing
    EXPECT_TRUE(yugen::StaleInPool(w, YugenChain::ACT + 1, -1, Params(), &c.i1));
    yugen::SetTestEnsureFaults(1);
    EXPECT_FALSE(yugen::StaleInPool(w, YugenChain::ACT + 1, -1, Params(), &c.i1));
    yugen::SetTestEnsureFaults(0);
    pcoinsTip = saved;
}

// MinedWithin (rule B1b's lookup) reads each record's txid set; the scan over the transfers it replaced
// gives the same answer for every txid and height.
TEST(Yugen, MinedWithinMatchesTheScan) {
    std::mt19937 rng(234);
    for (int round = 0; round < 50; round++) {
        yugen::PoolState s;
        std::vector<uint256> ids;
        for (int i = 0; i < 40; i++) ids.push_back(ArithToUint256(arith_uint256(1000 + i)));
        const int base = 32 + (int)(rng() % 50);
        for (int h = base; h < base + 260; h++) {
            if (rng() % 3 == 0) continue;                       // a block without a Yugen transaction has no record
            yugen::BlockRecord& rec = s.blocks[h];
            const int n = rng() % 4;
            for (int k = 0; k < n; k++) {
                const uint256& id = ids[rng() % ids.size()];
                for (unsigned r = 0; r <= rng() % 3; r++) rec.transfers.emplace_back(id, std::vector<unsigned char>{(unsigned char)r});
            }
            yugen::IndexRecord(rec);
        }
        for (int q = 0; q < 2000; q++) {
            const uint256& id = ids[rng() % ids.size()];
            const int h = base - 5 + (int)(rng() % 280);
            ASSERT_EQ(yugen::MinedWithin(s, id, h), yugen::MinedWithinScan(s, id, h)) << round << " " << h;
        }
    }
    // The node's own records are indexed where they enter the state (a block applied, the file loaded):
    // Yugen.BundleMinedOnce refuses the copy of a connected block's bundle through them.
}

// Template policy: what a bundle's payee table can add to the coinbase, in bytes as serialized and in
// legacy signature operations, is bounded by TxRunBytesMax and TxRunSigOpsMax.
TEST(Yugen, RunReserveBoundsTheCoinbase) {
    SelectParams(CBaseChainParams::REGTEST);
    std::vector<CScript> scripts;
    scripts.push_back(PayTo(1));                                             // P2PKH: one
    scripts.push_back(CScript() << OP_1 << OP_1 << OP_CHECKMULTISIG);        // bare multisig: twenty (legacy count)
    CScript many;
    for (int i = 0; i < 255; i++) many << OP_CHECKSIG;                       // the longest payee script: 255
    scripts.push_back(many);
    CScript plain;
    for (int i = 0; i < 253; i++) plain << OP_NOP;                           // 253 bytes: a 3-byte compact size
    scripts.push_back(plain);
    for (int i = 0; i < 300; i++) scripts.push_back(PayTo((uint8_t)(10 + i % 200)) << OP_NOP << CScriptNum(i));   // 304 outputs
    std::vector<unsigned char> b{yugen::BUNDLE_VERSION, 0x01, 0x02};
    b.insert(b.end(), 128, 0xaa);
    b.push_back(scripts.size() & 0xff);
    b.push_back(scripts.size() >> 8);
    for (const CScript& s : scripts) { ASSERT_LE(s.size(), 255u); b.push_back((uint8_t)s.size()); b.insert(b.end(), s.begin(), s.end()); }
    b.insert(b.end(), 40, 0x00);
    const CTransaction tx(YugenTx(b, 0, 0));
    ASSERT_TRUE(tx.IsYugenBundle());
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vout.push_back(CTxOut(1, PayTo(2)));
    const size_t before = ::GetSerializeSize(CTransaction(cb), SER_NETWORK, PROTOCOL_VERSION);
    const unsigned int sigopsBefore = GetLegacySigOpCount(CTransaction(cb));
    for (const CScript& s : scripts) cb.vout.push_back(CTxOut(1, s));
    const size_t added = ::GetSerializeSize(CTransaction(cb), SER_NETWORK, PROTOCOL_VERSION) - before;
    EXPECT_EQ(yugen::TxRunBytesMax(tx), added);                              // exact when every payee is paid
    EXPECT_EQ(yugen::TxRunSigOpsMax(tx), GetLegacySigOpCount(CTransaction(cb)) - sigopsBefore);
    EXPECT_EQ(yugen::TxRunSigOpsMax(tx), 1u + 20u + 255u + 300u);
    EXPECT_EQ(yugen::TxRunBytesMax(YugenChain::Leaf(1, 2)), 0u);
    EXPECT_EQ(yugen::TxRunSigOpsMax(YugenChain::Leaf(1, 2)), 0u);
    SelectParams(CBaseChainParams::MAIN);
}

// §15.6 B1b clause (a) and mutated transaction lists. [cb, X, T, T] has the Merkle root of [cb, X, T]
// and [cb, T, T, T] that of [cb, T, T]: the block check refuses both as bad-txns-duplicate, body-replaceable
// (the block hash is not marked failed: [cb, X, T] may be valid), before any Yugen rule. [cb, T, T] is not a
// mutated list: it reaches B1b, a verdict on the hash (Yugen.BundleMinedOnce).
TEST(Yugen, MutatedTransactionListIsBodyReplaceable) {
    YugenChain c("accept");
    const CTransaction X = YugenChain::Leaf(50, 51);
    const CTransaction T = AnchoredBundle(c.h0);
    auto check = [&](const std::vector<CTransaction>& txs) {
        const CBlock b = YugenChain::Block(txs);
        CValidationState st;
        auto verifier = ProofVerifier::Disabled();
        const bool ok = CheckBlock(b, st, Params(), verifier, false, true, false);
        return std::make_tuple(ok ? std::string("ok") : st.GetRejectReason(), st.CorruptionPossible(), b.hashMerkleRoot);
    };
    const auto xt = check({X, T}), xtt = check({X, T, T}), tt = check({T, T}), ttt = check({T, T, T});
    EXPECT_EQ(std::get<2>(xtt), std::get<2>(xt));
    EXPECT_EQ(std::get<2>(ttt), std::get<2>(tt));
    EXPECT_EQ(std::get<0>(xtt), "bad-txns-duplicate");
    EXPECT_TRUE(std::get<1>(xtt));
    EXPECT_EQ(std::get<0>(ttt), "bad-txns-duplicate");
    EXPECT_TRUE(std::get<1>(ttt));
    EXPECT_NE(std::get<0>(xt), "bad-txns-duplicate");
    EXPECT_NE(std::get<0>(tt), "bad-txns-duplicate");     // not flagged: left to B1b
    bool mutated = true;
    BlockMerkleRoot(YugenChain::Block({T, T}), &mutated);
    EXPECT_FALSE(mutated);
    BlockMerkleRoot(YugenChain::Block({T, X, T}), &mutated);
    EXPECT_FALSE(mutated);
}

// §15.6 S2 and B6 by the kind of coin a bundled deposit names (ycashd's behaviour is the rule). Skipped,
// never a failure of the bundle: an outpoint that is missing, spent or provably unspendable (the coins view
// never holds an output whose script begins with OP_RETURN or is longer than 10,000 bytes: CCoins::FromTx,
// and the same for a bundle's record outputs), a coinbase coin of any age, a coin of this block, a coin the
// YED module tracks. A verdict on the block: any other unspent coin whose script is not P2PKH or the
// post-quantum key-hash form (bad-yugen-bundle-deposit-coin), tested only once S1, S2 and S3 let the
// transfer through.
TEST(Yugen, BundleDepositCoinKinds) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    const GenTransfer w{400000, 3, 4, {{400000, PayTo(3)}}, {}};
    // A funding transaction as the chain holds it: outputs 0..5 by kind.
    const std::vector<unsigned char> nops(MAX_SCRIPT_SIZE + 1, OP_NOP);
    const CScript longest(nops.begin(), nops.end() - 1);   // 10,000 bytes: spendable as far as the view knows
    const CScript tooLong(nops.begin(), nops.end());       // 10,001 bytes: never enters the view
    CMutableTransaction fund;
    fund.vin.resize(1);
    fund.vin[0].prevout = COutPoint(uint256S("f0"), 0);
    fund.vout.push_back(CTxOut(2000000, PayTo(1)));                                       // 0 P2PKH
    fund.vout.push_back(CTxOut(2000000, CScript() << OP_RETURN << std::vector<unsigned char>(20, 1)));   // 1 OP_RETURN
    fund.vout.push_back(CTxOut(2000000, tooLong));                                        // 2
    fund.vout.push_back(CTxOut(2000000, longest));                                        // 3
    fund.vout.push_back(CTxOut(2000000, GetScriptForDestination(CScriptID(PayTo(1)))));   // 4 P2SH
    fund.vout.push_back(CTxOut(2000000, Shaped()));                                       // 5 a vault-shaped script
    const CTransaction fundTx(fund);
    struct Row { const char* what; uint32_t n; bool tracked; const char* fail; bool applied; };
    const std::vector<Row> rows = {
        {"P2PKH", 0, false, "", true},
        {"OP_RETURN output", 1, false, "", false},
        {"script of 10,001 bytes", 2, false, "", false},
        {"script of 10,000 bytes", 3, false, "bad-yugen-bundle-deposit-coin", false},
        {"P2SH", 4, false, "bad-yugen-bundle-deposit-coin", false},
        {"vault-shaped, tracked by the module", 5, true, "", false},
        {"vault-shaped, not tracked", 5, false, "bad-yugen-bundle-deposit-coin", false},
        {"P2PKH, tracked by the module (a token)", 0, true, "", false},
        {"no such output index", 9, false, "", false},
    };
    c.i2.nHeight = YugenChain::ACT + 1; c.i2.pprev = &c.i1;
    for (const Row& r : rows) {
        CCoinsViewDummy base;
        CCoinsViewCache view(&base);
        view.ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);
        const COutPoint p(fundTx.GetHash(), r.n);
        const CCoins* e = view.AccessCoins(p.hash);
        ASSERT_TRUE(e != nullptr);
        EXPECT_EQ(e->IsAvailable(1), false) << "the view holds no OP_RETURN output";
        EXPECT_EQ(e->IsAvailable(2), false) << "nor one with a script longer than 10,000 bytes";
        EXPECT_EQ(e->IsAvailable(3), true);
        ModuleHook hook;
        if (r.tracked) g_tracked.insert(p);
        const GenTransfer dep{-2000000, 1, 2, {}, {p}};
        const CTransaction tx = GenBundle(c.h0, {dep, w});
        yugen::BlockCoins bc;
        CTxUndo undo; CAmount delta = 0; CValidationState st;
        st.SetMerkleRootChecked(); st.SetBlockCommitmentsChecked();
        const bool ok = yugen::ConnectBundleCoins(tx, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st);
        EXPECT_EQ(ok ? std::string() : st.GetRejectReason(), r.fail) << r.what;
        if (!ok) {
            int dos = 0;
            EXPECT_TRUE(st.IsInvalid(dos)) << r.what;
            EXPECT_EQ(dos, 100) << r.what;
            EXPECT_FALSE(st.CorruptionPossible()) << r.what;   // a verdict on the block
            continue;
        }
        EXPECT_EQ(bc.bundles[tx.GetHash()].applied, std::vector<bool>({r.applied, true})) << r.what;
        EXPECT_EQ(bc.skippedFees > 0, !r.applied) << r.what;
    }
    // S3 before B6's script test: a P2SH deposit that the cap skips is a skip, not a verdict.
    {
        CCoinsViewDummy base;
        CCoinsViewCache view(&base);
        view.ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);
        UpdateRegtestYugenPoolCap({{0, 1000000}});
        const GenTransfer dep{-2000000, 1, 2, {}, {COutPoint(fundTx.GetHash(), 4)}};
        const CTransaction tx = GenBundle(c.h0, {dep, w});
        yugen::BlockCoins bc;
        CTxUndo undo; CAmount delta = 0; CValidationState st;
        EXPECT_TRUE(yugen::ConnectBundleCoins(tx, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st)) << st.GetRejectReason();
        EXPECT_EQ(bc.bundles[tx.GetHash()].applied, std::vector<bool>({false, true}));
        UpdateRegtestYugenPoolCap({{0, yugen::POOL_CAP_ACTIVATION}});
    }
    // A coinbase coin, immature or mature: skipped (Yugen.BundleImmatureCoinbaseDeposit, .BundleCoinbaseDepositSkipped).
    for (int height : {YugenChain::ACT, 1}) {
        const GenCoin cb{COutPoint(uint256S("cb1"), 0), CoinState::COINBASE, 2000000};
        CCoinsViewDummy base;
        CCoinsViewCache view(&base);
        PutCoin(view, cb);
        view.ModifyCoins(cb.p.hash)->nHeight = height;
        const CTransaction tx = GenBundle(c.h0, {GenTransfer{-2000000, 1, 2, {}, {cb.p}}, w});
        yugen::BlockCoins bc;
        CTxUndo undo; CAmount delta = 0; CValidationState st;
        ASSERT_TRUE(yugen::ConnectBundleCoins(tx, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st)) << st.GetRejectReason();
        EXPECT_EQ(bc.bundles[tx.GetHash()].applied, std::vector<bool>({false, true})) << height;
    }
    // A record output of an earlier bundle: an OP_RETURN one never enters the view, so a later deposit that
    // names it is skipped; the P2PKH one beside it deposits.
    {
        CCoinsViewDummy base;
        CCoinsViewCache view(&base);
        const CScript data = CScript() << OP_RETURN << std::vector<unsigned char>(8, 7);
        const GenTransfer w2{900000, 5, 6, {{400000, data}, {500000, PayTo(1)}}, {}};
        const CTransaction first = GenBundle(c.h0, {w2});
        {
            yugen::BlockCoins bc;
            CTxUndo undo; CAmount delta = 0; CValidationState st;
            ASSERT_TRUE(yugen::ConnectBundleCoins(first, view, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st)) << st.GetRejectReason();
            EXPECT_EQ(delta, 900000);                              // counted as transparent value, as any OP_RETURN output's is
        }
        const CCoins* outs = view.AccessCoins(first.GetHash());
        ASSERT_TRUE(outs != nullptr);
        EXPECT_FALSE(outs->IsAvailable(0));
        EXPECT_TRUE(outs->IsAvailable(1));
        view.ModifyCoins(first.GetHash())->nHeight = YugenChain::ACT;   // as if mined in the block before
        for (uint32_t n : {0u, 1u}) {
            CCoinsViewCache v2(&view);
            const GenTransfer dep{n == 0 ? -400000 : -500000, 7, 8, {}, {COutPoint(first.GetHash(), n)}};
            const CTransaction tx = GenBundle(c.h0, {dep, w});
            yugen::BlockCoins bc;
            CTxUndo undo; CAmount delta = 0; CValidationState st;
            ASSERT_TRUE(yugen::ConnectBundleCoins(tx, v2, undo, &c.i2, Params(), SCRIPT_VERIFY_P2SH, bc, delta, st)) << st.GetRejectReason();
            EXPECT_EQ(bc.bundles[tx.GetHash()].applied, std::vector<bool>({n == 1, true})) << n;
        }
    }
}

// The state file's format number tells the rules it was written under: another number under a sound
// checksum is another release's file, under a failing one the file is damaged; either is refused at start
// (init.cpp) unless the chain is validated again, and then set aside.
TEST(Yugen, StaleStateFileIsToldApart) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    ASSERT_TRUE(yugen::Flush());
    const fs::path path = GetDataDir() / "yugen" / "state.dat";
    ASSERT_TRUE(fs::exists(path)) << path.string();
    EXPECT_FALSE(yugen::StaleStateFile().has_value());
    std::vector<unsigned char> body;
    {
        std::ifstream in(path.string(), std::ios::binary);
        body.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    ASSERT_GT(body.size(), 40u);
    EXPECT_EQ(ReadLE32(body.data() + 4), yugen::StateFileVersion());
    auto write = [&](uint32_t version, bool resum) {
        std::vector<unsigned char> b = body;
        WriteLE32(b.data() + 4, version);
        if (resum) {
            const uint256 sum = Hash(b.begin(), b.end() - 32);
            memcpy(b.data() + b.size() - 32, sum.begin(), 32);
        }
        std::ofstream out(path.string(), std::ios::binary | std::ios::trunc);
        out.write((const char*)b.data(), b.size());
    };
    for (uint32_t v : {1u, 7u, yugen::StateFileVersion() + 1}) {   // beta4's, the builds before rule B1b, a later release's
        write(v, true);
        const auto stale = yugen::StaleStateFile();
        ASSERT_TRUE(stale.has_value()) << v;
        EXPECT_EQ(stale->version, v);
        EXPECT_FALSE(stale->damaged);
    }
    write(yugen::StateFileVersion() ^ 0x100, false);                // a flipped bit in the number
    const auto damaged = yugen::StaleStateFile();
    ASSERT_TRUE(damaged.has_value());
    EXPECT_TRUE(damaged->damaged);
    EXPECT_TRUE(yugen::SetStaleStateFileAside());
    EXPECT_FALSE(fs::exists(path));
    EXPECT_TRUE(fs::exists(path.string() + ".stale"));
    EXPECT_FALSE(yugen::StaleStateFile().has_value());
}

// doc/yugen-bundler-first.md rule 6: the wallet signs a deposit's inputs over dep_sighash (§15.5,
// yugen::SignDepositInputs) and yugen_checktransfer's route "deposit" verifies them with the consensus
// DepositSignatureChecker (yugen::CheckDepositInputs): a round trip, and each refusal it gives.
#include "keystore.h"
#include "policy/policy.h"
#include "script/sign.h"
#include "script/standard.h"
#include "yugen/state.h"
TEST(Yugen, DepositSighashSigningRoundTrip) {
    SelectParams(CBaseChainParams::REGTEST);
    const CChainParams& params = Params();
    const int h = 100;
    const uint32_t branchId = CurrentEpochBranchId(h, params.GetConsensus());
    CBasicKeyStore ks;
    const CKey key = CKey::TestOnlyRandomKey(true);
    ASSERT_TRUE(ks.AddKey(key));
    const CScript spk = GetScriptForDestination(key.GetPubKey().GetID());
    const CAmount d = 5 * COIN, change = COIN;
    CCoinsViewDummy base;
    CCoinsViewCache view(&base);
    const uint256 prev = uint256S("0b");
    auto putCoin = [&](CAmount v, bool coinbase) {
        CCoinsModifier c = view.ModifyCoins(prev);
        c->vout.assign(1, CTxOut(v, spk));
        c->nHeight = 1;
        c->fCoinBase = coinbase;
    };
    putCoin(d + change, false);
    std::array<uint8_t, 48> th;
    th.fill(0x5a);
    auto signedTx = [&](const std::array<uint8_t, 48>& signTh, CAmount coinValue) {
        CMutableTransaction m = LeafWithVb(-d, {change});
        m.vin.assign(1, CTxIn(COutPoint(prev, 0), CScript(), CTxIn::SEQUENCE_FINAL));
        EXPECT_TRUE(yugen::SignDepositInputs(ks, m, {CTxOut(coinValue, spk)}, signTh, branchId, params, STANDARD_SCRIPT_VERIFY_FLAGS));
        return CTransaction(m);
    };
    auto check = [&](const CTransaction& tx, const std::array<uint8_t, 48>& checkTh) {
        CValidationState st;
        return yugen::CheckDepositInputs(tx, view, checkTh, h, params, st) ? std::string("ok") : st.GetRejectReason();
    };
    const CTransaction good = signedTx(th, d + change);
    EXPECT_EQ(check(good, th), "ok");
    // Another transfer hash (a signature for some other transfer): the script fails.
    std::array<uint8_t, 48> other = th;
    other[0] ^= 1;
    EXPECT_EQ(check(good, other), "bad-yugen-bundle-deposit-script");
    // Signed for another amount (dep_sighash commits to it).
    EXPECT_EQ(check(signedTx(th, d + change + 1), th), "bad-yugen-bundle-deposit-script");
    // A ZIP-243 signature is not a §15.5 one: the leaf signer's output fails the deposit rule.
    {
        CMutableTransaction m = LeafWithVb(-d, {change});
        m.vin.assign(1, CTxIn(COutPoint(prev, 0), CScript(), CTxIn::SEQUENCE_FINAL));
        const CTransaction c(m);
        const PrecomputedTransactionData txdata(c, {CTxOut(d + change, spk)});
        SignatureData sd;
        ASSERT_TRUE(ProduceSignature(TransactionSignatureCreator(&ks, &c, txdata, 0, d + change, SIGHASH_ALL), spk, sd, branchId));
        UpdateTransaction(m, 0, sd);
        EXPECT_EQ(check(CTransaction(m), th), "bad-yugen-bundle-deposit-script");
    }
    // SPEC-220: the coin pays the deposit and the change exactly.
    putCoin(d + change + 1, false);
    EXPECT_EQ(check(signedTx(th, d + change + 1), th), "bad-yugen-bundle-deposit-balance");
    // N-D13: no coinbase coin in a bundle.
    putCoin(d + change, true);
    EXPECT_EQ(check(signedTx(th, d + change), th), "bad-yugen-bundle-deposit-coin");
    // A spent (absent) coin.
    {
        CCoinsModifier c = view.ModifyCoins(prev);
        c->Spend(0);
    }
    EXPECT_EQ(check(good, th), "bad-txns-inputs-spent");
}

// doc/yugen-bundler-first.md, "Wallet": the wallet holds a mined bundle as its record view (its applied records'
// prevouts as vin, the record outputs at the bundle's txid as vout), keeps it in mapValue["yugenview"], and
// writes the bundle to wallet.dat as mined.
#include "wallet/wallet.h"
#include "wallet/yugenaccount.h"
#include "wallet/yugentags.h"
TEST(Yugen, WalletBundleRecordView) {
    YugenChain c("accept");
    VbBundle vb;
    CMutableTransaction fund;
    fund.vout.assign(1, CTxOut(vb.coinValue, vb.Spk()));
    const CTransaction fundTx(fund);
    vb.coin = COutPoint(fundTx.GetHash(), 0);
    const CTransaction bundle = vb.Tx(c.h0);
    ASSERT_TRUE(bundle.IsYugenBundle());
    ASSERT_TRUE(bundle.vin.empty() && bundle.vout.empty());

    // Both records applied: the deposit's coin is spent, the change (0) and the withdrawal (1) are created.
    CTransaction view(bundle);
    yugenwallet::SetRecordView(view, {true, true});
    EXPECT_EQ(view.GetHash(), bundle.GetHash());
    ASSERT_EQ(view.vin.size(), 1u);
    EXPECT_EQ(view.vin[0].prevout, vb.coin);
    ASSERT_EQ(view.vout.size(), 2u);
    EXPECT_EQ(view.vout[0], CTxOut(vb.change, vb.Spk()));
    EXPECT_EQ(view.vout[1], CTxOut(vb.withdrawal, vb.Spk()));
    EXPECT_TRUE(yugenwallet::HasRecordView(view));
    // The deposit skipped: nothing spent, its change a zero placeholder (the withdrawal keeps index 1).
    {
        CTransaction skipped(bundle);
        yugenwallet::SetRecordView(skipped, {false, true});
        EXPECT_TRUE(skipped.vin.empty());
        ASSERT_EQ(skipped.vout.size(), 2u);
        EXPECT_EQ(skipped.vout[0], CTxOut(0, CScript()));
        EXPECT_EQ(skipped.vout[1].nValue, vb.withdrawal);
        // A mask that does not fit the bundle changes nothing.
        CTransaction odd(bundle);
        yugenwallet::SetRecordView(odd, {true});
        EXPECT_FALSE(yugenwallet::HasRecordView(odd));
    }
    // The mapValue form round-trips; clearing gives the bundle as mined.
    {
        CTransaction back(bundle);
        ASSERT_TRUE(yugenwallet::LoadRecordView(back, yugenwallet::RecordViewHex(view)));
        EXPECT_TRUE(back.vin == view.vin && back.vout == view.vout);
        EXPECT_FALSE(yugenwallet::LoadRecordView(back, "zz"));
        yugenwallet::ClearRecordView(back);
        EXPECT_FALSE(yugenwallet::HasRecordView(back));
        EXPECT_EQ(yugenwallet::RecordViewHex(back), "");
    }

    CWallet wallet(Params());
    LOCK2(cs_main, wallet.cs_wallet);
    ASSERT_TRUE(wallet.AddKey(vb.key));
    CWalletTx wtx(&wallet, view);
    wtx.mapValue["yugenview"] = yugenwallet::RecordViewHex(view);
    // The bundle is mined: a spend counts only from a transaction in the chain or the mempool
    // (CMerkleTx::GetDepthInMainChain), so the test chain's tip is the bundle's block.
    uint256 minedHash = c.h0;
    CBlockIndex mined;
    mined.nHeight = 0;
    mined.phashBlock = &minedHash;
    mapBlockIndex[minedHash] = &mined;
    chainActive.SetTip(&mined);
    wtx.hashBlock = minedHash;
    wtx.nIndex = 1;
    // wallet.dat: the bundle as mined (its txid reads back), the view restored from mapValue.
    {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << wtx;
        CDataStream bare(ss);
        CMerkleTx asMined;
        bare >> asMined;
        EXPECT_EQ(asMined.GetHash(), bundle.GetHash());
        EXPECT_TRUE(asMined.vin.empty() && asMined.vout.empty());
        CWalletTx loaded;
        ss >> loaded;
        EXPECT_EQ(loaded.GetHash(), bundle.GetHash());
        EXPECT_TRUE(loaded.vin == view.vin && loaded.vout == view.vout);
    }
    // The wallet: the deposited coin spent, the record outputs its own.
    wallet.LoadWalletTx(CWalletTx(&wallet, fundTx));
    EXPECT_FALSE(wallet.IsSpent(fundTx.GetHash(), 0, std::nullopt));
    wallet.LoadWalletTx(wtx);
    EXPECT_TRUE(wallet.IsSpent(fundTx.GetHash(), 0, std::nullopt));
    EXPECT_TRUE(wallet.IsFromMe(wtx));
    EXPECT_EQ(wallet.GetDebit(wtx, ISMINE_ALL), vb.coinValue);
    EXPECT_EQ(wallet.GetCredit(wtx, ISMINE_ALL), vb.change + vb.withdrawal);
    EXPECT_FALSE(wallet.IsSpent(bundle.GetHash(), 0, std::nullopt));
    chainActive.SetTip(nullptr);
    mapBlockIndex.erase(minedHash);
}

// The shared refusal codes of yugen_checktransfer (doc/yugen-bundler-first.md; kogany refusal_code).
std::string YugenRefusalCode(const std::string& reason);
TEST(Yugen, CheckTransferRefusalCodes) {
    const std::vector<std::pair<std::string, std::string>> cases = {
        {"bad-yugen-tx-before-activation", "not-active"},
        {"yugen-verifier-failed", "node-fault"},
        {"yugen-state-unavailable", "node-fault"},
        {"not-a-deposit", "wrong-route"},
        {"bad-yugen-leaf-without-leaffee", "wrong-route"},
        {"bad-yugen-transfer-fee-class", "fee-too-low"},
        {"bad-yugen-anchor", "anchor-window"},
        {"tx-expiring-soon", "anchor-window"},
        {"tx-overwinter-expired", "anchor-window"},
        {"bad-yugen-nullifier-spent", "spent"},
        {"bad-yugen-bundle-deposit-missing", "spent"},
        {"bad-yugen-nullifier-in-mempool", "conflict"},
        {"bad-yugen-bundle-deposit-in-mempool", "conflict"},
        {"txn-already-in-mempool", "duplicate"},
        {"bad-yugen-proof", "bad-proof"},
        {"bad-yugen-bundle-deposit-unconfirmed", "deposit-unconfirmed"},
        {"bad-yugen-bundle-deposit-coin", "deposit-coin"},
        {"bad-yugen-bundle-deposit-script", "deposit-script"},
        {"bad-yugen-bundle-deposit-balance", "deposit-balance"},
        {"bad-yugen-value-cap", "capacity"},
        {"bad-yugen-tree-full", "capacity"},
        {"TX decode failed", "malformed"},
        {"bad-yugen-turnstile", "malformed"},
        {"", "malformed"},
    };
    for (const auto& [reason, code] : cases) EXPECT_EQ(YugenRefusalCode(reason), code) << reason;
}

// Mempool policy (lead architect 2026-12-04): -yugenleafpoolbytes caps the pooled leaves' bytes; a
// leaf over it is refused for capacity (DoS 0, LEAF_POOL_FULL); bundles are never counted or refused;
// the count follows additions and removals.
TEST(Yugen, LeafPoolCapCountsLeavesOnly) {
    std::vector<unsigned char> b(yugen::FIXED_LEN, 0);
    b[2] = yugen::LEAFFEE;
    auto leafOf = [&](uint8_t k, size_t proof) {
        b[4] = k;   // distinct txids
        return CTransaction(YugenTx(b, proof, proof));
    };
    const CTransaction l1 = leafOf(1, 1000), l2 = leafOf(2, 1000), l3 = leafOf(3, 1000);
    const CTransaction bundle(YugenTx(MinimalBundle(), 0, 0));
    ASSERT_FALSE(l1.IsYugenBundle());
    ASSERT_TRUE(bundle.IsYugenBundle());
    const size_t sz = ::GetSerializeSize(l1, SER_NETWORK, PROTOCOL_VERSION);
    auto add = [](CTxMemPool& pool, const CTransaction& tx) {
        pool.addUnchecked(tx.GetHash(), CTxMemPoolEntry(tx, 0, 0, 0, true, false, 0, 0));
    };
    auto check = [](const CTxMemPool& pool, const CTransaction& tx, std::string& reason, int& dos) {
        CValidationState st;
        const bool ok = yugen::CheckLeafPoolCap(tx, ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION), pool, st);
        reason = st.GetRejectReason();
        dos = -1;
        st.IsInvalid(dos);
        return ok;
    };
    std::string reason;
    int dos;

    CTxMemPool pool{CFeeRate(0)};
    mapArgs["-yugenleafpoolbytes"] = std::to_string(2 * sz);
    EXPECT_TRUE(check(pool, l1, reason, dos));
    add(pool, l1);
    add(pool, bundle);
    EXPECT_EQ(pool.YugenLeafBytes(), sz);
    EXPECT_TRUE(check(pool, l2, reason, dos));   // exactly at the cap
    add(pool, l2);
    EXPECT_EQ(pool.YugenLeafBytes(), 2 * sz);
    EXPECT_FALSE(check(pool, l3, reason, dos));
    EXPECT_EQ(reason, yugen::LEAF_POOL_FULL);
    EXPECT_EQ(dos, 0);
    EXPECT_TRUE(check(pool, CTransaction(YugenTx(MinimalBundle(), 1, 0)), reason, dos));   // a bundle: never refused
    EXPECT_TRUE(check(pool, CTransaction(), reason, dos));                                   // not Yugen

    // Room again after a leaf leaves the pool; the bundle's removal changes nothing.
    std::list<CTransaction> removed;
    pool.remove(l1, removed, true);
    EXPECT_EQ(pool.YugenLeafBytes(), sz);
    pool.remove(bundle, removed, true);
    EXPECT_EQ(pool.YugenLeafBytes(), sz);
    EXPECT_TRUE(check(pool, l3, reason, dos));

    // 0: no cap; a cap below one leaf: no leaf at all (bundles only).
    mapArgs["-yugenleafpoolbytes"] = "0";
    EXPECT_TRUE(check(pool, l3, reason, dos));
    mapArgs["-yugenleafpoolbytes"] = "1";
    CTxMemPool empty{CFeeRate(0)};
    EXPECT_FALSE(check(empty, l1, reason, dos));
    mapArgs.erase("-yugenleafpoolbytes");
    EXPECT_TRUE(check(pool, l3, reason, dos));   // the default (16 MB)
    EXPECT_EQ(yugen::DEFAULT_LEAF_POOL_BYTES, 16000000);

    const auto nf = l2.GetYugenTransfers().at(0).nf[0];
    EXPECT_TRUE(pool.yugenNullifierExists(nf));
    pool.clear();
    EXPECT_EQ(pool.YugenLeafBytes(), 0u);
    EXPECT_FALSE(pool.yugenNullifierExists(nf));
}

// yugen_checktransfer "proofs": the helper request is formatted from the context taken under cs_main and the
// transaction, after cs_main is released; it is the same request, field for field, as a block's or the
// mempool's proof check sends, and it is never formatted for another transaction than the one it was taken for.
TEST(Yugen, LeafProofRequestDoc) {
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.nVersionGroupId = YUGEN_VERSION_GROUP_ID;
    mtx.yugen.transfer = {0x00, 0x87, 0x41};
    mtx.yugen.proofA = {0xaa};
    mtx.yugen.proofB = {0xbb, 0xcc};
    const CTransaction tx(mtx);
    yugen::LeafProofRequest r;
    r.txid = tx.GetHash();
    r.branchId = 0x59474e30;
    r.network = 1;
    r.anchorHeight = 518256;
    r.anchorRoot.fill(0x11);
    r.anchorHash = uint256S("0x02");
    r.regRoot = std::string(96, 'f');
    // The exact request (anchor root 48 bytes of 0x11; uint256S("0x02") is the byte 0x02 first in memory).
    const std::string want = "{\"branch_id\":1497845296,\"network\":1,\"anchor_height\":518256,\"anchor_root\":\"" +
        std::string(96, '1') + "\",\"anchor_block_hash\":\"02" + std::string(62, '0') + "\",\"reg_root\":\"" +
        std::string(96, 'f') + "\",\"vout\":\"00\",\"auth_mode\":0,\"transfer\":\"008741\",\"proof_a\":\"aa\",\"proof_b\":\"bbcc\"}";
    EXPECT_EQ(yugen::LeafProofRequestDoc(r, tx), want);

    // Another transaction (another transfer; the proofs are outside the txid, N-D7): no request, so the caller
    // refuses ("no proof request"). yugen_checktransfer formats the request from the very object it checked.
    CMutableTransaction other = mtx;
    other.yugen.transfer = {0x00, 0x87, 0x42};
    EXPECT_EQ(yugen::LeafProofRequestDoc(r, CTransaction(other)), "");

    // A leaf of the fast testnet's size (proofs of 647,748 and 757,744 bytes): the formatting yugen_checktransfer
    // no longer does under cs_main.
    mtx.yugen.transfer.assign(1906, 7);
    mtx.yugen.proofA.assign(647748, 1);
    mtx.yugen.proofB.assign(757744, 2);
    const CTransaction big(mtx);
    r.txid = big.GetHash();
    const std::string doc = yugen::LeafProofRequestDoc(r, big);
    EXPECT_EQ(doc.size(), want.size() - 6 - 2 - 4 + 2 * (1906 + 647748 + 757744));
    UniValue v;
    ASSERT_TRUE(v.read(doc));
    EXPECT_EQ(v["proof_b"].get_str().size(), 2u * 757744);
    EXPECT_EQ(v["anchor_height"].get_int(), 518256);
}

// A deposit in a bundle never shares a post-quantum signature (script/pqshared.h): its message names one input and
// allows hash type 0x01 only. Two coins of one Falcon address need two signatures.
TEST(Yugen, BundleDepositNeverShares) {
    YugenChain c("accept");
    ASSERT_TRUE(c.ConnectSeed());
    VbBundle vb;   // the transfer hashes of the helper
    const uint8_t FALCON = pq::SCHEME_FN_DSA_512;
    std::vector<unsigned char> pk, sk;
    ASSERT_TRUE(pq::KeyGen(FALCON, std::vector<unsigned char>(pq::SeedSize(FALCON), 0x5a), pk, sk));
    const uint256 kh = pq::KeyHash(FALCON, pk);
    const CScript spk = CScript() << std::vector<unsigned char>(kh.begin(), kh.end()) << (int64_t)FALCON << OP_CHECKPQSIG;
    CMutableTransaction fund;
    fund.vin.resize(1);
    fund.vin[0].prevout = COutPoint(uint256S("f0"), 0);
    fund.vout.assign(2, CTxOut(1000000, spk));
    const CTransaction fundTx(fund);
    const std::vector<COutPoint> coins{COutPoint(fundTx.GetHash(), 0), COutPoint(fundTx.GetHash(), 1)};
    const uint32_t branch = CurrentEpochBranchId(YugenChain::ACT + 1, Params().GetConsensus());
    const auto sig = [&](uint32_t k, unsigned char last) {
        std::vector<unsigned char> s;
        EXPECT_TRUE(pq::Sign(FALCON, sk, yugen::DepositSighash(branch, 2, vb.th0, coins, k, 1000000, std::vector<unsigned char>(spk.begin(), spk.end())), s));
        s.push_back(last);
        return PQScriptSig(s, pk);
    };
    // The verdict of a block that holds the deposit.
    const auto block = [&](const std::vector<CScript>& scriptSigs) {
        CCoinsViewDummy base;
        CCoinsViewCache view(&base);
        view.ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);
        const CTransaction bundle = GenBundle(c.h0, {{-2000000, 20, 21, {}, coins, scriptSigs}, {400000, 30, 31, {{400000, PayTo(3)}}, {}}});
        const CTransaction leaf = YugenChain::Leaf(1, 2);   // funds the pool
        c.i2.nHeight = YugenChain::ACT + 1; c.i2.pprev = &c.i1;
        yugen::BlockCoins bc;
        CTxUndo u0, u1; CAmount delta = 0; CValidationState st;
        st.SetMerkleRootChecked(); st.SetBlockCommitmentsChecked();
        const unsigned int flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON;
        EXPECT_TRUE(yugen::ConnectBundleCoins(leaf, view, u0, &c.i2, Params(), flags, bc, delta, st)) << st.GetRejectReason();
        EXPECT_TRUE(yugen::ConnectBundleCoins(bundle, view, u1, &c.i2, Params(), flags, bc, delta, st)) << st.GetRejectReason();
        EXPECT_EQ(bc.bundles[bundle.GetHash()].applied, std::vector<bool>({true, true}));
        CBlock b = YugenChain::Block({leaf, bundle});
        b.vYugenProofs.push_back({bundle.GetHash(), {{1, 2, 3}, {4, 5}}});
        return c.Connect(b, true, st, bc.bundles) ? std::string("ok") : st.GetRejectReason();
    };
    const std::string refused = "bad-yugen-bundle-deposit-script";
    EXPECT_EQ(block({sig(0, SIGHASH_ALL), sig(1, SIGHASH_ALL)}), "ok");
    EXPECT_EQ(block({sig(0, SIGHASH_ALL), CScript()}), refused);
    EXPECT_EQ(block({CScript(), sig(1, SIGHASH_ALL)}), refused);
    EXPECT_EQ(block({CScript(), CScript()}), refused);
    EXPECT_EQ(block({sig(0, SIGHASH_PQ_SHARED), CScript()}), refused);
    EXPECT_EQ(block({sig(0, SIGHASH_PQ_SHARED), sig(1, SIGHASH_ALL)}), refused);
}

#ifdef ENABLE_WALLET
// The hashes the node uses to find an account's own outputs, against the specification's vectors (keys, tags, request, note).
TEST(Yugen, WalletTags)
{
    using namespace yugenwallet;
    const auto h32 = [](const std::string& s) { Hash32 a{}; const auto b = ParseHex(s); std::copy(b.begin(), b.end(), a.begin()); return a; };
    const auto seed = ParseHex("7af61d9a8d3903d2621bb06309ca115a1ea3e22a65fb33689616cb9c79f43be5");
    const TagKeys k(CKeyingMaterial(seed.begin(), seed.end()), 0);
    EXPECT_EQ(HexStr(k.ovk), "36a0a17c9b7a6ce4884ce6991ef266631b2e9414ef7fd883fdf53b06f887c924");
    EXPECT_EQ(HexStr(k.ivk), "1c4a227a03ad1ad6fc47fdf75dc46d0ceaa65452de8b321f68d6df2da2d2e30d");
    EXPECT_NE(HexStr(TagKeys(CKeyingMaterial(seed.begin(), seed.end()), 1).ovk), HexStr(k.ovk));
    EXPECT_EQ(HexStr(OutgoingTag(h32("2cd0ed602fe8f1b618563c7f7bb5c002ff29511322aad94fc0b7d07bc219f0f2"), 11, 1)), "20e9afc93f3ed8b9");
    const Hash32 key = RequestKey(h32("c4de752ab5b4494d24ab854c15f27b966128ccae5e57048e775b4bc6ea9d306c"), 2003, 5);
    EXPECT_EQ(HexStr(key), "afa4796c1ffb7a607f0b00d58f0535ae4f5b382cd77507425c195d0c33a89ce2");
    const auto nonce = OutputNonce(h32("577ede06b9a8636570f080e822e36fab202ffb434dcf51a217c84f6f31557703"), 2);
    EXPECT_EQ(HexStr(nonce), "992a32055d39ed47");
    EXPECT_EQ(HexStr(RequestTag(key, nonce)), "b1d140237e19");
    const auto auth = ParseHex("8eace9e1e58d91ed492872995afe52859e616a0b5268472e821307de56d3ef30"), nkc = ParseHex("f302dffa7b24eb1fd980e39e5ae9ab585ab0b70b0a53da0a494dd90a7094071ed685ef098d4ce3d851da1fe942a89b04");
    const auto rho = ParseHex("09ac7c0e967df2ca8e338b54af6966b0d42129422d71082b46a0d5842d586e52abd4c3575bb32a49c2dc2c90a95a65df");
    const auto rcm = ParseHex("ae517a1838e254c2e26c9ff51ff5ca459c71325ec1f7387e3a5bf32b4a8367ac");
    EXPECT_EQ(HexStr(NoteCommitment(18446744073709551615ULL, auth, nkc, rho, rcm)),
              "3d241f1cd1d4c9f4e04239e88a3246f0ba3e3bcf5cb42a3a9255ee90b6de7c16f5340b83e5545faecf3ca1f26c61aad1");
    EXPECT_TRUE(NoteCommitment(1, auth, nkc, rho, nkc).empty());
}

// A background scan step that is too long is never repeated as it was, down to one block, and grows back up to the option.
TEST(Yugen, ScanStepFollowsItsTime)
{
    EXPECT_EQ(yugenwallet::NextScanStep(1000, 300, true, 1000), 250);
    EXPECT_EQ(yugenwallet::NextScanStep(1000, 31, false, 1000), 500);
    EXPECT_EQ(yugenwallet::NextScanStep(1000, 20, false, 1000), 1000);
    EXPECT_EQ(yugenwallet::NextScanStep(250, 1, false, 1000), 500);
    EXPECT_EQ(yugenwallet::NextScanStep(700, 1, false, 1000), 1000);
    for (int step = 100000, n = 0; step > 1; n++) {
        const int next = yugenwallet::NextScanStep(step, 300, true, 100000);
        ASSERT_LT(next, step);
        ASSERT_LT(n, 10);
        step = next;
    }
    EXPECT_EQ(yugenwallet::NextScanStep(1, 300, true, 1000), 1);
    EXPECT_EQ(yugenwallet::NextScanStep(1, 1000, false, 1000), 1);
}

// submittransfer of an engine whose run is over sends nothing.
TEST(Yugen, NoSubmitAfterTheRun)
{
    EXPECT_THROW(yugenwallet::EngineSubmit{CTransaction()}, UniValue);
}

// One engine run's handover of `tx` (submittransfer), sent.
static void HandOver(const CTransaction& tx)
{
    yugenwallet::EngineSubmit submit(tx);
    submit.Done(true);
}

static CTransaction TxWithLockTime(uint32_t n)
{
    CMutableTransaction mtx;
    mtx.nLockTime = n;
    return CTransaction(mtx);
}

// The account state: transfer `sentTxid` of queued payment 1 is submitted, payment 2 waits.
static UniValue StateWithQueue(const std::string& sentTxid)
{
    UniValue st;
    EXPECT_TRUE(st.read(R"({"submitted": [{"txid": ")" + sentTxid + R"(", "state": "submitted"}], "pending_sends": [)"
                        R"({"id": 1, "state": "submitted", "txid": ")" + sentTxid + R"("}, {"id": 2, "state": "waiting"}]})"));
    return st;
}

// A transfer the state held as submitted and the engine's scan submits again is no payment of the session with the hosts:
// the payments still queued stay queued. A transfer that no queued payment names fails them.
TEST(Yugen, ResubmissionDoesNotFailTheQueue)
{
    const CTransaction old = TxWithLockTime(1), fresh = TxWithLockTime(2);
    const std::string oldTxid = old.GetHash().GetHex();
    UniValue st = StateWithQueue(oldTxid);
    // an ordinary (not queued) transfer of an earlier run, submitted again
    UniValue plain = st;
    ASSERT_TRUE(plain.read(R"({"submitted": [{"txid": ")" + oldTxid + R"(", "state": "submitted"}], "pending_sends": [{"id": 2, "state": "waiting"}]})"));
    for (UniValue* s : {&st, &plain}) {
        yugenwallet::OpenSubmits(*s);
        HandOver(old);
        const auto handed = yugenwallet::CloseSubmits();
        ASSERT_EQ(handed.size(), 1u);
        EXPECT_TRUE(handed[0].resent);
        EXPECT_TRUE(handed[0].sent);
        const std::string was = s->write();
        EXPECT_TRUE(yugenwallet::FailUnrecorded(*s, handed).empty());
        EXPECT_EQ(s->write(), was);
    }

    // the run recorded the queued payment's own transfer: nothing is lost
    UniValue rec = StateWithQueue(oldTxid);
    yugenwallet::OpenSubmits(rec);
    HandOver(old);
    HandOver(fresh);
    auto handed = yugenwallet::CloseSubmits();
    ASSERT_EQ(handed.size(), 2u);
    EXPECT_FALSE(handed[1].resent);
    UniValue after;
    ASSERT_TRUE(after.read(R"({"pending_sends": [{"id": 2, "state": "submitted", "txid": ")" + fresh.GetHash().GetHex() + R"("}, {"id": 3, "state": "waiting"}]})"));
    EXPECT_TRUE(yugenwallet::FailUnrecorded(after, handed).empty());
    EXPECT_EQ(after["pending_sends"][1]["state"].get_str(), "waiting");

    // the state does not hold it (the engine stopped before it wrote it): the waiting payments fail
    UniValue lostState = StateWithQueue(oldTxid);
    const auto lost = yugenwallet::FailUnrecorded(lostState, handed);
    ASSERT_EQ(lost.size(), 1u);
    EXPECT_EQ(lost[0], fresh.GetHash().GetHex());
    EXPECT_EQ(lostState["pending_sends"][0]["state"].get_str(), "submitted");
    EXPECT_EQ(lostState["pending_sends"][1]["state"].get_str(), "failed");

    // the next run knows nothing of the last one's list
    yugenwallet::OpenSubmits(UniValue(UniValue::VOBJ));
    HandOver(old);
    handed = yugenwallet::CloseSubmits();
    ASSERT_EQ(handed.size(), 1u);
    EXPECT_FALSE(handed[0].resent);
}

// A run stopped after the engine recorded a queued payment's transfer and before it recorded the payment: the payment
// follows that transfer, it is not sent a second time; the transfer submitted again fails nothing.
TEST(Yugen, QueuedPaymentFollowsItsRecordedTransfer)
{
    const CTransaction tx = TxWithLockTime(4);
    const std::string txid = tx.GetHash().GetHex();
    const auto state = [&](const std::string& transferState) {
        UniValue st;
        EXPECT_TRUE(st.read(R"({"submitted": [{"txid": "aa", "state": "mined", "expiry": 90, "queued": null}, {"txid": ")" + txid + R"(", "state": ")" + transferState +
                            R"(", "expiry": 140, "queued": 2}], "pending_sends": [{"id": 1, "state": "waiting", "txid": null}, )"
                            R"({"id": 2, "state": "waiting", "txid": null, "expiry": null, "amount": 7}, {"id": 3, "state": "failed"}]})"));
        return st;
    };
    for (const std::string ts : {"submitted", "mined"}) {
        UniValue st = state(ts);
        ASSERT_TRUE(yugenwallet::FollowQueued(st));
        const UniValue& ps = st["pending_sends"];
        ASSERT_EQ(ps.size(), 3u);
        EXPECT_EQ(ps[0]["state"].get_str(), "waiting");
        EXPECT_TRUE(ps[0]["txid"].isNull());
        EXPECT_EQ(ps[1]["state"].get_str(), ts);
        EXPECT_EQ(ps[1]["txid"].get_str(), txid);
        EXPECT_EQ(ps[1]["expiry"].get_int(), 140);
        EXPECT_EQ(ps[1]["amount"].get_int(), 7);
        EXPECT_EQ(ps[2]["state"].get_str(), "failed");
        EXPECT_FALSE(yugenwallet::FollowQueued(st));   // nothing waits on a recorded transfer now

        // the next run's scan submits the transfer again: no payment is taken off the queue
        yugenwallet::OpenSubmits(st);
        HandOver(tx);
        const auto handed = yugenwallet::CloseSubmits();
        ASSERT_EQ(handed.size(), 1u);
        EXPECT_TRUE(handed[0].resent);
        EXPECT_TRUE(yugenwallet::FailUnrecorded(st, handed).empty());
        EXPECT_EQ(st["pending_sends"][0]["state"].get_str(), "waiting");
    }
    // not mined by its expiry: it was not paid, the payment stays queued
    UniValue unmined = state("unmined");
    const std::string was = unmined.write();
    EXPECT_FALSE(yugenwallet::FollowQueued(unmined));
    EXPECT_EQ(unmined.write(), was);
    // several records of one payment: a mined one before a submitted one, then the latest
    const auto chosen = [](const std::string& records) {
        UniValue st;
        EXPECT_TRUE(st.read(R"({"submitted": [)" + records + R"(], "pending_sends": [{"id": 5, "state": "waiting", "txid": null}]})"));
        EXPECT_TRUE(yugenwallet::FollowQueued(st));
        return st["pending_sends"][0]["state"].get_str() + " " + st["pending_sends"][0]["txid"].get_str();
    };
    const auto rec = [](const std::string& id, const std::string& s) {
        return R"({"txid": ")" + id + R"(", "state": ")" + s + R"(", "expiry": 100, "queued": 5})";
    };
    EXPECT_EQ(chosen(rec("a", "mined") + "," + rec("b", "submitted")), "mined a");
    EXPECT_EQ(chosen(rec("a", "submitted") + "," + rec("b", "mined") + "," + rec("c", "submitted")), "mined b");
    EXPECT_EQ(chosen(rec("a", "submitted") + "," + rec("b", "submitted") + "," + rec("c", "unmined")), "submitted b");
    EXPECT_EQ(chosen(rec("a", "mined") + "," + rec("b", "mined")), "mined b");
    // a state without the lists
    UniValue none(UniValue::VOBJ);
    EXPECT_FALSE(yugenwallet::FollowQueued(none));
}

// A send or withdraw run that fails is answered with its own transfer, never with one its scan submitted again.
TEST(Yugen, FailedPaymentReportsItsOwnTransfer)
{
    const CTransaction old = TxWithLockTime(1), older = TxWithLockTime(3), own = TxWithLockTime(2);
    UniValue st;
    ASSERT_TRUE(st.read(R"({"submitted": [{"txid": ")" + old.GetHash().GetHex() + R"("}, {"txid": ")" + older.GetHash().GetHex() + R"("}]})"));

    // it failed before it handed its own transfer over
    yugenwallet::OpenSubmits(st);
    HandOver(older);
    HandOver(old);
    auto handed = yugenwallet::CloseSubmits();
    ASSERT_EQ(handed.size(), 2u);
    EXPECT_EQ(yugenwallet::OwnPayment(handed), nullptr);

    // it failed after
    yugenwallet::OpenSubmits(st);
    HandOver(old);
    HandOver(own);
    handed = yugenwallet::CloseSubmits();
    ASSERT_EQ(handed.size(), 2u);
    ASSERT_NE(yugenwallet::OwnPayment(handed), nullptr);
    EXPECT_EQ(yugenwallet::OwnPayment(handed)->txid, own.GetHash().GetHex());
    EXPECT_TRUE(yugenwallet::OwnPayment(handed)->sent);

    EXPECT_EQ(yugenwallet::OwnPayment({}), nullptr);
}
#endif
