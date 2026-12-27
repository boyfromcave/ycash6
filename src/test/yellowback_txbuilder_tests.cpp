// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The v2 transaction builder's pure layer (plan §3.5, §4.2a): every template's
// output layout (vout order, feeVout, payload round-trip, nLockTime /
// nSequence / nExpiryHeight), SignVaultSpend under STANDARD_SCRIPT_VERIFY_FLAGS
// with the right amount and branch id and with the wrong ones (ZIP-243 binds
// both, mapping §13.1), the VOID release and the SWEEP without OP_RETURN or
// fee output, and the pure shapes evaluated by the state machine itself
// (MINT-1..8 and RED-1..4 over a MemoryStateView), so the wallet and the
// validator cannot disagree on a template the wallet emits. The Build*
// functions that select coins from a CWallet are exercised by the functional
// tests (yellowback_lifecycle.py, yellowback_claim.py, yellowback_void_mint.py).

#include "yellowback/attest.h"
#include "yellowback/bundle.h"
#include "yellowback/index.h"
#include "yellowback/math.h"
#include "yellowback/params.h"
#include "yellowback/payload.h"
#include "yellowback/script.h"
#include "yellowback/state.h"
#include "yellowback/txbuilder.h"
#include "yellowback/view.h"

#include "chainparams.h"
#include "consensus/upgrades.h"
#include "crypto/pq/scheme.h"
#include "hash.h"
#include "crypto/pq/sign.h"
#include "key.h"
#include "keystore.h"
#include "main.h"
#include "policy/policy.h"
#include "pqkey.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqsharedsign.h"
#include "script/script_error.h"
#include "script/standard.h"
#include "crypto/sha256.h"
#include "script/ismine.h"
#include "script/sign.h"
#include "test/test_bitcoin.h"
#include "util/system.h"
#include "util/test.h"
#include "wallet/asyncrpcoperation_common.h"
#include "zip317.h"

#include <boost/test/unit_test.hpp>

/** The YED attestor set the regtest parameters of these cases name (U-22). */
static inline uint256 TestSet() { return uint256S("5e75e75e75e75e75e75e75e75e75e75e75e75e75e75e75e75e75e75e75e75e7"); }

using namespace yellowback;

namespace {

/** The vault owner is a post-quantum key (quantum plan §4.3); these cases keep their EC test keys for
 *  tokens and payees and derive a real SLH-DSA owner key from each (seed = SHA256(pubkey) || 16 zero
 *  bytes), so owner-path spends verify. The wallet's own PQ keys and signing arrive with Q5. */
void TestPQOwnerKey(const CPubKey& k, std::vector<unsigned char>& pk, std::vector<unsigned char>& sk)
{
    const uint256 h = Hash(k.begin(), k.end());
    std::vector<unsigned char> seed(h.begin(), h.end());
    seed.resize(pq::SeedSize(pq::SCHEME_SLH_DSA_SHA2_128S), 0);
    BOOST_REQUIRE(pq::KeyGen(pq::SCHEME_SLH_DSA_SHA2_128S, seed, pk, sk));
}

CPQKeyID TestPQOwner(const CPubKey& k)
{
    std::vector<unsigned char> pk, sk;
    TestPQOwnerKey(k, pk, sk);
    return CPQKeyID(pq::SCHEME_SLH_DSA_SHA2_128S, pq::KeyHash(pq::SCHEME_SLH_DSA_SHA2_128S, pk));
}

/** The flags an owner-path input verifies under: OP_CHECKPQSIG needs SCRIPT_VERIFY_PQ. */
const unsigned int OWNER_FLAGS = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_VAULT | SCRIPT_VERIFY_PQ;

/** What SignVaultSpend(.., ownerPath = true) did before the owner became a post-quantum key, done by the
 *  test until the wallet signs (Q5): sign every other input (as the claim path does), then the vault
 *  input with the SLH-DSA owner key: <sig_1>..<sig_16> <16> <pk> <1> OP_2. */
void SignOwnerPath(BuiltTx& b, const CKeyStore& ks, uint32_t branchId, const CPubKey& ownerEc)
{
    BOOST_CHECK_THROW(SignVaultSpend(b, ks, branchId, true), std::runtime_error);   // the wallet refuses (Q5)
    SignVaultSpend(b, ks, branchId, false);
    std::vector<unsigned char> pk, sk, sig;
    TestPQOwnerKey(ownerEc, pk, sk);
    const CTransaction txc(b.tx);
    const uint256 hash = SignatureHash(b.vaultScript, txc, 0, SIGHASH_ALL, b.vaultValue, branchId, PrecomputedTransactionData(txc, std::vector<CTxOut>()));
    BOOST_REQUIRE(pq::Sign(pq::SCHEME_SLH_DSA_SHA2_128S, sk, hash, sig));
    sig.push_back((unsigned char)SIGHASH_ALL);
    CScript ss;
    int n = 0;
    for (size_t i = 0; i < sig.size(); i += pq::MAX_CHUNK, n++)
        ss << std::vector<unsigned char>(sig.begin() + i, sig.begin() + std::min(sig.size(), i + pq::MAX_CHUNK));
    ss << CScript::EncodeOP_N(n) << pk << OP_1 << OP_2;
    b.tx.vin[0].scriptSig = ss;
    b.path = "owner";
    b.ownYedOutputs.clear();
    if (b.changeVout >= 0) b.ownYedOutputs.push_back(COutPoint(CTransaction(b.tx).GetHash(), b.changeVout));
}

/** The 33 owner bytes (scheme || keyHash) a MINT payload and a VaultRecord carry. */
std::vector<unsigned char> TestPQOwnerBytes(const CPubKey& k)
{
    const CPQKeyID id = TestPQOwner(k);
    std::vector<unsigned char> b(1, id.scheme);
    b.insert(b.end(), id.hash.begin(), id.hash.end());
    return b;
}

const unsigned int CONSENSUS_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;   // main.cpp:3412 (v4.5.0 :2931)

CKey NewKey()
{
    CKey k;
    k = CKey::TestOnlyRandomKey(true);
    return k;
}

/** A Sapling-format transaction shell as Context::NewTx makes it. */
CMutableTransaction Shell(uint32_t nExpiryHeight)
{
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.nExpiryHeight = nExpiryHeight;
    return mtx;
}

bool Verify(const CMutableTransaction& mtx, unsigned int nIn, const CScript& scriptPubKey, CAmount amount, uint32_t branchId,
            ScriptError* err = nullptr, unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS)
{
    const CTransaction tx(mtx);
    PrecomputedTransactionData txdata(tx, {});
    return VerifyScript(tx.vin[nIn].scriptSig, scriptPubKey, flags, TransactionSignatureChecker(&tx, txdata, nIn, amount), branchId, err);
}

YedCoin Coin(const uint256& txid, uint32_t n, Cents cents, const CKey& key)
{
    YedCoin c;
    c.outpoint = COutPoint(txid, n);
    c.token.cents = cents;
    c.token.nValue = TOKEN_VALUE;
    c.token.scriptPubKey = GetScriptForDestination(key.GetPubKey().GetID());
    c.token.height = 100;
    return c;
}

/** A vault shape for tests: the ACTIVE vault of `owner`, 5 YEC, class A on the regtest set. */
struct Fixture
{
    yellowback::Params params;
    CKey owner;
    CKey yedKey;
    CKey payeeKey;
    CKey fundKey;                           //!< U-23: a claim's fee input
    uint32_t lockHeight, claimHeight, appHeight;
    CAmount vaultValue;
    COutPoint vaultOut;
    CScript vaultScript;
    uint32_t branchId;

    Fixture() : params(RegtestParams(1, 0, 0, TestSet())), owner(NewKey()), yedKey(NewKey()), payeeKey(NewKey()), fundKey(NewKey()),
                lockHeight(300), claimHeight(300 + params.grace), appHeight(198), vaultValue(5 * COIN), vaultOut(uint256S("aa"), 0),
                branchId(NetworkUpgradeInfo[Consensus::UPGRADE_SAPLING].nBranchId)
    {
        vaultScript = YedVaultScriptAt(params, TestPQOwner(owner.GetPubKey()), appHeight, appHeight);    // U-23, IT-1: the V template (minted at ref 197: ownerHeight = appHeight = 198)
        BOOST_REQUIRE(!vaultScript.empty());
    }

    /** U-23: the fee input a claim carries (the vault's value goes to intents). */
    static const CAmount FUND = 2 * COIN;
    CScript FundScript() const { return GetScriptForDestination(fundKey.GetPubKey().GetID()); }

    VaultSpendShape Shape(bool ownerPath, bool withPayload, bool transparentDest, bool withPayee, std::vector<YedCoin> yed, Cents change = 0) const
    {
        VaultSpendShape s;
        s.vaultOut = vaultOut;
        s.vaultScript = vaultScript;
        s.vaultParams = YedVaultParamsAt(params, TestPQOwner(owner.GetPubKey()), appHeight, appHeight);
        s.vaultValue = vaultValue;
        s.lockHeight = lockHeight;
        s.claimHeight = claimHeight;
        s.appHeight = appHeight;
        s.ownerHeight = appHeight;
        s.ownerPath = ownerPath;
        s.withPayload = withPayload;
        s.refHeight = 250;
        if (withPayee) s.payee = Payee::FromKeyID(payeeKey.GetPubKey().GetID());
        // FEE-1' / IT-9': a nominal $100 debt minted at $10: $1 protocol fee = 0.1 YEC, early fee 5 % of $100 = 0.5 YEC (judged at H = R + 3 < lockHeight 300)
        s.feeZat = ProtocolFeeZat(10000, 10000000, params).value() + (ownerPath ? EarlyRedeemFeeZat(10000, params.earlyRedeemFeeBps[0], 10000000) : 0);
        s.yedInputs = yed;
        s.changeCents = change;
        s.changeScript = GetScriptForDestination(NewKey().GetPubKey().GetID());
        if (transparentDest) s.collateralScript = GetScriptForDestination(NewKey().GetPubKey().GetID());
        s.networkFee = DEFAULT_YELLOWBACK_FEE;
        if (!ownerPath && withPayload) {
            s.funding.push_back(std::make_pair(COutPoint(uint256S("f1"), 0), FUND));
            s.fundingChange = GetScriptForDestination(NewKey().GetPubKey().GetID());
        }
        return s;
    }

    BuiltTx Built(const VaultSpendShape& s, const VaultSpendPlan& plan) const
    {
        BuiltTx out;
        out.tx = Shell((uint32_t)(s.refHeight + REF_WINDOW));
        out.tx.nLockTime = plan.nLockTime;
        out.tx.vin = plan.vin;
        out.tx.vout = plan.vout;
        out.vaultScript = s.vaultScript;
        out.vaultValue = s.vaultValue;
        out.owner = TestPQOwner(owner.GetPubKey());
        out.changeVout = plan.changeVout;
        for (const YedCoin& c : s.yedInputs) out.yedPrevs.push_back(std::make_pair(c.token.scriptPubKey, c.token.nValue));
        for (const auto& fu : s.funding) out.fundPrevs.push_back(std::make_pair(FundScript(), fu.second));
        return out;
    }

    void AddKeys(CBasicKeyStore& ks) const
    {
        ks.AddKey(owner);
        ks.AddKey(yedKey);
        ks.AddKey(fundKey);
    }
};

std::optional<FoundPayload> PayloadOf(const CMutableTransaction& mtx) { return FindPayload(CTransaction(mtx)); }

/**
 * v3: an ARMED state written straight into a MemoryStateView (no chain): n ELIGIBLE attestors
 * (seq i signs with hot[i], is paid at bond[i]), Attest ARMED, Snapshots[R] ACTIVE at price x with
 * every attestor seated and a block hash to seed W9, one quote tag at R for E(R). Everything the
 * wallet's shapes are judged against by ProcessTx at H = R + 3.
 */
struct Armed
{
    yellowback::Params P;
    MemoryStateView view;
    std::vector<CKey> hot, bond;
    CKey payeeKey, claimantKey, carrierKey;
    int R;
    MicroUsd x;
    uint256 blockHash;

    Armed(int n = 3, MicroUsd price = 2000000, int refHeight = 250) : P(RegtestParams(1, 0, 0, TestSet())), payeeKey(NewKey()), claimantKey(NewKey()), carrierKey(NewKey()), R(refHeight), x(price)
    {
        State st(view);
        for (int i = 0; i < n; i++) {
            hot.push_back(NewKey());
            bond.push_back(NewKey());
            AttestorRecord rec;
            const CPubKey h = hot[i].GetPubKey(), b = bond[i].GetPubKey();
            rec.attestorPubKey.assign(h.begin(), h.end());
            rec.bondPubKey.assign(b.begin(), b.end());
            rec.bondOutpoint = COutPoint(uint256S(strprintf("b%d", i)), 0);
            rec.bondZat = 10 * COIN;
            rec.bondLocktime = 100000;
            rec.registerHeight = 10;
            rec.status = (uint8_t)AttestorStatus::ELIGIBLE;
            rec.statusHeight = 18;
            rec.seatedSince = 20;
            st.Put(keys::Attestor((uint16_t)i), rec);
        }
        AttestorSeqRecord next;
        next.next = (uint16_t)n;
        st.Put(keys::AttestorSeq(), next);
        AttestState a;
        a.status = (uint8_t)AttestStatus::ARMED;
        a.triggerHeight = 18;
        a.armHeight = 26;
        st.Put(keys::Attest(), a);
        std::vector<unsigned char> v(32, 0x5a);
        v[0] = (unsigned char)R;
        blockHash = uint256(v);
        Snapshot S;
        S.blockHash = blockHash;
        S.pFast = S.pMid = S.pSlow = S.pMint = S.pClaim = x;
        S.sigmaMultBps = 10000;
        S.haltMask = 0;
        S.attest = a;
        for (int i = 0; i < n; i++) S.seated.push_back((uint16_t)i);
        st.Put(keys::Snapshot(R), S);
        TagRecord tag;
        tag.payee = Payee::FromKeyID(payeeKey.GetPubKey().GetID());
        tag.priceMicroUsd = x;
        tag.signal = true;
        st.Put(keys::Tag(R), tag);
        BOOST_REQUIRE(ArmedAt(view, P, R));
    }

    Attestation Att(int seq, MicroUsd price, int cited = -1) const
    {
        Attestation a;
        a.seq = (uint16_t)seq;
        a.priceMicroUsd = (uint32_t)price;
        a.citedHeight = (uint32_t)(cited < 0 ? R : cited);
        const uint256 msg = AttestMessage(a.seq, a.priceMicroUsd, a.citedHeight, blockHash);
        std::vector<unsigned char> der;
        BOOST_REQUIRE(hot[seq].Sign(msg, der));
        a.sig.fill(0);
        size_t pos = 3;
        for (int part = 0; part < 2; part++) {
            size_t len = der[pos++];
            size_t skip = len > 32 ? len - 32 : 0;
            std::copy(der.begin() + pos + skip, der.begin() + pos + len, a.sig.begin() + part * 32 + (32 - (len - skip)));
            pos += len + 1;
        }
        BOOST_REQUIRE(VerifyCompactSig(hot[seq].GetPubKey(), msg, a.sig));
        return a;
    }

    /** The bundle for (R, selector): every selected seq signs `price` (or prices[seq]); `extra` seqs are appended. */
    std::vector<unsigned char> BundleFor(const std::vector<unsigned char>& selector, MicroUsd price, std::map<int, MicroUsd> prices = {}, std::vector<int> extra = {}) const
    {
        Bundle b;
        for (uint16_t seq : Selected(view, P, R, selector)) {
            auto it = prices.find(seq);
            b.atts.push_back(Att(seq, it != prices.end() ? it->second : price));
        }
        for (int seq : extra) b.atts.push_back(Att(seq, price));
        return EncodeBundle(b);
    }

    CarrierRecord Carrier(const std::vector<unsigned char>& bundle, const std::vector<unsigned char>& selector, const uint256& fundingTxid) const
    {
        CarrierRecord c;
        c.outpoint = COutPoint(fundingTxid, 0);
        c.refHeight = R;
        c.selector = selector;
        c.bundle = bundle;
        c.pk = carrierKey.GetPubKey();
        c.createdHeight = R + 1;
        return c;
    }

    void AddKeys(CBasicKeyStore& ks) const
    {
        ks.AddKey(carrierKey);
        ks.AddKey(claimantKey);
        for (const CKey& k : hot) ks.AddKey(k);
        for (const CKey& k : bond) ks.AddKey(k);
    }

    /** ProcessTx over a copy of the state at H = R + 3 (the verdict of the wallet's shape). */
    TxOutcome Judge(const CMutableTransaction& mtx) const
    {
        MemoryStateView copy = view;
        State st(copy);
        return ProcessTx(st, P, CTransaction(mtx), R + 3);
    }
};

/** The wallet's transparent MINT at R with the carrier as vin[last]: collateral for `cents` at pMint = min(x, aMint). */
CMutableTransaction ArmedMint(const Armed& a, Cents cents, const std::vector<unsigned char>& bundle, const CBasicKeyStore& ks, uint32_t branchId,
                              std::optional<MicroUsd> aMint, bool withAttestFee = true, CAmount* collateralOut = nullptr, CarrierRecord* carrierOut = nullptr)
{
    const CKey owner = NewKey();
    MintShape s;
    s.cents = cents;
    s.termClass = 0;
    s.lockHeight = (uint32_t)(a.R + 48);
    s.claimHeight = s.lockHeight + a.P.grace;
    s.refHeight = a.R;
    s.owner = owner.GetPubKey();
    s.vaultOwner = TestPQOwner(s.owner);
    s.vaultScript = YedVaultScript(a.P, s.vaultOwner, a.R);     // U-23, IT-1
    const MicroUsd pMint = aMint.has_value() ? std::min(a.x, aMint.value()) : a.x;
    const CAmount collateral = RequiredCollateralRounded(cents, MinRatioBps(a.P.baseRatioBps[0], 10000), pMint).value();   // MINT-5': no 4 x FEE_MIN floor
    s.collateralZat = collateral;
    s.payee = DefaultPayee(a.view, a.P, a.R, std::vector<unsigned char>(s.owner.begin(), s.owner.end()), PayeePolicy::Defaults(a.P));
    BOOST_REQUIRE(s.payee.has_value());
    s.feeZat = ProtocolFeeZat(cents, pMint, a.P).value();   // FEE-1' at min(xMint, aMint)
    std::vector<uint16_t> sel;
    BundleVerdict v = VerifyBundleBytes(a.view, a.P, bundle, a.R, std::vector<unsigned char>(), &sel);
    if (withAttestFee && v.ok) {
        std::vector<uint16_t> A;
        for (const Attestation& att : v.C) A.push_back(att.seq);
        std::optional<uint16_t> payee = DefaultAttestPayee(a.view, a.P, a.R, std::vector<unsigned char>(), A, AttestPolicy());
        BOOST_REQUIRE(payee.has_value());
        s.attestPayee = a.bond[payee.value()].GetPubKey().GetID();
        s.attestFeeZat = AttestFeeZat(s.feeZat, a.P.attestFeeBps);
    }
    int feeVout = -1, attestFeeVout = -1;
    CMutableTransaction mtx = Shell((uint32_t)(a.R + REF_WINDOW));
    mtx.vout = MintOutputs(s, feeVout, &attestFeeVout);
    mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(NewKey().GetPubKey().GetID())));   // YEC change
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("f1"), 0)));                                        // YEC funding
    const CarrierRecord c = a.Carrier(bundle, std::vector<unsigned char>(), uint256S("ca"));
    mtx.vin.push_back(CTxIn(c.outpoint));
    SignCarrierInput(mtx, 1, c, ks, branchId);
    if (collateralOut) *collateralOut = collateral;
    if (carrierOut) *carrierOut = c;
    return mtx;
}

int OpReturns(const CMutableTransaction& mtx)
{
    int n = 0;
    for (const CTxOut& o : mtx.vout) if (!o.scriptPubKey.empty() && o.scriptPubKey[0] == OP_RETURN) n++;
    return n;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(yellowback_txbuilder_tests, BasicTestingSetup)

// Rule: MINT-1 MINT-3 MINT-7 MINT-8
BOOST_AUTO_TEST_CASE(mint_layout_matches_3_5)
{
    Fixture f;
    MintShape s;
    s.cents = 100000;
    s.termClass = 0;
    s.lockHeight = f.lockHeight;
    s.claimHeight = f.claimHeight;
    s.refHeight = 250;
    s.owner = f.owner.GetPubKey();
    s.vaultOwner = TestPQOwner(s.owner);
    s.collateralZat = 251 * COIN;
    s.payee = Payee::FromKeyID(f.payeeKey.GetPubKey().GetID());
    s.feeZat = ProtocolFeeZat(s.cents, 1000000, f.params).value();   // FEE-1' at a nominal $1
    s.vaultScript = f.vaultScript;
    int feeVout = -1;
    std::vector<CTxOut> vout = MintOutputs(s, feeVout);
    BOOST_REQUIRE_EQUAL(vout.size(), 4u);
    BOOST_CHECK_EQUAL(feeVout, 3);
    BOOST_CHECK(vout[0].scriptPubKey == f.vaultScript);                  // U-23: the bare V template
    BOOST_CHECK_EQUAL(vout[0].nValue, 251 * COIN);
    BOOST_CHECK(vout[1].scriptPubKey == GetScriptForDestination(f.owner.GetPubKey().GetID()));
    BOOST_CHECK_EQUAL(vout[1].nValue, TOKEN_VALUE);
    BOOST_CHECK_EQUAL(vout[2].nValue, 0);
    BOOST_CHECK(vout[3].scriptPubKey == GetScriptForDestination(f.payeeKey.GetPubKey().GetID()));
    BOOST_CHECK_EQUAL(vout[3].nValue, s.feeZat);
    // Payload round-trip.
    CMutableTransaction mtx = Shell(290);
    mtx.vout = vout;
    std::optional<FoundPayload> fp = PayloadOf(mtx);
    BOOST_REQUIRE(fp.has_value());
    BOOST_CHECK_EQUAL(fp->opReturnIndex, 2u);
    BOOST_CHECK(fp->payload.type == PayloadType::MINT);
    BOOST_CHECK_EQUAL(fp->payload.cents, 100000u);
    BOOST_CHECK_EQUAL(fp->payload.termClass, 0);
    BOOST_CHECK_EQUAL(fp->payload.lockHeight, f.lockHeight);
    BOOST_CHECK_EQUAL(fp->payload.refHeight, 250u);
    BOOST_CHECK_EQUAL((int)fp->payload.feeVout, 3);
    BOOST_CHECK(fp->payload.ownerKeyBytes == TestPQOwnerBytes(f.owner.GetPubKey()));
    // FEE-0: no payee => three outputs and feeVout = 0xFF.
    s.payee = std::nullopt;
    vout = MintOutputs(s, feeVout);
    BOOST_CHECK_EQUAL(vout.size(), 3u);
    BOOST_CHECK_EQUAL(feeVout, -1);
    mtx.vout = vout;
    fp = PayloadOf(mtx);
    BOOST_REQUIRE(fp.has_value());
    BOOST_CHECK_EQUAL((int)fp->payload.feeVout, (int)FEE_VOUT_NONE);
    // A V that cannot be scripted (YedVaultScript empty: a height past the CLTV range) is refused with the mint-bad-lock identifier.
    s.vaultScript = YedVaultScript(f.params, TestPQOwner(f.owner.GetPubKey()), LOCKTIME_THRESHOLD);
    BOOST_CHECK(s.vaultScript.empty());
    BOOST_CHECK_THROW(MintOutputs(s, feeVout), std::runtime_error);
}

// Rule: MINT-2 MINT-4 MINT-5 MINT-6 MINT-8
BOOST_AUTO_TEST_CASE(mint_shape_passes_the_state_machine)
{
    // The wallet's own template, evaluated by ProcessTx over a state whose reference snapshot is
    // ACTIVE with a price and one quote tag in the payee window: the verdict must be `ok`.
    Fixture f;
    MemoryStateView view;
    State st(view);
    const int R = 250;
    const MicroUsd pMint = 2000000;   // $2.00
    Snapshot S;
    S.pFast = S.pMid = S.pSlow = S.pMint = S.pClaim = pMint;
    S.sigmaMultBps = 10000;
    S.haltMask = 0;
    st.Put(keys::Snapshot(R), S);
    TagRecord tag;
    tag.payee = Payee::FromKeyID(f.payeeKey.GetPubKey().GetID());
    tag.priceMicroUsd = pMint;
    tag.signal = true;
    st.Put(keys::Tag(R), tag);
    BOOST_REQUIRE_EQUAL(EligiblePayees(view, f.params, R).size(), 1u);

    MintShape s;
    s.cents = 100000;
    s.termClass = f.params.ClassForLockBlocks(48);
    BOOST_REQUIRE_EQUAL(s.termClass, 0);
    s.lockHeight = R + 48;
    s.claimHeight = s.lockHeight + f.params.grace;
    s.refHeight = R;
    s.owner = f.owner.GetPubKey();
    s.vaultOwner = TestPQOwner(s.owner);
    s.vaultScript = YedVaultScript(f.params, s.vaultOwner, R);
    std::optional<CAmount> required = RequiredCollateralRounded(s.cents, MinRatioBps(f.params.baseRatioBps[0], S.sigmaMultBps), pMint);
    BOOST_REQUIRE(required.has_value());
    s.collateralZat = required.value();
    s.payee = DefaultPayee(view, f.params, R, std::vector<unsigned char>(s.owner.begin(), s.owner.end()), PayeePolicy::Defaults(f.params));
    BOOST_REQUIRE(s.payee.has_value());
    s.feeZat = ProtocolFeeZat(s.cents, pMint, f.params).value();   // FEE-1'
    int feeVout = -1;
    CMutableTransaction mtx = Shell(R + REF_WINDOW);
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("11"), 0)));
    mtx.vout = MintOutputs(s, feeVout);
    mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(NewKey().GetPubKey().GetID())));   // YEC change at vout[4]
    TxOutcome o = ProcessTx(st, f.params, CTransaction(mtx), R + 3);
    BOOST_CHECK(o.relevant);
    BOOST_CHECK_EQUAL(o.log.verdict, verdict::OK);
    BOOST_CHECK_EQUAL(o.log.yedOut, 100000);
    BOOST_CHECK_EQUAL(o.log.feeZat, s.feeZat);
    BOOST_CHECK(o.log.hasPayee);
    // A collateral one zat short is invalid (bad-mint-collateral, U-21) — the wallet rounds up, never down.
    mtx.vout[0].nValue = required.value() - 1;
    MemoryStateView view2 = view;
    State st2(view2);
    o = ProcessTx(st2, f.params, CTransaction(mtx), R + 3);
    BOOST_CHECK(o.invalid);
    BOOST_CHECK_EQUAL(o.log.verdict, verdict::BAD_MINT_COLLATERAL);
}

// Rule: RED-1 RED-2 RED-3 TPL-2
BOOST_AUTO_TEST_CASE(redeem_layout_transparent_destination)
{
    Fixture f;
    // Debt 100000 cents paid from two YED coins of 60000 and 50000 => change 10000.
    std::vector<YedCoin> yed = { Coin(uint256S("b1"), 1, 60000, f.yedKey), Coin(uint256S("b2"), 1, 50000, f.yedKey) };
    VaultSpendShape s = f.Shape(true, true, true, true, yed, 10000);
    VaultSpendPlan plan = PlanVaultSpend(s);
    BOOST_REQUIRE_EQUAL(plan.vin.size(), 3u);
    BOOST_CHECK(plan.vin[0].prevout == f.vaultOut);
    BOOST_CHECK_EQUAL(plan.vin[0].nSequence, 0xFFFFFFFEu);
    BOOST_CHECK_EQUAL(plan.nLockTime, f.appHeight);          // IT-1 (extended): the owner branch's CLTV is the V's ownerHeight
    BOOST_REQUIRE_EQUAL(plan.vout.size(), 4u);           // collateral, fee, change, payload
    BOOST_CHECK_EQUAL(plan.feeVout, 1);
    BOOST_CHECK_EQUAL(plan.changeVout, 2);
    BOOST_CHECK_EQUAL(plan.burnCents, 100000);
    BOOST_CHECK_EQUAL(plan.collateralOut, f.vaultValue + 2 * TOKEN_VALUE - DEFAULT_YELLOWBACK_FEE - s.feeZat - TOKEN_VALUE);
    BOOST_CHECK_EQUAL(plan.vout[0].nValue, plan.collateralOut);
    BOOST_CHECK(plan.vout[0].scriptPubKey == s.collateralScript.value());
    BOOST_CHECK_EQUAL(plan.vout[1].nValue, s.feeZat);
    BOOST_CHECK(plan.vout[1].scriptPubKey == GetScriptForDestination(f.payeeKey.GetPubKey().GetID()));
    BOOST_CHECK_EQUAL(plan.vout[2].nValue, TOKEN_VALUE);
    BOOST_CHECK(plan.vout[2].scriptPubKey == s.changeScript);
    BuiltTx b = f.Built(s, plan);
    BOOST_CHECK_EQUAL(b.tx.nExpiryHeight, (uint32_t)(s.refHeight + REF_WINDOW));
    std::optional<FoundPayload> fp = PayloadOf(b.tx);
    BOOST_REQUIRE(fp.has_value());
    BOOST_CHECK_EQUAL(fp->opReturnIndex, 3u);
    BOOST_CHECK(fp->payload.type == PayloadType::REDEEM);
    BOOST_CHECK_EQUAL(fp->payload.refHeight, 250u);
    BOOST_CHECK_EQUAL((int)fp->payload.feeVout, 1);
    BOOST_REQUIRE_EQUAL(fp->payload.assignments.size(), 1u);
    BOOST_CHECK_EQUAL((int)fp->payload.assignments[0].vout, 2);
    BOOST_CHECK_EQUAL(fp->payload.assignments[0].cents, 10000u);
    // Without change and under FEE-0: collateral + payload only, feeVout = 0xFF, count = 0.
    VaultSpendShape s0 = f.Shape(true, true, true, false, { Coin(uint256S("b3"), 1, 100000, f.yedKey) });
    VaultSpendPlan p0 = PlanVaultSpend(s0);
    BOOST_REQUIRE_EQUAL(p0.vout.size(), 2u);
    BOOST_CHECK_EQUAL(p0.feeVout, -1);
    BOOST_CHECK_EQUAL(p0.changeVout, -1);
    BOOST_CHECK_EQUAL(p0.collateralOut, f.vaultValue + TOKEN_VALUE - DEFAULT_YELLOWBACK_FEE);
    BuiltTx b0 = f.Built(s0, p0);
    fp = PayloadOf(b0.tx);
    BOOST_REQUIRE(fp.has_value());
    BOOST_CHECK_EQUAL((int)fp->payload.feeVout, (int)FEE_VOUT_NONE);
    BOOST_CHECK(fp->payload.assignments.empty());
    // A vault that cannot cover the fees is refused.
    VaultSpendShape tiny = f.Shape(true, true, true, true, {});
    tiny.vaultValue = tiny.feeZat;
    BOOST_CHECK_THROW(PlanVaultSpend(tiny), std::runtime_error);
    // q/fees review: nor one that leaves a dust collateral output; exactly the dust threshold is built.
    const CAmount dust = CTxOut(0, s0.collateralScript.value()).GetDustThreshold();
    VaultSpendShape dusty = s0;
    dusty.vaultValue = s0.vaultValue - p0.collateralOut + dust - 1;
    BOOST_CHECK_THROW(PlanVaultSpend(dusty), std::runtime_error);
    dusty.vaultValue += 1;
    BOOST_CHECK_EQUAL(PlanVaultSpend(dusty).collateralOut, dust);
}

// Rule: RED-3
BOOST_AUTO_TEST_CASE(redeem_layout_sapling_destination)
{
    // M13: YED change (if any) at vout[0], then the payload, then the fee output; feeVout names it
    // wherever it lands (vout[2] with change, vout[1] without); the collateral is the caller's note.
    Fixture f;
    std::vector<YedCoin> yed = { Coin(uint256S("b1"), 1, 110000, f.yedKey) };
    VaultSpendShape s = f.Shape(true, true, false, true, yed, 10000);
    VaultSpendPlan plan = PlanVaultSpend(s);
    BOOST_REQUIRE_EQUAL(plan.vout.size(), 3u);
    BOOST_CHECK_EQUAL(plan.changeVout, 0);
    BOOST_CHECK_EQUAL(plan.feeVout, 2);
    BOOST_CHECK_EQUAL(plan.vout[2].nValue, s.feeZat);
    BOOST_CHECK_EQUAL(plan.collateralOut, f.vaultValue + TOKEN_VALUE - DEFAULT_YELLOWBACK_FEE - s.feeZat - TOKEN_VALUE);
    BuiltTx b = f.Built(s, plan);
    std::optional<FoundPayload> fp = PayloadOf(b.tx);
    BOOST_REQUIRE(fp.has_value());
    BOOST_CHECK_EQUAL(fp->opReturnIndex, 1u);
    BOOST_CHECK_EQUAL((int)fp->payload.feeVout, 2);
    BOOST_CHECK_EQUAL((int)fp->payload.assignments[0].vout, 0);
    // Without change: payload at vout[0], fee at vout[1].
    VaultSpendShape s1 = f.Shape(true, true, false, true, { Coin(uint256S("b2"), 1, 100000, f.yedKey) });
    VaultSpendPlan p1 = PlanVaultSpend(s1);
    BOOST_REQUIRE_EQUAL(p1.vout.size(), 2u);
    BOOST_CHECK_EQUAL(p1.feeVout, 1);
    BOOST_CHECK_EQUAL(p1.changeVout, -1);
    BuiltTx b1 = f.Built(s1, p1);
    fp = PayloadOf(b1.tx);
    BOOST_REQUIRE(fp.has_value());
    BOOST_CHECK_EQUAL(fp->opReturnIndex, 0u);
    BOOST_CHECK_EQUAL((int)fp->payload.feeVout, 1);
    // A release to a Sapling address has no transparent output at all.
    VaultSpendShape rel = f.Shape(true, false, false, false, {});
    VaultSpendPlan pr = PlanVaultSpend(rel);
    BOOST_CHECK(pr.vout.empty());
    BOOST_CHECK_EQUAL(pr.collateralOut, f.vaultValue - DEFAULT_YELLOWBACK_FEE);
}

// Rule: RED-4
BOOST_AUTO_TEST_CASE(claim_layout)
{
    // U-23: the claim moves the whole vault into the claimant's intent (vout[0]); the fee, the YED change's
    // TOKEN_VALUE and the network fee come from the fee input, whose rest is the last output.
    Fixture f;
    std::vector<YedCoin> yed = { Coin(uint256S("c1"), 1, 100000, f.yedKey) };
    VaultSpendShape s = f.Shape(false, true, true, true, yed);
    VaultSpendPlan plan = PlanVaultSpend(s);
    BOOST_CHECK_EQUAL(plan.nLockTime, f.appHeight);          // IT-1: the APP branch's CLTV
    BOOST_REQUIRE_EQUAL(plan.vin.size(), 3u);            // the vault, the YED coin, the fee input
    BOOST_REQUIRE_EQUAL(plan.vout.size(), 4u);           // intent, fee, payload, fee change
    BOOST_CHECK_EQUAL(plan.feeVout, 1);
    BOOST_CHECK_EQUAL(plan.fundingChangeVout, 3);
    BOOST_CHECK_EQUAL(plan.burnCents, 100000);
    BOOST_CHECK_EQUAL(plan.collateralOut, f.vaultValue);
    vault::IntentParams ip;
    BOOST_REQUIRE(vault::ParseIntent(plan.vout[0].scriptPubKey, ip));
    BOOST_CHECK(ip.tag == YED_TAG);
    BOOST_CHECK(ip.recipientHash == vault::ScriptHash256(s.collateralScript.value()));
    BOOST_CHECK(ip.vaultHash == vault::ScriptHash256(f.vaultScript));
    BOOST_CHECK_EQUAL(ip.delay, f.params.claimDelay);
    BOOST_CHECK_EQUAL(plan.vout[0].nValue, f.vaultValue);
    BOOST_CHECK_EQUAL(plan.vout[3].nValue, Fixture::FUND + TOKEN_VALUE - DEFAULT_YELLOWBACK_FEE - s.feeZat);
    BuiltTx b = f.Built(s, plan);
    CBasicKeyStore ks;
    f.AddKeys(ks);
    SignVaultSpend(b, ks, f.branchId, false);
    BOOST_CHECK_EQUAL(b.path, "claim");
    BOOST_CHECK(b.tx.vin[0].scriptSig == (CScript() << OP_4));
    BOOST_CHECK_EQUAL(vault::ParseSelector(b.tx.vin[0].scriptSig).value_or(0), vault::SEL_APP);
    // The APP branch verifies at appHeight with no signature; the YED and fee inputs are signed.
    ScriptError err;
    BOOST_CHECK_MESSAGE(Verify(b.tx, 0, f.vaultScript, f.vaultValue, f.branchId, &err), ScriptErrorString(err));
    BOOST_CHECK(Verify(b.tx, 1, yed[0].token.scriptPubKey, TOKEN_VALUE, f.branchId, &err));
    BOOST_CHECK(Verify(b.tx, 2, f.FundScript(), Fixture::FUND, f.branchId, &err));
    // A Sapling destination cannot be an intent's recipient.
    BOOST_CHECK_THROW(PlanVaultSpend(f.Shape(false, true, false, true, yed)), std::runtime_error);
    // Fees the inputs do not cover are refused.
    VaultSpendShape poor = f.Shape(false, true, true, true, yed);
    poor.funding.clear();
    BOOST_CHECK_THROW(PlanVaultSpend(poor), std::runtime_error);
}

// Rule: RED-1
BOOST_AUTO_TEST_CASE(sign_vault_spend_owner_path)
{
    Fixture f;
    std::vector<YedCoin> yed = { Coin(uint256S("d1"), 1, 100000, f.yedKey) };
    VaultSpendShape s = f.Shape(true, true, true, true, yed);
    BuiltTx b = f.Built(s, PlanVaultSpend(s));
    CBasicKeyStore ks;
    f.AddKeys(ks);
    // The wallet does not sign with a post-quantum owner key yet (Q5): SignVaultSpend refuses the owner
    // path whatever the keystore holds; SignOwnerPath signs it as the wallet will.
    BuiltTx refused = f.Built(s, PlanVaultSpend(s));
    BOOST_CHECK_THROW(SignVaultSpend(refused, ks, f.branchId, true), std::runtime_error);
    SignOwnerPath(b, ks, f.branchId, f.owner.GetPubKey());
    BOOST_CHECK_EQUAL(b.path, "owner");
    // `<sig_1>..<sig_16> <16> <pk> <1> OP_2`: the V's owner selector (U-23) with the PQ owner (quantum plan §4.2).
    std::vector<std::vector<unsigned char>> pushes;
    BOOST_CHECK_EQUAL(vault::ParseSelector(b.tx.vin[0].scriptSig, &pushes).value_or(0), vault::SEL_OWNER);
    BOOST_CHECK_EQUAL(pushes.size(), 19u);
    BOOST_CHECK(b.tx.vin[0].scriptSig.IsPushOnly());
    // Verifies under the standard and the consensus flags (with the vault upgrade's) with the right amount
    // and branch id.
    ScriptError err;
    const CScript spk = f.vaultScript;
    BOOST_CHECK_MESSAGE(Verify(b.tx, 0, spk, f.vaultValue, f.branchId, &err, OWNER_FLAGS), ScriptErrorString(err));
    BOOST_CHECK(Verify(b.tx, 0, spk, f.vaultValue, f.branchId, &err, CONSENSUS_FLAGS | SCRIPT_VERIFY_VAULT | SCRIPT_VERIFY_PQ));
    BOOST_CHECK(!Verify(b.tx, 0, spk, f.vaultValue, f.branchId, &err));                  // OP_CHECKPQSIG without the upgrade
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_BAD_OPCODE);
    BOOST_CHECK(Verify(b.tx, 1, yed[0].token.scriptPubKey, TOKEN_VALUE, f.branchId, &err));
    // ZIP-243 binds the amount and the branch id (mapping §13.1): either wrong => the signature fails.
    BOOST_CHECK(!Verify(b.tx, 0, spk, f.vaultValue + 1, f.branchId, &err, OWNER_FLAGS));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_EVAL_FALSE);
    const uint32_t overwinter = NetworkUpgradeInfo[Consensus::UPGRADE_OVERWINTER].nBranchId;
    BOOST_CHECK(!Verify(b.tx, 0, spk, f.vaultValue, overwinter, &err, OWNER_FLAGS));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_EVAL_FALSE);
    // The YED keys must be in the keystore.
    CBasicKeyStore onlyOwner;
    onlyOwner.AddKey(f.owner);
    BuiltTx b4 = f.Built(s, PlanVaultSpend(s));
    BOOST_CHECK_THROW(SignVaultSpend(b4, onlyOwner, f.branchId, false), std::runtime_error);
}

// Rule: RED-1 RED-2 RED-3 RED-4 MP-1
BOOST_AUTO_TEST_CASE(vault_spend_shapes_pass_the_state_machine)
{
    // The wallet's REDEEM and CLAIM, evaluated by ProcessTx over an index holding the ACTIVE
    // vault, the YED input and a snapshot at R: `ok` for both; and the no-payload owner shape
    // seen by the same machine: invalid on an ACTIVE vault, an ordinary spend of a (pre-upgrade)
    // VOID record (K3).
    Fixture f;
    const int R = 250, H = 253;
    auto seed = [&](MemoryStateView& view, VaultStatus status, MicroUsd pClaim) {
        State st(view);
        VaultRecord v;
        // One CPubKey: begin() and end() from two GetPubKey() calls are iterators into
        // different temporaries, and the copy walks off the first key (ASan, 65-byte stack object).
        v.ownerPubKey = TestPQOwnerBytes(f.owner.GetPubKey());
        v.termClass = 0;
        v.lockHeight = f.lockHeight;
        v.claimHeight = f.claimHeight;
        v.appHeight = f.appHeight;
        v.ownerHeight = f.appHeight;
        v.collateralZat = f.vaultValue;
        v.mintedCents = 10000;   // $100 against 5 YEC
        v.pMint = 20000000;      // minted at $20 (FEE-1': the $1 fee = 0.05 YEC, payable from 5 YEC)
        v.mintHeight = 200;
        v.refHeight = 197;
        v.status = (uint8_t)status;
        st.Put(keys::Vault(f.vaultOut), v);
        TokenRecord t;
        t.cents = 10000;
        t.nValue = TOKEN_VALUE;
        t.scriptPubKey = GetScriptForDestination(f.yedKey.GetPubKey().GetID());
        t.height = 210;
        st.Put(keys::Token(COutPoint(uint256S("e1"), 1)), t);
        Snapshot S;
        S.pFast = S.pMid = S.pSlow = S.pMint = S.pClaim = pClaim;
        st.Put(keys::Snapshot(R), S);
        TagRecord tag;
        tag.payee = Payee::FromKeyID(f.payeeKey.GetPubKey().GetID());
        tag.priceMicroUsd = pClaim;
        st.Put(keys::Tag(R), tag);
        Totals totals;
        totals.supplyCents = 10000;
        totals.collateralZat = f.vaultValue;
        totals.activeVaults = 1;
        st.Put(keys::Totals(), totals);
    };
    std::vector<YedCoin> yed = { Coin(uint256S("e1"), 1, 10000, f.yedKey) };
    CBasicKeyStore ks;
    f.AddKeys(ks);

    // REDEEM (owner path): ok, vault CLOSED, burn = the debt, fee recorded.
    {
        MemoryStateView view;
        seed(view, VaultStatus::ACTIVE, 100000000);   // $100/YEC: 5 YEC = $500 >= $110
        State st(view);
        VaultSpendShape s = f.Shape(true, true, true, true, yed);
        BuiltTx b = f.Built(s, PlanVaultSpend(s));
        SignOwnerPath(b, ks, f.branchId, f.owner.GetPubKey());
        TxOutcome o = ProcessTx(st, f.params, CTransaction(b.tx), H);
        BOOST_CHECK(o.vaultSpend);
        BOOST_CHECK(!o.invalid);
        BOOST_CHECK_EQUAL(o.log.verdict, verdict::OK);
        BOOST_CHECK_EQUAL(o.log.path, "owner");
        BOOST_CHECK_EQUAL(o.log.burned, 10000);
        BOOST_CHECK_EQUAL(o.log.feeZat, s.feeZat);
        BOOST_CHECK(st.GetVault(f.vaultOut)->Status() == VaultStatus::CLOSED);
        BOOST_CHECK(!st.GetVault(f.vaultOut)->unbacked);
    }
    // CLAIM at an underwater price ($2: 5 YEC = $10 < $110): ok, CLAIMING with its claimant intent (U-23).
    {
        MemoryStateView view;
        seed(view, VaultStatus::ACTIVE, 2000000);
        State st(view);
        VaultSpendShape s = f.Shape(false, true, true, true, yed);
        BuiltTx b = f.Built(s, PlanVaultSpend(s));
        SignVaultSpend(b, ks, f.branchId, false);
        TxOutcome o = ProcessTx(st, f.params, CTransaction(b.tx), H);
        BOOST_CHECK_EQUAL(o.log.verdict, verdict::OK);
        BOOST_CHECK_EQUAL(o.log.path, "claim");
        BOOST_CHECK(st.GetVault(f.vaultOut)->Status() == VaultStatus::CLAIMING);
        std::optional<IntentRecord> ir = st.GetIntent(COutPoint(CTransaction(b.tx).GetHash(), 0));
        BOOST_REQUIRE(ir.has_value());
        BOOST_CHECK(ir->vault == f.vaultOut);
        BOOST_CHECK(ir->Role() == IntentRole::CLAIMANT);
    }
    // CLAIM at a healthy price: RED-4 fails (what yed_claim's claim-not-underwater gate prevents).
    {
        MemoryStateView view;
        seed(view, VaultStatus::ACTIVE, 100000000);   // $100/YEC: 5 YEC = $500 >= $110
        State st(view);
        VaultSpendShape s = f.Shape(false, true, true, true, yed);
        BuiltTx b = f.Built(s, PlanVaultSpend(s));
        SignVaultSpend(b, ks, f.branchId, false);
        TxOutcome o = ProcessTx(st, f.params, CTransaction(b.tx), H);
        BOOST_CHECK(o.invalid);
        BOOST_CHECK_EQUAL(o.log.verdict, verdict::VAULT_CLAIM_NOT_UNDERWATER);
    }
    // An owner spend of an ACTIVE vault without a payload (v2's SWEEP shape) is invalid (RED-1, U-21).
    {
        MemoryStateView view;
        seed(view, VaultStatus::ACTIVE, 100000000);   // $100/YEC: 5 YEC = $500 >= $110
        State st(view);
        VaultSpendShape s = f.Shape(true, false, true, false, {});
        BuiltTx b = f.Built(s, PlanVaultSpend(s));
        SignOwnerPath(b, ks, f.branchId, f.owner.GetPubKey());
        TxOutcome o = ProcessTx(st, f.params, CTransaction(b.tx), H);
        BOOST_CHECK(o.invalid);
        BOOST_CHECK_EQUAL(o.log.verdict, verdict::VAULT_SPEND_MALFORMED);
    }
    // VOID release: the same shape on a VOID vault is an ordinary spend (K3): closed, not unbacked, nothing burned.
    {
        MemoryStateView view;
        seed(view, VaultStatus::VOIDED, 100000000);
        State st(view);
        VaultSpendShape s = f.Shape(true, false, true, false, {});
        BuiltTx b = f.Built(s, PlanVaultSpend(s));
        SignOwnerPath(b, ks, f.branchId, f.owner.GetPubKey());
        TxOutcome o = ProcessTx(st, f.params, CTransaction(b.tx), H);
        BOOST_CHECK(!o.vaultSpend);
        BOOST_CHECK(!o.invalid);
        BOOST_CHECK(st.GetVault(f.vaultOut)->Status() == VaultStatus::CLOSED);
        BOOST_CHECK(!st.GetVault(f.vaultOut)->unbacked);
        BOOST_CHECK_EQUAL(st.GetVault(f.vaultOut)->burnedCents, 0);
    }
}

// Rule: RED-1
BOOST_AUTO_TEST_CASE(void_release_has_no_payload_and_no_fee)
{
    // L14: the VOID release is the owner-path spend with one output, no OP_RETURN, no fee output,
    // nLockTime = lockHeight, nSequence non-final, burnedCents = 0.
    Fixture f;
    VaultSpendShape s = f.Shape(true, false, true, true, {});   // a payee is ignored without a payload
    VaultSpendPlan plan = PlanVaultSpend(s);
    BOOST_REQUIRE_EQUAL(plan.vin.size(), 1u);
    BOOST_CHECK_EQUAL(plan.vin[0].nSequence, 0xFFFFFFFEu);
    BOOST_CHECK_EQUAL(plan.nLockTime, f.appHeight);          // IT-1 (extended): the owner branch's CLTV is the V's ownerHeight
    BOOST_REQUIRE_EQUAL(plan.vout.size(), 1u);
    BOOST_CHECK_EQUAL(plan.feeVout, -1);
    BOOST_CHECK_EQUAL(plan.changeVout, -1);
    BOOST_CHECK_EQUAL(plan.burnCents, 0);
    BOOST_CHECK_EQUAL(plan.collateralOut, f.vaultValue - DEFAULT_YELLOWBACK_FEE);
    BuiltTx b = f.Built(s, plan);
    BOOST_CHECK_EQUAL(OpReturns(b.tx), 0);
    BOOST_CHECK(!PayloadOf(b.tx).has_value());
    CBasicKeyStore ks;
    f.AddKeys(ks);
    SignOwnerPath(b, ks, f.branchId, f.owner.GetPubKey());
    BOOST_CHECK(b.ownYedOutputs.empty());
    ScriptError err;
    BOOST_CHECK_MESSAGE(Verify(b.tx, 0, f.vaultScript, f.vaultValue, f.branchId, &err, OWNER_FLAGS), ScriptErrorString(err));
}

// ---------------------------------------------------------------- v3 (plan §3.4, §3.5, §4.6)

// Rule: MINT-8 AFEE-0 AFEE-1
BOOST_AUTO_TEST_CASE(v3_mint_layout_places_the_attestor_fee_after_the_pool_fee)
{
    Fixture f;
    MintShape s;
    s.cents = 100000;
    s.termClass = 0;
    s.lockHeight = f.lockHeight;
    s.claimHeight = f.claimHeight;
    s.refHeight = 250;
    s.owner = f.owner.GetPubKey();
    s.vaultOwner = TestPQOwner(s.owner);
    s.collateralZat = 251 * COIN;
    s.payee = Payee::FromKeyID(f.payeeKey.GetPubKey().GetID());
    s.feeZat = ProtocolFeeZat(s.cents, 1000000, f.params).value();   // FEE-1' at a nominal $1
    s.vaultScript = f.vaultScript;
    const CKey bondKey = NewKey();
    s.attestPayee = bondKey.GetPubKey().GetID();
    s.attestFeeZat = AttestFeeZat(s.feeZat, f.params.attestFeeBps);
    int feeVout = -1, attestFeeVout = -1;
    std::vector<CTxOut> vout = MintOutputs(s, feeVout, &attestFeeVout);
    BOOST_REQUIRE_EQUAL(vout.size(), 5u);
    BOOST_CHECK_EQUAL(feeVout, 3);
    BOOST_CHECK_EQUAL(attestFeeVout, 4);   // vout[4] with both fees (§3.5)
    BOOST_CHECK(vout[4].scriptPubKey == GetScriptForDestination(bondKey.GetPubKey().GetID()));
    BOOST_CHECK_EQUAL(vout[4].nValue, s.attestFeeZat);
    CMutableTransaction mtx = Shell(290);
    mtx.vout = vout;
    std::optional<FoundPayload> fp = PayloadOf(mtx);
    BOOST_REQUIRE(fp.has_value());
    BOOST_CHECK_EQUAL((int)fp->payload.feeVout, 3);
    BOOST_CHECK_EQUAL((int)fp->payload.attestFeeVout, 4);
    // FEE-0 with an attestor fee: vout[3].
    s.payee = std::nullopt;
    vout = MintOutputs(s, feeVout, &attestFeeVout);
    BOOST_REQUIRE_EQUAL(vout.size(), 4u);
    BOOST_CHECK_EQUAL(feeVout, -1);
    BOOST_CHECK_EQUAL(attestFeeVout, 3);
    mtx.vout = vout;
    fp = PayloadOf(mtx);
    BOOST_REQUIRE(fp.has_value());
    BOOST_CHECK_EQUAL((int)fp->payload.feeVout, (int)FEE_VOUT_NONE);
    BOOST_CHECK_EQUAL((int)fp->payload.attestFeeVout, 3);
    // AFEE-0: no attestor payee => the v2 shape, attestFeeVout = 0xFF.
    s.attestPayee = std::nullopt;
    vout = MintOutputs(s, feeVout, &attestFeeVout);
    BOOST_CHECK_EQUAL(vout.size(), 3u);
    BOOST_CHECK_EQUAL(attestFeeVout, -1);
    mtx.vout = vout;
    BOOST_CHECK_EQUAL((int)PayloadOf(mtx)->payload.attestFeeVout, (int)FEE_VOUT_NONE);
}

// Rule: RED-3 RED-5 AFEE-1
BOOST_AUTO_TEST_CASE(v3_claim_layout_attestor_fee_and_residual)
{
    Fixture f;
    const CKey bondKey = NewKey();
    std::vector<YedCoin> yed = { Coin(uint256S("01"), 0, 100000, f.yedKey), Coin(uint256S("02"), 0, 100, f.yedKey) };
    // U-23: the claimant's intent, fee, change, attestor fee, the owner's residual intent, payload, the fee input's change.
    VaultSpendShape s = f.Shape(false, true, true, true, yed, 100);
    s.attestPayee = bondKey.GetPubKey().GetID();
    s.attestFeeZat = AttestFeeZat(s.feeZat, f.params.attestFeeBps);
    s.residualZat = 2 * COIN;
    s.owner = TestPQOwner(f.owner.GetPubKey());
    s.carrierValue = CARRIER_VALUE;
    VaultSpendPlan plan = PlanVaultSpend(s);
    BOOST_REQUIRE_EQUAL(plan.vout.size(), 7u);
    BOOST_CHECK_EQUAL(plan.feeVout, 1);
    BOOST_CHECK_EQUAL(plan.changeVout, 2);
    BOOST_CHECK_EQUAL(plan.attestFeeVout, 3);
    BOOST_CHECK_EQUAL(plan.residualVout, 4);
    BOOST_CHECK_EQUAL(plan.fundingChangeVout, 6);
    BOOST_CHECK(plan.vout[3].scriptPubKey == GetScriptForDestination(bondKey.GetPubKey().GetID()));
    BOOST_CHECK_EQUAL(plan.vout[3].nValue, s.attestFeeZat);
    vault::IntentParams ip;
    BOOST_REQUIRE(vault::ParseIntent(plan.vout[4].scriptPubKey, ip));
    BOOST_CHECK(ip.recipientHash == vault::ScriptHash256(GetScriptForDestination(TestPQOwner(f.owner.GetPubKey()))));   // the owner's PQPKH (F-3)
    BOOST_CHECK_EQUAL(plan.vout[4].nValue, 2 * COIN);
    BOOST_CHECK_EQUAL(plan.collateralOut, f.vaultValue - 2 * COIN);
    BOOST_CHECK_EQUAL(plan.vout[0].nValue + plan.vout[4].nValue, f.vaultValue);     // the whole vault in intents (S-2)
    BOOST_CHECK_EQUAL(plan.vout[6].nValue, Fixture::FUND + CARRIER_VALUE + 2 * TOKEN_VALUE - DEFAULT_YELLOWBACK_FEE - s.feeZat - s.attestFeeZat - TOKEN_VALUE);
    CMutableTransaction mtx = Shell(290);
    mtx.vout = plan.vout;
    std::optional<FoundPayload> fp = PayloadOf(mtx);
    BOOST_REQUIRE(fp.has_value());
    BOOST_CHECK_EQUAL(fp->opReturnIndex, 5u);
    BOOST_CHECK_EQUAL((int)fp->payload.feeVout, 1);
    BOOST_CHECK_EQUAL((int)fp->payload.attestFeeVout, 3);
    BOOST_REQUIRE_EQUAL(fp->payload.assignments.size(), 1u);
    BOOST_CHECK_EQUAL((int)fp->payload.assignments[0].vout, 2);
    // FEE-0 and no change: the attestor fee may not sit at vout[1] (AFEE-1), so the payload takes it.
    VaultSpendShape s0 = f.Shape(false, true, true, false, { yed[0] }, 0);
    s0.attestPayee = s.attestPayee;
    s0.attestFeeZat = s.attestFeeZat;
    s0.residualZat = 2 * COIN;
    s0.owner = TestPQOwner(f.owner.GetPubKey());
    s0.carrierValue = CARRIER_VALUE;
    plan = PlanVaultSpend(s0);
    BOOST_REQUIRE_EQUAL(plan.vout.size(), 5u);
    BOOST_CHECK_EQUAL(plan.attestFeeVout, 2);
    BOOST_CHECK_EQUAL(plan.residualVout, 3);
    mtx.vout = plan.vout;
    fp = PayloadOf(mtx);
    BOOST_REQUIRE(fp.has_value());
    BOOST_CHECK_EQUAL(fp->opReturnIndex, 1u);
    BOOST_CHECK_EQUAL((int)fp->payload.attestFeeVout, 2);
    // A Sapling destination is refused: the claimant's intent pays a transparent script.
    VaultSpendShape sz = f.Shape(false, true, false, true, yed, 100);
    sz.residualZat = 2 * COIN;
    sz.owner = TestPQOwner(f.owner.GetPubKey());
    BOOST_CHECK_THROW(PlanVaultSpend(sz), std::runtime_error);
    // Nothing v3 set (AFEE-0, no residual): intent, fee, change, payload, fee change.
    plan = PlanVaultSpend(f.Shape(false, true, true, true, yed, 100));
    BOOST_CHECK_EQUAL(plan.vout.size(), 5u);
    BOOST_CHECK_EQUAL(plan.attestFeeVout, -1);
    BOOST_CHECK_EQUAL(plan.residualVout, -1);
    mtx.vout = plan.vout;
    BOOST_CHECK_EQUAL((int)PayloadOf(mtx)->payload.attestFeeVout, (int)FEE_VOUT_NONE);
}

// Rule: BUNDLE-1
BOOST_AUTO_TEST_CASE(v3_carrier_scriptsig_verifies_under_standard_flags)
{
    Armed a;
    CBasicKeyStore ks;
    a.AddKeys(ks);
    const uint32_t branchId = NetworkUpgradeInfo[Consensus::UPGRADE_SAPLING].nBranchId;
    const std::vector<unsigned char> bundle = a.BundleFor(std::vector<unsigned char>(), a.x);
    const CarrierRecord c = a.Carrier(bundle, std::vector<unsigned char>(), uint256S("ca"));
    const CTxOut funding = CarrierOutput(c.pk, c.bundle, CARRIER_VALUE);
    BOOST_CHECK(funding.scriptPubKey.IsPayToScriptHash());
    CMutableTransaction mtx = Shell((uint32_t)(a.R + REF_WINDOW));
    mtx.vin.push_back(CTxIn(c.outpoint));
    mtx.vout.push_back(CTxOut(CARRIER_VALUE - 1000, GetScriptForDestination(NewKey().GetPubKey().GetID())));
    SignCarrierInput(mtx, 0, c, ks, branchId);
    std::optional<CarrierSpend> spend = ParseCarrierScriptSig(mtx.vin[0].scriptSig);
    BOOST_REQUIRE(spend.has_value());
    BOOST_CHECK(spend->bundle == bundle);
    BOOST_CHECK(spend->pk == c.pk);
    ScriptError err;
    BOOST_CHECK_MESSAGE(Verify(mtx, 0, funding.scriptPubKey, CARRIER_VALUE, branchId, &err), ScriptErrorString(err));
    BOOST_CHECK(Verify(mtx, 0, funding.scriptPubKey, CARRIER_VALUE, branchId, &err, CONSENSUS_FLAGS));
    // The wrong amount or branch id fails (ZIP-243 binds both).
    BOOST_CHECK(!Verify(mtx, 0, funding.scriptPubKey, CARRIER_VALUE + 1, branchId));
    BOOST_CHECK(!Verify(mtx, 0, funding.scriptPubKey, CARRIER_VALUE, branchId + 1));
    // A substituted bundle push fails the hash check (R2): the redeem script commits to SHA256(bundle).
    Bundle other;
    other.atts.push_back(a.Att(0, a.x + 1));
    mtx.vin[0].scriptSig = CarrierScriptSig(EncodeBundle(other), spend->sig, spend->carrierScript);
    BOOST_CHECK(!Verify(mtx, 0, funding.scriptPubKey, CARRIER_VALUE, branchId, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_EQUALVERIFY);
    // ExtractBundle sees the same bytes the script commits to.
    SignCarrierInput(mtx, 0, c, ks, branchId);
    auto ex = ExtractBundle(CTransaction(mtx), BundleCarrier::SCRIPTSIG, false, std::vector<unsigned char>());
    BOOST_REQUIRE(ex.has_value());
    BOOST_CHECK(ex->first == bundle);
}

// Rule: REG-A1
BOOST_AUTO_TEST_CASE(v3_bond_input_signs_under_cltv)
{
    CBasicKeyStore ks;
    const CKey bondKey = NewKey();
    ks.AddKey(bondKey);
    const uint32_t branchId = NetworkUpgradeInfo[Consensus::UPGRADE_SAPLING].nBranchId;
    const uint32_t locktime = 500;
    const CScript bond = BondScript(bondKey.GetPubKey(), locktime);
    const CScript spk = P2SHScript(bond);
    CMutableTransaction mtx = Shell(600);
    mtx.nLockTime = locktime;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("b0"), 0), CScript(), 0xFFFFFFFE));
    mtx.vout.push_back(CTxOut(10 * COIN - 1000, GetScriptForDestination(NewKey().GetPubKey().GetID())));
    SignBondInput(mtx, 0, bondKey.GetPubKey(), locktime, 10 * COIN, ks, branchId);
    ScriptError err;
    BOOST_CHECK_MESSAGE(Verify(mtx, 0, spk, 10 * COIN, branchId, &err), ScriptErrorString(err));
    // Before the locktime CLTV fails; with the wrong value the signature fails.
    mtx.nLockTime = locktime - 1;
    BOOST_CHECK(!Verify(mtx, 0, spk, 10 * COIN, branchId, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_UNSATISFIED_LOCKTIME);
    mtx.nLockTime = locktime;
    BOOST_CHECK(!Verify(mtx, 0, spk, 10 * COIN + 1, branchId));
    // The bond key is not a solvable script: the wallet never selects the bond as plain YEC (R6).
    BOOST_CHECK_EQUAL((int)::IsMine(ks, spk), (int)ISMINE_NO);
}

// Rule: MINT-5 MINT-9 MINT-10 AFEE-1 PRICE-2
BOOST_AUTO_TEST_CASE(v3_armed_mint_passes_and_the_dry_run_names_the_rule)
{
    Armed a;
    CBasicKeyStore ks;
    a.AddKeys(ks);
    const uint32_t branchId = NetworkUpgradeInfo[Consensus::UPGRADE_SAPLING].nBranchId;
    const std::vector<unsigned char> none;
    const std::vector<uint16_t> selected = Selected(a.view, a.P, a.R, none);
    BOOST_REQUIRE_EQUAL(selected.size(), 3u);   // M_SELECT + K_SLACK = 3 of 3 seated

    // The wallet's shape with the attestors at $1.90 against the pools' $2.00: pMint = aMint (source "a").
    const MicroUsd aPrice = 1900000;
    std::vector<unsigned char> bundle = a.BundleFor(none, aPrice);
    std::vector<uint16_t> sel;
    BundleVerdict v = VerifyBundleBytes(a.view, a.P, bundle, a.R, none, &sel);
    BOOST_REQUIRE_MESSAGE(v.ok, v.reason);
    BOOST_REQUIRE(v.aMint.has_value());
    BOOST_CHECK_EQUAL(v.aMint.value(), aPrice);
    CAmount collateral = 0;
    CMutableTransaction mtx = ArmedMint(a, 100000, bundle, ks, branchId, v.aMint, true, &collateral);
    TxOutcome o = a.Judge(mtx);
    BOOST_CHECK_EQUAL(o.log.verdict, verdict::OK);
    BOOST_CHECK_EQUAL(o.log.bundleSeqs.size(), 3u);
    BOOST_CHECK_EQUAL(o.log.aMint, aPrice);
    BOOST_CHECK_EQUAL(o.log.attestFeeZat, AttestFeeZat(ProtocolFeeZat(100000, std::min(a.x, aPrice), a.P).value(), a.P.attestFeeBps));   // AFEE-1' on FEE-1' at min(x, aMint)
    BOOST_CHECK(o.log.hasAttestPayee);
    // The same collateral sized at xMint alone would be short under the combined pMint (MINT-5).
    {
        MemoryStateView copy = a.view;
        State st(copy);
        std::optional<TxLogRecord> dry = DryRun(copy, a.P, CTransaction(mtx), a.R + 3);
        BOOST_REQUIRE(dry.has_value());
        BOOST_CHECK_EQUAL(dry->verdict, verdict::OK);
    }
    CMutableTransaction shortMint = ArmedMint(a, 100000, bundle, ks, branchId, std::nullopt /* sized at x */);
    BOOST_CHECK_EQUAL(DryRun(a.view, a.P, CTransaction(shortMint), a.R + 3)->verdict, verdict::BAD_MINT_COLLATERAL);

    // mint9-*: a bundle carrying a seq outside selected(R, "") (the state has three; sign as none of them differently: drop one, add a stale one).
    Bundle bad;
    bad.atts.push_back(a.Att(selected[0], aPrice));
    bad.atts.push_back(a.Att(selected[1], aPrice, a.R - a.P.attestMaxAge));   // stale: citedHeight <= R - ATTEST_MAX_AGE
    CMutableTransaction stale = ArmedMint(a, 100000, EncodeBundle(bad), ks, branchId, aPrice);
    std::optional<TxLogRecord> dry = DryRun(a.view, a.P, CTransaction(stale), a.R + 3);
    BOOST_REQUIRE(dry.has_value());
    BOOST_CHECK_EQUAL(dry->verdict, std::string(verdict::MINT9_BUNDLE_PREFIX) + "stale");
    // mint9-no-bundle: no carrier input at all while armed.
    CMutableTransaction noCarrier = mtx;
    noCarrier.vin.pop_back();
    BOOST_CHECK_EQUAL(DryRun(a.view, a.P, CTransaction(noCarrier), a.R + 3)->verdict, verdict::MINT9_NO_BUNDLE);
    // mint10-diverged: attestors at 2x the pools.
    const MicroUsd farPrice = 4000000;
    CMutableTransaction diverged = ArmedMint(a, 100000, a.BundleFor(none, farPrice), ks, branchId, farPrice);
    BOOST_CHECK_EQUAL(DryRun(a.view, a.P, CTransaction(diverged), a.R + 3)->verdict, verdict::MINT10_DIVERGED);
    // afee1-fee: the attestor fee output missing while A is non-empty.
    CMutableTransaction noAfee = ArmedMint(a, 100000, bundle, ks, branchId, v.aMint, false);
    BOOST_CHECK_EQUAL(DryRun(a.view, a.P, CTransaction(noAfee), a.R + 3)->verdict, verdict::AFEE1_FEE);
    // The wallet's preflight arithmetic: BundleVerdict::C is A, and AFEE-W picks from it.
    std::vector<uint16_t> A;
    for (const Attestation& att : v.C) A.push_back(att.seq);
    std::optional<uint16_t> payee = DefaultAttestPayee(a.view, a.P, a.R, none, A, AttestPolicy());
    BOOST_REQUIRE(payee.has_value());
    BOOST_CHECK(std::find(A.begin(), A.end(), payee.value()) != A.end());
    AttestPolicy pref;
    pref.preferred = A.back();
    BOOST_CHECK_EQUAL(DefaultAttestPayee(a.view, a.P, a.R, none, A, pref).value(), A.back());
}

// Rule: RED-1 RED-3 RED-4 RED-5 AFEE-1 MP-1
BOOST_AUTO_TEST_CASE(v3_armed_claim_pays_the_residual_under_the_emergency_clause)
{
    // Pools at $2.60 (50 YEC back $100 at 130 %: not underwater at theta 125 %), attestors at $2.05 (102.5 %): pClaim =
    // 2.60 (clause (a) false), pEmerg = 2.05 and a persisted notice open clause (b) (RED-5b: the cap is pEmerg, margin 100 %).
    // At $2.00 the claimant cap equals the collateral, so the residual is zero and the floor assert cannot pass.
    Armed a(3, 2600000);
    CBasicKeyStore ks;
    a.AddKeys(ks);
    const CKey owner = NewKey();
    const uint32_t branchId = NetworkUpgradeInfo[Consensus::UPGRADE_SAPLING].nBranchId;
    const uint256 mintTxid = uint256S("aa");
    const COutPoint vaultOut(mintTxid, 0);
    const std::vector<unsigned char> selector = OutPointSelector(vaultOut);
    State st(a.view);
    VaultRecord vault;
    const CPubKey ownerPk = owner.GetPubKey();
    vault.ownerPubKey = TestPQOwnerBytes(ownerPk);
    vault.termClass = 0;
    vault.lockHeight = a.R - 30;
    vault.claimHeight = a.R - 6;
    vault.appHeight = a.R - 81;      // IT-1: refHeight + 1
    vault.ownerHeight = a.R - 81;
    vault.collateralZat = 50 * COIN;
    vault.mintedCents = 10000;
    vault.pMint = 2600000;           // minted at the pools' $2.60 (FEE-1')
    vault.mintHeight = a.R - 80;
    vault.refHeight = a.R - 82;
    vault.status = (uint8_t)VaultStatus::ACTIVE;
    st.Put(keys::Vault(vaultOut), vault);
    YedCoin coin = Coin(uint256S("01"), 0, 10000, a.claimantKey);
    st.Put(keys::Token(coin.outpoint), coin.token);
    NoticeRecord notice;
    notice.height = a.R - 3;
    notice.refHeight = a.R - a.P.emergencyPersist;
    notice.pEmerg = 2050000;
    st.Put(keys::Notice(vaultOut), notice);

    const MicroUsd aPrice = 2050000;
    const std::vector<unsigned char> bundle = a.BundleFor(selector, aPrice);
    std::vector<uint16_t> sel;
    BundleVerdict v = VerifyBundleBytes(a.view, a.P, bundle, a.R, selector, &sel);
    BOOST_REQUIRE_MESSAGE(v.ok, v.reason);
    BOOST_CHECK(!IsUnderwater(vault.collateralZat, std::max(a.x, aPrice), vault.mintedCents, a.P.claimThresholdBps));   // (a) false
    BOOST_CHECK(IsUnderwater(vault.collateralZat, std::min(a.x, aPrice), vault.mintedCents, a.P.emergencyRatioBps));    // (b) true
    const MicroUsd pEmerg = std::min(a.x, aPrice);   // RED-5b: path (b) sizes the residual at pEmerg
    const CAmount residual = ResidualZat(vault.collateralZat, ClaimantMaxZat(vault.mintedCents, 10000, pEmerg));
    BOOST_REQUIRE(residual >= a.P.residualMinZat);

    std::vector<uint16_t> A;
    for (const Attestation& att : v.C) A.push_back(att.seq);
    const uint16_t attestPayee = DefaultAttestPayee(a.view, a.P, a.R, selector, A, AttestPolicy()).value();
    VaultSpendShape s;
    s.vaultOut = vaultOut;
    s.vaultScript = YedVaultScriptAt(a.P, TestPQOwner(ownerPk), vault.ownerHeight, vault.appHeight);            // U-23: the V template
    s.vaultParams = YedVaultParamsAt(a.P, TestPQOwner(ownerPk), vault.ownerHeight, vault.appHeight);
    s.vaultValue = vault.collateralZat;
    s.lockHeight = vault.lockHeight;
    s.claimHeight = vault.claimHeight;
    s.appHeight = vault.appHeight;
    s.ownerHeight = vault.ownerHeight;
    s.ownerPath = false;
    s.withPayload = true;
    s.refHeight = a.R;
    s.payee = DefaultPayee(a.view, a.P, a.R, selector, PayeePolicy::Defaults(a.P));
    BOOST_REQUIRE(s.payee.has_value());
    s.feeZat = ProtocolFeeZat(vault.mintedCents, vault.pMint, a.P).value();   // RED-3'
    s.yedInputs = { coin };
    s.collateralScript = GetScriptForDestination(NewKey().GetPubKey().GetID());
    s.networkFee = DEFAULT_YELLOWBACK_FEE;
    s.attestPayee = a.bond[attestPayee].GetPubKey().GetID();
    s.attestFeeZat = AttestFeeZat(s.feeZat, a.P.attestFeeBps);
    s.residualZat = residual;
    s.owner = TestPQOwner(ownerPk);
    s.carrierValue = CARRIER_VALUE;
    const CKey fundKey = NewKey();                                            // U-23: the claim's fee input
    ks.AddKey(fundKey);
    s.funding.push_back(std::make_pair(COutPoint(uint256S("f2"), 0), 5 * COIN));
    s.fundingChange = GetScriptForDestination(NewKey().GetPubKey().GetID());
    auto build = [&](const VaultSpendShape& shape) {
        VaultSpendPlan plan = PlanVaultSpend(shape);
        BuiltTx b;
        b.kind = BuiltKind::CLAIM;
        b.tx = Shell((uint32_t)(a.R + REF_WINDOW));
        b.tx.nLockTime = plan.nLockTime;
        b.tx.vin = plan.vin;
        b.tx.vout = plan.vout;
        b.vaultScript = shape.vaultScript;
        b.vaultValue = shape.vaultValue;
        b.owner = TestPQOwner(ownerPk);
        b.changeVout = plan.changeVout;
        b.yedPrevs.push_back(std::make_pair(coin.token.scriptPubKey, coin.token.nValue));
        for (const auto& fu : shape.funding) b.fundPrevs.push_back(std::make_pair(GetScriptForDestination(fundKey.GetPubKey().GetID()), fu.second));
        b.carrier = a.Carrier(bundle, selector, uint256S("cb"));
        b.tx.vin.push_back(CTxIn(b.carrier->outpoint));
        b.carrierVin = (int)b.tx.vin.size() - 1;
        SignVaultSpend(b, ks, branchId, false);
        return b;
    };
    BuiltTx b = build(s);
    BOOST_CHECK_EQUAL(b.carrierVin, 3);   // never vin[0] (§3.5): the vault, the YED coin, the fee input, the carrier
    std::optional<TxLogRecord> dry = DryRun(a.view, a.P, CTransaction(b.tx), a.R + 3);
    BOOST_REQUIRE(dry.has_value());
    BOOST_CHECK_EQUAL(dry->verdict, verdict::OK);
    BOOST_CHECK_EQUAL(dry->claimPath, "b");
    BOOST_CHECK_EQUAL(dry->residualZat, residual);
    BOOST_CHECK_EQUAL(dry->attestFeeZat, s.attestFeeZat);
    BOOST_CHECK_EQUAL(dry->aClaim, aPrice);
    // The carrier input verifies under the standard flags with its funding output.
    ScriptError err;
    BOOST_CHECK_MESSAGE(Verify(b.tx, 3, CarrierOutput(a.carrierKey.GetPubKey(), bundle, CARRIER_VALUE).scriptPubKey, CARRIER_VALUE, branchId, &err), ScriptErrorString(err));
    // red5-residual: the same claim without the residual output.
    VaultSpendShape noResidual = s;
    noResidual.residualZat = 0;
    BOOST_CHECK_EQUAL(DryRun(a.view, a.P, CTransaction(build(noResidual).tx), a.R + 3)->verdict, verdict::RED5_RESIDUAL);
    // afee1-fee: no attestor fee output.
    VaultSpendShape noAfee = s;
    noAfee.attestPayee = std::nullopt;
    BOOST_CHECK_EQUAL(DryRun(a.view, a.P, CTransaction(build(noAfee).tx), a.R + 3)->verdict, verdict::AFEE1_FEE);
    // red1-bundle-*: a bundle built for the empty selector is not this vault's selection (or is short of it).
    VaultSpendShape wrongSel = s;
    BuiltTx w = build(wrongSel);
    w.carrier->bundle = a.BundleFor(std::vector<unsigned char>(), aPrice);
    w.tx.vin[w.carrierVin].scriptSig = CScript();
    // Re-sign with the mis-selected bundle: BUNDLE-1 reads the bytes the carrier commits to.
    w.carrier->selector = selector;
    SignCarrierInput(w.tx, (unsigned int)w.carrierVin, w.carrier.value(), ks, branchId);
    std::optional<TxLogRecord> wrong = DryRun(a.view, a.P, CTransaction(w.tx), a.R + 3);
    BOOST_REQUIRE(wrong.has_value());
    const std::string prefix = verdict::RED1_BUNDLE_PREFIX;
    BOOST_CHECK_MESSAGE(wrong->verdict == verdict::OK || wrong->verdict.compare(0, prefix.size(), prefix) == 0, wrong->verdict);
    // Without a persisted notice clause (b) is false: claim-not-underwater.
    {
        MemoryStateView copy = a.view;
        State st2(copy);
        st2.EraseKey(keys::Notice(vaultOut));
        BOOST_CHECK_EQUAL(DryRun(copy, a.P, CTransaction(b.tx), a.R + 3)->verdict, verdict::VAULT_CLAIM_NOT_UNDERWATER);
    }
}

// Rule: TPL-2 NOT-1
BOOST_AUTO_TEST_CASE(v3_carrier_templates_are_standard)
{
    // The built MINT (with carrier and attestor fee), CLAIM_NOTICE and EQUIVOCATION through
    // IsStandardTx and AreInputsStandard with every prevout in a coins view (yellowback_script_tests.cpp's setup).
    RegtestActivateSapling();
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 1);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, 1);   // U-23: the mint's V output is standard once the upgrade is active
    Armed a;
    CBasicKeyStore ks;
    a.AddKeys(ks);
    LOCK(cs_main);
    const uint32_t branchId = NetworkUpgradeInfo[Consensus::UPGRADE_SAPLING].nBranchId;
    const std::vector<unsigned char> none;
    const std::vector<unsigned char> bundle = a.BundleFor(none, a.x);
    const CScript userP2PKH = GetScriptForDestination(a.claimantKey.GetPubKey().GetID());
    CMutableTransaction fund;
    fund.fOverwintered = true;
    fund.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    fund.nVersion = SAPLING_TX_VERSION;
    fund.vout.push_back(CTxOut(10000 * COIN, userP2PKH));                                 // 0: YEC
    fund.vout.push_back(CarrierOutput(a.carrierKey.GetPubKey(), bundle, CARRIER_VALUE));  // 1: a carrier
    fund.vout.push_back(CarrierOutput(a.carrierKey.GetPubKey(), bundle, CARRIER_VALUE));  // 2: another
    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    view.ModifyCoins(fund.GetHash())->FromTx(fund, 1);
    const uint256 fundHash = fund.GetHash();
    auto checkStandard = [&](const CMutableTransaction& mtx, const std::string& what) {
        std::string reason;
        BOOST_CHECK_MESSAGE(IsStandardTx(CTransaction(mtx), reason, ::Params(), 1), what + ": " + reason);
        BOOST_CHECK_MESSAGE(AreInputsStandard(CTransaction(mtx), view, branchId), what + ": inputs");
    };
    CarrierRecord c1 = a.Carrier(bundle, none, fundHash);
    c1.outpoint = COutPoint(fundHash, 1);
    // MINT: YEC input, carrier last, five outputs plus change.
    CMutableTransaction mint = ArmedMint(a, 100000, bundle, ks, branchId, a.x);
    mint.vin[0] = CTxIn(COutPoint(fundHash, 0));
    mint.vin[1] = CTxIn(c1.outpoint);
    BOOST_CHECK(SignSignature(ks, userP2PKH, mint, PrecomputedTransactionData(CTransaction(mint), {}), 0, 10000 * COIN, SIGHASH_ALL, branchId));
    SignCarrierInput(mint, 1, c1, ks, branchId);
    checkStandard(mint, "MINT");
    // CLAIM_NOTICE: the carrier alone funds it (CARRIER_VALUE covers the network fee).
    CMutableTransaction notice = Shell((uint32_t)(a.R + REF_WINDOW));
    notice.vin.push_back(CTxIn(c1.outpoint));
    notice.vout.push_back(CTxOut(0, PayloadScript(EncodePayload(Payload::ClaimNotice(COutPoint(uint256S("aa"), 0), (uint32_t)a.R)))));
    notice.vout.push_back(CTxOut(CARRIER_VALUE - 1000, userP2PKH));
    SignCarrierInput(notice, 0, c1, ks, branchId);
    checkStandard(notice, "CLAIM_NOTICE");
    BOOST_CHECK(FindPayload(CTransaction(notice)).has_value());
    // EQUIVOCATION: a carrier whose bundle is two attestations of one seq at two prices.
    Bundle two;
    two.atts = { a.Att(0, a.x), a.Att(0, a.x + 1000) };
    CarrierRecord c2 = a.Carrier(EncodeBundle(two), none, fundHash);
    c2.outpoint = COutPoint(fundHash, 2);
    CMutableTransaction fund2 = fund;
    fund2.vout[2] = CarrierOutput(a.carrierKey.GetPubKey(), c2.bundle, CARRIER_VALUE);
    view.ModifyCoins(fund.GetHash())->FromTx(fund2, 1);
    CMutableTransaction eqv = Shell((uint32_t)(a.R + REF_WINDOW));
    eqv.vin.push_back(CTxIn(c2.outpoint));
    eqv.vout.push_back(CTxOut(0, PayloadScript(EncodePayload(Payload::Equivocation()))));
    eqv.vout.push_back(CTxOut(CARRIER_VALUE - 1000, userP2PKH));
    SignCarrierInput(eqv, 0, c2, ks, branchId);
    checkStandard(eqv, "EQUIVOCATION");
    std::optional<TxLogRecord> dry = DryRun(a.view, a.P, CTransaction(eqv), a.R + 3);
    BOOST_REQUIRE(dry.has_value());
    BOOST_CHECK(dry->Type() == TxLogType::EQUIVOCATION);
    // The sweep: two carriers into one output, each signed with its own recorded bundle.
    CMutableTransaction sweep = Shell((uint32_t)(a.R + REF_WINDOW));
    sweep.vin.push_back(CTxIn(c1.outpoint));
    sweep.vin.push_back(CTxIn(c2.outpoint));
    sweep.vout.push_back(CTxOut(2 * CARRIER_VALUE - 1000, userP2PKH));
    SignCarrierInput(sweep, 0, c1, ks, branchId);
    SignCarrierInput(sweep, 1, c2, ks, branchId);
    checkStandard(sweep, "SWEEP_CARRIERS");
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_VAULT, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    RegtestDeactivateSapling();
}

// Rule: FEE-W
BOOST_AUTO_TEST_CASE(outpoint_selector_is_the_serialised_outpoint)
{
    // The REDEEM/CLAIM selector is the 36-byte serialised vault outpoint (§3.7): txid bytes then LE index.
    COutPoint o(uint256S("0102"), 7);
    std::vector<unsigned char> sel = OutPointSelector(o);
    BOOST_REQUIRE_EQUAL(sel.size(), 36u);
    BOOST_CHECK(std::vector<unsigned char>(sel.begin(), sel.begin() + 32) == std::vector<unsigned char>(o.hash.begin(), o.hash.end()));
    BOOST_CHECK_EQUAL((int)sel[32], 7);
    BOOST_CHECK_EQUAL((int)sel[33], 0);
}

// ---------------------------------------------------------------- P-2: the network fee under ZIP-317

// P-2: a transparent MINT with three P2PKH funding inputs, the carrier, both fees and YEC change
// pays exactly the conventional fee of the signed transaction (more than the 1000-zat floor), and
// the stand-in signatures never undercount, whatever lengths the real signatures come out at.
BOOST_AUTO_TEST_CASE(p2_mint_fee_is_the_conventional_fee)
{
    Armed a;
    const uint32_t branchId = NetworkUpgradeInfo[Consensus::UPGRADE_SAPLING].nBranchId;
    const std::vector<unsigned char> bundle = a.BundleFor(std::vector<unsigned char>(), a.x);
    const CarrierRecord c = a.Carrier(bundle, std::vector<unsigned char>(), uint256S("ca"));
    for (int round = 0; round < 16; round++) {
        CBasicKeyStore ks;
        a.AddKeys(ks);
        MintShape m;
        m.cents = 100000;
        m.termClass = 0;
        m.lockHeight = (uint32_t)(a.R + 48);
        m.claimHeight = m.lockHeight + a.P.grace;
        m.refHeight = a.R;
        m.owner = NewKey().GetPubKey();
        m.vaultOwner = TestPQOwner(m.owner);                            // quantum plan §4.3: the owner is a PQ key
        m.vaultScript = YedVaultScript(a.P, m.vaultOwner, m.refHeight); // U-23, IT-1
        m.collateralZat = 251 * COIN;
        m.payee = Payee::FromKeyID(NewKey().GetPubKey().GetID());
        m.feeZat = ProtocolFeeZat(m.cents, a.x, a.P).value();       // FEE-1' at the pools' price
        m.attestPayee = a.bond[0].GetPubKey().GetID();
        m.attestFeeZat = AttestFeeZat(m.feeZat, a.P.attestFeeBps);
        int feeVout = -1, attestFeeVout = -1;
        CMutableTransaction mtx = Shell((uint32_t)(a.R + REF_WINDOW));
        mtx.vout = MintOutputs(m, feeVout, &attestFeeVout);
        mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(NewKey().GetPubKey().GetID())));   // YEC change
        std::vector<CScript> funding;
        for (int i = 0; i < 3; i++) {
            const CKey k = NewKey();
            ks.AddKey(k);
            funding.push_back(GetScriptForDestination(k.GetPubKey().GetID()));
            mtx.vin.push_back(CTxIn(COutPoint(uint256S(strprintf("f%d", i)), (uint32_t)round)));
        }
        mtx.vin.push_back(CTxIn(c.outpoint));
        // The wallet's probe (Context::FeeOf): stand-ins for every input, priced before signing.
        CMutableTransaction probe = mtx;
        for (int i = 0; i < 3; i++) probe.vin[i].scriptSig = PendingP2PKHSig(funding[i], ks);
        probe.vin[3].scriptSig = PendingCarrierSig(c);
        const CAmount fee = NetworkFee(probe);
        // Signed for real.
        const PrecomputedTransactionData txdata(CTransaction(mtx), {});
        for (int i = 0; i < 3; i++) BOOST_REQUIRE(SignSignature(ks, funding[i], mtx, txdata, i, 50 * COIN, SIGHASH_ALL, branchId));
        SignCarrierInput(mtx, 3, c, ks, branchId);
        const CTransaction tx(mtx);
        BOOST_CHECK_GT(fee, DEFAULT_YELLOWBACK_FEE);
        BOOST_CHECK_EQUAL(fee, tx.GetConventionalFee());   // the six outputs set the action count
        for (size_t i = 0; i < mtx.vin.size(); i++) BOOST_CHECK_GE(probe.vin[i].scriptSig.size(), mtx.vin[i].scriptSig.size());
    }
    // The stand-in for a key the keystore does not hold counts it uncompressed.
    CBasicKeyStore empty;
    const CScript unknown = GetScriptForDestination(NewKey().GetPubKey().GetID());
    BOOST_CHECK_EQUAL(PendingP2PKHSig(unknown, empty).size(), 1 + MAX_SIG_SIZE + 1 + CPubKey::PUBLIC_KEY_SIZE);
}

// P-2: a REDEEM burning three YED coins with change and a pool fee pays exactly the conventional
// fee of the signed transaction out of the collateral; the Sapling destination counts its note
// padded to two outputs; -yellowbackfee above the conventional fee still wins.
BOOST_AUTO_TEST_CASE(p2_redeem_fee_is_the_conventional_fee)
{
    Fixture f;
    CBasicKeyStore ks;
    f.AddKeys(ks);
    std::vector<YedCoin> yed = { Coin(uint256S("e1"), 1, 40000, f.yedKey), Coin(uint256S("e2"), 1, 40000, f.yedKey), Coin(uint256S("e3"), 1, 30000, f.yedKey) };
    VaultSpendShape s = f.Shape(true, true, true, true, yed, 10000);
    VaultSpendPlan plan = PlanPricedVaultSpend(s, ks, std::nullopt);
    BOOST_CHECK_GT(s.networkFee, DEFAULT_YELLOWBACK_FEE);
    BOOST_CHECK_EQUAL(plan.collateralOut, f.vaultValue + 3 * TOKEN_VALUE - s.networkFee - s.feeZat - TOKEN_VALUE);
    BuiltTx b = f.Built(s, plan);
    SignOwnerPath(b, ks, f.branchId, f.owner.GetPubKey());   // the PQ owner (quantum plan §4.3)
    const CTransaction tx(b.tx);
    BOOST_CHECK_EQUAL(s.networkFee, tx.GetConventionalFee());
    // Repricing is idempotent: the shape's own fee prices it again at the same amount.
    VaultSpendShape again = s;
    BOOST_CHECK_EQUAL(PlanPricedVaultSpend(again, ks, std::nullopt).collateralOut, plan.collateralOut);
    BOOST_CHECK_EQUAL(again.networkFee, s.networkFee);

    // Sapling destination: the transparent part plus one note, padded to two Sapling outputs.
    VaultSpendShape z = f.Shape(true, true, false, true, yed, 10000);
    VaultSpendPlan zp = PlanPricedVaultSpend(z, ks, std::nullopt);
    BuiltTx zb = f.Built(z, zp);
    SignOwnerPath(zb, ks, f.branchId, f.owner.GetPubKey());
    const size_t zActions = CalculateLogicalActionCount(zb.tx.vin, zb.tx.vout, 0, 0, 2, 0);
    BOOST_CHECK_EQUAL(z.networkFee, CalculateConventionalFee(zActions));
    BOOST_CHECK_EQUAL(zp.collateralOut, f.vaultValue + 3 * TOKEN_VALUE - z.networkFee - z.feeZat - TOKEN_VALUE);

    // A release (one input, one output) pays its conventional fee: on the quantum line the owner's SLH-DSA
    // spend (7,939 bytes of scriptSig, quantum spec §1.5) is ~53 ZIP-317 logical actions, so it is above the
    // 1000-zat floor (it was at the floor with an EC owner); a higher -yellowbackfee wins.
    VaultSpendShape r = f.Shape(true, false, true, false, {});
    VaultSpendPlan rp = PlanPricedVaultSpend(r, ks, std::nullopt);
    BuiltTx rb = f.Built(r, rp);
    SignOwnerPath(rb, ks, f.branchId, f.owner.GetPubKey());
    BOOST_CHECK_EQUAL(r.networkFee, CTransaction(rb.tx).GetConventionalFee());
    BOOST_CHECK_GT(r.networkFee, DEFAULT_YELLOWBACK_FEE);
    const CAmount saved = g_yellowbackFee;
    g_yellowbackFee = 50000;
    VaultSpendShape h = f.Shape(true, true, true, true, yed, 10000);
    h.networkFee = g_yellowbackFee;
    VaultSpendPlan hp = PlanPricedVaultSpend(h, ks, std::nullopt);
    g_yellowbackFee = saved;
    BOOST_CHECK_EQUAL(h.networkFee, 50000);
    BOOST_CHECK_EQUAL(hp.collateralOut, f.vaultValue + 3 * TOKEN_VALUE - 50000 - h.feeZat - TOKEN_VALUE);
}

// Review B (Y-B sweep, ycash-dd 877e49617): the size-priced fee of a YED transaction with a Falcon token input obeys
// -maxtxfee as CWallet::CreateTransaction does: capped, never refused, never below the flat fee. On 6.20.0 this is the
// third argument of P-2's max (the ZIP-317 conventional fee is computed apart, NetworkFee, and is not capped here).
BOOST_AUTO_TEST_CASE(yed_network_fee_caps_at_maxtxfee)
{
    const CFeeRate savedRate = pqFeeRate;
    const CAmount savedMax = maxTxFee;
    SetAttestedFeePrice(std::nullopt);                                      // D-Q-23 (b): no attested price here, the -pqfeerate fallback
    const CScript falcon = GetScriptForPQKey(CPQKeyID(pq::SCHEME_FN_DSA_512, uint256S("11")));
    const CScript p2pkh = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x22))));
    pqFeeRate = CFeeRate(COIN / 100);                                       // -pqfeerate=0.01
    const size_t bytes = 1000 + 150 + PQSpendInputSize(pq::SCHEME_FN_DSA_512);
    const CAmount uncapped = pqFeeRate.GetFee(bytes);
    BOOST_CHECK_GT(uncapped, COIN / 50);
    maxTxFee = DEFAULT_TRANSACTION_MAXFEE;                                   // 0.1 YEC: not binding
    BOOST_CHECK_EQUAL(YedNetworkFee({falcon, p2pkh}, std::nullopt), uncapped);
    maxTxFee = COIN / 50;                                                   // -maxtxfee=0.02: capped
    BOOST_CHECK_EQUAL(YedNetworkFee({falcon, p2pkh}, std::nullopt), COIN / 50);
    maxTxFee = 1;                                                           // below the flat fees: the cap's floor, minCapZat
    BOOST_CHECK_EQUAL(YedMaxTxFee(), attestedFeePolicy.minCapZat);           // review: a low -maxtxfee never blocks the flat fees
    BOOST_CHECK_EQUAL(attestedFeePolicy.minCapZat, VAULT_RPC_FEE);
    BOOST_CHECK_EQUAL(YedNetworkFee({falcon}, std::nullopt), std::max(g_yellowbackFee, VAULT_RPC_FEE));
    BOOST_CHECK_EQUAL(YedNetworkFee({p2pkh}, std::nullopt), std::max(g_yellowbackFee, VAULT_RPC_FEE));
    maxTxFee = DEFAULT_TRANSACTION_MAXFEE;                                   // review A-2: no PQ input is priced by size too
    BOOST_CHECK_EQUAL(YedNetworkFee({p2pkh}, std::nullopt), pqFeeRate.GetFee(1000 + 150));
    BOOST_CHECK_EQUAL(YedNetworkFee({}, std::nullopt), pqFeeRate.GetFee(1000));
    pqFeeRate = savedRate;
    maxTxFee = savedMax;
}

// D-Q-23 (b), D-Q-23a: with an attested price the rates are dollars per KB (plain $0.02, Yellowback $0.05), never
// below the 5,000 zat/KB floor (nor -pqfeerate, review A-7); the Yellowback cap is min(max(-maxtxfee, $2 at the price),
// -yellowbackmaxtxfee) (review M-1); no price = the fallback.
BOOST_AUTO_TEST_CASE(yed_network_fee_dollars_per_kb_at_the_attested_price)
{
    const CFeeRate savedRate = pqFeeRate;
    const CAmount savedMax = maxTxFee;
    const AttestedFeePolicy saved = attestedFeePolicy;
    const CScript falcon = GetScriptForPQKey(CPQKeyID(pq::SCHEME_FN_DSA_512, uint256S("11")));
    const CScript p2pkh = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x22))));
    const size_t bytes = 1000 + 150 + PQSpendInputSize(pq::SCHEME_FN_DSA_512);
    // the rate arithmetic: ceil(uUSD/KB x COIN / price), floored
    // $0.02/KB at $0.018/YEC = 1.111 YEC/KB (the fees spec's worked 111,112 zat/KB is off by 10^3: 20,000 x 10^8 / 18,000)
    BOOST_CHECK_EQUAL(AttestedRateZatPerKB(20000, 18000, 5000), 111111112);
    BOOST_CHECK_EQUAL(AttestedRateZatPerKB(50000, 18000, 5000), 277777778);
    BOOST_CHECK_EQUAL(AttestedRateZatPerKB(20000, PRICE_MAX, 5000), 5000);        // 466 zat/KB at PRICE_MAX: the floor binds
    BOOST_CHECK_EQUAL(AttestedRateZatPerKB(50000, PRICE_MAX, 5000), 5000);        // 1,165 zat/KB: the floor
    BOOST_CHECK_EQUAL(AttestedRateZatPerKB(50000, PRICE_MAX, 0), 1165);
    BOOST_CHECK_EQUAL(AttestedRateZatPerKB(20000, 4000000, 5000), 500000);        // $4/YEC: 0.005 YEC/KB
    BOOST_CHECK_EQUAL(AttestedRateZatPerKB(20000, 400000000, 5000), 5000);        // $400/YEC: 5,000 exactly, the floor from here up
    BOOST_CHECK_EQUAL(AttestedRateZatPerKB(20000, 399999999, 5000), 5001);
    BOOST_CHECK_EQUAL(AttestedRateZatPerKB(20000, PRICE_MIN, 5000), 20000 * COIN / 100);   // 20,000 YEC/KB at $0.0001
    BOOST_CHECK_EQUAL(AttestedRateZatPerKB(0, 18000, 5000), 5000);
    BOOST_CHECK_EQUAL(AttestedRateZatPerKB(20000, 0, 5000), 5000);
    BOOST_CHECK_EQUAL(AttestedRateZatPerKB(2000000, 18000, 0), 11111111112LL);    // $2 at $0.018 = 111.1 YEC (the cap's arithmetic)
    // with a price: the Yellowback rate, the dollar cap above -maxtxfee
    pqFeeRate = CFeeRate(100);
    maxTxFee = DEFAULT_TRANSACTION_MAXFEE;
    attestedFeePolicy.plainUsdPerKBMicro = DEFAULT_PQ_FEE_USD_PER_KB_MICRO;
    attestedFeePolicy.yedUsdPerKBMicro = DEFAULT_YED_FEE_USD_PER_KB_MICRO;
    attestedFeePolicy.floorZatPerKB = DEFAULT_ATTESTED_FEE_FLOOR_PER_KB;
    attestedFeePolicy.yedMaxTxFeeUsdMicro = DEFAULT_YED_MAX_TX_FEE_USD_MICRO;
    attestedFeePolicy.yedMaxTxFeeZat = DEFAULT_YED_MAX_TX_FEE;
    SetAttestedFeePrice(18000);
    BOOST_CHECK_EQUAL(PlainPQFeeRate().GetFeePerK(), 111111112);
    BOOST_CHECK_EQUAL(YedFeeRate().GetFeePerK(), 277777778);
    BOOST_CHECK_EQUAL(YedMaxTxFee(), 10 * COIN);                                     // review M-1: $2 = 111 YEC, the 10-YEC ceiling binds
    BOOST_CHECK_EQUAL(PQMaxTxFee(), YedMaxTxFee());                                 // D-Q-26: plain PQ transfers share the cap
    attestedFeePolicy.yedMaxTxFeeZat = 1000 * COIN;                                  // -yellowbackmaxtxfee=1000: the dollar cap stands
    BOOST_CHECK_EQUAL(YedMaxTxFee(), 11111111112LL);                                 // $2 > 0.1 YEC at $0.018
    // review A-2: a transaction without a PQ input is priced at the Yellowback rate by its estimated size too
    BOOST_CHECK_EQUAL(YedNetworkFee({p2pkh}, std::nullopt), YedFeeRate().GetFee(1000 + 150));
    BOOST_CHECK_EQUAL(YedEstimatedSize({falcon, p2pkh}, std::nullopt), bytes);
    BOOST_CHECK_EQUAL(YedNetworkFee({falcon, p2pkh}, std::nullopt), YedFeeRate().GetFee(bytes));
    BOOST_CHECK_EQUAL(PQSizeFee(1000, bytes), PlainPQFeeRate().GetFee(bytes));
    BOOST_CHECK_GT(YedSizeFee(1000, bytes), PQSizeFee(1000, bytes));
    maxTxFee = COIN / 50;                                                           // -maxtxfee below $2: the dollar cap stands
    BOOST_CHECK_EQUAL(YedMaxTxFee(), 11111111112LL);
    SetAttestedFeePrice(PRICE_MAX);                                                 // $2 = 46,566,129 zat at PRICE_MAX < 0.1 YEC: -maxtxfee binds
    maxTxFee = DEFAULT_TRANSACTION_MAXFEE;
    BOOST_CHECK_EQUAL(YedMaxTxFee(), DEFAULT_TRANSACTION_MAXFEE);
    BOOST_CHECK_EQUAL(YedFeeRate().GetFeePerK(), 5000);                             // the floor
    attestedFeePolicy.floorZatPerKB = 0;
    BOOST_CHECK_EQUAL(YedFeeRate().GetFeePerK(), 1165);
    attestedFeePolicy.floorZatPerKB = DEFAULT_ATTESTED_FEE_FLOOR_PER_KB;
    // review A-7: with a price the floor is max(floorZatPerKB, -pqfeerate), so -pqfeerate stays a floor
    pqFeeRate = CFeeRate(8000);
    BOOST_CHECK_EQUAL(AttestedFeeFloorPerKB(), 8000);
    BOOST_CHECK_EQUAL(YedFeeRate().GetFeePerK(), 8000);
    BOOST_CHECK_EQUAL(PlainPQFeeRate().GetFeePerK(), 8000);
    BOOST_CHECK_EQUAL(YedFloorSizeFee(1000, 2000), 16000);                         // review L-1's clamp: the floor rate x size
    BOOST_CHECK_EQUAL(YedFloorSizeFee(100000, 2000), 100000);                      // never below the flat fee
    pqFeeRate = CFeeRate(100);
    BOOST_CHECK_EQUAL(AttestedFeeFloorPerKB(), DEFAULT_ATTESTED_FEE_FLOOR_PER_KB);
    BOOST_CHECK_EQUAL(YedFloorSizeFee(1000, 2000), 10000);
    maxTxFee = COIN / 50;
    SetAttestedFeePrice(50000);                                                     // regtest's $0.05: a 2.6 KB Falcon spend
    BOOST_CHECK_EQUAL(YedFeeRate().GetFeePerK(), 100000000);                        // 1 YEC/KB
    BOOST_CHECK_EQUAL(YedMaxTxFee(), 40 * COIN);                                    // $2 = 40 YEC
    attestedFeePolicy.yedMaxTxFeeZat = DEFAULT_YED_MAX_TX_FEE;
    BOOST_CHECK_EQUAL(YedMaxTxFee(), 10 * COIN);                                    // the ceiling
    attestedFeePolicy.yedMaxTxFeeZat = 1000 * COIN;
    BOOST_CHECK_EQUAL(YedNetworkFee({falcon, p2pkh}, std::nullopt), YedFeeRate().GetFee(bytes));
    // the target off (0): the fallback even with a price; no price: the fallback
    attestedFeePolicy.yedUsdPerKBMicro = 0;
    BOOST_CHECK_EQUAL(YedFeeRate().GetFeePerK(), 100);
    attestedFeePolicy.yedUsdPerKBMicro = DEFAULT_YED_FEE_USD_PER_KB_MICRO;
    SetAttestedFeePrice(std::nullopt);
    BOOST_CHECK_EQUAL(YedFeeRate().GetFeePerK(), 100);
    BOOST_CHECK_EQUAL(PlainPQFeeRate().GetFeePerK(), 100);
    BOOST_CHECK_EQUAL(YedMaxTxFee(), COIN / 50);
    BOOST_CHECK_EQUAL(YedFloorSizeFee(1000, 20000), 2000);                         // no price: -pqfeerate x size
    attestedFeePolicy.yedMaxTxFeeZat = COIN / 100;
    BOOST_CHECK_EQUAL(YedMaxTxFee(), COIN / 100);                                   // the ceiling binds without a price too
    attestedFeePolicy.yedMaxTxFeeZat = DEFAULT_YED_MAX_TX_FEE;
    SetAttestedFeePrice(0);                                                         // an undefined price (0) is no price
    BOOST_CHECK(!AttestedFeePrice().has_value());
    BOOST_CHECK_EQUAL(YedFeeRate().GetFeePerK(), 100);
    attestedFeePolicy = saved;
    pqFeeRate = savedRate;
    maxTxFee = savedMax;
}

// Review L-1: the small-vault clamp triggers when the owner output would be dust, not only when the fee eats the vault.
BOOST_AUTO_TEST_CASE(owner_fee_clamp_keeps_a_non_dust_output)
{
    const CAmount dust = 546, floorFee = 45000;
    BOOST_CHECK_EQUAL(ClampOwnerNetworkFee(100000, 10000000, dust, floorFee), 100000);        // room to spare: the priced fee
    BOOST_CHECK_EQUAL(ClampOwnerNetworkFee(100000, 100000 + dust, dust, floorFee), 100000);   // exactly a non-dust output left
    BOOST_CHECK_EQUAL(ClampOwnerNetworkFee(100000, 100000 + dust - 1, dust, floorFee), floorFee);   // dust left: the floor
    BOOST_CHECK_EQUAL(ClampOwnerNetworkFee(100000, 50000, dust, floorFee), floorFee);         // the fee would eat the vault
    BOOST_CHECK_EQUAL(ClampOwnerNetworkFee(10000, 10100, dust, floorFee), 10000);            // never raised above the priced fee
    BOOST_CHECK_EQUAL(ClampOwnerNetworkFee(100000, 100000, 0, floorFee), floorFee);           // Sapling (no dust): nothing left still clamps
}

// Review B L-1 (the 6.20.0 port finding): the funding follower reprices with the owner's PQ spend when the vault
// spend was priced with it, so a PQ fee coin never prices the transaction below the fee already set.
BOOST_AUTO_TEST_CASE(pq_fee_follower_keeps_the_owner_spend)
{
    SetAttestedFeePrice(std::nullopt);                                      // D-Q-23 (b): the -pqfeerate fallback
    const CFeeRate savedRate = pqFeeRate;
    const CAmount savedMax = maxTxFee;
    pqFeeRate = CFeeRate(COIN / 100);                                       // size pricing binds
    maxTxFee = DEFAULT_TRANSACTION_MAXFEE;
    const uint8_t owner = pq::SCHEME_SLH_DSA_SHA2_128S;
    const CScript pqCoin = GetScriptForPQKey(CPQKeyID(pq::SCHEME_FN_DSA_512, uint256S("33")));
    const CScript p2pkh = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x44))));

    PQFeeFollower follow;
    follow.ownerScheme = owner;
    follow.fee = YedNetworkFee({}, owner);
    const CAmount fee0 = follow.fee;
    BOOST_CHECK_GT(fee0, g_yellowbackFee);
    // A P2PKH coin: one more 150-byte input, the fee follows it upward.
    std::vector<std::pair<CScript, CAmount>> sel{{p2pkh, COIN}};
    CAmount rise = follow.Follow(sel);
    BOOST_CHECK_EQUAL(follow.fee, YedNetworkFee({p2pkh}, owner));
    BOOST_CHECK_EQUAL(rise, follow.fee - fee0);
    // A PQ coin: priced with the owner's spend AND the coin's, above the coin-only price.
    sel.push_back({pqCoin, COIN});
    const CAmount before = follow.fee;
    rise = follow.Follow(sel);
    BOOST_CHECK_EQUAL(follow.fee, YedNetworkFee({p2pkh, pqCoin}, owner));
    BOOST_CHECK_GT(follow.fee, YedNetworkFee({p2pkh, pqCoin}, std::nullopt));
    BOOST_CHECK_EQUAL(rise, follow.fee - before);

    // Without the owner scheme (the defect) the PQ coin's repricing lands below the owner-path fee already set.
    PQFeeFollower bare;
    bare.fee = fee0;
    BOOST_CHECK_EQUAL(bare.Follow({{pqCoin, COIN}}) + fee0, std::max(fee0, YedNetworkFee({pqCoin}, std::nullopt)));
    BOOST_CHECK_LT(bare.fee, YedNetworkFee({pqCoin}, owner));
    // Never lowers the fee.
    PQFeeFollower high;
    high.fee = COIN;
    BOOST_CHECK_EQUAL(high.Follow({{pqCoin, COIN}}), CAmount(0));
    BOOST_CHECK_EQUAL(high.fee, COIN);
    pqFeeRate = savedRate;
    maxTxFee = savedMax;
}


// ---------------------------------------------------------------- beta7 SS-5: shared post-quantum signatures

namespace {

const uint8_t SS_FALCON = pq::SCHEME_FN_DSA_512, SS_SLH = pq::SCHEME_SLH_DSA_SHA2_128S;
/** What the builder signs under (txbuilder.cpp SIGN_FLAGS): a Falcon holder verifies past the Falcon height. */
const unsigned int SS_FLAGS = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_VAULT |
                              SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON;

CPQKey SharedTestKey(uint8_t scheme, unsigned char seedByte)
{
    CPQKey k;
    BOOST_REQUIRE(k.Set(scheme, CPQKey::Secret(pq::SeedSize(scheme), seedByte), 0));
    return k;
}

CScript ScriptOf(const CPQKey& k) { return GetScriptForDestination(CTxDestination(k.GetID())); }

/** Every input of `mtx` verified as a block does: with the coin of every input (the shared message reads them all). */
std::vector<ScriptError> VerifyAll(const CMutableTransaction& mtx, const std::vector<CTxOut>& spent, uint32_t branchId,
                                   unsigned int flags = SS_FLAGS)
{
    const CTransaction tx(mtx);
    const PrecomputedTransactionData txdata(tx, spent);
    std::vector<ScriptError> errors;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        VerifyScript(tx.vin[i].scriptSig, spent[i].scriptPubKey, flags, TransactionSignatureChecker(&tx, txdata, i, spent[i].nValue), branchId, &err);
        errors.push_back(err);
    }
    return errors;
}

bool AllOK(const std::vector<ScriptError>& errors)
{
    for (size_t i = 0; i < errors.size(); i++) {
        if (errors[i] != SCRIPT_ERR_OK) {
            BOOST_TEST_MESSAGE("input " << i << ": " << ScriptErrorString(errors[i]));
            return false;
        }
    }
    return true;
}

/** The inputs that carry a scriptSig: one per signature (a member of a shared group carries none). */
size_t Signatures(const CMutableTransaction& mtx)
{
    size_t n = 0;
    for (const CTxIn& in : mtx.vin) n += in.scriptSig.empty() ? 0 : 1;
    return n;
}

/** The shared form is usable at the next block (regtest, PQREADY active, the first-use height 0) for the scope. */
struct SharedUsable
{
    SharedUsable()
    {
        SelectParams(CBaseChainParams::REGTEST);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, Consensus::NetworkUpgrade::ALWAYS_ACTIVE);
    }
    ~SharedUsable()
    {
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
        SelectParams(CBaseChainParams::MAIN);
    }
};

/**
 * A TRANSFER as BuildTransfer lays it out: `tokens` YED inputs (100 cents each, TOKEN_VALUE) at `tokenScript`, then the
 * fee coins; vout[0] the recipient's token for every cent, vout[1] the YEC change, vout[2] the payload.
 */
struct TransferShape
{
    CMutableTransaction mtx;
    std::vector<CTxOut> spent;
    std::vector<COutPoint> tokenOuts;

    TransferShape(size_t tokens, const CScript& tokenScript, const std::vector<CScript>& feeScripts, const CScript& recipient)
    {
        mtx = Shell(400);
        for (size_t i = 0; i < tokens; i++) {
            tokenOuts.push_back(COutPoint(uint256S("7a"), (uint32_t)i));
            mtx.vin.push_back(CTxIn(tokenOuts.back()));
            spent.push_back(CTxOut(TOKEN_VALUE, tokenScript));
        }
        for (size_t i = 0; i < feeScripts.size(); i++) {
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("7b"), (uint32_t)i)));
            spent.push_back(CTxOut(COIN / 10, feeScripts[i]));
        }
        mtx.vout.push_back(CTxOut(TOKEN_VALUE, recipient));
        mtx.vout.push_back(CTxOut((CAmount)feeScripts.size() * COIN / 10 + (CAmount)(tokens - 1) * TOKEN_VALUE - 20000,
                                  GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x5c))))));
        mtx.vout.push_back(CTxOut(0, PayloadScript(EncodePayload(Payload::Transfer({ Assignment(0, (uint32_t)(100 * tokens)) })))));
    }

    std::vector<size_t> All() const
    {
        std::vector<size_t> own;
        for (size_t i = 0; i < mtx.vin.size(); i++) own.push_back(i);
        return own;
    }
};

} // namespace

// Beta7 SS-5 step 3: the size and fee the builders price a transaction at, with the coins of one address shared.
BOOST_AUTO_TEST_CASE(ss5_shared_size_fee_and_selection)
{
    const CScript a = ScriptOf(SharedTestKey(SS_FALCON, 0x51)), b = ScriptOf(SharedTestKey(SS_FALCON, 0x52));
    const CScript s = ScriptOf(SharedTestKey(SS_SLH, 0x53));
    const CScript p2pkh = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x44))));
    const size_t FULL_F = PQSpendInputSize(SS_FALCON), FULL_S = PQSpendInputSize(SS_SLH);

    // Ten Falcon tokens of one address and a P2PKH fee coin: one full input, nine of 41 bytes (PQGroupInputBytes).
    std::vector<CScript> ten(10, a);
    ten.push_back(p2pkh);
    BOOST_CHECK_EQUAL(YedEstimatedSize(ten, std::nullopt), 1000 + 10 * FULL_F + 150);
    BOOST_CHECK_EQUAL(YedEstimatedSize(ten, std::nullopt, true), 1000 + FULL_F + 9 * PQ_SHARED_MEMBER_INPUT_SIZE + 150);
    BOOST_CHECK_EQUAL(YedEstimatedSize(ten, std::nullopt, true), 1000 + PQGroupInputBytes(ten));
    // The V's owner is never a member: its spend is full, with or without sharing.
    BOOST_CHECK_EQUAL(YedEstimatedSize(ten, SS_SLH, true), 1000 + PQGroupInputBytes(ten) + FULL_S);
    BOOST_CHECK_EQUAL(YedEstimatedSize({a, b, s}, std::nullopt, true), YedEstimatedSize({a, b, s}, std::nullopt));   // one coin each
    // The inputs priced empty: every further coin of an address, in input order, and only TX_PQPKH ones.
    BOOST_CHECK(SharedMemberInputs({a, p2pkh, a, s, s, p2pkh, b, a}) ==
                std::vector<bool>({false, false, true, false, true, false, false, true}));
    BOOST_CHECK(SharedMemberInputs({p2pkh, p2pkh}) == std::vector<bool>({false, false}));

    // Size pricing binds: the shared fee is lower, and the follower prices a further coin at 41 bytes.
    SetAttestedFeePrice(std::nullopt);
    const CFeeRate savedRate = pqFeeRate;
    const CAmount savedMax = maxTxFee;
    pqFeeRate = CFeeRate(COIN / 100);
    maxTxFee = DEFAULT_TRANSACTION_MAXFEE;
    BOOST_CHECK_LT(YedNetworkFee(ten, std::nullopt, true), YedNetworkFee(ten, std::nullopt));
    PQFeeFollower follow;
    follow.scripts = std::vector<CScript>(10, a);
    follow.share = true;
    follow.fee = YedNetworkFee(follow.scripts, std::nullopt, true);
    const CAmount fee0 = follow.fee;
    BOOST_CHECK_EQUAL(follow.Follow({{a, COIN}}), YedNetworkFee(std::vector<CScript>(11, a), std::nullopt, true) - fee0);
    BOOST_CHECK_EQUAL(follow.fee - fee0, YedSizeFee(g_yellowbackFee, 1000 + FULL_F + 10 * PQ_SHARED_MEMBER_INPUT_SIZE) -
                                         YedSizeFee(g_yellowbackFee, 1000 + FULL_F + 9 * PQ_SHARED_MEMBER_INPUT_SIZE));
    pqFeeRate = savedRate;
    maxTxFee = savedMax;

    // The byte cap of the coin selection counts a further coin of an address at 41 bytes when shared.
    const std::vector<std::pair<CScript, CAmount>> three = {{s, 10000}, {s, 10000}, {s, 10000}}, none;
    const size_t cap = FULL_S + 2 * PQ_SHARED_MEMBER_INPUT_SIZE;
    BOOST_CHECK(PickYecCoins(three, 25000, none, nullptr, 10, cap).tooMany);
    YecPick shared = PickYecCoins(three, 25000, none, nullptr, 10, cap, true);
    BOOST_CHECK(shared.ok);
    BOOST_CHECK_EQUAL(shared.picked.size(), 3u);
    // An address already among the prior inputs: its first coin here is a further one too.
    BOOST_CHECK(PickYecCoins({{s, 30000}}, 25000, {{s, 1}}, nullptr, 10, PQ_SHARED_MEMBER_INPUT_SIZE, true).ok);
    BOOST_CHECK(PickYecCoins({{s, 30000}}, 25000, {{s, 1}}, nullptr, 10, PQ_SHARED_MEMBER_INPUT_SIZE).tooMany);
}

// Beta7 SS-5 steps 1, 2: a YED transfer of ten Falcon tokens. A fee coin at the same address: one signature; at another
// post-quantum address: two. The module accepts both forms with the same balances. One changed value: refused.
BOOST_AUTO_TEST_CASE(ss5_transfer_shares_the_tokens_and_the_fee_coin)
{
    const CPQKey holder = SharedTestKey(SS_FALCON, 0x61), other = SharedTestKey(SS_FALCON, 0x62);
    const CScript A = ScriptOf(holder), B = ScriptOf(other), recipient = ScriptOf(SharedTestKey(SS_FALCON, 0x63));
    CBasicKeyStore ks;
    ks.AddPQKey(holder);
    ks.AddPQKey(other);
    const uint32_t branchId = NetworkUpgradeInfo[Consensus::UPGRADE_PQREADY].nBranchId;

    // Same address: one group of eleven inputs, one signature (on vin[0]), every input verifies.
    TransferShape same(10, A, {A}, recipient);
    SignWalletOwnedInputs(ks, same.mtx, same.spent, same.All(), branchId, SS_FLAGS, true);
    BOOST_CHECK_EQUAL(Signatures(same.mtx), 1u);
    BOOST_CHECK(!same.mtx.vin[0].scriptSig.empty());
    BOOST_CHECK(AllOK(VerifyAll(same.mtx, same.spent, branchId)));
    std::vector<CScript> scripts;
    for (const CTxOut& c : same.spent) scripts.push_back(c.scriptPubKey);
    // The fee estimate covers the final size.
    BOOST_CHECK_LE(::GetSerializeSize(CTransaction(same.mtx), SER_NETWORK, PROTOCOL_VERSION), YedEstimatedSize(scripts, std::nullopt, true));
    // Without the spent coins a checker gives no role: the shared spend is refused (D4), never accepted by mistake.
    BOOST_CHECK(!Verify(same.mtx, 1, A, TOKEN_VALUE, branchId, nullptr, SS_FLAGS));

    // Another post-quantum address pays the fee: the tokens share one signature, the fee coin has its own.
    TransferShape two(10, A, {B}, recipient);
    SignWalletOwnedInputs(ks, two.mtx, two.spent, two.All(), branchId, SS_FLAGS, true);
    BOOST_CHECK_EQUAL(Signatures(two.mtx), 2u);
    BOOST_CHECK(!two.mtx.vin[0].scriptSig.empty() && !two.mtx.vin[10].scriptSig.empty());
    BOOST_CHECK(AllOK(VerifyAll(two.mtx, two.spent, branchId)));

    // -pqsharesigs=0 (or below the first-use height): one signature per input, as before.
    TransferShape each(10, A, {A}, recipient);
    SignWalletOwnedInputs(ks, each.mtx, each.spent, each.All(), branchId, SS_FLAGS, false);
    BOOST_CHECK_EQUAL(Signatures(each.mtx), 11u);
    BOOST_CHECK(AllOK(VerifyAll(each.mtx, each.spent, branchId)));
    BOOST_CHECK_LT(::GetSerializeSize(CTransaction(same.mtx), SER_NETWORK, PROTOCOL_VERSION),
                   ::GetSerializeSize(CTransaction(each.mtx), SER_NETWORK, PROTOCOL_VERSION));

    // Rejected: one changed token value. The message commits to every spent coin and every output, so the leader fails.
    std::vector<CTxOut> changed = same.spent;
    changed[3].nValue += 1;
    BOOST_CHECK(VerifyAll(same.mtx, changed, branchId)[0] != SCRIPT_ERR_OK);
    CMutableTransaction lower = same.mtx;
    lower.vout[0].nValue -= 1;                                                    // the recipient's token output
    BOOST_CHECK(VerifyAll(lower, same.spent, branchId)[0] != SCRIPT_ERR_OK);

    // The module reads no scriptSig of a transfer: the shared and the one-by-one forms move the same YED.
    for (const CMutableTransaction* form : {&same.mtx, &each.mtx, &two.mtx}) {
        MemoryStateView view;
        State st(view);
        for (const COutPoint& o : same.tokenOuts) {
            TokenRecord t;
            t.cents = 100;
            t.nValue = TOKEN_VALUE;
            t.scriptPubKey = A;
            t.height = 210;
            st.Put(keys::Token(o), t);
        }
        Totals totals;
        totals.supplyCents = 1000;
        st.Put(keys::Totals(), totals);
        const CTransaction tx(*form);
        TxOutcome o = ProcessTx(st, RegtestParams(1, 0, 0, TestSet()), tx, 253);
        BOOST_CHECK(!o.invalid);
        BOOST_CHECK_EQUAL(o.log.verdict, verdict::OK);
        const std::optional<TokenRecord> out = st.GetToken(COutPoint(tx.GetHash(), 0));
        BOOST_REQUIRE(out.has_value());
        BOOST_CHECK_EQUAL(out->cents, 1000);
        for (const COutPoint& in : same.tokenOuts) BOOST_CHECK(!st.GetToken(in).has_value());
    }

    // A key this keystore does not hold is another signer's: its coins are not shared and signing them fails.
    CBasicKeyStore onlyOther;
    onlyOther.AddPQKey(other);
    TransferShape foreign(10, A, {B}, recipient);
    BOOST_CHECK_THROW(SignWalletOwnedInputs(onlyOther, foreign.mtx, foreign.spent, foreign.All(), branchId, SS_FLAGS, true), std::runtime_error);
    // A wrong number of spent coins is refused before anything is signed.
    TransferShape shortList(2, A, {A}, recipient);
    shortList.spent.pop_back();
    BOOST_CHECK_THROW(SignWalletOwnedInputs(ks, shortList.mtx, shortList.spent, shortList.All(), branchId, SS_FLAGS, true), std::runtime_error);
}

// Beta7 SS-5: a vault claim with two post-quantum fee coins of one address shares them beside the template input (the
// V's APP selector) and a YED input; the priced fee covers the signed size and is below the one-by-one price.
BOOST_AUTO_TEST_CASE(ss5_claim_shares_its_fee_coins_beside_the_template_input)
{
    Fixture f;
    const CPQKey feeKey = SharedTestKey(SS_FALCON, 0x71);
    const CScript C = ScriptOf(feeKey);
    std::vector<YedCoin> yed = { Coin(uint256S("e7"), 1, 100000, f.yedKey) };
    CBasicKeyStore ks;
    f.AddKeys(ks);
    ks.AddPQKey(feeKey);
    auto shape = [&]() {
        VaultSpendShape s = f.Shape(false, true, true, true, yed);
        s.funding = { {COutPoint(uint256S("f7"), 0), Fixture::FUND / 2}, {COutPoint(uint256S("f8"), 0), Fixture::FUND / 2} };
        return s;
    };
    const std::vector<std::pair<CScript, CAmount>> fundPrevs = { {C, Fixture::FUND / 2}, {C, Fixture::FUND / 2} };
    auto built = [&](const VaultSpendShape& s, bool share) {
        BuiltTx b = f.Built(s, PlanVaultSpend(s));
        b.fundPrevs = fundPrevs;
        b.sharePQ = share;
        return b;
    };
    auto spentOf = [&](const BuiltTx& b) {
        std::vector<CTxOut> spent = { CTxOut(f.vaultValue, f.vaultScript), CTxOut(TOKEN_VALUE, yed[0].token.scriptPubKey) };
        for (const auto& p : fundPrevs) spent.push_back(CTxOut(p.second, p.first));
        BOOST_REQUIRE_EQUAL(spent.size(), b.tx.vin.size());
        return spent;
    };

    // Priced: the shared fee is below the one-by-one fee.
    VaultSpendShape sharedShape = shape(), eachShape = shape();
    PlanPricedVaultSpend(sharedShape, ks, std::nullopt, fundPrevs, true);
    PlanPricedVaultSpend(eachShape, ks, std::nullopt, fundPrevs, false);
    BOOST_CHECK_LT(sharedShape.networkFee, eachShape.networkFee);

    {
        SharedUsable usable;
        BuiltTx b = built(sharedShape, true);
        SignVaultSpend(b, ks, f.branchId, false);
        BOOST_CHECK(b.tx.vin[0].scriptSig == (CScript() << OP_4));                  // the template input, as before
        BOOST_CHECK(!b.tx.vin[1].scriptSig.empty());                                 // the YED input, its own signature
        BOOST_CHECK(!b.tx.vin[2].scriptSig.empty());                                 // the group's leader
        BOOST_CHECK(b.tx.vin[3].scriptSig.empty());                                  // its member
        BOOST_CHECK_LE(b.tx.vin[2].scriptSig.size(), PQSpendInputSize(SS_FALCON) - 43);    // one full Falcon scriptSig at most
        const std::vector<CTxOut> spent = spentOf(b);
        BOOST_CHECK(AllOK(VerifyAll(b.tx, spent, f.branchId)));
        // The fee covers the signed transaction (the P-2 conventional fee of its shape).
        BOOST_CHECK_LE(NetworkFee(b.tx, 0, 0), sharedShape.networkFee);
        // Rejected: one changed value of a coin it spends (the YED input's).
        std::vector<CTxOut> changed = spent;
        changed[1].nValue += 1;
        BOOST_CHECK(VerifyAll(b.tx, changed, f.branchId)[2] != SCRIPT_ERR_OK);
    }
    {
        // One by one (-pqsharesigs=0 or below the first-use height): both fee coins carry a signature.
        BuiltTx b = built(eachShape, false);
        SignVaultSpend(b, ks, f.branchId, false);
        BOOST_CHECK_EQUAL(Signatures(b.tx), 4u);
        BOOST_CHECK(AllOK(VerifyAll(b.tx, spentOf(b), f.branchId)));
        BOOST_CHECK_LE(NetworkFee(b.tx, 0, 0), eachShape.networkFee);
    }
    {
        // Priced shared, but the next block no longer allows the shared form (a reorg below the first-use height while
        // the shape was proved): refused, nothing signed.
        BuiltTx b = built(sharedShape, true);
        BOOST_CHECK_EXCEPTION(SignVaultSpend(b, ks, f.branchId, false), std::runtime_error,
                              [](const std::runtime_error& e) { return std::string(e.what()).rfind("rules-changed", 0) == 0; });
    }
    {
        // -pqsharesigs=0 turns the shared form off at every height.
        SharedUsable usable;
        BOOST_CHECK(ShareSigsAt(1));
        mapArgs["-pqsharesigs"] = "0";
        BOOST_CHECK(!ShareSigsAt(1));
        mapArgs.erase("-pqsharesigs");
    }
}

BOOST_AUTO_TEST_SUITE_END()
