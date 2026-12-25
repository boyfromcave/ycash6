// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Falcon multisig, relay policy (policy/pqmultisigpolicy.h): the input's form, the dust limit and the policy sigops,
// against data/pq_multisig_static.json (the reference model's file). The node does not have the forms switched on:
// `Forms` sets the switch for a test, and the last cases prove that nothing answers differently without it
// (that the node is built without it is pq_forms_tests' check).

#include "chainparams.h"
#include "coins.h"
#include "crypto/pq/scheme.h"
#include "key_io.h"
#include "main.h"
#include "policy/policy.h"
#include "policy/pqmultisigpolicy.h"
#include "primitives/transaction.h"
#include "primitives/yugen.h"
#include "rpc/server.h"
#include "script/pqmultisig.h"
#include "script/standard.h"
#include "test/data/pq_multisig_static.json.h"
#include "test/test_bitcoin.h"
#include "util/strencodings.h"
#include "yellowback/params.h"
#include "yellowback/script.h"

#include <boost/test/unit_test.hpp>
#include <univalue.h>

typedef std::vector<unsigned char> valtype;

namespace {

const int NEVER = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
const uint32_t PQREADY = 0x50515231;
const int FALCON_HEIGHT = 5;   // PQREADY is at 1

/** PQMultisigFormsBuilt()'s answer while it lives; as the node is built afterwards. */
struct Forms {
    const bool built;
    explicit Forms(bool on = true) : built(PQMultisigFormsBuilt()) { SetPQMultisigFormsBuiltForTest(on); }
    ~Forms() { SetPQMultisigFormsBuiltForTest(built); }
};

struct PolicySetup : public TestingSetup {
    PolicySetup() : TestingSetup(CBaseChainParams::REGTEST)
    {
        mapArgs["-pqfalconheight"] = strprintf("%d", FALCON_HEIGHT);
        SelectParams(CBaseChainParams::REGTEST);
        for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_PQREADY}) UpdateNetworkUpgradeParameters(idx, 1);
    }
    ~PolicySetup()
    {
        for (auto idx : {Consensus::UPGRADE_PQREADY, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_OVERWINTER}) UpdateNetworkUpgradeParameters(idx, NEVER);
        UpdateRegtestPQFeatures(NEVER, 0, 0);
        mapArgs.erase("-pqfalconheight");
        SelectParams(CBaseChainParams::REGTEST);
    }
};

const UniValue& Static()
{
    static const UniValue doc = [] {
        UniValue d;
        BOOST_REQUIRE(d.read(std::string(json_tests::pq_multisig_static, json_tests::pq_multisig_static + sizeof(json_tests::pq_multisig_static))));
        BOOST_REQUIRE_EQUAL(d["format"].get_str(), "ycash-pq-multisig-static-1");
        return d;
    }();
    return doc;
}

CScript Script(const std::string& hex)
{
    const valtype b = ParseHex(hex);
    return CScript(b.begin(), b.end());
}

/** k || n || n ascending hashes: i + 1 in the first byte. */
valtype Policy(size_t k, size_t n)
{
    valtype out{(unsigned char)k, (unsigned char)n};
    for (size_t i = 0; i < n; i++) {
        valtype h(32, 0);
        h[0] = i + 1;
        out.insert(out.end(), h.begin(), h.end());
    }
    return out;
}

CScript Output(const valtype& policy)
{
    const uint256 h = PQMultisigPolicyHash(policy);
    return CScript() << valtype(h.begin(), h.end()) << OP_2 << OP_CHECKPQMULTISIG;
}

/** The pushes of `signers` signers with signatures and keys of zeros, then `policy`. */
std::vector<valtype> Pushes(size_t signers, const valtype& policy)
{
    std::vector<valtype> out;
    for (size_t i = 0; i < signers; i++)
        for (const size_t size : {520, 147, 520, 377}) out.push_back(valtype(size, 0));
    out.push_back(policy);
    return out;
}

CScript ScriptSig(const std::vector<valtype>& pushes)
{
    CScript s;
    for (const valtype& p : pushes) s << p;
    return s;
}

CMutableTransaction Tx(size_t inputs)
{
    CMutableTransaction m;
    m.fOverwintered = true;
    m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    m.nVersion = SAPLING_TX_VERSION;
    for (size_t i = 0; i < inputs; i++) m.vin.push_back(CTxIn(COutPoint(uint256S("77"), i)));
    m.vout.push_back(CTxOut(100000, CScript() << OP_DUP << OP_HASH160 << valtype(20, 7) << OP_EQUALVERIFY << OP_CHECKSIG));
    return m;
}

/** A view with one coin per script, and the transaction that spends them with the given scriptSigs. */
struct Spend {
    CCoinsViewDummy base;
    CCoinsViewCache view;
    CMutableTransaction tx;
    Spend(const std::vector<CScript>& coins, const std::vector<CScript>& sigs) : view(&base), tx(Tx(coins.size()))
    {
        CMutableTransaction fund = Tx(1);
        fund.vout.clear();
        for (const CScript& s : coins) fund.vout.push_back(CTxOut(100000, s));
        const CTransaction fundTx(fund);
        view.ModifyCoins(fundTx.GetHash())->FromTx(fundTx, 1);
        for (size_t i = 0; i < coins.size(); i++) {
            tx.vin[i].prevout = COutPoint(fundTx.GetHash(), i);
            tx.vin[i].scriptSig = sigs[i];
        }
    }
    bool Standard() const { return AreInputsStandard(CTransaction(tx), view, PQREADY); }
    unsigned int SigOps() const { return GetPQSigOpCount(CTransaction(tx), view); }
};

/** IsStandardTx's reason for a transaction with one output; "" if it is standard. */
std::string OutputReason(const CTxOut& out, int nextHeight)
{
    CMutableTransaction m = Tx(1);
    m.vout = {out};
    std::string reason;
    return IsStandardTx(CTransaction(m), reason, Params(), nextHeight) ? "" : reason;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_multisig_policy_tests, PolicySetup)

BOOST_AUTO_TEST_CASE(input_form)
{
    CMutableTransaction m;
    m.vin.resize(1);
    BOOST_CHECK(HasPQMultisigInput(CTransaction(m), {CTxOut(1, CScript() << std::vector<unsigned char>(32, 1) << OP_2 << OP_CHECKPQMULTISIG)}));
}

// Specification 3.4: the size of a spend is that of the script it is made of.
BOOST_AUTO_TEST_CASE(spend_input_size)
{
    for (size_t n = 1; n <= MAX_PQ_MULTISIG_KEYS; n++) {
        for (size_t k = 1; k <= n; k++) {
            const size_t ss = ScriptSig(Pushes(k, Policy(k, n))).size();
            BOOST_CHECK_EQUAL(ss, 1575 * k + 2 + 32 * n + (n <= 2 ? 1 : n <= 7 ? 2 : 3));
            BOOST_CHECK_EQUAL(PQMultisigSpendInputSize(k, n), ss + 43);
            // Relay takes k up to MAX_STANDARD_PQ_MULTISIG_K and nothing above, by the size alone.
            if (k <= 6) BOOST_CHECK_EQUAL(ss <= MAX_STANDARD_PQ_SCRIPTSIG, k <= MAX_STANDARD_PQ_MULTISIG_K);
        }
    }
    BOOST_CHECK_EQUAL(PQMultisigSpendInputSize(2, 3), 3293U);
    BOOST_CHECK_EQUAL(PQMultisigSpendInputSize(3, 5), 4932U);
    BOOST_CHECK_EQUAL(PQMultisigSpendInputSize(5, 9), 8211U);
    BOOST_CHECK_EQUAL(PQMultisigSpendInputSize(5, 16), 8435U);
    BOOST_CHECK_EQUAL(PQMultisigSpendInputSize(6, 16), 9967U + 43U);
    for (const auto& kn : std::vector<std::pair<size_t, size_t>>{{0, 1}, {0, 0}, {2, 1}, {1, 17}, {17, 17}})
        BOOST_CHECK_EQUAL(PQMultisigSpendInputSize(kn.first, kn.second), 0U);
    for (const UniValue& row : Static()["policies"].getValues())
        BOOST_CHECK_EQUAL(PQMultisigSpendInputSize(row["k"].get_int(), row["n"].get_int()), (size_t)row["scriptsig_size"].get_int() + 43);
    BOOST_CHECK_EQUAL(Static()["constants"]["maxstandardk"].get_int(), (int)MAX_STANDARD_PQ_MULTISIG_K);
    BOOST_CHECK_EQUAL(Static()["constants"]["maxstandardscriptsig"].get_int(), (int)MAX_STANDARD_PQ_SCRIPTSIG);
}

// Specification 3.6, input: exactly 4k + 1 pushes, the last a well-formed policy.
BOOST_AUTO_TEST_CASE(standard_input_shape)
{
    Forms on;
    for (size_t n = 1; n <= MAX_PQ_MULTISIG_KEYS; n++) {
        for (size_t k = 1; k <= n; k++) {
            const valtype policy = Policy(k, n);
            BOOST_CHECK(IsStandardPQMultisigInput(Pushes(k, policy)));
            BOOST_CHECK(!IsStandardPQMultisigInput(Pushes(k - 1, policy)));   // a signer missing
            BOOST_CHECK(!IsStandardPQMultisigInput(Pushes(k + 1, policy)));   // a signer too many
            for (size_t at = 0; at <= 4 * k; at++) {
                // one push more or one less, at every place before the policy
                std::vector<valtype> more = Pushes(k, policy), less = more;
                more.insert(more.begin() + at, valtype());
                BOOST_CHECK(!IsStandardPQMultisigInput(more));
                if (at < 4 * k) {
                    less.erase(less.begin() + at);
                    BOOST_CHECK(!IsStandardPQMultisigInput(less));
                }
            }
            // the policy is the last push, not the first or any other
            std::vector<valtype> after = Pushes(k, policy);
            after.push_back(valtype());
            BOOST_CHECK(!IsStandardPQMultisigInput(after));
            std::vector<valtype> front = Pushes(k, policy);
            std::swap(front.front(), front.back());
            BOOST_CHECK(!IsStandardPQMultisigInput(front));
        }
    }
    BOOST_CHECK(!IsStandardPQMultisigInput({}));
    BOOST_CHECK(IsStandardPQMultisigInput(std::vector<valtype>{valtype(), valtype(), valtype(), valtype(), Policy(1, 2)}));   // the count, not the sizes

    // A policy that is not well formed, with the pushes its first byte asks for.
    valtype k0 = Policy(1, 3), kAbove = Policy(3, 3), n17 = Policy(1, 16), unsorted = Policy(2, 3), twice = Policy(2, 3), shorter = Policy(2, 3), longer = Policy(2, 3);
    k0[0] = 0;
    kAbove[0] = 4;
    n17[1] = 17;
    std::swap(unsorted[2], unsorted[34]);
    twice[34] = twice[2];
    shorter.pop_back();
    longer.push_back(0);
    for (const valtype& bad : {k0, kAbove, n17, unsorted, twice, shorter, longer, valtype(), valtype{1}, valtype{1, 1}})
        BOOST_CHECK(!IsStandardPQMultisigInput(Pushes(bad.empty() ? 0 : bad[0], bad)));
    for (const UniValue& row : Static()["invalid_policies"].getValues()) {
        const valtype bad = ParseHex(row["policy"].get_str());
        BOOST_CHECK_MESSAGE(!IsStandardPQMultisigInput(Pushes(bad.empty() ? 0 : bad[0], bad)), row["reason"].get_str());
    }
}

// The same through AreInputsStandard, with the size rule of policy/policy.cpp: the `standard` column of the model.
BOOST_AUTO_TEST_CASE(standard_inputs)
{
    Forms on;
    for (const UniValue& row : Static()["policies"].getValues()) {
        const valtype policy = ParseHex(row["policy"].get_str());
        const CScript coin = Script(row["script"].get_str());
        BOOST_CHECK(coin == Output(policy));
        const size_t k = row["k"].get_int();
        const CScript sig = ScriptSig(Pushes(k, policy));
        BOOST_CHECK_EQUAL(sig.size(), (size_t)row["scriptsig_size"].get_int());
        const Spend spend({coin}, {sig});
        BOOST_CHECK_MESSAGE(spend.Standard() == row["standard"].get_bool(), row["name"].get_str());
        BOOST_CHECK_EQUAL(spend.SigOps(), (unsigned int)row["sigops"].get_int());
        if (k > MAX_STANDARD_PQ_MULTISIG_K) continue;
        // one extra push, before the signers or after the policy; a signer missing
        std::vector<valtype> front = Pushes(k, policy);
        front.insert(front.begin(), valtype());
        BOOST_CHECK(!Spend({coin}, {ScriptSig(front)}).Standard());
        BOOST_CHECK(!Spend({coin}, {ScriptSig(Pushes(k, policy)) << OP_1}).Standard());
        BOOST_CHECK(!Spend({coin}, {ScriptSig(Pushes(k - 1, policy))}).Standard());
    }
    const valtype policy = Policy(2, 3);
    BOOST_CHECK(Spend({Output(policy)}, {ScriptSig(Pushes(2, policy))}).Standard());
    BOOST_CHECK(!Spend({Output(policy)}, {CScript()}).Standard());
    // The policy need not be the coin's here: that is the interpreter's test.
    BOOST_CHECK(Spend({Output(Policy(1, 2))}, {ScriptSig(Pushes(2, policy))}).Standard());
    // A scriptSig the interpreter cannot run is not standard.
    BOOST_CHECK(!Spend({Output(policy)}, {ScriptSig(Pushes(2, policy)) << OP_VERIFY << OP_VERIFY}).Standard());

    // A P2SH wrapper of the script is not standard: with no signer, and with the pushes of a spend.
    const CScript inner = Output(policy), wrapper = GetScriptForDestination(CScriptID(inner));
    const valtype redeem(inner.begin(), inner.end());
    BOOST_CHECK(!Spend({wrapper}, {CScript() << redeem}).Standard());
    BOOST_CHECK(!Spend({wrapper}, {ScriptSig(Pushes(2, policy)) << redeem}).Standard());
}

// AreInputsStandard stops at a P2SH input whose redeem script Solver does not know, so the input after it has not
// been tested for its form: its sigops are counted all the same, from whatever its scriptSig holds.
BOOST_AUTO_TEST_CASE(sigops_after_p2sh_input)
{
    Forms on;
    const valtype policy = Policy(2, 3);
    const CScript redeem = CScript() << OP_NOP << OP_TRUE;
    const CScript p2sh = GetScriptForDestination(CScriptID(redeem));
    const CScript p2shSig = CScript() << valtype(redeem.begin(), redeem.end());
    CScript cutAfter = CScript() << policy;
    cutAfter.push_back(OP_PUSHDATA2);
    const std::vector<std::pair<CScript, unsigned int>> cases = {
        {CScript() << OP_7, 320},                                     // no policy
        {CScript(), 320},
        {CScript() << policy << OP_1, 320},                           // an extra push after the policy
        {CScript() << policy, 40},                                    // the policy alone
        {CScript() << OP_0 << policy, 40},                            // any pushes before it
        {CScript() << OP_1 << policy, 40},                            // OP_1 to OP_16 are pushes
        {CScript() << OP_16 << policy, 40},
        {cutAfter, 320},                                              // cut short in a push after the policy
        {ScriptSig(Pushes(2, policy)), 40},
        {CScript() << OP_NOP << policy, 320},                         // not only pushes
        {CScript() << policy << OP_CHECKPQMULTISIG, 640},             // and its own opcode counted
        {CScript() << Policy(5, 16), 100},
        {CScript() << Policy(16, 16), 320},                           // k of the policy, whatever its size
    };
    for (const auto& c : cases) {
        const Spend after({p2sh, Output(policy)}, {p2shSig, c.first});
        BOOST_CHECK(after.Standard());   // the form of the second input was not asked
        BOOST_CHECK_EQUAL(after.SigOps(), c.second);
        const Spend alone({Output(policy)}, {c.first});
        BOOST_CHECK_EQUAL(alone.SigOps(), c.second);
        BOOST_CHECK_EQUAL(PQMultisigInputSigOps(c.first) + GetPQSigOpCount(c.first), c.second);
    }
    // A scriptSig cut short inside a push.
    CScript cut = CScript() << policy;
    cut.pop_back();
    BOOST_CHECK_EQUAL(PQMultisigInputSigOps(cut), 320U);
}

// Specification 3.6, sigops: the `sigops` rows of the model, one input each.
BOOST_AUTO_TEST_CASE(sigops)
{
    Forms on;
    BOOST_CHECK_EQUAL(PQMultisigOpcodeSigOps(), 320U);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(Output(Policy(1, 1))), 320U);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CScript() << OP_CHECKPQMULTISIG << OP_CHECKPQSIG << OP_CHECKPQMULTISIG), 660U);
    BOOST_CHECK_EQUAL(GetPQSigOpCount(CScript() << valtype(8, OP_CHECKPQMULTISIG)), 0U);
    const std::vector<UniValue>& rows = Static()["sigops"].getValues();
    BOOST_CHECK_EQUAL(rows.size(), 14U);
    for (const UniValue& row : rows) {
        const Spend spend({Script(row["scriptPubKey"].get_str())}, {Script(row["scriptSig"].get_str())});
        BOOST_CHECK_MESSAGE(spend.SigOps() == (unsigned int)row["sigops"].get_int(), row["name"].get_str() << ": " << spend.SigOps());
    }
    for (size_t n = 1; n <= MAX_PQ_MULTISIG_KEYS; n++)
        for (size_t k = 1; k <= n; k++)
            BOOST_CHECK_EQUAL(PQMultisigInputSigOps(ScriptSig(Pushes(k, Policy(k, n)))), 20 * k);

    // The limit of a transaction: 40 inputs of 5-of-16 are 4,000, the 41st is above it.
    const valtype policy = Policy(5, 16);
    const Spend forty(std::vector<CScript>(40, Output(policy)), std::vector<CScript>(40, ScriptSig(Pushes(5, policy))));
    const Spend more(std::vector<CScript>(41, Output(policy)), std::vector<CScript>(41, ScriptSig(Pushes(5, policy))));
    BOOST_CHECK_EQUAL(forty.SigOps(), MAX_STANDARD_TX_SIGOPS);
    BOOST_CHECK_EQUAL(more.SigOps(), MAX_STANDARD_TX_SIGOPS + 100);
    // Counted flat, a 2-of-3 input would be 360 and 12 of them too many: 100 of them are 4,000.
    const valtype small = Policy(2, 3);
    BOOST_CHECK_EQUAL(Spend(std::vector<CScript>(100, Output(small)), std::vector<CScript>(100, ScriptSig(Pushes(2, small)))).SigOps(), MAX_STANDARD_TX_SIGOPS);
}

// Specification 3.6, dust: every output is priced as the largest standard spend, 5-of-16.
BOOST_AUTO_TEST_CASE(dust)
{
    Forms on;
    BOOST_CHECK_EQUAL(PQMultisigDustInputSize(), 8435U);
    BOOST_CHECK_EQUAL(PQMultisigDustInputSize(), PQMultisigSpendInputSize(MAX_STANDARD_PQ_MULTISIG_K, MAX_PQ_MULTISIG_KEYS));
    for (const valtype& policy : {Policy(1, 1), Policy(2, 3), Policy(5, 16)}) {
        const CTxOut out(0, Output(policy));
        BOOST_CHECK_EQUAL(GetSerializeSize(out, SER_DISK, 0), 44U);
        for (const UniValue& row : Static()["dust"].getValues())
            BOOST_CHECK_EQUAL(GetPQDustThreshold(out, CFeeRate(row["rate"].get_int64())), row["zatoshi"].get_int64());
        BOOST_CHECK_EQUAL(GetPQDustThreshold(out, CFeeRate(ONE_THIRD_DUST_THRESHOLD_RATE)), 2541);
        // Relay: 2,540 zatoshi is dust, 2,541 is not.
        BOOST_CHECK_EQUAL(OutputReason(CTxOut(2540, out.scriptPubKey), FALCON_HEIGHT), "dust");
        BOOST_CHECK_EQUAL(OutputReason(CTxOut(2541, out.scriptPubKey), FALCON_HEIGHT), "");
    }
    BOOST_CHECK_EQUAL(Static()["dust"].size(), 3U);
}

// Specification 3.6, output: standard only where multisig is usable at the next block.
BOOST_AUTO_TEST_CASE(standard_output_heights)
{
    Forms on;
    const CTxOut out(100000, Output(Policy(2, 3)));
    // Falcon is active from FALCON_HEIGHT, PQREADY from 1.
    for (int next = 1; next <= FALCON_HEIGHT + 1; next++)
        BOOST_CHECK_EQUAL(OutputReason(out, next), next < FALCON_HEIGHT ? "scriptpubkey" : "");
    // A first-use height above it.
    UpdateRegtestPQFeatures(NEVER, FALCON_HEIGHT + 3, 0);
    for (int next = FALCON_HEIGHT; next <= FALCON_HEIGHT + 4; next++)
        BOOST_CHECK_EQUAL(OutputReason(out, next), next < FALCON_HEIGHT + 3 ? "scriptpubkey" : "");
    UpdateRegtestPQFeatures(NEVER, 0, 0);
    // Other shapes with the opcode are no multisig output.
    const uint256 h = PQMultisigPolicyHash(Policy(2, 3));
    for (const CScript& other : {CScript() << valtype(h.begin(), h.end()) << OP_1 << OP_CHECKPQMULTISIG,
                                 CScript() << valtype(h.begin(), h.end()) << OP_2 << OP_CHECKPQMULTISIG << OP_NOP,
                                 CScript() << OP_CHECKPQMULTISIG})
        BOOST_CHECK_EQUAL(OutputReason(CTxOut(100000, other), FALCON_HEIGHT), "scriptpubkey");
}

// The places that read a post-quantum key from a destination without a test of their own: a multisig script or address
// reaches each and is not taken for a key.
BOOST_AUTO_TEST_CASE(not_a_key_destination)
{
    Forms on;
    const CScript script = Output(Policy(2, 3));
    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(script, dest));
    BOOST_CHECK(std::holds_alternative<CPQMultisigID>(dest));
    BOOST_CHECK(!IsPQKeyDestination(dest));
    BOOST_CHECK(std::get_if<CPQKeyID>(&dest) == nullptr);
    // policy/policy.cpp: GetPQDustThreshold and PQScriptScheme
    BOOST_CHECK_NO_THROW(GetPQDustThreshold(CTxOut(1, script), CFeeRate(100)));
    for (const txnouttype type : {TX_PQPKH, TX_PQCHANNEL, TX_VAULT, TX_VAULT_INTENT, TX_PUBKEYHASH}) {
        std::optional<uint8_t> scheme = 9;
        BOOST_CHECK_NO_THROW(scheme = PQScriptScheme(script, type));
        BOOST_CHECK(!scheme);
    }
    BOOST_CHECK(PQScriptScheme(script, TX_PQMULTISIG) == std::optional<uint8_t>(pq::SCHEME_FN_DSA_512));
    // The address, as -mineraddress and the wallet's calls decode it.
    KeyIO keyIO(Params());
    const std::string address = keyIO.EncodeDestination(dest);
    BOOST_CHECK_EQUAL(address.substr(0, 3), "rqk");
    BOOST_CHECK(!IsPQKeyDestination(keyIO.DecodeDestination(address)));
    BOOST_CHECK(!keyIO.DecodePaymentAddress(address).has_value());
}

// What consensus refuses for the script, with no rule of its own (specification 5).
BOOST_AUTO_TEST_CASE(consensus_refusals)
{
    Forms on;
    const CScript script = Output(Policy(2, 3));
    // No coinbase output where the coinbase rule asks for a post-quantum script.
    for (int h = 0; h <= FALCON_HEIGHT + 1; h++) BOOST_CHECK(!IsPQCoinbaseScript(Params().GetConsensus(), h, script));
    // No YED holder from the Falcon height (bad-yed-holder); below it the rule asks no shape.
    yellowback::Params p = yellowback::RegtestParams(1, 0, 0, uint256S("5e75"));
    p.pqFalconHeight = 100;
    BOOST_CHECK(!yellowback::HolderKey(script).has_value());
    BOOST_CHECK(yellowback::HolderAllowed(p, 99, script));
    BOOST_CHECK(!yellowback::HolderAllowed(p, 100, script));
    const uint256 kh = uint256S("11");
    BOOST_CHECK(yellowback::HolderAllowed(p, 100, GetScriptForDestination(CPQKeyID(pq::SCHEME_FN_DSA_512, kh))));
    // No coin of a Yugen bundle deposit (bad-yugen-bundle-deposit-coin).
    BOOST_CHECK(!yugen::DepositScriptOk(valtype(script.begin(), script.end())));
    const CScript falcon = GetScriptForDestination(CPQKeyID(pq::SCHEME_FN_DSA_512, kh));
    BOOST_CHECK(yugen::DepositScriptOk(valtype(falcon.begin(), falcon.end())));
}

BOOST_AUTO_TEST_CASE(help_names_the_fields)
{
    for (const bool on : {true, false}) {
        Forms forms(on);
        for (const char* call : {"validateaddress", "z_validateaddress"}) {
            const std::string help = tableRPC.help(call);
            BOOST_CHECK(help.find("pqkeyhash") != std::string::npos);
            for (const char* field : {"\"pqmultisig\" : {", "\"policyhash\" : \"hex\"", "\"k\" : n", "\"n\" : n"})
                BOOST_CHECK_MESSAGE((help.find(field) != std::string::npos) == on, call << " " << field);
        }
        BOOST_CHECK_EQUAL(tableRPC.help("z_validateaddress").find("\"isscript\" : false,") != std::string::npos, on);
    }
}

// Not switched on: the four calls answer as before they were filled, whatever they are handed.
BOOST_AUTO_TEST_CASE(off_the_four_calls)
{
    Forms off(false);
    BOOST_CHECK_EQUAL(PQMultisigOpcodeSigOps(), 0U);
    BOOST_CHECK_EQUAL(PQMultisigDustInputSize(), 0U);
    for (size_t n = 1; n <= MAX_PQ_MULTISIG_KEYS; n++) {
        for (size_t k = 1; k <= n; k++) {
            BOOST_CHECK(!IsStandardPQMultisigInput(Pushes(k, Policy(k, n))));
            BOOST_CHECK_EQUAL(PQMultisigInputSigOps(ScriptSig(Pushes(k, Policy(k, n)))), 0U);
        }
    }
    BOOST_CHECK(!IsStandardPQMultisigInput({}));
    for (const CScript& s : {CScript(), CScript() << OP_1, CScript() << OP_NOP, CScript() << Policy(2, 3) << OP_CHECKPQMULTISIG})
        BOOST_CHECK_EQUAL(PQMultisigInputSigOps(s), 0U);
}

// Not switched on: relay answers for the model's rows as a node without this file's rules.
BOOST_AUTO_TEST_CASE(off_relay_answers)
{
    Forms off(false);
    // Sigops: OP_CHECKPQSIG alone is counted. The rows in the file's order.
    const std::vector<UniValue>& rows = Static()["sigops"].getValues();
    const std::vector<unsigned int> before = {0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 20};
    BOOST_REQUIRE_EQUAL(rows.size(), before.size());
    for (size_t i = 0; i < rows.size(); i++) {
        const Spend spend({Script(rows[i]["scriptPubKey"].get_str())}, {Script(rows[i]["scriptSig"].get_str())});
        BOOST_CHECK_MESSAGE(spend.SigOps() == before[i], rows[i]["name"].get_str() << ": " << spend.SigOps());
    }
    for (const UniValue& row : Static()["policies"].getValues()) {
        const valtype policy = ParseHex(row["policy"].get_str());
        const CScript coin = Script(row["script"].get_str());
        // The script is unknown: no type, no destination, no address; its spend is not standard and counts nothing.
        txnouttype type;
        std::vector<valtype> solutions;
        BOOST_CHECK(!Solver(coin, type, solutions));
        BOOST_CHECK_EQUAL(type, TX_NONSTANDARD);
        CTxDestination dest;
        BOOST_CHECK(!ExtractDestination(coin, dest));
        const Spend spend({coin}, {ScriptSig(Pushes(row["k"].get_int(), policy))});
        BOOST_CHECK(!spend.Standard());
        BOOST_CHECK_EQUAL(spend.SigOps(), 0U);
        // An output of it is not standard at any height, and its dust limit is that of any unknown script.
        for (int next = 1; next <= FALCON_HEIGHT + 1; next++) BOOST_CHECK_EQUAL(OutputReason(CTxOut(100000, coin), next), "scriptpubkey");
        const CTxOut out(1, coin);
        BOOST_CHECK_EQUAL(GetPQDustThreshold(out, CFeeRate(ONE_THIRD_DUST_THRESHOLD_RATE)), out.GetDustThreshold());
        BOOST_CHECK_EQUAL(out.GetDustThreshold(), 3 * CFeeRate(ONE_THIRD_DUST_THRESHOLD_RATE).GetFee(44 + 148));
        // The address is refused.
        KeyIO keyIO(Params());
        BOOST_CHECK(!IsValidDestination(keyIO.DecodeDestination(row["addresses"]["regtest"].get_str())));
    }
    // A P2SH redeem script with the opcode: 0 policy sigops of it, so it is standard as any unknown script of few sigops.
    const CScript redeem = CScript() << OP_TRUE << OP_CHECKPQMULTISIG;
    const Spend wrapped({GetScriptForDestination(CScriptID(redeem))}, {CScript() << valtype(redeem.begin(), redeem.end())});
    BOOST_CHECK(wrapped.Standard());
    BOOST_CHECK_EQUAL(wrapped.SigOps(), 0U);
    {
        Forms on(true);   // the same input with the forms: 320 is above the 15 a redeem script may have
        BOOST_CHECK(!wrapped.Standard());
        BOOST_CHECK_EQUAL(wrapped.SigOps(), 320U);
    }
}

BOOST_AUTO_TEST_SUITE_END()
