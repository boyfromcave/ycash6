// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Shared signatures, Falcon multisig and Bonsai together: every case of test/data/pq_combined_vectors.json
// (gen_pq_combined_vectors.py), judged by this node. Per case: the roles, the error of every input, the
// verdict of the whole transaction, the refusal text of a transaction or policy row, the sigop counts, and
// the inputs again without PQ_BONSAI where the row has noBonsai. Then one changed byte in each valid case, and the
// fields isStandardTx and saplingNoDeposit on regtest with every part of the vectors usable.
// If this file and the vectors disagree, the node is wrong until the specification says otherwise.

#include "chainparams.h"
#include "coins.h"
#include "consensus/validation.h"
#include "crypto/pq/scheme.h"
#include "main.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqshared.h"
#include "script/sigcache.h"
#include "script/sign.h"
#include "streams.h"
#include "util/strencodings.h"
#include "util/system.h"
#include "vault/checker.h"
#include "vault/state.h"
#include "version.h"

#include "test/data/pq_combined_vectors.json.h"
#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <map>
#include <memory>
#include <set>
#include <univalue.h>

typedef std::vector<unsigned char> valtype;

namespace {

/** The spending height of the set checker: every member is current and live there. */
const int64_t HEIGHT = 100;

/** Rows whose extra loose pushes the models leave out of the flipped-byte check (test_pq_combined.py LOOSE). */
const std::set<std::string> LOOSE = {"0xc2 runs in the scriptSig and 0xc3 in the output",
                                     "a multisig input with an extra push below, beside a group",
                                     "4001 signature operations and a multisig input with an extra push"};

const UniValue& Vectors()
{
    static const UniValue doc = [] {
        UniValue d;
        BOOST_REQUIRE(d.read(std::string(json_tests::pq_combined_vectors, json_tests::pq_combined_vectors + sizeof(json_tests::pq_combined_vectors))));
        BOOST_REQUIRE_EQUAL(d["format"].get_str(), "ycash-pq-combined-vectors-1");
        return d;
    }();
    return doc;
}

CScript HexScript(const std::string& hex)
{
    const valtype b = ParseHex(hex);
    return CScript(b.begin(), b.end());
}

std::optional<CTransaction> ParseTx(const valtype& raw)
{
    try {
        CDataStream ss(raw, SER_NETWORK, PROTOCOL_VERSION);
        CTransaction tx;
        ss >> tx;
        if (!ss.empty()) return std::nullopt;
        return tx;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

valtype Raw(const CTransaction& tx)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << tx;
    return valtype(ss.begin(), ss.end());
}

std::vector<CTxOut> Coins(const UniValue& v)
{
    std::vector<CTxOut> spent;
    for (const UniValue& s : v["spent"].getValues()) spent.push_back(CTxOut(s["value"].get_int64(), HexScript(s["script"].get_str())));
    return spent;
}

unsigned int Flags(const UniValue& v, bool bonsai)
{
    static const std::map<std::string, unsigned int> names = {
        {"P2SH", SCRIPT_VERIFY_P2SH}, {"CHECKLOCKTIMEVERIFY", SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY},
        {"CHECKSEQUENCEVERIFY", SCRIPT_VERIFY_CHECKSEQUENCEVERIFY}, {"VAULT", SCRIPT_VERIFY_VAULT}, {"PQ", SCRIPT_VERIFY_PQ},
        {"PQ_FALCON", SCRIPT_VERIFY_PQ_FALCON}, {"PQ_BONSAI", SCRIPT_VERIFY_PQ_BONSAI}, {"STRICTENC", SCRIPT_VERIFY_STRICTENC}};
    unsigned int flags = 0;
    for (const UniValue& f : v["flags"].getValues()) {
        BOOST_REQUIRE_MESSAGE(names.count(f.get_str()), f.get_str());
        flags |= names.at(f.get_str());
    }
    return bonsai ? flags : flags & ~SCRIPT_VERIFY_PQ_BONSAI;
}

/** The signer sets of the row, current at HEIGHT and not released; null for a row without them, so every set
 *  opcode fails closed (an empty state would hold every set as unknown, so released). */
std::shared_ptr<vault::MemoryKV> Sets(const UniValue& v)
{
    if (!v.exists("sets")) return nullptr;
    auto kv = std::make_shared<vault::MemoryKV>();
    for (const UniValue& s : v["sets"].getValues()) {
        const valtype id = ParseHex(s["setId"].get_str());
        BOOST_REQUIRE_EQUAL(id.size(), 32U);
        vault::SetId setId;
        memcpy(setId.begin(), id.data(), 32);
        vault::SetRecord rec;
        rec.params.seats = s["members"].size();
        rec.params.unlockThreshold = s["unlockThreshold"].get_int();
        rec.params.cancelThreshold = s["cancelThreshold"].get_int();
        rec.params.livenessWindow = 1000;
        CDataStream sr(SER_DISK, PROTOCOL_VERSION);
        sr << rec;
        kv->data[vault::KeySet(setId)] = std::string(sr.begin(), sr.end());
        for (const UniValue& m : s["members"].getValues()) {
            const valtype key = ParseHex(m.get_str());
            vault::MemberRecord member;
            member.lastAct = HEIGHT;
            CDataStream sm(SER_DISK, PROTOCOL_VERSION);
            sm << member;
            kv->data[vault::KeyMember(setId, CPubKey(key.begin(), key.end()))] = std::string(sm.begin(), sm.end());
        }
    }
    return kv;
}

struct Verdict {
    std::vector<std::string> inputs;
    std::vector<std::string> roles;
    std::string refusal; // CheckTransaction, then CheckTxInputs: empty if both pass
    bool Valid() const
    {
        for (const std::string& e : inputs)
            if (!e.empty()) return false;
        return refusal.empty();
    }
};

void SetCoins(CCoinsViewCache& view, const CTransaction& tx, const std::vector<CTxOut>& spent)
{
    for (size_t i = 0; i < spent.size() && i < tx.vin.size(); i++) {
        CCoinsModifier coins = view.ModifyCoins(tx.vin[i].prevout.hash);
        if (coins->vout.size() <= tx.vin[i].prevout.n) coins->vout.resize(tx.vin[i].prevout.n + 1);
        coins->vout[tx.vin[i].prevout.n] = spent[i];
        coins->nHeight = 1;
    }
}

/** What this node says about the row's transaction and coins: the scripts with the chain's checker, the
 *  transaction rules that the vectors name (bad-txns-inputs-duplicate, bad-txns-in-belowout). */
Verdict Judge(const CTransaction& tx, const std::vector<CTxOut>& spent, unsigned int flags, uint32_t branch, const vault::MemoryKV* sets)
{
    Verdict out;
    if (spent.size() != tx.vin.size()) {
        out.refusal = "coins";
        return out;
    }
    PrecomputedTransactionData txdata(tx, spent);
    const auto roles = txdata.pqShared ? txdata.pqShared->roles : std::vector<PQShareRole>(tx.vin.size(), PQShareRole::NONE);
    for (const PQShareRole r : roles) out.roles.push_back(r == PQShareRole::LEADER ? "LEADER" : r == PQShareRole::MEMBER ? "MEMBER" : "NONE");
    const auto snapshot = sets ? std::make_shared<const vault::SetSnapshot>(*sets) : nullptr;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        const vault::SetSigChecker checker(&tx, i, spent[i].nValue, false, txdata, snapshot, HEIGHT);
        const bool ok = VerifyScript(tx.vin[i].scriptSig, spent[i].scriptPubKey, flags, checker, branch, &err);
        BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
        out.inputs.push_back(err == SCRIPT_ERR_OK ? "" : ScriptErrorString(err));
    }
    CValidationState state;
    if (!CheckTransactionWithoutProofVerification(tx, state)) {
        out.refusal = state.GetRejectReason();
    } else if (!tx.IsCoinBase()) {
        CCoinsViewDummy base;
        CCoinsViewCache view(&base);
        SetCoins(view, tx, spent);
        CValidationState inputs;
        if (!Consensus::CheckTxInputs(tx, inputs, view, HEIGHT, Params().GetConsensus()) && inputs.GetRejectReason() == "bad-txns-in-belowout")
            out.refusal = inputs.GetRejectReason();
    }
    return out;
}

/** AreInputsStandard, then the sigop limit, as AcceptToMemoryPool asks them. */
std::string PolicyRefusal(const CTransaction& tx, const std::vector<CTxOut>& spent, uint32_t branch, const vault::MemoryKV* sets,
                          unsigned int& pqSigOps, unsigned int& sigOps)
{
    CCoinsViewDummy base;
    CCoinsViewCache view(&base);
    SetCoins(view, tx, spent);
    const auto snapshot = sets ? std::make_unique<const vault::SetSnapshot>(*sets) : nullptr;
    pqSigOps = GetPQSigOpCount(tx, view);
    sigOps = GetLegacySigOpCount(tx) + GetP2SHSigOpCount(tx, view) + pqSigOps;
    if (!AreInputsStandard(tx, view, branch, snapshot.get())) return "bad-txns-nonstandard-inputs";
    if (sigOps > MAX_STANDARD_TX_SIGOPS) return "bad-txns-too-many-sigops";
    return "";
}

std::vector<std::string> Strings(const UniValue& a)
{
    std::vector<std::string> out;
    for (const UniValue& s : a.getValues()) out.push_back(s.get_str());
    return out;
}

std::string Join(const std::vector<std::string>& v)
{
    std::string s;
    for (const std::string& e : v) s += "[" + e + "]";
    return s;
}

/** The same transaction with one bit of byte `at` of input i's scriptSig changed. */
CTransaction FlipScriptSig(const CTransaction& tx, size_t i, size_t at)
{
    CMutableTransaction m(tx);
    m.vin[i].scriptSig[at] ^= 1;
    return CTransaction(m);
}

const int NEVER = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;

/** Regtest with every part of the vectors usable at HEIGHT: Overwinter, Sapling, PQREADY and the vault upgrade from 1,
 *  Falcon from 0, Bonsai from 1 with no first-use height, and the Sapling no-deposit rule from HEIGHT. */
struct RegtestFields : public BasicTestingSetup {
    RegtestFields() : BasicTestingSetup(CBaseChainParams::REGTEST)
    {
        mapArgs["-pqfalcon"] = "1";
        SelectParams(CBaseChainParams::REGTEST);
        for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_PQREADY, Consensus::UPGRADE_VAULT})
            UpdateNetworkUpgradeParameters(idx, 1);
        UpdateRegtestPQFeatures(1, 0, 0);
        UpdateRegtestSaplingNoDepositHeight(HEIGHT);
    }
    ~RegtestFields()
    {
        for (auto idx : {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_PQREADY, Consensus::UPGRADE_VAULT})
            UpdateNetworkUpgradeParameters(idx, NEVER);
        UpdateRegtestPQFeatures(NEVER, 0, 0);
        UpdateRegtestSaplingNoDepositHeight(NEVER);
        mapArgs.erase("-pqfalcon");
        SelectParams(CBaseChainParams::REGTEST);
    }
};

bool NotInitialBlockDownload(const Consensus::Params&) { return false; }

/** ContextualCheckTransaction at height h, for the mempool: its reject text, empty if it passes. */
std::string Contextual(const CTransaction& tx, int h)
{
    CValidationState state;
    if (ContextualCheckTransaction(tx, state, Params(), h, false, NotInitialBlockDownload)) return "";
    return state.GetRejectReason().empty() ? "refused" : state.GetRejectReason();
}

const UniValue& Row(const std::string& name)
{
    for (const UniValue& v : Vectors()["cases"].getValues())
        if (v["name"].get_str() == name) return v;
    BOOST_FAIL("no row " + name);
    return Vectors();
}

/** Judge of the row, with PQ_BONSAI or without it. */
Verdict JudgeRow(const UniValue& v, bool bonsai)
{
    const auto tx = ParseTx(ParseHex(v["tx"].get_str()));
    BOOST_REQUIRE(tx);
    const auto sets = Sets(v);
    return Judge(*tx, Coins(v), Flags(v, bonsai), strtoul(v["branchId"].get_str().c_str(), nullptr, 16), sets.get());
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_combined_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(case_vectors)
{
    const UniValue& cases = Vectors()["cases"];
    BOOST_REQUIRE_EQUAL(cases.size(), 124U);
    size_t judged = 0, valid = 0, inputs = 0, noBonsai = 0, transaction = 0, policy = 0, withSets = 0;
    for (const UniValue& v : cases.getValues()) {
        BOOST_TEST_CONTEXT(v["name"].get_str()) {
            const auto tx = ParseTx(ParseHex(v["tx"].get_str()));
            BOOST_REQUIRE(tx);
            const std::vector<CTxOut> spent = Coins(v);
            const uint32_t branch = strtoul(v["branchId"].get_str().c_str(), nullptr, 16);
            const auto sets = Sets(v);
            withSets += sets != nullptr;

            const Verdict got = Judge(*tx, spent, Flags(v, true), branch, sets.get());
            BOOST_CHECK_EQUAL(Join(got.roles), Join(Strings(v["roles"])));
            BOOST_CHECK_EQUAL(Join(got.inputs), Join(Strings(v["inputs"])));
            BOOST_CHECK_EQUAL(got.Valid(), v["valid"].get_bool());
            inputs += got.inputs.size();

            const std::string reasonClass = v["reasonClass"].get_str(), reason = v["reason"].get_str();
            BOOST_CHECK_EQUAL(got.refusal, reasonClass == "transaction" ? reason : "");
            transaction += reasonClass == "transaction";

            // Policy: a row that is valid in a block (reasonClass empty or policy).
            unsigned int pqSigOps = 0, sigOps = 0;
            const std::string refusal = PolicyRefusal(*tx, spent, branch, sets.get(), pqSigOps, sigOps);
            BOOST_CHECK_EQUAL(pqSigOps, (unsigned int)v["pqSigOps"].get_int());
            BOOST_CHECK_EQUAL(sigOps, (unsigned int)v["sigOps"].get_int());
            if (reasonClass.empty() || reasonClass == "policy") {
                BOOST_CHECK_EQUAL(refusal, reason);
                BOOST_CHECK_EQUAL(refusal != "bad-txns-nonstandard-inputs", v["standardInputs"].get_bool());
                policy += reasonClass == "policy";
            }

            if (v.exists("noBonsai")) {
                const Verdict without = Judge(*tx, spent, Flags(v, false), branch, sets.get());
                BOOST_CHECK_EQUAL(Join(without.inputs), Join(Strings(v["noBonsai"]["inputs"])));
                BOOST_CHECK(!without.Valid());
                noBonsai++;
            }
            valid += v["valid"].get_bool();
            judged++;
        }
    }
    BOOST_CHECK_EQUAL(judged, 124U);
    BOOST_CHECK_EQUAL(valid, 37U);
    BOOST_CHECK_EQUAL(inputs, 532U);
    BOOST_CHECK_EQUAL(noBonsai, 56U);
    BOOST_CHECK_EQUAL(transaction, 2U);
    BOOST_CHECK_EQUAL(policy, 6U);
    BOOST_CHECK_EQUAL(withSets, 4U);
}

/** One changed bit in a valid case: in a scriptSig (its first, middle and last byte), in an output value, in a spent
 *  coin's value or script. None is accepted (a byte that leaves no transaction counts as refused). */
BOOST_AUTO_TEST_CASE(flipped_byte)
{
    size_t tried = 0, cases = 0;
    for (const UniValue& v : Vectors()["cases"].getValues()) {
        if (!v["valid"].get_bool() || LOOSE.count(v["name"].get_str())) continue;
        BOOST_TEST_CONTEXT(v["name"].get_str()) {
            const auto tx = ParseTx(ParseHex(v["tx"].get_str()));
            BOOST_REQUIRE(tx);
            const std::vector<CTxOut> spent = Coins(v);
            const uint32_t branch = strtoul(v["branchId"].get_str().c_str(), nullptr, 16);
            const unsigned int flags = Flags(v, true);
            const auto sets = Sets(v);
            BOOST_REQUIRE(Judge(*tx, spent, flags, branch, sets.get()).Valid());

            auto refused = [&](const valtype& raw, const std::vector<CTxOut>& coins, const std::string& what) {
                const auto bent = ParseTx(raw);
                BOOST_CHECK_MESSAGE(!bent || !Judge(*bent, coins, flags, branch, sets.get()).Valid(), what);
                tried++;
            };
            for (size_t i = 0; i < tx->vin.size(); i++) {
                const size_t n = tx->vin[i].scriptSig.size();
                for (const size_t at : {(size_t)0, n / 2, n - 1})
                    if (n) refused(Raw(FlipScriptSig(*tx, i, at)), spent, strprintf("scriptSig %u byte %u", i, at));
            }
            if (!tx->vout.empty()) {
                CMutableTransaction m(*tx);
                m.vout[0].nValue ^= 1;
                refused(Raw(CTransaction(m)), spent, "output 0 value");
            }
            for (size_t i = 0; i < spent.size(); i++) {
                std::vector<CTxOut> coins = spent;
                coins[i].nValue ^= 1;
                refused(Raw(*tx), coins, strprintf("coin %u value", i));
                coins = spent;
                coins[i].scriptPubKey[coins[i].scriptPubKey.size() / 2] ^= 1;
                refused(Raw(*tx), coins, strprintf("coin %u script", i));
            }
            cases++;
        }
    }
    BOOST_CHECK_EQUAL(cases, 34U);
    BOOST_CHECK_GT(tried, 500U);
}

/** The input sizes of every shared group in a valid row: a leader is a full post-quantum input of its scheme
 *  (SLH-DSA 7981, Falcon 1620, Bonsai 7945 bytes: outpoint 36, sequence 4, the scriptSig of the scheme's signature with
 *  its hashtype byte and public key, and its length), a member an input with an empty scriptSig (41 bytes). */
BOOST_AUTO_TEST_CASE(group_input_sizes)
{
    const std::map<uint8_t, size_t> leaderBytes = {{pq::SCHEME_SLH_DSA_SHA2_128S, 7981}, {pq::SCHEME_FN_DSA_512, 1620}, {pq::SCHEME_BONSAI, 7945}};
    const size_t memberBytes = 41;
    BOOST_CHECK_EQUAL(::GetSerializeSize(CTxIn(), SER_NETWORK, PROTOCOL_VERSION), memberBytes);
    for (const auto& [scheme, bytes] : leaderBytes) {
        const CScript full = PQScriptSig(valtype(pq::SigSize(scheme) + 1), valtype(pq::PubKeySize(scheme)));
        BOOST_CHECK_EQUAL(::GetSerializeSize(CTxIn(COutPoint(), full), SER_NETWORK, PROTOCOL_VERSION), bytes);
        BOOST_CHECK_EQUAL(PQSpendInputSize(scheme), bytes);
    }
    std::map<std::pair<std::string, uint8_t>, size_t> seen;
    for (const UniValue& v : Vectors()["cases"].getValues()) {
        if (!v["valid"].get_bool() || LOOSE.count(v["name"].get_str())) continue;
        BOOST_TEST_CONTEXT(v["name"].get_str()) {
            const auto tx = ParseTx(ParseHex(v["tx"].get_str()));
            BOOST_REQUIRE(tx);
            const std::vector<CTxOut> spent = Coins(v);
            // The roles this node gives (the file's are checked by case_vectors).
            const PrecomputedTransactionData txdata(*tx, spent);
            std::vector<std::string> roles(tx->vin.size(), "NONE");
            if (txdata.pqShared)
                for (size_t i = 0; i < roles.size(); i++)
                    roles[i] = txdata.pqShared->roles[i] == PQShareRole::LEADER ? "LEADER" : txdata.pqShared->roles[i] == PQShareRole::MEMBER ? "MEMBER" : "NONE";
            for (size_t i = 0; i < roles.size(); i++) {
                if (roles[i] == "NONE") continue;
                const CScript& spk = spent[i].scriptPubKey;
                BOOST_REQUIRE_EQUAL(spk.size(), 35U);   // a group is of TX_PQPKH coins: 0x20 <hash> OP_n OP_CHECKPQSIG
                const uint8_t scheme = (uint8_t)CScript::DecodeOP_N((opcodetype)spk[33]);
                BOOST_REQUIRE(leaderBytes.count(scheme));
                const size_t got = ::GetSerializeSize(tx->vin[i], SER_NETWORK, PROTOCOL_VERSION);
                BOOST_CHECK_EQUAL(got, roles[i] == "LEADER" ? leaderBytes.at(scheme) : memberBytes);
                seen[{roles[i], scheme}]++;
            }
        }
    }
    for (const auto& [scheme, bytes] : leaderBytes)
        for (const std::string role : {"LEADER", "MEMBER"}) BOOST_CHECK_MESSAGE((seen[{role, scheme}] > 0), role + " of scheme " + std::to_string(scheme));
}

/** isStandardTx: a row with the field is refused by IsStandardTx with its text, a valid row without it is not refused.
 *  saplingNoDeposit: from the no-deposit height ContextualCheckTransaction gives the field's text (empty: it passes);
 *  below that height the row's verdict, valid, holds (every such row is valid). */
BOOST_FIXTURE_TEST_CASE(standard_and_no_deposit_fields, RegtestFields)
{
    size_t standardField = 0, standardValid = 0, noDeposit = 0, noDepositRefused = 0;
    for (const UniValue& v : Vectors()["cases"].getValues()) {
        BOOST_TEST_CONTEXT(v["name"].get_str()) {
            const auto tx = ParseTx(ParseHex(v["tx"].get_str()));
            BOOST_REQUIRE(tx);
            if (v.exists("isStandardTx") || v["valid"].get_bool()) {
                std::string reason;
                const bool standard = IsStandardTx(*tx, reason, Params(), HEIGHT);
                BOOST_CHECK_EQUAL(standard ? "" : reason, v.exists("isStandardTx") ? v["isStandardTx"].get_str() : "");
                if (v.exists("isStandardTx")) {
                    BOOST_CHECK(!v["isStandardTx"].get_str().empty());
                    standardField++;
                } else {
                    standardValid++;
                }
            }
            if (v.exists("saplingNoDeposit")) {
                const std::string want = v["saplingNoDeposit"].get_str();
                BOOST_CHECK_EQUAL(Contextual(*tx, HEIGHT), want);
                BOOST_CHECK(v["valid"].get_bool());
                BOOST_CHECK_EQUAL(Contextual(*tx, HEIGHT - 1), "");
                noDeposit++;
                noDepositRefused += !want.empty();
            }
        }
    }
    BOOST_CHECK_EQUAL(standardField, 1U);
    BOOST_CHECK_EQUAL(standardValid, 36U);
    BOOST_CHECK_EQUAL(noDeposit, 8U);
    BOOST_CHECK_EQUAL(noDepositRefused, 4U);
}

// The ruling in so many words: a scheme-3 group, leader plus member, verifies from the Bonsai height (PQ_BONSAI) and
// is refused without the flag.
BOOST_AUTO_TEST_CASE(bonsai_group)
{
    const UniValue& v = Row("a Bonsai group");
    BOOST_CHECK(JudgeRow(v, true).roles == std::vector<std::string>({"LEADER", "MEMBER"}));
    BOOST_CHECK(JudgeRow(v, true).inputs == std::vector<std::string>({"", ""}));
    BOOST_CHECK(JudgeRow(v, false).inputs == std::vector<std::string>({ScriptErrorString(SCRIPT_ERR_PQ_SCHEME), ""}));

    const UniValue& ten = Row("a group of ten Bonsai coins");
    BOOST_CHECK(JudgeRow(ten, true).inputs == std::vector<std::string>(10, ""));
    BOOST_CHECK_EQUAL(JudgeRow(ten, false).inputs[0], ScriptErrorString(SCRIPT_ERR_PQ_SCHEME));
}

// Mixed scheme-2 and scheme-3 (shared-signatures.md §2): a group is the coins of one script, so a Falcon group and a
// Bonsai group sit side by side, each with its own leader, and an empty coin of the other scheme joins neither.
BOOST_AUTO_TEST_CASE(mixed_falcon_and_bonsai)
{
    const UniValue& both = Row("a Falcon group and a Bonsai group");
    BOOST_CHECK(JudgeRow(both, true).inputs == std::vector<std::string>(4, ""));
    const std::vector<std::string> nb = JudgeRow(both, false).inputs;
    BOOST_CHECK(std::count(nb.begin(), nb.end(), std::string(ScriptErrorString(SCRIPT_ERR_PQ_SCHEME))) == 1);

    const std::string shared = ScriptErrorString(SCRIPT_ERR_PQ_SHARED), evalFalse = ScriptErrorString(SCRIPT_ERR_EVAL_FALSE);
    BOOST_CHECK(JudgeRow(Row("a Falcon leader and an empty Bonsai coin"), true).inputs == std::vector<std::string>({evalFalse, shared}));
    BOOST_CHECK(JudgeRow(Row("a Bonsai leader and an empty Falcon coin"), true).inputs == std::vector<std::string>({evalFalse, shared}));
    BOOST_CHECK(JudgeRow(Row("a Falcon group and an empty Bonsai coin"), true).inputs == std::vector<std::string>({"", shared, ""}));
}

BOOST_AUTO_TEST_SUITE_END()
