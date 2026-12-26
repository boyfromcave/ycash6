// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Shared signatures, Falcon multisig and Bonsai together: the script verdicts of test/data/pq_combined_vectors.json
// (docs/plans/beta7/sections/shared-signatures.md chapter 2), with PQ_BONSAI and, where a row has noBonsai, without it.

#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqshared.h"
#include "script/sigcache.h"
#include "streams.h"
#include "util/strencodings.h"
#include "version.h"

#include "test/data/pq_combined_vectors.json.h"
#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

#include <map>
#include <univalue.h>

namespace {

typedef std::vector<unsigned char> valtype;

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

const UniValue& Row(const std::string& name)
{
    for (const UniValue& v : Vectors()["cases"].getValues())
        if (v["name"].get_str() == name) return v;
    BOOST_FAIL("no row " + name);
    return Vectors();
}

CScript HexScript(const std::string& hex)
{
    const valtype b = ParseHex(hex);
    return CScript(b.begin(), b.end());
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

/** The verdict of every input of a row, each judged by itself, with the checker of blocks and the mempool. */
std::vector<std::string> Judge(const UniValue& v, bool bonsai)
{
    CDataStream ss(ParseHex(v["tx"].get_str()), SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    ss >> tx;
    BOOST_REQUIRE(ss.empty());
    std::vector<CTxOut> coins;
    for (const UniValue& s : v["spent"].getValues()) coins.push_back(CTxOut(s["value"].get_int64(), HexScript(s["script"].get_str())));
    BOOST_REQUIRE_EQUAL(coins.size(), tx.vin.size());
    const uint32_t branch = strtoul(v["branchId"].get_str().c_str(), nullptr, 16);
    const unsigned int flags = Flags(v, bonsai);
    PrecomputedTransactionData txdata(tx, coins);
    std::vector<std::string> out;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        const bool ok = VerifyScript(tx.vin[i].scriptSig, coins[i].scriptPubKey, flags,
                                     CachingTransactionSignatureChecker(&tx, txdata, i, coins[i].nValue, false), branch, &err);
        BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
        out.push_back(err == SCRIPT_ERR_OK ? "" : ScriptErrorString(err));
    }
    return out;
}

std::vector<std::string> Strings(const UniValue& a)
{
    std::vector<std::string> s;
    for (const UniValue& x : a.getValues()) s.push_back(x.get_str());
    return s;
}

std::vector<std::string> Roles(const UniValue& v)
{
    CDataStream ss(ParseHex(v["tx"].get_str()), SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    ss >> tx;
    std::vector<CTxOut> coins;
    for (const UniValue& s : v["spent"].getValues()) coins.push_back(CTxOut(s["value"].get_int64(), HexScript(s["script"].get_str())));
    const std::optional<PQSharedData> d = ComputePQShared(tx, coins);
    std::vector<std::string> out;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        const PQShareRole r = d ? d->roles[i] : PQShareRole::NONE;
        out.push_back(r == PQShareRole::LEADER ? "LEADER" : r == PQShareRole::MEMBER ? "MEMBER" : "NONE");
    }
    return out;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_combined_tests, BasicTestingSetup)

// Every row whose verdict is the scripts': the inputs, the roles and, for a script refusal, valid. Rows with a
// set-signed vault need the chain's signer sets and are judged by pq_bonsai_rule.py and the vault tests.
BOOST_AUTO_TEST_CASE(script_verdicts)
{
    const UniValue& cases = Vectors()["cases"];
    BOOST_REQUIRE_EQUAL(cases.size(), 124U);
    int judged = 0, withoutBonsai = 0;
    for (const UniValue& v : cases.getValues()) {
        if (v.exists("sets")) continue;
        BOOST_TEST_CONTEXT(v["name"].get_str()) {
            const std::vector<std::string> got = Judge(v, true), want = Strings(v["inputs"]);
            BOOST_CHECK_EQUAL_COLLECTIONS(got.begin(), got.end(), want.begin(), want.end());
            const std::vector<std::string> roles = Roles(v), wantRoles = Strings(v["roles"]);
            BOOST_CHECK_EQUAL_COLLECTIONS(roles.begin(), roles.end(), wantRoles.begin(), wantRoles.end());
            if (v["reasonClass"].get_str() != "transaction") {
                bool allOk = true;
                for (const std::string& e : got) allOk &= e.empty();
                BOOST_CHECK_EQUAL(allOk, v["valid"].get_bool() || v["reasonClass"].get_str() == "policy");
            }
            judged++;
            if (v.exists("noBonsai")) {
                const std::vector<std::string> nb = Judge(v, false), wantNb = Strings(v["noBonsai"]["inputs"]);
                BOOST_CHECK_EQUAL_COLLECTIONS(nb.begin(), nb.end(), wantNb.begin(), wantNb.end());
                withoutBonsai++;
            }
        }
    }
    BOOST_CHECK_EQUAL(judged, 120);
    BOOST_CHECK_EQUAL(withoutBonsai, 56);
}

// The ruling in so many words: a scheme-3 group, leader plus member, verifies from the Bonsai height (PQ_BONSAI) and
// is refused without the flag.
BOOST_AUTO_TEST_CASE(bonsai_group)
{
    const UniValue& v = Row("a Bonsai group");
    const std::vector<std::string> roles = Roles(v);
    BOOST_CHECK(roles == std::vector<std::string>({"LEADER", "MEMBER"}));
    BOOST_CHECK(Judge(v, true) == std::vector<std::string>({"", ""}));
    BOOST_CHECK(Judge(v, false) == std::vector<std::string>({ScriptErrorString(SCRIPT_ERR_PQ_SCHEME), ""}));

    const UniValue& ten = Row("a group of ten Bonsai coins");
    BOOST_CHECK(Judge(ten, true) == std::vector<std::string>(10, ""));
    BOOST_CHECK_EQUAL(Judge(ten, false)[0], ScriptErrorString(SCRIPT_ERR_PQ_SCHEME));
}

// Mixed scheme-2 and scheme-3 (shared-signatures.md §2): a group is the coins of one script, so a Falcon group and a
// Bonsai group sit side by side, each with its own leader, and an empty coin of the other scheme joins neither.
BOOST_AUTO_TEST_CASE(mixed_falcon_and_bonsai)
{
    const UniValue& both = Row("a Falcon group and a Bonsai group");
    BOOST_CHECK(Judge(both, true) == std::vector<std::string>(4, ""));
    const std::vector<std::string> nb = Judge(both, false);
    BOOST_CHECK(std::count(nb.begin(), nb.end(), std::string(ScriptErrorString(SCRIPT_ERR_PQ_SCHEME))) == 1);

    const std::string shared = ScriptErrorString(SCRIPT_ERR_PQ_SHARED), evalFalse = ScriptErrorString(SCRIPT_ERR_EVAL_FALSE);
    BOOST_CHECK(Judge(Row("a Falcon leader and an empty Bonsai coin"), true) == std::vector<std::string>({evalFalse, shared}));
    BOOST_CHECK(Judge(Row("a Bonsai leader and an empty Falcon coin"), true) == std::vector<std::string>({evalFalse, shared}));
    BOOST_CHECK(Judge(Row("a Falcon group and an empty Bonsai coin"), true) == std::vector<std::string>({"", shared, ""}));
}

BOOST_AUTO_TEST_SUITE_END()
