// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The PQTransaction fuzz target (src/test/pq_tx_fuzz_harness.h) over its seeds: every transaction of the four vector
// files, built as src/test/gen_pq_tx_corpus.py builds the corpus, under every byte 0. Also the verdict recorder for
// kogany's replay (qa/fuzz/vault/verdicts/PQTransaction.tsv and PQMultisig.tsv):
//   PQ_TX_VERDICTS_WRITE=<dir> src/test/test_bitcoin --run_test=pq_tx_fuzz_tests/seeds
// writes <dir>/PQTransaction.tsv (shared, combined and Bonsai seeds) and <dir>/PQMultisig.tsv (multisig seeds):
// `name <TAB> sha256(input) <TAB> hex(input) <TAB> verdict`, sorted by name.

#include "test/pq_tx_fuzz_harness.h"

#include "crypto/sha256.h"
#include "streams.h"
#include "util/strencodings.h"
#include "version.h"

#include "test/data/pq_bonsai_vectors.json.h"
#include "test/data/pq_combined_vectors.json.h"
#include "test/data/pq_multisig_spends.json.h"
#include "test/data/pq_shared_vectors.json.h"
#include "test/test_bitcoin.h"

#include <boost/test/unit_test.hpp>

#include <cstdlib>
#include <fstream>
#include <map>
#include <univalue.h>

namespace {

typedef std::vector<unsigned char> valtype;

UniValue Doc(const unsigned char* text, size_t size)
{
    UniValue doc;
    BOOST_REQUIRE(doc.read(std::string((const char*)text, (const char*)text + size)));
    return doc;
}

/** Byte 0 of gen_pq_tx_corpus.py's control(). */
int Control(const UniValue& flags, const std::string& branch)
{
    const std::map<std::string, int> branches = {{"50515231", 0}, {"6d5b7a31", 1}, {"59474e30", 2}};
    if (!branches.count(branch)) return -1;
    std::set<std::string> f;
    for (const UniValue& v : flags.getValues()) f.insert(v.get_str());
    int c = f.count("PQ") ? (f.count("PQ_FALCON") ? 2 : 1) : 0;
    if (f.count("STRICTENC")) c |= 4;
    if (f.count("PQ_BONSAI")) c |= 8;
    return c | branches.at(branch) << 4;
}

valtype Input(int control, const std::vector<CTxOut>& spent, const CTransaction& tx)
{
    CDataStream ds(SER_NETWORK, PROTOCOL_VERSION);
    WriteCompactSize(ds, spent.size());
    for (const CTxOut& o : spent) ds << o;
    ds << tx;
    valtype out{(unsigned char)control};
    out.insert(out.end(), ds.begin(), ds.end());
    return out;
}

CTransaction Tx(const std::string& hex)
{
    CDataStream ds(ParseHex(hex), SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    ds >> tx;
    return tx;
}

CScript Script(const std::string& hex)
{
    const valtype b = ParseHex(hex);
    return CScript(b.begin(), b.end());
}

/** A single-input spend of the multisig and Bonsai files: its scriptSig put in, OP_TRUE of 0 for the other inputs. */
valtype Single(const UniValue& v, CAmount amount, const CScript& script)
{
    CMutableTransaction m(Tx(v["tx"].get_str()));
    const size_t nIn = v["nIn"].get_int();
    m.vin.at(nIn).scriptSig = Script(v["scriptSig"].get_str());
    std::vector<CTxOut> spent(m.vin.size(), CTxOut(0, CScript() << OP_TRUE));
    spent[nIn] = CTxOut(amount, script);
    return Input(Control(v["flags"], v["branchId"].get_str()), spent, CTransaction(m));
}

/** (name, input) of every seed; multisig seeds are named multisig-*. */
std::vector<std::pair<std::string, valtype>> Seeds()
{
    std::vector<std::pair<std::string, valtype>> out;
    const auto name = [](const char* file, size_t i) { return strprintf("%s-%03d", file, i); };
    const std::pair<const char*, UniValue> groups[] = {
        {"shared", Doc(json_tests::pq_shared_vectors, sizeof(json_tests::pq_shared_vectors))},
        {"combined", Doc(json_tests::pq_combined_vectors, sizeof(json_tests::pq_combined_vectors))}};
    for (const auto& g : groups) {
        const std::vector<UniValue>& cases = g.second["cases"].getValues();
        for (size_t i = 0; i < cases.size(); i++) {
            const UniValue& v = cases[i];
            std::vector<CTxOut> spent;
            for (const UniValue& s : v["spent"].getValues()) spent.push_back(CTxOut(s["value"].get_int64(), Script(s["script"].get_str())));
            const int c = Control(v["flags"], v["branchId"].get_str());
            if (c >= 0) out.emplace_back(name(g.first, i), Input(c, spent, Tx(v["tx"].get_str())));
        }
    }
    const UniValue multisigDoc = Doc(json_tests::pq_multisig_spends, sizeof(json_tests::pq_multisig_spends));
    const std::vector<UniValue>& multisig = multisigDoc["spends"].getValues();
    for (size_t i = 0; i < multisig.size(); i++) {
        const UniValue& v = multisig[i];
        out.emplace_back(name("multisig", i), Single(v, v["amount"].get_int64(), Script(v["scriptPubKey"].get_str())));
    }
    const UniValue bonsaiDoc = Doc(json_tests::pq_bonsai_vectors, sizeof(json_tests::pq_bonsai_vectors));
    const std::vector<UniValue>& bonsai = bonsaiDoc["spends"].getValues();
    for (size_t i = 0; i < bonsai.size(); i++) {
        const UniValue& v = bonsai[i];
        const UniValue& coin = v["spent"][0];
        out.emplace_back(name("bonsai", i), Single(v, coin["value"].get_int64(), Script(coin["script"].get_str())));
    }
    return out;
}

std::string Sha(const valtype& v)
{
    unsigned char h[32];
    CSHA256().Write(v.data(), v.size()).Finalize(h);
    return HexStr(h, h + 32);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_tx_fuzz_tests, BasicTestingSetup)

// Every seed, with its own byte 0 and with STRICTENC, PQ_BONSAI, the rules, the branch ID or the order changed: every
// property holds, and the seeds reach valid transactions and groups.
BOOST_AUTO_TEST_CASE(seeds)
{
    const std::vector<std::pair<std::string, valtype>> seeds = Seeds();
    BOOST_REQUIRE_EQUAL(seeds.size(), 207U + 124U + 104U + 46U);
    std::map<std::string, int> verdicts;
    int valid = 0, leaders = 0;
    pq_tx_fuzz::Stats stats;
    for (const auto& s : seeds) {
        BOOST_TEST_CONTEXT(s.first) {
            const std::string v = pq_tx_fuzz::Verdict(s.second);
            BOOST_REQUIRE(v != "skip");
            verdicts[v.substr(v.find(";in="))]++;
            if (v.find(";in=") + 4 == v.size() || v.find_first_not_of("|", v.find(";in=") + 4) == std::string::npos) valid++;
            if (v.find('L') < v.find(";in=")) leaders++;
            const int own = s.second[0];
            for (const int c : {own, own ^ 4, own ^ 8, own & ~3, (own & ~3) | 1, own ^ 0x10, own ^ 0x20, own ^ 0x40}) {
                valtype d = s.second;
                d[0] = c;
                BOOST_CHECK_EQUAL(pq_tx_fuzz::Run(d, &stats), 0);
            }
        }
    }
    BOOST_TEST_MESSAGE(strprintf("PQTransaction seeds: %d, %d valid, %d with a leader, %d distinct verdicts; runs: %d inputs modelled, %d of them valid, %d runs on the beta6 path",
                                 seeds.size(), valid, leaders, verdicts.size(), stats.modelled, stats.modelledValid, stats.beta6));
    BOOST_CHECK(valid >= 120);
    BOOST_CHECK(leaders >= 250);
    BOOST_CHECK(stats.modelledValid >= 1000);
    BOOST_CHECK(stats.beta6 >= 300);

    if (const char* dir = std::getenv("PQ_TX_VERDICTS_WRITE")) {
        std::map<std::string, std::string> rows[2];
        for (const auto& s : seeds) {
            const bool multisig = s.first.rfind("multisig-", 0) == 0;
            rows[multisig][s.first] = s.first + "\t" + Sha(s.second) + "\t" + HexStr(s.second) + "\t" + pq_tx_fuzz::Verdict(s.second);
        }
        const char* names[2] = {"PQTransaction", "PQMultisig"};
        for (int k = 0; k < 2; k++) {
            std::ofstream f(std::string(dir) + "/" + names[k] + ".tsv", std::ios::binary);
            f << "# kogany vault fuzz verdicts, recorded from ycash6 by src/test/pq_tx_fuzz_tests.cpp (PQ_TX_VERDICTS_WRITE).\n"
              << "# Inputs: the " << names[k] << " seeds of src/test/gen_pq_tx_corpus.py. Verdict format: PQTransaction (src/test/pq_tx_fuzz_harness.h Verdict).\n"
              << "# Never edit; re-record on a ycash6 pin bump.\n"
              << "# name\tsha256\thex\tverdict\n";
            for (const auto& r : rows[k]) f << r.second << "\n";
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
