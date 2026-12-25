// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Bonsai (scheme 0x03), the rule: the vectors through the script path, the height, the coinbase list, and every
// place that keeps schemes 1 and 2 (plan beta7 BZ section 5, R1 to R7).
// Each test holds for both states of pq::BonsaiBuilt(): while it is false a node judges as 6.25.0-beta6 does.
//
// To write the fuzz corpus again, only when the grammar of fuzzing/PQBonsai/harness.h changes:
//   PQ_BONSAI_CORPUS_WRITE=src/fuzzing/PQBonsai/input src/test/test_bitcoin --run_test=pq_bonsai_rule_tests/fuzz_seeds
// fuzz_corpus_files reads src/fuzzing/PQBonsai from the working directory (src/, the top directory or src/test/), or
// from the directory that PQ_BONSAI_CORPUS names.

#include "chainparams.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "fs.h"
#include "fuzzing/PQBonsai/harness.h"
#include "key_io.h"
#include "main.h"
#include "policy/pqfeatures.h"
#include "primitives/yugen.h"
#include "random.h"
#include "script/interpreter.h"
#include "script/script_error.h"
#include "script/standard.h"
#include "streams.h"
#include "test/data/pq_bonsai_vectors.json.h"
#include "test/test_bitcoin.h"
#include "univalue.h"
#include "util/strencodings.h"
#include "vault/state.h"
#include "vault/template.h"
#include "yellowback/params.h"
#include "yellowback/script.h"
#include "yellowback/tag.h"
#include "yugen/state.h"

#include <array>
#include <climits>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>
#include <sodium.h>

typedef std::vector<unsigned char> valtype;

namespace {

const int NEVER = Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT;
const uint8_t SLH = pq::SCHEME_SLH_DSA_SHA2_128S, FALCON = pq::SCHEME_FN_DSA_512, BONSAI = pq::SCHEME_BONSAI;
const uint256 HASH = uint256S("b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b042");
const unsigned int BASE = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
const std::string SCHEME_TEXT = ScriptErrorString(SCRIPT_ERR_PQ_SCHEME);
const std::string OPCODE_TEXT = ScriptErrorString(SCRIPT_ERR_BAD_OPCODE);

CScript PQPKH(uint8_t scheme, const uint256& keyHash = HASH)
{
    return CScript() << valtype(keyHash.begin(), keyHash.end()) << (int64_t)scheme << OP_CHECKPQSIG;
}

CScript HexScript(const std::string& hex)
{
    const valtype b = ParseHex(hex);
    return CScript(b.begin(), b.end());
}

std::string Text(ScriptError err) { return err == SCRIPT_ERR_OK ? "" : ScriptErrorString(err); }

/** One row of "spends". */
struct Spend {
    std::string name, result;
    CTransaction tx;
    unsigned int nIn = 0;
    std::vector<CTxOut> spent;
    uint32_t branch = 0;
    unsigned int flags = 0;

    bool Accepted() const { return result.empty(); }
    bool HasBonsaiFlag() const { return (flags & SCRIPT_VERIFY_PQ_BONSAI) != 0; }

    /** The verdict of input nIn under `with`, through VerifyScript and the checker of blocks. */
    std::string Run(unsigned int with) const
    {
        const PrecomputedTransactionData txdata(tx, spent);
        const TransactionSignatureChecker checker(&tx, txdata, nIn, spent[nIn].nValue);
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        const bool ok = VerifyScript(tx.vin[nIn].scriptSig, spent[nIn].scriptPubKey, with, checker, branch, &err);
        BOOST_CHECK_MESSAGE(ok == (err == SCRIPT_ERR_OK), name);
        return Text(err);
    }
};

struct Vectors {
    UniValue doc;
    std::vector<Spend> spends;

    Vectors()
    {
        static const std::map<std::string, unsigned int> names = {
            {"P2SH", SCRIPT_VERIFY_P2SH}, {"CHECKLOCKTIMEVERIFY", SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY},
            {"CHECKSEQUENCEVERIFY", SCRIPT_VERIFY_CHECKSEQUENCEVERIFY}, {"VAULT", SCRIPT_VERIFY_VAULT}, {"PQ", SCRIPT_VERIFY_PQ},
            {"PQ_FALCON", SCRIPT_VERIFY_PQ_FALCON}, {"PQ_BONSAI", SCRIPT_VERIFY_PQ_BONSAI}, {"STRICTENC", SCRIPT_VERIFY_STRICTENC},
            {"MINIMALDATA", SCRIPT_VERIFY_MINIMALDATA}};
        BOOST_REQUIRE(doc.read(std::string(json_tests::pq_bonsai_vectors, json_tests::pq_bonsai_vectors + sizeof(json_tests::pq_bonsai_vectors))));
        BOOST_REQUIRE_EQUAL(doc["format"].get_str(), "ycash-pq-bonsai-vectors-1");
        for (const UniValue& row : doc["spends"].getValues()) {
            Spend s;
            s.name = row["name"].get_str();
            s.result = row["result"].get_str();
            s.nIn = row["nIn"].get_int();
            s.branch = strtoul(row["branchId"].get_str().c_str(), nullptr, 16);
            for (const UniValue& f : row["flags"].getValues()) {
                BOOST_REQUIRE_MESSAGE(names.count(f.get_str()), f.get_str());
                s.flags |= names.at(f.get_str());
            }
            for (const UniValue& c : row["spent"].getValues()) s.spent.push_back(CTxOut(c["value"].get_int64(), HexScript(c["script"].get_str())));
            CDataStream ss(ParseHex(row["tx"].get_str()), SER_NETWORK, PROTOCOL_VERSION);
            CMutableTransaction m;
            ss >> m;
            BOOST_REQUIRE(ss.empty());
            BOOST_REQUIRE_EQUAL(m.vin.size(), s.spent.size());
            BOOST_REQUIRE_LT(s.nIn, m.vin.size());
            m.vin[s.nIn].scriptSig = HexScript(row["scriptSig"].get_str());
            s.tx = CTransaction(m);
            spends.push_back(s);
        }
    }
};

/** Regtest's parameters: PQREADY 10, Falcon from PQREADY, the two coinbase steps and the Bonsai height as given. */
Consensus::Params Schedule(int step1, int step2, int bonsai)
{
    Consensus::Params p = Params(CBaseChainParams::REGTEST).GetConsensus();
    p.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 10;
    p.pqFalconHeight = 0;
    p.nPQCoinbaseHeight = step1;
    p.nPQCoinbaseOnlyHeight = step2;
    p.pqBonsaiHeight = bonsai;
    return p;
}

/** The same schedule in the selected parameters, for the functions that read them; mainnet again at the end. */
struct RegtestSchedule {
    const std::vector<Consensus::UpgradeIndex> upgrades = {Consensus::UPGRADE_OVERWINTER, Consensus::UPGRADE_SAPLING, Consensus::UPGRADE_YCASH,
        Consensus::UPGRADE_BLOSSOM, Consensus::UPGRADE_HEARTWOOD, Consensus::UPGRADE_CANOPY};
    RegtestSchedule(int step1, int step2, int bonsai)
    {
        SelectParams(CBaseChainParams::REGTEST);
        for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, 1);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, 10);
        UpdateRegtestPQCoinbaseHeights(step1, step2);
        UpdateRegtestPQFeatures(bonsai, 0, 0);
    }
    ~RegtestSchedule()
    {
        UpdateRegtestPQFeatures(NEVER, 0, 0);
        UpdateRegtestPQCoinbaseHeights(NEVER, NEVER);
        for (auto idx : upgrades) UpdateNetworkUpgradeParameters(idx, NEVER);
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_PQREADY, NEVER);
        SelectParams(CBaseChainParams::MAIN);
    }
};

/** The verdict of a coinbase that pays `script` in a block at `h`: empty, or the reject reason. */
std::string CoinbaseVerdict(int h, const CScript& script)
{
    CMutableTransaction cb;
    cb.fOverwintered = true;
    cb.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    cb.nVersion = SAPLING_TX_VERSION;
    cb.vin.push_back(CTxIn(COutPoint(), CScript() << h << OP_0));
    cb.vout.push_back(CTxOut(5 * COIN, script));
    CValidationState state;
    if (ContextualCheckTransaction(CTransaction(cb), state, Params(), h, true)) return "";
    BOOST_CHECK(!state.GetRejectReason().empty());
    return state.GetRejectReason();
}

/** `script` with every `<from> OP_CHECKPQSIG` made `<to> OP_CHECKPQSIG`. */
CScript SwapScheme(const CScript& script, opcodetype from, opcodetype to, int expected)
{
    CScript out = script;
    int swapped = 0;
    for (size_t i = 0; i + 1 < out.size(); i++) {
        if (out[i] == from && out[i + 1] == OP_CHECKPQSIG) {
            out[i] = to;
            swapped++;
        }
    }
    BOOST_CHECK_EQUAL(swapped, expected);
    return out;
}

vault::VaultParams FalconVault()
{
    vault::VaultParams v;
    v.tag = {'Y', 'E', 'D', 0};
    v.setId = v.cancelSetId = uint256S("c3c2");
    v.delay = 144;
    v.ownerHeight = 3000000;
    v.appHeight = 4000000;
    v.owner = CPQKeyID(FALCON, HASH);
    return v;
}

/** The vault rule's verdict of a transaction that makes one output `script` from an ordinary coin. */
std::string VaultVerdict(const CScript& script)
{
    vault::MemoryKV kv;
    vault::MapCoinAccessor coins;
    const COutPoint funding(uint256S("fe"), 0);
    vault::SpentCoin coin;
    coin.scriptPubKey = CScript() << OP_TRUE;
    coin.value = 10 * COIN;
    coin.height = 1;
    coins.coins[funding] = coin;
    CMutableTransaction m;
    m.fOverwintered = true;
    m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    m.nVersion = SAPLING_TX_VERSION;
    m.vin.push_back(CTxIn(funding));
    m.vout.push_back(CTxOut(COIN, script));
    vault::VaultState st(kv);
    const std::optional<std::string> err = st.ApplyTx(CTransaction(m), 100, coins);
    return err ? *err : "";
}

/** The scriptSig of a PQPKH spend: the signature and its hash type in chunks, their count, the key, its count. */
CScript PQScriptSig(valtype sig, uint8_t hashType, const valtype& pk)
{
    sig.push_back(hashType);
    CScript out;
    int chunks = 0;
    for (size_t at = 0; at < sig.size(); at += 520, chunks++) out << valtype(sig.begin() + at, sig.begin() + std::min(sig.size(), at + 520));
    return out << chunks << pk << OP_1;
}

/** The key position that a signature uses: 32 bits of the message digest, after the 180 bits of the few-time
 *  indices (library specification, "message digest"; qa/rpc-tests/test_framework/bonsai_verify.py message_digest). */
uint32_t BonsaiPosition(const valtype& pk, const uint256& msg, const valtype& sig)
{
    static const unsigned char MSG[16] = {'Z', 'P', 'Q', 'M', 'S', 'G', 'v', '1'}, DGS[16] = {'Z', 'P', 'Q', 'D', 'G', 'S', 'v', '1'};
    static const std::string context = "YcashT";
    const valtype r(sig.begin(), sig.begin() + 20);
    valtype in = r;
    in.insert(in.end(), pk.begin(), pk.end());
    in.push_back(0);
    in.push_back((unsigned char)context.size());
    in.insert(in.end(), context.begin(), context.end());
    in.insert(in.end(), msg.begin(), msg.end());
    unsigned char first[64], d[64];
    BOOST_REQUIRE(crypto_generichash_blake2b_salt_personal(first, 64, in.data(), in.size(), nullptr, 0, nullptr, MSG) == 0);
    in = r;
    in.insert(in.end(), pk.begin(), pk.begin() + 20);
    in.insert(in.end(), first, first + 64);
    BOOST_REQUIRE(crypto_generichash_blake2b_salt_personal(d, 64, in.data(), in.size(), nullptr, 0, nullptr, DGS) == 0);
    uint64_t v = 0;
    for (int i = 22; i < 27; i++) v = (v << 8) | d[i];   // bits 176 to 215
    return (uint32_t)(v >> 4);
}

fs::path CorpusDir()
{
    if (const char* dir = std::getenv("PQ_BONSAI_CORPUS")) return fs::path(dir);
    for (const char* c : {"fuzzing/PQBonsai", "src/fuzzing/PQBonsai", "../fuzzing/PQBonsai"}) {
        if (fs::is_directory(fs::path(c) / "input")) return fs::path(c);
    }
    return fs::path();
}

valtype FileBytes(const fs::path& path)
{
    std::ifstream f(path.string().c_str(), std::ios::binary);
    return valtype((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_bonsai_rule_tests, BasicTestingSetup)

// R1. Every row of "spends": with its own flags, without bit 14 (below the height, and a node without the scheme),
// and without PQREADY.
BOOST_AUTO_TEST_CASE(vectors_through_the_script_path)
{
    const Vectors v;
    const bool built = pq::BonsaiBuilt();
    BOOST_CHECK_EQUAL(v.spends.size(), 46U);
    int accepted = 0, acceptedByBonsai = 0, rejected = 0;
    for (const Spend& s : v.spends) {
        BOOST_TEST_CONTEXT(s.name) {
            const std::string own = s.Run(s.flags), below = s.Run(s.flags & ~SCRIPT_VERIFY_PQ_BONSAI),
                              beforePQ = s.Run(s.flags & ~(SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON | SCRIPT_VERIFY_PQ_BONSAI));
            if (s.Accepted()) accepted++; else rejected++;
            // The row's own verdict. A node without the scheme refuses what the flag would admit.
            if (built || !s.HasBonsaiFlag()) {
                BOOST_CHECK_EQUAL(own, s.result);
            } else {
                BOOST_CHECK_EQUAL(own, below);
            }
            // Without bit 14 nothing that executes a scheme-3 check is valid, and the error is beta6's.
            if (!s.HasBonsaiFlag()) {
                BOOST_CHECK_EQUAL(below, s.result);
            } else if (s.Accepted()) {
                acceptedByBonsai++;
                BOOST_CHECK_EQUAL(below, SCHEME_TEXT);
            } else {
                BOOST_CHECK(!below.empty());
            }
            // Below PQREADY the opcode itself is refused, unless a row's scriptSig fails first.
            if (s.name == "not-executed") {
                BOOST_CHECK_EQUAL(beforePQ, "");
            } else if (s.flags & SCRIPT_VERIFY_MINIMALDATA) {
                BOOST_CHECK(!beforePQ.empty());
            } else {
                BOOST_CHECK_EQUAL(beforePQ, OPCODE_TEXT);
            }
        }
    }
    BOOST_CHECK_EQUAL(accepted, 16);
    BOOST_CHECK_EQUAL(acceptedByBonsai, 15);
    BOOST_CHECK_EQUAL(rejected, 30);
}

// 4.2. The flags of a block come from its height: the rows again under GetVaultScriptFlags.
BOOST_AUTO_TEST_CASE(vectors_under_the_flags_of_a_height)
{
    const Vectors v;
    const bool built = pq::BonsaiBuilt();
    const unsigned int plain = BASE | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON | SCRIPT_VERIFY_PQ_BONSAI;
    // The Bonsai height below PQREADY's (nothing before PQREADY), at it, above it, and none.
    for (const int bonsai : {8, 10, 16, NEVER}) {
        const Consensus::Params p = Schedule(12, 14, bonsai);
        for (int h = 8; h <= 18; h++) {
            const unsigned int flags = BASE | GetVaultScriptFlags(h, p);
            const bool active = bonsai != NEVER && h >= bonsai && h >= 10;
            BOOST_CHECK_EQUAL(IsPQBonsaiActive(p, h), active);
            BOOST_CHECK_EQUAL((flags & SCRIPT_VERIFY_PQ_BONSAI) != 0, active);
            BOOST_CHECK_EQUAL(IsPQFeatureActive(p, PQFeature::BONSAI, h), active && built);
            if (active) BOOST_CHECK_EQUAL(flags, plain);
            int ran = 0;
            for (const Spend& s : v.spends) {
                if (s.flags != plain) continue;   // the rows of an ordinary block under PQREADY
                ran++;
                const std::string got = s.Run(flags);
                BOOST_TEST_CONTEXT(s.name << " at " << h << ", Bonsai height " << bonsai) {
                    if (h < 10) BOOST_CHECK_EQUAL(got, OPCODE_TEXT);
                    else if (active && built) BOOST_CHECK_EQUAL(got, s.result);
                    else if (s.Accepted()) BOOST_CHECK_EQUAL(got, SCHEME_TEXT);
                    else BOOST_CHECK(!got.empty());
                }
            }
            BOOST_CHECK_EQUAL(ran, 37);
        }
    }
}

// Mainnet and the testnets without a height: no block height gives bit 14, so every row is refused.
BOOST_AUTO_TEST_CASE(nothing_on_mainnet_parameters)
{
    const Vectors v;
    const Consensus::Params main = Params(CBaseChainParams::MAIN).GetConsensus();
    BOOST_CHECK_EQUAL(main.pqBonsaiHeight, NEVER);
    const CScript bonsai = PQPKH(BONSAI);
    for (const int h : {0, 1, 510400, 527008, 535072, 536224, 3075000, 10000000, INT_MAX}) {
        BOOST_CHECK(!IsPQBonsaiActive(main, h));
        BOOST_CHECK(!IsPQFeatureActive(main, PQFeature::BONSAI, h));
        BOOST_CHECK(!IsPQFeatureUsable(main, PQFeature::BONSAI, h));
        BOOST_CHECK(!IsPQCoinbaseScript(main, h, bonsai));
        BOOST_CHECK(!IsCoinbaseShieldingWaived(main, h, bonsai));
        const unsigned int flags = BASE | GetVaultScriptFlags(h, main);
        BOOST_CHECK_EQUAL(flags & SCRIPT_VERIFY_PQ_BONSAI, 0U);
        for (const Spend& s : v.spends) {
            if (!s.HasBonsaiFlag()) continue;
            BOOST_CHECK_MESSAGE(!s.Run(flags).empty(), s.name << " at " << h);
        }
    }
    BOOST_CHECK(!PQFeatureHeight(main, PQFeature::BONSAI));
    // Mainnet with PQREADY and both steps, still without a Bonsai height: the scheme error of beta6.
    Consensus::Params later = main;
    later.vUpgrades[Consensus::UPGRADE_PQREADY].nActivationHeight = 3200000;
    later.nPQCoinbaseHeight = 3200100;
    later.nPQCoinbaseOnlyHeight = 3200200;
    for (const int h : {3200000, 3200150, 3200200, 9000000}) {
        const unsigned int flags = BASE | GetVaultScriptFlags(h, later);
        BOOST_CHECK(flags & SCRIPT_VERIFY_PQ);
        BOOST_CHECK_EQUAL(flags & SCRIPT_VERIFY_PQ_BONSAI, 0U);
        BOOST_CHECK(!IsPQCoinbaseScript(later, h, bonsai));
        BOOST_CHECK(!IsPQCoinbaseSchemeInactive(later, h, bonsai));
        BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(later, h, bonsai), h >= 3200200);   // step 2 waives every script
        for (const Spend& s : v.spends) {
            if (s.Accepted() && s.HasBonsaiFlag() && s.branch == 0x50515231) BOOST_CHECK_EQUAL(s.Run(flags | (s.flags & SCRIPT_VERIFY_STRICTENC)), SCHEME_TEXT);
        }
    }
    // The addresses of the key rows are no addresses there, and the rows of invalid_addresses nowhere.
    const KeyIO keyIO(Params(CBaseChainParams::MAIN));
    for (const UniValue& k : v.doc["keys"].getValues()) BOOST_CHECK(!keyIO.IsValidDestinationString(k["addresses"]["main"].get_str()));
}

BOOST_AUTO_TEST_CASE(vector_keys_and_addresses)
{
    const Vectors v;
    const bool built = pq::BonsaiBuilt();
    BOOST_CHECK_EQUAL(v.doc["keys"].size(), 6U);
    for (const UniValue& k : v.doc["keys"].getValues()) {
        const valtype pk = ParseHex(k["pk"].get_str());
        BOOST_CHECK_EQUAL(pk.size(), pq::PubKeySize(BONSAI));
        const uint256 keyHash = pq::KeyHash(BONSAI, pk);
        BOOST_CHECK_EQUAL(HexStr(keyHash.begin(), keyHash.end()), k["keyhash"].get_str());
        BOOST_CHECK(PQPKH(BONSAI, keyHash) == HexScript(k["script"].get_str()));
        // The coin's script is one a coinbase may pay only where the scheme is active.
        BOOST_CHECK_EQUAL(IsPQCoinbaseScript(Schedule(12, 14, 10), 10, HexScript(k["script"].get_str())), built);
        BOOST_CHECK(!IsPQCoinbaseScript(Schedule(12, 14, NEVER), 20, HexScript(k["script"].get_str())));
    }
    // Regtest without a Bonsai height: no address of the scheme, as on mainnet.
    SelectParams(CBaseChainParams::REGTEST);
    {
        const KeyIO keyIO(Params());
        for (const UniValue& k : v.doc["keys"].getValues()) BOOST_CHECK(!keyIO.IsValidDestinationString(k["addresses"]["regtest"].get_str()));
        UpdateRegtestPQFeatures(500, 0, 0);
        for (const UniValue& k : v.doc["keys"].getValues()) {
            const CTxDestination dest = keyIO.DecodeDestination(k["addresses"]["regtest"].get_str());
            BOOST_CHECK_EQUAL(IsValidDestination(dest), built);
            if (built) BOOST_CHECK(GetScriptForDestination(dest) == HexScript(k["script"].get_str()));
        }
        // Refused with a height too: the reserved YED forms, a bad checksum, a wrong length, another network.
        int always = 0;
        for (const UniValue& a : v.doc["invalid_addresses"].getValues()) {
            if (a["network"].get_str() != "regtest" || a["bonsaiHeight"].get_str() != "any") continue;
            always++;
            BOOST_CHECK_MESSAGE(!keyIO.IsValidDestinationString(a["address"].get_str()), a["reason"].get_str());
        }
        BOOST_CHECK_EQUAL(always, 7);
        UpdateRegtestPQFeatures(NEVER, 0, 0);
    }
    SelectParams(CBaseChainParams::MAIN);
    // Every row on its own network. A row for "a chain without a Bonsai height" is asked on one: the slow testnet,
    // not the fast one, which gets a height.
    int rows = 0;
    for (const bool withoutHeight : {false, true}) {
        if (withoutHeight) SelectTestnetProfile("slow");
        for (const std::string network : {"main", "test", "regtest"}) {
            SelectParams(network);
            const KeyIO keyIO(Params());
            for (const UniValue& a : v.doc["invalid_addresses"].getValues()) {
                if (a["network"].get_str() != network || (a["bonsaiHeight"].get_str() == "none") != withoutHeight) continue;
                rows++;
                if (withoutHeight) BOOST_CHECK_EQUAL(Params().GetConsensus().pqBonsaiHeight, NEVER);
                BOOST_CHECK_MESSAGE(!keyIO.IsValidDestinationString(a["address"].get_str()), network << " " << a["reason"].get_str());
            }
        }
    }
    SelectTestnetProfile(CBaseChainParams::TESTNET_FAST);
    SelectParams(CBaseChainParams::MAIN);
    BOOST_CHECK_EQUAL(rows, 24);
}

// R2a, R2b, R2c with the Bonsai height at PQREADY's (the fast testnet): no block that was valid becomes invalid.
BOOST_AUTO_TEST_CASE(coinbase_with_the_height_at_pqready)
{
    const bool built = pq::BonsaiBuilt();
    const CScript bonsai = PQPKH(BONSAI), falcon = PQPKH(FALCON), other = PQPKH(4);
    const Consensus::Params p = Schedule(12, 14, 10), old = Schedule(12, 14, NEVER);
    for (int h = 9; h <= 20; h++) {
        BOOST_CHECK_EQUAL(IsPQCoinbaseScript(p, h, bonsai), built && h >= 10);
        BOOST_CHECK(!IsPQCoinbaseScript(old, h, bonsai));
        // Never "inactive": that reason would refuse, from step 1, a block that beta6 accepted.
        BOOST_CHECK(!IsPQCoinbaseSchemeInactive(p, h, bonsai));
        BOOST_CHECK(!IsPQCoinbaseSchemeInactive(old, h, bonsai));
        // R2c: between the steps the waiver is new; from step 2 every coin had it.
        BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(p, h, bonsai), h >= 14 || (built && h >= 12));
        BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(old, h, bonsai), h >= 14);
        // The other schemes and the unregistered numbers do not move.
        for (const CScript& s : {falcon, PQPKH(SLH), other}) {
            BOOST_CHECK_EQUAL(IsPQCoinbaseScript(p, h, s), IsPQCoinbaseScript(old, h, s));
            BOOST_CHECK_EQUAL(IsPQCoinbaseSchemeInactive(p, h, s), IsPQCoinbaseSchemeInactive(old, h, s));
            BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(p, h, s), IsCoinbaseShieldingWaived(old, h, s));
        }
    }
    std::map<int, std::string> beta6;
    {
        RegtestSchedule without(12, 14, NEVER);
        for (int h = 10; h <= 20; h++) {
            beta6[h] = CoinbaseVerdict(h, bonsai);
            BOOST_CHECK_EQUAL(beta6[h], h < 14 ? "" : "bad-cb-pq-only-output-not-pq");
        }
    }
    RegtestSchedule with(12, 14, 10);
    for (int h = 10; h <= 20; h++) {
        const std::string now = CoinbaseVerdict(h, bonsai);
        BOOST_CHECK_EQUAL(now, built ? "" : beta6[h]);
        // More is allowed, never less.
        BOOST_CHECK(now.empty() || !beta6[h].empty());
        BOOST_CHECK_EQUAL(CoinbaseVerdict(h, other), h < 14 ? "" : "bad-cb-pq-only-output-not-pq");
        BOOST_CHECK_EQUAL(CoinbaseVerdict(h, PQPKH(SLH)), "");
    }
}

// R2b: with the height above step 1, an OP_3 coinbase output below it is the ordinary output of beta6.
BOOST_AUTO_TEST_CASE(coinbase_with_the_height_above_step_1)
{
    const bool built = pq::BonsaiBuilt();
    const CScript bonsai = PQPKH(BONSAI);
    const Consensus::Params p = Schedule(12, 20, 16), old = Schedule(12, 20, NEVER);
    for (int h = 9; h <= 24; h++) {
        BOOST_CHECK_EQUAL(IsPQCoinbaseScript(p, h, bonsai), built && h >= 16);
        BOOST_CHECK(!IsPQCoinbaseSchemeInactive(p, h, bonsai));
        if (h < 16) BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(p, h, bonsai), IsCoinbaseShieldingWaived(old, h, bonsai));
        BOOST_CHECK_EQUAL(IsCoinbaseShieldingWaived(p, h, bonsai), h >= 20 || (built && h >= 16));
    }
    std::map<int, std::string> beta6;
    {
        RegtestSchedule without(12, 20, NEVER);
        for (int h = 10; h <= 24; h++) beta6[h] = CoinbaseVerdict(h, bonsai);
    }
    RegtestSchedule with(12, 20, 16);
    for (int h = 10; h <= 24; h++) {
        const std::string now = CoinbaseVerdict(h, bonsai);
        if (h < 16) BOOST_CHECK_EQUAL(now, beta6[h]);
        BOOST_CHECK_EQUAL(beta6[h], h < 20 ? "" : "bad-cb-pq-only-output-not-pq");
        BOOST_CHECK_EQUAL(now, built ? "" : beta6[h]);
    }
    // Step 2 below the Bonsai height: the output is refused there with today's reason, in both nodes.
    RegtestSchedule late(12, 14, 16);
    for (int h = 10; h <= 20; h++) {
        BOOST_CHECK_EQUAL(CoinbaseVerdict(h, bonsai), h < 14 || (built && h >= 16) ? "" : "bad-cb-pq-only-output-not-pq");
    }
}

// R3, X-10: no vault and no intent has an owner of scheme 3. The shape is malformed, at every height and in every build.
BOOST_AUTO_TEST_CASE(no_vault_owner)
{
    BOOST_CHECK(!pq::IsKnownScheme(BONSAI));
    BOOST_CHECK(pq::IsPlainScheme(BONSAI));
    BOOST_CHECK(!vault::IsOwnerValid(CPQKeyID(BONSAI, HASH)));
    BOOST_CHECK(vault::IsOwnerValid(CPQKeyID(FALCON, HASH)));

    const vault::VaultParams good = FalconVault();
    vault::VaultParams bad = good;
    bad.owner = CPQKeyID(BONSAI, HASH);
    BOOST_CHECK(vault::VaultParamsValid(good));
    BOOST_CHECK(!vault::VaultParamsValid(bad));
    BOOST_CHECK(vault::BuildVault(bad).empty());

    const CScript vaultScript = vault::BuildVault(good);
    const CScript vault3 = SwapScheme(vaultScript, OP_2, OP_3, 2);
    vault::VaultParams got;
    BOOST_CHECK(vault::MatchVault(vaultScript, got) == vault::Shape::MATCH);
    BOOST_CHECK(vault::MatchVault(vault3, got) == vault::Shape::MALFORMED);
    BOOST_CHECK(!vault::ParseVault(vault3, got));
    // One of the two owner slots alone is as malformed.
    for (size_t i = 0; i + 1 < vaultScript.size(); i++) {
        if (vaultScript[i] != OP_2 || vaultScript[i + 1] != OP_CHECKPQSIG) continue;
        CScript one = vaultScript;
        one[i] = OP_3;
        BOOST_CHECK(vault::MatchVault(one, got) == vault::Shape::MALFORMED);
    }

    const vault::IntentParams ip = vault::IntentFor(good, vaultScript, PQPKH(FALCON));
    vault::IntentParams ip3 = ip;
    ip3.owner = CPQKeyID(BONSAI, HASH);
    BOOST_CHECK(vault::IntentParamsValid(ip));
    BOOST_CHECK(!vault::IntentParamsValid(ip3));
    BOOST_CHECK(vault::BuildIntent(ip3).empty());
    const CScript intentScript = vault::BuildIntent(ip);
    const CScript intent3 = SwapScheme(intentScript, OP_2, OP_3, 1);
    vault::IntentParams gotIntent;
    BOOST_CHECK(vault::MatchIntent(intentScript, gotIntent) == vault::Shape::MATCH);
    BOOST_CHECK(vault::MatchIntent(intent3, gotIntent) == vault::Shape::MALFORMED);
    BOOST_CHECK(!vault::ParseIntent(intent3, gotIntent));

    // The block rule from Vault on. The same output with a Falcon owner gets past the shape test.
    BOOST_CHECK_EQUAL(VaultVerdict(vault3), "bad-txns-vault-malformed");
    BOOST_CHECK_EQUAL(VaultVerdict(intent3), "bad-txns-vault-malformed");
    BOOST_CHECK(VaultVerdict(vaultScript) != "bad-txns-vault-malformed");
    BOOST_CHECK(VaultVerdict(intentScript) != "bad-txns-vault-malformed");
    BOOST_CHECK_EQUAL(VaultVerdict(PQPKH(BONSAI)), "");   // an ordinary output
}

// R4: a price tag names scheme 1 or 2. A tag that names scheme 3 is no tag, so it is not counted.
BOOST_AUTO_TEST_CASE(no_tag_payee)
{
    const int h = 700;
    for (const uint8_t scheme : {SLH, FALCON, BONSAI, (uint8_t)4}) {
        yellowback::CoinbaseTag tag;
        tag.version = yellowback::TAG_VERSION_V2;
        tag.flags = 1;
        tag.priceMicroUsd = 50000000;
        tag.sourceMask = 1;
        tag.payee.kind = scheme;
        tag.payee.hash = HASH;
        const bool known = scheme == SLH || scheme == FALCON;
        BOOST_CHECK_EQUAL(tag.payee.IsValid(), known);
        BOOST_CHECK_EQUAL(yellowback::IsValidTag(tag), known);
        CScript scriptSig = CScript() << h;
        scriptSig += yellowback::TagPush(tag);
        const std::optional<yellowback::CoinbaseTag> found = yellowback::FindTag(scriptSig, h);
        BOOST_CHECK_EQUAL(found.has_value(), known);
        if (found) BOOST_CHECK(found->payee == tag.payee);
        // A stored payee of the scheme does not read back.
        CDataStream ss(SER_DISK, PROTOCOL_VERSION);
        ss << tag.payee;
        yellowback::Payee read;
        if (known) {
            ss >> read;
            BOOST_CHECK(read == tag.payee);
        } else {
            BOOST_CHECK_THROW(ss >> read, std::ios_base::failure);
        }
        BOOST_CHECK_EQUAL(yellowback::Payee::FromScript(PQPKH(scheme)).has_value(), known);
        BOOST_CHECK_EQUAL(yellowback::Payee::FromDestination(CPQKeyID(scheme, HASH)).has_value(), known);
    }
    // Version 1 with a scheme-3 kind is as invalid.
    yellowback::CoinbaseTag v1;
    v1.payee.kind = BONSAI;
    BOOST_CHECK(!yellowback::IsValidTag(v1));
}

// R5, X-11: YED is held by Falcon keys from the Falcon height; a mint's owner is scheme 1 or 2.
BOOST_AUTO_TEST_CASE(no_yed_holder_and_no_mint_owner)
{
    yellowback::Params P = yellowback::MainParams();
    P.pqFalconHeight = 100;
    P.attestorSetId = uint256S("a77e57");
    const CScript bonsai = PQPKH(BONSAI), falcon = PQPKH(FALCON), slh = PQPKH(SLH);
    BOOST_CHECK(!yellowback::HolderKey(bonsai));
    BOOST_CHECK(yellowback::HolderKey(falcon));
    BOOST_CHECK(yellowback::HolderKey(slh));
    for (const int64_t h : {100, 101, 5000000}) {
        BOOST_CHECK(!yellowback::HolderAllowed(P, h, bonsai));
        BOOST_CHECK(yellowback::HolderAllowed(P, h, falcon));
        BOOST_CHECK(!yellowback::HolderAllowed(P, h, slh));
    }
    // Below the Falcon height any script holds, as before: no rule reads the scheme there.
    BOOST_CHECK(yellowback::HolderAllowed(P, 99, bonsai));
    BOOST_CHECK(yellowback::HolderAllowed(P, 99, CScript() << OP_TRUE));

    // MINT-3 asks IsOwnerValid of the 33 owner bytes, then builds the vault: both refuse scheme 3.
    valtype ownerBytes(1, BONSAI);
    ownerBytes.insert(ownerBytes.end(), HASH.begin(), HASH.end());
    const CPQKeyID owner = yellowback::OwnerFromBytes(ownerBytes);
    BOOST_CHECK_EQUAL(owner.scheme, BONSAI);
    BOOST_CHECK(!vault::IsOwnerValid(owner));
    BOOST_CHECK(yellowback::YedVaultScript(P, owner, 1000).empty());
    BOOST_CHECK(!yellowback::YedVaultScript(P, CPQKeyID(FALCON, HASH), 1000).empty());
}

// R6: the payment channel keeps schemes 1 and 2.
BOOST_AUTO_TEST_CASE(no_channel_client)
{
    const CPubKey server(ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
    BOOST_CHECK(GetScriptForPQChannel(CPQKeyID(BONSAI, HASH), server, 3000000).empty());
    const CScript channel = GetScriptForPQChannel(CPQKeyID(FALCON, HASH), server, 3000000);
    PQChannelParams cp;
    BOOST_REQUIRE(MatchPQChannel(channel, cp));
    const CScript channel3 = SwapScheme(channel, OP_2, OP_3, 2);
    BOOST_CHECK(!MatchPQChannel(channel3, cp));
    BOOST_CHECK(!yellowback::HolderKey(channel3));
    BOOST_CHECK(yellowback::HolderKey(channel));
}

// R7, X-17: a deposit inside a Yugen bundle spends a P2PKH coin or a coin of scheme 1 or 2, byte for byte.
BOOST_AUTO_TEST_CASE(no_bundled_yugen_deposit)
{
    const auto bytes = [](const CScript& s) { return valtype(s.begin(), s.end()); };
    BOOST_CHECK(yugen::DepositScriptOk(bytes(PQPKH(SLH))));
    BOOST_CHECK(yugen::DepositScriptOk(bytes(PQPKH(FALCON))));
    BOOST_CHECK(!yugen::DepositScriptOk(bytes(PQPKH(BONSAI))));
    for (int n = 3; n <= 16; n++) BOOST_CHECK(!yugen::DepositScriptOk(bytes(PQPKH((uint8_t)n))));
    const Vectors v;
    for (const UniValue& k : v.doc["keys"].getValues()) BOOST_CHECK(!yugen::DepositScriptOk(ParseHex(k["script"].get_str())));

    // The deposit rule itself (yugen::CheckDepositInputs, as ConnectBundleCoins B6): the coin is refused before its
    // script is run, so no signature of scheme 3 and no Bonsai height makes it a deposit. A Falcon coin gets past.
    SelectParams(CBaseChainParams::REGTEST);
    UpdateRegtestPQFeatures(50, 0, 0);
    const CAmount d = 5 * COIN;
    CMutableTransaction m;
    m.fOverwintered = true;
    m.nVersion = SAPLING_TX_VERSION;
    m.nVersionGroupId = YUGEN_VERSION_GROUP_ID;
    valtype transfer(yugen::FIXED_LEN, 0);
    transfer[2] = yugen::VB | yugen::LEAFFEE;
    transfer[4] = 1;
    for (int i = 0; i < 8; i++) transfer.push_back(((uint64_t)(-d) >> (8 * i)) & 0xff);
    m.yugen.transfer = transfer;
    m.yugen.proofA.assign(1, 1);
    m.yugen.proofB.assign(1, 2);
    const uint256 prev = uint256S("0b");
    m.vin.assign(1, CTxIn(COutPoint(prev, 0), CScript(), CTxIn::SEQUENCE_FINAL));
    const CTransaction deposit(m);
    std::array<uint8_t, 48> th;
    th.fill(0x5a);
    const auto verdict = [&](const CScript& coinScript) {
        CCoinsViewDummy base;
        CCoinsViewCache view(&base);
        {
            CCoinsModifier c = view.ModifyCoins(prev);
            c->vout.assign(1, CTxOut(d, coinScript));
            c->nHeight = 1;
            c->fCoinBase = false;
        }
        CValidationState state;
        return yugen::CheckDepositInputs(deposit, view, th, 100, Params(), state) ? std::string("ok") : state.GetRejectReason();
    };
    BOOST_CHECK_EQUAL(verdict(PQPKH(BONSAI)), "bad-yugen-bundle-deposit-coin");
    BOOST_CHECK_EQUAL(verdict(HexScript(v.doc["keys"][0]["script"].get_str())), "bad-yugen-bundle-deposit-coin");
    BOOST_CHECK_EQUAL(verdict(PQPKH(FALCON)), "bad-yugen-bundle-deposit-script");
    BOOST_CHECK_EQUAL(verdict(PQPKH(SLH)), "bad-yugen-bundle-deposit-script");
    UpdateRegtestPQFeatures(NEVER, 0, 0);
    SelectParams(CBaseChainParams::MAIN);
}

// Note (b) of the base review: GetScriptForPQKey gives a scheme-3 script in a node that has Bonsai. Every caller on the
// consensus path asks its own two-scheme test first:
//   yellowback::Payee::Script (tag.cpp)        after Payee::IsValid / IsValidTag / FromScript / FromDestination / Unserialize
//   yellowback state, RED-5 (state.cpp)        GetScriptForDestination(owner) after vault::IsOwnerValid(owner)
//   yellowback::YedVaultScript (script.cpp)    vault::BuildVault, which asks VaultParamsValid
//   vault::BuildVault, vault::BuildIntent      write the owner slot themselves, after IsOwnerValid
//   GetScriptForPQChannel (standard.cpp)       pq::IsKnownScheme, and does not call GetScriptForPQKey
// The others are relay, wallet and RPC: GetScriptForDestination's visitor, miner.cpp (-mineraddress), rpc/misc.cpp,
// rpc/vault.cpp, yellowback/txbuilder.cpp, yellowback/wallet.cpp.
BOOST_AUTO_TEST_CASE(consensus_callers_refuse_scheme_3_first)
{
    const bool built = pq::BonsaiBuilt();
    const CPQKeyID id(BONSAI, HASH);
    // What the callers must not rely on: on a network with a Bonsai height a node that has the scheme gives the script.
    SelectParams(CBaseChainParams::REGTEST);
    UpdateRegtestPQFeatures(500, 0, 0);
    BOOST_CHECK_EQUAL(GetScriptForPQKey(id).empty(), !built);
    BOOST_CHECK_EQUAL(GetScriptForDestination(CTxDestination(id)).empty(), !built);
    if (built) BOOST_CHECK(GetScriptForPQKey(id) == PQPKH(BONSAI));
    BOOST_CHECK(GetScriptForPQKey(CPQKeyID(4, HASH)).empty());
    // With that network selected, each caller's own test:

    // Payee: no way to make one of scheme 3 that a caller then turns into a script.
    yellowback::Payee payee;
    payee.kind = BONSAI;
    payee.hash = HASH;
    BOOST_CHECK(!payee.IsValid());
    BOOST_CHECK(!yellowback::Payee::FromScript(PQPKH(BONSAI)));
    BOOST_CHECK(!yellowback::Payee::FromDestination(CTxDestination(id)));
    yellowback::CoinbaseTag tag = yellowback::MakeTag(1, 50000000, 1, payee);
    BOOST_CHECK(!yellowback::IsValidTag(tag));
    // RED-5 and MINT-3.
    BOOST_CHECK(!vault::IsOwnerValid(id));
    yellowback::Params P = yellowback::MainParams();
    P.attestorSetId = uint256S("a77e57");
    BOOST_CHECK(yellowback::YedVaultScript(P, id, 1000).empty());
    // The templates.
    vault::VaultParams v = FalconVault();
    v.owner = id;
    BOOST_CHECK(vault::BuildVault(v).empty());
    vault::IntentParams ip = vault::IntentFor(FalconVault(), vault::BuildVault(FalconVault()), PQPKH(FALCON));
    ip.owner = id;
    BOOST_CHECK(vault::BuildIntent(ip).empty());
    // The channel.
    const CPubKey server(ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
    BOOST_CHECK(GetScriptForPQChannel(id, server, 3000000).empty());
    // A YED holder: HolderKey reads the bytes itself and stops at OP_2.
    BOOST_CHECK(!yellowback::HolderKey(PQPKH(BONSAI)));
    UpdateRegtestPQFeatures(NEVER, 0, 0);
    SelectParams(CBaseChainParams::MAIN);
}

// A network that has a Bonsai height in a build without the scheme would refuse every block that spends an OP_3 coin,
// which the nodes with the scheme accept. So a height in the parameters requires pq::BonsaiBuilt(): once both switch
// lines are in, turning the scheme off again fails here.
BOOST_AUTO_TEST_CASE(a_height_in_the_parameters_needs_the_scheme)
{
    int asked = 0;
    for (const std::string profile : {CBaseChainParams::TESTNET_FAST, std::string("slow")}) {
        SelectTestnetProfile(profile);
        for (const std::string network : {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::REGTEST}) {
            SelectParams(network);
            asked++;
            if (Params().GetConsensus().pqBonsaiHeight != NEVER) BOOST_CHECK_MESSAGE(pq::BonsaiBuilt(), network << " (" << profile << ") has a Bonsai height and this build has no scheme 3");
        }
    }
    SelectTestnetProfile(CBaseChainParams::TESTNET_FAST);
    SelectParams(CBaseChainParams::MAIN);
    BOOST_CHECK_EQUAL(asked, 6);
    BOOST_CHECK_EQUAL(Params(CBaseChainParams::MAIN).GetConsensus().pqBonsaiHeight, NEVER);
}

// A custody key uses all 32 bits of the position; a regular key leaves the pruned bits zero. Spends by a custody
// key through the script path, at positions with bit 31 set and not set (the library's own row custody-high-position
// has no spend).
BOOST_AUTO_TEST_CASE(custody_positions_through_the_script_path)
{
    const bool built = pq::BonsaiBuilt();
    const unsigned int flags = BASE | SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON | SCRIPT_VERIFY_PQ_BONSAI;
    const uint32_t branch = 0x50515231;
    const CAmount amount = 7 * COIN;
    valtype seed(pq::BONSAI_SEED_SIZE);
    for (size_t i = 0; i < seed.size(); i++) seed[i] = (unsigned char)(0xc0 + i);
    int high = 0, low = 0;
    for (const pq::BonsaiMode mode : {pq::BonsaiMode::REGULAR, pq::BonsaiMode::CUSTODY}) {
        valtype pk;
        BOOST_REQUIRE(pq::BonsaiKeyGen(seed, mode, pk));
        const CScript script = PQPKH(BONSAI, pq::KeyHash(BONSAI, pk));
        const bool custody = mode == pq::BonsaiMode::CUSTODY;
        int highHere = 0, lowHere = 0;
        for (uint32_t lock = 1; lock <= 40 && (custody ? highHere < 2 || lowHere < 2 : lock <= 3); lock++) {
            CMutableTransaction m;
            m.fOverwintered = true;
            m.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
            m.nVersion = SAPLING_TX_VERSION;
            m.vin.assign(1, CTxIn(COutPoint(uint256S("c0"), 1), CScript(), 0xfffffffe));
            m.vout.push_back(CTxOut(amount - 1000, CScript() << OP_TRUE));
            m.nLockTime = lock;
            valtype sig;
            std::string error;
            uint256 digest;
            {
                const CTransaction unsignedTx(m);
                const PrecomputedTransactionData txdata(unsignedTx, {CTxOut(amount, script)});
                digest = SignatureHash(script, unsignedTx, 0, SIGHASH_ALL, amount, branch, txdata);
            }
            BOOST_REQUIRE_MESSAGE(pq::BonsaiSign(seed, mode, digest, sig, error), error);
            const uint32_t position = BonsaiPosition(pk, digest, sig);
            if (!custody) {
                BOOST_CHECK_MESSAGE((position & 0xFE008080) == 0, "a regular key at position " << position);
            } else {
                int& seen = (position >> 31) != 0 ? highHere : lowHere;
                if (seen >= 2) continue;
                seen++;
            }
            const auto verdict = [&](const valtype& with) {
                m.vin[0].scriptSig = PQScriptSig(with, SIGHASH_ALL, pk);
                const CTransaction tx(m);
                const PrecomputedTransactionData txdata(tx, {CTxOut(amount, script)});
                const TransactionSignatureChecker checker(&tx, txdata, 0, amount);
                ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
                VerifyScript(tx.vin[0].scriptSig, script, flags, checker, branch, &err);
                return Text(err);
            };
            BOOST_TEST_CONTEXT((custody ? "custody" : "regular") << " key, lock time " << lock << ", position " << position) {
                BOOST_CHECK_EQUAL(verdict(sig), built ? "" : SCHEME_TEXT);
                // The randomizer selects the position: one changed bit of it is another position and no signature.
                valtype other = sig;
                other[0] ^= 1;
                BOOST_CHECK_EQUAL(verdict(other), built ? ScriptErrorString(SCRIPT_ERR_EVAL_FALSE) : SCHEME_TEXT);
            }
        }
        if (custody) {
            high = highHere;
            low = lowHere;
        }
    }
    BOOST_CHECK_EQUAL(high, 2);
    BOOST_CHECK_EQUAL(low, 2);
}

// ---- src/fuzzing/PQBonsai: its seeds, each with the verdict of a node that has the scheme, and random inputs ----

namespace {

struct Seed {
    const char* name;
    valtype data;
    ScriptError err;   // in a node that has Bonsai
    bool valid;        // the check ran and pushed true
};

valtype Input(unsigned char flags, unsigned char scheme, unsigned char hashType, unsigned char more, const valtype& changes = {})
{
    valtype data{flags, scheme, hashType, more};
    data.insert(data.end(), changes.begin(), changes.end());
    return data;
}

std::vector<Seed> Seeds()
{
    const ScriptError OK = SCRIPT_ERR_OK;
    return {
        {"valid_all", Input(0, 3, 1, 0), OK, true},
        {"valid_none", Input(0, 3, 2, 0), OK, true},
        {"valid_single", Input(0, 3, 3, 0), OK, true},
        {"valid_all_anyonecanpay", Input(0, 3, 0x81, 0), OK, true},
        {"valid_strictenc", Input(4, 3, 1, 0), OK, true},
        {"valid_without_falcon_flag", Input(16, 3, 1, 0), OK, true},
        {"valid_item_below", Input(0, 3, 1, 2), OK, true},
        {"valid_scheme_as_data", Input(0, 3, 1, 1), OK, true},
        {"hash_type_4", Input(0, 3, 4, 0), OK, true},
        {"hash_type_4_strictenc", Input(4, 3, 4, 0), SCRIPT_ERR_SIG_HASHTYPE, false},
        {"hash_type_0_strictenc", Input(4, 3, 0, 0), SCRIPT_ERR_SIG_HASHTYPE, false},
        {"bonsai_flag_off", Input(1, 3, 1, 0), SCRIPT_ERR_PQ_SCHEME, false},
        {"pq_flag_off", Input(2, 3, 1, 0), SCRIPT_ERR_BAD_OPCODE, false},
        {"both_flags_off", Input(3, 3, 1, 0), SCRIPT_ERR_BAD_OPCODE, false},
        {"scheme_as_data_minimaldata", Input(8, 3, 1, 1), SCRIPT_ERR_MINIMALDATA, false},
        {"scheme_0", Input(0, 0, 1, 0), SCRIPT_ERR_PQ_SCHEME, false},
        {"scheme_1", Input(0, 1, 1, 0), SCRIPT_ERR_PQ_SIZE, false},
        {"scheme_2", Input(0, 2, 1, 0), SCRIPT_ERR_PQ_CHUNK, false},
        {"scheme_4", Input(0, 4, 1, 0), SCRIPT_ERR_PQ_SCHEME, false},
        {"scheme_empty", Input(0, 0xff, 1, 0), SCRIPT_ERR_PQ_SCHEME, false},
        {"scheme_two_bytes", Input(0, 3, 1, 0, {7, 0, 3}), SCRIPT_ERR_PQ_SCHEME, false},
        {"two_checks", Input(32, 3, 1, 0), SCRIPT_ERR_PQ_COUNT, false},
        {"not_executed", Input(64, 3, 1, 0), OK, false},
        {"not_executed_no_flags", Input(64 | 3, 3, 1, 0), OK, false},
        {"vault_branch", Input(128, 3, 1, 0), OK, false},
        {"signature_bit_first", Input(0, 3, 1, 0, {0, 0, 0}), OK, false},
        {"signature_bit_last_chunk", Input(0, 3, 1, 0, {0, 15, 1}), OK, false},
        {"key_bit", Input(0, 3, 1, 0, {0, 17, 0}), OK, false},
        {"key_bit_committed", Input(0, 3, 1, 0, {0, 17, 0, 5, 0, 3}), OK, false},
        {"key_hash_of_the_same_key", Input(0, 3, 1, 0, {5, 0, 3}), OK, true},
        {"key_hash_bit", Input(0, 3, 1, 0, {5, 9, 2}), OK, false},
        {"key_hash_31", Input(0, 3, 1, 0, {5, 0, 0}), SCRIPT_ERR_PQ_SIZE, false},
        {"key_hash_33", Input(0, 3, 1, 0, {5, 0, 1}), SCRIPT_ERR_PQ_SIZE, false},
        {"hash_type_changed", Input(0, 3, 1, 0, {6, 0, 2}), OK, false},
        {"chunk_0_short", Input(0, 3, 1, 0, {1, 0, 0xff}), SCRIPT_ERR_PQ_CHUNK, false},
        {"chunk_0_long", Input(0, 3, 1, 0, {1, 0, 1}), SCRIPT_ERR_PQ_CHUNK, false},
        {"chunk_15_short", Input(0, 3, 1, 0, {1, 15, 0xff}), SCRIPT_ERR_PQ_SIZE, false},
        {"chunk_15_long", Input(0, 3, 1, 0, {1, 15, 1}), SCRIPT_ERR_PQ_SIZE, false},
        {"key_short", Input(0, 3, 1, 0, {1, 17, 0xff}), SCRIPT_ERR_PQ_SIZE, false},
        {"key_long", Input(0, 3, 1, 0, {1, 17, 1}), SCRIPT_ERR_PQ_SIZE, false},
        {"chunk_3_left_out", Input(0, 3, 1, 0, {2, 3, 0}), SCRIPT_ERR_INVALID_STACK_OPERATION, false},
        {"chunk_3_twice", Input(0, 3, 1, 0, {3, 3, 0}), OK, false},
        {"signature_count_15", Input(0, 3, 1, 0, {4, 0, 15}), SCRIPT_ERR_PQ_SIZE, false},
        {"signature_count_17", Input(0, 3, 1, 0, {4, 0, 17}), SCRIPT_ERR_PQ_CHUNK, false},
        {"signature_count_0", Input(0, 3, 1, 0, {4, 0, 0}), SCRIPT_ERR_PQ_CHUNK, false},
        {"signature_count_empty", Input(0, 3, 1, 0, {4, 0, 0xff}), SCRIPT_ERR_PQ_CHUNK, false},
        {"key_count_2", Input(0, 3, 1, 0, {4, 1, 2}), SCRIPT_ERR_PQ_CHUNK, false},
        {"key_left_out", Input(0, 3, 1, 0, {2, 17, 0}), SCRIPT_ERR_PQ_CHUNK, false},
    };
}

} // namespace

BOOST_AUTO_TEST_CASE(fuzz_seeds)
{
    const bool built = pq::BonsaiBuilt();
    std::set<std::string> names;
    for (const Seed& seed : Seeds()) {
        BOOST_CHECK_MESSAGE(names.insert(seed.name).second, seed.name);
        if (const char* dir = std::getenv("PQ_BONSAI_CORPUS_WRITE")) {
            std::ofstream((std::string(dir) + "/" + seed.name + ".bin").c_str(), std::ios::binary).write((const char*)seed.data.data(), seed.data.size());
        }
        int rc = 1;
        pq_bonsai_fuzz::Outcome got;
        BOOST_REQUIRE_NO_THROW(rc = pq_bonsai_fuzz::Run(seed.data, &got));
        BOOST_CHECK_MESSAGE(rc == 0, seed.name << ": property " << -rc);
        // Without the scheme an executed check of scheme 3 stops at the scheme, where the opcode is known and the push minimal.
        const uint8_t f = seed.data[0];
        const bool reachesScheme3 = !built && !(f & 64) && !(f & 2) && seed.data[1] == 3 && seed.err != SCRIPT_ERR_MINIMALDATA &&
                                    std::string(seed.name) != "scheme_two_bytes";
        BOOST_CHECK_MESSAGE(got.err == (reachesScheme3 ? SCRIPT_ERR_PQ_SCHEME : seed.err), seed.name << ": " << ScriptErrorString(got.err));
        BOOST_CHECK_MESSAGE(got.valid == (built && seed.valid), seed.name);
    }
}

// Every file of input/ and crashes/, also those the weekly run adds (fuzz-*.bin, crash files): each holds the
// properties. The other files of input/ are the rows of Seeds(), name for name and byte for byte.
BOOST_AUTO_TEST_CASE(fuzz_corpus_files)
{
    const fs::path dir = CorpusDir();
    BOOST_REQUIRE_MESSAGE(!dir.empty(), "src/fuzzing/PQBonsai not found from " << fs::current_path().string() << ": set PQ_BONSAI_CORPUS");
    std::map<std::string, valtype> seeds, found;
    for (const Seed& seed : Seeds()) seeds[std::string(seed.name) + ".bin"] = seed.data;
    int ran = 0;
    for (const char* sub : {"input", "crashes"}) {
        BOOST_REQUIRE_MESSAGE(fs::is_directory(dir / sub), (dir / sub).string());
        for (fs::directory_iterator it(dir / sub), end; it != end; ++it) {
            const std::string name = it->path().filename().string();
            if (name == ".gitkeep" || !fs::is_regular_file(it->path())) continue;
            const valtype data = FileBytes(it->path());
            int rc = 1;
            BOOST_CHECK_NO_THROW(rc = pq_bonsai_fuzz::Run(data));
            BOOST_CHECK_MESSAGE(rc == 0, sub << "/" << name << ": property " << -rc);
            ran++;
            if (std::string(sub) == "input" && name.compare(0, 5, "fuzz-") != 0) found[name] = data;
        }
    }
    BOOST_CHECK_GE(ran, (int)seeds.size());
    for (const auto& s : seeds) BOOST_CHECK_MESSAGE(found.count(s.first) && found[s.first] == s.second, "input/" << s.first << " is not the row of Seeds()");
    for (const auto& f : found) BOOST_CHECK_MESSAGE(seeds.count(f.first), "input/" << f.first << " is no row of Seeds()");
}

BOOST_AUTO_TEST_CASE(fuzz_random_inputs)
{
    FastRandomContext rng(true);
    std::map<ScriptError, int> seen;
    int valid = 0;
    static const unsigned char types[] = {1, 2, 3, 0x81, 4, 0};
    for (int i = 0; i < 1500; i++) {
        // Mostly the valid spend with one or two changes; now and then any header. Few hash types: each costs the signer a signature.
        valtype data = Input(rng.randrange(6) ? 0 : 1 << rng.randrange(8), rng.randrange(25) ? 3 : rng.randrange(256),
                             rng.randrange(10) ? 1 : types[rng.randrange(6)], rng.randrange(8) ? 0 : rng.randrange(4));
        for (int edits = rng.randrange(4); edits > 0; edits--) {
            data.push_back(rng.randrange(8));
            data.push_back(rng.randrange(8) ? rng.randrange(19) : rng.randrange(256));
            data.push_back(rng.randrange(3) ? rng.randrange(256) : (rng.randrange(2) ? 1 : 0xff));
        }
        pq_bonsai_fuzz::Outcome got;
        const int rc = pq_bonsai_fuzz::Run(data, &got);
        BOOST_REQUIRE_MESSAGE(rc == 0, "property " << -rc << " for " << HexStr(data.begin(), data.end()));
        seen[got.err]++;
        valid += got.valid;
    }
    // Every error of the rule is reached, and in a node that has the scheme also valid spends.
    for (const ScriptError e : {SCRIPT_ERR_OK, SCRIPT_ERR_BAD_OPCODE, SCRIPT_ERR_PQ_SCHEME}) BOOST_CHECK_MESSAGE(seen[e] > 0, ScriptErrorString(e));
    if (pq::BonsaiBuilt()) {
        for (const ScriptError e : {SCRIPT_ERR_PQ_COUNT, SCRIPT_ERR_PQ_CHUNK, SCRIPT_ERR_PQ_SIZE, SCRIPT_ERR_INVALID_STACK_OPERATION, SCRIPT_ERR_SIG_HASHTYPE}) BOOST_CHECK_MESSAGE(seen[e] > 0, ScriptErrorString(e));
        BOOST_CHECK(valid > 50);
    } else {
        BOOST_CHECK_EQUAL(valid, 0);
    }
}

BOOST_AUTO_TEST_SUITE_END()
