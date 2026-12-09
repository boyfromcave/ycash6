// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The read-only `yugen` object of a verbose Yugen transaction (doc/yugen-node.md, Y-RPC-TX): the
// bytes-only reading (decoderawtransaction) of each transaction in the shared vector
// src/test/data/yugen_rpc_decode.json, which kogany checks byte-identical
// (testdata/yugen/rpc/yugen_rpc_decode.json) and which agrees with the explorer's decoder.

#include <gtest/gtest.h>

#include "chainparams.h"
#include "core_io.h"
#include "uint256.h"
#include "gtest/json_test_vectors.h"
#include "primitives/transaction.h"
#include "rpc/yugen_json.h"
#include "primitives/yugen.h"
#include "yugen/state.h"
#include "test/data/yugen_rpc_decode.json.h"

#include "crypto/sha256.h"
#include "fs.h"
#include "streams.h"
#include "util/strencodings.h"
#include "util/system.h"
#include "version.h"

#include <fstream>
#include <sys/stat.h>
#include <univalue.h>

static YugenTxContext Context(const UniValue& c)
{
    YugenTxContext ctx;
    const UniValue& x = c["context"];
    if (x.isNull()) return ctx;
    ctx.activation = x["activation"].get_int();
    ctx.at = x["at"].get_int();
    if (x["mask"].isArray()) {
        std::vector<bool> m;
        for (const auto& b : x["mask"].getValues()) m.push_back(b.get_bool());
        ctx.mask = m;
    }
    if (x["statement"].isStr()) ctx.statement = x["statement"].get_str();
    if (x["proofs"].isArray()) ctx.proofs = std::make_pair((size_t)x["proofs"][0].get_int64(), (size_t)x["proofs"][1].get_int64());
    if (x["coins"].isArray())
        for (const auto& coin : x["coins"].getValues())
            ctx.coins[{uint256S(coin["txid"].get_str()), (uint32_t)coin["vout"].get_int()}] =
                {coin["address"].isStr() ? coin["address"].get_str() : "", coin["value_zat"].get_int64()};
    return ctx;
}

// Each case: the object from the bytes and, where the case has one, a context (a mined bundle with a
// partial applied mask, its statement, proofs and a deposited coin; a mined leaf). An invalid field's
// reason is each node's own text, so only its kind and size are compared.
TEST(YugenRpc, DecodeVector) {
    SelectParams(CBaseChainParams::REGTEST);
    UniValue cases = read_json(std::string(json_tests::yugen_rpc_decode,
                                           json_tests::yugen_rpc_decode + sizeof(json_tests::yugen_rpc_decode)));
    ASSERT_GE(cases.size(), 9u);
    for (size_t i = 0; i < cases.size(); i++) {
        const UniValue& c = cases[i];
        const std::string name = c["name"].get_str();
        ASSERT_EQ(c["network"].get_str(), "regtest");
        CTransaction tx;
        ASSERT_NO_THROW(DecodeHexTx(tx, c["hex"].get_str())) << name;
        UniValue got = YugenTxToJSONCore(tx, Context(c));
        UniValue want = c["yugen"];
        if (want["kind"].get_str() == "invalid") {
            EXPECT_EQ(got["kind"].get_str(), "invalid") << name;
            EXPECT_EQ(got["field_bytes"].get_int64(), want["field_bytes"].get_int64()) << name;
            continue;
        }
        // Compare as written: the same keys in the same order, and the same values.
        EXPECT_EQ(got.write(), want.write()) << name;
    }
}

// yugen_checktransfer "txfile": a transaction by plain file name inside -yugencheckdir, with its SHA-256.
// Every bad name, a missing, linked or changed file, or no directory is a refusal before any check.
UniValue yugen_checktransfer(const UniValue& params, bool fHelp);

TEST(YugenRpc, CheckTransferFile) {
    auto msg = [](const UniValue& req) {
        UniValue p(UniValue::VARR);
        p.push_back(req);
        try { yugen_checktransfer(p, false); } catch (const UniValue& e) { return e["message"].get_str(); }
        return std::string("no error");
    };
    CMutableTransaction m;   // a valid transaction that is not a Yugen leaf
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << m;
    const std::vector<unsigned char> raw(ss.begin(), ss.end());
    unsigned char h[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(raw.data(), raw.size()).Finalize(h);
    const std::string sha = HexStr(h, h + sizeof(h));
    const fs::path dir = fs::temp_directory_path() / fs::unique_path();
    fs::create_directories(dir);
    { std::ofstream o((dir / "t1.bin").string(), std::ios::binary); o.write((const char*)raw.data(), raw.size()); }
    fs::create_symlink(dir / "t1.bin", dir / "link.bin");
    auto req = [&](const std::string& name, const std::string& digest) {
        UniValue r(UniValue::VOBJ);
        r.pushKV("txfile", name);
        r.pushKV("sha256", digest);
        r.pushKV("route", "leaf");
        return r;
    };
    EXPECT_NE(msg(req("t1.bin", sha)).find("-yugencheckdir is not set"), std::string::npos);
    mapArgs["-yugencheckdir"] = dir.string();
    EXPECT_EQ(msg(req("t1.bin", sha)), "malformed: not a Yugen leaf transaction");   // read, hashed and decoded
    std::string upper = sha;
    for (char& c : upper) c = toupper(c);
    EXPECT_EQ(msg(req("t1.bin", upper)), "malformed: not a Yugen leaf transaction");
    mkfifo((dir / "fifo.bin").string().c_str(), 0600);
    EXPECT_NE(msg(req("fifo.bin", sha)).find("not a regular file"), std::string::npos);   // never blocks
    EXPECT_NE(msg(req("../t1.bin", sha)).find("not a plain file name"), std::string::npos);
    EXPECT_NE(msg(req(".t1", sha)).find("not a plain file name"), std::string::npos);
    EXPECT_NE(msg(req("missing.bin", sha)).find("cannot open"), std::string::npos);
    EXPECT_NE(msg(req("link.bin", sha)).find("cannot open"), std::string::npos);
    EXPECT_NE(msg(req("t1.bin", std::string(64, '0'))).find("sha256 differs"), std::string::npos);
    EXPECT_NE(msg(req("t1.bin", "zz")).find("sha256: 64 hex digits"), std::string::npos);
    UniValue both = req("t1.bin", sha);
    both.pushKV("tx", HexStr(raw));
    EXPECT_NE(msg(both).find("txfile and sha256"), std::string::npos);
    { std::ofstream o((dir / "t1.bin").string(), std::ios::binary | std::ios::app); o.put('\0'); }   // changed
    EXPECT_NE(msg(req("t1.bin", sha)).find("malformed"), std::string::npos);
    mapArgs.erase("-yugencheckdir");
    boost::system::error_code ec;
    fs::remove_all(dir, ec);
}

// The binding of a yugen_checktransfer pass: two passes on other proofs (same txid) or at another tip differ.
void PushCheckBinding(UniValue& o, const yugen::LeafProofRequest& r, const CTransaction& tx, bool a, bool b,
                      int tipHeight, const uint256& tipHash);

TEST(YugenRpc, CheckBindingDistinguishesPasses) {
    CMutableTransaction m;
    m.fOverwintered = true;
    m.nVersion = SAPLING_TX_VERSION;
    m.nVersionGroupId = YUGEN_VERSION_GROUP_ID;
    m.yugen.transfer = {0x00, 0x87, 0x41};
    m.yugen.proofA = {0xaa};
    m.yugen.proofB = {0xbb};
    const CTransaction tx(m);
    m.yugen.proofB = {0xbc};
    const CTransaction other(m);   // other proof B bytes: the same txid
    ASSERT_EQ(tx.GetHash(), other.GetHash());
    yugen::LeafProofRequest r;
    r.txid = tx.GetHash();
    r.anchorHeight = 512;
    r.regRoot = std::string(96, 'f');
    auto bind = [&](const CTransaction& t, bool a, bool b, int th, const uint256& hh) {
        UniValue o(UniValue::VOBJ);
        PushCheckBinding(o, r, t, a, b, th, hh);
        return o;
    };
    const uint256 tipA = uint256S("01"), tipB = uint256S("02");
    UniValue pa = bind(tx, true, false, 600, tipA);
    UniValue pb = bind(tx, false, true, 600, tipA);
    EXPECT_EQ(pa["txid"].get_str(), tx.GetHash().GetHex());
    EXPECT_EQ(pa["anchor_height"].get_int(), 512);
    EXPECT_EQ(pa["reg_root"].get_str(), r.regRoot);
    EXPECT_TRUE(pa["proof_sha256"]["b"].isNull());
    EXPECT_EQ(pa["proof_sha256"]["a"].get_str().size(), 64u);
    EXPECT_EQ(pb["tip_hash"].get_str(), pa["tip_hash"].get_str());   // a combinable pair
    // Another tip: tip_height or tip_hash differ.
    UniValue later = bind(tx, false, true, 601, tipB);
    EXPECT_NE(later["tip_height"].get_int(), pa["tip_height"].get_int());
    EXPECT_NE(later["tip_hash"].get_str(), pa["tip_hash"].get_str());
    UniValue reorg = bind(tx, false, true, 600, tipB);
    EXPECT_NE(reorg["tip_hash"].get_str(), pa["tip_hash"].get_str());
    // Other bytes under the same txid: proof_sha256 differs.
    UniValue swapped = bind(other, false, true, 600, tipA);
    EXPECT_EQ(swapped["txid"].get_str(), pb["txid"].get_str());
    EXPECT_NE(swapped["proof_sha256"]["b"].get_str(), pb["proof_sha256"]["b"].get_str());
    UniValue both = bind(tx, true, true, 600, tipA);
    EXPECT_EQ(both["proof_sha256"]["a"].get_str(), pa["proof_sha256"]["a"].get_str());
    EXPECT_EQ(both["proof_sha256"]["b"].get_str(), pb["proof_sha256"]["b"].get_str());
}
