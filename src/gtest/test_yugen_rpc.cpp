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
#include "test/data/yugen_rpc_decode.json.h"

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
