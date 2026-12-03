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
#include "gtest/json_test_vectors.h"
#include "primitives/transaction.h"
#include "rpc/yugen_json.h"
#include "test/data/yugen_rpc_decode.json.h"

#include <univalue.h>

TEST(YugenRpc, DecodeVector) {
    SelectParams(CBaseChainParams::REGTEST);
    UniValue cases = read_json(std::string(json_tests::yugen_rpc_decode,
                                           json_tests::yugen_rpc_decode + sizeof(json_tests::yugen_rpc_decode)));
    ASSERT_GE(cases.size(), 6u);
    for (size_t i = 0; i < cases.size(); i++) {
        const UniValue& c = cases[i];
        const std::string name = c["name"].get_str();
        ASSERT_EQ(c["network"].get_str(), "regtest");
        CTransaction tx;
        ASSERT_NO_THROW(DecodeHexTx(tx, c["hex"].get_str())) << name;
        UniValue got = YugenTxToJSON(tx, -1, false, false);
        UniValue want = c["yugen"];
        // Compare as written: the same keys in the same order, and the same values.
        EXPECT_EQ(got.write(), want.write()) << name;
    }
}
