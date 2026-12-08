// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef YCASH_YUGEN_VERIFYPOOL_H
#define YCASH_YUGEN_VERIFYPOOL_H

// The persistent verifier pool of yugen_checktransfer's proof checks (doc/yugen-bundler-first.md,
// "Admit first, verify behind"): -yugencheckworkers processes of `yugen-leafverify serve`, each with
// the wallet-proof setups built once, one request at a time each. Never used to connect a block or
// to admit a transaction to the mempool: those keep the one-shot helper (state.cpp RunHelper).

#include <cstdint>
#include <string>

namespace yugen {

struct PoolAnswer {
    enum Kind { OK, REJECT, FAIL, BUSY } kind{FAIL};
    std::string line;    // the helper's answer line (OK: "ACCEPT"; REJECT: "REJECT <reason>"; FAIL: why)
};

//! Verifies the `verify` request `doc` (the one-shot helper's request JSON) on an idle worker, without
//! cs_main. BUSY when every worker is in use (the caller answers "busy", -25). A worker that times
//! out, dies or answers out of protocol is killed and restarted on its next use (FAIL).
PoolAnswer PoolVerify(const std::string& doc, int64_t timeoutSeconds);

//! The configured number of workers (-yugencheckworkers, default DEFAULT_CHECK_WORKERS, 0 disables the pool).
int PoolWorkers();
static const int DEFAULT_CHECK_WORKERS = 2;

} // namespace yugen

#endif // YCASH_YUGEN_VERIFYPOOL_H
