// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef YCASH_YUGEN_VERIFYPOOL_H
#define YCASH_YUGEN_VERIFYPOOL_H

// The persistent verifier pool of yugen_checktransfer's proof checks (doc/yugen-bundler-first.md,
// "Admit first, verify behind"): -yugencheckworkers processes of `yugen-leafverify serve`, each with
// the wallet-proof setups built once, one request at a time each. Never used to connect a block or
// to admit a transaction to the mempool: those keep the one-shot helper (state.cpp RunHelper), except
// a bundle's check, which runs on the bundle workers (PoolBundle) when -yugenbundleworkers is set.

#include <cstdint>
#include <string>
#include <vector>

namespace yugen {

struct PoolAnswer {
    enum Kind { OK, REJECT, FAIL, BUSY } kind{FAIL};
    std::string line;    // the helper's answer line (OK: "ACCEPT"; REJECT: "REJECT <reason>"; FAIL: why)
    // A FAIL that is no verdict on the bytes (PoolBundle): the worker never ran the check (NOT_RUN) or
    // ran out of time (TIMEOUT), as the one-shot helper's faults (state.cpp HelperResult).
    enum Fault { NONE, NOT_RUN, TIMEOUT } fault{NONE};
};

//! Verifies the `verify` request `doc` (the one-shot helper's request JSON) on an idle worker, without
//! cs_main. BUSY when every worker is in use (the caller answers "busy", -25). A worker that times
//! out, dies or answers out of protocol is killed and restarted on its next use (FAIL).
PoolAnswer PoolVerify(const std::string& doc, int64_t timeoutSeconds);

//! PoolVerify with the request's byte fields (transfer, vout, proof_a, proof_b) sent raw after the line
//! (`serve`'s `verifybin`), not as hex: `head` is the `verify` request without those four fields. The
//! answer is the `verify` answer; a worker that answers a failure is restarted. Only `expect` is a pass: "ACCEPT",
//! or "ACCEPT a" / "ACCEPT b" for a `head` with "systems" "a" / "b" (one proof only).
PoolAnswer PoolVerifyBin(const std::string& head, const std::vector<unsigned char>& transfer, const std::vector<unsigned char>& vout,
                         const std::vector<unsigned char>& proofA, const std::vector<unsigned char>& proofB, int64_t timeoutSeconds,
                         const std::string& expect = "ACCEPT");

//! The configured number of workers (-yugencheckworkers, default DEFAULT_CHECK_WORKERS, 0 disables the pool).
int PoolWorkers();
static const int DEFAULT_CHECK_WORKERS = 2;

//! A bundle check (the one-shot helper's `bundle` request JSON) on a persistent bundle worker,
//! `yugen-leafverify serve --bplan <-yugenbplan>`, which loads System B's root verifier once instead
//! of running b2verify (and reloading its plan) per check. Waits up to `timeoutSeconds` for a free
//! worker. The answer line is the one-shot `bundle` output line: OK "ACCEPT <json>", REJECT
//! "REJECT <json>", anything else FAIL. A worker that times out, dies or answers out of protocol is
//! killed and restarted on its next use; that check is a FAIL, never a pass or a reject.
PoolAnswer PoolBundle(const std::string& doc, int64_t timeoutSeconds);

//! The configured number of bundle workers (-yugenbundleworkers, default DEFAULT_BUNDLE_WORKERS);
//! 0 keeps the one-shot helper (and b2verify) per bundle check.
int BundleWorkers();
static const int DEFAULT_BUNDLE_WORKERS = 0;

//! Init: starts the bundle workers on a thread the pool owns, so the first bundle check after a
//! start does not pay the plan load. A worker is held while it loads: a check meanwhile waits for it
//! up to its own timeout, then is a failure (never a pass). Returns at once.
void StartBundleWorkers();
//! Shutdown: stops and joins that thread, ends waits in flight (failures), and kills the workers.
void StopBundleWorkers();
//! Interrupt: ends waits in flight and refuses new checks (helper not run); StopBundleWorkers follows.
void InterruptBundleWorkers();


} // namespace yugen

#endif // YCASH_YUGEN_VERIFYPOOL_H
