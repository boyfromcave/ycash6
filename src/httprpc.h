// Copyright (c) 2015 The Bitcoin Core developers
// Copyright (c) 2017-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_HTTPRPC_H
#define BITCOIN_HTTPRPC_H

#include <string>
#include <map>

class HTTPRequest;

/** Start HTTP RPC subsystem.
 * Precondition; HTTP and RPC has been started.
 */
bool StartHTTPRPC();
/** Interrupt HTTP RPC subsystem.
 */
void InterruptHTTPRPC();
/** Stop HTTP RPC subsystem.
 * Precondition; HTTP and RPC has been stopped.
 */
void StopHTTPRPC();

/** Start HTTP REST subsystem.
 * Precondition; HTTP and RPC has been started.
 */
bool StartREST();
/** Interrupt RPC REST subsystem.
 */
void InterruptREST();
/** Stop HTTP REST subsystem.
 * Precondition; HTTP and RPC has been stopped.
 */
void StopREST();

/** doc/yugen-bundler-first.md rule 4: a per-call RPC credential (valid while that engine call runs) ("user:password") the wallet hands its Yugen engine
 *  for one call (wallet/yugenaccount.cpp), accepted until it is removed. */
void AddYugenEngineCredential(const std::string& userColonPass);
void RemoveYugenEngineCredential(const std::string& userColonPass);
/** True while this thread serves an RPC request authorised by such a credential (the Yugen engine's). */
bool IsYugenEngineRequest();

#endif
