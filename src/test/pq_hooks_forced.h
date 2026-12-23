// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// What test/pq_hooks_forced.cpp's feature functions were handed, and what they answer.

#ifndef YCASH_TEST_PQ_HOOKS_FORCED_H
#define YCASH_TEST_PQ_HOOKS_FORCED_H

#include "primitives/transaction.h"
#include "script/pqshared.h"

#include <vector>

namespace forced {

/** Of a transaction with this lock time (and final sequences) HasPQSharedGroup says yes. */
static const uint32_t RELAY_GROUP_LOCKTIME = 90;
/** Of one with this lock time ComputePQShared makes a group: the first input LEADER, the others MEMBER. */
static const uint32_t GROUP_LOCKTIME = 91;

extern std::vector<CTxOut> relaySpent;          // the coins HasPQSharedGroup was last handed
extern bool multisigInput;                      // HasPQMultisigInput's answer

extern int prechecks;
extern PQShareRole precheckRole;
extern unsigned int precheckFlags;

extern int multisigCalls;
extern ScriptError multisigError;               // EvalPQMultisig's answer: SCRIPT_ERR_OK pushes true
extern size_t multisigStack;
extern CScript multisigScript;
extern unsigned int multisigFlags;
extern uint32_t multisigBranch;

extern int bonsaiCalls;
extern bool bonsaiOk;                           // BonsaiVerify's answer

} // namespace forced

#endif // YCASH_TEST_PQ_HOOKS_FORCED_H
