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

extern bool sharedBuilt, multisigBuilt, bonsaiBuilt;   // the answers of the three Built functions
extern bool multisigFormsBuilt;                         // PQMultisigFormsBuilt's answer
/** Of a transaction with this lock time ComputePQShared makes a group: the first input LEADER, the others MEMBER. */
static const uint32_t GROUP_LOCKTIME = 91;

extern std::vector<CTxOut> relaySpent;          // the coins ComputePQShared was last handed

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

// The calls of policy/policy.cpp into policy/pqsharedpolicy.cpp and policy/pqmultisigpolicy.cpp.
extern int policyRolesCalls;
extern std::vector<PQShareRole> policyRoles;    // PQSharedPolicyRoles' answer
extern int multisigInputCalls;
extern size_t multisigInputStack;               // the pushes IsStandardPQMultisigInput was last handed
extern bool multisigInputOk;                    // its answer
extern size_t multisigDustSize;                 // PQMultisigDustInputSize's answer
extern unsigned int multisigOpcodeSigOps;       // PQMultisigOpcodeSigOps' answer
extern unsigned int multisigInputSigOps;        // PQMultisigInputSigOps' answer
extern CScript multisigSigOpsScriptSig;         // the scriptSig it was last handed

} // namespace forced

#endif // YCASH_TEST_PQ_HOOKS_FORCED_H
