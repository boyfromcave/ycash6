// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The feature functions of shared signatures, Falcon multisig and Bonsai with every feature switched on. test_pq_hooks
// links this file in place of the features' own object files, so that its tests see each hook being reached.
// It defines every function of script/pqshared.cpp, script/pqmultisig.cpp and crypto/pq/bonsai.cpp that another file calls: with one missing the linker takes
// the feature's own file as well and reports duplicate symbols. Add the missing one here.
// The same for policy/pqsharedpolicy.cpp and policy/pqmultisigpolicy.cpp: their two form tests are repeated here as
// they are written there, and the calls of policy/policy.cpp answer what a test sets.

#include "test/pq_hooks_forced.h"

#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "crypto/sha256.h"
#include "hash.h"
#include "policy/pqfeatures.h"
#include "policy/pqmultisigpolicy.h"
#include "policy/pqsharedpolicy.h"
#include "script/interpreter.h"
#include "script/pqmultisig.h"

#include <algorithm>
#include <stdexcept>

namespace forced {
std::vector<CTxOut> relaySpent;
bool sharedBuilt = true, multisigBuilt = true, bonsaiBuilt = true;
bool multisigFormsBuilt = true;
int prechecks = 0;
PQShareRole precheckRole = PQShareRole::NONE;
unsigned int precheckFlags = 0;
int multisigCalls = 0;
ScriptError multisigError = SCRIPT_ERR_OK;
size_t multisigStack = 0;
CScript multisigScript;
unsigned int multisigFlags = 0;
uint32_t multisigBranch = 0;
int bonsaiCalls = 0;
bool bonsaiOk = true;
int policyRolesCalls = 0;
std::vector<PQShareRole> policyRoles;
int multisigInputCalls = 0;
size_t multisigInputStack = 0;
bool multisigInputOk = true;
size_t multisigDustSize = 0;
unsigned int multisigOpcodeSigOps = 0;
unsigned int multisigInputSigOps = 0;
CScript multisigSigOpsScriptSig;
} // namespace forced

bool PQSharedBuilt() { return forced::sharedBuilt; }
bool PQMultisigBuilt() { return forced::multisigBuilt; }
bool PQMultisigFormsBuilt() { return forced::multisigFormsBuilt; }
void SetPQMultisigFormsBuiltForTest(bool built) { forced::multisigFormsBuilt = built; }

bool pq::BonsaiBuilt() { return forced::bonsaiBuilt; }

bool HasPQSharedGroup(const CTransaction& tx, const std::vector<CTxOut>& spent) { return PQSharedBuilt() && ComputePQShared(tx, spent); }
bool HasPQMultisigInput(const CTransaction& tx, const std::vector<CTxOut>& spent)
{
    return PQMultisigBuilt() && AnyInputOpcode(tx, spent, [](opcodetype op, opcodetype) { return op == OP_CHECKPQMULTISIG; });
}
std::vector<PQShareRole> PQSharedPolicyRoles(const CTransaction&, const CCoinsViewCache&)
{
    forced::policyRolesCalls++;
    return forced::policyRoles;
}
bool IsStandardPQMultisigInput(const std::vector<std::vector<unsigned char>>& stack)
{
    forced::multisigInputCalls++;
    forced::multisigInputStack = stack.size();
    return forced::multisigInputOk;
}
size_t PQMultisigDustInputSize() { return forced::multisigDustSize; }
unsigned int PQMultisigOpcodeSigOps() { return forced::multisigOpcodeSigOps; }
unsigned int PQMultisigInputSigOps(const CScript& scriptSig)
{
    forced::multisigSigOpsScriptSig = scriptSig;
    return forced::multisigInputSigOps;
}

std::optional<PQSharedData> ComputePQShared(const CTransaction& tx, const std::vector<CTxOut>& spent)
{
    forced::relaySpent = spent;
    if (tx.nLockTime != forced::GROUP_LOCKTIME || spent.size() != tx.vin.size()) return std::nullopt;
    PQSharedData d;
    d.roles.assign(tx.vin.size() + 1, PQShareRole::MEMBER);
    d.roles.pop_back();   // what it leaves behind makes a read past the end show
    d.roles[0] = PQShareRole::LEADER;
    d.hashSpentCoins = SerializeHash(spent);
    return d;
}

PQPrecheck PQSharedPrecheck(const CScript& scriptSig, const CScript&, unsigned int flags, PQShareRole role, ScriptError* serror)
{
    forced::prechecks++;
    forced::precheckRole = role;
    forced::precheckFlags = flags;
    if (!(flags & SCRIPT_VERIFY_PQ) || !scriptSig.empty()) return PQPrecheck::CONTINUE;
    if (role == PQShareRole::MEMBER) return PQPrecheck::ACCEPT;
    *serror = SCRIPT_ERR_PQ_SHARED;
    return PQPrecheck::REFUSE;
}

uint256 PQSharedDigest(const CTransaction& tx, const PrecomputedTransactionData& txdata, const CScript& groupScript, uint32_t consensusBranchId)
{
    if (!txdata.pqShared) throw std::logic_error("no shared signature group");
    CHashWriter ss(SER_GETHASH, 0);
    ss << tx.GetHash() << txdata.pqShared->hashSpentCoins << static_cast<const CScriptBase&>(groupScript) << consensusBranchId;
    return ss.GetHash();
}

bool EvalPQMultisig(std::vector<std::vector<unsigned char>>& stack, const CScript& script, unsigned int flags,
                    const BaseSignatureChecker&, uint32_t consensusBranchId, ScriptError* serror)
{
    forced::multisigCalls++;
    forced::multisigStack = stack.size();
    forced::multisigScript = script;
    forced::multisigFlags = flags;
    forced::multisigBranch = consensusBranchId;
    if (forced::multisigError != SCRIPT_ERR_OK) {
        *serror = forced::multisigError;
        return false;
    }
    stack.push_back({1});
    return true;
}

// The pure helpers of script/pqmultisig.cpp and policy/pqmultisigpolicy.cpp that the container code (pqmultisig_tx.cpp,
// rpc/pqmultisig.cpp) calls, as they are written there: no hook, so nothing for a test to set.
std::optional<PQMultisigPolicy> ParsePQMultisigPolicy(const std::vector<unsigned char>& policy)
{
    const size_t HASH = pq::KEYHASH_SIZE;
    if (policy.size() < 2 + HASH) return std::nullopt;
    const size_t k = policy[0], n = policy[1];
    if (n < 1 || n > MAX_PQ_MULTISIG_KEYS || k < 1 || k > n || policy.size() != 2 + HASH * n) return std::nullopt;
    PQMultisigPolicy out;
    out.k = k;
    for (size_t i = 0; i < n; i++) {
        const auto begin = policy.begin() + 2 + HASH * i;
        const uint256 hash(std::vector<unsigned char>(begin, begin + HASH));
        if (i > 0 && !(out.keyHashes.back() < hash)) return std::nullopt;
        out.keyHashes.push_back(hash);
    }
    return out;
}

uint256 PQMultisigPolicyHash(const std::vector<unsigned char>& policy)
{
    static const unsigned char TAG[] = {'Y', 'c', 'a', 's', 'h', 'P', 'Q', 'M', 'u', 'l', 't', 'i', 's', 'i', 'g', '1', pq::SCHEME_FN_DSA_512};
    uint256 hash;
    CSHA256().Write(TAG, sizeof(TAG)).Write(policy.data(), policy.size()).Finalize(hash.begin());
    return hash;
}

size_t PQMultisigSpendInputSize(size_t k, size_t n)
{
    if (k < 1 || k > n || n > MAX_PQ_MULTISIG_KEYS) return 0;
    const auto push = [](size_t size) { return size + (size < OP_PUSHDATA1 ? 1 : size <= 0xff ? 2 : 3); };
    size_t signer = 0;
    for (const size_t item : {pq::SigSize(pq::SCHEME_FN_DSA_512) + 1, pq::PubKeySize(pq::SCHEME_FN_DSA_512)}) {
        for (size_t left = item; left > 0; left -= std::min(left, pq::MAX_CHUNK))
            signer += push(std::min(left, pq::MAX_CHUNK));
    }
    const size_t ss = signer * k + push(2 + pq::KEYHASH_SIZE * n);
    return 40 + (ss > 252 ? 3 : 1) + ss;
}

bool pq::BonsaiVerify(const std::vector<unsigned char>&, const uint256&, const std::vector<unsigned char>&)
{
    forced::bonsaiCalls++;
    return forced::bonsaiOk;
}
bool pq::BonsaiKeyGen(const std::vector<unsigned char>&, BonsaiMode, std::vector<unsigned char>&) { return false; }
bool pq::BonsaiSign(const std::vector<unsigned char>&, BonsaiMode, const uint256&, std::vector<unsigned char>&, std::string&) { return false; }
