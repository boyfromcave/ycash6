// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The feature functions of shared signatures, Falcon multisig and Bonsai with every feature switched on. test_pq_hooks
// links this file in place of the features' own object files, so that its tests see each hook being reached.
// It defines every function of script/pqshared.cpp, script/pqmultisig.cpp, crypto/pq/bonsai.cpp,
// policy/pqsharedpolicy.cpp and policy/pqmultisigpolicy.cpp that another file calls: with one missing the linker takes
// the feature's own file as well and reports duplicate symbols. Add the missing one here.

#include "test/pq_hooks_forced.h"

#include "crypto/pq/bonsai.h"
#include "hash.h"
#include "policy/pqmultisigpolicy.h"
#include "policy/pqsharedpolicy.h"
#include "script/interpreter.h"
#include "script/pqmultisig.h"

#include <stdexcept>

namespace forced {
std::vector<CTxOut> relaySpent;
bool multisigInput = false;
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
} // namespace forced

bool PQSharedBuilt() { return true; }
bool PQMultisigBuilt() { return true; }
bool pq::BonsaiBuilt() { return true; }

std::optional<PQSharedData> ComputePQShared(const CTransaction& tx, const std::vector<CTxOut>& spent)
{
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

bool pq::BonsaiVerify(const std::vector<unsigned char>&, const uint256&, const std::vector<unsigned char>&)
{
    forced::bonsaiCalls++;
    return forced::bonsaiOk;
}
bool pq::BonsaiKeyGen(const std::vector<unsigned char>&, BonsaiMode, std::vector<unsigned char>&) { return false; }
bool pq::BonsaiSign(const std::vector<unsigned char>&, BonsaiMode, const uint256&, std::vector<unsigned char>&, std::string&) { return false; }

bool HasPQSharedGroup(const CTransaction& tx, const std::vector<CTxOut>& spent)
{
    forced::relaySpent = spent;
    return tx.nLockTime == forced::RELAY_GROUP_LOCKTIME;
}
bool HasPQMultisigInput(const std::vector<CTxOut>&) { return forced::multisigInput; }
