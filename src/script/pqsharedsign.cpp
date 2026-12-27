// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Signing of shared post-quantum signature groups (docs/plans/beta7/sections/shared-signatures.md §2.8). Wallet side:
// nothing here is read by a block or transaction verdict.

#include "script/pqsharedsign.h"

#include "crypto/pq/scheme.h"
#include "keystore.h"
#include "pqkey.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqshared.h"
#include "script/sign.h"
#include "serialize.h"
#include "version.h"

#include <map>
#include <stdexcept>

/** TX_PQPKH, `0x20 <keyHash:32> OP_n OP_CHECKPQSIG` with a plain scheme: the coins a group can hold (§2.1). */
static bool IsGroupCoin(const CScript& script)
{
    return script.size() == 35 && script[0] == pq::KEYHASH_SIZE && script[33] >= OP_1 && script[33] <= OP_16 &&
           pq::IsPlainScheme(script[33] - OP_1 + 1) && script[34] == OP_CHECKPQSIG;
}

/** The bytes of an input that carries a full signature of this scheme: outpoint, scriptSig with its length, sequence. */
static size_t FullPQInputBytes(uint8_t scheme)
{
    const size_t sigLen = pq::SigSize(scheme), pkLen = pq::PubKeySize(scheme);
    if (sigLen == 0 || pkLen == 0) return 0;
    CTxIn in;
    in.scriptSig = PQScriptSig(std::vector<unsigned char>(sigLen + 1), std::vector<unsigned char>(pkLen));
    return ::GetSerializeSize(in, SER_NETWORK, PROTOCOL_VERSION);
}

/** An input whose scriptSig is empty: outpoint 36, length 1, sequence 4. */
static const size_t MEMBER_INPUT_BYTES = 41;
/** As YecInputBytes (yellowback/txbuilder.h) and ZIP-317's P2PKH_STANDARD_INPUT_SIZE: any input that is not a PQ coin. */
static const size_t OTHER_INPUT_BYTES = 150;

size_t PQGroupInputBytes(const std::vector<CScript>& spentScripts)
{
    std::map<CScript, size_t> seen;
    size_t n = 0;
    for (const CScript& script : spentScripts) {
        if (!IsGroupCoin(script)) {
            n += OTHER_INPUT_BYTES;
            continue;
        }
        n += seen[script]++ == 0 ? FullPQInputBytes(script[33] - OP_1 + 1) : MEMBER_INPUT_BYTES;
    }
    return n;
}

bool SignPQSharedGroups(const CKeyStore& keystore, CMutableTransaction& mtx, const std::vector<CTxOut>& spent,
                        uint32_t consensusBranchId, unsigned int flags, std::vector<bool>& done, std::string& error)
{
    error.clear();
    if (spent.size() != mtx.vin.size()) {
        error = "shared signatures need the spent coin of every input";
        return false;
    }
    for (const CTxOut& coin : spent) {
        if (coin.IsNull()) {
            error = "shared signatures need the spent coin of every input";
            return false;
        }
    }
    if (!(flags & SCRIPT_VERIFY_PQ)) {
        error = "shared signatures need the post-quantum script rules (PQREADY) at the signing height";
        return false;
    }
    if (done.size() != mtx.vin.size()) done.resize(mtx.vin.size(), false);

    // The inputs of each address, in input order. An address with an input already done (signed, or a group the caller
    // keeps) is left out: sharing is all or nothing per address (§2.2).
    std::map<CScript, std::vector<size_t>> byScript;
    std::map<CScript, bool> touched;
    for (size_t i = 0; i < mtx.vin.size(); i++) {
        if (!IsGroupCoin(spent[i].scriptPubKey)) continue;
        byScript[spent[i].scriptPubKey].push_back(i);
        if (done[i]) touched[spent[i].scriptPubKey] = true;
    }
    struct Group { CScript script; std::vector<size_t> inputs; CPQKey key; };
    std::vector<Group> groups;
    for (const auto& [script, inputs] : byScript) {
        if (inputs.size() < 2 || touched.count(script)) continue;
        const uint8_t scheme = script[33] - OP_1 + 1;
        // A Bonsai group only where Bonsai is in force for the signing height; otherwise its inputs stay as they are.
        if (!PQKeyMaySignShared(scheme) || (scheme == pq::SCHEME_BONSAI && !(flags & SCRIPT_VERIFY_PQ_BONSAI))) continue;
        const CPQKeyID id(scheme, uint256(std::vector<unsigned char>(script.begin() + 1, script.begin() + 33)));
        Group g{script, inputs, CPQKey()};
        // A key this keystore does not hold is another signer's: its inputs are left as they are.
        if (!keystore.GetPQKey(id, g.key)) continue;
        if (g.key.GetID() != id) {
            error = "the keystore's post-quantum key does not match its address";
            return false;
        }
        groups.push_back(std::move(g));
    }
    if (groups.empty()) return true;

    // The message reads no scriptSig, but its group facts come from the shape: each leader non-empty, its members empty.
    CMutableTransaction shape(mtx);
    for (const Group& g : groups) {
        shape.vin[g.inputs[0]].scriptSig = CScript() << OP_0;
        for (size_t k = 1; k < g.inputs.size(); k++) shape.vin[g.inputs[k]].scriptSig.clear();
    }
    const CTransaction shapeTx(shape);
    const PrecomputedTransactionData shapeData(shapeTx, spent);
    if (!shapeData.pqShared) {
        error = "this transaction cannot carry shared signatures (a v4 Sapling or Yugen transaction can)";
        return false;
    }

    std::vector<CScript> scriptSigs;
    for (const Group& g : groups) {
        if (shapeData.pqShared->roles[g.inputs[0]] != PQShareRole::LEADER) {
            error = "a shared signature group could not be formed";
            return false;
        }
        uint256 digest;
        try {
            digest = PQSharedDigest(shapeTx, shapeData, g.script, consensusBranchId);
        } catch (const std::logic_error&) {
            error = "a shared signature group could not be formed";
            return false;
        }
        std::vector<unsigned char> sig;
        std::string signError;
        // One signature per group: a Bonsai key counts it once, stored before the signature exists (CPQKey::Sign).
        if (!g.key.SignShared(digest, sig, signError)) {
            error = signError.empty() ? "failed to make a shared post-quantum signature" : signError;
            return false;
        }
        sig.push_back(SIGHASH_PQ_SHARED);
        scriptSigs.push_back(PQScriptSig(sig, g.key.PubKey()));
    }

    CMutableTransaction signedTx(mtx);
    for (size_t j = 0; j < groups.size(); j++) {
        signedTx.vin[groups[j].inputs[0]].scriptSig = scriptSigs[j];
        for (size_t k = 1; k < groups[j].inputs.size(); k++) signedTx.vin[groups[j].inputs[k]].scriptSig.clear();
    }

    // Verify every input of every group in the finished form, with new precomputed data.
    const CTransaction signedConst(signedTx);
    const PrecomputedTransactionData signedData(signedConst, spent);
    for (const Group& g : groups) {
        for (size_t i : g.inputs) {
            ScriptError serror = SCRIPT_ERR_OK;
            if (!VerifyScript(signedTx.vin[i].scriptSig, spent[i].scriptPubKey, flags,
                              TransactionSignatureChecker(&signedConst, signedData, i, spent[i].nValue), consensusBranchId, &serror)) {
                error = std::string("a shared signature does not verify: ") + ScriptErrorString(serror);
                return false;
            }
        }
    }

    mtx = signedTx;
    for (const Group& g : groups)
        for (size_t i : g.inputs) done[i] = true;
    return true;
}
