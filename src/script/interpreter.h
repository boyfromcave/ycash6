// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2016-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_SCRIPT_INTERPRETER_H
#define BITCOIN_SCRIPT_INTERPRETER_H

#include "script_error.h"
#include "primitives/transaction.h"
#include "script/pqshared.h"

#include <rust/transaction.h>

#include <optional>
#include <vector>
#include <stdint.h>
#include <string>
#include <climits>

class CPubKey;
class CScript;
class CTransaction;
class uint256;

/** Special case nIn for signing JoinSplits. */
const unsigned int NOT_AN_INPUT = UINT_MAX;

/** Signature hash types/flags */
enum
{
    SIGHASH_ALL = 1,
    SIGHASH_NONE = 2,
    SIGHASH_SINGLE = 3,
    SIGHASH_ANYONECANPAY = 0x80,
};

/** Script verification flags */
enum
{
    SCRIPT_VERIFY_NONE      = 0,

    // Evaluate P2SH subscripts (softfork safe, BIP16).
    SCRIPT_VERIFY_P2SH      = (1U << 0),

    // Passing a non-strict-DER signature or one with undefined hashtype to a checksig operation causes script failure.
    // Evaluating a pubkey that is not (0x04 + 64 bytes) or (0x02 or 0x03 + 32 bytes) by checksig causes script failure.
    // (softfork safe, but not used or intended as a consensus rule).
    SCRIPT_VERIFY_STRICTENC = (1U << 1),

    // Passing a non-strict-DER signature to a checksig operation causes script failure (softfork safe, BIP62 rule 1)
    // In Zcash this is required, and validation of non-strict-DER signatures is not implemented.
    //SCRIPT_VERIFY_DERSIG    = (1U << 2),

    // Passing a non-strict-DER signature or one with S > order/2 to a checksig operation causes script failure
    // (softfork safe, BIP62 rule 5).
    SCRIPT_VERIFY_LOW_S     = (1U << 3),

    // verify dummy stack item consumed by CHECKMULTISIG is of zero-length (softfork safe, BIP62 rule 7).
    SCRIPT_VERIFY_NULLDUMMY = (1U << 4),

    // Using a non-push operator in the scriptSig causes script failure (softfork safe, BIP62 rule 2).
    SCRIPT_VERIFY_SIGPUSHONLY = (1U << 5),

    // Require minimal encodings for all push operations (OP_0... OP_16, OP_1NEGATE where possible, direct
    // pushes up to 75 bytes, OP_PUSHDATA up to 255 bytes, OP_PUSHDATA2 for anything larger). Evaluating
    // any other push causes the script to fail (BIP62 rule 3).
    // In addition, whenever a stack element is interpreted as a number, it must be of minimal length (BIP62 rule 4).
    // (softfork safe)
    SCRIPT_VERIFY_MINIMALDATA = (1U << 6),

    // Discourage use of NOPs reserved for upgrades (NOP1-10)
    //
    // Provided so that nodes can avoid accepting or mining transactions
    // containing executed NOP's whose meaning may change after a soft-fork,
    // thus rendering the script invalid; with this flag set executing
    // discouraged NOPs fails the script. This verification flag will never be
    // a mandatory flag applied to scripts in a block. NOPs that are not
    // executed, e.g.  within an unexecuted IF ENDIF block, are *not* rejected.
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS  = (1U << 7),

    // Require that only a single stack element remains after evaluation. This changes the success criterion from
    // "At least one stack element must remain, and when interpreted as a boolean, it must be true" to
    // "Exactly one stack element must remain, and when interpreted as a boolean, it must be true".
    // (softfork safe, BIP62 rule 6)
    // Note: CLEANSTACK should never be used without P2SH.
    SCRIPT_VERIFY_CLEANSTACK = (1U << 8),

    // Verify CHECKLOCKTIMEVERIFY
    //
    // See BIP65 for details.
    SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY = (1U << 9),

    // Verify CHECKSEQUENCEVERIFY (OP_NOP3)
    //
    // See BIP112 for details. Ycash enforces it from UPGRADE_VAULT, height-based only
    // (docs/plans/yellowback-upgrade-plan.md §15.2).
    SCRIPT_VERIFY_CHECKSEQUENCEVERIFY = (1U << 10),

    // Evaluate OP_CHECKSETSIG (0xc0) and OP_CHECKSETDORMANT (0xc1), the vault primitive's
    // opcodes (UPGRADE_VAULT, plan §15.2). Without it both are SCRIPT_ERR_BAD_OPCODE.
    SCRIPT_VERIFY_VAULT = (1U << 11),

    // Admit OP_CHECKPQSIG scheme 0x02 (FN-DSA-512). Set only beside SCRIPT_VERIFY_PQ and only
    // from the network's pqFalconHeight (IsPQFalconActive) (docs/plans/yellowback-quantum-plan.md §4.1, §4.8);
    // without it scheme 0x02 is SCRIPT_ERR_PQ_SCHEME.
    SCRIPT_VERIFY_PQ_FALCON = (1U << 12),

    // Evaluate OP_CHECKPQSIG (0xc2), from UPGRADE_PQREADY. Without it the opcode is
    // SCRIPT_ERR_BAD_OPCODE; SCRIPT_VERIFY_VAULT does not admit it. Vault requires PQREADY (init.cpp),
    // so in every schedule a node accepts a height's flags carry this one wherever they carry
    // SCRIPT_VERIFY_VAULT; GetVaultScriptFlags sets the two independently.
    SCRIPT_VERIFY_PQ = (1U << 13),

    // Admit OP_CHECKPQSIG scheme 0x03 (Bonsai). Set only beside SCRIPT_VERIFY_PQ and only from the network's
    // pqBonsaiHeight (IsPQBonsaiActive; quantum spec 2.1a);
    // without it scheme 0x03 is SCRIPT_ERR_PQ_SCHEME.
    SCRIPT_VERIFY_PQ_BONSAI = (1U << 14),
};

bool CheckSignatureEncoding(const std::vector<unsigned char> &vchSig, unsigned int flags, ScriptError* serror);

struct PrecomputedTransactionData
{
    uint256 hashPrevouts, hashSequence, hashOutputs, hashJoinSplits, hashShieldedSpends, hashShieldedOutputs;
    /** Precomputed transaction parts. */
    std::unique_ptr<PrecomputedTxParts, decltype(&zcash_transaction_precomputed_free)> preTx;
    /** The groups of shared post-quantum signatures, nothing if `tx` has none (script/pqshared.h). */
    std::optional<PQSharedData> pqShared;

    PrecomputedTransactionData(
        const CTransaction& tx,
        const std::vector<CTxOut>& allPrevOutputs);

    PrecomputedTransactionData(
        const CTransaction& tx,
        const unsigned char* allPrevOutputs,
        size_t allPrevOutputsLen);

private:
    void SetPrecomputed(
        const CTransaction& tx,
        const unsigned char* allPrevOutputs,
        size_t allPrevOutputsLen);
};

enum SigVersion
{
    SIGVERSION_SPROUT = 0,
    SIGVERSION_OVERWINTER = 1,
    SIGVERSION_SAPLING = 2,
    SIGVERSION_ZIP244 = 3,
};

uint256 SignatureHash(
    const CScript &scriptCode,
    const CTransaction& txTo,
    unsigned int nIn,
    int nHashType,
    const CAmount& amount,
    uint32_t consensusBranchId,
    const PrecomputedTransactionData& txdata);

class BaseSignatureChecker
{
public:
    virtual bool CheckSig(
        const std::vector<unsigned char>& scriptSig,
        const std::vector<unsigned char>& vchPubKey,
        const CScript& scriptCode,
        uint32_t consensusBranchId) const
    {
        return false;
    }

    virtual bool CheckLockTime(const CScriptNum& nLockTime) const
    {
         return false;
    }

    // BIP112 (OP_CHECKSEQUENCEVERIFY).
    virtual bool CheckSequence(const CScriptNum& nSequence) const
    {
         return false;
    }

    // The vault primitive (plan §15.2). The defaults fail: only vault::SetSigChecker, which
    // holds a set-state snapshot, can satisfy OP_CHECKSETSIG.

    // The number of signatures `role` (1 unlock, 2 cancel) of set `setId` requires, or
    // nullopt if the set is unknown.
    virtual std::optional<int> SetThreshold(const uint256& setId, uint8_t role) const
    {
        return std::nullopt;
    }

    // True iff `sigs` are 65-byte recoverable signatures by distinct current members of
    // `setId` over the set-signature message for `role` and this input.
    virtual bool CheckSetSigs(
        const uint256& setId,
        uint8_t role,
        const std::vector<std::vector<unsigned char>>& sigs,
        const CScript& scriptCode,
        uint32_t consensusBranchId) const
    {
        return false;
    }

    // True iff `setId` is released (dormant, wound down, or unknown) at the spending height.
    virtual bool IsSetReleased(const uint256& setId) const
    {
        return false;
    }

    // OP_CHECKPQSIG (docs/plans/yellowback-quantum-plan.md §4.2): true iff `vchSig` (the scheme's
    // signature followed by one hashtype byte) verifies under `scheme` and `vchPubKey` over
    // SignatureHash(scriptCode, tx, nIn, hashtype, amount, consensusBranchId). The interpreter has
    // already checked the scheme, the sizes and the key hash.
    virtual bool CheckPQSig(
        uint8_t scheme,
        const std::vector<unsigned char>& vchSig,
        const std::vector<unsigned char>& vchPubKey,
        const CScript& scriptCode,
        uint32_t consensusBranchId) const
    {
        return false;
    }

    // The input's role in a shared post-quantum signature (script/pqshared.h).
    virtual PQShareRole PQShare() const
    {
        return PQShareRole::NONE;
    }

    virtual ~BaseSignatureChecker() {}
};

class TransactionSignatureChecker : public BaseSignatureChecker
{
private:
    const CTransaction* txTo;
    unsigned int nIn;
    const CAmount amount;
    const PrecomputedTransactionData& txdata;

protected:
    virtual bool VerifySignature(const std::vector<unsigned char>& vchSig, const CPubKey& vchPubKey, const uint256& sighash) const;
    // pq::Verify(scheme, vchPubKey, vchSig, sighash) for CheckPQSig (vchSig without the hashtype
    // byte); virtual so that CachingTransactionSignatureChecker can memoize it, as VerifySignature.
    virtual bool VerifyPQSignature(uint8_t scheme, const std::vector<unsigned char>& vchSig, const std::vector<unsigned char>& vchPubKey, const uint256& sighash) const;

public:
    TransactionSignatureChecker(const CTransaction* txToIn, const PrecomputedTransactionData& txdataIn, unsigned int nInIn, const CAmount& amountIn) : txTo(txToIn), nIn(nInIn), amount(amountIn), txdata(txdataIn) {}
    bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, uint32_t consensusBranchId) const;
    bool CheckLockTime(const CScriptNum& nLockTime) const;
    bool CheckSequence(const CScriptNum& nSequence) const;
    bool CheckPQSig(uint8_t scheme, const std::vector<unsigned char>& vchSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, uint32_t consensusBranchId) const;
    PQShareRole PQShare() const;
};

class MutableTransactionSignatureChecker : public TransactionSignatureChecker
{
private:
    const CTransaction txTo;

public:
    MutableTransactionSignatureChecker(const CMutableTransaction* txToIn, const PrecomputedTransactionData& txdataIn, unsigned int nInIn, const CAmount& amount) : TransactionSignatureChecker(&txTo, txdataIn, nInIn, amount), txTo(*txToIn) {}
};

bool EvalScript(
    std::vector<std::vector<unsigned char> >& stack,
    const CScript& script,
    unsigned int flags,
    const BaseSignatureChecker& checker,
    uint32_t consensusBranchId,
    ScriptError* error = NULL);
bool VerifyScript(
    const CScript& scriptSig,
    const CScript& scriptPubKey,
    unsigned int flags,
    const BaseSignatureChecker& checker,
    uint32_t consensusBranchId,
    ScriptError* serror = NULL);

#endif // BITCOIN_SCRIPT_INTERPRETER_H
