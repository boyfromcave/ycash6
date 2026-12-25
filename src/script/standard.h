// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2017-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef BITCOIN_SCRIPT_STANDARD_H
#define BITCOIN_SCRIPT_STANDARD_H

#include "pubkey.h"
#include "script/interpreter.h"
#include "uint256.h"


#include <stdint.h>
#include <variant>

static const bool DEFAULT_ACCEPT_DATACARRIER = true;

class CKeyID;
class CScript;

/**
 * Default setting for nMaxDatacarrierBytes. 80 bytes of data, +1 for OP_RETURN,
 * +2 for the pushdata opcodes.
 */
static const unsigned int MAX_OP_RETURN_RELAY = 83;

/**
 * A data carrying output is an unspendable output containing data. The script
 * type is designated as TX_NULL_DATA.
 */
extern bool fAcceptDatacarrier;

/** Maximum size of TX_NULL_DATA scripts that this node considers standard. */
extern unsigned nMaxDatacarrierBytes;

/**
 * Mandatory script verification flags that all new blocks must comply with for
 * them to be valid. (but old blocks may not comply with) Currently just P2SH,
 * but in the future other flags may be added.
 *
 * Failing one of these tests may trigger a DoS ban - see CheckInputs() for
 * details.
 */
static const unsigned int MANDATORY_SCRIPT_VERIFY_FLAGS = SCRIPT_VERIFY_P2SH;

enum txnouttype
{
    TX_NONSTANDARD,
    // 'standard' transaction types:
    TX_PUBKEY,
    TX_PUBKEYHASH,
    TX_SCRIPTHASH,
    TX_MULTISIG,
    TX_NULL_DATA, //!< unspendable OP_RETURN script that carries data
    // The vault primitive's bare templates (docs/plans/yellowback-upgrade-plan.md §15.3);
    // standard only where UPGRADE_VAULT is active at the next block (IsStandardTx).
    TX_VAULT,        //!< vault V
    TX_VAULT_INTENT, //!< intent I
    // Post-quantum pay-to-key-hash <keyHash:32> OP_1|OP_2 OP_CHECKPQSIG (quantum spec §2.1);
    // standard only where UPGRADE_PQREADY is active at the next block (IsStandardTx).
    // In a node that has Bonsai (pq::BonsaiBuilt) also OP_3, standard only where Bonsai is usable at the next block.
    TX_PQPKH,
    // The hybrid payment channel (quantum spec D-Q-19): a post-quantum client and a secp256k1 server
    // (cooperative), or the client alone after refundHeight; standard only where UPGRADE_PQREADY is active.
    TX_PQCHANNEL,
    // Falcon multisig <policyHash:32> OP_2 OP_CHECKPQMULTISIG (script/pqmultisig.h). Matched only where
    // PQMultisigFormsBuilt(); standard only where the feature is usable at the next block (IsStandardTx).
    TX_PQMULTISIG,
};

class CNoDestination {
public:
    friend bool operator==(const CNoDestination &a, const CNoDestination &b) { return true; }
    friend bool operator!=(const CNoDestination &a, const CNoDestination &b) { return false; }
    friend bool operator<(const CNoDestination &a, const CNoDestination &b) { return true; }
};

/**
 * A txout script template with a specific destination. It is either:
 *  * CNoDestination: no destination set
 *  * CKeyID: TX_PUBKEYHASH destination
 *  * CScriptID: TX_SCRIPTHASH destination
 *  * CPQKeyID: TX_PQPKH destination (no plain-YEC address encoding; EncodeDestination returns "")
 *  * CPQMultisigID: TX_PQMULTISIG destination. No decoder and no Solver gives one while !PQMultisigFormsBuilt()
 *  A CTxDestination is the internal data type encoded in a bitcoin address
 */
typedef std::variant<CNoDestination, CKeyID, CScriptID, CPQKeyID, CPQMultisigID> CTxDestination;

/** Check whether a CTxDestination is a CNoDestination. */
bool IsValidDestination(const CTxDestination& dest);

/** Check whether a CTxDestination is a CKeyID. */
bool IsKeyDestination(const CTxDestination& dest);

/** Check whether a CTxDestination is a CScriptID. */
bool IsScriptDestination(const CTxDestination& dest);

/** Check whether a CTxDestination is a CPQKeyID. */
bool IsPQKeyDestination(const CTxDestination& dest);

/** Get the name of a txnouttype as a C string, or nullptr if unknown. */
const char* GetTxnOutputType(txnouttype t);

/**
 * Parse a scriptPubKey and identify script type for standard scripts. If
 * successful, returns script type and parsed pubkeys or hashes, depending on
 * the type. For example, for a P2SH script, vSolutionsRet will contain the
 * script hash, for P2PKH it will contain the key hash, etc.
 *
 * @param[in]   scriptPubKey   Script to parse
 * @param[out]  typeRet        The script type
 * @param[out]  vSolutionsRet  Vector of parsed pubkeys and hashes
 * @return                     True if script matches standard template
 */
bool Solver(const CScript& scriptPubKey, txnouttype& typeRet, std::vector<std::vector<unsigned char> >& vSolutionsRet);
int ScriptSigArgsExpected(txnouttype t, const std::vector<std::vector<unsigned char> >& vSolutions);

/**
 * Parse a standard scriptPubKey for the destination address. Assigns result to
 * the addressRet parameter and returns true if successful. For multisig
 * scripts, instead use ExtractDestinations. Currently only works for P2PK,
 * P2PKH, and P2SH scripts.
 */
bool ExtractDestination(const CScript& scriptPubKey, CTxDestination& addressRet);

/**
 * Parse a standard scriptPubKey with one or more destination addresses. For
 * multisig scripts, this populates the addressRet vector with the pubkey IDs
 * and nRequiredRet with the n required to spend. For other destinations,
 * addressRet is populated with a single value and nRequiredRet is set to 1.
 * Returns true if successful.
 */
bool ExtractDestinations(const CScript& scriptPubKey, txnouttype& typeRet, std::vector<CTxDestination>& addressRet, int& nRequiredRet);

/**
 * Generate a Bitcoin scriptPubKey for the given CTxDestination. Returns a P2PKH
 * script for a CKeyID destination, a P2SH script for a CScriptID, and an empty
 * script for CNoDestination.
 */
CScript GetScriptForDestination(const CTxDestination& dest);
CScript GetScriptForRawPubKey(const CPubKey& pubkey);

/** The TX_PQPKH script <hash:32> OP_<scheme> OP_CHECKPQSIG; empty unless the scheme is registered
 *  (pq::IsKnownScheme) or, in a node that has Bonsai (pq::BonsaiBuilt), is 0x03.
 *  Consensus-reachable through RED-5 (the owner's residual intent) and yellowback::Payee::Script: both refuse
 *  scheme 0x03 before they call (vault::ParseVault, Payee::IsValid), and must keep doing so. */
CScript GetScriptForPQKey(const CPQKeyID& id);

/**
 * TX_PQCHANNEL (quantum spec D-Q-19), a bare output:
 *   OP_IF <clientHash:32> OP_1|OP_2 OP_CHECKPQSIG OP_VERIFY <serverKey:33> OP_CHECKSIG
 *   OP_ELSE <refundHeight> OP_CHECKLOCKTIMEVERIFY OP_DROP <clientHash:32> OP_1|OP_2 OP_CHECKPQSIG OP_ENDIF
 * Both client slots identical, refundHeight a minimal script number in [1, LOCKTIME_THRESHOLD), the server
 * key a valid compressed secp256k1 key, the client scheme registered.
 *
 * CONSENSUS-REACHABLE through TOK-PQ (yellowback::HolderKey/HolderAllowed): MatchPQChannel and
 * GetScriptForPQChannel decide which outputs may hold YED from pqFalconHeight. Changing either changes
 * consensus after pqFalconHeight (review B M-1, A n-1): rule 7 applies.
 */
struct PQChannelParams
{
    CPQKeyID client;
    CPubKey server;
    int64_t refundHeight = 0;
};
/** The channel script; empty when a field is out of range. */
CScript GetScriptForPQChannel(const CPQKeyID& client, const CPubKey& server, int64_t refundHeight);

/** Exactly 0x20 <policyHash:32> OP_2 OP_CHECKPQMULTISIG, 35 bytes. False while !PQMultisigFormsBuilt(). */
bool MatchPQMultisig(const CScript& script, uint256& policyHash);
/** The TX_PQMULTISIG script; empty unless the scheme is 0x02. Does not ask PQMultisigFormsBuilt(). */
CScript GetScriptForPQMultisig(const CPQMultisigID& id);
/** Exact match (rebuild and compare): true and the fields when `script` is a TX_PQCHANNEL. */
bool MatchPQChannel(const CScript& script, PQChannelParams& out);

/** Generate a multisig script. */
CScript GetScriptForMultisig(int nRequired, const std::vector<CPubKey>& keys);

// insightexplorer
CTxDestination DestFromAddressHash(int scriptType, uint160& addressHash);

#endif // BITCOIN_SCRIPT_STANDARD_H
