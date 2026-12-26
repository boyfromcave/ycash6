// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The container in which co-signers pass a partly signed Falcon multisig transaction, the policy record, and the
// policy that pqmultisig_create makes. Rules: sections 4.2 to 4.4 of docs/plans/yellowback-pq-multisig-spec.md in the
// workspace repository. No node state: whether the branch ID is the next block's, whether the transaction has expired
// and whether the coins exist are the RPCs' (rpc/pqmultisig.cpp).

#ifndef YCASH_PQMULTISIG_TX_H
#define YCASH_PQMULTISIG_TX_H

#include "amount.h"
#include "primitives/transaction.h"
#include "script/pqmultisig.h"
#include "script/script.h"
#include "uint256.h"

#include <stdexcept>
#include <stdint.h>
#include <string>
#include <vector>

class UniValue;

namespace pqmultisig {

static const unsigned char CONTAINER_MAGIC[4] = {'Y', 'P', 'M', 'T'};
static const uint8_t CONTAINER_VERSION = 1;
/** The decoded bound, and the text bound that can hold it (4 * ceil(2,097,152 / 3)). Both are tested before decoding. */
static const size_t MAX_CONTAINER_BYTES = 2097152;
static const size_t MAX_CONTAINER_TEXT = 2796204;
/** Every variable part empty: magic, version, network, branch ID, two one-byte lengths, m, the checksum. */
static const size_t MIN_CONTAINER_BYTES = 45;
static const size_t FALCON_PUBKEY_BYTES = 897;
static const size_t FALCON_SIG_BYTES = 667;     // the 666-byte signature and its hash type 0x01
/** The lowest k is 1 and a policy has at least two keys when pqmultisig_create makes it. */
static const size_t MIN_CREATE_KEYS = 2;

/**
 * A refusal of spec 4.3 / 4.4. what() is the code ("pqmultisig-…"), or the code, ": " and a detail; programs
 * compare the part before ": ".
 */
class Error : public std::runtime_error
{
public:
    Error(const std::string& codeIn, const std::string& detail = "")
        : std::runtime_error(detail.empty() ? codeIn : codeIn + ": " + detail), code(codeIn) {}
    const std::string code;
};

/** The network byte of a container: 0 "main", 1 "test" (both testnets), 2 "regtest". False for another network ID. */
bool NetworkByte(const std::string& networkID, uint8_t& out);
std::string NetworkID(uint8_t network);

/** "sqf…" of a Falcon key hash, and "sqk…" of a policy hash, on this network ID, whatever is switched on. */
std::string KeyAddress(const std::string& networkID, const uint256& keyHash);
std::string PolicyAddress(const std::string& networkID, const uint256& policyHash);

/** 20 <policyHash> 52 c3 */
CScript PolicyScript(const std::vector<unsigned char>& policy);

/** The policy of pqmultisig_create, every refusal in the order of spec 4.3. `entries` are "sqf…" addresses or 1,794 hex digits. */
std::vector<unsigned char> CreatePolicy(const std::string& networkID, int64_t k, const std::vector<std::string>& entries);
/** The record of spec 4.2, fields in its order. `policy` must be well formed. */
UniValue MakeRecord(const std::string& networkID, const std::vector<unsigned char>& policy);
/** The policy of a record, as pqmultisig_import reads it (spec 4.2), with its errors. */
std::vector<unsigned char> ReadRecord(const std::string& networkID, const UniValue& record);

/** One signer record: the key's place in the policy, the key, and one signature with its hash type per input. */
struct SignerRecord {
    uint8_t index = 0;
    std::vector<unsigned char> pubkey;
    std::vector<std::vector<unsigned char>> sigs;

    std::vector<unsigned char> Bytes() const;
};

/** A container that was read, or that is being made. Signers are in strictly ascending order of index. */
struct Container {
    uint8_t network = 0;
    uint32_t branchId = 0;
    CMutableTransaction tx;
    std::vector<unsigned char> policy;
    PQMultisigPolicy parsed;
    std::vector<CAmount> amounts;
    std::vector<SignerRecord> signers;

    /** All bytes from the magic to the amounts: containers combine only where these are equal. */
    std::vector<unsigned char> Head() const;
    /** Head, m and the signer records: everything but the checksum. */
    std::vector<unsigned char> Body() const;
    /** Base64 of Body and its SHA256. */
    std::string Encode() const;

    CScript Script() const { return PolicyScript(policy); }
    /** The coin each input spends, as the container says: its amount and the policy's script. */
    std::vector<CTxOut> Spent() const;
    /** Whether each record is valid: every signature ends in 0x01 and verifies over its input's ZIP-243 hash. */
    std::vector<bool> Validity() const;
    /** The number of valid records. */
    size_t Have() const;
    CAmount Fee() const;
};

/** Read a container, every refusal in the order of the table of spec 4.4. `network` is the reader's network byte. */
Container DecodeContainer(const std::string& text, uint8_t network);

/** The union of the records (spec 4.4, "Combining"), with its errors in order. */
Container Combine(const std::vector<Container>& containers);

/**
 * The transaction with the k valid records of the lowest key indexes; invalid records are ignored. Refused with
 * pqmultisig-incomplete where there are fewer than k. The caller runs VerifyScript.
 */
CMutableTransaction Finalize(const Container& container);

/** The scriptSig of one input: per signer the signature in two chunks and the key in two, then the policy. */
CScript SpendScriptSig(const std::vector<const SignerRecord*>& signers, size_t nIn, const std::vector<unsigned char>& policy);

} // namespace pqmultisig

#endif // YCASH_PQMULTISIG_TX_H
