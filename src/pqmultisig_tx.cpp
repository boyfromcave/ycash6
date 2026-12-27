// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "pqmultisig_tx.h"

#include "base58.h"
#include "consensus/consensus.h"
#include "crypto/pq/scheme.h"
#include "crypto/sha256.h"
#include "key_io.h"
#include "policy/pqmultisigpolicy.h"
#include "script/interpreter.h"
#include "streams.h"
#include "tinyformat.h"
#include "util/strencodings.h"
#include "version.h"

#include <algorithm>
#include <map>
#include <set>

#include <univalue.h>

namespace pqmultisig {

typedef std::vector<unsigned char> valtype;

static const char* MALFORMED = "pqmultisig-container-malformed";
static const char* SHAPE = "pqmultisig-container-shape";
static const char* MISMATCH = "pqmultisig-record-mismatch";
static const uint8_t FALCON = pq::SCHEME_FN_DSA_512;
static const char* NETWORKS[] = {"main", "test", "regtest"};
static const uint32_t BRANCH_IDS[] = {0x50515231, 0x6d5b7a31, 0x59474e30};   // PQREADY, Vault, Yugen
static const uint32_t TX_HEADER = 0x80000004;                                 // fOverwintered, version 4

bool NetworkByte(const std::string& networkID, uint8_t& out)
{
    for (uint8_t i = 0; i < 3; i++) {
        if (networkID == NETWORKS[i]) {
            out = i;
            return true;
        }
    }
    return false;
}

std::string NetworkID(uint8_t network) { return network < 3 ? NETWORKS[network] : ""; }

static std::string VersionedHash(const valtype& version, const uint256& hash)
{
    if (version.empty()) return {};
    valtype data(version);
    data.insert(data.end(), hash.begin(), hash.end());
    return EncodeBase58Check(data);
}

std::string KeyAddress(const std::string& networkID, const uint256& keyHash)
{
    return EncodePQAddress(CPQKeyID(FALCON, keyHash), PlainPQAddressVersions(networkID));
}

std::string PolicyAddress(const std::string& networkID, const uint256& policyHash)
{
    return VersionedHash(PQMultisigAddressVersion(networkID), policyHash);
}

CScript PolicyScript(const valtype& policy)
{
    const uint256 hash = PQMultisigPolicyHash(policy);
    return CScript() << valtype(hash.begin(), hash.end()) << OP_2 << OP_CHECKPQMULTISIG;
}

// ---- Policy and record (spec 4.2, 4.3) ----

/** The key hash of one entry of pqmultisig_create: a Falcon address of this network or a Falcon key in hex. */
static uint256 KeyEntry(const std::string& networkID, const std::string& text)
{
    if (text.size() == 2 * FALCON_PUBKEY_BYTES && IsHex(text)) {
        const valtype pk = ParseHex(text);
        if (pk[0] != 0x09) throw Error("pqmultisig-key-invalid", "not a Falcon-512 public key");   // its header byte
        return pq::KeyHash(FALCON, pk);
    }
    valtype data;
    if (DecodeBase58Check(text, data) && data.size() == 3 + pq::KEYHASH_SIZE) {
        const valtype version(data.begin(), data.begin() + 3);
        const PQAddressVersions& plain = PlainPQAddressVersions(networkID);
        const auto falcon = plain.find(FALCON), slh = plain.find(pq::SCHEME_SLH_DSA_SHA2_128S);
        if (falcon != plain.end() && version == falcon->second) return uint256(valtype(data.begin() + 3, data.end()));
        if ((slh != plain.end() && version == slh->second) || version == PQBonsaiAddressVersion(networkID)) {
            throw Error("pqmultisig-key-scheme", "not an FN-DSA-512 key: " + text);
        }
    }
    throw Error("pqmultisig-key-invalid", "not a Falcon address of this network or a Falcon public key: " + text);
}

valtype CreatePolicy(const std::string& networkID, int64_t k, const std::vector<std::string>& entries)
{
    const size_t n = entries.size();
    if (n < MIN_CREATE_KEYS || n > MAX_PQ_MULTISIG_KEYS) throw Error("pqmultisig-n-out-of-range", "from 2 to 16 keys");
    if (k < 1 || (uint64_t)k > n) throw Error("pqmultisig-k-out-of-range", "k from 1 to the number of keys");
    if (k > (int64_t)MAX_STANDARD_PQ_MULTISIG_K) throw Error("pqmultisig-k-not-relayable", "no node relays a spend with k above 5");
    std::vector<valtype> hashes;
    for (const std::string& text : entries) {
        const uint256 hash = KeyEntry(networkID, text);
        hashes.emplace_back(hash.begin(), hash.end());
    }
    std::sort(hashes.begin(), hashes.end());
    if (std::adjacent_find(hashes.begin(), hashes.end()) != hashes.end()) throw Error("pqmultisig-duplicate-key");
    valtype policy = {(unsigned char)k, (unsigned char)n};
    for (const valtype& h : hashes) policy.insert(policy.end(), h.begin(), h.end());
    return policy;
}

UniValue MakeRecord(const std::string& networkID, const valtype& policy)
{
    const std::optional<PQMultisigPolicy> parsed = ParsePQMultisigPolicy(policy);
    if (!parsed) throw std::logic_error("MakeRecord: a policy that is not well formed");
    UniValue keys(UniValue::VARR);
    for (const uint256& h : parsed->keyHashes) keys.push_back(KeyAddress(networkID, h));
    UniValue out(UniValue::VOBJ);
    out.pushKV("type", "ycash-pqmultisig");
    out.pushKV("version", 1);
    out.pushKV("network", networkID);
    out.pushKV("scheme", (int)FALCON);
    out.pushKV("k", (int64_t)parsed->k);
    out.pushKV("n", (int64_t)parsed->keyHashes.size());
    out.pushKV("keys", keys);
    out.pushKV("address", PolicyAddress(networkID, PQMultisigPolicyHash(policy)));
    return out;
}

/** A JSON integer: a number without a fraction or an exponent. */
static bool IsInteger(const UniValue& v)
{
    if (!v.isNum()) return false;
    const std::string& s = v.getValStr();
    return s.find_first_of(".eE") == std::string::npos;
}

valtype ReadRecord(const std::string& networkID, const UniValue& record)
{
    static const std::vector<std::string> FIELDS = {"type", "version", "network", "scheme", "k", "n", "keys", "address"};
    if (!record.isObject() || record.size() != FIELDS.size()) throw Error(MISMATCH, "not a policy record");
    for (const std::string& f : FIELDS) {
        if (!record.exists(f)) throw Error(MISMATCH, "no field " + f);
    }
    const UniValue& keys = record["keys"];
    bool form = record["type"].isStr() && IsInteger(record["version"]) && record["network"].isStr() &&
                IsInteger(record["scheme"]) && IsInteger(record["k"]) && IsInteger(record["n"]) && keys.isArray() &&
                record["address"].isStr();
    std::vector<std::string> entries;
    if (form) {
        for (const UniValue& key : keys.getValues()) {
            form = form && key.isStr();
            if (key.isStr()) entries.push_back(key.get_str());
        }
    }
    int64_t version = 0, scheme = 0, k = -1, n = -1;
    if (form) {
        // Out of the range of int64: never equal to anything a record may hold.
        if (!ParseInt64(record["version"].getValStr(), &version)) version = 0;
        if (!ParseInt64(record["scheme"].getValStr(), &scheme)) scheme = 0;
        if (!ParseInt64(record["k"].getValStr(), &k)) k = -1;
        if (!ParseInt64(record["n"].getValStr(), &n)) n = -1;
    }
    if (!form || record["type"].get_str() != "ycash-pqmultisig" || version != 1 ||
        record["network"].get_str() != networkID || scheme != FALCON || n < 0 || (uint64_t)n != entries.size()) {
        throw Error(MISMATCH, "the form of the record");
    }
    const valtype policy = CreatePolicy(networkID, k, entries);
    const UniValue rebuilt = MakeRecord(networkID, policy);
    if (rebuilt["keys"].write() != keys.write() || rebuilt["address"].get_str() != record["address"].get_str()) {
        throw Error(MISMATCH, "the keys are not in policy order, or the address is another");
    }
    return policy;
}

// ---- Container (spec 4.4) ----

static void PutCompactSize(valtype& out, uint64_t n)
{
    if (n < 253) {
        out.push_back(n);
    } else if (n <= 0xffff) {
        out.push_back(253);
        for (int i = 0; i < 2; i++) out.push_back(n >> (8 * i));
    } else if (n <= 0xffffffff) {
        out.push_back(254);
        for (int i = 0; i < 4; i++) out.push_back(n >> (8 * i));
    } else {
        out.push_back(255);
        for (int i = 0; i < 8; i++) out.push_back(n >> (8 * i));
    }
}

static void PutLE(valtype& out, uint64_t v, int bytes)
{
    for (int i = 0; i < bytes; i++) out.push_back(v >> (8 * i));
}

/** A bounded reader: every length is compared with what is left before anything is taken. Throws `code`. */
class Reader
{
    const valtype& data;
    size_t pos;
    size_t end;
    std::string code;

public:
    Reader(const valtype& dataIn, size_t start, size_t endIn, const std::string& codeIn)
        : data(dataIn), pos(start), end(endIn), code(codeIn) {}

    size_t Left() const { return end - pos; }
    void SetCode(const std::string& c) { code = c; }
    const unsigned char* Take(size_t n)
    {
        if (n > Left()) throw Error(code, "bytes missing");
        pos += n;
        return &data[pos - n];
    }
    uint64_t LE(int bytes)
    {
        const unsigned char* p = Take(bytes);
        uint64_t v = 0;
        for (int i = bytes - 1; i >= 0; i--) v = (v << 8) | p[i];
        return v;
    }
    uint64_t CompactSize()
    {
        const uint64_t first = LE(1);
        if (first < 253) return first;
        const int width = first == 253 ? 2 : first == 254 ? 4 : 8;
        const uint64_t least = first == 253 ? 253 : first == 254 ? 0x10000 : 0x100000000ULL;
        const uint64_t n = LE(width);
        if (n < least) throw Error(code, "a length that is not minimal");
        return n;
    }
    valtype Var()
    {
        const uint64_t n = CompactSize();
        if (n > Left()) throw Error(code, "a length beyond the end");
        const unsigned char* p = Take(n);
        return valtype(p, p + n);
    }
};

static bool MoneyAdd(CAmount& total, CAmount value)
{
    if (!MoneyRange(value)) return false;
    total += value;            // both at most MAX_MONEY: no overflow
    return MoneyRange(total);
}

static bool OutputKnown(const CScript& s)
{
    const size_t n = s.size();
    if (n == 25 && s[0] == OP_DUP && s[1] == OP_HASH160 && s[2] == 20 && s[23] == OP_EQUALVERIFY && s[24] == OP_CHECKSIG) return true;
    if (n == 23 && s[0] == OP_HASH160 && s[1] == 20 && s[22] == OP_EQUAL) return true;
    if (n == 35 && s[0] == 0x20 && s[33] == OP_2 && s[34] == OP_CHECKPQMULTISIG) return true;
    // TX_PQPKH of schemes 1, 2 and 3 on every line and at every height: the reader judges the script only.
    return n == 35 && s[0] == 0x20 && (s[33] == OP_1 || s[33] == OP_2 || s[33] == OP_3) && s[34] == OP_CHECKPQSIG;
}

/** Row 7: the transaction bytes. */
static CMutableTransaction ReadTx(const valtype& raw)
{
    if (raw.size() < 8) throw Error(SHAPE, "not a v4 transaction");
    uint64_t header = 0, group = 0;
    for (int i = 3; i >= 0; i--) header = (header << 8) | raw[i];
    for (int i = 7; i >= 4; i--) group = (group << 8) | raw[i];
    if (header != TX_HEADER || group != SAPLING_VERSION_GROUP_ID) throw Error(SHAPE, "not a v4 transaction of the Sapling version group");
    CMutableTransaction mtx;
    try {
        CDataStream ss(raw, SER_NETWORK, PROTOCOL_VERSION);
        ss >> mtx;
        if (!ss.empty()) throw Error(SHAPE, "bytes after the transaction");
    } catch (const Error&) {
        throw;
    } catch (const std::exception& e) {
        throw Error(SHAPE, std::string("the transaction does not parse: ") + e.what());
    }
    // The rest is tested on the mutable form: making a CTransaction of an output value out of range throws.
    CDataStream again(SER_NETWORK, PROTOCOL_VERSION);
    again << mtx;
    if (valtype(again.begin(), again.end()) != raw) throw Error(SHAPE, "the transaction is not in its one form");
    if (!mtx.vJoinSplit.empty() || mtx.saplingBundle.IsPresent()) throw Error(SHAPE, "a JoinSplit or a Sapling part");
    if (mtx.vin.empty()) throw Error(SHAPE, "no input");
    std::set<COutPoint> seen;
    for (const CTxIn& in : mtx.vin) {
        if (!in.scriptSig.empty()) throw Error(SHAPE, "a scriptSig");
        if (!seen.insert(in.prevout).second) throw Error(SHAPE, "an outpoint twice");
        if (in.nSequence != CTxIn::SEQUENCE_FINAL) throw Error(SHAPE, "a sequence other than 0xffffffff");
    }
    if (mtx.nLockTime != 0) throw Error(SHAPE, "a lock time");
    if (mtx.nExpiryHeight >= TX_EXPIRY_HEIGHT_THRESHOLD) throw Error(SHAPE, "an expiry height that no block accepts");
    if (mtx.vout.empty()) throw Error(SHAPE, "no output");
    CAmount total = 0;
    for (const CTxOut& out : mtx.vout) {
        if (!OutputKnown(out.scriptPubKey)) throw Error(SHAPE, "an output of another kind");
        if (!MoneyAdd(total, out.nValue)) throw Error(SHAPE, "an output value out of range");
    }
    try {
        const CTransaction tx(mtx);
        if (tx.GetSaplingSpendsCount() || tx.GetSaplingOutputsCount() || tx.GetValueBalanceSapling() != 0) throw Error(SHAPE, "a Sapling part");
    } catch (const Error&) {
        throw;
    } catch (const std::exception& e) {
        throw Error(SHAPE, std::string("the transaction does not parse: ") + e.what());
    }
    return mtx;
}

static valtype Sha256(const unsigned char* data, size_t size)
{
    valtype out(CSHA256::OUTPUT_SIZE);
    CSHA256().Write(data, size).Finalize(out.data());
    return out;
}

valtype SignerRecord::Bytes() const
{
    valtype out(1, index);
    out.insert(out.end(), pubkey.begin(), pubkey.end());
    for (const valtype& sig : sigs) out.insert(out.end(), sig.begin(), sig.end());
    return out;
}

valtype Container::Head() const
{
    valtype out(CONTAINER_MAGIC, CONTAINER_MAGIC + 4);
    out.push_back(CONTAINER_VERSION);
    out.push_back(network);
    PutLE(out, branchId, 4);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << tx;
    PutCompactSize(out, ss.size());
    out.insert(out.end(), ss.begin(), ss.end());
    PutCompactSize(out, policy.size());
    out.insert(out.end(), policy.begin(), policy.end());
    for (CAmount a : amounts) PutLE(out, (uint64_t)a, 8);
    return out;
}

valtype Container::Body() const
{
    valtype out = Head();
    out.push_back(signers.size());
    for (const SignerRecord& s : signers) {
        const valtype b = s.Bytes();
        out.insert(out.end(), b.begin(), b.end());
    }
    return out;
}

std::string Container::Encode() const
{
    valtype data = Body();
    const valtype sum = Sha256(data.data(), data.size());
    data.insert(data.end(), sum.begin(), sum.end());
    return EncodeBase64(data.data(), data.size());
}

std::vector<CTxOut> Container::Spent() const
{
    const CScript script = Script();
    std::vector<CTxOut> out;
    for (CAmount a : amounts) out.emplace_back(a, script);
    return out;
}

std::vector<bool> Container::Validity() const
{
    std::vector<bool> out;
    if (signers.empty()) return out;
    const CTransaction ctx(tx);
    const std::vector<CTxOut> spent = Spent();
    const PrecomputedTransactionData txdata(ctx, spent);
    std::vector<uint256> hashes;
    for (size_t i = 0; i < ctx.vin.size(); i++) {
        hashes.push_back(SignatureHash(spent[i].scriptPubKey, ctx, i, SIGHASH_ALL, spent[i].nValue, branchId, txdata));
    }
    for (const SignerRecord& s : signers) {
        bool ok = s.sigs.size() == ctx.vin.size();
        for (size_t i = 0; ok && i < s.sigs.size(); i++) {
            const valtype& sig = s.sigs[i];
            ok = sig.size() == FALCON_SIG_BYTES && sig.back() == SIGHASH_ALL &&
                 pq::Verify(FALCON, s.pubkey, valtype(sig.begin(), sig.end() - 1), hashes[i]);
        }
        out.push_back(ok);
    }
    return out;
}

size_t Container::Have() const
{
    const std::vector<bool> v = Validity();
    return std::count(v.begin(), v.end(), true);
}

CAmount Container::Fee() const
{
    CAmount in = 0, out = 0;
    for (CAmount a : amounts) in += a;
    for (const CTxOut& o : tx.vout) out += o.nValue;
    return in - out;
}

Container DecodeContainer(const std::string& text, uint8_t network)
{
    // 0: the bounds, before anything is decoded.
    if (text.size() > MAX_CONTAINER_TEXT) throw Error(MALFORMED, "the text is longer than the bound");
    bool invalid = false;
    valtype raw = DecodeBase64(text.c_str(), &invalid);
    if (raw.size() > MAX_CONTAINER_BYTES) throw Error(MALFORMED, "the container is larger than the bound");
    // 1: canonical base64, magic.
    if (invalid || EncodeBase64(raw.data(), raw.size()) != text) throw Error(MALFORMED, "not canonical base64");
    if (raw.size() < 5 || !std::equal(CONTAINER_MAGIC, CONTAINER_MAGIC + 4, raw.begin())) throw Error(MALFORMED, "not a container");
    // 2
    if (raw[4] != CONTAINER_VERSION) throw Error("pqmultisig-container-version", strprintf("version %d", raw[4]));
    // 3
    if (raw.size() < MIN_CONTAINER_BYTES) throw Error(MALFORMED, "too short");
    const size_t end = raw.size() - CSHA256::OUTPUT_SIZE;
    if (Sha256(raw.data(), end) != valtype(raw.begin() + end, raw.end())) throw Error(MALFORMED, "wrong checksum");
    // 4
    if (raw[5] != network) throw Error("pqmultisig-container-network", "a container of " + (NetworkID(raw[5]).empty() ? strprintf("network %d", raw[5]) : NetworkID(raw[5])));
    Container c;
    c.network = network;
    Reader r(raw, 6, end, MALFORMED);
    // 5
    c.branchId = r.LE(4);
    if (std::find(std::begin(BRANCH_IDS), std::end(BRANCH_IDS), c.branchId) == std::end(BRANCH_IDS)) {
        throw Error(MALFORMED, strprintf("branch ID %08x", c.branchId));
    }
    // 6, 7
    const valtype rawTx = r.Var();
    c.tx = ReadTx(rawTx);
    // 8
    c.policy = r.Var();
    const std::optional<PQMultisigPolicy> parsed = ParsePQMultisigPolicy(c.policy);
    if (!parsed) throw Error(MALFORMED, "a policy that is not well formed");
    c.parsed = *parsed;
    const size_t nIn = c.tx.vin.size();
    if (nIn > r.Left() / 8) throw Error(MALFORMED, "bytes missing");
    CAmount in = 0, out = 0;
    for (size_t i = 0; i < nIn; i++) {
        const CAmount a = (CAmount)r.LE(8);
        if (!MoneyAdd(in, a)) throw Error(MALFORMED, "an amount, or the sum of the amounts, out of range");
        c.amounts.push_back(a);
    }
    for (const CTxOut& o : c.tx.vout) out += o.nValue;   // in range: row 7
    if (in < out) throw Error(MALFORMED, "the outputs are above the amounts");
    const size_t m = r.LE(1);
    const size_t recordSize = 1 + FALCON_PUBKEY_BYTES + FALCON_SIG_BYTES * nIn;
    if (m > MAX_PQ_MULTISIG_KEYS || r.Left() / recordSize < m || r.Left() != m * recordSize) {
        throw Error(MALFORMED, "signer records missing, too many, or bytes left over");
    }
    int last = -1;
    for (size_t j = 0; j < m; j++) {
        SignerRecord s;
        s.index = r.LE(1);
        if ((int)s.index <= last || s.index >= c.parsed.keyHashes.size()) throw Error(MALFORMED, "signer indexes not ascending, or not below n");
        const unsigned char* pk = r.Take(FALCON_PUBKEY_BYTES);
        s.pubkey.assign(pk, pk + FALCON_PUBKEY_BYTES);
        if (pq::KeyHash(FALCON, s.pubkey) != c.parsed.keyHashes[s.index]) throw Error(MALFORMED, "a key that does not match its place");
        for (size_t i = 0; i < nIn; i++) {
            const unsigned char* sig = r.Take(FALCON_SIG_BYTES);
            s.sigs.emplace_back(sig, sig + FALCON_SIG_BYTES);
        }
        last = s.index;
        c.signers.push_back(std::move(s));
    }
    return c;
}

Container Combine(const std::vector<Container>& containers)
{
    if (containers.empty()) throw Error(MALFORMED, "no container");
    const valtype head = containers[0].Head();
    for (const Container& c : containers) {
        if (c.Head() != head) throw Error("pqmultisig-container-mismatch", "the containers hold different transactions");
    }
    for (const Container& c : containers) {
        const std::vector<bool> valid = c.Validity();
        for (size_t j = 0; j < c.signers.size(); j++) {
            if (!valid[j]) {
                throw Error("pqmultisig-signature-invalid",
                            KeyAddress(NetworkID(c.network), c.parsed.keyHashes[c.signers[j].index]));
            }
        }
    }
    std::map<uint8_t, SignerRecord> chosen;
    for (const Container& c : containers) {
        for (const SignerRecord& s : c.signers) {
            auto it = chosen.find(s.index);
            if (it == chosen.end() || s.Bytes() < it->second.Bytes()) chosen[s.index] = s;
        }
    }
    Container out = containers[0];
    out.signers.clear();
    for (const auto& entry : chosen) out.signers.push_back(entry.second);
    if (out.Body().size() + CSHA256::OUTPUT_SIZE > MAX_CONTAINER_BYTES) throw Error(MALFORMED, "the union is larger than the bound");
    return out;
}

CScript SpendScriptSig(const std::vector<const SignerRecord*>& signers, size_t nIn, const valtype& policy)
{
    CScript out;
    for (const SignerRecord* s : signers) {
        const valtype& sig = s->sigs.at(nIn);
        out << valtype(sig.begin(), sig.begin() + pq::MAX_CHUNK) << valtype(sig.begin() + pq::MAX_CHUNK, sig.end());
        out << valtype(s->pubkey.begin(), s->pubkey.begin() + pq::MAX_CHUNK) << valtype(s->pubkey.begin() + pq::MAX_CHUNK, s->pubkey.end());
    }
    out << policy;
    return out;
}

CMutableTransaction Finalize(const Container& c)
{
    const std::vector<bool> valid = c.Validity();
    std::vector<const SignerRecord*> use;
    for (size_t j = 0; j < c.signers.size() && use.size() < c.parsed.k; j++) {
        if (valid[j]) use.push_back(&c.signers[j]);
    }
    if (use.size() < c.parsed.k) throw Error("pqmultisig-incomplete", strprintf("%u of %u signatures", use.size(), c.parsed.k));
    CMutableTransaction tx = c.tx;
    for (size_t i = 0; i < tx.vin.size(); i++) tx.vin[i].scriptSig = SpendScriptSig(use, i, c.policy);
    return tx;
}

} // namespace pqmultisig
