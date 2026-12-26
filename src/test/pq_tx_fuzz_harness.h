// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef YCASH_TEST_PQ_TX_FUZZ_HARNESS_H
#define YCASH_TEST_PQ_TX_FUZZ_HARNESS_H

// The body of the PQTransaction fuzz target (src/fuzzing/PQTransaction/fuzz.cpp): a whole transaction, because the
// shared signature rule is about a transaction, not a script. Also run by test/pq_tx_fuzz_tests.cpp over the corpus.
// Header-only, no Boost.
//
// Input: byte 0, then the spent coins as CompactSize n and n serialized CTxOut, then the serialized transaction.
//   byte 0  bits 0-1 the rules: 0 P2SH CHECKLOCKTIMEVERIFY, 1 and PQ, 2 or 3 and PQ PQ_FALCON
//           bit 2 STRICTENC, bit 3 PQ_BONSAI (with PQ only), bits 4-5 the branch ID: 0 or 3 PQREADY, 1 Vault, 2 Yugen
//           bits 6-7 with the input's hash, the order of the input checks in property -5
// An input that does not parse, has a coin value out of range, another number of coins than inputs, two coins for one
// outpoint, an output index over 1000, or bytes after the transaction is skipped. Real signatures: the corpus comes from the vector files (gen_pq_tx_corpus.py).
//
// Properties (negative return codes):
//   -1  an input's error differs from the model's: roles, the precheck, OP_CHECKPQSIG and OP_CHECKPQMULTISIG over the
//       coin forms TX_PQPKH and TX_PQMULTISIG, the shared message written out here; other inputs are not modelled
//   -2  the roles differ from the model's
//   -3  the errors of the cached checks (an empty cache, then a warm one) differ from those of the plain checker
//   -4  four check threads (CCheckQueue, as ConnectBlock) and one disagree on the verdict
//   -5  the checks in another order give other errors
//   -6  more post-quantum signature checks than GetPQSigOpCount / 20
//   -7  no empty scriptSig on a post-quantum coin, no 0xc3 opcode and, under PQ_BONSAI, no OP_3 or push of 03 in any
//       script (a P2SH redeem script included), yet the errors differ from the beta6 path (no groups, no PQ_BONSAI)

#include "amount.h"
#include "checkqueue.h"
#include "coins.h"
#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "crypto/sha256.h"
#include "fuzzing/PQMultisig/harness.h"
#include "hash.h"
#include "main.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqshared.h"
#include "script/script.h"
#include "script/script_error.h"
#include "script/sigcache.h"
#include "streams.h"
#include "version.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace pq_tx_fuzz {

typedef std::vector<unsigned char> valtype;

struct Case {
    unsigned int flags = 0;
    uint32_t branch = 0;
    unsigned int order = 0;
    std::vector<CTxOut> spent;
    std::optional<CTransaction> tx;
};

inline unsigned int Flags(uint8_t c)
{
    unsigned int flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    if ((c & 3) >= 1) flags |= SCRIPT_VERIFY_PQ;
    if ((c & 3) >= 2) flags |= SCRIPT_VERIFY_PQ_FALCON;
    if (c & 4) flags |= SCRIPT_VERIFY_STRICTENC;
    if ((c & 8) && (c & 3) >= 1) flags |= SCRIPT_VERIFY_PQ_BONSAI;
    return flags;
}

inline uint32_t Branch(uint8_t c)
{
    switch ((c >> 4) & 3) {
    case 1: return 0x6d5b7a31;
    case 2: return 0x59474e30;
    default: return 0x50515231;
    }
}

/** False for an input to skip. */
inline bool Decode(const std::vector<unsigned char>& data, Case& c)
{
    if (data.size() < 2) return false;
    c.flags = Flags(data[0]);
    c.branch = Branch(data[0]);
    try {
        CDataStream ds((const char*)data.data() + 1, (const char*)data.data() + data.size(), SER_NETWORK, PROTOCOL_VERSION);
        const uint64_t n = ReadCompactSize(ds);
        if (n == 0 || n > 64) return false;
        c.spent.resize(n);
        for (CTxOut& o : c.spent) {
            ds >> o;
            if (!MoneyRange(o.nValue)) return false;   // a node's coin is in range (and never null)
        }
        CTransaction tx;
        ds >> tx;
        if (!ds.empty() || tx.vin.size() != n || tx.IsCoinBase()) return false;
        std::map<COutPoint, CTxOut> seen;   // an outpoint twice (CheckTransaction refuses it) must have one coin
        for (size_t i = 0; i < n; i++) {
            if (tx.vin[i].prevout.n > 1000) return false;   // the view holds vout[0 .. n]
            const auto it = seen.emplace(tx.vin[i].prevout, c.spent[i]).first;
            if (it->second != c.spent[i]) return false;
        }
        c.tx = tx;
    } catch (const std::exception&) {
        return false;
    }
    const uint256 h = Hash(data.begin(), data.end());
    c.order = (data[0] >> 6) + 4 * (unsigned int)h.GetUint64(0);
    return true;
}

// ---- the model ------------------------------------------------------------------------------------------------------

/** `0x20 <keyHash:32> OP_1|OP_2|OP_3 OP_CHECKPQSIG`: its scheme, else 0. */
inline uint8_t PQPKHScheme(const CScript& s)
{
    if (s.size() != 35 || s[0] != 0x20 || s[34] != 0xc2 || s[33] < 0x51 || s[33] > 0x53) return 0;
    return s[33] - 0x50;
}

/** `0x20 <policyHash:32> OP_2 OP_CHECKPQMULTISIG`. */
inline bool IsMultisigCoin(const CScript& s)
{
    return s.size() == 35 && s[0] == 0x20 && s[33] == 0x52 && s[34] == 0xc3;
}

/** Specification: a group is the inputs of one TX_PQPKH script with every one but the first empty, the first not. */
inline std::vector<PQShareRole> ModelRoles(const CTransaction& tx, const std::vector<CTxOut>& spent, bool& any)
{
    const size_t n = tx.vin.size();
    std::vector<PQShareRole> roles(n, PQShareRole::NONE);
    any = false;
    if (!tx.fOverwintered || tx.nVersion != 4) return roles;
    if (tx.nVersionGroupId != SAPLING_VERSION_GROUP_ID && tx.nVersionGroupId != YUGEN_VERSION_GROUP_ID) return roles;
    for (size_t i = 0; i < n; i++) {
        if (!PQPKHScheme(spent[i].scriptPubKey)) continue;
        size_t first = n, empty = 0, count = 0;
        for (size_t j = 0; j < n; j++) {
            if (spent[j].scriptPubKey != spent[i].scriptPubKey) continue;
            if (first == n) first = j;
            count++;
            empty += tx.vin[j].scriptSig.empty();
        }
        if (count < 2 || empty != count - 1 || tx.vin[first].scriptSig.empty()) continue;
        roles[i] = i == first ? PQShareRole::LEADER : PQShareRole::MEMBER;
        any = true;
    }
    return roles;
}

inline void PutLE(valtype& b, uint64_t v, int n) { for (int i = 0; i < n; i++) b.push_back(v >> (8 * i)); }
inline void Put(valtype& b, const uint256& h) { b.insert(b.end(), h.begin(), h.end()); }
inline void PutBytes(valtype& b, const valtype& v)
{
    const uint64_t n = v.size();
    if (n < 253) b.push_back(n);
    else if (n <= 0xffff) { b.push_back(253); PutLE(b, n, 2); }
    else { b.push_back(254); PutLE(b, n, 4); }
    b.insert(b.end(), v.begin(), v.end());
}

inline uint256 Blake(const char* person, const valtype& data, uint32_t branch = 0, bool withBranch = false)
{
    unsigned char p[16] = {};
    memcpy(p, person, strlen(person));
    if (withBranch) for (int i = 0; i < 4; i++) p[12 + i] = branch >> (8 * i);
    CBLAKE2bWriter w(SER_GETHASH, 0, p);
    w.write((const char*)data.data(), data.size());
    return w.GetHash();
}

/** The message a leader signs, written out from the specification. Nothing for a transaction with shielded parts. */
inline std::optional<uint256> ModelSharedDigest(const CTransaction& tx, const std::vector<CTxOut>& spent, const CScript& script, uint32_t branch)
{
    if (!tx.vJoinSplit.empty() || tx.GetSaplingSpendsCount() || tx.GetSaplingOutputsCount() || tx.GetValueBalanceSapling()) return std::nullopt;
    valtype prevouts, coins, sequences, outputs, m;
    for (const CTxIn& in : tx.vin) { Put(prevouts, in.prevout.hash); PutLE(prevouts, in.prevout.n, 4); PutLE(sequences, in.nSequence, 4); }
    for (const CTxOut& o : spent) { PutLE(coins, o.nValue, 8); PutBytes(coins, valtype(o.scriptPubKey.begin(), o.scriptPubKey.end())); }
    for (const CTxOut& o : tx.vout) { PutLE(outputs, o.nValue, 8); PutBytes(outputs, valtype(o.scriptPubKey.begin(), o.scriptPubKey.end())); }
    PutLE(m, 0x80000004, 4);
    PutLE(m, tx.nVersionGroupId, 4);
    Put(m, Blake("ZcashPrevoutHash", prevouts));
    Put(m, Blake("YcashPQSpentCoin", coins));
    Put(m, Blake("ZcashSequencHash", sequences));
    Put(m, Blake("ZcashOutputsHash", outputs));
    m.insert(m.end(), 96, 0);
    PutLE(m, tx.nLockTime, 4);
    PutLE(m, tx.nExpiryHeight, 4);
    PutLE(m, 0, 8);
    if (tx.nVersionGroupId == YUGEN_VERSION_GROUP_ID) Put(m, Blake("ZcashYugenTxHash", tx.yugen.transfer));
    PutLE(m, 0x11, 4);
    PutBytes(m, valtype(script.begin(), script.end()));
    return Blake("YcashPQShare", m, branch, true);
}

/** The pushes of a scriptSig of data pushes and OP_0, OP_1NEGATE, OP_1 .. OP_16 only; nothing for any other. */
inline std::optional<std::vector<valtype>> Pushes(const CScript& s)
{
    std::vector<valtype> out;
    CScript::const_iterator pc = s.begin();
    opcodetype op;
    valtype data;
    while (pc < s.end()) {
        if (!s.GetOp(pc, op, data)) return std::nullopt;
        if (op <= OP_PUSHDATA4) {
            if (data.size() > MAX_SCRIPT_ELEMENT_SIZE) return std::nullopt;
            out.push_back(data);
        } else if (op == OP_1NEGATE) {
            out.push_back(valtype{0x81});
        } else if (op >= OP_1 && op <= OP_16) {
            out.push_back(valtype{(unsigned char)(op - OP_1 + 1)});
        } else {
            return std::nullopt;
        }
    }
    return out;
}

/** The model's verdict of one input: nothing when the input is not modelled. */
struct Modeller {
    const CTransaction& tx;
    const std::vector<CTxOut>& spent;
    const PrecomputedTransactionData& txdata;   // for SignatureHash only (ZIP-243, the beta6 code)
    unsigned int flags;
    uint32_t branch;
    std::vector<PQShareRole> roles;

    /** CheckPQSig as the specification says: the leader's message and byte, else the ordinary message. */
    bool Check(size_t i, uint8_t scheme, const valtype& sigIn, const valtype& pk, const CScript& script) const
    {
        if (sigIn.empty()) return false;
        valtype sig(sigIn.begin(), sigIn.end() - 1);
        const unsigned char ht = sigIn.back();
        uint256 msg;
        if (roles[i] == PQShareRole::LEADER) {
            if (ht != 0x11) return false;
            const std::optional<uint256> m = ModelSharedDigest(tx, spent, script, branch);
            if (!m) throw std::runtime_error("not modelled");
            msg = *m;
        } else {
            try {
                msg = SignatureHash(script, tx, i, ht, spent[i].nValue, branch, txdata);
            } catch (const std::logic_error&) {
                return false;
            }
        }
        return pq::Verify(scheme, pk, sig, msg);
    }

    std::optional<ScriptError> Input(size_t i) const
    {
        const CScript& spk = spent[i].scriptPubKey;
        const CScript& scriptSig = tx.vin[i].scriptSig;
        const uint8_t scheme = PQPKHScheme(spk);
        const bool multisig = IsMultisigCoin(spk);
        if (!scheme && !multisig) return std::nullopt;
        const bool pq = flags & SCRIPT_VERIFY_PQ;

        // The precheck.
        if (pq && scheme && scriptSig.empty()) return roles[i] == PQShareRole::MEMBER ? SCRIPT_ERR_OK : SCRIPT_ERR_PQ_SHARED;
        if (pq && roles[i] == PQShareRole::LEADER && !scriptSig.IsPushOnly()) return SCRIPT_ERR_SIG_PUSHONLY;
        const std::optional<std::vector<valtype>> pushes = Pushes(scriptSig);
        if (!pushes || scriptSig.size() > (size_t)MAX_SCRIPT_SIZE || pushes->size() + 2 > 1000) return std::nullopt;
        std::vector<valtype> st = *pushes;
        if (!pq) return SCRIPT_ERR_BAD_OPCODE;

        try {
            if (multisig) {
                st.push_back(valtype(spk.begin() + 1, spk.begin() + 33));
                st.push_back(valtype{2});
                // The multisig model of 3.3 (fuzzing/PQMultisig/harness.h); the first refused signature decides.
                pq_multisig_fuzz::Model m = pq_multisig_fuzz::RunModel(st, spk, flags, -1);
                for (size_t j = 0; j < m.calls.size(); j++) {
                    if (!Check(i, m.calls[j].scheme, m.calls[j].sig, m.calls[j].pk, spk)) {
                        m = pq_multisig_fuzz::RunModel(st, spk, flags, j);
                        break;
                    }
                }
                return m.err;
            }
            // OP_CHECKPQSIG, quantum plan 4.2.
            if (scheme == 2 && !(flags & SCRIPT_VERIFY_PQ_FALCON)) return SCRIPT_ERR_PQ_SCHEME;
            if (scheme == 3 && (!(flags & SCRIPT_VERIFY_PQ_BONSAI) || !pq::BonsaiBuilt())) return SCRIPT_ERR_PQ_SCHEME;
            const size_t lens[2] = {pq::PubKeySize(scheme), pq::SigSize(scheme) + 1};
            valtype parts[2];
            long pos = (long)st.size() - 1;
            long first[2], count[2];
            for (int part = 0; part < 2; part++) {
                if (pos < 0) return SCRIPT_ERR_INVALID_STACK_OPERATION;
                const size_t most = (lens[part] + 519) / 520;
                if (st[pos].size() != 1 || st[pos][0] < 1 || st[pos][0] > most) return SCRIPT_ERR_PQ_CHUNK;
                count[part] = st[pos][0];
                first[part] = pos - count[part];
                if (first[part] < 0) return SCRIPT_ERR_INVALID_STACK_OPERATION;
                pos = first[part] - 1;
            }
            for (int part = 0; part < 2; part++) {
                for (long j = first[part]; j < first[part] + count[part]; j++) {
                    if (st[j].size() > 520 || (j < first[part] + count[part] - 1 && st[j].size() != 520)) return SCRIPT_ERR_PQ_CHUNK;
                }
            }
            for (int part = 0; part < 2; part++) {
                for (long j = first[part]; j < first[part] + count[part]; j++) parts[part].insert(parts[part].end(), st[j].begin(), st[j].end());
                if (parts[part].size() != lens[part]) return SCRIPT_ERR_PQ_SIZE;
            }
            const valtype &pk = parts[0], &sig = parts[1];
            if ((flags & SCRIPT_VERIFY_STRICTENC) && roles[i] != PQShareRole::LEADER) {
                const unsigned char ht = sig.back() & 0x7f;
                if (ht < 1 || ht > 3) return SCRIPT_ERR_SIG_HASHTYPE;
            }
            const uint256 kh = pq::KeyHash(scheme, pk);
            const bool ok = valtype(kh.begin(), kh.end()) == valtype(spk.begin() + 1, spk.begin() + 33) && Check(i, scheme, sig, pk, spk);
            return ok ? SCRIPT_ERR_OK : SCRIPT_ERR_EVAL_FALSE;
        } catch (const std::runtime_error&) {
            return std::nullopt;
        }
    }
};

/** An executable 0xc3, or with `bonsai` a scheme 3 (OP_3 or a push of 03), in `s`. */
inline bool UsesNew(const CScript& s, bool bonsai)
{
    CScript::const_iterator pc = s.begin();
    opcodetype op;
    valtype data;
    while (pc < s.end()) {
        if (!s.GetOp(pc, op, data)) return true;
        if (op == OP_CHECKPQMULTISIG) return true;
        if (bonsai && (op == OP_3 || data == valtype{3})) return true;
    }
    return false;
}

// ---- the node's code ------------------------------------------------------------------------------------------------

class CountingChecker : public TransactionSignatureChecker
{
public:
    mutable int pq = 0;
    CountingChecker(const CTransaction* tx, const PrecomputedTransactionData& txdata, unsigned int nIn, const CAmount& amount)
        : TransactionSignatureChecker(tx, txdata, nIn, amount) {}

protected:
    bool VerifyPQSignature(uint8_t scheme, const valtype& sig, const valtype& pk, const uint256& msg) const override
    {
        pq++;
        return TransactionSignatureChecker::VerifyPQSignature(scheme, sig, pk, msg);
    }
};

/** Each input's error through the plain checker; `count` adds the post-quantum signature checks. */
inline std::vector<ScriptError> Plain(const Case& c, const PrecomputedTransactionData& txdata, unsigned int flags, int* count = nullptr)
{
    std::vector<ScriptError> errs(c.spent.size());
    for (size_t i = 0; i < errs.size(); i++) {
        const CountingChecker checker(&*c.tx, txdata, i, c.spent[i].nValue);
        VerifyScript(c.tx->vin[i].scriptSig, c.spent[i].scriptPubKey, flags, checker, c.branch, &errs[i]);
        if (count) *count += checker.pq;
    }
    return errs;
}

inline const char* RoleName(PQShareRole r) { return r == PQShareRole::LEADER ? "L" : r == PQShareRole::MEMBER ? "M" : "N"; }

/**
 * The verdict kogany replays (qa/fuzz/vault/verdicts/PQTransaction.tsv): `roles=<L|M|N each>;in=<e_0>|<e_1>..`,
 * e_i ScriptErrorString of input i, empty when it is valid; "skip" when the input is skipped.
 */
inline std::string Verdict(const std::vector<unsigned char>& data)
{
    Case c;
    if (!Decode(data, c)) return "skip";
    const PrecomputedTransactionData txdata(*c.tx, c.spent);
    std::string r = "roles=";
    for (size_t i = 0; i < c.spent.size(); i++) r += RoleName(txdata.pqShared ? txdata.pqShared->roles[i] : PQShareRole::NONE);
    r += ";in=";
    const std::vector<ScriptError> errs = Plain(c, txdata, c.flags);
    for (size_t i = 0; i < errs.size(); i++) r += std::string(i ? "|" : "") + (errs[i] == SCRIPT_ERR_OK ? "" : ScriptErrorString(errs[i]));
    return r;
}

/** Three workers beside the caller: four check threads, as -par=4. Never destroyed (its workers never end). */
inline CCheckQueue<CScriptCheck>& Queue()
{
    static CCheckQueue<CScriptCheck>* q = [] {
        auto* queue = new CCheckQueue<CScriptCheck>(128);
        for (int i = 0; i < 3; i++) std::thread([queue] { queue->Thread(); }).detach();
        return queue;
    }();
    return *q;
}

/** The view with the spent coins; the CCoins of each input for CScriptCheck. */
struct View {
    CCoinsViewDummy dummy;
    CCoinsViewCache cache{&dummy};
    explicit View(const Case& c)
    {
        for (size_t i = 0; i < c.spent.size(); i++) {
            const COutPoint& o = c.tx->vin[i].prevout;
            CCoinsModifier m = cache.ModifyCoins(o.hash);
            if (m->vout.size() <= o.n) m->vout.resize(o.n + 1);
            m->vout[o.n] = c.spent[i];
            m->nHeight = 1;
        }
    }
};

inline std::vector<ScriptError> Cached(const Case& c, const View& v, PrecomputedTransactionData& txdata, const std::vector<size_t>& order)
{
    std::vector<ScriptError> errs(c.spent.size(), SCRIPT_ERR_UNKNOWN_ERROR);
    for (size_t i : order) {
        CScriptCheck check(*v.cache.AccessCoins(c.tx->vin[i].prevout.hash), *c.tx, i, c.flags, true, c.branch, &txdata);
        check();
        errs[i] = check.GetScriptError();
    }
    return errs;
}

/** What the model judged, for the seed test. */
struct Stats {
    int modelled = 0, modelledValid = 0, beta6 = 0;
};

inline int Run(const std::vector<unsigned char>& data, Stats* stats = nullptr)
{
    Case c;
    if (!Decode(data, c)) return 0;
    const CTransaction& tx = *c.tx;
    const size_t n = c.spent.size();
    PrecomputedTransactionData txdata(tx, c.spent);

    int checks = 0;
    const std::vector<ScriptError> errs = Plain(c, txdata, c.flags, &checks);
    const bool valid = std::all_of(errs.begin(), errs.end(), [](ScriptError e) { return e == SCRIPT_ERR_OK; });

    // -2, -1: the model.
    bool any;
    Modeller model{tx, c.spent, txdata, c.flags, c.branch, ModelRoles(tx, c.spent, any)};
    if (txdata.pqShared.has_value() != any) return -2;
    if (any && txdata.pqShared->roles != model.roles) return -2;
    for (size_t i = 0; i < n; i++) {
        const std::optional<ScriptError> e = model.Input(i);
        if (e && *e != errs[i]) return -1;
        if (e && stats) { stats->modelled++; stats->modelledValid += *e == SCRIPT_ERR_OK; }
    }

    // -3: the cache, empty and warm.
    View view(c);
    std::vector<size_t> order(n);
    for (size_t i = 0; i < n; i++) order[i] = i;
    InitSignatureCache(1 << 20);
    if (Cached(c, view, txdata, order) != errs) return -3;
    if (Cached(c, view, txdata, order) != errs) return -3;

    // -4: four threads.
    {
        std::vector<CScriptCheck> v;
        for (size_t i = 0; i < n; i++) {
            v.emplace_back();
            CScriptCheck check(*view.cache.AccessCoins(tx.vin[i].prevout.hash), tx, i, c.flags, false, c.branch, &txdata);
            check.swap(v.back());
        }
        CCheckQueueControl<CScriptCheck> control(&Queue());
        control.Add(v);
        if (control.Wait() != valid) return -4;
    }

    // -5: another order.
    for (size_t i = n; i > 1; i--) std::swap(order[i - 1], order[(c.order + i) % i]);
    InitSignatureCache(1 << 20);
    if (Cached(c, view, txdata, order) != errs) return -5;

    // -6: the policy count bounds the checks.
    if ((unsigned int)checks * pq::SIGOP_COST > GetPQSigOpCount(tx, view.cache)) return -6;

    // -7: the beta6 path. A script that cannot be parsed counts as one with 0xc3.
    bool beta7 = false;
    for (size_t i = 0; i < n && !beta7; i++) {
        const CScript &spk = c.spent[i].scriptPubKey, &sig = tx.vin[i].scriptSig;
        if (sig.empty() && PQPKHScheme(spk)) beta7 = true;
        std::vector<CScript> scripts{spk, sig};
        const std::optional<std::vector<valtype>> pushes = Pushes(sig);
        if (spk.IsPayToScriptHash() && pushes && !pushes->empty()) scripts.emplace_back(pushes->back().begin(), pushes->back().end());
        for (const CScript& s : scripts) beta7 |= UsesNew(s, c.flags & SCRIPT_VERIFY_PQ_BONSAI);
    }
    if (!beta7) {
        PrecomputedTransactionData old(tx, c.spent);
        old.pqShared.reset();
        if (Plain(c, old, c.flags & ~SCRIPT_VERIFY_PQ_BONSAI) != errs) return -7;
        if (stats) stats->beta6++;
    }
    return 0;
}

} // namespace pq_tx_fuzz

#endif // YCASH_TEST_PQ_TX_FUZZ_HARNESS_H
