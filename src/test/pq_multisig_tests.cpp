// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Falcon multisig, the opcode (script/pqmultisig.h): the policies of data/pq_multisig_static.json (the reference model's file),
// the spends of data/pq_multisig_spends.json, and random stacks against the model of fuzzing/PQMultisig/harness.h.
//
// To write the spends or the fuzz corpus again, only when the specification changes:
//   PQ_MULTISIG_VECTORS_WRITE=src/test/data/pq_multisig_spends.json src/test/test_bitcoin --run_test=pq_multisig_tests/spend_vectors
//   PQ_MULTISIG_CORPUS_WRITE=src/fuzzing/PQMultisig/input src/test/test_bitcoin --run_test=pq_multisig_tests/fuzz_seeds
// Then the reference model must give every row the same result: contrib/pq-multisig-model/pq_multisig.py evaluate FILE,
// with the option that names this source tree (--help).

#include "crypto/pq/scheme.h"
#include "crypto/pq/sign.h"
#include "crypto/sha512.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "random.h"
#include "script/interpreter.h"
#include "script/pqmultisig.h"
#include "script/standard.h"
#include "script/zcash_script.h"
#include "streams.h"
#include "tinyformat.h"
#include "util/strencodings.h"
#include "version.h"

#include "fuzzing/PQMultisig/harness.h"
#include "test/data/pq_multisig_spends.json.h"
#include "test/data/pq_multisig_static.json.h"
#include "test/test_bitcoin.h"

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <map>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

typedef std::vector<unsigned char> valtype;
using pq_multisig_fuzz::RecordingChecker;

namespace {

const uint8_t FALCON = pq::SCHEME_FN_DSA_512;
const uint32_t PQREADY = 0x50515231, VAULT = 0x6d5b7a31;
const unsigned int PQ = SCRIPT_VERIFY_PQ | SCRIPT_VERIFY_PQ_FALCON;
const unsigned int BLOCK = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | PQ;
const unsigned int RELAY = STANDARD_SCRIPT_VERIFY_FLAGS | PQ;
const CAmount AMOUNT = 100000000;

const std::map<std::string, unsigned int> FLAG_NAMES = {
    {"P2SH", SCRIPT_VERIFY_P2SH}, {"STRICTENC", SCRIPT_VERIFY_STRICTENC}, {"LOW_S", SCRIPT_VERIFY_LOW_S},
    {"NULLDUMMY", SCRIPT_VERIFY_NULLDUMMY}, {"MINIMALDATA", SCRIPT_VERIFY_MINIMALDATA},
    {"DISCOURAGE_UPGRADABLE_NOPS", SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS}, {"CLEANSTACK", SCRIPT_VERIFY_CLEANSTACK},
    {"CHECKLOCKTIMEVERIFY", SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY}, {"PQ_FALCON", SCRIPT_VERIFY_PQ_FALCON}, {"PQ", SCRIPT_VERIFY_PQ}};

const std::map<ScriptError, std::string> ERROR_NAMES = {
    {SCRIPT_ERR_OK, "OK"}, {SCRIPT_ERR_EVAL_FALSE, "EVAL_FALSE"}, {SCRIPT_ERR_PUSH_SIZE, "PUSH_SIZE"},
    {SCRIPT_ERR_BAD_OPCODE, "BAD_OPCODE"}, {SCRIPT_ERR_INVALID_STACK_OPERATION, "INVALID_STACK_OPERATION"},
    {SCRIPT_ERR_CLEANSTACK, "CLEANSTACK"}, {SCRIPT_ERR_SIG_HASHTYPE, "SIG_HASHTYPE"}, {SCRIPT_ERR_PQ_SCHEME, "PQ_SCHEME"},
    {SCRIPT_ERR_PQ_CHUNK, "PQ_CHUNK"}, {SCRIPT_ERR_PQ_SIZE, "PQ_SIZE"}, {SCRIPT_ERR_PQ_COUNT, "PQ_COUNT"},
    {SCRIPT_ERR_PQ_MULTISIG_POLICY, "PQ_MULTISIG_POLICY"}, {SCRIPT_ERR_PQ_MULTISIG_HASH, "PQ_MULTISIG_HASH"},
    {SCRIPT_ERR_PQ_MULTISIG_KEY, "PQ_MULTISIG_KEY"}, {SCRIPT_ERR_PQ_MULTISIG_SIG, "PQ_MULTISIG_SIG"}};

std::string Name(ScriptError e) { return ERROR_NAMES.count(e) ? ERROR_NAMES.at(e) : ScriptErrorString(e); }

UniValue Json(const unsigned char* begin, size_t size, const std::string& format)
{
    UniValue doc;
    BOOST_REQUIRE(doc.read(std::string(begin, begin + size)));
    BOOST_REQUIRE_EQUAL(doc["format"].get_str(), format);
    return doc;
}
#define VECTORS(name, format) Json(json_tests::name, sizeof(json_tests::name), format)

const UniValue& Static()
{
    static const UniValue doc = VECTORS(pq_multisig_static, "ycash-pq-multisig-static-1");
    return doc;
}

template <typename T> std::string Hex(const T& bytes) { return HexStr(bytes.begin(), bytes.end()); }
valtype Bytes(const uint256& h) { return valtype(h.begin(), h.end()); }
CScript Script(const valtype& b) { return CScript(b.begin(), b.end()); }
CScript Append(CScript a, const CScript& b) { a.insert(a.end(), b.begin(), b.end()); return a; }

/** 20 <hash> <scheme> <opcode> */
CScript Output(const valtype& hash, opcodetype opcode, uint8_t scheme = FALCON)
{
    return CScript() << hash << CScript::EncodeOP_N(scheme) << opcode;
}
CScript Output(const valtype& policy) { return Output(Bytes(PQMultisigPolicyHash(policy)), OP_CHECKPQMULTISIG); }

ScriptError Eval(const CScript& script, unsigned int flags, const BaseSignatureChecker& checker = BaseSignatureChecker(),
                 std::vector<valtype> stack = {}, std::vector<valtype>* after = nullptr)
{
    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    BOOST_CHECK_EQUAL(EvalScript(stack, script, flags, checker, PQREADY, &err), err == SCRIPT_ERR_OK);
    if (after) *after = stack;
    return err;
}

struct Key {
    int id;   // its place in `keys` of pq_multisig_static.json
    valtype pk, sk, hash;
};

/** The first n test keys, in ascending order of their hashes. */
std::vector<Key> Keys(size_t n)
{
    static const std::vector<Key> all = [] {
        std::vector<Key> out;
        for (const UniValue& row : Static()["keys"].getValues()) {
            Key k{(int)out.size(), {}, {}, ParseHex(row["hash"].get_str())};
            BOOST_REQUIRE(pq::KeyGen(FALCON, ParseHex(row["seed"].get_str()), k.pk, k.sk));
            BOOST_CHECK_EQUAL(Hex(k.pk), row["pk"].get_str());
            BOOST_CHECK_EQUAL(Hex(pq::KeyHash(FALCON, k.pk)), Hex(k.hash));
            out.push_back(k);
        }
        return out;
    }();
    std::vector<Key> keys(all.begin(), all.begin() + n);
    std::sort(keys.begin(), keys.end(), [](const Key& a, const Key& b) { return a.hash < b.hash; });
    return keys;
}

valtype RawPolicy(int k, int n, const std::vector<valtype>& hashes)
{
    valtype out{(unsigned char)k, (unsigned char)n};
    for (const valtype& h : hashes) out.insert(out.end(), h.begin(), h.end());
    return out;
}

valtype Policy(int k, const std::vector<Key>& keys)
{
    std::vector<valtype> hashes;
    for (const Key& key : keys) hashes.push_back(key.hash);
    return RawPolicy(k, keys.size(), hashes);
}

/** The digest an input of `tx` signs. */
uint256 Digest(const CTransaction& tx, unsigned int nIn, const CScript& scriptCode, CAmount amount, uint32_t branch, int hashType = SIGHASH_ALL)
{
    const PrecomputedTransactionData txdata(tx, std::vector<CTxOut>(tx.vin.size()));
    return SignatureHash(scriptCode, tx, nIn, hashType, amount, branch, txdata);
}

/** Fixed randomness: for vectors only. */
valtype Entropy(int key, const uint256& digest)
{
    const std::string label = strprintf("ycash-pq-multisig-spends-1 entropy %d ", key);
    valtype out;
    for (unsigned char i = 0; out.size() < pq::FALCON_SIGN_ENTROPY_SIZE; i++) {
        unsigned char block[CSHA512::OUTPUT_SIZE];
        CSHA512().Write((const unsigned char*)label.data(), label.size()).Write(digest.begin(), 32).Write(&i, 1).Finalize(block);
        out.insert(out.end(), block, block + sizeof(block));
    }
    out.resize(pq::FALCON_SIGN_ENTROPY_SIZE);
    return out;
}

/** The signature with its hash type. */
valtype Sign(const Key& key, const uint256& digest, int hashType = SIGHASH_ALL)
{
    valtype sig;
    BOOST_REQUIRE(pq::SignWithEntropy(FALCON, key.sk, digest, Entropy(key.id, digest), sig));
    sig.push_back((unsigned char)hashType);
    return sig;
}

typedef std::pair<valtype, valtype> Signer;   // signature with hash type, public key

std::vector<valtype> Chunks(const std::vector<Signer>& signers)
{
    std::vector<valtype> out;
    for (const Signer& s : signers) {
        for (const valtype& part : {s.first, s.second}) {
            out.push_back(valtype(part.begin(), part.begin() + 520));
            out.push_back(valtype(part.begin() + 520, part.end()));
        }
    }
    return out;
}

CScript Pushes(const std::vector<valtype>& items)
{
    CScript out;
    for (const valtype& item : items) out << item;
    return out;
}

CScript ScriptSig(const std::vector<Signer>& signers, const valtype& policy) { return Pushes(Chunks(signers)) << policy; }

struct Spend {
    std::string name;
    CMutableTransaction tx;   // its scriptSigs are empty
    unsigned int nIn;
    CAmount amount;
    uint32_t branch;
    CScript scriptPubKey, scriptSig;
    unsigned int flags;
    ScriptError result;
    std::vector<int> keys;    // the signers of a valid spend
};

/** Every row of data/pq_multisig_spends.json. */
std::vector<Spend> Spends()
{
    std::vector<Spend> rows;
    CMutableTransaction tx;
    tx.fOverwintered = true;
    tx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    tx.nVersion = SAPLING_TX_VERSION;
    tx.nExpiryHeight = 500;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint(uint256S("5a"), 0);
    tx.vin[0].nSequence = 0xfffffffe;
    tx.vout.resize(1);
    tx.vout[0] = CTxOut(90000000, GetScriptForDestination(CKeyID(uint160(valtype(20, 0x11)))));

    const auto add = [&](const std::string& name, const CScript& spk, const CScript& sig, ScriptError result) -> Spend& {
        rows.push_back({name, tx, 0, AMOUNT, PQREADY, spk, sig, BLOCK, result, {}});
        return rows.back();
    };
    const auto digest = [&](const CScript& scriptCode, int hashType = SIGHASH_ALL) {
        return Digest(CTransaction(tx), 0, scriptCode, AMOUNT, PQREADY, hashType);
    };
    const auto signAll = [&](const std::vector<Key>& keys, const CScript& scriptCode) {
        std::vector<Signer> out;
        for (const Key& key : keys) out.emplace_back(Sign(key, digest(scriptCode)), key.pk);
        return out;
    };

    // Accepted
    struct Set { int k, n; std::vector<std::vector<int>> picks; };
    for (const Set& set : std::vector<Set>{{1, 1, {{0}}}, {1, 2, {{0}, {1}}}, {2, 2, {{0, 1}}}, {2, 3, {{0, 1}, {0, 2}, {1, 2}}},
                                           {3, 5, {{0, 2, 4}}}, {5, 16, {{0, 3, 7, 11, 15}}}, {6, 16, {{0, 1, 2, 3, 4, 15}}}}) {
        const std::vector<Key> keys = Keys(set.n);
        const valtype policy = Policy(set.k, keys);
        for (const std::vector<int>& pick : set.picks) {
            std::string name = strprintf("%d-of-%d, signers", set.k, set.n);
            std::vector<Key> signers;
            for (int i : pick) {
                name += strprintf(" %d", i + 1);
                signers.push_back(keys[i]);
            }
            Spend& row = add(name, Output(policy), ScriptSig(signAll(signers, Output(policy)), policy), SCRIPT_ERR_OK);
            row.flags = RELAY;
            for (const Key& key : signers) row.keys.push_back(key.id);
        }
    }

    // One fault: a 2-of-3 with signers 1 and 2 unless the row says otherwise.
    const std::vector<Key> keys = Keys(3);
    const std::vector<int> two = {keys[0].id, keys[1].id};
    const std::vector<valtype> hashes = {keys[0].hash, keys[1].hash, keys[2].hash};
    const valtype policy = Policy(2, keys);
    const CScript spk = Output(policy);
    const std::vector<Signer> s = signAll(keys, spk);
    const CScript good = ScriptSig({s[0], s[1]}, policy);
    const std::vector<Key> sixteen = Keys(16);
    const Key& outside = *std::find_if(sixteen.begin(), sixteen.end(), [](const Key& key) { return key.id == 5; });
    const Signer stranger = signAll({outside}, spk)[0];

    add("one signer too few", spk, ScriptSig({s[0]}, policy), SCRIPT_ERR_INVALID_STACK_OPERATION);
    add("empty scriptSig", spk, CScript(), SCRIPT_ERR_INVALID_STACK_OPERATION);
    add("policy only", spk, ScriptSig({}, policy), SCRIPT_ERR_INVALID_STACK_OPERATION);
    {
        std::vector<valtype> seven = Chunks({s[0], s[1]});
        seven.erase(seven.begin());
        add("one item too few", spk, Pushes(seven) << policy, SCRIPT_ERR_INVALID_STACK_OPERATION);
    }
    add("one signer twice", spk, ScriptSig({s[0], s[0]}, policy), SCRIPT_ERR_PQ_MULTISIG_KEY);
    add("signers in the wrong order", spk, ScriptSig({s[1], s[0]}, policy), SCRIPT_ERR_PQ_MULTISIG_KEY);
    add("a key outside the policy", spk, ScriptSig({s[0], stranger}, policy), SCRIPT_ERR_PQ_MULTISIG_KEY);
    add("a key outside the policy, first", spk, ScriptSig({stranger, s[2]}, policy), SCRIPT_ERR_PQ_MULTISIG_KEY);
    valtype changed = policy;
    changed.back() ^= 1;
    add("a changed byte in a policy hash", spk, ScriptSig({s[0], s[1]}, changed), SCRIPT_ERR_PQ_MULTISIG_HASH);
    add("k changed from 2 to 1", spk, ScriptSig({s[0]}, RawPolicy(1, 3, hashes)), SCRIPT_ERR_PQ_MULTISIG_HASH);
    {
        // Policies the output commits to, so that only the policy check can refuse them.
        std::vector<valtype> many;
        for (const Key& key : Keys(16)) many.push_back(key.hash);
        std::vector<valtype> more = many;
        more.push_back(valtype(32, 0xff));
        valtype longer = policy, shorter = policy;
        longer.push_back(0);
        shorter.pop_back();
        const auto bad = [&](const std::string& name, const valtype& p, ScriptError result) {
            add(name, Output(p), ScriptSig(signAll({keys[0], keys[1]}, Output(p)), p), result);
        };
        bad("k is 0", RawPolicy(0, 3, hashes), SCRIPT_ERR_PQ_MULTISIG_POLICY);
        bad("k is above n", RawPolicy(4, 3, hashes), SCRIPT_ERR_PQ_MULTISIG_POLICY);
        bad("n is 17, 16 hashes", RawPolicy(2, 17, many), SCRIPT_ERR_PQ_MULTISIG_POLICY);
        bad("n is 17, 17 hashes", RawPolicy(2, 17, more), SCRIPT_ERR_PUSH_SIZE);
        bad("unsorted hashes", RawPolicy(2, 3, {hashes[1], hashes[0], hashes[2]}), SCRIPT_ERR_PQ_MULTISIG_POLICY);
        bad("duplicate hashes", RawPolicy(2, 3, {hashes[0], hashes[1], hashes[1]}), SCRIPT_ERR_PQ_MULTISIG_POLICY);
        bad("policy one byte too long", longer, SCRIPT_ERR_PQ_MULTISIG_POLICY);
        bad("policy one byte too short", shorter, SCRIPT_ERR_PQ_MULTISIG_POLICY);
    }

    const std::vector<valtype> items = Chunks({s[0], s[1]});
    const char* const CHUNK[] = {"sig a", "sig b", "pk a", "pk b"};
    for (size_t i = 0; i < items.size(); i++) {
        for (const bool longer : {false, true}) {
            if (longer && items[i].size() == 520) continue;   // cannot be pushed; chunk_sizes
            std::vector<valtype> wrong = items;
            if (longer) wrong[i].insert(wrong[i].begin(), 1);
            else wrong[i].erase(wrong[i].begin());
            add(strprintf("%s of signer %d one byte too %s", CHUNK[i % 4], i / 4 + 1, longer ? "long" : "short"), spk,
                Pushes(wrong) << policy, SCRIPT_ERR_PQ_CHUNK);
        }
    }
    {
        std::vector<valtype> shifted = items;   // the right length together, the wrong cut
        shifted[1].insert(shifted[1].begin(), shifted[0].back());
        shifted[0].pop_back();
        add("signature split at 519", spk, Pushes(shifted) << policy, SCRIPT_ERR_PQ_CHUNK);
    }
    for (const int type : {0x02, 0x03, 0x81, 0x00, 0x11}) {
        const auto typed = [&](int i) { return Signer(Sign(keys[i], digest(spk, type), type), keys[i].pk); };
        add(strprintf("hash type 0x%02x", type), spk, ScriptSig({s[0], typed(1)}, policy), SCRIPT_ERR_SIG_HASHTYPE);
        add(strprintf("hash type 0x%02x of the first signer", type), spk, ScriptSig({typed(0), s[1]}, policy), SCRIPT_ERR_SIG_HASHTYPE);
    }

    const auto spoil = [](Signer signer) { signer.first[100] ^= 1; return signer; };
    add("first signature changed", spk, ScriptSig({spoil(s[0]), s[1]}, policy), SCRIPT_ERR_PQ_MULTISIG_SIG);
    add("second signature changed", spk, ScriptSig({s[0], spoil(s[1])}, policy), SCRIPT_ERR_PQ_MULTISIG_SIG);
    add("signatures of the two signers swapped", spk, ScriptSig({{s[1].first, s[0].second}, {s[0].first, s[1].second}}, policy), SCRIPT_ERR_PQ_MULTISIG_SIG);
    {
        CMutableTransaction inputs = tx;
        inputs.vin.push_back(inputs.vin[0]);
        inputs.vin[1].prevout.n = 1;
        const uint256 d = Digest(CTransaction(inputs), 0, spk, AMOUNT, PQREADY);
        const CScript sig = ScriptSig({{Sign(keys[0], d), keys[0].pk}, {Sign(keys[1], d), keys[1].pk}}, policy);
        Spend& first = add("two inputs, input 1", spk, sig, SCRIPT_ERR_OK);
        first.tx = inputs;
        first.keys = two;
        Spend& second = add("signatures for another input", spk, sig, SCRIPT_ERR_PQ_MULTISIG_SIG);
        second.tx = inputs;
        second.nIn = 1;
    }
    add("another amount", spk, good, SCRIPT_ERR_PQ_MULTISIG_SIG).amount++;
    add("another output", spk, good, SCRIPT_ERR_PQ_MULTISIG_SIG).tx.vout[0].nValue--;
    add("another sequence", spk, good, SCRIPT_ERR_PQ_MULTISIG_SIG).tx.vin[0].nSequence = 0;
    add("another expiry height", spk, good, SCRIPT_ERR_PQ_MULTISIG_SIG).tx.nExpiryHeight++;
    add("another branch ID", spk, good, SCRIPT_ERR_PQ_MULTISIG_SIG).branch = VAULT;

    // One key in a policy and in a single-key coin: neither signature opens the other.
    const CScript single = Output(keys[0].hash, OP_CHECKPQSIG);
    const auto singleSig = [&](const valtype& sig) {
        std::vector<valtype> c = Chunks({{sig, keys[0].pk}});
        return CScript() << c[0] << c[1] << OP_2 << c[2] << c[3] << OP_2;
    };
    const valtype onePolicy = Policy(1, {keys[0]});
    const Signer ofSingle = signAll({keys[0]}, single)[0], ofOne = signAll({keys[0]}, Output(onePolicy))[0];
    add("a single-key signature reused", Output(onePolicy), ScriptSig({ofSingle}, onePolicy), SCRIPT_ERR_PQ_MULTISIG_SIG);
    {
        Spend& row = add("the single-key spend itself", single, singleSig(ofSingle.first), SCRIPT_ERR_OK);
        row.flags = RELAY;
        row.keys = {keys[0].id};
    }
    add("a multisig signature on the single-key coin", single, singleSig(ofOne.first), SCRIPT_ERR_EVAL_FALSE);

    const valtype policyHash = Bytes(PQMultisigPolicyHash(policy));
    const valtype hash31(policyHash.begin() + 1, policyHash.end());
    add("scheme 1", Output(policyHash, OP_CHECKPQMULTISIG, 1), good, SCRIPT_ERR_PQ_SCHEME);
    add("scheme 3", Output(policyHash, OP_CHECKPQMULTISIG, 3), good, SCRIPT_ERR_PQ_SCHEME);
    add("scheme as two bytes", CScript() << policyHash << valtype{2, 0} << OP_CHECKPQMULTISIG, good, SCRIPT_ERR_PQ_SCHEME);
    add("scheme as an empty item", CScript() << policyHash << OP_0 << OP_CHECKPQMULTISIG, good, SCRIPT_ERR_PQ_SCHEME);
    add("policy hash of 31 bytes", Output(hash31, OP_CHECKPQMULTISIG), good, SCRIPT_ERR_PQ_SIZE);
    {
        valtype hash33 = policyHash;
        hash33.push_back(0);
        add("policy hash of 33 bytes", Output(hash33, OP_CHECKPQMULTISIG), good, SCRIPT_ERR_PQ_SIZE);
    }
    add("Falcon off", spk, good, SCRIPT_ERR_PQ_SCHEME).flags = BLOCK & ~SCRIPT_VERIFY_PQ_FALCON;
    add("post-quantum rules off", spk, good, SCRIPT_ERR_BAD_OPCODE).flags = BLOCK & ~PQ;
    add("post-quantum rules off, Falcon on", spk, good, SCRIPT_ERR_BAD_OPCODE).flags = BLOCK & ~SCRIPT_VERIFY_PQ;

    // Other scripts. Every signature covers the whole script that runs.
    const auto group = [&](const CScript& script) { return ScriptSig(signAll({keys[0], keys[1]}, script), policy); };
    const CScript twice = Append(CScript(spk) << OP_VERIFY, spk);
    add("0xc3 twice", twice, Append(group(twice), group(twice)), SCRIPT_ERR_PQ_COUNT);
    {
        const CScript mixed = Append(CScript(spk) << OP_VERIFY, single);
        add("0xc3 and then 0xc2", mixed, Append(singleSig(signAll({keys[0]}, mixed)[0].first), group(mixed)), SCRIPT_ERR_PQ_COUNT);
        const CScript mixed2 = Append(CScript(single) << OP_VERIFY, spk);
        add("0xc2 and then 0xc3", mixed2, Append(group(mixed2), singleSig(signAll({keys[0]}, mixed2)[0].first)), SCRIPT_ERR_PQ_COUNT);
    }
    const CScript skipped = CScript() << OP_0 << OP_IF << OP_CHECKPQMULTISIG << OP_ENDIF << OP_1;
    add("0xc3 not executed", skipped, CScript(), SCRIPT_ERR_OK);
    add("0xc3 not executed, post-quantum rules off", skipped, CScript(), SCRIPT_ERR_OK).flags = SCRIPT_VERIFY_P2SH;
    const CScript wider = Append(CScript() << OP_1 << OP_DROP, spk);
    add("a longer script", wider, group(wider), SCRIPT_ERR_OK).keys = two;
    add("a longer script, signatures of the plain output", wider, good, SCRIPT_ERR_PQ_MULTISIG_SIG);
    {
        const CScript p2sh = GetScriptForDestination(CScriptID(spk));
        add("inside a P2SH coin", p2sh, CScript(good) << valtype(spk.begin(), spk.end()), SCRIPT_ERR_OK).keys = two;
    }
    {
        const CScript extra = Append(CScript() << OP_1, good);
        add("extra push below, block", spk, extra, SCRIPT_ERR_OK).keys = two;
        add("extra push below, relay", spk, extra, SCRIPT_ERR_CLEANSTACK).flags = RELAY;
    }

    // Two faults: the earlier step names the error. Steps 0 to 10 of the specification, pair by pair.
    const valtype zero = RawPolicy(0, 3, hashes);
    const auto items2 = [&](std::vector<valtype> list, const std::map<size_t, valtype>& change) {
        for (const auto& c : change) list[c.first] = c.second;
        return Pushes(list) << policy;
    };
    const auto cut = [](const valtype& v) { return valtype(v.begin() + 1, v.end()); };
    const auto typed = [](Signer signer) { signer.first.back() = 2; return signer; };
    add("0xc3 twice, post-quantum rules off", twice, Append(group(twice), group(twice)), SCRIPT_ERR_BAD_OPCODE).flags = SCRIPT_VERIFY_P2SH;   // 0, 1
    {
        const CScript again = CScript(spk) << OP_VERIFY << OP_CHECKPQMULTISIG;
        add("0xc3 again, on an empty stack", again, group(again), SCRIPT_ERR_PQ_COUNT);   // 1, 2
    }
    add("empty stack and scheme 1", Output(policyHash, OP_CHECKPQMULTISIG, 1), CScript(), SCRIPT_ERR_INVALID_STACK_OPERATION);   // 2, 3
    add("empty stack and Falcon off", spk, CScript(), SCRIPT_ERR_INVALID_STACK_OPERATION).flags = BLOCK & ~SCRIPT_VERIFY_PQ_FALCON;
    add("policy only and scheme 1", Output(policyHash, OP_CHECKPQMULTISIG, 1), ScriptSig({}, policy), SCRIPT_ERR_PQ_SCHEME);   // three items pass step 2
    add("scheme 1 and a policy hash of 31 bytes", Output(hash31, OP_CHECKPQMULTISIG, 1), good, SCRIPT_ERR_PQ_SCHEME);   // 3, 4
    add("policy hash of 31 bytes and bad policy", Output(hash31, OP_CHECKPQMULTISIG), ScriptSig({s[0], s[1]}, zero), SCRIPT_ERR_PQ_SIZE);   // 4, 5
    add("bad policy and bad hash", spk, ScriptSig({s[0], s[1]}, zero), SCRIPT_ERR_PQ_MULTISIG_POLICY);   // 5, 6
    add("bad hash and one signer too few", spk, ScriptSig({s[0]}, changed), SCRIPT_ERR_PQ_MULTISIG_HASH);   // 6, 7
    add("one signer too few, with a short key", spk, Pushes({items[0], items[1], items[2], cut(items[3])}) << policy, SCRIPT_ERR_INVALID_STACK_OPERATION);   // 7, 8
    add("bad hash type and a short key", spk, items2(Chunks({typed(s[0]), s[1]}), {{7, cut(items[7])}}), SCRIPT_ERR_PQ_CHUNK);   // 8, 9
    add("bad hash type and unknown key", spk, ScriptSig({typed(stranger), s[2]}, policy), SCRIPT_ERR_SIG_HASHTYPE);   // 9, 10
    add("unknown key, then a bad hash type", spk, ScriptSig({stranger, typed(s[2])}, policy), SCRIPT_ERR_SIG_HASHTYPE);
    add("first signature changed, then a bad hash type", spk, ScriptSig({spoil(s[0]), typed(s[1])}, policy), SCRIPT_ERR_SIG_HASHTYPE);
    add("unknown key with a changed signature", spk, ScriptSig({spoil(stranger), s[2]}, policy), SCRIPT_ERR_PQ_MULTISIG_KEY);   // in 10
    add("first signature changed, then an unknown key", spk, ScriptSig({spoil(s[0]), stranger}, policy), SCRIPT_ERR_PQ_MULTISIG_SIG);
    add("unknown key first, then a changed signature", spk, ScriptSig({stranger, spoil(s[0])}, policy), SCRIPT_ERR_PQ_MULTISIG_KEY);

    // Step 11: the pushed value is exactly 01. Any other true value passes every row above.
    const CScript isOne = CScript(spk) << OP_1 << OP_EQUAL, isTwo = CScript(spk) << OP_2 << OP_EQUAL;
    add("the pushed value is 01", isOne, group(isOne), SCRIPT_ERR_OK).keys = two;
    add("the pushed value is not 02", isTwo, group(isTwo), SCRIPT_ERR_EVAL_FALSE);

    // In step 10 the place of the key is tested before the signature.
    add("signers in the wrong order, the second signature changed", spk, ScriptSig({s[1], spoil(s[0])}, policy), SCRIPT_ERR_PQ_MULTISIG_KEY);
    // The count is per script: an executed 0xc2 in scriptSig (it pushes false, dropped) does not use up the one of scriptPubKey.
    add("0xc2 in scriptSig, then 0xc3", spk, Append(Append(singleSig(ofSingle.first), single) << OP_DROP, good), SCRIPT_ERR_OK).keys = two;
    return rows;
}

std::string SpendsJson(const std::vector<Spend>& rows)
{
    UniValue spends(UniValue::VARR);
    for (const Spend& s : rows) {
        const CTransaction tx(s.tx);
        CDataStream raw(SER_NETWORK, PROTOCOL_VERSION);
        raw << tx;
        UniValue row(UniValue::VOBJ), flags(UniValue::VARR);
        for (const auto& f : FLAG_NAMES) if (s.flags & f.second) flags.push_back(f.first);
        row.pushKV("name", s.name);
        row.pushKV("tx", Hex(raw));
        row.pushKV("nIn", (int)s.nIn);
        row.pushKV("amount", s.amount);
        row.pushKV("branchId", strprintf("%08x", s.branch));
        row.pushKV("scriptPubKey", Hex(s.scriptPubKey));
        row.pushKV("scriptSig", Hex(s.scriptSig));
        row.pushKV("flags", flags);
        row.pushKV("result", Name(s.result));
        if (!s.keys.empty() && !s.scriptPubKey.IsPayToScriptHash()) {
            const uint256 digest = Digest(tx, s.nIn, s.scriptPubKey, s.amount, s.branch);
            UniValue keys(UniValue::VARR), entropy(UniValue::VARR);
            for (const int key : s.keys) {
                keys.push_back(key);
                entropy.push_back(Hex(Entropy(key, digest)));
            }
            row.pushKV("keys", keys);
            row.pushKV("entropy", entropy);
            row.pushKV("sighash", Hex(digest));
        }
        spends.push_back(row);
    }
    UniValue doc(UniValue::VOBJ);
    doc.pushKV("format", "ycash-pq-multisig-spends-1");
    doc.pushKV("comment", "Falcon multisig spends (docs/plans/yellowback-pq-multisig-spec.md 3.9). Written by the node's "
                          "src/test/pq_multisig_tests.cpp; do not edit by hand. keys: places in `keys` of pq_multisig_static.json. "
                          "entropy: the 88 bytes of each signature, for tests only. The scriptSig in tx is empty. A valid spend that signs another "
                          "script than scriptPubKey, or nothing, has no keys, entropy or sighash.");
    doc.pushKV("spends", spends);
    return doc.write(1) + "\n";
}

/** Counts the signature checks of the real checker. */
class CountingChecker : public TransactionSignatureChecker
{
public:
    mutable int calls = 0;
    CountingChecker(const CTransaction* tx, const PrecomputedTransactionData& txdata, unsigned int nIn, CAmount amount)
        : TransactionSignatureChecker(tx, txdata, nIn, amount) {}
    bool CheckPQSig(uint8_t scheme, const valtype& sig, const valtype& pk, const CScript& script, uint32_t branch) const override
    {
        calls++;
        return TransactionSignatureChecker::CheckPQSig(scheme, sig, pk, script, branch);
    }
};

const valtype ONE(1, 1);

/** k signers, keys 0 .. k-1, of a policy of the harness's n made-up keys, then policy, its hash and the scheme. */
std::vector<valtype> MadeUp(int k, int n)
{
    std::vector<valtype> hashes, stack;
    for (int i = 0; i < n; i++) hashes.push_back(pq_multisig_fuzz::Keys()[i].first);
    std::vector<Signer> signers;
    for (int i = 0; i < k; i++) signers.emplace_back(valtype(667, 1), pq_multisig_fuzz::Keys()[i].second);
    stack = Chunks(signers);
    const valtype policy = RawPolicy(k, n, hashes);
    stack.push_back(policy);
    stack.push_back(Bytes(PQMultisigPolicyHash(policy)));
    stack.push_back(valtype(1, FALCON));
    return stack;
}

/** Inputs of the fuzz target, by name. */
std::vector<std::pair<std::string, valtype>> Seeds()
{
    const unsigned char none = 0xff;
    const auto minus = [](int v) { return (unsigned char)-v; };
    return {
        {"1_of_1", {0, 2, 1, 1, 1, none}},
        {"2_of_3", {0, 2, 2, 3, 2, none}},
        {"5_of_16", {0, 2, 5, 16, 5, none}},
        {"16_of_16", {0, 2, 16, 16, 16, none}},
        {"last_two_of_16", {0, 2, 2, 16, 2, none, 2, 0, 14, 2, 1, 15}},
        {"item_below", {64, 2, 2, 3, 2, none}},
        {"signer_too_many", {0, 2, 2, 3, 3, none, 2, 0, 9, 2, 1, 0, 2, 2, 2}},
        {"relay_flags", {4 | 8, 2, 2, 3, 2, none}},
        {"twice", {32, 2, 2, 3, 2, none}},
        {"no_falcon", {1, 2, 2, 3, 2, none}},
        {"no_pq", {2, 2, 2, 3, 2, none}},
        {"scheme_empty", {0, none, 2, 3, 2, none}},
        {"scheme_1", {0, 1, 2, 3, 2, none}},
        {"scheme_3", {0, 3, 2, 3, 2, none}},
        {"scheme_two_bytes", {0, 2, 2, 3, 2, none, 7, 0, 1}},
        {"hash_31", {0, 2, 2, 3, 2, none, 6, 0, 31}},
        {"hash_33", {0, 2, 2, 3, 2, none, 6, 0, 33}},
        {"k_0", {0, 2, 0, 3, 2, none}},
        {"k_above_n", {0, 2, 4, 3, 4, none}},
        {"n_0", {0, 2, 1, 0, 1, none}},
        {"n_0_long", {0, 2, 0, 0, 1, none, 5, 0, 32}},
        {"n_17", {0, 2, 2, 17, 2, none}},
        {"policy_long", {0, 2, 2, 3, 2, none, 5, 0, 1}},
        {"policy_short", {0, 2, 2, 3, 2, none, 5, 0, minus(1)}},
        {"policy_unsorted", {0, 2, 2, 3, 2, none, 3, 0, 1}},
        {"policy_last_two_unsorted", {0, 2, 2, 3, 2, none, 3, 1, 2}},
        {"policy_twice_the_same", {0, 2, 2, 3, 2, none, 4, 1, 2}},
        {"another_policy_hash", {16, 2, 2, 3, 2, none}},
        {"one_signer_too_few", {0, 2, 2, 3, 1, none}},
        {"one_item_too_few", {0, 2, 2, 3, 2, none, 7, 0, 0}},
        {"one_item_too_few_and_one_below", {64, 2, 2, 3, 2, none, 7, 7, 0}},
        {"no_signer", {0, 2, 2, 3, 0, none}},
        {"chunk_0_short", {0, 2, 2, 3, 2, none, 0, 0, minus(1)}},
        {"chunk_0_long", {0, 2, 2, 3, 2, none, 0, 0, 1}},
        {"chunk_1_empty", {0, 2, 2, 3, 2, none, 0, 1, minus(127), 0, 1, minus(128)}},
        {"chunk_5_long", {0, 2, 2, 3, 2, none, 0, 5, 1}},
        {"chunk_6_long", {0, 2, 2, 3, 2, none, 0, 6, 1}},
        {"chunk_7_short", {0, 2, 2, 3, 2, none, 0, 7, minus(1)}},
        {"hash_type_0", {0, 2, 2, 3, 2, none, 1, 0, 0}},
        {"hash_type_0x81", {4, 2, 2, 3, 2, none, 1, 1, 0x81}},
        {"hash_type_0x11", {0, 2, 2, 3, 2, none, 1, 1, 0x11}},
        {"unknown_key", {0, 2, 2, 3, 2, none, 2, 1, 5}},
        {"same_key_twice", {0, 2, 2, 3, 2, none, 2, 1, 0}},
        {"keys_descending", {0, 2, 2, 3, 2, none, 2, 0, 1, 2, 1, 0}},
        {"first_signature_refused", {0, 2, 2, 3, 2, 0}},
        {"second_signature_refused", {0, 2, 2, 3, 2, 1}},
        {"unknown_key_and_hash_type", {0, 2, 2, 3, 2, none, 2, 0, 5, 1, 1, 2}},
        {"refused_then_unknown_key", {0, 2, 2, 3, 2, 0, 2, 1, 5}},
    };
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_multisig_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(opcode)
{
    BOOST_CHECK(PQMultisigBuilt());
    BOOST_CHECK_EQUAL((int)OP_CHECKPQMULTISIG, 0xc3);
    BOOST_CHECK_EQUAL(std::string(GetOpName(OP_CHECKPQMULTISIG)), "OP_CHECKPQMULTISIG");

    // An opcode only with SCRIPT_VERIFY_PQ; skipped where it is not executed.
    for (const unsigned int flags : {0U, 0U | SCRIPT_VERIFY_PQ_FALCON, STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_PQ_FALCON, 0U | SCRIPT_VERIFY_PQ, PQ}) {
        RecordingChecker checker;
        BOOST_CHECK_EQUAL(Name(Eval(CScript() << OP_CHECKPQMULTISIG, flags, checker, MadeUp(1, 1))),
                          !(flags & SCRIPT_VERIFY_PQ) ? "BAD_OPCODE" : flags & SCRIPT_VERIFY_PQ_FALCON ? "OK" : "PQ_SCHEME");
        BOOST_CHECK_EQUAL(checker.calls.size(), flags == PQ ? 1U : 0U);
        BOOST_CHECK_EQUAL(Name(Eval(CScript() << OP_0 << OP_IF << OP_CHECKPQMULTISIG << OP_CHECKPQMULTISIG << OP_ENDIF, flags)), "OK");
    }

    // Unexecuted it counts to the 201 operations, as any opcode.
    CScript many = CScript() << OP_0 << OP_IF;
    for (int i = 0; i < 199; i++) many << OP_CHECKPQMULTISIG;
    BOOST_CHECK_EQUAL(Name(Eval(CScript(many) << OP_ENDIF, PQ)), "OK");
    BOOST_CHECK_EQUAL(Eval(CScript(many) << OP_CHECKPQMULTISIG << OP_ENDIF, PQ), SCRIPT_ERR_OP_COUNT);

    // No signature operation of consensus, counted either way.
    const CScript out = Output(valtype(34, 1));
    BOOST_CHECK_EQUAL(out.size(), 35U);
    BOOST_CHECK_EQUAL(out.GetSigOpCount(false), 0U);
    BOOST_CHECK_EQUAL(out.GetSigOpCount(true), 0U);
    BOOST_CHECK_EQUAL(GetScriptForDestination(CScriptID(out)).GetSigOpCount(CScript() << valtype(out.begin(), out.end())), 0U);
}

BOOST_AUTO_TEST_CASE(error_texts)
{
    BOOST_CHECK_EQUAL(std::string(ScriptErrorString(SCRIPT_ERR_PQ_MULTISIG_POLICY)), "OP_CHECKPQMULTISIG policy malformed");
    BOOST_CHECK_EQUAL(std::string(ScriptErrorString(SCRIPT_ERR_PQ_MULTISIG_HASH)), "OP_CHECKPQMULTISIG policy does not match the output");
    BOOST_CHECK_EQUAL(std::string(ScriptErrorString(SCRIPT_ERR_PQ_MULTISIG_KEY)), "OP_CHECKPQMULTISIG key not in the policy or out of order");
    BOOST_CHECK_EQUAL(std::string(ScriptErrorString(SCRIPT_ERR_PQ_MULTISIG_SIG)), "OP_CHECKPQMULTISIG signature invalid");
}

BOOST_AUTO_TEST_CASE(static_policies)
{
    const std::vector<UniValue>& rows = Static()["policies"].getValues();
    BOOST_CHECK_EQUAL(rows.size(), 13U);
    for (const UniValue& row : rows) {
        const std::string name = row["name"].get_str();
        const valtype policy = ParseHex(row["policy"].get_str());
        const auto parsed = ParsePQMultisigPolicy(policy);
        BOOST_REQUIRE_MESSAGE(parsed, name);
        BOOST_CHECK_EQUAL((int)parsed->k, row["k"].get_int());
        BOOST_CHECK_EQUAL((int)parsed->keyHashes.size(), row["n"].get_int());
        std::vector<std::string> want, got;
        for (const UniValue& h : row["keyhashes"].getValues()) want.push_back(h.get_str());
        std::sort(want.begin(), want.end());
        for (const uint256& h : parsed->keyHashes) got.push_back(Hex(h));
        BOOST_CHECK_MESSAGE(got == want, name);
        BOOST_CHECK_EQUAL(Hex(PQMultisigPolicyHash(policy)), row["policyhash"].get_str());
        BOOST_CHECK_EQUAL(Hex(Output(policy)), row["script"].get_str());
    }

    const std::vector<UniValue>& bad = Static()["invalid_policies"].getValues();
    BOOST_CHECK_EQUAL(bad.size(), 16U);
    for (const UniValue& row : bad) {
        const valtype policy = ParseHex(row["policy"].get_str());
        BOOST_CHECK_MESSAGE(!ParsePQMultisigPolicy(policy), row["reason"].get_str());
        // The output commits to it.
        std::vector<valtype> stack = MadeUp(2, 3);
        stack[8] = policy;
        stack[9] = Bytes(PQMultisigPolicyHash(policy));
        RecordingChecker checker;
        BOOST_CHECK_EQUAL(Name(Eval(CScript() << OP_CHECKPQMULTISIG, PQ, checker, stack)), row["error"].get_str());
        BOOST_CHECK(checker.calls.empty());
    }
}

BOOST_AUTO_TEST_CASE(policy_order)
{
    // Ascending as unsigned bytes from the first byte on, whichever byte decides.
    for (size_t byte = 0; byte < 32; byte++) {
        valtype low(32, 0x80), high(32, 0x80);
        low[byte] = 0x7f;
        for (size_t i = byte + 1; i < 32; i++) low[i] = 0xff;
        for (size_t at = 0; at < 15; at++) {
            std::vector<valtype> h;
            for (size_t i = 0; i < 16; i++) h.push_back(i < at ? valtype(32, i) : valtype(32, 0xe0 + i));
            h[at] = low;
            h[at + 1] = high;
            BOOST_CHECK(ParsePQMultisigPolicy(RawPolicy(3, 16, h)));
            std::swap(h[at], h[at + 1]);
            BOOST_CHECK(!ParsePQMultisigPolicy(RawPolicy(3, 16, h)));
            h[at] = h[at + 1];
            BOOST_CHECK(!ParsePQMultisigPolicy(RawPolicy(3, 16, h)));
        }
    }
    // Every k and n.
    std::vector<valtype> h;
    for (int n = 0; n < 256; n++) {
        for (int k = 0; k < 256; k++) {
            BOOST_CHECK_EQUAL((bool)ParsePQMultisigPolicy(RawPolicy(k, n, h)), n >= 1 && n <= 16 && k >= 1 && k <= n);
        }
        h.push_back(valtype(32, n));
    }
}

BOOST_AUTO_TEST_CASE(spend_vectors)
{
    const std::vector<Spend> built = Spends();
    const std::string text = SpendsJson(built);
    if (const char* path = std::getenv("PQ_MULTISIG_VECTORS_WRITE")) std::ofstream(path, std::ios::binary) << text;
    // Byte for byte: keys and signatures are computed again.
    const std::string file(json_tests::pq_multisig_spends, json_tests::pq_multisig_spends + sizeof(json_tests::pq_multisig_spends));
    BOOST_CHECK_MESSAGE(file == text, "src/test/data/pq_multisig_spends.json differs from the spends made here");

    // Each row from the file alone.
    std::map<std::string, int> results;
    const UniValue doc = VECTORS(pq_multisig_spends, "ycash-pq-multisig-spends-1");
    for (const UniValue& row : doc["spends"].getValues()) {
        const std::string name = row["name"].get_str(), want = row["result"].get_str();
        BOOST_TEST_CONTEXT(name) {
            CDataStream ss(ParseHex(row["tx"].get_str()), SER_NETWORK, PROTOCOL_VERSION);
            CMutableTransaction mtx;
            ss >> mtx;
            const unsigned int nIn = row["nIn"].get_int();
            const CScript spk = Script(ParseHex(row["scriptPubKey"].get_str())), sig = Script(ParseHex(row["scriptSig"].get_str()));
            mtx.vin[nIn].scriptSig = sig;
            const CTransaction tx(mtx);
            const CAmount amount = row["amount"].get_int64();
            const uint32_t branch = strtoul(row["branchId"].get_str().c_str(), nullptr, 16);
            unsigned int flags = 0;
            for (const UniValue& f : row["flags"].getValues()) flags |= FLAG_NAMES.at(f.get_str());

            const PrecomputedTransactionData txdata(tx, std::vector<CTxOut>(tx.vin.size()));
            const CountingChecker checker(&tx, txdata, nIn, amount);
            ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
            BOOST_CHECK_EQUAL(VerifyScript(sig, spk, flags, checker, branch, &err), want == "OK");
            BOOST_CHECK_EQUAL(Name(err), want);
            results[want]++;

            // The library of other programs gives the same answer.
            CDataStream raw(SER_NETWORK, PROTOCOL_VERSION);
            raw << tx;
            const valtype bytes(raw.begin(), raw.end());
            zcash_script_error libErr;
            BOOST_CHECK_EQUAL(zcash_script_verify(&spk[0], spk.size(), amount, bytes.data(), bytes.size(), nIn, flags, branch, &libErr), want == "OK");
            BOOST_CHECK_EQUAL(libErr, zcash_script_ERR_OK);

            // One check for each signer of a valid spend; none before every other rule holds; a bad first signature ends it.
            if (row.exists("sighash")) {
                BOOST_CHECK_EQUAL(Hex(Digest(tx, nIn, spk, amount, branch)), row["sighash"].get_str());
                BOOST_CHECK_EQUAL(checker.calls, (int)row["keys"].size() + (name == "0xc2 in scriptSig, then 0xc3" ? 1 : 0));
            }
            const std::vector<std::string> early = {"BAD_OPCODE", "INVALID_STACK_OPERATION", "PQ_SCHEME", "PQ_SIZE", "PQ_MULTISIG_POLICY",
                                                    "PQ_MULTISIG_HASH", "PQ_CHUNK", "SIG_HASHTYPE", "PUSH_SIZE"};
            if (std::count(early.begin(), early.end(), want)) BOOST_CHECK_EQUAL(checker.calls, 0);
            if (name == "first signature changed" || name == "first signature changed, then an unknown key") BOOST_CHECK_EQUAL(checker.calls, 1);
            if (name == "second signature changed") BOOST_CHECK_EQUAL(checker.calls, 2);
            if (name == "signers in the wrong order, the second signature changed") BOOST_CHECK_EQUAL(checker.calls, 1);
            if (name.find("a key outside the policy, first") == 0 || name.find("unknown key") == 0) BOOST_CHECK_EQUAL(checker.calls, 0);
        }
    }
    for (const auto& e : ERROR_NAMES) BOOST_CHECK_MESSAGE(results[e.second] > 0, "no row with " << e.second);
}

BOOST_AUTO_TEST_CASE(what_the_checker_gets)
{
    // The script that runs, the branch ID, and each signer's own signature and key; never false on the stack.
    const CScript script = CScript() << OP_NOP << OP_NOP << OP_CHECKPQMULTISIG;
    std::vector<valtype> stack = MadeUp(3, 5), after;
    stack.insert(stack.begin(), valtype(3, 9));
    for (int signer = 0; signer < 3; signer++) stack[1 + 4 * signer][0] = signer;
    RecordingChecker checker;
    BOOST_CHECK_EQUAL(Name(Eval(script, PQ, checker, stack, &after)), "OK");
    BOOST_CHECK(after == (std::vector<valtype>{valtype(3, 9), ONE}));
    BOOST_REQUIRE_EQUAL(checker.calls.size(), 3U);
    for (int signer = 0; signer < 3; signer++) {
        const pq_multisig_fuzz::Call& call = checker.calls[signer];
        BOOST_CHECK_EQUAL((int)call.scheme, 2);
        BOOST_CHECK(call.script == script);
        BOOST_CHECK_EQUAL(call.branch, PQREADY);
        BOOST_CHECK(call.pk == pq_multisig_fuzz::Keys()[signer].second);
        valtype sig(667, 1);
        sig[0] = signer;
        BOOST_CHECK(call.sig == sig);
    }
    for (int bad = 0; bad < 3; bad++) {
        RecordingChecker refusing;
        refusing.refuse = bad;
        BOOST_CHECK_EQUAL(Name(Eval(script, PQ, refusing, stack)), "PQ_MULTISIG_SIG");
        BOOST_CHECK_EQUAL((int)refusing.calls.size(), bad + 1);
    }
    // No error is asked for.
    BOOST_CHECK(!EvalScript(stack, script, SCRIPT_VERIFY_PQ, checker, PQREADY, nullptr));
}

BOOST_AUTO_TEST_CASE(every_set)
{
    // Consensus has no limit on k of its own.
    for (int n = 1; n <= 16; n++) {
        for (int k = 1; k <= n; k++) {
            RecordingChecker checker;
            std::vector<valtype> after;
            BOOST_CHECK_EQUAL(Name(Eval(CScript() << OP_CHECKPQMULTISIG, PQ, checker, MadeUp(k, n), &after)), "OK");
            BOOST_CHECK_EQUAL((int)checker.calls.size(), k);
            BOOST_CHECK(after == std::vector<valtype>{ONE});
        }
    }
}

BOOST_AUTO_TEST_CASE(chunk_sizes)
{
    // Every length of every chunk of both signers, those that cannot be pushed too.
    const std::vector<valtype> good = MadeUp(2, 3);
    const size_t want[4] = {520, 147, 520, 377};
    for (size_t i = 0; i < 8; i++) {
        for (size_t size = 0; size <= 525; size++) {
            std::vector<valtype> stack = good;
            stack[i].resize(size, 1);
            RecordingChecker checker;
            BOOST_CHECK_EQUAL(Name(Eval(CScript() << OP_CHECKPQMULTISIG, PQ, checker, stack)), size == want[i % 4] ? "OK" : "PQ_CHUNK");
        }
    }
}

BOOST_AUTO_TEST_CASE(hash_types)
{
    for (const unsigned int flags : {PQ, PQ | SCRIPT_VERIFY_STRICTENC}) {
        for (int type = 0; type < 256; type++) {
            for (const size_t signer : {0, 1}) {
                std::vector<valtype> stack = MadeUp(2, 3);
                stack[4 * signer + 1].back() = type;
                RecordingChecker checker;
                BOOST_CHECK_EQUAL(Name(Eval(CScript() << OP_CHECKPQMULTISIG, flags, checker, stack)), type == 1 ? "OK" : "SIG_HASHTYPE");
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(scheme_byte)
{
    for (int scheme = 0; scheme < 256; scheme++) {
        std::vector<valtype> stack = MadeUp(2, 3);
        stack.back() = valtype(1, scheme);
        RecordingChecker checker;
        BOOST_CHECK_EQUAL(Name(Eval(CScript() << OP_CHECKPQMULTISIG, PQ | SCRIPT_VERIFY_PQ_BONSAI, checker, stack)), scheme == 2 ? "OK" : "PQ_SCHEME");
    }
}

BOOST_AUTO_TEST_CASE(fuzz_seeds)
{
    for (const auto& seed : Seeds()) {
        if (const char* dir = std::getenv("PQ_MULTISIG_CORPUS_WRITE")) {
            std::ofstream((std::string(dir) + "/" + seed.first + ".bin").c_str(), std::ios::binary).write((const char*)seed.second.data(), seed.second.size());
        }
        int rc = 1;
        BOOST_REQUIRE_NO_THROW(rc = pq_multisig_fuzz::Run(seed.second));
        BOOST_CHECK_MESSAGE(rc == 0, seed.first << ": property " << -rc);
    }
}

BOOST_AUTO_TEST_CASE(random_stacks_against_the_model)
{
    FastRandomContext rng(true);
    std::map<ScriptError, int> seen;
    for (int i = 0; i < 50000; i++) {
        const unsigned char n = 1 + rng.randrange(16), k = 1 + rng.randrange(n);
        const bool any = rng.randrange(20) == 0;
        valtype data = {(unsigned char)(rng.randrange(8) ? 0 : 1 << rng.randrange(7)), (unsigned char)(rng.randrange(30) ? 2 : rng.randrange(256)),
                        any ? (unsigned char)rng.randrange(19) : k, any ? (unsigned char)rng.randrange(19) : n,
                        (unsigned char)(rng.randrange(15) ? k : rng.randrange(25)), (unsigned char)(rng.randrange(5) ? 0xff : rng.randrange(k))};
        for (int edits = rng.randrange(4); edits > 0; edits--) {
            data.push_back(rng.randrange(8));
            data.push_back(rng.randrange(256));
            data.push_back(rng.randrange(256));
        }
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        const int rc = pq_multisig_fuzz::Run(data, &err);
        BOOST_REQUIRE_MESSAGE(rc == 0, Hex(data) << ": property " << -rc);
        seen[err]++;
    }
    for (const ScriptError e : {SCRIPT_ERR_OK, SCRIPT_ERR_BAD_OPCODE, SCRIPT_ERR_PQ_COUNT, SCRIPT_ERR_INVALID_STACK_OPERATION, SCRIPT_ERR_PQ_SCHEME,
                                SCRIPT_ERR_PQ_SIZE, SCRIPT_ERR_PQ_MULTISIG_POLICY, SCRIPT_ERR_PQ_MULTISIG_HASH, SCRIPT_ERR_PQ_CHUNK,
                                SCRIPT_ERR_SIG_HASHTYPE, SCRIPT_ERR_PQ_MULTISIG_KEY, SCRIPT_ERR_PQ_MULTISIG_SIG}) {
        BOOST_CHECK_MESSAGE(seen[e] >= 100, Name(e) << ": " << seen[e]);
    }
}

BOOST_AUTO_TEST_SUITE_END()
