// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The Falcon multisig RPCs that need no wallet: pqmultisig_create, _decode, _combine and _finalize (spec 4.3; the
// container and the record are pqmultisig_tx.h). The node adds what needs its state: the amount check against the coin
// set and the mempool, the next block's branch ID and height, and the script check before it answers.

#include "amount.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "core_io.h"
#include "crypto/pq/scheme.h"
#include "key_io.h"
#include "main.h"
#include "net.h"
#include "policy/policy.h"
#include "policy/pqmultisigpolicy.h"
#include "pqmultisig_tx.h"
#include "rpc/register.h"
#include "rpc/server.h"
#include "script/interpreter.h"
#include "script/pqmultisig.h"
#include "script/standard.h"
#include "sync.h"
#include "txmempool.h"
#include "util/moneystr.h"
#include "util/strencodings.h"

#include <univalue.h>

using namespace pqmultisig;

namespace {

/** Every call refuses while the node is built without the multisig forms (script/pqmultisig.h). */
void RequireForms()
{
    if (!PQMultisigFormsBuilt()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-not-active: this node is built without Falcon multisig addresses");
    }
}

std::string NetworkIDOrThrow()
{
    const std::string id = Params().NetworkIDString();
    uint8_t b;
    if (!NetworkByte(id, b)) throw JSONRPCError(RPC_INTERNAL_ERROR, "pqmultisig: unknown network " + id);
    return id;
}

uint8_t ReaderNetwork()
{
    uint8_t b = 0;
    NetworkByte(NetworkIDOrThrow(), b);
    return b;
}

[[noreturn]] void Throw(const Error& e) { throw JSONRPCError(RPC_INVALID_PARAMETER, e.what()); }

Container Read(const UniValue& text)
{
    if (!text.isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-container-malformed: a container is a string of base64");
    try {
        return DecodeContainer(text.get_str(), ReaderNetwork());
    } catch (const Error& e) {
        Throw(e);
    }
}

/**
 * "checked" when every input's coin is in the coin set or the mempool with the container's amount and the policy's
 * script, "unknown" when one is not found. A coin that is found and differs is pqmultisig-amount-mismatch.
 */
std::string CheckAmounts(const Container& c)
{
    LOCK2(cs_main, mempool.cs);
    CCoinsViewMemPool viewMempool(pcoinsTip, mempool);
    CCoinsViewCache view(&viewMempool);
    const CScript script = c.Script();
    bool all = true;
    for (size_t i = 0; i < c.tx.vin.size(); i++) {
        const COutPoint& op = c.tx.vin[i].prevout;
        const CCoins* coins = view.AccessCoins(op.hash);
        if (!coins || !coins->IsAvailable(op.n)) {
            all = false;
            continue;
        }
        const CTxOut& out = coins->vout[op.n];
        if (out.nValue != c.amounts[i] || out.scriptPubKey != script) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("pqmultisig-amount-mismatch: input %u, %s:%u, holds %s at another script or amount",
                                                                i, op.hash.GetHex(), op.n, FormatMoney(out.nValue)));
        }
    }
    return all ? "checked" : "unknown";
}

/** The next block's height and branch ID. */
int NextHeight()
{
    LOCK(cs_main);
    return chainActive.Height() + 1;
}

/** pqmultisig-branch-changed, then pqmultisig-expired, for sign and finalize. */
void CheckBranchAndExpiry(const Container& c, int next)
{
    const uint32_t branch = CurrentEpochBranchId(next, Params().GetConsensus());
    if (c.branchId != branch) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("pqmultisig-branch-changed: the signatures use branch ID %08x, the next block %08x", c.branchId, branch));
    }
    if (c.tx.nExpiryHeight != 0 && c.tx.nExpiryHeight < (uint32_t)next) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("pqmultisig-expired: expiry height %u, next block %d", c.tx.nExpiryHeight, next));
    }
}

UniValue Summary(const Container& c, const std::string& amounts)
{
    const std::string net = NetworkID(c.network);
    KeyIO keyIO(Params());
    const CScript change = c.Script();
    UniValue inputs(UniValue::VARR), outputs(UniValue::VARR), signers(UniValue::VARR);
    for (size_t i = 0; i < c.tx.vin.size(); i++) {
        UniValue in(UniValue::VOBJ);
        in.pushKV("txid", c.tx.vin[i].prevout.hash.GetHex());
        in.pushKV("vout", (int64_t)c.tx.vin[i].prevout.n);
        in.pushKV("amount", ValueFromAmount(c.amounts[i]));
        inputs.push_back(in);
    }
    for (const CTxOut& o : c.tx.vout) {
        UniValue out(UniValue::VOBJ);
        CTxDestination dest;
        out.pushKV("address", ExtractDestination(o.scriptPubKey, dest) ? keyIO.EncodeDestination(dest) : "");
        out.pushKV("scriptPubKey", HexStr(o.scriptPubKey.begin(), o.scriptPubKey.end()));
        out.pushKV("amount", ValueFromAmount(o.nValue));
        out.pushKV("ismultisigchange", o.scriptPubKey == change);
        outputs.push_back(out);
    }
    const std::vector<bool> valid = c.Validity();
    size_t have = 0;
    for (size_t j = 0; j < c.signers.size(); j++) {
        UniValue s(UniValue::VOBJ);
        s.pushKV("key", KeyAddress(net, c.parsed.keyHashes[c.signers[j].index]));
        s.pushKV("valid", (bool)valid[j]);
        signers.push_back(s);
        have += valid[j];
    }
    UniValue r(UniValue::VOBJ);
    r.pushKV("version", (int)CONTAINER_VERSION);
    r.pushKV("network", net);
    r.pushKV("branchid", strprintf("%08x", c.branchId));
    r.pushKV("address", PolicyAddress(net, PQMultisigPolicyHash(c.policy)));
    r.pushKV("k", (int64_t)c.parsed.k);
    r.pushKV("n", (int64_t)c.parsed.keyHashes.size());
    r.pushKV("inputs", inputs);
    r.pushKV("outputs", outputs);
    r.pushKV("fee", ValueFromAmount(c.Fee()));
    r.pushKV("expiryheight", (int64_t)c.tx.nExpiryHeight);
    r.pushKV("signers", signers);
    r.pushKV("have", (int64_t)have);
    r.pushKV("need", (int64_t)c.parsed.k);
    r.pushKV("complete", have >= c.parsed.k);
    r.pushKV("amounts", amounts);
    return r;
}

} // namespace

UniValue pqmultisig_create(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 2) {
        throw std::runtime_error(
            "pqmultisig_create k [\"key\",...]\n"
            "\nThe Falcon multisig address of k signatures out of the given keys. Saves nothing.\n"
            "Every person gives an \"sqf…\" address (pqmultisig_newkey); the order does not matter.\n"
            "Compare the address you get with the other people's in a second way: a swapped key gives someone a seat.\n"
            "\nArguments:\n"
            "1. k          (numeric, required) The number of signatures a spend needs, 1 to 5\n"
            "2. keys       (array, required) 2 to 16 Falcon (FN-DSA-512) \"sqf…\" addresses of this network, or public keys in hex (1,794 digits)\n"
            "\nResult:\n"
            "{\n"
            "  \"address\" : \"sqk…\",       (string) The multisig address\n"
            "  \"policyhash\" : \"hex\",     (string) The policy hash, as in the script\n"
            "  \"scriptPubKey\" : \"hex\",   (string) 20 <policyhash> 52 c3\n"
            "  \"scheme\" : 2,             (numeric) FN-DSA-512\n"
            "  \"k\" : n, \"n\" : n,          (numeric) The policy\n"
            "  \"keys\" : [\"sqf…\",...],    (array) The keys in policy order\n"
            "  \"record\" : {...},         (object) The policy record: every person saves it before the address is used\n"
            "  \"spendsize\" : n           (numeric) The size in bytes of one input that spends a coin of this address\n"
            "}\n"
            "\nErrors, the first that applies: pqmultisig-n-out-of-range, pqmultisig-k-out-of-range, pqmultisig-k-not-relayable,\n"
            "then for each key in the order given pqmultisig-key-invalid or pqmultisig-key-scheme, then pqmultisig-duplicate-key.\n"
            "\nExamples:\n"
            + HelpExampleCli("pqmultisig_create", "2 '[\"rqf…\",\"rqf…\",\"rqf…\"]'")
            + HelpExampleRpc("pqmultisig_create", "2, [\"rqf…\",\"rqf…\",\"rqf…\"]"));
    }
    RequireForms();
    const std::string net = NetworkIDOrThrow();
    if (!params[0].isNum()) throw JSONRPCError(RPC_TYPE_ERROR, "k is a number");
    if (!params[1].isArray()) throw JSONRPCError(RPC_TYPE_ERROR, "keys is an array");
    int64_t k = -1;
    if (!ParseInt64(params[0].getValStr(), &k)) k = -1;
    std::vector<std::string> entries;
    for (const UniValue& e : params[1].getValues()) {
        if (!e.isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-key-invalid: a key is a string");
        entries.push_back(e.get_str());
    }
    std::vector<unsigned char> policy;
    try {
        policy = CreatePolicy(net, k, entries);
    } catch (const Error& e) {
        Throw(e);
    }
    const std::optional<PQMultisigPolicy> parsed = ParsePQMultisigPolicy(policy);
    const uint256 hash = PQMultisigPolicyHash(policy);
    const CScript script = PolicyScript(policy);
    const UniValue record = MakeRecord(net, policy);
    UniValue r(UniValue::VOBJ);
    r.pushKV("address", PolicyAddress(net, hash));
    r.pushKV("policyhash", HexStr(hash.begin(), hash.end()));
    r.pushKV("scriptPubKey", HexStr(script.begin(), script.end()));
    r.pushKV("scheme", (int)pq::SCHEME_FN_DSA_512);
    r.pushKV("k", (int64_t)parsed->k);
    r.pushKV("n", (int64_t)parsed->keyHashes.size());
    r.pushKV("keys", record["keys"]);
    r.pushKV("record", record);
    r.pushKV("spendsize", (int64_t)PQMultisigSpendInputSize(parsed->k, parsed->keyHashes.size()));
    return r;
}

UniValue pqmultisig_decode(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1) {
        throw std::runtime_error(
            "pqmultisig_decode \"container\"\n"
            "\nShow what a Falcon multisig container holds: read this before you sign.\n"
            "For a large container use ycash-cli -stdin, because a system may limit the length of one argument.\n"
            "\nArguments:\n"
            "1. container  (string, required) The container, base64\n"
            "\nResult:\n"
            "{\n"
            "  \"version\" : 1, \"network\" : \"…\", \"branchid\" : \"hex\", (the branch ID the signatures use)\n"
            "  \"address\" : \"sqk…\", \"k\" : n, \"n\" : n,\n"
            "  \"inputs\" : [{\"txid\", \"vout\", \"amount\"},...],\n"
            "  \"outputs\" : [{\"address\", \"scriptPubKey\", \"amount\", \"ismultisigchange\"},...],\n"
            "  \"fee\" : x.xxx, \"expiryheight\" : n,  (0: the transaction never expires)\n"
            "  \"signers\" : [{\"key\" : \"sqf…\", \"valid\" : true|false},...],\n"
            "  \"have\" : n, \"need\" : n, \"complete\" : true|false, (have counts valid records only)\n"
            "  \"amounts\" : \"checked\"|\"unknown\" (checked: this node found every coin with the amount the container says)\n"
            "}\n"
            "\nErrors: the reader's (pqmultisig-container-malformed, -version, -network, -shape), then pqmultisig-amount-mismatch.\n"
            "\nExamples:\n"
            + HelpExampleCli("pqmultisig_decode", "\"WVBNVAEC…\"")
            + HelpExampleRpc("pqmultisig_decode", "\"WVBNVAEC…\""));
    }
    RequireForms();
    const Container c = Read(params[0]);
    return Summary(c, CheckAmounts(c));
}

UniValue pqmultisig_combine(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1) {
        throw std::runtime_error(
            "pqmultisig_combine [\"container\",...]\n"
            "\nThe union of the signatures of containers of one transaction. The order does not change the result.\n"
            "\nArguments:\n"
            "1. containers (array, required) Containers, base64\n"
            "\nResult:\n"
            "{\"container\" : \"base64\", \"have\" : n, \"need\" : n, \"complete\" : true|false}\n"
            "\nErrors: the reader's, container by container; pqmultisig-container-mismatch; pqmultisig-signature-invalid, with\n"
            "the address of the key; pqmultisig-container-malformed for no container or a union above the size bound.\n"
            "\nExamples:\n"
            + HelpExampleCli("pqmultisig_combine", "'[\"WVBNVAEC…\",\"WVBNVAEC…\"]'")
            + HelpExampleRpc("pqmultisig_combine", "[\"WVBNVAEC…\",\"WVBNVAEC…\"]"));
    }
    RequireForms();
    if (!params[0].isArray()) throw JSONRPCError(RPC_TYPE_ERROR, "containers is an array");
    std::vector<Container> all;
    for (const UniValue& text : params[0].getValues()) all.push_back(Read(text));
    Container out;
    try {
        out = Combine(all);
    } catch (const Error& e) {
        Throw(e);
    }
    const size_t have = out.Have();
    UniValue r(UniValue::VOBJ);
    r.pushKV("container", out.Encode());
    r.pushKV("have", (int64_t)have);
    r.pushKV("need", (int64_t)out.parsed.k);
    r.pushKV("complete", have >= out.parsed.k);
    return r;
}

UniValue pqmultisig_finalize(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2) {
        throw std::runtime_error(
            "pqmultisig_finalize \"container\" ( send )\n"
            "\nThe signed transaction of a container with at least k valid signatures. It uses the k valid ones of the\n"
            "lowest key positions, ignores invalid ones, and checks the scripts before it answers.\n"
            "Do not build on an unconfirmed multisig spend: any signer can sign again and so change its txid.\n"
            "\nArguments:\n"
            "1. container  (string, required) The container, base64\n"
            "2. send       (boolean, optional, default=false) Also send the transaction\n"
            "\nResult:\n"
            "{\"hex\" : \"hex\", \"txid\" : \"hex\", \"size\" : n, \"complete\" : true, \"sent\" : true|false}\n"
            "\nErrors: the reader's; pqmultisig-not-active (with send only); pqmultisig-branch-changed; pqmultisig-expired;\n"
            "pqmultisig-amount-mismatch; pqmultisig-incomplete.\n"
            "\nExamples:\n"
            + HelpExampleCli("pqmultisig_finalize", "\"WVBNVAEC…\" true")
            + HelpExampleRpc("pqmultisig_finalize", "\"WVBNVAEC…\", true"));
    }
    RequireForms();
    const Container c = Read(params[0]);
    const bool send = params.size() > 1 && !params[1].isNull() && params[1].get_bool();
    const int next = NextHeight();
    const Consensus::Params& consensus = Params().GetConsensus();
    if (send && !IsPQFeatureUsable(consensus, PQFeature::MULTISIG, next)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-not-active: Falcon multisig is not usable at the next block");
    }
    CheckBranchAndExpiry(c, next);
    CheckAmounts(c);
    CMutableTransaction mtx;
    try {
        mtx = Finalize(c);
    } catch (const Error& e) {
        Throw(e);
    }
    const CTransaction tx(mtx);
    const std::vector<CTxOut> spent = c.Spent();
    const PrecomputedTransactionData txdata(tx, spent);
    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | GetVaultScriptFlags(next, consensus);
    for (size_t i = 0; i < tx.vin.size(); i++) {
        ScriptError err = SCRIPT_ERR_OK;
        if (!VerifyScript(tx.vin[i].scriptSig, spent[i].scriptPubKey, flags, TransactionSignatureChecker(&tx, txdata, i, spent[i].nValue), c.branchId, &err)) {
            throw JSONRPCError(RPC_VERIFY_ERROR, strprintf("pqmultisig-signature-invalid: input %u fails the script check: %s", i, ScriptErrorString(err)));
        }
    }
    bool sent = false;
    if (send) {
        LOCK(cs_main);
        CValidationState state;
        bool fMissingInputs = false;
        if (!AcceptToMemoryPool(Params(), mempool, state, tx, true, &fMissingInputs, true)) {
            if (state.IsInvalid()) throw JSONRPCError(RPC_TRANSACTION_REJECTED, strprintf("%i: %s", state.GetRejectCode(), state.GetRejectReason()));
            if (fMissingInputs) throw JSONRPCError(RPC_TRANSACTION_ERROR, "Missing inputs");
            throw JSONRPCError(RPC_TRANSACTION_ERROR, state.GetRejectReason());
        }
        RelayTransaction(tx);
        sent = true;
    }
    UniValue r(UniValue::VOBJ);
    r.pushKV("hex", EncodeHexTx(tx));
    r.pushKV("txid", tx.GetHash().GetHex());
    r.pushKV("size", (int64_t)GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION));
    r.pushKV("complete", true);
    r.pushKV("sent", sent);
    return r;
}

static const CRPCCommand commands[] =
{ //  category      name                    actor (function)        okSafeMode
    { "pqmultisig", "pqmultisig_create",    &pqmultisig_create,     true  },
    { "pqmultisig", "pqmultisig_decode",    &pqmultisig_decode,     true  },
    { "pqmultisig", "pqmultisig_combine",   &pqmultisig_combine,    true  },
    { "pqmultisig", "pqmultisig_finalize",  &pqmultisig_finalize,   false },
};

void RegisterPQMultisigRPCCommands(CRPCTable& tableRPC)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        tableRPC.appendCommand(commands[vcidx].name, &commands[vcidx]);
}
