// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The Falcon multisig RPCs that need the wallet (spec 4.3): pqmultisig_newkey, _getkey, _import and _list (MS-6a),
// pqmultisig_newtx and _sign (MS-6b). The stateless ones (_create, _decode, _combine, _finalize) are rpc/pqmultisig.cpp.

#include "amount.h"
#include "chain.h"
#include "chainparams.h"
#include "consensus/upgrades.h"
#include "core_io.h"
#include "crypto/pq/scheme.h"
#include "key_io.h"
#include "main.h"
#include "pqmultisig_tx.h"
#include "rpc/register.h"
#include "rpc/server.h"
#include "script/pqmultisig.h"
#include "script/standard.h"
#include "txmempool.h"
#include "util/moneystr.h"
#include "util/strencodings.h"
#include "wallet/pqmultisig.h"
#include "wallet/pqmultisigspend.h"
#include "wallet/rpcwallet.h"
#include "wallet/wallet.h"

#include <univalue.h>

using namespace pqmultisig;

bool EnsureWalletIsAvailable(bool avoidException);

namespace {

const uint8_t FALCON = pq::SCHEME_FN_DSA_512;

void RequireForms()
{
    if (!PQMultisigFormsBuilt()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-not-active: this node is built without Falcon multisig addresses");
    }
}

/** Multisig must be usable at the next block (relay, templates and wallets use Usable only: 00-integration.md §2.3). */
void RequireUsable()
{
    const int next = chainActive.Height() + 1;
    if (!IsPQFeatureUsable(Params().GetConsensus(), PQFeature::MULTISIG, next)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("pqmultisig-not-active: Falcon multisig is not usable at the next block (%d)", next));
    }
}

std::string NetID() { return Params().NetworkIDString(); }

uint8_t ReaderNetwork()
{
    uint8_t b = 0;
    if (!NetworkByte(NetID(), b)) throw JSONRPCError(RPC_INTERNAL_ERROR, "pqmultisig: unknown network " + NetID());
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

/** The key object of newkey and getkey. */
UniValue KeyObject(const CPQKeyID& id, const std::vector<unsigned char>& pk)
{
    UniValue r(UniValue::VOBJ);
    r.pushKV("address", KeyAddress(NetID(), id.hash));
    r.pushKV("scheme", (int)id.scheme);
    r.pushKV("pubkey", HexStr(pk.begin(), pk.end()));
    r.pushKV("keyhash", HexStr(id.hash.begin(), id.hash.end()));
    return r;
}

UniValue KeyList(const PQMultisigPolicy& p, const std::vector<size_t>* only = nullptr)
{
    UniValue a(UniValue::VARR);
    if (only) {
        for (size_t j : *only) a.push_back(KeyAddress(NetID(), p.keyHashes[j]));
    } else {
        for (const uint256& h : p.keyHashes) a.push_back(KeyAddress(NetID(), h));
    }
    return a;
}

/** The saved policy of a "sqk…" address of this network, or pqmultisig-unknown-policy. */
const CPQMultisigRecord& SavedPolicy(const std::string& address)
{
    AssertLockHeld(pwalletMain->cs_wallet);
    KeyIO keyIO(Params());
    const CTxDestination dest = keyIO.DecodeDestination(address);
    const CPQMultisigID* id = std::get_if<CPQMultisigID>(&dest);
    if (!id) throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-unknown-policy: not a Falcon multisig address of this network: " + address);
    auto it = pwalletMain->mapPQMultisig.find(id->hash);
    if (it == pwalletMain->mapPQMultisig.end() || !ParsePQMultisigPolicy(it->second.policy)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-unknown-policy: this wallet has no policy record of " + address + " (pqmultisig_import)");
    }
    return it->second;
}

/** pqmultisig-branch-changed, then pqmultisig-expired (sign, as finalize). */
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

} // namespace

UniValue pqmultisig_newkey(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp)) return NullUniValue;
    if (fHelp || params.size() != 0) {
        throw std::runtime_error(
            "pqmultisig_newkey\n"
            "\nA new co-signer key of this wallet, for one Falcon multisig policy: give its \"sqf…\" address to the other\n"
            "people of the policy over a channel they trust. Use a fresh key for each policy.\n"
            "Co-signer keys have a derivation of their own (\"Ycash PQ multisig key\", index from 0): a restore from the\n"
            "seed finds them again (pqmultisig_import's keysearch), but never the policy: save the policy record too.\n"
            "Coins paid to the key's own address are this wallet's, as any post-quantum coins; use another address for payments.\n"
            "\nResult:\n"
            "{\n"
            "  \"address\" : \"sqf…\",   (string) The key's address, the public half a policy needs\n"
            "  \"scheme\" : 2,         (numeric) FN-DSA-512\n"
            "  \"pubkey\" : \"hex\",     (string) The public key (897 bytes)\n"
            "  \"keyhash\" : \"hex\",    (string) The key hash, as in the policy\n"
            "  \"index\" : n           (numeric) The co-signer key index\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("pqmultisig_newkey", "")
            + HelpExampleRpc("pqmultisig_newkey", ""));
    }
    RequireForms();
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    CPQKeyID id;
    uint32_t index = 0;
    std::string error;
    if (!GetNewPQCosignerKey(*pwalletMain, id, index, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
    std::vector<unsigned char> pk;
    if (!pwalletMain->GetPQPubKey(id, pk)) throw JSONRPCError(RPC_WALLET_ERROR, "Cannot read the new key");
    UniValue r = KeyObject(id, pk);
    r.pushKV("index", (int64_t)index);
    return r;
}

UniValue pqmultisig_getkey(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp)) return NullUniValue;
    if (fHelp || params.size() != 1) {
        throw std::runtime_error(
            "pqmultisig_getkey \"address\"\n"
            "\nThe public key of a Falcon (FN-DSA-512) key this wallet holds, for a policy that needs the key itself.\n"
            "\nArguments:\n"
            "1. \"address\"    (string, required) An \"sqf…\" address of this wallet\n"
            "\nResult:\n"
            "{\"address\" : \"sqf…\", \"scheme\" : 2, \"pubkey\" : \"hex\", \"keyhash\" : \"hex\"}\n"
            "\nErrors: pqmultisig-key-invalid (not a post-quantum address of this network), pqmultisig-key-scheme (not\n"
            "FN-DSA-512), pqmultisig-no-key (this wallet does not hold it).\n"
            "\nExamples:\n"
            + HelpExampleCli("pqmultisig_getkey", "\"rqf…\"")
            + HelpExampleRpc("pqmultisig_getkey", "\"rqf…\""));
    }
    RequireForms();
    LOCK2(cs_main, pwalletMain->cs_wallet);
    KeyIO keyIO(Params());
    const CTxDestination dest = keyIO.DecodeDestination(params[0].get_str());
    const CPQKeyID* id = std::get_if<CPQKeyID>(&dest);
    if (!id) throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-key-invalid: not a post-quantum address of this network");
    if (id->scheme != FALCON) throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-key-scheme: a multisig key is FN-DSA-512 (\"sqf…\")");
    std::vector<unsigned char> pk;
    if (!pwalletMain->HavePQKey(*id) || !pwalletMain->GetPQPubKey(*id, pk)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-no-key: this wallet does not hold the key of " + params[0].get_str());
    }
    return KeyObject(*id, pk);
}

UniValue pqmultisig_import(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp)) return NullUniValue;
    if (fHelp || params.size() < 1 || params.size() > 5) {
        throw std::runtime_error(
            "pqmultisig_import record ( \"label\" rescan startheight keysearch )\n"
            "\nSave a Falcon multisig policy and watch its address. Every person of the policy saves the record before the\n"
            "address is used: without it the coins cannot be spent, even with every seed. The coins are watch-only:\n"
            "never in the spendable balance; they move with pqmultisig_newtx, _sign and _finalize.\n"
            "\nArguments:\n"
            "1. record       (string or object, required) The policy record of pqmultisig_create (JSON)\n"
            "2. \"label\"      (string, optional, default=\"\") A label for the policy\n"
            "3. rescan       (boolean, optional, default=true) Scan the chain from startheight for the address's coins\n"
            "4. startheight  (numeric, optional, default=0) The height the scan starts from, and the policy's birth height\n"
            "5. keysearch    (numeric, optional, default=100, at most 10000) How many co-signer keys past those handed out\n"
            "                to derive to find this wallet's seats after a restore from the seed. Needs an unlocked wallet:\n"
            "                a locked one imports the policy and says that it did not search\n"
            "\nResult:\n"
            "{\n"
            "  \"address\" : \"sqk…\", \"k\" : n, \"n\" : n,\n"
            "  \"mykeys\" : [\"sqf…\",...], (array) The keys of the policy this wallet holds\n"
            "  \"searched\" : true|false,  (boolean) Whether the co-signer keys were searched\n"
            "  \"found\" : n,               (numeric) Seats found by the search\n"
            "  \"warning\" : \"…\"            (string, optional) Why the search did not run\n"
            "}\n"
            "\nErrors: pqmultisig-record-mismatch for the form; the errors of pqmultisig_create; pqmultisig-record-mismatch\n"
            "for the order of the keys and the address.\n"
            "\nExamples:\n"
            + HelpExampleCli("pqmultisig_import", "'{\"type\":\"ycash-pqmultisig\",…}' \"savings\"")
            + HelpExampleRpc("pqmultisig_import", "\"{\\\"type\\\":\\\"ycash-pqmultisig\\\",…}\", \"savings\""));
    }
    RequireForms();
    UniValue record = params[0];
    if (record.isStr()) {
        UniValue parsed;
        if (!parsed.read(record.get_str())) throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-record-mismatch: the record is not JSON");
        record = parsed;
    }
    const std::string label = params.size() > 1 && !params[1].isNull() ? params[1].get_str() : "";
    const bool fRescan = params.size() > 2 && !params[2].isNull() ? params[2].get_bool() : true;
    int64_t start = params.size() > 3 && !params[3].isNull() ? params[3].get_int64() : 0;
    const int64_t keysearch = params.size() > 4 && !params[4].isNull() ? params[4].get_int64() : PQ_KEYSEARCH_DEFAULT;
    if (keysearch < 0 || keysearch > PQ_KEYSEARCH_MAX) throw JSONRPCError(RPC_INVALID_PARAMETER, "keysearch is 0 to 10,000");

    std::vector<unsigned char> policy;
    try {
        policy = ReadRecord(NetID(), record);
    } catch (const Error& e) {
        Throw(e);
    }
    const PQMultisigPolicy parsed = *ParsePQMultisigPolicy(policy);
    const uint256 hash = PQMultisigPolicyHash(policy);

    LOCK2(cs_main, pwalletMain->cs_wallet);
    if (start < 0 || start > chainActive.Height()) throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("startheight is 0 to %d", chainActive.Height()));
    if (!SavePQMultisigPolicy(*pwalletMain, policy, label, (int)start)) throw JSONRPCError(RPC_WALLET_ERROR, "Cannot save the policy record");
    bool searched = false;
    size_t found = 0;
    if (!pwalletMain->IsLocked()) {
        searched = SearchPQCosignerSeats(*pwalletMain, parsed, (uint32_t)keysearch, found);
    }
    if (fRescan) {
        pwalletMain->ScanForWalletTransactions(chainActive[start], true, false);
        pwalletMain->MarkDirty();
    }
    const std::vector<size_t> seats = PQMultisigWalletSeats(*pwalletMain, parsed);
    UniValue r(UniValue::VOBJ);
    r.pushKV("address", PolicyAddress(NetID(), hash));
    r.pushKV("k", (int64_t)parsed.k);
    r.pushKV("n", (int64_t)parsed.keyHashes.size());
    r.pushKV("mykeys", KeyList(parsed, &seats));
    r.pushKV("searched", searched);
    r.pushKV("found", (int64_t)found);
    if (!searched) {
        r.pushKV("warning", pwalletMain->IsLocked()
            ? "The wallet is locked: this wallet's co-signer keys were not searched. Unlock it and import the record again"
            : "This wallet has no mnemonic seed: its co-signer keys were not searched");
    }
    return r;
}

UniValue pqmultisig_list(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp)) return NullUniValue;
    if (fHelp || params.size() != 0) {
        throw std::runtime_error(
            "pqmultisig_list\n"
            "\nThe Falcon multisig policies this wallet saved, with their coins. Coins paid to a co-signer key's own\n"
            "\"sqf…\" address are not counted here: they are in the wallet's ordinary balance.\n"
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"address\" : \"sqk…\", \"label\" : \"…\", \"k\" : n, \"n\" : n,\n"
            "    \"keys\" : [\"sqf…\",...],   (array) The keys in policy order\n"
            "    \"mykeys\" : [\"sqf…\",...], (array) Those this wallet holds\n"
            "    \"balance\" : x.xxx,        (numeric) Confirmed unspent coins\n"
            "    \"unconfirmed\" : x.xxx,    (numeric) Unspent coins in the mempool\n"
            "    \"utxocount\" : n,          (numeric) The number of unspent coins, both kinds\n"
            "    \"record\" : {...}          (object) The policy record\n"
            "  },...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("pqmultisig_list", "")
            + HelpExampleRpc("pqmultisig_list", ""));
    }
    RequireForms();
    LOCK2(cs_main, pwalletMain->cs_wallet);
    ReleasePQMultisigLocks(*pwalletMain, chainActive.Height());
    UniValue out(UniValue::VARR);
    for (const auto& [hash, rec] : pwalletMain->mapPQMultisig) {
        const std::optional<PQMultisigPolicy> parsed = ParsePQMultisigPolicy(rec.policy);
        if (!parsed) continue;
        const CScript script = PolicyScript(rec.policy);
        CAmount balance = 0, unconfirmed = 0;
        int64_t count = 0;
        for (const auto& [txid, wtx] : pwalletMain->mapWallet) {
            const int depth = wtx.GetDepthInMainChain(std::nullopt);
            if (depth < 0 || (depth == 0 && !mempool.exists(txid))) continue;
            for (uint32_t i = 0; i < wtx.vout.size(); i++) {
                if (wtx.vout[i].scriptPubKey != script || pwalletMain->IsSpent(txid, i, std::nullopt)) continue;
                (depth > 0 ? balance : unconfirmed) += wtx.vout[i].nValue;
                count++;
            }
        }
        const std::vector<size_t> seats = PQMultisigWalletSeats(*pwalletMain, *parsed);
        UniValue e(UniValue::VOBJ);
        e.pushKV("address", PolicyAddress(NetID(), hash));
        e.pushKV("label", rec.label);
        e.pushKV("k", (int64_t)parsed->k);
        e.pushKV("n", (int64_t)parsed->keyHashes.size());
        e.pushKV("keys", KeyList(*parsed));
        e.pushKV("mykeys", KeyList(*parsed, &seats));
        e.pushKV("balance", ValueFromAmount(balance));
        e.pushKV("unconfirmed", ValueFromAmount(unconfirmed));
        e.pushKV("utxocount", count);
        e.pushKV("record", MakeRecord(NetID(), rec.policy));
        out.push_back(e);
    }
    return out;
}

UniValue pqmultisig_newtx(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp)) return NullUniValue;
    if (fHelp || params.size() < 2 || params.size() > 3) {
        throw std::runtime_error(
            "pqmultisig_newtx \"address\" [{\"address\":\"…\",\"amount\":x.xxx},...] ( {\"fee\":x.xxx,\"minconf\":n,\"expirydelta\":n,\"subtractfee\":bool,\"inputs\":[{\"txid\":\"hex\",\"vout\":n},...]} )\n"
            "\nA payment from a Falcon multisig address of this wallet, as a container for the signers (pqmultisig_sign).\n"
            "Change goes back to the same address, as the last output. The chosen coins are locked in this wallet until\n"
            "the payment is spent, expires (expiryheight) or lockunspent frees them.\n"
            "\nArguments:\n"
            "1. \"address\"      (string, required) The \"sqk…\" address of a saved policy (pqmultisig_import)\n"
            "2. outputs        (array, required) The payments: transparent (P2PKH, P2SH), post-quantum or multisig addresses\n"
            "3. options        (object, optional)\n"
            "     fee          (numeric) The fee; default: max(the post-quantum fee rate x the size, the ZIP-317 fee), with the real k and n\n"
            "     minconf      (numeric, default=1) The least confirmations of a coin\n"
            "     expirydelta  (numeric, default=1152) Blocks until the payment expires, 4 to 34560; kept below the next network upgrade\n"
            "     subtractfee  (boolean, default=false) Take the fee from the payments\n"
            "     inputs       (array) The coins to spend; default: the largest first, at most min(100, 4000 / (20 k))\n"
            "\nResult:\n"
            "{\n"
            "  \"container\" : \"base64\",  (string) For pqmultisig_decode, _sign, _combine, _finalize\n"
            "  \"fee\" : x.xxx,\n"
            "  \"inputs\" : [{\"txid\", \"vout\", \"amount\"},...],\n"
            "  \"change\" : x.xxx,         (numeric) 0: no change output\n"
            "  \"expiryheight\" : n,\n"
            "  \"need\" : n, \"have\" : 0\n"
            "}\n"
            "\nErrors, the first that applies: pqmultisig-not-active; pqmultisig-unknown-policy; pqmultisig-expirydelta-out-of-range;\n"
            "pqmultisig-branch-changed; pqmultisig-too-many-inputs.\n"
            "\nExamples:\n"
            + HelpExampleCli("pqmultisig_newtx", "\"rqk…\" '[{\"address\":\"rqf…\",\"amount\":1.5}]'")
            + HelpExampleRpc("pqmultisig_newtx", "\"rqk…\", [{\"address\":\"rqf…\",\"amount\":1.5}]"));
    }
    RequireForms();
    LOCK2(cs_main, pwalletMain->cs_wallet);
    RequireUsable();
    PQMultisigSpendRequest req;
    req.policy = SavedPolicy(params[0].get_str()).policy;

    if (!params[1].isArray()) throw JSONRPCError(RPC_TYPE_ERROR, "outputs is an array");
    KeyIO keyIO(Params());
    std::set<CScript> seen;
    for (const UniValue& o : params[1].getValues()) {
        if (!o.isObject()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected object");
        for (const std::string& key : o.getKeys()) {
            if (key != "address" && key != "amount") throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, unknown key: " + key);
        }
        const std::string addr = find_value(o, "address").isStr() ? find_value(o, "address").get_str() : "";
        const CTxDestination dest = keyIO.DecodeDestination(addr);
        if (!IsValidDestination(dest)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "A multisig payment pays transparent, post-quantum and multisig addresses only: " + addr);
        }
        if (IsPQRecipientDestination(dest)) EnsurePQRecipientPayable(dest);
        const CAmount amount = AmountFromValue(find_value(o, "amount"));
        if (IsPQRecipientDestination(dest)) EnsurePQAmountNotDust(dest, amount);
        PQMultisigPayment p;
        p.script = GetScriptForDestination(dest);
        p.amount = amount;
        if (!seen.insert(p.script).second) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, duplicated address: " + addr);
        req.payments.push_back(p);
    }

    if (params.size() > 2 && !params[2].isNull()) {
        const UniValue& opt = params[2];
        if (!opt.isObject()) throw JSONRPCError(RPC_TYPE_ERROR, "options is an object");
        for (const std::string& key : opt.getKeys()) {
            if (key != "fee" && key != "minconf" && key != "expirydelta" && key != "subtractfee" && key != "inputs")
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, unknown option: " + key);
        }
        if (!find_value(opt, "fee").isNull()) req.fee = AmountFromValue(find_value(opt, "fee"));
        if (!find_value(opt, "minconf").isNull()) {
            req.minconf = find_value(opt, "minconf").get_int();
            if (req.minconf < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "minconf is 0 or more");
        }
        if (!find_value(opt, "expirydelta").isNull()) req.expirydelta = find_value(opt, "expirydelta").get_int();
        if (!find_value(opt, "subtractfee").isNull()) req.subtractfee = find_value(opt, "subtractfee").get_bool();
        if (!find_value(opt, "inputs").isNull()) {
            const UniValue& ins = find_value(opt, "inputs");
            if (!ins.isArray()) throw JSONRPCError(RPC_TYPE_ERROR, "inputs is an array");
            std::vector<COutPoint> ops;
            for (const UniValue& in : ins.getValues()) {
                if (!in.isObject() || !find_value(in, "txid").isStr() || !find_value(in, "vout").isNum())
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, an input is {\"txid\":\"hex\",\"vout\":n}");
                const std::string txid = find_value(in, "txid").get_str();
                if (!IsHex(txid) || txid.size() != 64) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, txid: " + txid);
                const int vout = find_value(in, "vout").get_int();
                if (vout < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, vout is 0 or more");
                ops.emplace_back(uint256S(txid), (uint32_t)vout);
            }
            req.inputs = ops;
        }
    }

    const PQMultisigSpendResult res = BuildPQMultisigSpend(*pwalletMain, req);
    UniValue inputs(UniValue::VARR);
    for (size_t i = 0; i < res.container.tx.vin.size(); i++) {
        UniValue in(UniValue::VOBJ);
        in.pushKV("txid", res.container.tx.vin[i].prevout.hash.GetHex());
        in.pushKV("vout", (int64_t)res.container.tx.vin[i].prevout.n);
        in.pushKV("amount", ValueFromAmount(res.container.amounts[i]));
        inputs.push_back(in);
    }
    UniValue r(UniValue::VOBJ);
    r.pushKV("container", res.container.Encode());
    r.pushKV("fee", ValueFromAmount(res.fee));
    r.pushKV("inputs", inputs);
    r.pushKV("change", ValueFromAmount(res.change));
    r.pushKV("expiryheight", (int64_t)res.container.tx.nExpiryHeight);
    r.pushKV("need", (int64_t)res.container.parsed.k);
    r.pushKV("have", (int64_t)0);
    return r;
}

UniValue pqmultisig_sign(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp)) return NullUniValue;
    if (fHelp || params.size() != 1) {
        throw std::runtime_error(
            "pqmultisig_sign \"container\"\n"
            "\nSign a Falcon multisig container with every key of its policy this wallet holds. Read it first with\n"
            "pqmultisig_decode: every output, amount, the fee, the change and the expiry. A valid record is never changed;\n"
            "an invalid one of this wallet's key is replaced; the others' records are left alone. All inputs or none.\n"
            "It refuses unless this node found every coin with the amount the container says (\"amounts\" : \"checked\"):\n"
            "a signature commits to the amount of its own input only, so false amounts in two sessions could hide a fee.\n"
            "For a large container use ycash-cli -stdin.\n"
            "\nArguments:\n"
            "1. container  (string, required) The container, base64\n"
            "\nResult:\n"
            "{\"container\" : \"base64\", \"added\" : n, \"have\" : n, \"need\" : n, \"complete\" : true|false}\n"
            "\nErrors, the first that applies: the reader's; pqmultisig-not-active; pqmultisig-branch-changed; pqmultisig-expired;\n"
            "pqmultisig-amount-mismatch; pqmultisig-amounts-unknown; pqmultisig-no-key; then a locked wallet.\n"
            "\nExamples:\n"
            + HelpExampleCli("pqmultisig_sign", "\"WVBNVAEC…\"")
            + HelpExampleRpc("pqmultisig_sign", "\"WVBNVAEC…\""));
    }
    RequireForms();
    Container c = Read(params[0]);
    LOCK2(cs_main, pwalletMain->cs_wallet);
    RequireUsable();
    CheckBranchAndExpiry(c, chainActive.Height() + 1);
    if (CheckPQMultisigAmounts(c) != "checked") {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-amounts-unknown: this node did not find every coin of the container, so it cannot check the amounts; it does not sign");
    }
    const size_t added = SignPQMultisig(*pwalletMain, c);
    const size_t have = c.Have();
    UniValue r(UniValue::VOBJ);
    r.pushKV("container", added ? c.Encode() : params[0].get_str());
    r.pushKV("added", (int64_t)added);
    r.pushKV("have", (int64_t)have);
    r.pushKV("need", (int64_t)c.parsed.k);
    r.pushKV("complete", have >= c.parsed.k);
    return r;
}

static const CRPCCommand commands[] =
{ //  category      name                    actor (function)        okSafeMode
    { "pqmultisig", "pqmultisig_newkey",    &pqmultisig_newkey,     true  },
    { "pqmultisig", "pqmultisig_getkey",    &pqmultisig_getkey,     true  },
    { "pqmultisig", "pqmultisig_import",    &pqmultisig_import,     true  },
    { "pqmultisig", "pqmultisig_list",      &pqmultisig_list,       true  },
    { "pqmultisig", "pqmultisig_newtx",     &pqmultisig_newtx,      false },
    { "pqmultisig", "pqmultisig_sign",      &pqmultisig_sign,       false },
};

void RegisterPQMultisigWalletRPCCommands(CRPCTable& tableRPC)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        tableRPC.appendCommand(commands[vcidx].name, &commands[vcidx]);
}
