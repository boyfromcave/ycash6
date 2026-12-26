// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Building and signing of Falcon multisig spends (wallet/pqmultisigspend.h).

#include "wallet/pqmultisigspend.h"

#include "chainparams.h"
#include "coins.h"
#include "consensus/consensus.h"
#include "consensus/upgrades.h"
#include "crypto/pq/scheme.h"
#include "main.h"
#include "policy/policy.h"
#include "rpc/protocol.h"
#include "script/interpreter.h"
#include "script/pqmultisig.h"
#include "script/standard.h"
#include "txmempool.h"
#include "util/moneystr.h"
#include "wallet/pqmultisig.h"
#include "wallet/wallet.h"

#include <algorithm>
#include <map>
#include <set>

using namespace pqmultisig;

namespace {

const uint8_t FALCON = pq::SCHEME_FN_DSA_512;

/** The coin locks of pqmultisig_newtx and the expiry height each ends at. Guarded by the wallet's cs_wallet. */
std::map<COutPoint, uint32_t> g_locks;

/** A dust output, by the rule of IsStandardTx (policy.cpp): the post-quantum threshold for TX_PQPKH and TX_PQMULTISIG. */
bool IsDustOutput(const CTxOut& out)
{
    txnouttype type;
    std::vector<std::vector<unsigned char>> sol;
    if (Solver(out.scriptPubKey, type, sol) && (type == TX_PQPKH || type == TX_PQMULTISIG))
        return out.nValue < GetPQDustThreshold(out, CFeeRate(ONE_THIRD_DUST_THRESHOLD_RATE));
    return out.IsDust();
}

/** A transaction of the container's form: v4 Sapling, nLockTime 0, every sequence 0xffffffff, scriptSigs empty. */
CMutableTransaction MakeTx(const std::vector<COutPoint>& ins, const std::vector<CTxOut>& outs, uint32_t nExpiryHeight)
{
    CMutableTransaction tx;
    tx.fOverwintered = true;
    tx.nVersion = SAPLING_TX_VERSION;
    tx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    tx.nLockTime = 0;
    tx.nExpiryHeight = nExpiryHeight;
    for (const COutPoint& op : ins) tx.vin.emplace_back(op, CScript(), 0xffffffff);
    tx.vout = outs;
    return tx;
}

struct Coin {
    COutPoint op;
    CAmount value;
};

} // namespace

size_t PQMultisigMaxInputs(size_t k)
{
    if (k == 0) return 0;
    return std::min(PQ_MULTISIG_MAX_INPUTS, PQ_MULTISIG_TX_SIGOPS / (PQ_MULTISIG_SIGNER_SIGOPS * k));
}

CAmount PQMultisigSpendFee(const PQMultisigPolicy& policy, const std::vector<unsigned char>& policyBytes,
                           size_t nInputs, const std::vector<CTxOut>& outputs, uint32_t nExpiryHeight)
{
    // k records of the real size: the size of a signed spend does not depend on the bytes (spec 3.4).
    SignerRecord dummy;
    dummy.pubkey.assign(FALCON_PUBKEY_BYTES, 0);
    dummy.sigs.assign(1, std::vector<unsigned char>(FALCON_SIG_BYTES, 0));
    const std::vector<const SignerRecord*> signers(policy.k, &dummy);
    const CScript scriptSig = SpendScriptSig(signers, 0, policyBytes);
    std::vector<COutPoint> ins;
    for (size_t i = 0; i < nInputs; i++) ins.emplace_back(uint256(), (uint32_t)i);
    CMutableTransaction mtx = MakeTx(ins, outputs, nExpiryHeight);
    for (CTxIn& in : mtx.vin) in.scriptSig = scriptSig;
    const CTransaction tx(mtx);
    const size_t nBytes = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
    return std::max(PlainPQFeeRate().GetFee(nBytes), tx.GetConventionalFee());
}

PQMultisigSpendResult BuildPQMultisigSpend(CWallet& wallet, const PQMultisigSpendRequest& request)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(wallet.cs_wallet);
    const Consensus::Params& consensus = Params().GetConsensus();
    const std::optional<PQMultisigPolicy> parsed = ParsePQMultisigPolicy(request.policy);
    if (!parsed) throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-unknown-policy: the saved policy is not well formed");
    const CScript script = PolicyScript(request.policy);
    const int nTip = chainActive.Height();
    const int nNext = nTip + 1;
    ReleasePQMultisigLocks(wallet, nTip);

    // Expiry: tip + 1 + expirydelta, at most one below the next scheduled network upgrade (signatures bind to a branch ID).
    if (request.expirydelta < PQ_MULTISIG_EXPIRY_DELTA_MIN || request.expirydelta > PQ_MULTISIG_EXPIRY_DELTA_MAX) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("pqmultisig-expirydelta-out-of-range: %d, the range is %d to %d",
                                                            request.expirydelta, PQ_MULTISIG_EXPIRY_DELTA_MIN, PQ_MULTISIG_EXPIRY_DELTA_MAX));
    }
    int64_t nExpiry = (int64_t)nNext + request.expirydelta;
    if (const std::optional<int> upgrade = NextActivationHeight(nNext, consensus)) {
        const int64_t last = (int64_t)upgrade.value() - 1;
        if (last < (int64_t)nNext + PQ_MULTISIG_EXPIRY_DELTA_MIN) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("pqmultisig-branch-changed: a network upgrade activates at height %d, "
                                                                "too soon for the signers; build the payment after it", upgrade.value()));
        }
        nExpiry = std::min(nExpiry, last);
    }
    if (nExpiry >= TX_EXPIRY_HEIGHT_THRESHOLD) nExpiry = TX_EXPIRY_HEIGHT_THRESHOLD - 1;
    const uint32_t expiry = (uint32_t)nExpiry;

    // The payments.
    if (request.payments.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig_newtx needs at least one output");
    CAmount total = 0;
    std::vector<CTxOut> payOuts;
    for (const PQMultisigPayment& p : request.payments) {
        if (p.amount <= 0 || !MoneyRange(p.amount)) throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount");
        total += p.amount;
        if (!MoneyRange(total)) throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount: the outputs add up to more than the money supply");
        payOuts.emplace_back(p.amount, p.script);
    }

    // The coins: every unspent, unlocked output at the policy's script at the depth asked for.
    std::vector<Coin> candidates;
    for (const auto& [hash, wtx] : wallet.mapWallet) {
        if (wtx.GetDepthInMainChain(std::nullopt) < request.minconf) continue;
        if (wtx.GetDepthInMainChain(std::nullopt) == 0 && !mempool.exists(hash)) continue;
        for (uint32_t i = 0; i < wtx.vout.size(); i++) {
            if (wtx.vout[i].scriptPubKey != script || wallet.IsSpent(hash, i, std::nullopt)) continue;
            candidates.push_back({COutPoint(hash, i), wtx.vout[i].nValue});
        }
    }
    const size_t maxIn = PQMultisigMaxInputs(parsed->k);
    std::vector<Coin> chosen;
    if (request.inputs.has_value()) {
        std::set<COutPoint> seen;
        for (const COutPoint& op : request.inputs.value()) {
            if (!seen.insert(op).second) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, duplicated input: " + op.ToString());
            auto it = std::find_if(candidates.begin(), candidates.end(), [&](const Coin& c) { return c.op == op; });
            if (it == candidates.end()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid parameter, input %s:%u is not an unspent coin of this address with %d confirmations",
                                                                    op.hash.GetHex(), op.n, request.minconf));
            }
            if (wallet.IsLockedCoin(op.hash, op.n)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid parameter, input %s:%u is locked (lockunspent)", op.hash.GetHex(), op.n));
            }
            chosen.push_back(*it);
        }
        if (chosen.size() > maxIn) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("pqmultisig-too-many-inputs: %u inputs named; a %u-of-%u spend takes at most %u",
                                                                chosen.size(), parsed->k, parsed->keyHashes.size(), maxIn));
        }
    } else {
        candidates.erase(std::remove_if(candidates.begin(), candidates.end(),
                                        [&](const Coin& c) { return wallet.IsLockedCoin(c.op.hash, c.op.n); }),
                         candidates.end());
        std::sort(candidates.begin(), candidates.end(), [](const Coin& a, const Coin& b) {
            return a.value != b.value ? a.value > b.value : a.op < b.op;
        });
    }

    // The fee with the change output, for n inputs.
    std::vector<CTxOut> withChange = payOuts;
    withChange.emplace_back(0, script);
    auto feeFor = [&](size_t n) { return PQMultisigSpendFee(*parsed, request.policy, n, withChange, expiry); };
    auto enough = [&](CAmount sum, CAmount fee) { return request.subtractfee ? sum >= total : sum >= total + fee; };

    CAmount sum = 0, fee = 0;
    if (request.inputs.has_value()) {
        for (const Coin& c : chosen) sum += c.value;
        fee = request.fee.value_or(feeFor(chosen.size()));
        if (!enough(sum, fee)) {
            throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, strprintf("Insufficient funds: the inputs named hold %s, the payment needs %s and a fee of %s",
                                                                        FormatMoney(sum), FormatMoney(total), FormatMoney(fee)));
        }
    } else {
        bool ok = false;
        for (size_t n = 1; n <= std::min(maxIn, candidates.size()); n++) {
            chosen.push_back(candidates[n - 1]);
            sum += candidates[n - 1].value;
            fee = request.fee.value_or(feeFor(n));
            if (enough(sum, fee)) {
                ok = true;
                break;
            }
        }
        if (!ok) {
            CAmount all = 0;
            for (const Coin& c : candidates) all += c.value;
            if (candidates.size() > maxIn && enough(all, request.fee.value_or(feeFor(maxIn)))) {
                const CAmount most = std::max<CAmount>(0, sum - request.fee.value_or(feeFor(maxIn)));
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf(
                    "pqmultisig-too-many-inputs: a %u-of-%u spend takes at most %u inputs; its %u largest coins can send at most %s. "
                    "Pay a part of the coins to the same address first, then pay from the result",
                    parsed->k, parsed->keyHashes.size(), maxIn, maxIn, FormatMoney(most)));
            }
            throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, strprintf(
                "Insufficient funds: the address holds %s in %u coins with %d confirmations, the payment needs %s and a fee of %s",
                FormatMoney(all), candidates.size(), request.minconf, FormatMoney(total), FormatMoney(request.fee.value_or(feeFor(std::max<size_t>(1, candidates.size()))))));
        }
    }
    if (request.fee.has_value()) {
        const CAmount least = feeFor(chosen.size());
        if (request.fee.value() < least) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Fee %s is below the %s this spend needs", FormatMoney(request.fee.value()), FormatMoney(least)));
        }
        if (request.fee.value() > PQMaxTxFee()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Fee %s is above the %s a post-quantum spend may pay", FormatMoney(request.fee.value()), FormatMoney(PQMaxTxFee())));
        }
    }

    // The outputs: the payments (less the fee with subtractfee), then the change, the last output, to the same address.
    std::vector<CTxOut> outs = payOuts;
    CAmount change = sum - total - (request.subtractfee ? 0 : fee);
    if (request.subtractfee) {
        const CAmount part = fee / (CAmount)outs.size();
        const CAmount rest = fee - part * (CAmount)outs.size();
        for (size_t j = 0; j < outs.size(); j++) {
            outs[j].nValue -= part + (j == 0 ? rest : 0);
            if (outs[j].nValue <= 0 || IsDustOutput(outs[j])) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Output %u is dust after its part of the fee", j));
            }
        }
    }
    for (size_t j = 0; j < outs.size(); j++) {
        if (IsDustOutput(outs[j])) throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid amount: output %u is dust", j));
    }
    if (change > 0) {
        const CTxOut changeOut(change, script);
        if (IsDustOutput(changeOut)) {
            fee += change;   // dust change goes to the fee
            change = 0;
        } else {
            outs.push_back(changeOut);
        }
    }

    std::vector<COutPoint> ins;
    PQMultisigSpendResult r;
    r.container.network = 0;
    NetworkByte(Params().NetworkIDString(), r.container.network);
    r.container.branchId = CurrentEpochBranchId(nNext, consensus);
    for (const Coin& c : chosen) {
        ins.push_back(c.op);
        r.container.amounts.push_back(c.value);
    }
    r.container.tx = MakeTx(ins, outs, expiry);
    r.container.policy = request.policy;
    r.container.parsed = *parsed;
    r.fee = fee;
    r.change = change;
    if (r.container.Body().size() + 32 > MAX_CONTAINER_BYTES) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-container-malformed: the container would be above the size bound");
    }
    // Lock the coins until the payment is sent, expires or is given up (spec 4.3, "Coin locks").
    for (COutPoint op : ins) {
        wallet.LockCoin(op);
        g_locks[op] = expiry;
    }
    return r;
}

std::string CheckPQMultisigAmounts(const Container& c)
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

size_t SignPQMultisig(CWallet& wallet, Container& c)
{
    AssertLockHeld(wallet.cs_wallet);
    const std::vector<size_t> seats = PQMultisigWalletSeats(wallet, c.parsed);
    if (seats.empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-no-key: this wallet holds no key of the policy");
    }
    if (wallet.IsLocked()) {
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Error: Please enter the wallet passphrase with walletpassphrase first.");
    }
    const std::vector<bool> valid = c.Validity();
    std::map<uint8_t, bool> have;   // index -> valid, of the records already in the container
    for (size_t j = 0; j < c.signers.size(); j++) have[c.signers[j].index] = valid[j];

    const CTransaction tx(c.tx);
    const std::vector<CTxOut> spent = c.Spent();
    const PrecomputedTransactionData txdata(tx, spent);
    std::vector<uint256> hashes;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        hashes.push_back(SignatureHash(spent[i].scriptPubKey, tx, i, SIGHASH_ALL, spent[i].nValue, c.branchId, txdata));
    }

    // Every record first, then the container: all inputs or none.
    std::vector<SignerRecord> made;
    for (size_t j : seats) {
        auto it = have.find((uint8_t)j);
        if (it != have.end() && it->second) continue;   // a valid record is never changed
        const CPQKeyID id(FALCON, c.parsed.keyHashes[j]);
        CPQKey key;
        if (!wallet.GetPQKey(id, key) || key.Scheme() != FALCON) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Cannot read the signing key of " + KeyAddress(Params().NetworkIDString(), id.hash));
        }
        SignerRecord rec;
        rec.index = (uint8_t)j;
        rec.pubkey = key.PubKey();
        for (size_t i = 0; i < hashes.size(); i++) {
            std::vector<unsigned char> sig;
            if (!key.Sign(hashes[i], sig) || !pq::Verify(FALCON, rec.pubkey, sig, hashes[i])) {
                throw JSONRPCError(RPC_WALLET_ERROR, strprintf("pqmultisig-signature-invalid: the signature of %s on input %u does not verify; nothing was signed",
                                                               KeyAddress(Params().NetworkIDString(), id.hash), i));
            }
            sig.push_back(SIGHASH_ALL);
            rec.sigs.push_back(std::move(sig));
        }
        made.push_back(std::move(rec));
    }
    for (SignerRecord& rec : made) {
        auto pos = std::find_if(c.signers.begin(), c.signers.end(), [&](const SignerRecord& s) { return s.index >= rec.index; });
        if (pos != c.signers.end() && pos->index == rec.index) *pos = std::move(rec);   // replaces its own invalid record
        else c.signers.insert(pos, std::move(rec));
    }
    if (c.Body().size() + 32 > MAX_CONTAINER_BYTES) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "pqmultisig-container-malformed: the signed container would be above the size bound");
    }
    return made.size();
}

void ReleasePQMultisigLocks(CWallet& wallet, int nTipHeight)
{
    LOCK(wallet.cs_wallet);
    for (auto it = g_locks.begin(); it != g_locks.end();) {
        COutPoint op = it->first;
        const bool freed = !wallet.IsLockedCoin(op.hash, op.n);   // lockunspent true: no longer ours to end
        const bool ended = nTipHeight >= 0 && (uint32_t)nTipHeight >= it->second;
        const bool spent = wallet.IsSpent(op.hash, op.n, std::nullopt);
        if (freed || ended || spent) {
            if (!freed) wallet.UnlockCoin(op);
            it = g_locks.erase(it);
        } else {
            ++it;
        }
    }
}
