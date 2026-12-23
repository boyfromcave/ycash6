// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

/**
 * Yellowback node-context RPCs (plan §4.5; the contract is doc/yellowback-rpc.md,
 * rpcversion 6, whose fenced json blocks define every return shape and error
 * identifier). They work without a wallet and answer -32601 unless Yellowback is
 * live (UPGRADE_VAULT and the YED attestor set configured, U-22). The index is synchronous with chainActive
 * (V2), so every reply is for the tip.
 *
 * While the index is unhealthy every command refuses with `yellowback-unhealthy`
 * except yed_getinfo, yed_getblockverdict, yed_gettag, yed_decodepayload and
 * yed_setquote (M8). Every refusal is RPC_INVALID_PARAMETER (a bad argument),
 * RPC_WALLET_ERROR (funds) or RPC_VERIFY_REJECTED (a rule) with a message that
 * begins with a stable identifier.
 *
 * Lock order: cs_main, then cs_yellowback (never mempool.cs after cs_yellowback).
 * The clock has one home here: yed_setquote stamps receivedAt (M11).
 */

#include "chainparams.h"
#include "crypto/pq/scheme.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "core_io.h"
#include "experimental_features.h"
#include "key_io.h"
#include "main.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "rpc/protocol.h"
#include "rpc/server.h"
#include "rpc/yellowbackrpc.h"
#include "script/standard.h"
#include "txmempool.h"
#include "util/strencodings.h"
#include "util/time.h"
#include "vault/node.h"
#ifdef ENABLE_WALLET
#include "wallet/wallet.h"
#endif
#include "yellowback/address.h"
#include "yellowback/attest.h"
#include "yellowback/bundle.h"
#include "yellowback/index.h"
#include "yellowback/math.h"
#include "yellowback/payload.h"
#include "yellowback/policy.h"
#include "yellowback/script.h"
#include "yellowback/state.h"
#include "yellowback/tag.h"
#include "yellowback/view.h"
#ifdef ENABLE_WALLET
#include "yellowback/wallet.h"
#endif

#include <univalue.h>

using namespace yellowback;

static const int YELLOWBACK_RPC_VERSION = 15;  // 15: the post-quantum features of 6.25.0-beta7 (doc/yellowback-rpc.md), no yed_*, vault_* or set_* shape change; 14: the PQREADY slot and its coinbase rule (doc/pqready.md): getblocktemplate.pqcoinbase and getcoinbasetemplatefor.pqcoinbase (present on a network with a step 1 height), the getblockchaininfo.upgrades entry 50515231 (PQReady), a post-quantum -mineraddress, refusals that name the PQREADY upgrade, and from step 2 getcoinbasetemplatefor pays "pq" only with fund 0; no yed_*, vault_* or set_* shape change; 13: Yugen free movement (6.23.0-beta5): yugen_getinfo.pool_cap_zat/pool_cap_next_zat, getcoinbasetemplatefor.yugenrun/yugenwithheld, fund no longer includes the record run; 12: Yugen RPCs (local Yugen clone; yugen_getinfo); 11: tag v2 (beta4 D-T2): yed_gettag.version (1 or 2) and payoutScheme, every payee / payoutAddress may be a plain post-quantum address (D-9 form); 10: the beta3 additions to stock calls (B3-D5; no yed_* shape change): getcoinbasetemplatefor, transparentPools, post-quantum input addresses, gettransaction's fee, -ydf default 0; 9: scheme-visible post-quantum address prefixes (D-9): params.pqAddressVersion and params.pq.plainAddressVersion are objects keyed by scheme; 8: the fee structure (D-Q-23/24/25: params.fees, maxMintCents, supplyCap, vault.pMint, yed_estimatefee's signature; feeMinZat/feeBps gone); 7: post-quantum owners; 5: the vault upgrade (upgrade plan §15.10): no activation/enforcement fields, V vaults, claim intents;
                                               // 6: in-term claims (in-term plan IT-7): yed_listclaimable rows in term with `claimable`, the early-redeem fee;
                                               // 7: post-quantum owners (quantum spec §6.2): ownerScheme/ownerHash replace ownerPubKey/ownerKeyId,
                                               //    the v4 MINT, params.pq, PQ yb… addresses

namespace {

/** C-6: paging defaults and the yed_listminers window bound (the launch bar reads 2016; a day of 75 s blocks is 1152). */
const int DEFAULT_LIST_COUNT = 1000;
const int MAX_LISTMINERS_WINDOW = 4032;

/** A PQ address's versions as {"<scheme>": "<hex>"} (D-9: one 3-byte version per scheme). */
UniValue PQAddressVersionsJSON(const PQAddressVersions& versions)
{
    UniValue o(UniValue::VOBJ);
    for (const auto& [scheme, ver] : versions) o.pushKV(strprintf("%d", (int)scheme), HexStr(ver));
    return o;
}

YellowbackIndex& EnsureIndex()
{
    if (!g_yellowbackLive || !g_yellowback) {
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Method not found (Yellowback is not active: the vault upgrade or the YED attestor set is not configured on this network)");
    }
    return *g_yellowback;
}

void EnsureHealthy(const YellowbackIndex& index)
{
    AssertLockHeld(index.cs_yellowback);
    if (!index.IsHealthy()) {
        throw JSONRPCError(RPC_VERIFY_REJECTED, "yellowback-unhealthy: " + index.UnhealthyReason() + "; restart with -reindex-yellowback");
    }
}

int IndexHeight(const YellowbackIndex& index)
{
    return index.TipHeight();
}

std::string P2PKHAddress(const CKeyID& key)
{
    KeyIO keyIO(::Params());
    return keyIO.EncodeDestination(CTxDestination(key));
}

/** The P2SH address of a redeem script (the bond output, v3 §3.4). */
std::string P2SHAddress(const CScript& redeemScript)
{
    KeyIO keyIO(::Params());
    return keyIO.EncodeDestination(CTxDestination(CScriptID(redeemScript)));
}

/** A payee as its address: P2PKH, or the plain post-quantum address of this network (D-9 form; tag v2, rpcversion 11). */
std::string PayeeAddress(const Payee& payee)
{
    KeyIO keyIO(::Params());
    return keyIO.EncodeDestination(payee.Destination());
}

UniValue PayeeOrNull(bool has, const Payee& payee)
{
    return has ? UniValue(PayeeAddress(payee)) : NullUniValue;
}

UniValue OutPointToJSON(const COutPoint& out)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", out.hash.GetHex());
    o.pushKV("vout", (int64_t)out.n);
    return o;
}

std::string ClassLetter(uint8_t termClass)
{
    return termClass < NUM_CLASSES ? std::string(1, (char)('A' + termClass)) : std::to_string((int)termClass);
}

std::string TypeLower(TxLogType t)
{
    switch (t) {
    case TxLogType::MINT: return "mint";
    case TxLogType::TRANSFER: return "transfer";
    case TxLogType::REDEEM: return "redeem";
    case TxLogType::ATTESTOR_REGISTER: return "register";
    case TxLogType::CLAIM_NOTICE: return "notice";
    case TxLogType::EQUIVOCATION: return "equivocation";
    case TxLogType::ATTESTOR_REVIVE: return "revive";
    case TxLogType::CLAIM_RELEASE: return "claim_release";
    case TxLogType::CLAIM_CANCEL: return "claim_cancel";
    case TxLogType::ATTESTOR_SET_ACT: return "set_act";
    case TxLogType::NONE: break;
    }
    return "none";
}

/** A bond weight as the contract renders it: a decimal string (it exceeds 2^53 on mainnet, R10). */
std::string DecimalString(arith_uint256 v)
{
    if (v == 0) return "0";
    std::string out;
    const arith_uint256 ten(10);
    while (v != 0) {
        const arith_uint256 q = v / ten;
        const arith_uint256 r = v - q * ten;
        out.insert(out.begin(), (char)('0' + (int)r.GetLow64()));
        v = q;
    }
    return out;
}

/** Registration flags as the contract renders them: {tier, pool} (proposal §5.2). */
UniValue FlagsToJSON(uint8_t flags)
{
    UniValue f(UniValue::VOBJ);
    f.pushKV("tier", (int)(flags & 0x03));
    f.pushKV("pool", (flags & 0x04) != 0);
    return f;
}

/** The P2PKH address of an attestor's bondPubKey: the attestation-fee payee (AFEE-1). */
UniValue BondKeyAddress(const AttestorRecord& rec)
{
    const CPubKey k = rec.BondKey();
    return k.IsValid() ? UniValue(P2PKHAddress(k.GetID())) : NullUniValue;
}

/** The P2SH address of the bond output. */
UniValue BondAddress(const AttestorRecord& rec)
{
    const CPubKey k = rec.BondKey();
    return k.IsValid() ? UniValue(P2SHAddress(BondScript(k, rec.bondLocktime))) : NullUniValue;
}

/** A selectorHex argument: "" (MINT) or the 36-byte serialised vault outpoint (REDEEM / CLAIM_NOTICE), nothing else (R13). */
std::vector<unsigned char> SelectorArg(const UniValue& v)
{
    if (v.isNull()) return {};
    if (!v.isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, "selectorHex must be a string");
    const std::string hex = v.get_str();
    if (hex.empty()) return {};
    if (!IsHex(hex)) throw JSONRPCError(RPC_INVALID_PARAMETER, "selectorHex must be hex");
    std::vector<unsigned char> sel = ParseHex(hex);
    if (sel.size() != 36) throw JSONRPCError(RPC_INVALID_PARAMETER, "selectorHex must be empty (a MINT) or the 36-byte serialised vault outpoint (72 hex characters)");
    return sel;
}

UniValue SeqsToJSON(const std::vector<uint16_t>& v)
{
    UniValue arr(UniValue::VARR);
    for (uint16_t s : v) arr.push_back((int)s);
    return arr;
}

/** A 74-byte attestation as {seq, priceMicroUsd, citedHeight, sig, hex}. */
UniValue AttestationToJSON(const Attestation& a)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("seq", (int)a.seq);
    o.pushKV("priceMicroUsd", (int64_t)a.priceMicroUsd);
    o.pushKV("citedHeight", (int64_t)a.citedHeight);
    o.pushKV("sig", HexStr(a.sig.begin(), a.sig.end()));
    const std::vector<unsigned char> raw = EncodeAttestation(a);
    o.pushKV("hex", HexStr(raw.begin(), raw.end()));
    return o;
}

UniValue PriceOrNull(std::optional<int64_t> v)
{
    return v.has_value() ? UniValue(v.value()) : NullUniValue;
}

/** The pClaim below which the vault is underwater: ceil(mintedCents * CLAIM_THRESHOLD_BPS * COIN / collateralZat); null for no debt. */
UniValue UnderwaterAt(const VaultRecord& v, const yellowback::Params& p)
{
    if (v.mintedCents <= 0 || v.collateralZat <= 0) return NullUniValue;
    arith_uint256 rhs = arith_uint256(v.mintedCents) * arith_uint256(p.claimThresholdBps) * arith_uint256(COIN);
    arith_uint256 q = (rhs + arith_uint256(v.collateralZat) - 1) / arith_uint256(v.collateralZat);
    if (q > arith_uint256((uint64_t)std::numeric_limits<int64_t>::max())) return NullUniValue;
    return UniValue((int64_t)q.GetLow64());
}

UniValue VaultToJSON(const COutPoint& out, const VaultRecord& v, YellowbackIndex& index, const std::optional<Snapshot>& tipSnap)
{
    const yellowback::Params& p = index.GetParams();
    const int tip = index.TipHeight();
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", out.hash.GetHex());
    o.pushKV("vout", (int64_t)out.n);
    o.pushKV("status", VaultStatusName(v.Status()));
    // rpcversion 7 (quantum spec §6.2): the post-quantum owner as scheme and key hash (the bytes the V pushes);
    // ownerPubKey and ownerKeyId are gone (no public key is on chain).
    const CPQKeyID owner = v.Owner();
    o.pushKV("ownerScheme", (int)owner.scheme);
    o.pushKV("ownerHash", HexStr(owner.hash.begin(), owner.hash.end()));
    o.pushKV("ownerAddress", EncodeAddress(owner, p));        // the PQ owner's address ("" when unregistered)
    o.pushKV("termClass", ClassLetter(v.termClass));
    o.pushKV("lockHeight", (int64_t)v.lockHeight);
    o.pushKV("claimHeight", (int64_t)v.claimHeight);
    o.pushKV("collateralZat", v.collateralZat);
    o.pushKV("collateral", ValueFromAmount(v.collateralZat));
    o.pushKV("mintedCents", v.mintedCents);
    o.pushKV("mintHeight", v.mintHeight);
    o.pushKV("refHeight", v.refHeight);
    o.pushKV("feePaidZat", v.feePaidZat);
    o.pushKV("pMint", v.pMint);                                // rpcversion 8 (D-Q-23): the mint price every fee of this vault converts at
    o.pushKV("closeHeight", v.IsOpen() ? NullUniValue : UniValue(v.closeHeight));
    o.pushKV("closingTxid", v.IsOpen() ? "" : v.closingTxid.GetHex());
    o.pushKV("burnedCents", v.burnedCents);
    o.pushKV("unbacked", v.unbacked);
    // CAN-2 (the cancel-limit design): the position's recent cancels, the co-signers its next cancel needs (a cancel at
    // tip + 1) and the first height at which the schedule starts again from one (null when never cancelled)
    o.pushKV("cancelCount", (int)v.cancelCount);
    o.pushKV("cancelsRequired", CancelsRequired(v, p, (int64_t)tip + 1));
    o.pushKV("cancelQuietUntil", v.lastCancelHeight > 0 ? UniValue((int64_t)v.lastCancelHeight + p.cancelQuiet) : NullUniValue);
    // RED-4 by either clause, exactly yed_listclaimable's test (unarmed: v2's tip-snapshot clause (a)).
    const bool claimable = v.Status() == VaultStatus::ACTIVE && tip >= v.appHeight && tipSnap.has_value() &&
                           yellowback::rpc::EstimateClaim(index, out, v, tip).claimable;
    o.pushKV("claimable", claimable);
    o.pushKV("underwaterAt", v.Status() == VaultStatus::VOIDED ? NullUniValue : UnderwaterAt(v, p));
    o.pushKV("voidReason", v.voidReason);
    // U-23: the vault's V scriptPubKey (the primitive's template, tag YED) and, while CLAIMING, its claim intents.
    const CScript spk = YedVaultScriptAt(p, owner, v.ownerHeight, v.appHeight);
    o.pushKV("scriptPubKey", HexStr(spk.begin(), spk.end()));
    if (v.Status() == VaultStatus::CLAIMING) {
        UniValue intents(UniValue::VARR);
        std::string refundHolder;
        State st(index.View());
        index.View().Iterate(std::string(1, 'I'), [&](const std::string& k, const std::string& raw) {
            IntentRecord ir;
            if (k.size() == 37 && DeserializeRecord(raw, ir) && ir.vault == out) {
                UniValue e(UniValue::VOBJ);
                e.pushKV("txid", keys::OutPointHashOf(k).GetHex());
                e.pushKV("vout", (int64_t)keys::OutPointIndexOf(k));
                e.pushKV("role", ir.Role() == IntentRole::CLAIMANT ? "claimant" : "residual");
                e.pushKV("height", ir.height);
                e.pushKV("releaseHeight", (int64_t)ir.height + p.claimDelay);
                intents.push_back(e);
                if (ir.Role() == IntentRole::CLAIMANT && !ir.refundScript.empty()) refundHolder = HexStr(ir.refundScript.begin(), ir.refundScript.end());
            }
            return true;
        });
        o.pushKV("intents", intents);
        // CAN-1 (03/H-1): the script a cancel of the claimant intent must refund the claim's burn to (yed_buildcancel)
        if (!refundHolder.empty()) o.pushKV("refundHolder", refundHolder);
    }
    // CAN-3: the residual intents of cancelled claims this position holds (released at close, or after cancelQuietUntil
    // while it is ACTIVE)
    {
        UniValue held(UniValue::VARR);
        for (const auto& r : State(index.View()).Intents()) {
            if (r.second.Role() != IntentRole::RESIDUAL || !(r.second.heldBy == out)) continue;
            UniValue e(UniValue::VOBJ);
            e.pushKV("txid", r.first.hash.GetHex());
            e.pushKV("vout", (int64_t)r.first.n);
            held.push_back(e);
        }
        if (!held.empty()) o.pushKV("heldResiduals", held);
    }
    yellowback::rpc::PushNoticeFields(o, State(index.View()), p, out, v);
    return o;
}

UniValue AssignedToJSON(const std::vector<AssignedOutput>& v)
{
    UniValue arr(UniValue::VARR);
    for (const AssignedOutput& a : v) {
        UniValue e(UniValue::VOBJ);
        e.pushKV("vout", (int64_t)a.outpoint.n);
        e.pushKV("cents", a.cents);
        arr.push_back(e);
    }
    return arr;
}

UniValue OutPointsToJSON(const std::vector<AssignedOutput>& v)
{
    UniValue arr(UniValue::VARR);
    for (const AssignedOutput& a : v) arr.push_back(OutPointToJSON(a.outpoint));
    return arr;
}

UniValue OutPointsToJSON(const std::vector<COutPoint>& v)
{
    UniValue arr(UniValue::VARR);
    for (const COutPoint& c : v) arr.push_back(OutPointToJSON(c));
    return arr;
}

/**
 * The v3 half of a yed_gettxinfo row (contract: xMint, xClaim, aMint, aClaim, pMint, pClaim,
 * bundleSeqs, attestFeeZat, attestPayee, residualZat, claimPath, notice, carrierVin, bundleSource,
 * seq on a register row). `refHeight` is the transaction's reference height when known (the vault
 * record for a MINT, the payload of the fetched transaction otherwise); `tx` the transaction when
 * it could be fetched (carrierVin / bundleSource). cs_yellowback held.
 */
void PushTxLogV3(UniValue& o, const TxLogRecord& l, const YellowbackIndex& index, std::optional<int> refHeight, const CTransaction* tx)
{
    State st(index.View());
    std::optional<MicroUsd> xMint, xClaim, pMint, pClaim;
    bool armed = false;
    if (refHeight.has_value()) {
        const yellowback::Params& p = index.ParamsAt(refHeight.value());
        std::optional<Snapshot> s = SnapshotAt(st, p, refHeight.value());
        if (s.has_value()) {
            xMint = s->PMint();
            xClaim = s->PClaim();
            armed = p.IsArmed(s->attest.IsArmed());
        }
    }
    pMint = xMint;
    pClaim = xClaim;
    if (armed && l.AMint().has_value() && l.AClaim().has_value()) {
        CombinedPrices c = PriceCombine(xMint, xClaim, l.AMint(), l.AClaim());
        pMint = c.pMint;
        pClaim = c.pClaim;
    }
    o.pushKV("xMint", PriceOrNull(xMint));
    o.pushKV("xClaim", PriceOrNull(xClaim));
    o.pushKV("aMint", PriceOrNull(l.AMint()));
    o.pushKV("aClaim", PriceOrNull(l.AClaim()));
    o.pushKV("pMint", PriceOrNull(pMint));
    o.pushKV("pClaim", PriceOrNull(pClaim));
    std::vector<uint16_t> seqs = l.bundleSeqs;
    std::sort(seqs.begin(), seqs.end());
    o.pushKV("bundleSeqs", SeqsToJSON(seqs));
    o.pushKV("attestFeeZat", l.attestFeeZat);
    UniValue payee = NullUniValue;
    if (l.hasAttestPayee) {
        std::optional<AttestorRecord> rec = st.GetAttestor(l.attestPayee);
        if (rec.has_value()) payee = BondKeyAddress(rec.value());
    }
    o.pushKV("attestPayee", payee);
    o.pushKV("residualZat", l.residualZat);
    o.pushKV("claimPath", l.claimPath);
    o.pushKV("notice", l.notice);
    int carrierVin = -1;
    std::string source;
    if (tx) {
        std::optional<size_t> carrier = FindCarrierInput(*tx, l.Type() == TxLogType::REDEEM);
        if (carrier.has_value()) {
            carrierVin = (int)carrier.value();
            source = "scriptsig";
        }
    }
    o.pushKV("carrierVin", carrierVin);
    o.pushKV("bundleSource", source);
    if (l.Type() == TxLogType::ATTESTOR_REGISTER || l.Type() == TxLogType::ATTESTOR_SET_ACT) o.pushKV("seq", (int)l.attestorSeq);
}

UniValue TxLogToJSON(const uint256& txid, const TxLogRecord& l, const YellowbackIndex& index, std::optional<int> refHeight, const CTransaction* tx, bool expired = false)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", txid.GetHex());
    o.pushKV("height", l.height);
    o.pushKV("type", TypeLower(l.Type()));
    o.pushKV("path", l.path);
    o.pushKV("verdict", l.verdict);
    o.pushKV("yedIn", l.yedIn);
    o.pushKV("yedOut", l.yedOut);
    o.pushKV("burned", l.burned);
    o.pushKV("feeZat", l.feeZat);
    o.pushKV("payee", PayeeOrNull(l.hasPayee, l.payee));
    o.pushKV("assigned", AssignedToJSON(l.assigned));
    o.pushKV("spentTokens", OutPointsToJSON(l.spentTokens));
    o.pushKV("closedVaults", OutPointsToJSON(l.closedVaults));
    o.pushKV("reopenedVaults", OutPointsToJSON(l.reopenedVaults));      // U-23: the vault a cancel re-created
    o.pushKV("expired", expired);
    PushTxLogV3(o, l, index, refHeight, tx);
    return o;
}

/** The reference height a transaction's rules read: a MINT's vault record, else its REDEEM / CLAIM_NOTICE payload. */
std::optional<int> RefHeightOf(const uint256& txid, const TxLogRecord& l, const State& st, const CTransaction* tx)
{
    if (l.Type() == TxLogType::MINT) {
        std::optional<VaultRecord> v = st.GetVault(COutPoint(txid, 0));
        if (v.has_value()) return v->refHeight;
    }
    if (tx) {
        std::optional<FoundPayload> fp = FindPayload(*tx);
        if (fp.has_value() && (fp->payload.type == PayloadType::REDEEM || fp->payload.type == PayloadType::CLAIM_NOTICE || fp->payload.type == PayloadType::MINT)) {
            return (int)fp->payload.refHeight;
        }
    }
    return std::nullopt;
}

/** The vault upgrade's status (yed_getinfo.upgrade, yed_getactivation; U-22). */
UniValue UpgradeToJSON(const yellowback::Params& p, int indexHeight)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("name", "Vault");
    // This network's own Vault branch ID (0x6d5b7a31 but on the testnet shadow fork, NetworkBranchId).
    o.pushKV("branchId", strprintf("%08x", NetworkBranchId(Consensus::UPGRADE_VAULT, ::Params().GetConsensus())));
    o.pushKV("status", indexHeight >= p.startHeight ? "active" : "pending");
    o.pushKV("activationHeight", p.startHeight);
    o.pushKV("attestorSetId", p.attestorSetId.GetHex());
    o.pushKV("claimDelay", p.claimDelay);
    o.pushKV("height", indexHeight);
    return o;
}

UniValue HaltMaskToJSON(uint32_t mask)
{
    UniValue arr(UniValue::VARR);
    for (const std::string& n : HaltMaskNames(mask)) arr.push_back(n);
    return arr;
}

/** A yed_gethistory row (§3.6 Snapshots; undefined prices render null). */
UniValue SnapshotToJSON(int height, const Snapshot& s)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("height", height);
    o.pushKV("blockHash", s.blockHash.GetHex());
    o.pushKV("tagged", s.tagged);
    o.pushKV("quote", s.quote);
    o.pushKV("pFast", PriceOrNull(s.PFast()));
    o.pushKV("pMid", PriceOrNull(s.PMid()));
    o.pushKV("pSlow", PriceOrNull(s.PSlow()));
    o.pushKV("pMint", PriceOrNull(s.PMint()));
    o.pushKV("pClaim", PriceOrNull(s.PClaim()));
    o.pushKV("sigmaMultBps", s.sigmaMultBps);
    o.pushKV("issuedZat", s.issuedZat);
    o.pushKV("supplyCents", s.supplyCents);
    o.pushKV("collateralZat", s.collateralZat);
    o.pushKV("openDebtCents", s.openDebtCents);                 // HALT-2 (owner 2026-10-28): globalRatioBps's denominator
    o.pushKV("globalRatioBps", PriceOrNull(s.GlobalRatioBps()));
    o.pushKV("globalRatioDenominator", "openDebt");
    o.pushKV("haltMask", HaltMaskToJSON(s.haltMask));
    return o;
}

UniValue TagToJSON(const std::optional<CoinbaseTag>& tag)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("found", tag.has_value());
    if (!tag.has_value()) {
        o.pushKV("kind", "none");
        return o;
    }
    o.pushKV("kind", tag->IsQuote() ? "quote" : "signal");
    o.pushKV("version", (int)tag->version);                          // 1, or 2 for a post-quantum payee (rpcversion 11)
    o.pushKV("priceMicroUsd", (int64_t)tag->priceMicroUsd);
    o.pushKV("sourceMask", (int)tag->sourceMask);
    o.pushKV("payoutScheme", tag->payee.SchemeName());               // "p2pkh" | "slh-dsa-sha2-128s" | "fn-dsa-512" (rpcversion 11)
    o.pushKV("payoutAddress", PayeeAddress(tag->payee));
    return o;
}

/**
 * yed_getinfo.params.pq.feeRateZatPerKB (quantum spec C-5): the rate wallets charge as max(DEFAULT_FEE, rate × size) —
 * since D-Q-23 (b) the plain PQ dollars-per-KB target at the attested tip price (= params.fees.network.plain.zatPerKB),
 * -pqfeerate while no price exists.
 */
static int64_t PQFeeRateZatPerKB()
{
    return PlainPQFeeRate().GetFeePerK();
}

UniValue PayloadToJSON(const Payload& p)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("valid", true);
    o.pushKV("version", (int)p.version);
    o.pushKV("type", PayloadTypeName(p.type));
    o.pushKV("reason", "");
    switch (p.type) {
    case PayloadType::MINT:
        o.pushKV("termClass", ClassLetter(p.termClass));
        o.pushKV("cents", (int64_t)p.cents);
        o.pushKV("lockHeight", (int64_t)p.lockHeight);
        o.pushKV("refHeight", (int64_t)p.refHeight);
        // rpcversion 7, the v4 MINT (quantum spec §3.1, §6.2): owner = scheme || keyHash, the hash as the V pushes it
        o.pushKV("ownerScheme", (int)p.owner.scheme);
        o.pushKV("ownerHash", HexStr(p.owner.hash.begin(), p.owner.hash.end()));
        o.pushKV("feeVout", (int)p.feeVout);
        o.pushKV("attestFeeVout", (int)p.attestFeeVout);
        break;
    case PayloadType::TRANSFER:
    case PayloadType::REDEEM: {
        if (p.type == PayloadType::REDEEM) {
            o.pushKV("refHeight", (int64_t)p.refHeight);
            o.pushKV("feeVout", (int)p.feeVout);
            o.pushKV("attestFeeVout", (int)p.attestFeeVout);
        }
        UniValue as(UniValue::VARR);
        for (const Assignment& a : p.assignments) {
            UniValue e(UniValue::VOBJ);
            e.pushKV("vout", (int)a.vout);
            e.pushKV("cents", (int64_t)a.cents);
            as.push_back(e);
        }
        o.pushKV("assignments", as);
        o.pushKV("assignedCents", p.AssignedCents());
        break;
    }
    case PayloadType::ATTESTOR_REGISTER: {
        // Contract: register {attestorPubKey, bondPubKey, bondAddress, bondLocktime, flags {tier, pool}};
        // bondAddress is the P2SH address of BondScript(bondPubKey, bondLocktime) (v3 §3.4).
        UniValue r(UniValue::VOBJ);
        r.pushKV("attestorPubKey", HexStr(p.attestorKeyBytes.begin(), p.attestorKeyBytes.end()));
        r.pushKV("bondPubKey", HexStr(p.bondKeyBytes.begin(), p.bondKeyBytes.end()));
        r.pushKV("bondAddress", p.bondPubKey.IsValid() ? UniValue(P2SHAddress(BondScript(p.bondPubKey, p.bondLocktime))) : NullUniValue);
        r.pushKV("bondKeyAddress", p.bondPubKey.IsValid() ? UniValue(P2PKHAddress(p.bondPubKey.GetID())) : NullUniValue);
        r.pushKV("bondLocktime", (int64_t)p.bondLocktime);
        UniValue flags(UniValue::VOBJ);
        flags.pushKV("tier", (int)(p.flags & 0x03));
        flags.pushKV("pool", (p.flags & 0x04) != 0);
        r.pushKV("flags", flags);
        o.pushKV("register", r);
        break;
    }
    case PayloadType::CLAIM_NOTICE: {
        UniValue n(UniValue::VOBJ);
        UniValue vault(UniValue::VOBJ);
        vault.pushKV("txid", p.vaultTxid.GetHex());
        vault.pushKV("vout", (int)p.vaultVout);
        n.pushKV("vault", vault);
        n.pushKV("refHeight", (int64_t)p.refHeight);
        o.pushKV("notice", n);
        break;
    }
    case PayloadType::EQUIVOCATION:
        o.pushKV("equivocation", UniValue(UniValue::VOBJ));
        break;
    case PayloadType::CANCEL_COSIGN:         // CAN-2 + C4b: the cancel's marker (its co-signatures ride the carrier)
        o.pushKV("cancelCosign", UniValue(UniValue::VOBJ));
        break;
    case PayloadType::ATTESTOR_REVIVE: {
        UniValue rv(UniValue::VOBJ);
        UniValue att(UniValue::VOBJ);
        att.pushKV("seq", (int)p.seq);
        att.pushKV("priceMicroUsd", (int64_t)p.priceMicroUsd);
        att.pushKV("citedHeight", (int64_t)p.citedHeight);
        att.pushKV("sig", HexStr(p.sig.begin(), p.sig.end()));
        std::vector<unsigned char> raw = EncodePayload(p);
        att.pushKV("hex", raw.size() > 4 ? HexStr(raw.begin() + 4, raw.end()) : "");
        rv.pushKV("attestation", att);
        o.pushKV("revive", rv);
        break;
    }
    }
    return o;
}

/** A stored block by hash or height (all digits => a height on the active chain). cs_main held. */
const CBlockIndex* BlockIndexOf(const std::string& arg)
{
    AssertLockHeld(cs_main);
    if (!arg.empty() && arg.find_first_not_of("0123456789") == std::string::npos) {
        int64_t h = atoi64(arg);
        if (h < 0 || h > chainActive.Height()) throw JSONRPCError(RPC_INVALID_PARAMETER, "height out of range");
        return chainActive[(int)h];
    }
    uint256 hash = ParseHashV(arg, "blockhash");
    BlockMap::iterator mi = mapBlockIndex.find(hash);
    if (mi == mapBlockIndex.end()) throw JSONRPCError(RPC_INVALID_PARAMETER, "block not found");
    return mi->second;
}

/** The quote tags in (h - window, h] bounded below by startHeight. */
int QuoteTagsIn(const State& st, const yellowback::Params& p, int h, int window)
{
    int n = 0;
    for (int64_t t = std::max<int64_t>((int64_t)h - window + 1, p.startHeight); t <= h; t++) {
        std::optional<TagRecord> tag = st.GetTag((uint32_t)t);
        if (tag.has_value() && tag->IsQuote()) n++;
    }
    return n;
}

int HeightArg(const UniValue& v, int def)
{
    if (v.isNull()) return def;
    if (!v.isNum()) throw JSONRPCError(RPC_INVALID_PARAMETER, "height must be a number");
    return v.get_int();
}

} // namespace

UniValue yed_getinfo(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw std::runtime_error(
            "yed_getinfo\n"
            "\nYellowback index status, the vault upgrade, miner state and parameters (doc/yellowback-rpc.md).\n"
            "Never refuses while the index is unhealthy.\n"
            "supplyCapReached (W20): true when the next mint of any class would exceed the supply cap at the tip\n"
            "snapshot (supplyCents + MIN_MINT > supplyCapCents); false when the cap is undefined. Above the cap only a\n"
            "class whose base ratio reaches params.recapRatioBps mints (IT-5: class C with the in-term parameter set;\n"
            "yed_getstats.mintableClasses).\n"
            "mintRequiresArmed (H-1): true when a mint whose reference height is not ARMED is invalid (mint-halted-unarmed).\n"
            "\nExamples:\n" + HelpExampleCli("yed_getinfo", "") + HelpExampleRpc("yed_getinfo", ""));

    YellowbackIndex& index = EnsureIndex();
    const int64_t now = GetTime();
    LOCK(cs_main);
#ifdef ENABLE_WALLET
    // Lock order (N25): LockedCount takes cs_wallet, so it is read before mempool.cs and cs_yellowback.
    const int64_t lockedOutputs = yellowback::g_yellowbackWallet ? (int64_t)yellowback::g_yellowbackWallet->LockedCount() : (int64_t)0;
#endif
    LOCK(mempool.cs);              // lock order (N25): mempool.cs before cs_yellowback
    LOCK(index.cs_yellowback);
    const yellowback::Params& p = index.GetParams();
    State st(index.View());
    std::optional<TipRecord> tip = st.GetTip();
    const int h = tip.has_value() ? tip->height : -1;
    std::optional<Snapshot> snap = h >= 0 ? st.GetSnapshot((uint32_t)h) : std::nullopt;
    const PayeePolicy& pp = index.GetPayeePolicy();
    const MinerStatus ms = index.GetMinerStatus(now);

    UniValue o(UniValue::VOBJ);
    o.pushKV("rpcversion", YELLOWBACK_RPC_VERSION);
    o.pushKV("enabled", true);
    o.pushKV("network", p.network);
    o.pushKV("height", h);
    o.pushKV("blockhash", tip.has_value() ? tip->blockHash.GetHex() : "");
    o.pushKV("chainHeight", chainActive.Height());
    o.pushKV("startHeight", p.startHeight);
    o.pushKV("healthy", index.IsHealthy());
    o.pushKV("unhealthyReason", index.UnhealthyReason());
    {
        // W20: the next mint of any class would exceed the cap at the tip (false with no cap, no price or an empty index)
        const Snapshot s = snap.has_value() ? snap.value() : Snapshot::Virtual();
        std::optional<Cents> cap = SupplyCapCents(s.issuedZat, s.PMint(), p.supplyCapBps);
        o.pushKV("supplyCapReached", cap.has_value() && st.GetTotals().supplyCents + p.minMint > cap.value());
    }
    o.pushKV("mintRequiresArmed", p.mintRequiresArmed);     // H-1: MINT-4 refuses a mint whose R is not ARMED (hashed on regtest, M13)
#ifdef ENABLE_WALLET
    // H10: what the Yellowback wallet layer holds locked, and that it is there at all. The GUI
    // reads a mismatch between lockedOutputs and yed_listunspent as the trigger for yed_lockcoins.
    o.pushKV("lockedOutputs", lockedOutputs);
    o.pushKV("protectedByIndex", yellowback::g_yellowbackWallet != nullptr);
#else
    o.pushKV("lockedOutputs", (int64_t)0);
    o.pushKV("protectedByIndex", false);
#endif
    o.pushKV("rebuilt", index.WasRebuilt());

    o.pushKV("upgrade", UpgradeToJSON(p, h));

    // v3 (contract: attest): the arming state at the tip, the seated count, this node's pool.
    {
        const AttestState m = snap.has_value() ? snap->attest : st.GetAttest();
        UniValue at(UniValue::VOBJ);
        at.pushKV("status", AttestStatusName(m.Status()));
        at.pushKV("triggerHeight", m.triggerHeight);
        at.pushKV("armHeight", m.armHeight);
        at.pushKV("seatedCount", snap.has_value() ? (int64_t)snap->seated.size() : (int64_t)0);
        at.pushKV("poolSize", (int64_t)index.PoolSize());
        int fresh = 0;
        if (snap.has_value()) {
            for (uint16_t seq : snap->seated) {
                if (index.PoolFreshAt(seq, h - g_yellowbackMintLag)) fresh++;       // a mint built now cites R = tip - REF_LAG
            }
        }
        at.pushKV("poolFresh", fresh);
        at.pushKV("carrierMode", BundleCarrierName(p.bundleCarrier));
        at.pushKV("required", p.attestRequired);
        at.pushKV("armed", p.IsArmed(m.IsArmed()));
        o.pushKV("attest", at);
    }

    UniValue miner(UniValue::VOBJ);
    miner.pushKV("payoutAddress", ms.payoutKey.has_value() ? UniValue(PayeeAddress(ms.payoutKey.value())) : NullUniValue);
    miner.pushKV("quoteKind", ms.kind);
    miner.pushKV("quoteAgeSeconds", ms.quoteAgeSeconds.has_value() ? UniValue(ms.quoteAgeSeconds.value()) : NullUniValue);
    miner.pushKV("registered", ms.registered);
    miner.pushKV("eligible", ms.eligible);
    o.pushKV("miner", miner);

    UniValue prm(UniValue::VOBJ);
    prm.pushKV("startHeight", p.startHeight);
    prm.pushKV("attestorSetId", p.attestorSetId.GetHex());
    prm.pushKV("claimDelay", p.claimDelay);
    prm.pushKV("sigmaRefBps", p.sigmaRefBps);
    prm.pushKV("supplyCapBps", p.supplyCapBps);
    {
        // rpcversion 8 (D-Q-25): the cap's base at the tip: the circulating YEC (the subsidy sum from genesis), the
        // cross-section xMint it is valued at (MINT-6's price), the resulting cap and MINT-6b's per-vault bound
        const Snapshot s = snap.has_value() ? snap.value() : Snapshot::Virtual();
        std::optional<Cents> cap = SupplyCapCents(s.issuedZat, s.PMint(), p.supplyCapBps);
        std::optional<Cents> maxVault = MaxVaultCents(cap, p.maxVaultShareBps, p.vaultShareFloorCents);
        UniValue sc(UniValue::VOBJ);
        sc.pushKV("circulatingZat", s.issuedZat);
        sc.pushKV("issuedBeforeStartZat", p.issuedBeforeStart);        // CirculatingSupplyAt(startHeight - 1): the seed
        sc.pushKV("priceMicroUsd", PriceOrNull(s.PMint()));
        sc.pushKV("capCents", cap.has_value() ? UniValue(cap.value()) : NullUniValue);
        sc.pushKV("maxVaultShareBps", p.maxVaultShareBps);
        sc.pushKV("vaultShareFloorCents", p.vaultShareFloorCents);
        sc.pushKV("maxVaultCents", maxVault.has_value() ? UniValue(maxVault.value()) : NullUniValue);
        prm.pushKV("supplyCap", sc);
    }
    prm.pushKV("refLag", g_yellowbackMintLag);
    prm.pushKV("refWindow", p.refWindow);
    prm.pushKV("grace", p.grace);
    prm.pushKV("payeeWindow", p.payeeWindow);
    prm.pushKV("tokenValueZat", p.tokenValue);
    prm.pushKV("feeZat", g_yellowbackFee);
    prm.pushKV("maxMintCents", p.maxMint);                 // rpcversion 8 (D-Q-24): $100,000
    {
        // rpcversion 8 (D-Q-23, fees spec §3.4): the protocol fee's bands and floor (FEE-1', struck at the vault's stored
        // pMint), the early fee (IT-9', of the debt) and the network-fee policy (dollars per KB at the tip's attested
        // price, policy.h AttestedFeePolicy; the -pqfeerate fallback without one)
        UniValue fees(UniValue::VOBJ);
        UniValue protocol(UniValue::VOBJ);
        UniValue bands(UniValue::VARR);
        for (int i = 0; i < FEE_BANDS; i++) {
            UniValue b(UniValue::VOBJ);
            b.pushKV("uptoCents", p.feeBands[i].uptoCents > 0 ? UniValue(p.feeBands[i].uptoCents) : NullUniValue);   // null = unbounded
            b.pushKV("bps", p.feeBands[i].bps);
            bands.push_back(b);
        }
        protocol.pushKV("bands", bands);
        protocol.pushKV("floorCents", p.feeFloorCents);
        protocol.pushKV("attestFeeBps", p.attestFeeBps);
        protocol.pushKV("priceSource", "pMint");
        fees.pushKV("protocol", protocol);
        UniValue early2(UniValue::VARR);
        for (int i = 0; i < NUM_CLASSES; i++) early2.push_back(p.earlyRedeemFeeBps[i]);
        fees.pushKV("earlyRedeemFeeBps", early2);
        const AttestedFeePolicy& fp = ::attestedFeePolicy;
        UniValue network(UniValue::VOBJ);
        const std::optional<int64_t> feePrice = AttestedFeePrice();   // review M-1: the tip's highest window median, none unless the price is trusted (HALT-2 alone publishes, 2026-10-28)
        network.pushKV("priceMicroUsd", feePrice.has_value() ? UniValue(feePrice.value()) : NullUniValue);
        network.pushKV("priceSource", feePrice.has_value() ? "tip" : "fallback");
        UniValue plain(UniValue::VOBJ);
        plain.pushKV("usdPerKBMicro", fp.plainUsdPerKBMicro);
        plain.pushKV("zatPerKB", PlainPQFeeRate().GetFeePerK());
        network.pushKV("plain", plain);
        UniValue yb(UniValue::VOBJ);
        yb.pushKV("usdPerKBMicro", fp.yedUsdPerKBMicro);
        yb.pushKV("zatPerKB", YedFeeRate().GetFeePerK());
        yb.pushKV("maxTxFeeUsdMicro", fp.yedMaxTxFeeUsdMicro);      // D-Q-23a: the vault/Yellowback cap is max(-maxtxfee, this at the price)
        yb.pushKV("maxTxFeeCeilingZat", fp.yedMaxTxFeeZat);          // review M-1: -yellowbackmaxtxfee, the cap's absolute ceiling
        yb.pushKV("maxTxFeeZat", YedMaxTxFee());
        network.pushKV("yellowback", yb);
        network.pushKV("floorZatPerKB", fp.floorZatPerKB);
        network.pushKV("fallbackZatPerKB", ::pqFeeRate.GetFeePerK());   // -pqfeerate
        network.pushKV("flatZat", g_yellowbackFee);
        network.pushKV("maxTxFeeZat", maxTxFee);
        fees.pushKV("network", network);
        prm.pushKV("fees", fees);
    }
    // the Base58Check version bytes of this network's YED addresses (hex), so clients need not hard-code them:
    // the 20-byte P2PKH form (D10; mainnet 1fdd "yb…", D-Q-21) and the PQ form, one 3-byte version per scheme
    // keyed by scheme number (quantum spec §4, D-9; mainnet "2": 56aede "ybf…", "1": 56b044 "ybs…")
    prm.pushKV("addressVersion", HexStr(p.addressVersion));
    prm.pushKV("pqAddressVersion", PQAddressVersionsJSON(p.pqAddressVersions));
    UniValue windows(UniValue::VOBJ);
    windows.pushKV("fast", p.pFastWindow);
    windows.pushKV("mid", p.pMidWindow);
    windows.pushKV("slow", p.pSlowWindow);
    prm.pushKV("windows", windows);
    UniValue minFill(UniValue::VOBJ);
    minFill.pushKV("fast", p.pFastMinFill);
    minFill.pushKV("mid", p.pMidMinFill);
    minFill.pushKV("slow", p.pSlowMinFill);
    prm.pushKV("minFill", minFill);
    UniValue classes(UniValue::VARR);
    for (int i = 0; i < NUM_CLASSES; i++) {
        UniValue t(UniValue::VOBJ);
        t.pushKV("class", ClassLetter((uint8_t)i));
        t.pushKV("minBlocks", p.classMin[i]);
        t.pushKV("maxBlocks", p.classMax[i]);
        t.pushKV("baseRatioBps", p.baseRatioBps[i]);
        t.pushKV("earlyRedeemFeeBps", p.earlyRedeemFeeBps[i]);    // IT-9
        classes.push_back(t);
    }
    prm.pushKV("classes", classes);
    UniValue early(UniValue::VARR);
    for (int i = 0; i < NUM_CLASSES; i++) early.push_back(p.earlyRedeemFeeBps[i]);
    prm.pushKV("earlyRedeemFeeBps", early);                    // IT-9': per class, bps of the debt at pMint on a redeem before lockHeight (D-Q-23)
    prm.pushKV("globalRatioHaltBps", p.globalRatioHaltBps);
    prm.pushKV("globalRatioDenominator", "openDebt");     // HALT-2 (owner 2026-10-28): the ratio divides by open vault debt
    prm.pushKV("recapRatioBps", p.recapRatioBps);          // W16, IT-5: the class base ratio a mint needs to pass a global-ratio halt or the cap
    prm.pushKV("claimThresholdBps", p.claimThresholdBps);  // θ (D-IT-2)
    prm.pushKV("sigmaMultMaxBps", p.sigmaMultMaxBps);
    prm.pushKV("inTermClaims", true);                      // IT-7: RED-4 decides a claim at every height from the mint
    // rpcversion 7 (quantum spec §6.2, C-5): the post-quantum parameters. schemes = the owner schemes MINT-3 admits at
    // the next block; falconHeight = the A-5 mirror (the UPGRADE_VAULT height on mainnet/testnet, where Falcon is live
    // from day one, D-Q-2), -1 = never; feeRateZatPerKB = the size-priced fee rate wallets charge
    // (max(DEFAULT_FEE, rate × size)): the relay floor (-pqfeerate's default, 1× the floor; quantum plan Q5).
    {
        const int next = chainActive.Height() + 1;
        const bool falcon = p.IsPQFalconActive(next);
        UniValue pqo(UniValue::VOBJ);
        UniValue schemes(UniValue::VARR);
        schemes.push_back((int)pq::SCHEME_SLH_DSA_SHA2_128S);
        if (falcon) schemes.push_back((int)pq::SCHEME_FN_DSA_512);
        pqo.pushKV("schemes", schemes);
        pqo.pushKV("falconActive", falcon);
        pqo.pushKV("falconHeight", p.pqFalconHeight);
        pqo.pushKV("feeRateZatPerKB", PQFeeRateZatPerKB());
        pqo.pushKV("plainAddressVersion", PQAddressVersionsJSON(PlainPQAddressVersions(::Params().NetworkIDString())));   // D-Q-20, D-9: sqf/sqs, tqf/tqs, rqf/rqs
        prm.pushKV("pq", pqo);
    }
    UniValue policy(UniValue::VOBJ);
    policy.pushKV("penaltyBlocks", pp.penaltyBlocks);
    policy.pushKV("accuracyWindow", pp.accuracyWindow);
    policy.pushKV("tiltBps", pp.tiltBps);
    policy.pushKV("preferredPayee", pp.preferred.has_value() ? UniValue(PayeeAddress(pp.preferred.value())) : NullUniValue);
    policy.pushKV("preferredAttestor", index.GetAttestPolicy().preferred.has_value() ? UniValue((int)index.GetAttestPolicy().preferred.value()) : NullUniValue);
    prm.pushKV("policy", policy);
    // v3 §3.1 attestation parameters (contract: params.attest; armMin and carrierMode are hashed on regtest, M13)
    UniValue attest(UniValue::VOBJ);
    attest.pushKV("payloadVersion", (int)PayloadVersion());              // every type but MINT (quantum spec C-1)
    attest.pushKV("mintPayloadVersion", (int)MINT_PAYLOAD_VERSION);      // rpcversion 7: the MINT alone is version 4
    attest.pushKV("armMin", p.attestArmMin);
    attest.pushKV("armDelay", p.attestArmDelay);
    attest.pushKV("required", p.attestRequired);
    attest.pushKV("carrierMode", BundleCarrierName(p.bundleCarrier));
    attest.pushKV("nSlots", p.nSlots);
    attest.pushKV("mSelect", p.mSelect);
    attest.pushKV("kSlack", p.kSlack);
    attest.pushKV("bundleMax", p.bundleMax);
    attest.pushKV("qLowBps", p.qLowBps);
    attest.pushKV("qHighBps", p.qHighBps);
    attest.pushKV("attestMaxAge", p.attestMaxAge);
    attest.pushKV("pinWindow", p.pinWindow);
    attest.pushKV("pinDeltaBps", p.pinDeltaBps);
    attest.pushKV("pinMinTags", p.pinMinTags);
    attest.pushKV("pinMinBundles", p.pinMinBundles);
    attest.pushKV("divergeBpsAttest", p.divergeBpsAttest);
    attest.pushKV("emergencyRatioBps", p.emergencyRatioBps);
    attest.pushKV("emergencyPersist", p.emergencyPersist);
    attest.pushKV("emergencyNoticeTtl", p.emergencyNoticeTtl);
    attest.pushKV("residualMinZat", p.residualMinZat);
    attest.pushKV("attestFeeBps", p.attestFeeBps);
    attest.pushKV("bondMinZat", BondMinZat(st, p, (int64_t)h + 1));   // D-Q-30: the module's floor for a join in the next block
    attest.pushKV("bondMinFloorZat", p.bondMinFloorZat);               // D-Q-30: the minimum's floor
    attest.pushKV("bondMinCapZat", p.bondMinCapZat);                   // D-Q-30: the minimum's cap
    attest.pushKV("bondShareBps", p.bondShareBps);                     // D-Q-30: the vault-collateral share the N_SLOTS seats back
    attest.pushKV("bondMinLock", p.bondMinLock);
    attest.pushKV("bondMaturity", p.bondMaturity);
    attest.pushKV("ageCap", p.ageCap);
    attest.pushKV("foundingWindow", p.foundingWindow);
    attest.pushKV("seats", p.attestorSeats);                           // owner 2026-10-11: the OPEN attestor set's seats
    attest.pushKV("seatAgeUnit", p.seatAgeUnit);                       // seat ranking and eviction: SeatWeight's u
    attest.pushKV("seatAgeCap", p.seatAgeCap);                         // ... and its cap (x1.9)
    attest.pushKV("seatMarginBps", p.seatMarginBps);                   // a seated attestor's hysteresis
    attest.pushKV("evictMarginBps", p.evictMarginBps);                 // a live member is evicted only above this margin
    attest.pushKV("dormancyBlocks", p.dormancyBlocks);
    attest.pushKV("dormancyMinBundles", p.dormancyMinBundles);
    attest.pushKV("dormancyCheck", p.dormancyCheck);
    attest.pushKV("carrierValueZat", p.carrierValue);
    prm.pushKV("attest", attest);
    o.pushKV("params", prm);
    return o;
}

UniValue yed_getstatehash(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() > 1)
        throw std::runtime_error(
            "yed_getstatehash ( height )\n"
            "\nSHA-256 over the §3.6 preimage of every index table (TxLog and Undo excluded).\n"
            "If height is given it must equal the index height.\n"
            "\nResult:\n{ \"height\": n, \"blockhash\": \"hex\", \"statehash\": \"hex\" }\n");

    YellowbackIndex& index = EnsureIndex();
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    std::optional<TipRecord> tip = index.GetTip();
    int h = tip.has_value() ? tip->height : -1;
    if (params.size() > 0 && !params[0].isNull() && params[0].get_int() != h) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("index is at height %d, not %d", h, params[0].get_int()));
    }
    UniValue o(UniValue::VOBJ);
    o.pushKV("height", h);
    o.pushKV("blockhash", tip.has_value() ? tip->blockHash.GetHex() : "");
    o.pushKV("statehash", index.GetStateHash().GetHex());
    return o;
}

static UniValue TotalsToJSON(const Totals& t)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("supplyCents", t.supplyCents);
    o.pushKV("collateralZat", t.collateralZat);
    o.pushKV("activeVaults", (int64_t)t.activeVaults);
    o.pushKV("voidVaults", (int64_t)t.voidVaults);
    o.pushKV("closedVaults", (int64_t)t.closedVaults);
    o.pushKV("claimedVaults", (int64_t)t.claimedVaults);
    o.pushKV("unbackedCents", t.unbackedCents);
    o.pushKV("openDebtCents", t.openDebtCents);   // HALT-2's denominator (owner 2026-10-28)
    return o;
}

UniValue yed_verifyindex(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw std::runtime_error(
            "yed_verifyindex\n"
            "\nThe invariant audit the node runs at startup (cf. DigiByte v9.26.7 SupplyVerification): re-derives the Totals\n"
            "record from the stored Tokens and Vaults records (supplyCents = the sum of every unspent YED token; collateralZat\n"
            "and activeVaults from the ACTIVE vaults, collateralZat also from the CLAIMING ones, IT-6; each status count from\n"
            "its records; openDebtCents from the ACTIVE and CLAIMING vaults' mintedCents, and supplyCents <= openDebtCents, HALT-2),\n"
            "checks the tip snapshot against the Totals, and every signer set's lockedValue against its unspent\n"
            "V outputs in the vault set-state database. Reads every Tokens and Vaults record once. Writes nothing; a mismatch\n"
            "marks the index unhealthy (the node then stops at the next block): restart with -reindex-yellowback (Yellowback\n"
            "totals) or -reindex (a set's lockedValue). Answers on an unhealthy index too.\n"
            "\nResult:\n"
            "{ \"height\": n, \"ok\": true|false, \"tokens\": n, \"vaults\": n, \"stored\": {totals}, \"records\": {totals},\n"
            "  \"sets\": [ { \"setid\": \"hex\", \"lockedValueZat\": n, \"recordsZat\": n } ], \"mismatches\": [ \"text\", ... ],\n"
            "  \"healthy\": true|false, \"rulesVersion\": n }\n");

    YellowbackIndex& index = EnsureIndex();
    LOCK(cs_main);                     // the set-state database changes only under cs_main
    LOCK(index.cs_yellowback);
    IndexAudit a = index.VerifyIndex();
    std::vector<vault::SetValueAudit> sets;
    std::vector<std::string> setMismatches;
    if (vault::g_vaultdb) setMismatches = vault::AuditLockedValue(*vault::g_vaultdb, &sets);
    for (const std::string& m : setMismatches) LogPrintf("vault: invariant audit: %s\n", m);
    if (!setMismatches.empty()) index.SetUnhealthy("vault set-state invariant audit failed: " + setMismatches.front() + "; restart with -reindex");
    UniValue o(UniValue::VOBJ);
    o.pushKV("height", a.tipHeight.value_or(-1));
    o.pushKV("ok", a.ok && setMismatches.empty());
    o.pushKV("tokens", (int64_t)a.tokens);
    o.pushKV("vaults", (int64_t)a.vaults);
    o.pushKV("stored", TotalsToJSON(a.stored));
    o.pushKV("records", TotalsToJSON(a.derived));
    UniValue arr(UniValue::VARR);
    for (const vault::SetValueAudit& sa : sets) {
        UniValue r(UniValue::VOBJ);
        r.pushKV("setid", sa.setId.GetHex());
        r.pushKV("lockedValueZat", sa.stored);
        r.pushKV("recordsZat", sa.derived);
        arr.push_back(r);
    }
    o.pushKV("sets", arr);
    UniValue mm(UniValue::VARR);
    for (const std::string& m : a.mismatches) mm.push_back(m);
    for (const std::string& m : setMismatches) mm.push_back(m);
    o.pushKV("mismatches", mm);
    o.pushKV("healthy", index.IsHealthy());
    o.pushKV("rulesVersion", (int64_t)State(index.View()).GetRulesVersion());
    return o;
}

UniValue yed_getstats(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw std::runtime_error(
            "yed_getstats\n"
            "\nTotals plus the tip snapshot: supply, collateral, vault counts, prices, sigma, global ratio, cap, halts.\n"
            "globalRatioBps (HALT-2) is collateralZat at pMint against openDebtCents, the mintedCents of every ACTIVE and\n"
            "CLAIMING vault (globalRatioDenominator \"openDebt\"); supplyCents (<= openDebtCents) is what MINT-6 caps.\n"
            "mintableClasses: the term classes a mint can use now -- every enabled class when nothing halts and the cap has room;\n"
            "under a GLOBAL_RATIO halt alone (W16) and once the cap is reached (W20), those whose base ratio reaches\n"
            "params.recapRatioBps (IT-5: class C with the in-term parameter set); none under any other halt, and none while\n"
            "mintRequiresArmed and the tip is not ARMED (H-1). A class with an empty term range is never listed (H-5).\n");

    YellowbackIndex& index = EnsureIndex();
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    State st(index.View());
    const int h = IndexHeight(index);
    Totals t = st.GetTotals();
    std::optional<Snapshot> snap = h >= 0 ? st.GetSnapshot((uint32_t)h) : std::nullopt;
    const Snapshot s = snap.has_value() ? snap.value() : Snapshot::Virtual();
    UniValue o(UniValue::VOBJ);
    o.pushKV("height", h);
    o.pushKV("supplyCents", t.supplyCents);
    o.pushKV("collateralZat", t.collateralZat);
    o.pushKV("activeVaults", (int64_t)t.activeVaults);
    o.pushKV("voidVaults", (int64_t)t.voidVaults);
    o.pushKV("closedVaults", (int64_t)t.closedVaults);
    o.pushKV("claimedVaults", (int64_t)t.claimedVaults);
    o.pushKV("unbackedCents", t.unbackedCents);
    o.pushKV("openDebtCents", t.openDebtCents);                 // HALT-2 (owner 2026-10-28): the ACTIVE and CLAIMING vaults' debt
    o.pushKV("issuedZat", s.issuedZat);
    o.pushKV("pFast", PriceOrNull(s.PFast()));
    o.pushKV("pMid", PriceOrNull(s.PMid()));
    o.pushKV("pSlow", PriceOrNull(s.PSlow()));
    o.pushKV("pMint", PriceOrNull(s.PMint()));
    o.pushKV("pClaim", PriceOrNull(s.PClaim()));
    o.pushKV("sigmaMultBps", s.sigmaMultBps);
    o.pushKV("globalRatioBps", PriceOrNull(s.GlobalRatioBps()));
    o.pushKV("globalRatioDenominator", "openDebt");             // collateral against open debt, not supplyCents (DigiByte's selected_health_denominator)
    std::optional<Cents> cap = SupplyCapCents(s.issuedZat, s.PMint(), index.GetParams().supplyCapBps);
    o.pushKV("supplyCapCents", PriceOrNull(cap));
    o.pushKV("haltMask", HaltMaskToJSON(s.haltMask));
    const auto& P = index.GetParams();
    // W20: the cap is reached when the next mint of any class would exceed it (yed_getinfo.supplyCapReached)
    const bool capReached = cap.has_value() && t.supplyCents + P.minMint > cap.value();
    // H-1: with MINT_REQUIRES_ARMED nothing mints while the tip is not ARMED (MINT-4, mint-halted-unarmed)
    const bool unarmedHalt = P.mintRequiresArmed && !P.IsArmed(s.attest.IsArmed());
    o.pushKV("mintingAllowed", s.haltMask == 0 && !capReached && !unarmedHalt);
    // W16/W20, IT-5: the classes a mint can use now. Every enabled class when nothing halts and the cap
    // has room; under a global-ratio halt alone, or once the cap is reached, those whose base ratio
    // reaches the recapitalisation floor (class C with the in-term set); none under any other halt.
    UniValue mintable(UniValue::VARR);
    if ((s.haltMask & ~HALT_GLOBAL_RATIO) == 0 && !unarmedHalt) {
        for (int i = 0; i < NUM_CLASSES; i++) {
            if (!P.IsClassEnabled(i)) continue;                                    // H-5
            const bool atFloor = P.baseRatioBps[i] >= P.recapRatioBps;
            if (capReached ? atFloor : (!(s.haltMask & HALT_GLOBAL_RATIO) || atFloor)) mintable.push_back(ClassLetter((uint8_t)i));
        }
    }
    o.pushKV("mintableClasses", mintable);
    return o;
}

UniValue yed_getprice(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() > 1)
        throw std::runtime_error(
            "yed_getprice ( height )\n"
            "\nThe snapshot prices at height (default the tip) with the window fills that produced them and that block's tag.\n");

    YellowbackIndex& index = EnsureIndex();
    LOCK(cs_main);
    LOCK(mempool.cs);              // lock order (N25): mempool.cs before cs_yellowback
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    const yellowback::Params& p = index.GetParams();
    State st(index.View());
    const int tip = IndexHeight(index);
    const int h = HeightArg(params.size() > 0 ? params[0] : NullUniValue, tip);
    if (h < 0 || h > tip) throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("height must be between 0 and %d", tip));
    // Below startHeight every price is undefined: the virtual snapshot (§3.6), no fill, no tag lookup of the index.
    std::optional<Snapshot> snap = h >= p.startHeight ? st.GetSnapshot((uint32_t)h) : std::nullopt;
    const Snapshot s = snap.has_value() ? snap.value() : Snapshot::Virtual();
    UniValue o(UniValue::VOBJ);
    o.pushKV("height", h);
    o.pushKV("pFast", PriceOrNull(s.PFast()));
    o.pushKV("pMid", PriceOrNull(s.PMid()));
    o.pushKV("pSlow", PriceOrNull(s.PSlow()));
    o.pushKV("pMint", PriceOrNull(s.PMint()));
    o.pushKV("pClaim", PriceOrNull(s.PClaim()));
    // v3: the same medians under their §3.6 names, the arming state a transaction at refHeight = h is judged under, seating and the pins.
    o.pushKV("xMint", PriceOrNull(s.PMint()));
    o.pushKV("xClaim", PriceOrNull(s.PClaim()));
    o.pushKV("armed", p.IsArmed(s.attest.IsArmed()));
    o.pushKV("attestStatus", AttestStatusName(s.attest.Status()));
    o.pushKV("seated", SeqsToJSON(s.seated));
    UniValue pinnedKeys(UniValue::VARR);
    for (const Payee& k : s.pinnedKeys) pinnedKeys.push_back(PayeeAddress(k));
    o.pushKV("pinnedKeys", pinnedKeys);
    o.pushKV("pinnedSeqs", SeqsToJSON(s.pinnedSeqs));
    UniValue fill(UniValue::VOBJ);
    const std::pair<const char*, int> windows[] = { { "fast", p.pFastWindow }, { "mid", p.pMidWindow }, { "slow", p.pSlowWindow } };
    for (const auto& w : windows) {
        UniValue f(UniValue::VOBJ);
        f.pushKV("quoteTags", h >= p.startHeight ? QuoteTagsIn(st, p, h, w.second) : 0);
        f.pushKV("window", w.second);
        f.pushKV("minFill", p.MinFill(w.second));
        fill.pushKV(w.first, f);
    }
    o.pushKV("fill", fill);
    std::optional<CoinbaseTag> tag;
    const CBlockIndex* pindex = chainActive[h];
    CBlock block;
    if (pindex && ReadBlockFromDisk(block, pindex, ::Params().GetConsensus()) && !block.vtx.empty() && !block.vtx[0].vin.empty()) {
        tag = FindTag(block.vtx[0].vin[0].scriptSig, h);
    }
    o.pushKV("tag", TagToJSON(tag));
    return o;
}

UniValue yed_getactivation(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw std::runtime_error(
            "yed_getactivation\n"
            "\nThe vault upgrade's status (upgrade plan §15.10, U-22): Yellowback is consensus from the UPGRADE_VAULT\n"
            "activation height with the network's attestor set; ACT-1..7 (signalling, lock-in, the valve, the sunset)\n"
            "are retired. Result: {status \"active\"|\"pending\", activationHeight, branchId, attestorSetId, claimDelay, height}.\n");

    YellowbackIndex& index = EnsureIndex();
    LOCK(index.cs_yellowback);
    return UpgradeToJSON(index.GetParams(), IndexHeight(index));
}

UniValue yed_listminers(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() > 2)
        throw std::runtime_error(
            "yed_listminers ( height window )\n"
            "\nOne row per payee (P2PKH or post-quantum) with a quote tag in (height - window, height] (window defaults to PAYEE_WINDOW).\n");

    YellowbackIndex& index = EnsureIndex();
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    const yellowback::Params& p = index.GetParams();
    const PayeePolicy& pp = index.GetPayeePolicy();
    State st(index.View());
    const int tip = IndexHeight(index);
    const int h = HeightArg(params.size() > 0 ? params[0] : NullUniValue, tip);
    const int window = HeightArg(params.size() > 1 ? params[1] : NullUniValue, p.payeeWindow);
    if (h < p.startHeight || h > tip) throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("height must be between %d and %d", p.startHeight, tip));
    if (window <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "window must be positive");
    if (window > MAX_LISTMINERS_WINDOW) throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("window must be at most %d", MAX_LISTMINERS_WINDOW));   // C-6

    struct Row { int lastTagHeight; uint64_t lastQuote; int quoteTags; };
    std::map<Payee, Row> rows;
    int total = 0;
    for (int64_t t = std::max<int64_t>((int64_t)h - window + 1, p.startHeight); t <= h; t++) {
        std::optional<TagRecord> tag = st.GetTag((uint32_t)t);
        if (!tag.has_value() || !tag->IsQuote()) continue;
        total++;
        Row& r = rows[tag->payee];
        r.lastTagHeight = (int)t;
        r.lastQuote = tag->priceMicroUsd;
        r.quoteTags++;
    }
    std::vector<Payee> eligible = EligiblePayees(index.View(), p, h);
    std::vector<std::pair<int, Payee>> order;
    for (const auto& kv : rows) order.push_back(std::make_pair(kv.second.lastTagHeight, kv.first));
    std::sort(order.begin(), order.end(), [](const std::pair<int, Payee>& a, const std::pair<int, Payee>& b) {
        return a.first != b.first ? a.first > b.first : a.second < b.second;
    });
    UniValue out(UniValue::VARR);
    for (const auto& e : order) {
        const Payee& key = e.second;
        const Row& r = rows[e.second];
        UniValue o(UniValue::VOBJ);
        o.pushKV("payoutAddress", PayeeAddress(key));
        o.pushKV("lastTagHeight", r.lastTagHeight);
        o.pushKV("lastQuote", (int64_t)r.lastQuote);
        o.pushKV("quoteTags", r.quoteTags);
        o.pushKV("share", total > 0 ? (int64_t)(10000LL * r.quoteTags / total) : 0);
        o.pushKV("registered", Registered(index.View(), p, key, h));
        bool elig = false;
        for (const Payee& k : eligible) if (k == key) { elig = true; break; }
        o.pushKV("eligible", elig);
        // REG-2: the height the penalty of the latest penalised judgement ends (t + PEER_LAG + N_PENALTY).
        int64_t until = 0;
        if (Penalized(index.View(), p, key, h, pp.penaltyBlocks)) {
            for (int64_t t = (int64_t)h - p.peerLag - 1; t >= std::max<int64_t>((int64_t)h - p.peerLag - pp.penaltyBlocks, p.startHeight); t--) {
                std::optional<TagRecord> tag = st.GetTag((uint32_t)t);
                if (!tag.has_value() || !tag->IsQuote() || !(tag->payee == key)) continue;
                std::optional<Judgement> j = st.GetJudgement((uint32_t)t);
                if (j.has_value() && j->penalized) { until = t + p.peerLag + pp.penaltyBlocks; break; }
            }
        }
        o.pushKV("penalizedUntil", until);
        // REG-3 over the node's accuracy window.
        int quoted = 0, inBand = 0;
        {
            const int64_t hi = (int64_t)h - p.peerLag;
            const int64_t lo = hi - std::max(0, pp.accuracyWindow) + 1;
            for (int64_t t = std::max<int64_t>(lo, p.startHeight); t <= hi; t++) {
                std::optional<TagRecord> tag = st.GetTag((uint32_t)t);
                if (!tag.has_value() || !tag->IsQuote() || !(tag->payee == key)) continue;
                std::optional<Judgement> j = st.GetJudgement((uint32_t)t);
                if (!j.has_value() || !j->evaluated) continue;
                quoted++;
                if (j->inBand) inBand++;
            }
        }
        o.pushKV("accuracyBps", quoted > 0 ? UniValue((int64_t)(10000LL * inBand / quoted)) : NullUniValue);
        o.pushKV("quoted", quoted);
        o.pushKV("inBand", inBand);
        out.push_back(o);
    }
    return out;
}

UniValue yed_gettag(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw std::runtime_error(
            "yed_gettag \"height|blockhash\"\n"
            "\nDecode the coinbase tag (TAG-1..5) of a stored block; all digits => a height on the active chain. Allowed while unhealthy.\n");

    YellowbackIndex& index = EnsureIndex();
    const yellowback::Params& p = index.GetParams();
    LOCK(cs_main);
    const CBlockIndex* pindex = BlockIndexOf(params[0].get_str());
    std::optional<CoinbaseTag> tag;
    if (pindex->nHeight >= p.startHeight) {
        CBlock block;
        if (!ReadBlockFromDisk(block, pindex, ::Params().GetConsensus())) throw JSONRPCError(RPC_INVALID_PARAMETER, "block not on disk");
        if (!block.vtx.empty() && !block.vtx[0].vin.empty()) tag = FindTag(block.vtx[0].vin[0].scriptSig, pindex->nHeight);
    }
    return TagToJSON(tag);
}

UniValue yed_setquote(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 2)
        throw std::runtime_error(
            "yed_setquote priceMicroUsd sourceMask\n"
            "\nStore the miner's quote (0 clears it) with receivedAt = now (MINER-1). Allowed while unhealthy.\n");

    YellowbackIndex& index = EnsureIndex();
    if (!params[0].isNum() || !params[1].isNum()) throw JSONRPCError(RPC_INVALID_PARAMETER, "priceMicroUsd and sourceMask must be numbers");
    const int64_t price = params[0].get_int64();
    const int64_t mask = params[1].get_int64();
    if (price != 0 && (price < PRICE_MIN || price > PRICE_MAX)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("quote-out-of-range: priceMicroUsd must be 0 or between %d and %d", PRICE_MIN, PRICE_MAX));
    }
    if (mask < 0 || mask > 0xFFFF) throw JSONRPCError(RPC_INVALID_PARAMETER, "sourceMask must be a 16-bit value");
    if (!index.GetMinerConfig().payoutKey.has_value()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "no-payout-address: set -yellowbackpayoutaddress (P2PKH or post-quantum) or a P2PKH -mineraddress so the node can emit a tag (a post-quantum -mineraddress is not supported)");
    }
    const int64_t now = GetTime();      // the clock's one home (M11)
    index.SetQuote((uint64_t)price, (uint16_t)mask, now);
    // D-U6: a quote changes the template. Counting it as a mempool update lets getblocktemplate rebuild a cached
    // block older than 5 s, and a waiting longpoll return at its next check, instead of keeping the old tag.
    mempool.AddTransactionsUpdated(1);
    const MinerStatus ms = index.GetMinerStatus(now);
    UniValue o(UniValue::VOBJ);
    o.pushKV("priceMicroUsd", price);
    o.pushKV("sourceMask", mask);
    o.pushKV("receivedAt", now);
    UniValue next(UniValue::VOBJ);
    next.pushKV("kind", ms.kind);
    next.pushKV("payoutAddress", ms.payoutKey.has_value() ? UniValue(PayeeAddress(ms.payoutKey.value())) : NullUniValue);
    o.pushKV("nextTag", next);
    return o;
}

UniValue yed_getfeepayee(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw std::runtime_error(
            "yed_getfeepayee refHeight ( \"selectorHex\" )\n"
            "\nE(refHeight) (FEE-2) and the FEE-W default choice for the selector. The fee itself is a dollar amount of the\n"
            "vault's debt at its mint price (FEE-1', rpcversion 8): yed_estimatefee / yed_estimatecollateral quote a mint's,\n"
            "yed_estimateredeem and yed_listclaimable a spend's.\n");

    YellowbackIndex& index = EnsureIndex();
    if (!params[0].isNum()) throw JSONRPCError(RPC_INVALID_PARAMETER, "refHeight must be a number");
    const int refHeight = params[0].get_int();
    std::vector<unsigned char> selector;
    if (params.size() > 1 && !params[1].isNull()) {
        if (!IsHex(params[1].get_str())) throw JSONRPCError(RPC_INVALID_PARAMETER, "selectorHex must be hex");
        selector = ParseHex(params[1].get_str());
    }
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    const yellowback::Params& p = index.GetParams();
    const PayeePolicy& pp = index.GetPayeePolicy();
    if (refHeight < p.startHeight || refHeight > IndexHeight(index)) throw JSONRPCError(RPC_INVALID_PARAMETER, "refHeight out of range");
    std::vector<Payee> eligible = EligiblePayees(index.View(), p, refHeight);
    if (eligible.empty()) throw JSONRPCError(RPC_VERIFY_REJECTED, "fee-no-eligible-payee: no pool quoted in the payee window (FEE-0)");
    UniValue o(UniValue::VOBJ);
    UniValue el(UniValue::VARR);
    for (const Payee& k : eligible) el.push_back(PayeeAddress(k));   // P2PKH (tag v1) and post-quantum (tag v2) payees
    o.pushKV("eligible", el);
    PayeePolicy noPref = pp;
    noPref.preferred = std::nullopt;
    noPref.txHeight = (int64_t)IndexHeight(index) + 1;   // the wallet's draw for the next block: no FN-DSA payee before Falcon
    std::optional<Payee> pick = DefaultPayee(index.View(), p, refHeight, selector, noPref);
    UniValue def(UniValue::VOBJ);
    if (pick.has_value()) {
        def.pushKV("payoutAddress", PayeeAddress(pick.value()));
        const int acc = AccuracyBps(index.View(), p, pick.value(), refHeight, pp.accuracyWindow);
        def.pushKV("weight", (int64_t)(10000 + (int64_t)pp.tiltBps * acc / 10000));
    }
    o.pushKV("default", def);
    if (pp.preferred.has_value()) {
        for (const Payee& k : eligible) {
            if (k == pp.preferred.value()) { o.pushKV("preferred", PayeeAddress(k)); break; }
        }
    }
    UniValue policy(UniValue::VOBJ);
    policy.pushKV("penaltyBlocks", pp.penaltyBlocks);
    policy.pushKV("accuracyWindow", pp.accuracyWindow);
    policy.pushKV("tiltBps", pp.tiltBps);
    o.pushKV("policy", policy);
    return o;
}

UniValue yed_getvault(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw std::runtime_error(
            "yed_getvault \"txid\"\n"
            "\nThe vault record created by the MINT transaction txid (vault outpoint txid:0) plus derived fields.\n");

    YellowbackIndex& index = EnsureIndex();
    uint256 txid = ParseHashV(params[0], "txid");
    LOCK(mempool.cs);              // lock order (N25): mempool.cs (spendPending) before cs_yellowback
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    State st(index.View());
    COutPoint out(txid, 0);
    std::optional<VaultRecord> v = st.GetVault(out);
    if (!v.has_value()) throw JSONRPCError(RPC_INVALID_PARAMETER, "vault-not-found: no vault at " + txid.GetHex() + ":0");
    const int tip = IndexHeight(index);
    std::optional<Snapshot> snap = tip >= 0 ? st.GetSnapshot((uint32_t)tip) : std::nullopt;
    UniValue o = VaultToJSON(out, v.value(), index, snap);
    rpc::PushSpendPending(o, out);
    return o;
}

UniValue yed_listvaults(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() > 3)
        throw std::runtime_error(
            "yed_listvaults ( \"status\" count skip )\n"
            "\nVaults in outpoint order, optionally filtered by status (ACTIVE|CLAIMING|CLOSED|CLAIMED; VOID is accepted and never matches since the vault upgrade); paged (default count 100).\n"
            "Index-wide: every indexed Yellowback vault, whoever owns it (a node-context call; no wallet needed). The wallet's own\n"
            "vaults are yed_listpositions.\n");

    YellowbackIndex& index = EnsureIndex();
    std::string status = params.size() > 0 && !params[0].isNull() ? params[0].get_str() : "";
    int count = params.size() > 1 && !params[1].isNull() ? params[1].get_int() : 100;
    int skip = params.size() > 2 && !params[2].isNull() ? params[2].get_int() : 0;
    if (count < 0 || skip < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "count and skip must be >= 0");
    if (!status.empty() && status != "ACTIVE" && status != "VOID" && status != "CLOSED" && status != "CLAIMED" && status != "CLAIMING") {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "status must be ACTIVE, CLAIMING, VOID, CLOSED or CLAIMED");
    }
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    State st(index.View());
    const int tip = IndexHeight(index);
    std::optional<Snapshot> snap = tip >= 0 ? st.GetSnapshot((uint32_t)tip) : std::nullopt;
    UniValue list(UniValue::VARR);
    int seen = 0;
    index.View().Iterate("V", [&](const std::string& k, const std::string& raw) {
        VaultRecord v;
        if (!DeserializeRecord(raw, v)) return true;
        if (!status.empty() && status != VaultStatusName(v.Status())) return true;
        if (seen++ < skip) return true;
        if ((int)list.size() >= count) return false;
        COutPoint out(keys::OutPointHashOf(k), keys::OutPointIndexOf(k));
        list.push_back(VaultToJSON(out, v, index, snap));
        return true;
    });
    return list;
}

UniValue yed_listtokens(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 4)
        throw std::runtime_error(
            "yed_listtokens [\"address\",...] ( minHeight count skip )\n"
            "\nThe YED outputs (Tokens records) paying the given addresses, whoever holds the keys: the node-context\n"
            "answer to yed_listunspent for a light client (lightwalletd plan D-L-7). Addresses may be YED (yb/yt/yr)\n"
            "or transparent P2PKH (s1/sm) forms of the same key hash, or post-quantum YED addresses (53 characters, a\n"
            "TX_PQPKH holder) or their plain-YEC forms (sq/tq/rq, D-Q-20; transparentAddress is that form for them);\n"
            "1..100 of them. minHeight (default 0) keeps\n"
            "only tokens created at or above that height. Sorted by (height, txid, vout); paged by count (default 1000)\n"
            "and skip (default 0) over that order.\n");

    YellowbackIndex& index = EnsureIndex();
    const yellowback::Params& p = index.GetParams();
    if (!params[0].isArray()) throw JSONRPCError(RPC_INVALID_PARAMETER, "addresses must be an array");
    const UniValue& addresses = params[0].get_array();
    if (addresses.empty() || addresses.size() > 100) throw JSONRPCError(RPC_INVALID_PARAMETER, "too-many-addresses: 1..100 addresses");
    int minHeight = params.size() > 1 && !params[1].isNull() ? params[1].get_int() : 0;
    if (minHeight < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "minHeight must be >= 0");
    const int count = params.size() > 2 && !params[2].isNull() ? params[2].get_int() : DEFAULT_LIST_COUNT;   // C-6
    const int skip = params.size() > 3 && !params[3].isNull() ? params[3].get_int() : 0;
    if (count < 0 || skip < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "count and skip must be >= 0");
    // Every accepted address is one holder destination (HolderKey: a P2PKH key, or a PQ key whose TX_PQPKH and
    // TX_PQCHANNEL client outputs it holds, D-Q-19); both forms of one key hash are the same destination.
    std::set<CTxDestination> wanted;
    for (size_t i = 0; i < addresses.size(); i++) {
        if (!addresses[i].isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, "invalid-address: addresses must be strings");
        const std::string str = addresses[i].get_str();
        CTxDestination holder;
        if (!DecodeAddress(str, p, holder)) {
            KeyIO keyIO(::Params());
            CTxDestination dest = keyIO.DecodeDestination(str);
            // A transparent P2PKH (s1…) or plain-YEC post-quantum (sq…, D-Q-20) address names the same holder key
            // as its YED form.
            if (!std::get_if<CKeyID>(&dest) && !std::get_if<CPQKeyID>(&dest))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "invalid-address: " + str + " is not a YED, transparent P2PKH or post-quantum address of this network");
            holder = dest;
        }
        wanted.insert(holder);
    }
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    struct Row { int32_t height; COutPoint out; CTxDestination holder; TokenRecord owned; };
    std::vector<Row> rows;
    index.View().Iterate("K", [&](const std::string& k, const std::string& raw) {
        TokenRecord t;
        if (!DeserializeRecord(raw, t)) return true;
        const std::optional<CTxDestination> holder = HolderKey(t.scriptPubKey);
        if (!holder.has_value() || !wanted.count(holder.value()) || t.height < minHeight) return true;
        Row r;
        r.height = t.height;
        r.out = COutPoint(keys::OutPointHashOf(k), keys::OutPointIndexOf(k));
        r.owned = t;
        r.holder = holder.value();
        rows.push_back(r);
        return true;
    });
    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) {
        if (a.height != b.height) return a.height < b.height;
        if (a.out.hash != b.out.hash) return a.out.hash < b.out.hash;
        return a.out.n < b.out.n;
    });
    UniValue list(UniValue::VARR);
    for (size_t i = (size_t)skip; i < rows.size() && (int)list.size() < count; i++) {
        const Row& r = rows[i];
        UniValue o(UniValue::VOBJ);
        o.pushKV("txid", r.out.hash.GetHex());
        o.pushKV("vout", (int)r.out.n);
        o.pushKV("cents", r.owned.cents);
        o.pushKV("valueZat", r.owned.nValue);
        o.pushKV("height", r.height);
        if (const CKeyID* id = std::get_if<CKeyID>(&r.holder)) {
            o.pushKV("address", EncodeAddress(*id, p));
            o.pushKV("transparentAddress", P2PKHAddress(*id));
        } else {
            o.pushKV("address", EncodeAddress(std::get<CPQKeyID>(r.holder), p));
            o.pushKV("transparentAddress", KeyIO(::Params()).EncodeDestination(r.holder));   // sq…/tq…/rq… (D-Q-20)
        }
        list.push_back(o);
    }
    return list;
}

UniValue yed_listclaimable(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() > 2)
        throw std::runtime_error(
            "yed_listclaimable ( count skip )\n"
            "\nEvery ACTIVE vault whose claim branch is open (in term since the in-term claims rule, IT-7), in vault\n"
            "outpoint order, each with claimable (RED-4 would pass at the tip: underwater by clause (a) or (b)) and\n"
            "underwaterAt (the claim price below which it becomes claimable); paged by count (default 1000) and\n"
            "skip (default 0) over the listed rows.\n");

    YellowbackIndex& index = EnsureIndex();
    const int count = params.size() > 0 && !params[0].isNull() ? params[0].get_int() : DEFAULT_LIST_COUNT;   // C-6
    const int skip = params.size() > 1 && !params[1].isNull() ? params[1].get_int() : 0;
    if (count < 0 || skip < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "count and skip must be >= 0");
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    const yellowback::Params& p = index.GetParams();
    State st(index.View());
    const int tip = IndexHeight(index);
    UniValue list(UniValue::VARR);
    if (tip < 0) return list;
    // v3: RED-4 by clause (a) under the combined pClaim with the bundle this node would build for
    // the vault, or by clause (b) when its notice has persisted (yellowback::rpc::EstimateClaim);
    // unarmed the estimate is exactly v2's tip-snapshot test.
    std::vector<std::pair<COutPoint, VaultRecord>> candidates;
    index.View().Iterate("V", [&](const std::string& k, const std::string& raw) {
        VaultRecord v;
        if (!DeserializeRecord(raw, v)) return true;
        if (v.Status() != VaultStatus::ACTIVE || tip < v.appHeight) return true;     // IT-2: in term too
        candidates.push_back(std::make_pair(COutPoint(keys::OutPointHashOf(k), keys::OutPointIndexOf(k)), v));
        return true;
    });
    int seen = 0;
    for (const auto& c : candidates) {
        if ((int)list.size() >= count) break;                     // C-6: the per-vault estimate stops at the page
        const COutPoint& out = c.first;
        const VaultRecord& v = c.second;
        yellowback::rpc::ClaimEstimate est = yellowback::rpc::EstimateClaim(index, out, v, tip);
        // IT-7: a vault above the threshold is listed too, `claimable: false`, with the price that opens it
        // (underwaterAt); a claimable row always has a pClaim (an undefined pClaim makes RED-4 false).
        const bool claimable = est.claimable && est.pClaim.has_value();
        if (seen++ < skip) continue;
        UniValue o(UniValue::VOBJ);
        o.pushKV("vault", strprintf("%s:%u", out.hash.GetHex(), out.n));
        o.pushKV("ownerAddress", EncodeAddress(v.Owner(), p));    // the PQ owner's address ("" when unregistered)
        o.pushKV("collateralZat", v.collateralZat);
        o.pushKV("mintedCents", v.mintedCents);
        o.pushKV("pMint", v.pMint);                                                           // rpcversion 8 (D-Q-23): the fee price
        o.pushKV("feeZat", ProtocolFeeZat(v.mintedCents, v.pMint, p).value_or(MAX_MONEY));   // RED-3': the claimant pays the redeem fee at the vault's pMint
        o.pushKV("claimHeight", (int64_t)v.claimHeight);
        o.pushKV("lockHeight", (int64_t)v.lockHeight);
        o.pushKV("claimable", claimable);
        o.pushKV("underwaterAt", UnderwaterAt(v, p));
        o.pushKV("pClaim", PriceOrNull(est.pClaim));
        o.pushKV("claimPath", claimable ? est.claimPath : "");
        // CAN-2 (the cancel-limit design): what a claim of this vault faces, as yed_getvault reports it -- its counted
        // cancels, the co-signers a cancel needs if it confirms in the next block, and the quiet period's end (null
        // when never cancelled). Additive; rpcversion unchanged.
        o.pushKV("cancelCount", (int)v.cancelCount);
        o.pushKV("cancelsRequired", CancelsRequired(v, p, (int64_t)tip + 1));
        o.pushKV("cancelQuietUntil", v.lastCancelHeight > 0 ? UniValue((int64_t)v.lastCancelHeight + p.cancelQuiet) : NullUniValue);
        yellowback::rpc::PushNoticeFields(o, st, p, out, v);
        o.pushKV("residualZat", est.residualZat);
        o.pushKV("attestFeeZat", est.attestFeeZat);
        list.push_back(o);
    }
    return list;
}

UniValue yed_gettxinfo(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw std::runtime_error(
            "yed_gettxinfo \"txid\"\n"
            "\nThe index's record of a confirmed transaction that created or spent Tokens/Vaults (N7).\n");

    YellowbackIndex& index = EnsureIndex();
    uint256 txid = ParseHashV(params[0], "txid");
#ifdef ENABLE_WALLET
    LOCK2(cs_main, pwalletMain ? &pwalletMain->cs_wallet : NULL);
#else
    LOCK(cs_main);
#endif
    LOCK(mempool.cs);              // lock order (N25): mempool.cs before cs_yellowback
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    State st(index.View());
    std::optional<TxLogRecord> log = st.GetTxLog(txid);
    if (log.has_value()) {
        // The v3 fields need the transaction itself (carrierVin, bundleSource, a REDEEM's refHeight): the
        // mempool, -txindex, or the slow path through an unspent output; absent all three they render at
        // their zero values.
        CTransaction tx;
        uint256 hashBlock;
        const bool haveTx = GetTransaction(txid, tx, ::Params().GetConsensus(), hashBlock, true);
        return TxLogToJSON(txid, log.value(), index, RefHeightOf(txid, log.value(), st, haveTx ? &tx : nullptr), haveTx ? &tx : nullptr);
    }
#ifdef ENABLE_WALLET
    // §4.6 / N39: a wallet transaction with a payload past its nExpiryHeight that is in neither
    // TxLog nor the mempool is reported as expired (it left no index trace; the user re-runs it).
    if (pwalletMain) {
        std::map<uint256, CWalletTx>::const_iterator it = pwalletMain->mapWallet.find(txid);
        if (it != pwalletMain->mapWallet.end()) {
            const CWalletTx& wtx = it->second;
            std::optional<FoundPayload> fp = FindPayload(wtx);
            if (fp.has_value() && wtx.nExpiryHeight != 0 && (int64_t)wtx.nExpiryHeight <= (int64_t)chainActive.Height()
                && !mempool.exists(txid) && wtx.GetDepthInMainChain(std::nullopt) <= 0) {
                TxLogRecord expired;
                expired.height = -1;
                expired.verdict = "expired";
                switch (fp->payload.type) {
                case PayloadType::MINT: expired.type = (uint8_t)TxLogType::MINT; break;
                case PayloadType::TRANSFER: expired.type = (uint8_t)TxLogType::TRANSFER; break;
                case PayloadType::REDEEM: expired.type = (uint8_t)TxLogType::REDEEM; break;
                case PayloadType::ATTESTOR_REGISTER: expired.type = (uint8_t)TxLogType::ATTESTOR_REGISTER; break;
                case PayloadType::CLAIM_NOTICE: expired.type = (uint8_t)TxLogType::CLAIM_NOTICE; break;
                case PayloadType::EQUIVOCATION: expired.type = (uint8_t)TxLogType::EQUIVOCATION; break;
                case PayloadType::ATTESTOR_REVIVE: expired.type = (uint8_t)TxLogType::ATTESTOR_REVIVE; break;
                case PayloadType::CANCEL_COSIGN: expired.type = (uint8_t)TxLogType::CLAIM_CANCEL; break;
                }
                const CTransaction& tx = wtx;
                return TxLogToJSON(txid, expired, index, std::nullopt, &tx, true);
            }
        }
    }
#endif
    throw JSONRPCError(RPC_INVALID_PARAMETER, "tx-not-found: " + txid.GetHex() + " is not in the Yellowback index");
}

UniValue yed_decodepayload(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw std::runtime_error(
            "yed_decodepayload \"hex\"\n"
            "\nDecode a version-3 Yellowback payload (the data push, a whole OP_RETURN script, or a raw transaction). Allowed while unhealthy.\n");

    EnsureIndex();
    std::string hex = params[0].get_str();
    if (!IsHex(hex)) throw JSONRPCError(RPC_INVALID_PARAMETER, "not hex");
    std::vector<unsigned char> bytes = ParseHex(hex);
    Payload p;
    if (DecodePayload(bytes, p)) return PayloadToJSON(p);
    {
        CScript s(bytes.begin(), bytes.end());
        auto data = ExtractOpReturnData(s);
        if (data.has_value() && DecodePayload(data.value(), p)) return PayloadToJSON(p);
    }
    CTransaction tx;
    bool decoded = false;
    try { DecodeHexTx(tx, hex); decoded = true; } catch (const std::exception&) {}   // 6.20.0: DecodeHexTx throws
    if (decoded) {
        auto fp = FindPayload(tx);
        if (fp.has_value()) {
            UniValue o = PayloadToJSON(fp->payload);
            o.pushKV("opReturnIndex", (int64_t)fp->opReturnIndex);
            // v3: the carrier's bundle, decoded only (never verified: yed_validaterawtransaction does that).
            std::optional<size_t> vin = FindCarrierInput(tx, fp->payload.type == PayloadType::REDEEM);
            if (vin.has_value()) {
                std::optional<CarrierSpend> spend = ParseCarrierScriptSig(tx.vin[vin.value()].scriptSig);
                std::optional<Bundle> bundle = spend.has_value() ? DecodeBundle(spend->bundle, 255) : std::nullopt;
                if (spend.has_value()) {
                    UniValue b(UniValue::VOBJ);
                    b.pushKV("vin", (int64_t)vin.value());
                    b.pushKV("hash", spend->bundleHash.GetHex());
                    b.pushKV("version", bundle.has_value() ? (int)bundle->version : 0);
                    b.pushKV("count", bundle.has_value() ? (int64_t)bundle->atts.size() : (int64_t)0);
                    UniValue atts(UniValue::VARR);
                    if (bundle.has_value()) {
                        for (const Attestation& a : bundle->atts) atts.push_back(AttestationToJSON(a));
                    }
                    b.pushKV("attestations", atts);
                    o.pushKV("bundle", b);
                }
            }
            return o;
        }
    }
    UniValue o(UniValue::VOBJ);
    o.pushKV("valid", false);
    o.pushKV("version", 0);
    o.pushKV("type", "none");
    o.pushKV("reason", "malformed: not a version-3 Yellowback payload, OP_RETURN script or transaction carrying one");
    return o;
}

UniValue yed_validaterawtransaction(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw std::runtime_error(
            "yed_validaterawtransaction \"hex\"\n"
            "\nDry run of §3.8 at the tip over a one-transaction pseudo-block (MempoolCheck's predicate) plus script verification\n"
            "at tip + 1 (the vault flags, the set state at the tip and BIP68); \"invalidReason\" says why when \"valid\" is false.\n");

    YellowbackIndex& index = EnsureIndex();
    CTransaction tx;
    try {
        DecodeHexTx(tx, params[0].get_str());   // 6.20.0: throws instead of returning false
    } catch (const std::exception&) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
    }
    LOCK(cs_main);
    LOCK(mempool.cs);              // lock order (N25): mempool.cs before cs_yellowback
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    const int next = IndexHeight(index) + 1;
    const yellowback::Params& p = index.ParamsAt(next);
    // The same pseudo-block MempoolCheck evaluates (K7).
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vin[0].prevout.SetNull();
    cb.vin[0].scriptSig = CScript() << next;
    CBlock pseudo;
    pseudo.vtx.push_back(CTransaction(cb));
    pseudo.vtx.push_back(tx);
    OverlayStateView overlay(index.MutableView());
    BlockEvaluation ev = EvaluateBlock(overlay, p, pseudo, next, uint256(), 0, index.GetSigCache());
    const uint256 txid = tx.GetHash();
    TxLogRecord log;
    bool relevant = false;
    for (const auto& e : ev.txlogs) if (e.first == txid) { log = e.second; relevant = true; }
    UniValue o(UniValue::VOBJ);
    CCoinsViewCache view(pcoinsTip);
    FetchInputs(tx, view);
    std::string err;
    const bool scriptsValid = VerifyAllInputs(tx, view, SignerBranchId(), err);
    o.pushKV("valid", scriptsValid);
    if (!scriptsValid) o.pushKV("invalidReason", err);
    o.pushKV("verdict", relevant ? log.verdict : std::string(verdict::OK));
    o.pushKV("type", relevant ? TypeLower(log.Type()) : std::string("none"));
    o.pushKV("path", log.path);
    o.pushKV("yedIn", log.yedIn);
    o.pushKV("yedOut", log.yedOut);
    o.pushKV("burned", log.burned);
    o.pushKV("feeZat", log.feeZat);
    o.pushKV("payee", PayeeOrNull(log.hasPayee, log.payee));
    o.pushKV("blockValid", !ev.blockInvalid);
    bool expiryOk = true;
    if (log.Type() == TxLogType::REDEEM) {
        std::optional<FoundPayload> fp = FindPayload(tx);
        int64_t refHeight = -1;
        if (fp.has_value() && fp->payload.type == PayloadType::REDEEM) refHeight = fp->payload.refHeight;
        expiryOk = tx.nExpiryHeight != 0 && refHeight >= 0 && (int64_t)tx.nExpiryHeight <= refHeight + p.refWindow;
    }
    o.pushKV("wouldBeRejected", index.MempoolCheckReason(tx).has_value());
    o.pushKV("mempoolExpiryOk", expiryOk);
    UniValue unconfirmed(UniValue::VARR);
    for (const CTxIn& in : tx.vin) {
        const CCoins* coins = pcoinsTip->AccessCoins(in.prevout.hash);
        if (!coins || !coins->IsAvailable(in.prevout.n)) unconfirmed.push_back(OutPointToJSON(in.prevout));
    }
    o.pushKV("unconfirmedInputs", unconfirmed);
    return o;
}

UniValue yed_getblockverdict(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw std::runtime_error(
            "yed_getblockverdict \"blockhash\"\n"
            "\nEvaluateBlock on a stored block whose parent is the index tip (N12): explains a rejection. Allowed while unhealthy.\n");

    YellowbackIndex& index = EnsureIndex();
    uint256 hash = ParseHashV(params[0], "blockhash");
    LOCK(cs_main);
    LOCK(mempool.cs);              // lock order (N25): mempool.cs before cs_yellowback
    LOCK(index.cs_yellowback);
    BlockMap::iterator mi = mapBlockIndex.find(hash);
    if (mi == mapBlockIndex.end()) throw JSONRPCError(RPC_INVALID_PARAMETER, "block not found");
    const CBlockIndex* pindex = mi->second;
    std::optional<TipRecord> tip = index.GetTip();
    const bool parentIsTip = tip.has_value() ? (pindex->pprev && pindex->pprev->GetBlockHash() == tip->blockHash)
                                             : (pindex->nHeight == index.GetParams().startHeight);
    if (!parentIsTip) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("verdict-parent-not-tip: the block's parent is not the index tip (%d); the state at another parent would need an undo replay",
                                                            tip.has_value() ? tip->height : -1));
    }
    CBlock block;
    if (!ReadBlockFromDisk(block, pindex, ::Params().GetConsensus())) throw JSONRPCError(RPC_INVALID_PARAMETER, "block not on disk");
    const int h = pindex->nHeight;
    OverlayStateView overlay(index.MutableView());
    BlockEvaluation ev = EvaluateBlock(overlay, index.ParamsAt(h), block, h, hash, ::Params().GetConsensus().GetBlockSubsidy(h), index.GetSigCache());
    UniValue o(UniValue::VOBJ);
    o.pushKV("blockInvalid", ev.blockInvalid);
    o.pushKV("reason", ev.reason);
    o.pushKV("verdict", ev.verdict);
    UniValue txs(UniValue::VARR);
    for (const auto& e : ev.txlogs) {
        UniValue t(UniValue::VOBJ);
        t.pushKV("txid", e.first.GetHex());
        t.pushKV("type", TypeLower(e.second.Type()));
        t.pushKV("path", e.second.path);
        t.pushKV("verdict", e.second.verdict);
        t.pushKV("yedIn", e.second.yedIn);
        t.pushKV("yedOut", e.second.yedOut);
        t.pushKV("feeZat", e.second.feeZat);
        t.pushKV("payee", PayeeOrNull(e.second.hasPayee, e.second.payee));
        t.pushKV("closedVaults", OutPointsToJSON(e.second.closedVaults));
        txs.push_back(t);
    }
    o.pushKV("transactions", txs);
    return o;
}

UniValue yed_estimatecollateral(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() < 2 || params.size() > 3)
        throw std::runtime_error(
            "yed_estimatecollateral cents lockBlocks ( priceMicroUsd )\n"
            "\nThe collateral (zatoshi, rounded up to 1,000) to mint cents with a lock of lockBlocks at the reference snapshot\n"
            "R = tip - REF_LAG (or at the given P_mint, PRICE_MIN..PRICE_MAX). requiredZat is MINT-5's ratio clause only;\n"
            "requiredZatFloored = requiredZat rounded up to 1,000 is what a mint locks (MINT-5': the 4 * FEE_MIN floor went with\n"
            "D-Q-23). protocolFeeCents / protocolFeeZat (FEE-1' at the estimate's pMint) and attestFeeZat (half of it when ARMED)\n"
            "are the mint's fees. Never refuses for MINTPOL-1: mintBlocked says whether yed_mint would refuse at this R (the\n"
            "halts, MINT_REQUIRES_ARMED, the supply cap with the mempool's mints) and mintBlockedReason is the identifier it\n"
            "would throw (\"\" when not blocked), so a wallet can show the figure next to the reason.\n");

    YellowbackIndex& index = EnsureIndex();
    if (!params[0].isNum() || !params[1].isNum()) throw JSONRPCError(RPC_INVALID_PARAMETER, "cents and lockBlocks must be numbers");
    int64_t cents = params[0].get_int64();
    int64_t lockBlocks = params[1].get_int64();
    const yellowback::Params& p = index.GetParams();
    const int termClass = p.ClassForLockBlocks(lockBlocks);
    if (termClass < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("mint-bad-lock: lockBlocks %d is in no term class", lockBlocks));
    if (cents < p.minMint || cents > p.maxMint) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("cents must be between %d and %d", p.minMint, p.maxMint));
    }
    LOCK(mempool.cs);              // lock order (N25): mempool.cs (the cap's pending mints) before cs_yellowback
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    State st(index.View());
    const int tipH = IndexHeight(index);
    const int refH = tipH - g_yellowbackMintLag;
    const int64_t lockHeight = (int64_t)refH + lockBlocks;
    if (lockHeight + p.grace >= LOCKTIME_THRESHOLD) throw JSONRPCError(RPC_INVALID_PARAMETER, "mint-bad-lock: lockHeight + GRACE exceeds LOCKTIME_THRESHOLD");
    std::optional<Snapshot> snap = SnapshotAt(st, p, refH);
    std::optional<MicroUsd> pMint, xMint, aMint;
    int sigmaMultBps = snap.has_value() ? snap->sigmaMultBps : p.sigmaMultMaxBps;
    const bool override = params.size() > 2 && !params[2].isNull();
    // v3: while Snapshots[R] is armed the estimate reads the combined pMint = min(xMint, aMint) of PRICE-2 with
    // the bundle this node would build for a MINT at R (empty selector, W9); a priceMicroUsd override
    // bypasses both sources and both refusals, as in v2.
    const bool armed = snap.has_value() && p.IsArmed(snap->attest.IsArmed());
    std::string source;
    std::vector<uint16_t> bundleSeqs;
    CAmount attestFeeZat = 0;
    std::optional<int64_t> divergenceBps;
    if (snap.has_value()) xMint = snap->PMint();
    if (override) {
        if (!params[2].isNum()) throw JSONRPCError(RPC_INVALID_PARAMETER, "priceMicroUsd must be a number");
        const int64_t price = params[2].get_int64();
        if (price < PRICE_MIN || price > PRICE_MAX) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("priceMicroUsd must be between %d and %d (PRICE_MIN, PRICE_MAX)", PRICE_MIN, PRICE_MAX));
        }
        pMint = price;
    } else {
        pMint = xMint;
        if (armed) {
            BuiltBundle built = index.BuildBundleInfo(refH, std::vector<unsigned char>());
            if (!built.sufficient || !built.aMint.has_value()) throw JSONRPCError(RPC_VERIFY_REJECTED, built.InsufficientMessage());
            aMint = built.aMint;
            bundleSeqs = built.seqs;
            if (xMint.has_value()) {
                const MicroUsd x = xMint.value(), a = aMint.value();
                const MicroUsd fast = snap->PFast().value_or(x);           // W17: MINT-10 reads the fast median
                const arith_uint256 diff = fast >= a ? arith_uint256(fast - a) : arith_uint256(a - fast);
                const arith_uint256 lo(std::min(fast, a));
                const arith_uint256 d = diff * arith_uint256(BPS) / lo;
                divergenceBps = FitsInt64(d) ? (int64_t)d.GetLow64() : std::numeric_limits<int64_t>::max();
                if (diff * arith_uint256(BPS) > arith_uint256(std::max(0, p.divergeBpsAttest)) * lo) {
                    throw JSONRPCError(RPC_VERIFY_REJECTED, strprintf("mint10-diverged: pFast %d and aMint %d differ by %d bps (DIVERGE_BPS_ATTEST %d)", fast, a, divergenceBps.value(), p.divergeBpsAttest));
                }
                pMint = std::min(x, a);
                source = pMint.value() == a && a < x ? "a" : "x";
            }
        }
    }
    const int minRatio = MinRatioBps(p.baseRatioBps[termClass], sigmaMultBps);
    UniValue o(UniValue::VOBJ);
    if (!pMint.has_value()) {
        o.pushKV("requiredZat", NullUniValue);
        o.pushKV("requiredZatFloored", NullUniValue);
    } else {
        auto req = RequiredCollateralRounded((Cents)cents, minRatio, pMint.value());
        if (!req.has_value()) throw JSONRPCError(RPC_VERIFY_REJECTED, "mint-unsatisfiable: the required collateral exceeds MAX_MONEY (more YEC than can exist; lower the amount or the term class)");
        o.pushKV("requiredZat", req.value());
        // What a mint locks in vout[0]: requiredZat rounded up to 1,000 zat as the wallet builds it (txbuilder.cpp
        // MintCollateral; MINT-5' has no other clause since D-Q-23).
        o.pushKV("requiredZatFloored", req.value());
        // FEE-1' at this estimate's pMint (the mint stores it; every later fee of the vault converts at it)
        const CAmount protocolFee = ProtocolFeeZat((Cents)cents, pMint.value(), p).value_or(MAX_MONEY);
        o.pushKV("protocolFeeCents", ProtocolFeeCents((Cents)cents, p));
        o.pushKV("protocolFeeZat", protocolFee);
        if (!bundleSeqs.empty()) attestFeeZat = AttestFeeZat(protocolFee, p.attestFeeBps);
    }
    o.pushKV("termClass", ClassLetter((uint8_t)termClass));
    o.pushKV("lockHeight", lockHeight);
    o.pushKV("claimHeight", lockHeight + p.grace);
    o.pushKV("minRatioBps", minRatio);
    o.pushKV("baseRatioBps", p.baseRatioBps[termClass]);
    o.pushKV("sigmaMultBps", sigmaMultBps);
    o.pushKV("pMint", PriceOrNull(pMint));
    o.pushKV("refHeight", refH);
    o.pushKV("xMint", PriceOrNull(xMint));
    o.pushKV("aMint", PriceOrNull(aMint));
    o.pushKV("source", source);
    o.pushKV("armed", armed);
    o.pushKV("bundleSeqs", SeqsToJSON(bundleSeqs));
    o.pushKV("attestFeeZat", attestFeeZat);
    o.pushKV("divergenceBps", divergenceBps.has_value() ? UniValue(divergenceBps.value()) : NullUniValue);
    // MINTPOL-1 at R, as yed_mint's gate reads it (policy.h MintPolicyRefusal; cf. DigiByte v9.26.7 estimatecollateral's
    // minting_restricted, e18654a3): judged on the snapshot even when a priceMicroUsd override priced the figure.
    const std::optional<std::string> blocked = MintPolicyRefusal(st, p, refH, termClass, (Cents)cents, MempoolMintCents());
    o.pushKV("mintBlocked", blocked.has_value());
    o.pushKV("mintBlockedReason", blocked.has_value() ? RefusalIdentifier(blocked.value()) : std::string());
    return o;
}

UniValue yed_estimatefee(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw std::runtime_error(
            "yed_estimatefee mintedCents ( priceMicroUsd )\n"
            "\nFEE-1' (rpcversion 8, D-Q-23): the protocol fee of a debt of mintedCents, tiered by params.fees.protocol.bands with\n"
            "the floor, in cents (feeCents) and in zat (feeZat = ceil(fee x COIN / pMint)) at pMint = priceMicroUsd when given\n"
            "(PRICE_MIN..PRICE_MAX), else the cross-section xMint at R = tip - REF_LAG (a mint's; a redeem converts at the\n"
            "vault's own pMint, yed_getvault). attestFeeZat is AFEE-1''s half of feeZat. feeZat and attestFeeZat are null without a price.\n");

    YellowbackIndex& index = EnsureIndex();
    if (!params[0].isNum()) throw JSONRPCError(RPC_INVALID_PARAMETER, "mintedCents must be a number");
    const int64_t cents = params[0].get_int64();
    if (cents < 0 || cents > std::numeric_limits<uint32_t>::max()) throw JSONRPCError(RPC_INVALID_PARAMETER, "mintedCents out of range");
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    const yellowback::Params& p = index.GetParams();
    std::optional<MicroUsd> pMint;
    if (params.size() > 1 && !params[1].isNull()) {
        if (!params[1].isNum()) throw JSONRPCError(RPC_INVALID_PARAMETER, "priceMicroUsd must be a number");
        const int64_t price = params[1].get_int64();
        if (price < PRICE_MIN || price > PRICE_MAX) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("priceMicroUsd must be between %d and %d (PRICE_MIN, PRICE_MAX)", PRICE_MIN, PRICE_MAX));
        }
        pMint = price;
    } else {
        State st(index.View());
        std::optional<Snapshot> snap = SnapshotAt(st, p, IndexHeight(index) - g_yellowbackMintLag);
        if (snap.has_value()) pMint = snap->PMint();
    }
    UniValue o(UniValue::VOBJ);
    o.pushKV("feeCents", ProtocolFeeCents((Cents)cents, p));
    o.pushKV("pMint", PriceOrNull(pMint));
    const std::optional<CAmount> feeZat = pMint.has_value() ? ProtocolFeeZat((Cents)cents, pMint.value(), p) : std::nullopt;
    o.pushKV("feeZat", feeZat.has_value() ? UniValue(feeZat.value()) : NullUniValue);
    o.pushKV("attestFeeZat", feeZat.has_value() ? UniValue(AttestFeeZat(feeZat.value(), p.attestFeeBps)) : NullUniValue);
    return o;
}

UniValue yed_gethistory(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 2)
        throw std::runtime_error(
            "yed_gethistory from to\n"
            "\nThe Snapshots records (§3.6) for startHeight <= from <= h <= to <= tip; at most 2,016 rows per call.\n");

    YellowbackIndex& index = EnsureIndex();
    if (!params[0].isNum() || !params[1].isNum()) throw JSONRPCError(RPC_INVALID_PARAMETER, "from and to must be numbers");
    int from = params[0].get_int();
    int to = params[1].get_int();
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    const yellowback::Params& p = index.GetParams();
    const int tip = IndexHeight(index);
    if (from < p.startHeight) from = p.startHeight;   // rows exist from startHeight only (index_start_height_above_tip)
    if (from < 0 || to < from || to > tip || to - from >= 2016) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("range must satisfy %d <= from <= to <= %d with at most 2016 rows", p.startHeight, tip));
    }
    State st(index.View());
    UniValue arr(UniValue::VARR);
    for (int h = from; h <= to; h++) {
        std::optional<Snapshot> s = st.GetSnapshot((uint32_t)h);
        if (s.has_value()) arr.push_back(SnapshotToJSON(h, s.value()));
    }
    return arr;
}

// ---------------------------------------------------------------------------
// v3 (plan §4.5): attestors, the pool, bundles, notices

UniValue yed_listattestors(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() > 1)
        throw std::runtime_error(
            "yed_listattestors ( height )\n"
            "\nEvery Attestors record (v3 §3.6) in seq order; seated/pinned/weight at height's snapshot (default the tip). Since P4-b\n"
            "a record mirrors one SET_JOIN to the attestor set (attestorPubKey = the member key; lastAct and bondFrozen are the set's).\n");

    YellowbackIndex& index = EnsureIndex();
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    State st(index.View());
    const int tip = IndexHeight(index);
    const int h = HeightArg(params.size() > 0 ? params[0] : NullUniValue, tip);
    const yellowback::Params& p = index.ParamsAt(std::max(h, 0));
    if (h < 0 || h > tip) throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("height must be between 0 and %d", tip));
    std::optional<Snapshot> snap = h >= p.startHeight ? st.GetSnapshot((uint32_t)h) : std::nullopt;
    const AttestState attest = snap.has_value() ? snap->attest : AttestState();
    // The newest BundleLog row naming each seq, in one pass over the table.
    std::map<uint16_t, uint32_t> lastBundle;
    index.View().Iterate(std::string(1, keys::PREFIX_BUNDLELOG), [&](const std::string& k, const std::string& raw) {
        BundleLogRecord row;
        if (!DeserializeRecord(raw, row)) return true;
        const uint32_t height = keys::HeightOf(k);
        for (uint16_t seq : row.seqs) lastBundle[seq] = std::max(lastBundle[seq], height);
        return true;
    });
    UniValue out(UniValue::VARR);
    for (const auto& r : st.Attestors()) {
        const uint16_t seq = r.first;
        const AttestorRecord& rec = r.second;
        UniValue o(UniValue::VOBJ);
        o.pushKV("seq", (int)seq);
        o.pushKV("attestorPubKey", HexStr(rec.attestorPubKey.begin(), rec.attestorPubKey.end()));
        o.pushKV("bondAddress", BondAddress(rec));
        o.pushKV("bondKeyAddress", BondKeyAddress(rec));
        o.pushKV("bondOutpoint", OutPointToJSON(rec.bondOutpoint));
        o.pushKV("bondZat", rec.bondZat);
        o.pushKV("bondLocktime", (int64_t)rec.bondLocktime);
        o.pushKV("flags", FlagsToJSON(rec.flags));
        o.pushKV("registerHeight", rec.registerHeight);
        o.pushKV("status", AttestorStatusName(rec.Status()));
        o.pushKV("statusHeight", rec.statusHeight);
        o.pushKV("bondSpentHeight", rec.bondSpentHeight != 0 ? UniValue(rec.bondSpentHeight) : NullUniValue);
        o.pushKV("seatedSince", rec.seatedSince != 0 ? UniValue(rec.seatedSince) : NullUniValue);
        o.pushKV("lastAct", rec.lastAct);                 // P4-b
        o.pushKV("bondFrozen", rec.bondFrozen);
        o.pushKV("founding", attest.Status() != AttestStatus::UNARMED && AgeOrigin(rec, attest, p) == (int64_t)attest.triggerHeight);
        o.pushKV("weight", DecimalString(AttestorWeight(rec, attest, p, h)));
        // owner 2026-10-11: the seat weight (bond x the tenure factor, without the seated hysteresis) and an eviction
        o.pushKV("seatWeight", DecimalString(SeatWeight(rec.bondZat, h - AgeOrigin(rec, attest, p), p.seatAgeUnit, p.seatAgeCap)));
        o.pushKV("evicted", (rec.flags & ATTESTOR_FLAG_EVICTED) != 0);
        const bool seated = snap.has_value() && std::find(snap->seated.begin(), snap->seated.end(), seq) != snap->seated.end();
        const bool pinned = snap.has_value() && std::find(snap->pinnedSeqs.begin(), snap->pinnedSeqs.end(), seq) != snap->pinnedSeqs.end();
        o.pushKV("seated", seated);
        o.pushKV("pinned", pinned);
        std::map<uint16_t, uint32_t>::const_iterator lb = lastBundle.find(seq);
        o.pushKV("lastBundleHeight", lb != lastBundle.end() ? UniValue((int64_t)lb->second) : NullUniValue);
        o.pushKV("poolFresh", index.PoolFreshAt(seq, h - g_yellowbackMintLag));
        out.push_back(o);
    }
    return out;
}

UniValue yed_getattestations(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw std::runtime_error(
            "yed_getattestations\n"
            "\nThis node's attestation pool (W5): every held attestation, ascending seq then citedHeight.\n");

    YellowbackIndex& index = EnsureIndex();
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    State st(index.View());
    const int tip = IndexHeight(index);
    const yellowback::Params& p = index.ParamsAt(std::max(tip, 0));
    std::optional<Snapshot> snap = tip >= 0 ? st.GetSnapshot((uint32_t)tip) : std::nullopt;
    UniValue out(UniValue::VARR);
    for (const PooledAttestation& pa : index.PoolAttestations()) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("seq", (int)pa.att.seq);
        o.pushKV("priceMicroUsd", (int64_t)pa.att.priceMicroUsd);
        o.pushKV("citedHeight", (int64_t)pa.att.citedHeight);
        o.pushKV("receivedHeight", pa.receivedHeight);
        o.pushKV("seated", snap.has_value() && std::find(snap->seated.begin(), snap->seated.end(), pa.att.seq) != snap->seated.end());
        o.pushKV("fresh", (int64_t)pa.att.citedHeight > (int64_t)tip - g_yellowbackMintLag - p.attestMaxAge);
        const std::vector<unsigned char> raw = EncodeAttestation(pa.att);
        o.pushKV("hex", HexStr(raw.begin(), raw.end()));
        out.push_back(o);
    }
    return out;
}

UniValue yed_addattestation(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw std::runtime_error(
            "yed_addattestation \"hex\"\n"
            "\nVerify one 74-byte attestation against the tip and pool it (S4). RPC-auth only; never gated on the wallet.\n");

    YellowbackIndex& index = EnsureIndex();
    if (!params[0].isStr() || !IsHex(params[0].get_str())) throw JSONRPCError(RPC_INVALID_PARAMETER, "attest-malformed: hex expected");
    std::optional<Attestation> att = DecodeAttestation(ParseHex(params[0].get_str()));
    if (!att.has_value()) throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("attest-malformed: an attestation is exactly %u bytes", (unsigned)ATTESTATION_SIZE));
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    std::string reason;
    bool replaced = false;
    if (!index.AddAttestation(att.value(), reason, &replaced)) throw JSONRPCError(RPC_VERIFY_REJECTED, reason);
    UniValue o(UniValue::VOBJ);
    o.pushKV("accepted", true);
    o.pushKV("seq", (int)att->seq);
    o.pushKV("priceMicroUsd", (int64_t)att->priceMicroUsd);
    o.pushKV("citedHeight", (int64_t)att->citedHeight);
    o.pushKV("replaced", replaced);
    o.pushKV("poolSize", (int64_t)index.PoolSize());
    return o;
}

/** refHeight argument of yed_buildbundle / yed_getselection: startHeight <= R <= tip. */
int RefHeightArg(const UniValue& v, const YellowbackIndex& index)
{
    if (!v.isNum()) throw JSONRPCError(RPC_INVALID_PARAMETER, "refHeight must be a number");
    const int r = v.get_int();
    const int tip = index.TipHeight();
    if (r < index.GetParams().startHeight || r > tip) throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("refHeight must be between %d and %d", index.GetParams().startHeight, tip));
    return r;
}

UniValue yed_buildbundle(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 2)
        throw std::runtime_error(
            "yed_buildbundle refHeight \"selectorHex\"\n"
            "\nThe bundle this node would build for (refHeight, selector) from its pool (W6, W9); selectorHex is \"\" for a MINT,\n"
            "the 72-hex-character serialised vault outpoint for a REDEEM or CLAIM_NOTICE. Refuses with bundle-insufficient.\n");

    YellowbackIndex& index = EnsureIndex();
    const std::vector<unsigned char> selector = SelectorArg(params[1]);
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    const int r = RefHeightArg(params[0], index);
    BuiltBundle b = index.BuildBundleInfo(r, selector);
    if (!b.sufficient) throw JSONRPCError(RPC_VERIFY_REJECTED, b.InsufficientMessage());
    const std::vector<unsigned char> raw = EncodeBundle(b.bundle);
    UniValue o(UniValue::VOBJ);
    o.pushKV("refHeight", r);
    o.pushKV("selector", HexStr(selector.begin(), selector.end()));
    o.pushKV("armed", b.armed);
    o.pushKV("selected", SeqsToJSON(b.selected));
    o.pushKV("seqs", SeqsToJSON(b.seqs));
    o.pushKV("missing", SeqsToJSON(b.missing));
    o.pushKV("count", (int64_t)b.seqs.size());
    o.pushKV("hex", HexStr(raw.begin(), raw.end()));
    o.pushKV("aMint", PriceOrNull(b.aMint));
    o.pushKV("aClaim", PriceOrNull(b.aClaim));
    return o;
}

UniValue yed_getselection(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 2)
        throw std::runtime_error(
            "yed_getselection refHeight \"selectorHex\"\n"
            "\nselected(refHeight, selector) (v3 §3.7, W9) with weights, statuses and this node's pool coverage.\n");

    YellowbackIndex& index = EnsureIndex();
    const std::vector<unsigned char> selector = SelectorArg(params[1]);
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    const int r = RefHeightArg(params[0], index);
    const yellowback::Params& p = index.ParamsAt(r);
    State st(index.View());
    std::optional<Snapshot> snap = st.GetSnapshot((uint32_t)r);
    const AttestState attest = snap.has_value() ? snap->attest : AttestState();
    UniValue o(UniValue::VOBJ);
    o.pushKV("refHeight", r);
    o.pushKV("selector", HexStr(selector.begin(), selector.end()));
    o.pushKV("armed", ArmedAt(index.View(), p, r));
    UniValue poolArr(UniValue::VARR);
    arith_uint256 sum = 0;
    if (snap.has_value()) {
        for (uint16_t seq : snap->seated) {
            if (std::find(snap->pinnedSeqs.begin(), snap->pinnedSeqs.end(), seq) != snap->pinnedSeqs.end()) continue;
            poolArr.push_back((int)seq);
            std::optional<AttestorRecord> rec = st.GetAttestor(seq);
            if (rec.has_value()) sum += AttestorWeight(rec.value(), attest, p, r);
        }
    }
    o.pushKV("pool", poolArr);
    o.pushKV("sumWeight", DecimalString(sum));
    o.pushKV("fallback", sum == 0 && poolArr.size() > 0);
    o.pushKV("mSelect", p.mSelect);
    o.pushKV("kSlack", p.kSlack);
    BuiltBundle b = index.BuildBundleInfo(r, selector);
    UniValue sel(UniValue::VARR);
    int reachable = 0;
    for (uint16_t seq : b.selected) {
        std::optional<AttestorRecord> rec = st.GetAttestor(seq);
        const bool fresh = std::find(b.seqs.begin(), b.seqs.end(), seq) != b.seqs.end();
        if (fresh) reachable++;
        UniValue e(UniValue::VOBJ);
        e.pushKV("seq", (int)seq);
        e.pushKV("weight", DecimalString(rec.has_value() ? AttestorWeight(rec.value(), attest, p, r) : arith_uint256(0)));
        e.pushKV("bondKeyAddress", rec.has_value() ? BondKeyAddress(rec.value()) : NullUniValue);
        e.pushKV("status", rec.has_value() ? AttestorStatusName(rec->Status()) : "");
        e.pushKV("poolFresh", fresh);
        sel.push_back(e);
    }
    o.pushKV("selected", sel);
    o.pushKV("reachable", reachable);
    return o;
}

UniValue yed_getnotice(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw std::runtime_error(
            "yed_getnotice \"vaultTxid\"\n"
            "\nThe Notices record for the vault (NOT-1), or {found: false}. Refuses with vault-not-found.\n");

    YellowbackIndex& index = EnsureIndex();
    uint256 txid = ParseHashV(params[0], "vaultTxid");
    LOCK(cs_main);
    LOCK(mempool.cs);              // lock order (N25): mempool.cs before cs_yellowback
    LOCK(index.cs_yellowback);
    EnsureHealthy(index);
    State st(index.View());
    const COutPoint out(txid, 0);
    std::optional<VaultRecord> v = st.GetVault(out);
    if (!v.has_value()) throw JSONRPCError(RPC_INVALID_PARAMETER, "vault-not-found: no vault at " + txid.GetHex() + ":0");
    std::optional<NoticeRecord> n = st.GetNotice(out);
    UniValue o(UniValue::VOBJ);
    o.pushKV("found", n.has_value());
    if (!n.has_value()) return o;
    const yellowback::Params& p = index.ParamsAt(n->height);
    // The notice transaction: the CLAIM_NOTICE of this vault in the block at notice.height whose TxLog says it held.
    std::string noticeTxid;
    const CBlockIndex* pindex = chainActive[n->height];
    CBlock block;
    if (pindex && ReadBlockFromDisk(block, pindex, ::Params().GetConsensus())) {
        for (const CTransaction& tx : block.vtx) {
            std::optional<FoundPayload> fp = FindPayload(tx);
            if (!fp.has_value() || fp->payload.type != PayloadType::CLAIM_NOTICE || !(fp->payload.VaultOutPoint() == out)) continue;
            std::optional<TxLogRecord> log = st.GetTxLog(tx.GetHash());
            if (log.has_value() && log->notice) { noticeTxid = tx.GetHash().GetHex(); break; }
        }
    }
    o.pushKV("vault", strprintf("%s:%u", out.hash.GetHex(), out.n));
    o.pushKV("txid", noticeTxid);
    o.pushKV("height", n->height);
    o.pushKV("refHeight", n->refHeight);
    o.pushKV("pEmerg", n->pEmerg);
    o.pushKV("emergencyOpenAt", (int64_t)n->refHeight + p.emergencyPersist);
    o.pushKV("expiresAt", (int64_t)n->refHeight + p.emergencyNoticeTtl);
    return o;
}

static const CRPCCommand commands[] =
{ //  category   name                          actor (function)              okSafeMode
  //  ---------  ----------------------------  ----------------------------  ----------
    { "yellowback", "yed_getinfo",                 &yed_getinfo,                  true  },
    { "yellowback", "yed_getstatehash",            &yed_getstatehash,             true  },
    { "yellowback", "yed_verifyindex",             &yed_verifyindex,              true  },
    { "yellowback", "yed_getstats",                &yed_getstats,                 true  },
    { "yellowback", "yed_getprice",                &yed_getprice,                 true  },
    { "yellowback", "yed_getactivation",           &yed_getactivation,            true  },
    { "yellowback", "yed_listminers",              &yed_listminers,               true  },
    { "yellowback", "yed_gettag",                  &yed_gettag,                   true  },
    { "yellowback", "yed_setquote",                &yed_setquote,                 true  },
    { "yellowback", "yed_getfeepayee",             &yed_getfeepayee,              true  },
    { "yellowback", "yed_getvault",                &yed_getvault,                 true  },
    { "yellowback", "yed_listvaults",              &yed_listvaults,               true  },
    { "yellowback", "yed_listclaimable",           &yed_listclaimable,            true  },
    { "yellowback", "yed_listtokens",              &yed_listtokens,               true  },
    { "yellowback", "yed_gettxinfo",               &yed_gettxinfo,                true  },
    { "yellowback", "yed_decodepayload",           &yed_decodepayload,            true  },
    { "yellowback", "yed_validaterawtransaction",  &yed_validaterawtransaction,   true  },
    { "yellowback", "yed_getblockverdict",         &yed_getblockverdict,          true  },
    { "yellowback", "yed_estimatecollateral",      &yed_estimatecollateral,       true  },
    { "yellowback", "yed_estimatefee",             &yed_estimatefee,              true  },
    { "yellowback", "yed_gethistory",              &yed_gethistory,               true  },
    { "yellowback", "yed_listattestors",           &yed_listattestors,            true  },
    { "yellowback", "yed_getattestations",         &yed_getattestations,          true  },
    { "yellowback", "yed_addattestation",          &yed_addattestation,           true  },
    { "yellowback", "yed_buildbundle",             &yed_buildbundle,              true  },
    { "yellowback", "yed_getselection",            &yed_getselection,             true  },
    { "yellowback", "yed_getnotice",               &yed_getnotice,                true  },
};

void RegisterYellowbackRPCCommands(CRPCTable &tableRPC)
{
    // Plan section 8.3: "For a node without -yellowback: nothing; every code path is v4.5.0's."
    // A registered-but-refusing command is still a command: it shows in `help`, in the `== Yellowback ==`
    // category header and in any tooling that enumerates the RPC surface, so a stock-configured
    // fork binary would not look like v4.5.0 to an operator.  InitExperimentalMode() has already
    // run when RegisterAllCoreRPCCommands is called (init.cpp), so the flag is readable here.
    // Found by qa/rpc-tests/yellowback_stock_node.py.
    if (!g_yellowbackLive) return;
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        tableRPC.appendCommand(commands[vcidx].name, &commands[vcidx]);
}

// ---------------------------------------------------------------------------
// Shared with rpc/yellowbackwallet.cpp (rpc/yellowbackrpc.h)

namespace yellowback {
namespace rpc {

void PushNoticeFields(UniValue& o, const State& st, const Params& p, const COutPoint& vault, const VaultRecord& v)
{
    std::optional<NoticeRecord> n = v.Status() == VaultStatus::ACTIVE ? st.GetNotice(vault) : std::nullopt;
    o.pushKV("noticed", n.has_value());
    o.pushKV("noticeHeight", n.has_value() ? UniValue(n->height) : NullUniValue);
    o.pushKV("emergencyOpenAt", n.has_value() ? UniValue((int64_t)n->refHeight + p.emergencyPersist) : NullUniValue);
}

std::optional<uint256> PushSpendPending(UniValue& o, const COutPoint& vault)
{
    const std::optional<uint256> spender = MempoolSpenderOf(vault);
    o.pushKV("spendPending", spender.has_value());
    if (spender.has_value()) o.pushKV("spendTxid", spender->GetHex());   // present only while pending
    return spender;
}

ClaimEstimate EstimateClaim(YellowbackIndex& index, const COutPoint& vault, const VaultRecord& v, int tip)
{
    AssertLockHeld(index.cs_yellowback);
    ClaimEstimate e;
    State st(index.View());
    const int r = tip;                 // a vault spend's R is the index tip (txbuilder's spendRefHeight), not tip - REF_LAG
    const Params& p = index.ParamsAt(std::max(r, 0));
    e.refHeight = r;
    e.armed = r >= p.startHeight && ArmedAt(index.View(), p, r);
    const bool mature = tip >= v.appHeight && v.Status() == VaultStatus::ACTIVE;     // IT-2: the APP branch is open; the threshold decides
    if (!e.armed) {
        // v2 exactly: RED-4 (a) under the tip snapshot's pClaim.
        std::optional<Snapshot> snap = tip >= p.startHeight ? st.GetSnapshot((uint32_t)tip) : std::nullopt;
        e.xClaim = snap.has_value() ? snap->PClaim() : std::nullopt;
        e.pClaim = e.xClaim;
        e.claimable = mature && IsUnderwater(v.collateralZat, e.pClaim, v.mintedCents, p.claimThresholdBps);
        e.claimPath = e.claimable ? "a" : "";
        if (e.claimable) e.residualZat = ResidualZat(v.collateralZat, ClaimantMaxZat(v.mintedCents, p.claimThresholdBps, e.pClaim.value()));
        if (e.residualZat < ResidualMinZat(v.pMint, p)) e.residualZat = 0;   // RED-5''s threshold ($0.48 at pMint, floor RESIDUAL_MIN_ZAT), as the builder's ClaimAt applies it
        return e;
    }
    std::optional<Snapshot> snap = st.GetSnapshot((uint32_t)r);
    e.xClaim = snap.has_value() ? snap->PClaim() : std::nullopt;
    BuiltBundle built = index.BuildBundleInfo(r, OutPointSelector(vault));
    e.bundleOk = built.sufficient && built.aClaim.has_value();
    // AFEE-1: every claim under ARMED carries a bundle and pays the attestor fee, whether or not the
    // pool can build one at this instant; reporting it only with a sufficient bundle under-stated the
    // fee a wallet prices its minOutZat floor from (audit V-5, found by the YecWallet devnet cases).
    e.attestFeeZat = AttestFeeZat(ProtocolFeeZat(v.mintedCents, v.pMint, p).value_or(MAX_MONEY), p.attestFeeBps);   // AFEE-1' on RED-3'
    if (e.bundleOk) {
        e.aClaim = built.aClaim;
        e.bundleSeqs = built.seqs;
        CombinedPrices c = PriceCombine(snap.has_value() ? snap->PMint() : std::nullopt, e.xClaim, built.aMint, built.aClaim);
        e.pClaim = c.pClaim;
        e.pEmerg = c.pEmerg;
    } else {
        e.pClaim = e.xClaim;                         // the cross-section alone; claimPath stays ""
        e.pEmerg = e.xClaim;                         // likewise for the emergency clause and canNotice (min(xClaim, aClaim) <= xClaim)
    }
    const bool underA = IsUnderwater(v.collateralZat, e.pClaim, v.mintedCents, p.claimThresholdBps);
    std::optional<NoticeRecord> notice = st.GetNotice(vault);
    const bool persisted = notice.has_value() && (int64_t)r - notice->refHeight >= p.emergencyPersist && (int64_t)r - notice->refHeight <= p.emergencyNoticeTtl;
    const bool underB = persisted && IsUnderwater(v.collateralZat, e.pEmerg, v.mintedCents, p.emergencyRatioBps);
    e.claimable = mature && (underA || underB);
    if (e.bundleOk) e.claimPath = underA ? "a" : underB ? "b" : "";
    // RED-5b: path (a) caps at pClaim; path (b) caps at pEmerg (W3-Y-5, A1).
    const std::optional<MicroUsd> capPrice = underA ? e.pClaim : e.pEmerg;
    if (e.claimable && capPrice.has_value()) {
        const int marginBps = underA ? p.claimThresholdBps : (int)BPS;
        e.residualZat = ResidualZat(v.collateralZat, ClaimantMaxZat(v.mintedCents, marginBps, capPrice.value()));
        if (e.residualZat < ResidualMinZat(v.pMint, p)) e.residualZat = 0;   // RED-5''s threshold ($0.48 at pMint, floor RESIDUAL_MIN_ZAT), as the builder's ClaimAt applies it
    }
    const bool standing = notice.has_value() && (int64_t)tip - notice->height <= p.emergencyNoticeTtl;
    e.canNotice = v.Status() == VaultStatus::ACTIVE && !standing && !e.claimable &&
                  IsUnderwater(v.collateralZat, e.pEmerg, v.mintedCents, p.emergencyRatioBps);
    return e;
}

} // namespace rpc
} // namespace yellowback
