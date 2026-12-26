// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef YCASH_YELLOWBACK_TXBUILDER_H
#define YCASH_YELLOWBACK_TXBUILDER_H

#include "amount.h"
#include "coins.h"
#include "key.h"
#include "keystore.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "transaction_builder.h"
#include "yellowback/script.h"
#include "yellowback/state.h"
#include "yellowback/wallet.h"

#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

class CReserveKey;
struct SaplingNoteEntry;

/**
 * Yellowback v2 transaction builder (plan §3.5, §4.2a, §4.6). Built by hand
 * from public CWallet primitives, as z_sendmany and the atomic-swap RPCs do:
 * CreateNewContextualCMutableTransaction for version/group/expiry, a flat
 * network fee (YELLOWBACK_FEE), smallest-first confirmed inputs, SignSignature
 * for P2PKH inputs and a manual ZIP-243 sighash for the vault input
 * (SignVaultSpend). Every Build* requires cs_main, cs_wallet and
 * cs_yellowback held by the caller, in that order. Failures throw
 * std::runtime_error whose message begins with a stable identifier of
 * doc/yellowback-rpc.md (`insufficient-yed`, `change-floor`, `vault-locked`,
 * …); the RPC layer maps the identifier to an RPC error code.
 *
 * Two layers: the pure shape functions (MintOutputs, PlanVaultSpend,
 * SignVaultSpend) take explicit inputs and are unit-tested without a wallet
 * (yellowback_txbuilder_tests.cpp); the Build* functions select coins,
 * draw keys and choose the payee from the wallet and the index.
 *
 * Sapling shapes (§4.6): a mint funded from a ys1… address and a vault
 * spend paying its collateral to one are assembled in Ycash's
 * TransactionBuilder (proofs, binding signature) and returned unbuilt in
 * BuiltTx::builder. The caller runs FinishSapling() with NO lock held (one
 * spend proof per note, seconds each), then re-locks: a mint is complete, a
 * vault spend still needs SignVaultSpend(). ZIP-243 never covers a
 * scriptSig, so signing the transparent inputs after Build() keeps the
 * binding signature valid (the transaction_builder extension, mapping §13.5).
 *
 * DigiByte's builder (ref/digibyte/src/digidollar/txbuilder.cpp) assembles
 * Taproot vaults and signs BIP341 sighashes; here the vault is the P2SH
 * OP_IF script of §3.4 and the owner signature is ZIP-243 over the vault
 * script, the vault's nValue and the epoch branch id (mapping §13.1).
 */
namespace yellowback {

/** What a BuiltTx is (the RPC that made it; the wallet's own view). */
enum class BuiltKind { MINT, TRANSFER, REDEEM, RELEASE, CLAIM, SWEEP,
                       // v3 (plan §3.5)
                       CARRIER, NOTICE, REGISTER, WITHDRAW, REVIVE, EQUIVOCATION, SWEEP_CARRIERS };

struct BuiltTx
{
    CMutableTransaction tx;
    BuiltKind kind;
    std::vector<COutPoint> ownYedOutputs;   //!< outputs to lock before CommitTransaction (stage i)
    std::set<COutPoint> yedInputs;          //!< YED outpoints consumed
    CPubKey freshKey;                       //!< the key drawn for this transaction (owner / token / collateral / change)
    std::string warning;                    //!< MINT: the keypool-low nag ("" if none)
    // Sapling shape: set by BuildMint/BuildRedeem/BuildClaim/BuildSweep, consumed by FinishSapling.
    // Held by pointer (audit B-5): the 6.20.0 builder is move-only and its move constructor drops
    // firstSaplingSpendAddr (F-2), so the object itself is never moved -- a BuiltTx moves the pointer.
    std::unique_ptr<TransactionBuilder> builder;
    std::vector<SaplingOutPoint> saplingNotes; //!< Sapling shape: the notes it spends; the RPC locks them until it commits or fails
    std::string fundedFrom;                 //!< MINT: "transparent" | "sapling"
    std::string collateralTo;               //!< vault spends: the destination address as given or drawn

    // Common (§4.2a: refHeight, feeZat, payee, termClass, claimHeight, path)
    int refHeight;                          //!< R = indexTip - REF_LAG
    CAmount feeZat;                         //!< the enforcement fee paid (0 under FEE-0, for a release and a sweep); a redeem before lockHeight includes earlyRedeemFeeZat (IT-9)
    CAmount earlyRedeemFeeZat;              //!< IT-9: the early-redeem part of feeZat (0 at or after lockHeight, on the claim path, under FEE-0)
    std::optional<Payee> payee;             //!< the fee output's payee, P2PKH or post-quantum (nullopt = no fee output)
    int feeVout;                            //!< index of the fee output, -1 if none
    int termClass;                          //!< 0/1/2 = A/B/C
    uint32_t lockHeight;
    uint32_t claimHeight;
    std::string path;                       //!< "owner" | "claim" | "" (vault spends only)

    // MINT
    CAmount collateralZat;                  //!< vout[0].nValue of the mint

    // Vault spends (REDEEM / RELEASE / CLAIM / SWEEP)
    CAmount collateralOut;                  //!< zat paid to the destination
    int64_t burnCents;                      //!< YED burned (the debt for REDEEM/CLAIM, 0 otherwise)
    int64_t changeCents;                    //!< YED change (TRANSFER / REDEEM / CLAIM)
    int64_t extraBurnCents;                 //!< H4: sub-dollar remainder burned on top of the debt (REDEEM / CLAIM), else 0
    int changeVout;                         //!< index of the YED change output, -1 if none
    CScript vaultScript;                    //!< signing material for SignVaultSpend
    CAmount vaultValue;
    CPQKeyID owner;                         //!< the vault's post-quantum owner
    std::vector<std::pair<CScript, CAmount>> yedPrevs;     //!< scriptPubKey/value of vin[1..] (YED inputs)
    std::vector<std::pair<CScript, CAmount>> fundPrevs;    //!< CLAIM (U-23): the YEC inputs after the YED ones that pay the fees (the vault's value goes to intents)

    // v3 (plan §3.5, §4.5): the carrier and what the bundle decided
    std::optional<CarrierRecord> carrier;   //!< the carrier this transaction spends (MINT / CLAIM / NOTICE / EQUIVOCATION); CARRIER: the record to persist
    int carrierVin;                         //!< index of the carrier input, -1 if none
    bool sharePQ;                           //!< SS-5: priced and signed with shared post-quantum signatures (ShareSigsAt the next block)
    bool armed;                             //!< ArmedAt(R): the bundle was read
    std::vector<uint16_t> bundleSeqs;       //!< the verified attestations' seqs (A)
    std::optional<MicroUsd> xMint, aMint, pMint, xClaim, aClaim, pClaim, pEmerg;
    std::string source;                     //!< MINT: "x" | "a" (which price bound pMint)
    std::optional<uint16_t> attestPayee;    //!< AFEE-W's seq, nullopt under AFEE-0
    std::optional<CKeyID> attestPayeeKey;   //!< its bondPubKey hash (the bondKeyAddress paid)
    CAmount attestFeeZat;                   //!< 0 under AFEE-0
    int attestFeeVout;                      //!< -1 if none
    CAmount residualZat;                    //!< CLAIM: RED-5's residual paid to the owner (0 when none due)
    int residualVout;
    std::string claimPath;                  //!< CLAIM: "a" | "b"
    int emergencyOpenAt;                    //!< NOTICE: R + EMERGENCY_PERSIST
    // REGISTER / WITHDRAW / REVIVE / EQUIVOCATION
    uint16_t seq;
    CPubKey attestorPubKey, bondPubKey;
    CScript bondScript;
    int bondVin;                            //!< WITHDRAW: the bond input (0), -1 otherwise
    CAmount bondZat;
    uint32_t bondLocktime;
    uint8_t flags;
    Attestation attestation;                //!< REVIVE: the attestation signed; EQUIVOCATION: attA
    Attestation attestationB;               //!< EQUIVOCATION: attB
    size_t sweptCarriers;                   //!< SWEEP_CARRIERS: inputs
    std::vector<CarrierRecord> sweptRecords;    //!< SWEEP_CARRIERS: the carriers spent
    std::vector<CarrierRecord> staleRecords;    //!< SWEEP_CARRIERS: lapsed records whose outpoint is already spent (to forget)

    BuiltTx() : kind(BuiltKind::TRANSFER), refHeight(0), feeZat(0), earlyRedeemFeeZat(0), feeVout(-1), termClass(0), lockHeight(0), claimHeight(0),
                collateralZat(0), collateralOut(0), burnCents(0), changeCents(0), extraBurnCents(0), changeVout(-1), vaultValue(0),
                carrierVin(-1), sharePQ(false), armed(false), attestFeeZat(0), attestFeeVout(-1), residualZat(0), residualVout(-1), emergencyOpenAt(0),
                seq(0), bondVin(-1), bondZat(0), bondLocktime(0), flags(0), sweptCarriers(0) {}
    bool NeedsProving() const { return builder != nullptr; }
    bool IsVaultSpend() const { return kind == BuiltKind::REDEEM || kind == BuiltKind::RELEASE || kind == BuiltKind::CLAIM || kind == BuiltKind::SWEEP; }
};

// ---------------------------------------------------------------- pure shapes (§3.5; no wallet, no chain)

/** The MINT's fixed inputs. */
struct MintShape
{
    Cents cents;
    int termClass;
    uint32_t lockHeight;
    uint32_t claimHeight;                   //!< lockHeight + GRACE
    int refHeight;
    CPubKey owner;                          //!< the token output's key
    std::optional<CPQKeyID> pqHolder;       //!< TOK-PQ: from the Falcon height the token output's Falcon key (replaces `owner`'s P2PKH)
    CPQKeyID vaultOwner;                    //!< the V's and the payload's owner (quantum plan §4.3: a post-quantum key)
    CAmount collateralZat;                  //!< vout[0].nValue (>= requiredZat, >= 4 * FEE_MIN, rounded)
    std::optional<Payee> payee;             //!< nullopt under FEE-0: no fee output, feeVout = 0xFF
    CAmount feeZat;                         //!< ProtocolFeeZat(cents, pMint) (FEE-1')
    std::optional<CKeyID> attestPayee;      //!< v3 AFEE-1: P2PKH(bondPubKey(s)) of attestFeeZat after the pool fee; nullopt under AFEE-0
    CAmount attestFeeZat;
    CScript vaultScript;                    //!< U-23: the V template (YedVaultScript) vout[0] carries

    MintShape() : cents(0), termClass(0), lockHeight(0), claimHeight(0), refHeight(0), collateralZat(0), feeZat(0), attestFeeZat(0) {}
};

/**
 * vout[0] the V template (shape.vaultScript, U-23), vout[1] P2PKH(owner) TOKEN_VALUE, vout[2] OP_RETURN MINT
 * payload (feeVout = 3 or 0xFF), vout[3] payee.Script() feeZat when there is a payee, then
 * (v3) P2PKH(attestPayee) attestFeeZat when there is one (vout[4] with both fees, vout[3]
 * under FEE-0). `feeVout` / `attestFeeVout` receive the index or -1. Throws on an unencodable shape.
 */
std::vector<CTxOut> MintOutputs(const MintShape& shape, int& feeVout, int* attestFeeVout = nullptr);

/** Review L-1: the owner path's network fee: `networkFee` while it leaves the owner at least `dust` of `spendable`
 *  (the vault's value after the protocol fees), else min(networkFee, floorFee) -- floorFee = max(flat, floor rate x
 *  size). The caller still refuses vault-value-too-small when even that leaves nothing. */
CAmount ClampOwnerNetworkFee(CAmount networkFee, CAmount spendable, CAmount dust, CAmount floorFee);
/** The estimated size of a YED transaction with these input scripts and (for a vault spend) owner scheme (txbuilder.cpp). */
/** Beta7 (shared-signatures.md SS-5): with `share` the coins of each post-quantum address count as one full input and
 *  41 bytes for each further one (PQGroupInputBytes), as SignWalletOwnedInputs then signs them. */
size_t YedEstimatedSize(const std::vector<CScript>& prevScripts, std::optional<uint8_t> ownerScheme, bool share = false);
/** The network fee of a YED transaction with these input scripts and (for a vault spend) owner scheme: the
 *  Yellowback size-priced fee, never below g_yellowbackFee, capped at YedMaxTxFee() (txbuilder.cpp). */
CAmount YedNetworkFee(const std::vector<CScript>& prevScripts, std::optional<uint8_t> ownerScheme, bool share = false);

/**
 * SelectYec's fee follower (review B L-1): the fee grows when the selection takes a PQ coin. `scripts` and
 * `ownerScheme` must be the inputs `fee` was priced with (YedNetworkFee): the owner's PQ spend on the owner
 * path, nothing on the claim path. Follow() reprices with the coins selected so far and returns how much
 * `fee` rose; it never lowers `fee`.
 */
struct PQFeeFollower
{
    std::vector<CScript> scripts;           //!< the transaction's other inputs' scripts
    std::optional<uint8_t> ownerScheme;     //!< the V's owner scheme when the owner path spends it
    CAmount fee = 0;                        //!< the fee the caller's `needed` includes; raised by Follow()
    bool share = false;                     //!< SS-5: the coins of one post-quantum address share one signature (YedNetworkFee)
    CAmount Follow(const std::vector<std::pair<CScript, CAmount>>& selected);
};

/**
 * The YEC input caps of SelectYec (cf. DigiByte v9.26.7 src/wallet/coinselection.cpp ErrorMaxWeightExceeded,
 * b54e3861 "too many coins"): a wallet of many small coins (pool payouts) would otherwise build a transaction whose
 * size-priced fee hits the YedMaxTxFee cap and that the mempool refuses. 400 P2PKH inputs are about 60 kB; 75,000
 * bytes of inputs keep the whole transaction well under MAX_TX_SIZE_BEFORE_SAPLING (100 kB), with room for a V,
 * post-quantum YED inputs and the outputs.
 */
static const size_t MAX_YEC_INPUTS = 400;
static const size_t MAX_YEC_INPUT_BYTES = 75000;

/** The estimated bytes of spending one plain YEC coin: PQSpendInputSize for a TX_PQPKH, 150 otherwise. */
size_t YecInputBytes(const CScript& scriptPubKey);

/**
 * Beta7 (shared-signatures.md SS-5, §2.1): for each of `scripts` (the spent script of each of the wallet's inputs, in
 * input order), whether it is a further coin of a post-quantum address (TX_PQPKH with a plain scheme) that already has
 * an input earlier in the list: the inputs that are left empty when the address's coins share one signature.
 */
std::vector<bool> SharedMemberInputs(const std::vector<CScript>& scripts);

/**
 * Beta7 (SS-5): sign the inputs `own` of `mtx` (their indices) with `keystore`, SIGHASH_ALL under `branchId` and
 * `flags`. `spent` holds the coin of every input of `mtx`, in input order (the vault, a template, a carrier and a bond
 * included), since a shared signature commits to all of them. With `share`, every post-quantum address whose inputs are
 * all in `own` and number two or more gets one shared signature (SignPQSharedGroups: its lowest input carries it, the
 * others are left empty); the other inputs of `own` are then signed one by one, from precomputed data in which every
 * group is complete (shared-signatures.md §4.1). Inputs outside `own` keep their scriptSigs. Call it only when every
 * input and output is in place (§2.8 rule 1). Throws std::runtime_error.
 */
void SignWalletOwnedInputs(const CKeyStore& keystore, CMutableTransaction& mtx, const std::vector<CTxOut>& spent,
                           const std::vector<size_t>& own, uint32_t branchId, unsigned int flags, bool share);

/** Beta7 (SS-5): whether the wallet shares post-quantum signatures in a transaction for block `nHeight`:
 *  -pqsharesigs (default 1) and the shared form usable at that height (IsPQFeatureUsable, PQFeature::SHARED). */
bool ShareSigsAt(int nHeight);

/** What PickYecCoins chose. */
struct YecPick
{
    bool ok = false;                        //!< `picked` covers `needed`
    bool tooMany = false;                   //!< even largest-first crosses a cap (`too-many-coins`)
    bool largestFirst = false;              //!< the smallest-first pass crossed a cap and largest-first was used
    std::vector<size_t> picked;             //!< indices into the candidates, in selection order
    CAmount selected = 0;
    CAmount needed = 0;                     //!< `needed` as the fee follower left it
};

/**
 * SelectYec's choice over `candidates` (script, value): smallest-first, as before; when that order crosses
 * `maxInputs` coins or `maxBytes` of estimated input bytes (YecInputBytes) before covering `needed`, largest-first,
 * which takes the fewest coins; `tooMany` when that crosses a cap too. `follow` (may be null) raises `needed` as PQ
 * coins are taken (B L-1; priced with `prior`, the transaction's YEC inputs already selected, plus the picks) and is
 * updated only on success. With `share` (SS-5) a further coin of a post-quantum address already among `prior` or
 * the picks counts 41 bytes against `maxBytes`. Pure.
 */
YecPick PickYecCoins(const std::vector<std::pair<CScript, CAmount>>& candidates, CAmount needed,
                     const std::vector<std::pair<CScript, CAmount>>& prior, PQFeeFollower* follow,
                     size_t maxInputs = MAX_YEC_INPUTS, size_t maxBytes = MAX_YEC_INPUT_BYTES, bool share = false);

/** A vault spend's fixed inputs (REDEEM, CLAIM, the VOID release and the SWEEP). */
struct VaultSpendShape
{
    COutPoint vaultOut;
    CScript vaultScript;
    CAmount vaultValue;
    uint32_t lockHeight;
    uint32_t claimHeight;
    uint32_t appHeight;                     //!< the V's appHeight (IT-1: refHeight + 1; a pre-plan vault's lockHeight + GRACE)
    uint32_t ownerHeight;                   //!< the V's ownerHeight (IT-1 extended: refHeight + 1; a pre-plan vault's lockHeight)
    bool ownerPath;                         //!< owner scriptSig + nLockTime = ownerHeight; else claim scriptSig + appHeight
    bool withPayload;                       //!< REDEEM/CLAIM: burn + payload + fee; false = release/sweep (no burn, no fee, no payload)
    int refHeight;                          //!< REDEEM payload refHeight
    std::optional<Payee> payee;             //!< nullopt under FEE-0 (and always for a release/sweep)
    CAmount feeZat;
    std::vector<YedCoin> yedInputs;         //!< vin[1..]
    Cents changeCents;                      //!< 0 = no YED change output
    CScript changeScript;                   //!< the YED change P2PKH when changeCents > 0
    std::optional<CScript> collateralScript;//!< nullopt = a Sapling destination (the caller adds the note)
    CAmount networkFee;                     //!< YELLOWBACK_FEE
    // v3 (claim path when ARMED)
    std::optional<CKeyID> attestPayee;      //!< AFEE-1: P2PKH(bondPubKey(s)) of attestFeeZat; nullopt under AFEE-0
    CAmount attestFeeZat;
    CAmount residualZat;                    //!< RED-5: > 0 => an output PQPKH(owner) of residualZat
    CPQKeyID owner;                         //!< the residual's payee (the vault's post-quantum owner)
    CAmount carrierValue;                   //!< CARRIER_VALUE when a carrier input is present (its value joins the inputs), else 0
    // U-23: a claim (ownerPath false, withPayload) moves the whole vault into intents built from vaultParams:
    // the claimant's (paying collateralScript) and, when residualZat > 0, the owner's (paying PQPKH(owner));
    // the fees come from `funding` (YEC inputs after the YED ones), the rest of which goes to fundingChange.
    vault::VaultParams vaultParams;
    std::vector<std::pair<COutPoint, CAmount>> funding;
    CScript fundingChange;

    VaultSpendShape() : vaultValue(0), lockHeight(0), claimHeight(0), appHeight(0), ownerHeight(0), ownerPath(true), withPayload(true), refHeight(0), feeZat(0),
                        changeCents(0), networkFee(0), attestFeeZat(0), residualZat(0), carrierValue(0) {}
};

/** The transparent half of a vault spend, applied to a CMutableTransaction or a TransactionBuilder. */
struct VaultSpendPlan
{
    std::vector<CTxIn> vin;                 //!< vin[0] the vault (nSequence 0xFFFFFFFE), then the YED inputs
    std::vector<CTxOut> vout;               //!< transparent outputs in §3.5 order (without the Sapling collateral note)
    CAmount collateralOut;                  //!< to the destination (transparent vout[0] or the Sapling note)
    uint32_t nLockTime;
    int feeVout;                            //!< -1 if none
    int changeVout;                         //!< -1 if none
    int64_t burnCents;                      //!< yedIn - changeCents
    int attestFeeVout;                      //!< v3: -1 if none
    int residualVout;                       //!< v3: -1 if none (U-23: the owner's residual intent)
    int fundingChangeVout;                  //!< U-23 claim: the YEC change of the fee inputs, -1 if none

    VaultSpendPlan() : collateralOut(0), nLockTime(0), feeVout(-1), changeVout(-1), burnCents(0), attestFeeVout(-1), residualVout(-1), fundingChangeVout(-1) {}
};

/**
 * U-23 claim (transparent destination only): vout[0] the claimant's intent of vaultValue - residualZat,
 * [fee], [YED change], [attestor fee], [the owner's residual intent], payload, [the fee inputs' YEC change];
 * nLockTime = appHeight (the V's APP branch CLTV; IT-1: open from the block after the mint). The fee outputs and the network fee come from the carrier,
 * YED and funding inputs; throws `insufficient-yec` when they do not cover them.
 *
 * Owner path, transparent destination: vout[0] collateral, [fee], [YED change], [attestor fee], [residual],
 * payload — v2's order with the v3 outputs before the payload; when the attestor fee would land at
 * index 1 (no pool fee, no change) the payload moves before it, since AFEE-1 excludes vout[1].
 * Sapling destination: [YED change] at vout[0], [payload], [fee], [attestor fee], [residual] (S11) —
 * the fee outputs and the residual are always transparent and the *Vout fields name them
 * wherever they land (M13). Release/sweep: one collateral output (transparent) or none (Sapling).
 * collateralOut = vaultValue + carrierValue + Σ yed nValue - networkFee - feeZat - attestFeeZat -
 * residualZat - TOKEN_VALUE × change outputs; throws `vault-value-too-small` if that is not positive.
 */
VaultSpendPlan PlanVaultSpend(const VaultSpendShape& shape);

/**
 * Owner path: sign vin[0] with the vault owner's key over the V script (bare, so it is the scriptCode),
 * the vault's nValue and `branchId` (ZIP-243 binds both, mapping §13.1) and set `<sig> OP_2` (the V's owner
 * selector, U-23); claim path: set `OP_4` (the APP selector). Then the claim's fee inputs (out.fundPrevs). Then SignSignature every YED input (out.yedPrevs) with the same branch id. The
 * keystore must hold the owner key (owner path) and the YED keys. Sapling shape: FinishSapling()
 * first. Fills out.ownYedOutputs with the change output. A CWallet is a CKeyStore.
 * Beta7 (SS-5): with out.sharePQ the YED and fee inputs go through SignWalletOwnedInputs with the coin of every input
 * (the vault and the carrier included): the coins of one post-quantum address share one signature.
 */
void SignVaultSpend(BuiltTx& out, const CKeyStore& keystore, uint32_t branchId, bool ownerPath);

// ---------------------------------------------------------------- P-2: the network fee under ZIP-317

/** The largest signature signing can produce (a 71-byte low-S DER signature + the hashtype byte). */
static const size_t MAX_SIG_SIZE = 72;

/**
 * P-2: the network fee of a transaction shaped like `probe` — max(-yellowbackfee, the ZIP-317
 * conventional fee) — with `saplingSpends` spends and `saplingOutputs` outputs still to be added by
 * the builder (padded to two outputs, as 6.20.0's Sapling builder pads them). Every input of `probe`
 * must already carry its scriptSig or the Pending*Sig() stand-in of it, so the fee never falls short
 * of the conventional fee of the signed transaction (it is equal unless a signature comes out
 * shorter across a 150-byte input boundary).
 */
CAmount NetworkFee(const CMutableTransaction& probe, size_t saplingSpends = 0, size_t saplingOutputs = 0);

/** P-2 stand-ins: the largest scriptSig a P2PKH input of `spentScript` (its key looked up in `keystore`) / the carrier `c` will carry. */
CScript PendingP2PKHSig(const CScript& spentScript, const CKeyStore& keystore);
CScript PendingCarrierSig(const CarrierRecord& c);

/**
 * P-2: PlanVaultSpend at the shape's own network fee — shape.networkFee is raised to the
 * NetworkFee() of the transaction the plan describes (vault, YED inputs, then `carrier` when given;
 * one padded Sapling output when shape.collateralScript is nullopt) and the plan rebuilt. `fundPrevs`
 * (U-23 claim): the scripts of shape.funding, so their pending signatures count too. `share` (SS-5): the further
 * coins of each post-quantum address among the YED and funding inputs are priced empty, as SignVaultSpend signs them.
 */
VaultSpendPlan PlanPricedVaultSpend(VaultSpendShape& shape, const CKeyStore& keystore, const std::optional<CarrierRecord>& carrier,
                                    const std::vector<std::pair<CScript, CAmount>>& fundPrevs = {}, bool share = false);

// ---------------------------------------------------------------- v3 pure pieces (§3.4, §3.5)

/**
 * Sign input `nIn` of `mtx` as the carrier `c` (W7, R2): ZIP-243 SignatureHash with scriptCode =
 * CarrierScript(c.pk, SHA256(c.bundle)) and amount CARRIER_VALUE under `branchId`, then the
 * push-only scriptSig `<bundle> <sig> <carrierScript>`. The keystore must hold c.pk's key.
 */
void SignCarrierInput(CMutableTransaction& mtx, unsigned int nIn, const CarrierRecord& c, const CKeyStore& keystore, uint32_t branchId);

/** SHA256 of the bundle bytes (the carrier script's commitment). */
uint256 BundleHash(const std::vector<unsigned char>& bundle);

/** The carrier funding output: P2SH(CarrierScript(pk, SHA256(bundle))) of `value`. */
CTxOut CarrierOutput(const CPubKey& pk, const std::vector<unsigned char>& bundle, CAmount value);

/**
 * Sign input `nIn` as the bond (§3.5 ATTESTOR withdrawal): ZIP-243 over BondScript(pk, locktime) with the
 * bond's value; scriptSig `<sig> <bondScript>`; the caller sets nLockTime = locktime and nSequence != final.
 */
void SignBondInput(CMutableTransaction& mtx, unsigned int nIn, const CPubKey& pk, uint32_t locktime, CAmount value,
                   const CKeyStore& keystore, uint32_t branchId);

/**
 * The wallet's dry run (§4.6): EvaluateBlock over the one-transaction pseudo-block at `height`
 * (MempoolCheck's shape) on an overlay of `view` — MINT-1..10 for a MINT, RED-1..5 for a vault
 * spend, NOT-1 / EQV-1 / REV-1 / REG-A1 for the v3 types. Returns the transaction's TxLog record
 * (verdict OK on success) or nullopt when the evaluation wrote nothing for it (a NOTICE, an
 * EQUIVOCATION or a REVIVE that failed its rule is non-Yellowback and leaves no record). Pure.
 */
std::optional<TxLogRecord> DryRun(StateView& view, const Params& params, const CTransaction& tx, int height, SigCache* cache = nullptr);

/**
 * BUNDLE-1 for explicit bundle bytes at (R, selector): the bundle is wrapped in a one-input
 * skeleton transaction whose carrier scriptSig carries it, then VerifyTxBundle. `selected`
 * receives selected(R, selector). Pure.
 */
BundleVerdict VerifyBundleBytes(const StateView& view, const Params& params, const std::vector<unsigned char>& bundle,
                                int refHeight, const std::vector<unsigned char>& selector, std::vector<uint16_t>* selected = nullptr);

// ---------------------------------------------------------------- wallet builders (cs_main, cs_wallet, cs_yellowback)

/**
 * v3: what the carrier step needs to know before it spends anything (yed_mint's preflight): R,
 * whether R is armed, the bundle verdict and the prices. Refuses `bundle-insufficient`,
 * `bundle-malformed`, `mint10-diverged` and the MINTPOL-1 identifiers BEFORE any transaction is
 * built. Unarmed: the bundle is ignored (the carrier is still created, one code path).
 */
struct MintPreflight
{
    int refHeight;
    bool armed;
    std::vector<unsigned char> bundle;      //!< the bytes the carrier will commit to (empty when unarmed)
    std::vector<uint16_t> bundleSeqs;
    std::optional<MicroUsd> xMint, aMint, pMint;
    std::string source;
    MintPreflight() : refHeight(0), armed(false) {}
};
/**
 * `maxCollateralZat` (audit F-1): 0 = no bound; else the preflight (at the estimate height) and
 * BuildMint (at the carrier's R) refuse `collateral-above-max` when vout[0] would exceed it, so a
 * caller that confirmed a figure from yed_estimatecollateral is never bound to a larger one.
 */
MintPreflight PreflightMint(YellowbackWallet& yw, Cents cents, int lockBlocks, const std::optional<std::vector<unsigned char>>& bundle,
                            const std::string& from = "", CAmount maxCollateralZat = 0);

/** v3: the claim's preflight: R = index tip, the bundle verdict at (R, vault outpoint), RED-4 by clause and the residual. */
struct ClaimPreflight
{
    int refHeight;
    bool armed;
    std::vector<unsigned char> bundle;
    std::vector<unsigned char> selector;
    std::vector<uint16_t> bundleSeqs;
    std::optional<MicroUsd> xClaim, aClaim, pClaim, pEmerg, xMint, aMint;
    std::string claimPath;                  //!< "a" | "b"
    CAmount residualZat;
    ClaimPreflight() : refHeight(0), armed(false), residualZat(0) {}
};
/**
 * `minOutZat` (audit F-1): 0 = no bound; else refuse `claim-out-below-min` when what the claimant
 * receives at `to` would be below it — at preflight the collateral less the enforcement fee, the
 * attestor fee and the RED-5 residual; in BuildClaim the exact collateralOut.
 * `maxBurnCents` (hardening H-9.3): 0 = no bound; else refuse `claim-burn-above-max` when the YED
 * the claim burns exceeds it — at preflight the vault's mintedCents, in BuildClaim the exact burn
 * (the debt plus any H4 sub-dollar remainder).
 */
ClaimPreflight PreflightClaim(YellowbackWallet& yw, const uint256& vaultTxid, const std::optional<std::vector<unsigned char>>& bundle,
                              CAmount minOutZat = 0, int64_t maxBurnCents = 0);

/** v3: the notice's preflight (NOT-1 at R = index tip): `notice-standing`, `notice-not-underwater`, `bundle-insufficient`. */
struct NoticePreflight
{
    int refHeight;
    std::vector<unsigned char> bundle;
    std::vector<unsigned char> selector;
    std::vector<uint16_t> bundleSeqs;
    std::optional<MicroUsd> xClaim, aClaim, pEmerg;
    int emergencyOpenAt;
    NoticePreflight() : refHeight(0), emergencyOpenAt(0) {}
};
NoticePreflight PreflightNotice(YellowbackWallet& yw, const uint256& vaultTxid, const std::optional<std::vector<unsigned char>>& bundle);

/**
 * v3, the carrier step (W7): one output P2SH(CarrierScript(freshKey, SHA256(bundle))) of
 * CARRIER_VALUE with nExpiryHeight = R + REF_WINDOW, funded from confirmed transparent YEC
 * (`from` "" or an s1… address) or from a ys1… address (Sapling shape; FinishSapling first).
 * out.carrier holds the record to persist once the txid is known (RecordCarrier); for the
 * Sapling shape the outpoint is filled by FinishSapling().
 */
BuiltTx BuildCarrier(YellowbackWallet& yw, const std::vector<unsigned char>& bundle, int refHeight,
                     const std::vector<unsigned char>& selector, CReserveKey& reservekey, const std::string& from = "");

/**
 * The §3.5 MINT of `cents` YED locked for `lockBlocks` (the class follows, V19) at R =
 * carrier.refHeight, after the MINTPOL-1 gate, spending the confirmed `carrier` as vin[last]
 * (the only transparent input when `from` is Sapling) and, when ARMED at R and A ≠ ∅, paying
 * the attestor fee to AFEE-W's bondPubKey. `from`: "" = any confirmed transparent output; an
 * s1… address = that address's outputs only; a ys1… address = its Sapling notes (Sapling shape).
 * The transparent shape is signed and dry-run (MINT-1..10) here; the Sapling shape after
 * FinishSapling() via SignBuiltCarrier() + DryRunBuilt().
 */
BuiltTx BuildMint(YellowbackWallet& yw, Cents cents, int lockBlocks, CReserveKey& reservekey, const std::string& from,
                  const CarrierRecord& carrier, CAmount maxCollateralZat = 0);

/** recipients: P2PKH script -> cents. At most 14 recipients (one assignment slot is kept for change). */
BuiltTx BuildTransfer(YellowbackWallet& yw, const std::vector<std::pair<CScript, int64_t>>& recipients, CReserveKey& reservekey);

/**
 * ACTIVE vault: the owner-path REDEEM (burn = the debt, fee output, payload). VOID vault: the
 * §3.5 VOID RELEASE (owner path, no burn, no fee, no payload; L14). `to`: "" = a fresh
 * transparent key; an s1… address; a ys1… address (Sapling shape). Returned UNSIGNED: call
 * FinishSapling() first for the Sapling shape (no lock held), then SignVaultSpend(…, true).
 */
BuiltTx BuildRedeem(YellowbackWallet& yw, const uint256& vaultTxid, const std::string& to = "");

/**
 * The claim-path spend of somebody's underwater ACTIVE vault from this wallet's YED, spending the
 * confirmed `carrier` (never vin[0]) with the attestor fee and the RED-5 residual when due.
 * Unsigned; SignVaultSpend(…, false) signs the vault, the YED inputs and the carrier.
 */
BuiltTx BuildClaim(YellowbackWallet& yw, const uint256& vaultTxid, const std::string& to, const CarrierRecord& carrier,
                   CAmount minOutZat = 0, int64_t maxBurnCents = 0);

/** v3 CLAIM_NOTICE (§3.5): confirmed YEC inputs plus the carrier; the 0x06 payload and change. Signed. */
BuiltTx BuildClaimNotice(YellowbackWallet& yw, const uint256& vaultTxid, CReserveKey& reservekey, const CarrierRecord& carrier);

/** v3 bond withdrawal: the bond input signed by hand, nLockTime = bondLocktime, to `to` ("" = a fresh own address; s1…; ys1… Sapling shape). */
BuiltTx BuildWithdrawBond(YellowbackWallet& yw, uint16_t seq, const std::string& to = "");

/**
 * yed_revive since P4-b: the checks (attest-unknown-seq, not-dormant, attest-key-not-held) and one attestation for
 * citedHeight = tip - REF_LAG signed with the member key through the signing guard (S16); no transaction (the caller
 * sends the SET_HEARTBEAT that revives the record, ATTESTOR_REVIVE being invalid). kind REVIVE, attestorPubKey set.
 */
BuiltTx BuildRevive(YellowbackWallet& yw, uint16_t seq, MicroUsd priceMicroUsd);

/** v3 EQUIVOCATION (§3.5): the carrier (whose bundle is exactly {a, b}) plus YEC; payload 0x07; change. Signed. EQV-1 is checked by CheckEquivocation first. */
BuiltTx BuildEquivocation(YellowbackWallet& yw, const Attestation& a, const Attestation& b, CReserveKey& reservekey, const CarrierRecord& carrier);

/** EQV-1's conditions for two attestations on this chain; throws `not-equivocation: <which>` (cs_yellowback held). */
void CheckEquivocation(YellowbackWallet& yw, const Attestation& a, const Attestation& b);

/** v3: every lapsed carrier swept into one output to a fresh own key (yed_sweepcarriers). Throws `nothing-to-sweep` when there is none. Signed. */
BuiltTx BuildSweepCarriers(YellowbackWallet& yw, const std::vector<CarrierRecord>& lapsed);

/**
 * Sign one attestation with the hot key of `seq` through the persisted guard (S16): a recorded
 * signature at the same price is returned with reused = true; a different price refuses with
 * `equivocation-guard`. Refuses `attest-unknown-seq`, `attest-key-not-held`, `attest-range`,
 * `attest-stale`. cs_main, cs_wallet and cs_yellowback held.
 */
Attestation SignAttestationGuarded(YellowbackWallet& yw, uint16_t seq, MicroUsd priceMicroUsd, int citedHeight, bool& reused);

/** After FinishSapling(): sign the carrier input of a Sapling-shaped MINT / CARRIER-less shapes and the bond input of a Sapling-paid withdrawal (scriptSigs are outside the ZIP-243 digest). */
void SignBuiltInputs(BuiltTx& out, const CKeyStore& keystore, uint32_t branchId);

/** The dry run of a built transaction against the live index (an overlay); throws `<verdict>: …` on refusal. cs_yellowback held. */
void DryRunBuilt(YellowbackWallet& yw, const BuiltTx& out);


/** Sapling shape: run TransactionBuilder::Build() (proofs, binding signature). No lock may be held. */
void FinishSapling(BuiltTx& out);

/** Sapling shape: TransactionBuilder::Build() (proofs, binding signature) of `builder`; throws "Sapling build failed: …".
 *  No lock may be held. FinishSapling() and vault_lock's Sapling funding both prove through it. */
CMutableTransaction ProveSapling(TransactionBuilder& builder);

/** A funding source or collateral destination given as an address string (§4.6); shared by the yed_* builders and
 *  vault_lock's "from" (beta2 D-3). */
struct AddressChoice
{
    enum Kind { NONE, TRANSPARENT_ADDR, SAPLING, PQ_ADDR } kind;
    CKeyID keyId;                                   //!< TRANSPARENT_ADDR
    libzcash::SaplingPaymentAddress sapling;        //!< SAPLING
    CPQKeyID pqKeyId;                               //!< PQ_ADDR (only with allowPQ)
    std::string text;
    AddressChoice() : kind(NONE) {}
};

/** Parse "" / s1… / ys1…; with allowPQ also a plain-YEC post-quantum address (sq…/tq…/rq…, TX_PQPKH). Anything else
 *  (a Yellowback yb… address, a P2SH or Sprout address) throws "bad-address: <what>: …". The yed_* builders pass
 *  allowPQ = false (their messages are unchanged). */
AddressChoice ParseAddressChoice(const std::string& s, const char* what, bool allowPQ = false);

/** The confirmed Sapling notes of `addr` (minconf 1), largest first as z_sendmany, covering `needed` (at most 20:
 *  "too-many-notes"); fills the spending key, the anchor and one witness per note. Throws "bad-address: no spending
 *  key for <addr> in this wallet", "insufficient-yec: need X, have Y in confirmed Sapling notes at <addr>".
 *  cs_main and wallet.cs_wallet held. */
void SelectSaplingNotes(CWallet& wallet, const AddressChoice& addr, CAmount needed, libzcash::SaplingExtendedSpendingKey& extsk,
                        std::vector<SaplingNoteEntry>& sel, std::vector<SaplingWitness>& witnesses, uint256& anchor);

/**
 * SignerBranchId() and VerifyAllInputs() stay in policy.h (libbitcoin_server): the node-context
 * yed_validaterawtransaction uses them and cannot link the wallet library (mapping §13.5).
 */

/* OutPointSelector (the FEE-W / W9 selector of a vault spend) is declared in state.h since v3. */

/**
 * The dry run of yed_send / yed_sendmany (H3, yed_estimatesend): the same floor-aware selection
 * over the same coins, with nothing signed, locked or committed. `recipients` only shapes the
 * argument checks (at most MAX_ASSIGNMENTS - 1); the selection depends on the total alone.
 * Requires cs_main, cs_wallet and cs_yellowback, like every Build*.
 */
struct SendEstimate
{
    int64_t amountCents;
    size_t recipients;
    bool workable;
    std::string stage;                  //!< "exact" | "single" | "greedy" | "search" | "none"
    std::vector<YedCoin> inputs;        //!< empty when !workable
    int64_t selectedCents;
    int64_t changeCents;
    int64_t spendableCents;             //!< the wallet's confirmed, unspent YED
    std::string error;                  //!< "" | "insufficient-yed" | "change-floor" | "too-many-inputs"
    std::optional<int64_t> below;       //!< H2 alternatives, only when !workable
    std::optional<int64_t> above;
    /** The YEC network fee the transfer pays, priced as BuildTransfer prices it on the selected YED inputs (YED cannot
     *  pay it; a post-quantum YEC funding coin can raise it, the fee follower); nullopt when !workable. */
    std::optional<CAmount> networkFeeZat;

    SendEstimate() : amountCents(0), recipients(0), workable(false), stage("none"), selectedCents(0),
                     changeCents(0), spendableCents(0) {}
};

SendEstimate EstimateTransfer(YellowbackWallet& yw, int64_t amountCents, size_t recipients);

/** The largest YED input count the builders accept (H11: 250 P2PKH inputs ≈ 37 kB). */
static const size_t MAX_YED_INPUTS = 250;

/** CARRIER_VALUE (v3 §3.1, wallet policy on every network; Params::carrierValue carries the same value). */
static const CAmount CARRIER_VALUE = 10000;

} // namespace yellowback

#endif // YCASH_YELLOWBACK_TXBUILDER_H
