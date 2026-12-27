// Copyright (c) 2019-2023 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "asyncrpcoperation_common.h"

#include "chainparams.h"
#include "consensus/upgrades.h"
#include "core_io.h"
#include "crypto/pq/scheme.h"
#include "init.h"
#include "main.h"
#include "policy/policy.h"
#include "rpc/protocol.h"
#include "rpc/server.h"
#include "script/pqshared.h"
#include "script/pqsharedsign.h"
#include "script/sign.h"
#include "script/standard.h"
#include "util/moneystr.h"
#include "zip317.h"

#include <set>

extern UniValue signrawtransaction(const UniValue& params, bool fHelp);

static thread_local bool fCommitBegan = false;
const std::string LOCKED_BEFORE_COMMIT = "Error: The wallet was locked before the transaction was sent; nothing was sent. "
                                         "Please enter the wallet passphrase with walletpassphrase first.";

void SendBegins() { fCommitBegan = false; }
void CommitBegins() { fCommitBegan = true; }
bool LockedBeforeCommit() { return !fCommitBegan && pwalletMain->IsLocked(); }

// This is only a helper for tests.
std::pair<CTransaction, UniValue> SignSendRawTransaction(UniValue obj, std::optional<std::reference_wrapper<CReserveKey>> reservekey, bool testmode) {
    // Sign the raw transaction
    UniValue rawtxnValue = find_value(obj, "rawtxn");
    if (rawtxnValue.isNull()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Missing hex data for raw transaction");
    }
    std::string rawtxn = rawtxnValue.get_str();

    UniValue params = UniValue(UniValue::VARR);
    params.push_back(rawtxn);
    UniValue signResultValue = signrawtransaction(params, false);
    UniValue signResultObject = signResultValue.get_obj();
    UniValue completeValue = find_value(signResultObject, "complete");
    bool complete = completeValue.get_bool();
    if (!complete) {
        // TODO: #1366 Maybe get "errors" and print array vErrors into a string
        throw JSONRPCError(RPC_WALLET_ENCRYPTION_FAILED, "Failed to sign transaction");
    }

    UniValue hexValue = find_value(signResultObject, "hex");
    if (hexValue.isNull()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Missing hex data for signed transaction");
    }
    std::string signedtxn = hexValue.get_str();
    CDataStream stream(ParseHex(signedtxn), SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    stream >> tx;

    // Recipient mappings are not available when sending a raw transaction.
    std::vector<RecipientMapping> recipientMappings;
    UniValue sendResult = SendTransaction(tx, recipientMappings, reservekey, testmode);

    return std::make_pair(tx, sendResult);
}

void ThrowInputSelectionError(
        const InputSelectionError& err,
        const ZTXOSelector& selector,
        const TransactionStrategy& strategy,
        const std::string& fundsNote)
{
    examine(err, match {
        [&](const AddressResolutionError& err) {
            switch (err) {
                case AddressResolutionError::SproutRecipientsNotSupported:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        "Sending funds into the Sprout pool is no longer supported.");
                case AddressResolutionError::TransparentRecipientNotAllowed:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        "This transaction would have transparent recipients, which is not "
                        "enabled by default because it will publicly reveal transaction "
                        "recipients and amounts. THIS MAY AFFECT YOUR PRIVACY. Resubmit "
                        "with the `privacyPolicy` parameter set to `AllowRevealedRecipients` "
                        "or weaker if you wish to allow this transaction to proceed anyway.");
                case AddressResolutionError::TransparentChangeNotAllowed:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        "This transaction would have transparent change, which is not "
                        "enabled by default because it will publicly reveal the change "
                        "address and amounts. THIS MAY AFFECT YOUR PRIVACY. Resubmit "
                        "with the `privacyPolicy` parameter set to `AllowRevealedRecipients` "
                        "or weaker if you wish to allow this transaction to proceed anyway.");
                case AddressResolutionError::RevealingSaplingAmountNotAllowed:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        "Could not send to the Sapling shielded pool without spending non-Sapling "
                        "funds, which would reveal transaction amounts. THIS MAY AFFECT YOUR "
                        "PRIVACY. Resubmit with the `privacyPolicy` parameter set to "
                        "`AllowRevealedAmounts` or weaker if you wish to allow this transaction to "
                        "proceed anyway.");
                case AddressResolutionError::CouldNotResolveReceiver:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        strprintf("Could not send to an Orchard-only receiver %s.",
                                  strategy.AllowRevealedAmounts()
                                  ? strprintf("despite a lax privacy policy, because %s",
                                              selector.SelectsSprout()
                                              ? "you are sending from the Sprout pool and there is "
                                                "no transaction version that supports both Sprout "
                                                "and Orchard"
                                              : "NU5 has not been activated yet")
                                  : "without spending non-Orchard funds, which would reveal "
                                    "transaction amounts. THIS MAY AFFECT YOUR PRIVACY. Resubmit "
                                    "with the `privacyPolicy` parameter set to "
                                    "`AllowRevealedAmounts` or weaker if you wish to allow this "
                                    "transaction to proceed anyway"));
                case AddressResolutionError::TransparentReceiverNotAllowed:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        "This transaction would send to a transparent receiver of a unified "
                        "address, which is not enabled by default because it will publicly reveal "
                        "transaction recipients and amounts. THIS MAY AFFECT YOUR PRIVACY. "
                        "Resubmit with the `privacyPolicy` parameter set to "
                        "`AllowRevealedRecipients` or weaker if you wish to allow this transaction "
                        "to proceed anyway.");
                case AddressResolutionError::RevealingReceiverAmountsNotAllowed:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        "Could not send to a shielded receiver of a unified address without "
                        "spending funds from a different pool, which would reveal transaction "
                        "amounts. THIS MAY AFFECT YOUR PRIVACY. Resubmit with the `privacyPolicy` "
                        "parameter set to `AllowRevealedAmounts` or weaker if you wish to allow "
                        "this transaction to proceed anyway.");
                default:
                    assert(false);
            }
        },
        [&](const InvalidFundsError& err) {
            bool suggestLinkingAddresses =
                !strategy.AllowLinkingAccountAddresses()
                && examine(selector.GetPattern(), match {
                    [](const libzcash::UnifiedAddress&) { return true; },
                    [](const AccountZTXOPattern&) { return true; },
                    [](const auto&) { return false; },
                });
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                strprintf(
                    "Insufficient funds: have %s, %s",
                    FormatMoney(err.available),
                    examine(err.reason, match {
                        [](const PhantomChangeError& qce) {
                            return strprintf(
                                    "need %s more to surpass the dust threshold and avoid being "
                                    "forced to over-pay the fee. Alternatively, you could specify "
                                    "a fee of %s to allow overpayment of the conventional fee and "
                                    "have this transaction proceed.",
                                    FormatMoney(qce.dustThreshold),
                                    FormatMoney(qce.finalFee));
                        },
                        [](const InsufficientFundsError& ife) {
                            return strprintf("need %s", FormatMoney(ife.required));
                        },
                        // TODO: Add the fee here, so we can suggest specifying an explicit fee (see
                        //       `PhantomChangeError`).
                        [](const DustThresholdError& dte) {
                            return strprintf(
                                    "need %s more to avoid creating invalid change output %s (dust threshold is %s)",
                                    FormatMoney(dte.dustThreshold - dte.changeAmount),
                                    FormatMoney(dte.changeAmount),
                                    FormatMoney(dte.dustThreshold));
                        }
                    }))
                    + (selector.TransparentCoinbasePolicy() == TransparentCoinbasePolicy::Disallow && selector.SelectsTransparent()
                       ? "; note that coinbase outputs will not be selected if you specify "
                         "ANY_TADDR, any transparent recipients are included, or if the "
                         "`privacyPolicy` parameter is not set to `AllowRevealedSenders` or weaker"
                       : "")
                    + (suggestLinkingAddresses
                       ? ". (This transaction may require selecting transparent coins that were sent "
                         "to multiple addresses, which is not enabled by default because it would "
                         "create a public link between those addresses. THIS MAY AFFECT YOUR PRIVACY. "
                         "Resubmit with the `privacyPolicy` parameter set to "
                         "`AllowLinkingAccountAddresses` or weaker if you wish to allow this "
                         "transaction to proceed anyway.)"
                       : ".")
                    + fundsNote);
        },
        [](const ChangeNotAllowedError& err) {
            throw JSONRPCError(
                RPC_WALLET_ERROR,
                strprintf(
                    "When shielding coinbase funds, the wallet does not allow any change. "
                    "The proposed transaction would result in %s in change.",
                    FormatMoney(err.available - err.required)));
        },
        [](const InvalidFeeError& err) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                strprintf(
                    "The provided fee, %s, is invalid. Fees must be non-negative, and no greater "
                    "than the total amount of YEC that will ever be available.",
                    DisplayMoney(err.fixedFee),
                    DisplayMoney(MAX_MONEY)));
        },
        [](const AbsurdFeeError& err) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                strprintf(
                    "Fee %s is greater than %d times the conventional fee for this tx (which is "
                    "%s). There is no prioritisation benefit to a fee this large (see "
                    "https://zips.z.cash/zip-0317#recommended-algorithm-for-block-template-construction), "
                    "and it likely indicates a mistake in setting the fee.",
                    FormatMoney(err.fixedFee),
                    WEIGHT_RATIO_CAP,
                    FormatMoney(err.conventionalFee)));
        },
        [](const MaxFeeError& err) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                strprintf(
                    "Fee (%s) is greater than the maximum fee allowed by this instance (%s). Run "
                    "ycashd with `-maxtxfee` to adjust this limit.",
                    DisplayMoney(err.fixedFee),
                    DisplayMoney(maxTxFee)));
        },
        [](const ExcessOrchardActionsError& err) {
            std::string side;
            switch (err.side) {
                case ActionSide::Input:
                    side = "inputs";
                    break;
                case ActionSide::Output:
                    side = "outputs";
                    break;
                case ActionSide::Both:
                    side = "actions";
                    break;
            };
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                strprintf(
                    "Including %u Orchard %s would exceed the current limit "
                    "of %u notes, which exists to prevent memory exhaustion. Restart with "
                    "`-orchardactionlimit=N` where N >= %u to allow the wallet to attempt "
                    "to construct this transaction.",
                    err.orchardNotes,
                    side,
                    err.maxNotes,
                    err.orchardNotes));
        }
    });
}

bool IsPQKeyScript(const CScript& scriptPubKey)
{
    txnouttype type;
    std::vector<std::vector<unsigned char>> vSolutions;
    return Solver(scriptPubKey, type, vSolutions) && type == TX_PQPKH;
}

bool PQShareSigs(int nHeight)
{
    return GetBoolArg("-pqsharesigs", DEFAULT_PQ_SHARE_SIGS) &&
           IsPQFeatureUsable(Params().GetConsensus(), PQFeature::SHARED, nHeight);
}

std::vector<bool> PQSharedMembers(const std::vector<CScript>& prevScripts)
{
    std::vector<bool> member(prevScripts.size(), false);
    std::set<CScript> seen;
    for (size_t i = 0; i < prevScripts.size(); i++) {
        if (IsPQKeyScript(prevScripts[i]) && !seen.insert(prevScripts[i]).second) member[i] = true;
    }
    return member;
}

CTransaction PQFeeShape(int nHeight, const std::vector<std::pair<CScript, CAmount>>& tIns,
                        const std::vector<CTxOut>& tOuts, size_t saplingSpends, size_t saplingOutputs)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    const Consensus::Params& consensus = Params().GetConsensus();
    // A vault-era transaction is v4 (the Vault upgrade is v4-only), as TransactionBuilder makes it.
    CMutableTransaction mtx = CreateNewContextualCMutableTransaction(consensus, nHeight, true);
    const uint32_t branchId = CurrentEpochBranchId(nHeight, consensus);
    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | GetVaultScriptFlags(nHeight, consensus);
    mtx.vin.resize(tIns.size());
    // SS-4: with shared signatures a further coin of an address is an empty input (41 bytes).
    std::vector<CScript> prevScripts;
    for (const auto& in : tIns) prevScripts.push_back(in.first);
    const std::vector<bool> member = PQShareSigs(nHeight) ? PQSharedMembers(prevScripts) : std::vector<bool>(tIns.size(), false);
    for (size_t i = 0; i < tIns.size(); i++) {
        if (member[i]) continue;
        SignatureData sigdata;
        if (!ProduceSignature(DummySignatureCreator(pwalletMain), tIns[i].first, sigdata, branchId, flags))
            throw JSONRPCError(RPC_WALLET_ERROR, "Cannot size a transparent input of this transaction");
        UpdateTransaction(mtx, i, sigdata);
    }
    mtx.vout = tOuts;
    if (saplingSpends > 0 || saplingOutputs > 0) {
        mtx.saplingBundle = sapling::test_only_invalid_bundle(saplingSpends, saplingOutputs, 0);
    }
    return CTransaction(mtx);
}

CAmount PQBuilderFee(CAmount base, const CTransaction& tx)
{
    const size_t nBytes = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
    return std::max(std::min(std::max(base, PQSizeFee(LEGACY_DEFAULT_FEE, nBytes)), PQMaxTxFee()),
                    tx.GetConventionalFee());
}

unsigned int PolicySigOps(const CTransaction& shape, const std::vector<CScript>& prevScripts)
{
    assert(prevScripts.size() == shape.vin.size());
    // SS-4: a member of a shared signature group counts nothing (GetPQSigOpCount(tx, view), shared-signatures.md §2.6).
    std::vector<CTxOut> spent;
    for (const CScript& script : prevScripts) spent.emplace_back(0, script);
    const std::optional<PQSharedData> shared = ComputePQShared(shape, spent);
    unsigned int n = GetLegacySigOpCount(shape);
    for (size_t i = 0; i < shape.vin.size(); i++) {
        if (prevScripts[i].IsPayToScriptHash())
            n += prevScripts[i].GetSigOpCount(shape.vin[i].scriptSig);
        if (shared && shared->roles[i] == PQShareRole::MEMBER) continue;
        n += GetPQSigOpCount(prevScripts[i]);
    }
    return n;
}

void EnsurePQShapeStandard(const CTransaction& shape, const std::vector<CScript>& prevScripts, size_t nPQInputs)
{
    if (nPQInputs > MAX_PQ_INPUTS_PER_TX) {
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf(
            "This send needs %d post-quantum inputs, more than the %d one transaction may carry; "
            "combine the address's coins first with z_mergetoaddress", nPQInputs, MAX_PQ_INPUTS_PER_TX));
    }
    const unsigned int sigops = PolicySigOps(shape, prevScripts);
    if (sigops > MAX_STANDARD_TX_SIGOPS) {
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf(
            "This transaction needs %u signature operations, more than the %u a standard transaction allows; "
            "spend fewer inputs", sigops, MAX_STANDARD_TX_SIGOPS));
    }
}

static void CheckPQInputsStillValid(const std::vector<PQBuilderInput>& ins, uint32_t branchId, unsigned int vaultFlags, bool shared)
{
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    const Consensus::Params& consensus = Params().GetConsensus();
    const int next = chainActive.Height() + 1;
    if (CurrentEpochBranchId(next, consensus) != branchId || GetVaultScriptFlags(next, consensus) != vaultFlags ||
        (shared && !IsPQFeatureUsable(consensus, PQFeature::SHARED, next))) {
        throw JSONRPCError(RPC_WALLET_ERROR,
            "The next block's rules changed while this transaction was built (a reorg or a network upgrade); send it again");
    }
    for (const PQBuilderInput& in : ins) {
        if (pwalletMain->IsSpent(in.outpoint.hash, in.outpoint.n, std::nullopt)) {
            throw JSONRPCError(RPC_WALLET_ERROR, "A post-quantum input was spent while this transaction was built; send it again");
        }
    }
}

void SignPQBuilderInputs(CMutableTransaction& mtx, const std::vector<PQBuilderInput>& ins,
                         const std::vector<CTxOut>& spentOutputs, int nHeight)
{
    if (ins.empty()) return;
    AssertLockNotHeld(cs_main);
    AssertLockNotHeld(pwalletMain->cs_wallet);
    const Consensus::Params& consensus = Params().GetConsensus();
    const uint32_t branchId = CurrentEpochBranchId(nHeight, consensus);
    const unsigned int vaultFlags = GetVaultScriptFlags(nHeight, consensus);
    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | vaultFlags;
    if (spentOutputs.size() != mtx.vin.size())
        throw JSONRPCError(RPC_WALLET_ERROR, "Post-quantum input does not match the built transaction");

    for (const PQBuilderInput& in : ins) {
        if (in.nIn >= mtx.vin.size() || mtx.vin[in.nIn].prevout != in.outpoint || !IsPQKeyScript(in.scriptPubKey) ||
            spentOutputs[in.nIn].scriptPubKey != in.scriptPubKey || spentOutputs[in.nIn].nValue != in.value)
            throw JSONRPCError(RPC_WALLET_ERROR, "Post-quantum input does not match the built transaction");
    }
    const bool share = PQShareSigs(nHeight);
    CheckPQInputsStillValid(ins, branchId, vaultFlags, share);
    // No global lock from here: the key comes from the keystore under cs_KeyStore, the signature is made and
    // verified (SignPQSharedGroups, ProduceSignature) with nothing else held.
    // SS-4: the coins of an address with two or more inputs first, one shared signature each (only inputs of `ins`:
    // every other input is marked done, so an address with an input the builder signed is not shared).
    std::vector<bool> done(mtx.vin.size(), true);
    for (const PQBuilderInput& in : ins) done[in.nIn] = false;
    if (share) {
        std::string error;
        if (!SignPQSharedGroups(*pwalletMain, mtx, spentOutputs, branchId, flags, done, error))
            throw JSONRPCError(RPC_WALLET_ERROR, "Failed to sign post-quantum inputs with a shared signature: " + error);
    }
    // The others one by one, from data in which every group is complete (shared-signatures.md §4.1).
    const CTransaction txConst(mtx);
    const PrecomputedTransactionData txdata(txConst, spentOutputs);
    for (const PQBuilderInput& in : ins) {
        if (done[in.nIn]) continue;
        SignatureData sigdata;
        const TransactionSignatureCreator creator(pwalletMain, &txConst, txdata, in.nIn, in.value, SIGHASH_ALL);
        if (!ProduceSignature(creator, in.scriptPubKey, sigdata, branchId, flags)) {
            // The key's own reason when it gave one (a Bonsai key at its limit: "pqbonsai-signature-limit").
            throw JSONRPCError(RPC_WALLET_ERROR, creator.SignError().empty() ? "Failed to sign a post-quantum input" : creator.SignError());
        }
        UpdateTransaction(mtx, in.nIn, sigdata);
    }
    CheckPQInputsStillValid(ins, branchId, vaultFlags, share);
}

bool SpendsPQCoin(const SpendableInputs& spendable)
{
    return std::any_of(spendable.utxos.begin(), spendable.utxos.end(), [](const COutput& o) {
        return IsPQKeyScript(o.tx->vout[o.i].scriptPubKey);
    });
}

CAmount PQImmatureCoinbase(const CWallet& wallet, const CScript& script, int* nextMaturesIn)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(wallet.cs_wallet);
    CAmount total = 0;
    int next = 0;
    for (const std::pair<const uint256, CWalletTx>& item : wallet.mapWallet) {
        const CWalletTx& wtx = item.second;
        if (!wtx.IsCoinBase() || wtx.GetDepthInMainChain(std::nullopt) <= 0 || wtx.GetBlocksToMaturity(std::nullopt) <= 0) continue;
        for (unsigned int i = 0; i < wtx.vout.size(); i++) {
            if (wtx.vout[i].scriptPubKey == script && !wallet.IsSpent(item.first, i, std::nullopt)) {
                total += wtx.vout[i].nValue;
                const int left = wtx.GetBlocksToMaturity(std::nullopt);
                if (next == 0 || left < next) next = left;
            }
        }
    }
    if (nextMaturesIn) *nextMaturesIn = next;
    return total;
}

CAmount PQBelowMinconf(const CWallet& wallet, const CScript& script, int minDepth)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(wallet.cs_wallet);
    CAmount total = 0;
    if (minDepth <= 0) return total;
    for (const std::pair<const uint256, CWalletTx>& item : wallet.mapWallet) {
        const CWalletTx& wtx = item.second;
        if (wtx.IsCoinBase()) continue;
        const int depth = wtx.GetDepthInMainChain(std::nullopt);
        if (depth < 0 || depth >= minDepth) continue;
        for (unsigned int i = 0; i < wtx.vout.size(); i++) {
            if (wtx.vout[i].scriptPubKey == script && !wallet.IsSpent(item.first, i, std::nullopt)) total += wtx.vout[i].nValue;
        }
    }
    return total;
}

std::string MinconfNote(CAmount belowMinconf, int minDepth)
{
    if (belowMinconf <= 0 || minDepth <= 0) return "";
    return strprintf(" The address holds %s YEC with fewer than the %d confirmation%s this send requires (minconf): "
                     "wait for them, or pass a lower minconf.",
                     FormatMoney(belowMinconf), minDepth, minDepth == 1 ? "" : "s");
}

std::string PQInsufficientFunds(const std::string& message, bool noCoins, const PQFundsLeftOut& left)
{
    const std::string minconf = MinconfNote(left.belowMinconf, left.minDepth);
    if (left.coinbase <= 0 && left.immature <= 0 && minconf.empty()) return message;
    // Beta4 (REPORT item 7): with nothing ordinary to spend, the bare "no UTXOs found" read as an empty address.
    std::string s = noCoins ? "Insufficient transparent funds: this address has no coins this send can spend." : message;
    if (s.empty() || s.back() != '.') s += ".";
    if (left.coinbase > 0) {
        s += strprintf(" The address holds %s YEC of mining rewards (coinbase), which can only be sent to a shielded (Sapling) "
                       "address, with no change", FormatMoney(left.coinbase));
        if (left.coinbaseSend <= 0) {
            s += ".";
        } else if (left.coinbaseSelectedCoins >= left.coinbaseCoins) {
            s += strprintf(": send exactly %s to one Sapling address (the %s of rewards less the fee %s).",
                           FormatMoney(left.coinbaseSend), FormatMoney(left.coinbaseSelected), FormatMoney(left.coinbaseFee));
        } else {
            s += strprintf(": send exactly %s to one Sapling address (the largest %u of the %u rewards, %s, less the fee %s), "
                           "then send again for the rest.",
                           FormatMoney(left.coinbaseSend), (unsigned)left.coinbaseSelectedCoins, (unsigned)left.coinbaseCoins,
                           FormatMoney(left.coinbaseSelected), FormatMoney(left.coinbaseFee));
        }
    }
    if (left.immature > 0) {
        s += strprintf(" The address holds %s YEC of mining rewards that are not spendable yet: a reward needs %d confirmations, "
                       "and the next one needs %d more; it can then only be sent to a shielded (Sapling) address, with no change.",
                       FormatMoney(left.immature), COINBASE_MATURITY + 1, left.immatureBlocks);
    }
    s += minconf;
    return s;
}

std::string PQCoinbaseShieldNote(CAmount pqCoinbase)
{
    if (pqCoinbase <= 0) return "";
    return strprintf(" The wallet holds %s YEC of mining rewards (coinbase) at post-quantum addresses, which z_shieldcoinbase "
                     "shields only from the address that holds them: name that address as fromaddress, and they move to one "
                     "Sapling address at the exact amount, with no change.", FormatMoney(pqCoinbase));
}

std::string PQShieldImmatureTail(CAmount immature, int blocksToGo)
{
    if (immature <= 0) return "";
    return strprintf(" The address holds %s YEC of immature mining rewards (coinbase); a mining reward can be shielded after %d "
                     "confirmations, the first of these in %d more block%s.",
                     FormatMoney(immature), COINBASE_MATURITY + 1, blocksToGo, blocksToGo == 1 ? "" : "s");
}

std::string PQCoinbaseChangeRefusal(CAmount change, CAmount selected, CAmount fee)
{
    return strprintf(
        "When shielding coinbase funds, the wallet does not allow any change. The proposed transaction would result in "
        "%s in change. To spend the selected coins, send exactly %s to shielded recipients (the %s selected less the fee %s).",
        FormatMoney(change), FormatMoney(selected - fee), FormatMoney(selected), FormatMoney(fee));
}

void EnsurePQFeeWithinCap(CAmount fee)
{
    const CAmount cap = PQMaxTxFee();
    if (fee > cap) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf(
            "Fee %s is above the %s cap on a post-quantum spend (-maxtxfee, or $2 at the attested price, at most -yellowbackmaxtxfee)",
            FormatMoney(fee), FormatMoney(cap)));
    }
}

std::string EraseRefusedPQSend(CWallet& wallet, const uint256& txid)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(wallet.cs_wallet);
    if (!wallet.mapWallet.count(txid)) return "";
    if (mempool.exists(txid)) {
        // Accepted after all (relay follows acceptance): never erase a transaction that may already be relayed.
        LogPrintf("SendPQTransaction: %s is in the mempool although its commit reported an error; kept\n", txid.ToString());
        return strprintf("Transaction %s is in the mempool although its commit reported an error; it is kept in the "
                         "wallet and will be relayed: do not send it again", txid.GetHex());
    }
    LogPrintf("SendPQTransaction: erasing %s, recorded by CommitTransaction and refused by the mempool\n", txid.ToString());
    // Review H-1: the shared erase drops every index naming the transaction (its spends above all), not only the
    // mapWallet entry, so that sending again from the same coins in this process is safe.
    if (!wallet.EraseUnbroadcastTx(txid)) {
        // Kept in mapWallet too, so the wallet shows what its file holds (and a restart would submit).
        LogPrintf("ERROR: SendPQTransaction: could not erase %s from the wallet file\n", txid.ToString());
        return strprintf("The mempool refused transaction %s, but it could not be erased from the wallet file: the "
                         "wallet still holds this unbroadcast transaction and may submit it at the next start; check "
                         "it with gettransaction before you send again", txid.GetHex());
    }
    return "";
}

UniValue SendPQTransaction(
        const CTransaction& tx,
        const std::vector<ResolvedPayment>& recipients,
        bool testmode)
{
    if (testmode) return SendTransaction(tx, recipients, std::nullopt, testmode);
    LOCK2(cs_main, pwalletMain->cs_wallet);
    if (std::optional<CAmount> over = YedFeeOverCap(tx)) {
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf(
            "The post-quantum fee cap fell to %s while this transaction was signed, below its fee %s; nothing was sent, send it again",
            FormatMoney(PQMaxTxFee()), FormatMoney(over.value())));
    }
    const uint256 txid = tx.GetHash();
    const bool known = pwalletMain->mapWallet.count(txid) != 0;
    try {
        return SendTransaction(tx, recipients, std::nullopt, testmode);
    } catch (...) {
        // CommitTransaction records the transaction before the mempool judges it; a refused one must not stay at
        // depth -1, where a restart's ReacceptWalletTransactions would submit it (by its own fee rule) after the
        // caller was told it failed and may have sent again.
        if (!known) {
            const std::string kept = EraseRefusedPQSend(*pwalletMain, txid);
            if (!kept.empty()) throw JSONRPCError(RPC_WALLET_ERROR, kept);
        }
        throw;
    }
}

std::string DropYellowbackCoins(std::vector<COutput>& coins, bool strict)
{
    std::vector<COutPoint> candidates;
    for (const COutput& c : coins) candidates.emplace_back(c.tx->GetHash(), c.i);
    std::vector<COutPoint> refused;
    const std::string refusal = YellowbackInputRefusal(candidates, strict, &refused);
    if (refusal.empty()) return "";
    if (refused.empty()) throw JSONRPCError(RPC_WALLET_ERROR, refusal);     // the unhealthy-index refusal
    coins.erase(std::remove_if(coins.begin(), coins.end(), [&](const COutput& c) {
        return std::find(refused.begin(), refused.end(), COutPoint(c.tx->GetHash(), c.i)) != refused.end();
    }), coins.end());
    return refusal;
}

CAmount PQInputMarginalFee(uint8_t scheme, bool further)
{
    const size_t n = further ? PQ_SHARED_MEMBER_INPUT_SIZE : PQSpendInputSize(scheme);
    return std::max(PlainPQFeeRate().GetFee(n), MARGINAL_FEE * (CAmount)((n + P2PKH_STANDARD_INPUT_SIZE - 1) / P2PKH_STANDARD_INPUT_SIZE));
}
