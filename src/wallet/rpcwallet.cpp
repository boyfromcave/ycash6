// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2016-2023 The Zcash developers
// Copyright (c) 2019-present The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "amount.h"
#include "consensus/upgrades.h"
#include "consensus/params.h"
#include "consensus/validation.h"
#include "core_io.h"
#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "deprecation.h"
#include "experimental_features.h"
#include "init.h"
#include "key_io.h"
#include "main.h"
#include "net.h"
#include "netbase.h"
#include "policy/policy.h"
#include "proof_verifier.h"
#include "rpc/server.h"
#include "timedata.h"
#include "tinyformat.h"
#include "transaction_builder.h"
#include "util/system.h"
#include "util/match.h"
#include "util/moneystr.h"
#include "util/strencodings.h"
#include "util/string.h"
#include "wallet.h"
#include "walletdb.h"
#include "primitives/transaction.h"
#include "yellowback/wallet.h"
#include "zcbenchmarks.h"
#include "script/interpreter.h"
#include "script/pqmultisig.h"
#include "rpc/register.h"
#include "zcash/Zcash.h"
#include "zcash/Address.hpp"
#include "zcash/address/zip32.h"

#include "util/test.h"
#include "util/time.h"
#include "asyncrpcoperation.h"
#include "asyncrpcqueue.h"
#include "wallet/asyncrpcoperation_common.h"
#include "wallet/asyncrpcoperation_mergetoaddress.h"
#include "wallet/asyncrpcoperation_saplingmigration.h"
#include "wallet/asyncrpcoperation_sendmany.h"
#include "wallet/asyncrpcoperation_shieldcoinbase.h"
#include "wallet/pqbonsai.h"
#include "wallet/wallet_tx_builder.h"
#include "yugen/state.h"
#include "wallet/yugenaccount.h"
#include "script/pqshared.h"
#include "script/pqsharedsign.h"
#include "script/sign.h"
#include <fcntl.h>
#include <functional>
#include <fstream>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <stdint.h>

#include <boost/assign/list_of.hpp>
#include <boost/algorithm/string/trim.hpp>

#include <univalue.h>

#include "yugen/spawn.h"

#include <algorithm>
#include <numeric>
#include <optional>
#include <variant>

#include <rust/ed25519.h>

using namespace std;

using namespace libzcash;

const std::string ADDR_TYPE_SPROUT = "sprout";
const std::string ADDR_TYPE_SAPLING = "sapling";
const std::string ADDR_TYPE_ORCHARD = "orchard";

extern UniValue TxJoinSplitToJSON(const CTransaction& tx);

int64_t nWalletUnlockTime;
static CCriticalSection cs_nWalletUnlockTime;

// Private method:
UniValue z_getoperationstatus_IMPL(const UniValue&, bool);

std::string HelpRequiringPassphrase()
{
    return pwalletMain && pwalletMain->IsCrypted()
        ? "\nRequires wallet passphrase to be set with walletpassphrase call."
        : "";
}

bool EnsureWalletIsAvailable(bool avoidException)
{
    if (!pwalletMain) {
        if (!avoidException) {
            throw JSONRPCError(
                    RPC_METHOD_NOT_FOUND,
#if ENABLE_WALLET
                    "This wallet method is disabled because the `disablewallet` flag was used."
#else
                    "This wallet method is disabled because the node was not built with wallet support."
#endif
            );
        } else {
            return false;
        }
    }
    return true;
}

void EnsureWalletIsBackedUp(const CChainParams& params)
{
    if (GetBoolArg("-walletrequirebackup", params.RequireWalletBackup()) && !pwalletMain->MnemonicVerified())
        throw JSONRPCError(
                RPC_WALLET_BACKUP_REQUIRED,
                "Error: Please acknowledge that you have backed up the wallet's emergency recovery phrase "
                "by using zcashd-wallet-tool first."
                );
}

void EnsureWalletIsUnlocked()
{
    if (pwalletMain->IsLocked())
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Error: Please enter the wallet passphrase with walletpassphrase first.");
}

/** The help sentence of every call that waits for the wallet (WaitForWalletNotified). */
static const std::string HELP_WAITS_FOR_WALLET =
    "\nRight after a block the call waits until the wallet has processed that block, about a second and at most 3. It\n"
    "occupies an RPC thread (-rpcthreads) meanwhile: several such calls at once delay other calls.\n";

/**
 * Call it before a call selects coins or notes, holding no lock (see WaitForWalletNotified). The wallet can lock
 * during the wait, so that is checked after it. A wallet that is locked already does not wait: it cannot send.
 */
static void WaitForWalletBeforeSpend()
{
    if (pwalletMain->IsLocked()) {
        return;
    }
    WaitForWalletNotified();
    EnsureWalletIsUnlocked();
}

void ThrowIfInitialBlockDownload()
{
    if (IsInitialBlockDownload(Params().GetConsensus())) {
        throw JSONRPCError(RPC_CLIENT_IN_INITIAL_DOWNLOAD, "Error: Sending transactions is not supported during initial block download.");
    }
}

void WalletTxToJSON(const CWalletTx& wtx, UniValue& entry, const std::optional<int>& asOfHeight)
{
    int confirms = wtx.GetDepthInMainChain(asOfHeight);
    std::string status = "waiting";

    entry.pushKV("confirmations", confirms);
    if (wtx.IsCoinBase())
        entry.pushKV("generated", true);
    if (confirms > 0)
    {
        entry.pushKV("blockhash", wtx.hashBlock.GetHex());
        entry.pushKV("blockindex", wtx.nIndex);
        entry.pushKV("blocktime", mapBlockIndex[wtx.hashBlock]->GetBlockTime());
        entry.pushKV("expiryheight", (int64_t)wtx.nExpiryHeight);
        status = "mined";
    }
    else
    {
        const int height = chainActive.Height();
        if (!IsExpiredTx(wtx, height) && IsExpiringSoonTx(wtx, height + 1))
            status = "expiringsoon";
        else if (IsExpiredTx(wtx, height))
            status = "expired";
    }
    entry.pushKV("status", status);

    uint256 hash = wtx.GetHash();
    entry.pushKV("txid", hash.GetHex());
    UniValue conflicts(UniValue::VARR);
    for (const uint256& conflict : wtx.GetConflicts())
        conflicts.push_back(conflict.GetHex());
    entry.pushKV("walletconflicts", conflicts);
    entry.pushKV("time", wtx.GetTxTime());
    entry.pushKV("timereceived", (int64_t)wtx.nTimeReceived);
    for (const std::pair<string, string>& item : wtx.mapValue)
        entry.pushKV(item.first, item.second);

    if (fEnableWalletTxVJoinSplit) {
        entry.pushKV("vjoinsplit", TxJoinSplitToJSON(wtx));
    }
}

// EnsurePQRecipientPayable and EnsurePQAmountNotDust: wallet/pqrecipient.cpp (beta7 IN-8).

void EnsurePQSourceSpendable(const CTxDestination& dest)
{
    const CPQKeyID* pq = std::get_if<CPQKeyID>(&dest);
    if (!pq) return;
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    const int next = chainActive.Height() + 1;
    if (!Params().GetConsensus().NetworkUpgradeActive(next, Consensus::UPGRADE_PQREADY))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "post-quantum addresses can be spent from only once the PQREADY upgrade is active at the next block");
    if (pq->scheme == pq::SCHEME_FN_DSA_512 && !IsPQFalconActive(Params().GetConsensus(), next))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "an FN-DSA-512 (scheme 2) post-quantum address can be spent from only once Falcon is active at the next block");
    if (!pwalletMain->HavePQKey(*pq))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "From address does not belong to this node, post-quantum key not found.");
    EnsureWalletIsUnlocked();
}

UniValue getnewaddress(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableGetNewAddress || fHelp || params.size() > 2)
        throw runtime_error(
            "getnewaddress ( \"type\"|\"\" ( \"type\" ) )\n"
            + SupportedOnYcash(fEnableGetNewAddress,
                               "getnewaddress",
                               "This is the way to get a new transparent (\"p2pkh\") or\n"
                               "post-quantum (\"pq\", \"pqslh\", \"pqbonsai\") address. Unified-address accounts (z_getnewaccount,\n"
                               "z_getaddressforaccount) need NU5, which has no activation height on Ycash.") +
            "\nReturns a new transparent Ycash address.\n"
            "Payments received by this API are visible on-chain and do not otherwise\n"
            "provide privacy protections; they should only be used in circumstances \n"
            "where it is necessary to interoperate with legacy Bitcoin infrastructure.\n"

            "\nArguments (the type may come first, getnewaddress pq, or second after the empty string, getnewaddress \"\" pq):\n"
            "1. \"type\"|(dummy) (string, optional) \"p2pkh\", \"pq\", \"pqslh\" or \"pqbonsai\": the address type (see 2.), and then\n"
            "                  no second argument. Or the DEPRECATED placeholder: the empty string \"\", which may be followed by the type.\n"
            "                  Any other string is refused (\"Accounts are unsupported\"); the type names are lower case.\n"
            "2. \"type\"        (string, optional, default \"p2pkh\") \"p2pkh\", \"pq\", \"pqslh\" or \"pqbonsai\". \"pq\": a post-quantum address\n"
            "                  (sqf…/sqs… mainnet, tqf…/tqs… testnet, rqf…/rqs… regtest: f = FN-DSA-512, s = SLH-DSA; 53 characters) from the wallet's seed, FN-DSA-512 once\n"
            "                  Falcon is active at the next block, SLH-DSA-SHA2-128s before (the YED holder policy, as\n"
            "                  yed_getnewaddress \"pq\"); \"pqslh\": always SLH-DSA-SHA2-128s (larger spends, hash-based only).\n"
            "                  Needs the PQREADY upgrade active at the next block and an unlocked wallet.\n"
            "                  A post-quantum address receives plain YEC; z_sendmany and z_mergetoaddress spend it (fee by\n"
            "                  size, change back to it); z_shieldcoinbase moves its mature coinbase to Sapling; sendtoaddress\n"
            "                  and sendmany never spend it.\n"
            "                  \"pqbonsai\": a Bonsai (scheme 3) address (sqb…/tqb…/rqb…), refused while Bonsai is not usable at\n"
            "                  the next block (getblockchaininfo pqfeatures.bonsai.nextblock); \"pq\" never means Bonsai.\n"

            "\nResult:\n"
            "\"zcashaddress\"    (string) The new transparent Ycash address\n"

            "\nExamples:\n"
            + HelpExampleCli("getnewaddress", "")
            + HelpExampleCli("getnewaddress", "pq")
            + HelpExampleCli("getnewaddress", "\"\" \"pq\"")
            + HelpExampleCli("getnewaddress", "pqbonsai")
            + HelpExampleRpc("getnewaddress", "\"pq\"")
        );

    // Parse the arguments first so no key is generated on an error. The first slot is the address type (beta2
    // item 10: getnewaddress pq, as yed_getnewaddress takes its type first) or the old placeholder, which accepted
    // only "": a type name was never valid there, so no call that worked before changes meaning. Errors as
    // ycash-dd's (#164).
    std::string type = "p2pkh";
    if (params.size() > 0 && params[0].isStr() &&
        (params[0].get_str() == "p2pkh" || params[0].get_str() == "pq" || params[0].get_str() == "pqslh" ||
         params[0].get_str() == "pqbonsai")) {
        if (params.size() > 1 && !params[1].isNull())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "the address type is given first, so there is no second argument (getnewaddress pq, or getnewaddress \"\" pq)");
        type = params[0].get_str();
    } else {
        // A first string that is neither "" nor a type name, a type name in another case ("PQ") too.
        const UniValue& dummy_value = params[0];
        if (!dummy_value.isNull() && dummy_value.get_str() != "")
            throw JSONRPCError(RPC_WALLET_ACCOUNTS_UNSUPPORTED, "Accounts are unsupported; the first argument is the address type, \"p2pkh\", \"pq\", \"pqslh\" or \"pqbonsai\" (lower case), or \"\" followed by the type");
        if (params.size() > 1 && !params[1].isNull())
            type = params[1].get_str();
    }

    LOCK2(cs_main, pwalletMain->cs_wallet);

    const CChainParams& chainparams = Params();
    EnsureWalletIsBackedUp(chainparams);

    EnsureWalletIsUnlocked();

    if (type == "pq" || type == "pqslh") {
        // A plain-YEC post-quantum address (D-Q-20): the TX_PQPKH key a PQ YED address names, from the PQ key
        // chain (DerivePQSeed). Scheme by the holder policy (quantum spec A-13): Falcon once active, else SLH-DSA.
        const int next = chainActive.Height() + 1;
        if (!chainparams.GetConsensus().NetworkUpgradeActive(next, Consensus::UPGRADE_PQREADY))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "post-quantum addresses need the PQREADY upgrade active at the next block");
        const uint8_t scheme = type == "pq" && IsPQFalconActive(chainparams.GetConsensus(), next) ? pq::SCHEME_FN_DSA_512 : pq::SCHEME_SLH_DSA_SHA2_128S;
        CPQKeyID id;
        if (!pwalletMain->GetNewPQKey(scheme, id))
            throw JSONRPCError(RPC_WALLET_ERROR, "cannot derive a post-quantum key (the wallet has no seed or is locked)");
        // In the address book like a transparent address, so its receipts are not taken for change and
        // listreceivedbyaddress lists it.
        pwalletMain->SetAddressBook(id, "", "receive");
        return KeyIO(chainparams).EncodeDestination(id);
    }
    if (type == "pqbonsai") {
        // beta7 (bonsai.md §4.4): a Bonsai (scheme 3) address. "pq" never means Bonsai. Refused while Bonsai is not
        // usable at the next block (pqfeatures.bonsai.nextblock false), also on a node without Bonsai.
        const int next = chainActive.Height() + 1;
        if (!IsPQFeatureUsable(chainparams.GetConsensus(), PQFeature::BONSAI, next))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "pqbonsai-not-active: Bonsai addresses can be made only once Bonsai is usable at the next block");
        const uint8_t mode = GetBoolArg("-pqbonsaicustody", DEFAULT_PQ_BONSAI_CUSTODY) ? PQKEY2_MODE_CUSTODY : PQKEY2_MODE_REGULAR;
        CPQKeyID id;
        std::string error;
        if (!GetNewPQBonsaiKey(*pwalletMain, mode, id, error))
            throw JSONRPCError(RPC_WALLET_ERROR, error.empty() ? "cannot derive a Bonsai key" : error);
        pwalletMain->SetAddressBook(id, "", "receive");
        return KeyIO(chainparams).EncodeDestination(id);
    }
    if (type != "p2pkh")
        throw JSONRPCError(RPC_INVALID_PARAMETER, "type must be \"p2pkh\", \"pq\", \"pqslh\" or \"pqbonsai\"");

    // Generate a new key that is added to wallet
    CPubKey newKey = pwalletMain->GenerateNewKey(true);
    CKeyID keyID = newKey.GetID();

    std::string dummy_account;
    pwalletMain->SetAddressBook(keyID, dummy_account, "receive");

    KeyIO keyIO(chainparams);
    return keyIO.EncodeDestination(keyID);
}

UniValue z_converttex(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 1)
        throw runtime_error(
            "z_converttex ( \"transparentaddress\" )\n"
            "\nConverts a transparent Ycash address to a TEX address.\n"

            "\nArguments:\n"
            "1. \"transparentaddress\" (string, required) \n"

            "\nResult:\n"
            "\"texaddress\"    (string) The converted ZIP 320 (TEX) address\n"

            "\nExamples:\n"
            + HelpExampleCli("z_converttex", "\"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\"")
        );

    KeyIO keyIO(Params());
    auto decoded = keyIO.DecodePaymentAddress(params[0].get_str());
    if (!decoded.has_value()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
    }
    if (!std::holds_alternative<CKeyID>(decoded.value())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Address is not a transparent p2pkh address");
    }
    auto p2pkhKey = std::get<CKeyID>(decoded.value());

    return keyIO.EncodeTexAddress(p2pkhKey);
}

UniValue getrawchangeaddress(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableGetRawChangeAddress || fHelp || params.size() > 1)
        throw runtime_error(
            "getrawchangeaddress\n"
            + SupportedOnYcash(fEnableGetRawChangeAddress,
                               "getrawchangeaddress",
                               "Its upstream replacement needs unified-address accounts, and so\n"
                               "NU5, which has no activation height on Ycash.") +
            "\nReturns a new transparent Ycash address for receiving change.\n"
            "This is for use with raw transactions, NOT normal use. Additionally,\n"
            "the resulting address does not correspond to the \"change\" HD derivation\n"
            "path.\n"
            "\nResult:\n"
            "\"address\"    (string) The transparent address\n"
            "\nExamples:\n"
            + HelpExampleCli("getrawchangeaddress", "")
            + HelpExampleRpc("getrawchangeaddress", "")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    const CChainParams& chainparams = Params();
    EnsureWalletIsBackedUp(chainparams);

    if (!pwalletMain->IsLocked())
        pwalletMain->TopUpKeyPool();

    CReserveKey reservekey(pwalletMain);
    CPubKey vchPubKey;
    if (!reservekey.GetReservedKey(vchPubKey))
        throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");

    reservekey.KeepKey();

    CKeyID keyID = vchPubKey.GetID();

    KeyIO keyIO(chainparams);
    return keyIO.EncodeDestination(keyID);
}

static void SendMoney(const CTxDestination &address, CAmount nValue, bool fSubtractFeeFromAmount, CWalletTx& wtxNew)
{
    CAmount curBalance = pwalletMain->GetBalance(std::nullopt);

    // Check amount
    if (nValue <= 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid amount");

    if (nValue > curBalance)
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds");

    // Parse Ycash address
    CScript scriptPubKey = GetScriptForDestination(address);

    // Create and send the transaction
    CReserveKey reservekey(pwalletMain);
    CAmount nFeeRequired = -1;
    std::string strError;
    vector<CRecipient> vecSend;
    CRecipient recipient = {scriptPubKey, nValue, fSubtractFeeFromAmount};
    vecSend.push_back(recipient);
    bool fCreated;
    {
        int nChangePosRet = -1; // never used
        fCreated = pwalletMain->CreateTransaction(vecSend, wtxNew, reservekey, nFeeRequired, nChangePosRet, strError);
    }
    if (!fCreated) {
        EnsureWalletIsUnlocked();   // it locked during this call
        if (!fSubtractFeeFromAmount && nFeeRequired >= 0 && nValue + nFeeRequired > curBalance) {
            strError = strprintf("Error: Insufficient funds to pay the fee. This transaction needs to spend %s "
                                 "plus a fee of at least %s, but only %s is available",
                                 DisplayMoney(nValue),
                                 DisplayMoney(nFeeRequired),
                                 DisplayMoney(curBalance));
            throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, strError);
        } else {
            throw JSONRPCError(RPC_WALLET_ERROR, strError);
        }
    }
    CValidationState state;
    if (!pwalletMain->CommitTransaction(wtxNew, reservekey, state)) {
        strError = strprintf("Error: The transaction was rejected! Reason given: %s", state.GetRejectReason());
        throw JSONRPCError(RPC_WALLET_ERROR, strError);
    }
}

// We accept any `PrivacyPolicy` constructor name, but there is also a special
// “LegacyCompat” policy that maps to a different `PrivacyPolicy` depending on
// other aspects of the transaction. Here we use `std::nullopt` for the
// “LegacyCompat” case and resolve that when we have more context.
//
// We need to know the privacy policy before we construct the ZTXOSelector, but
// we can't determine what “LegacyCompat” maps to without knowing whether any
// UAs are involved. We break this cycle by parsing the privacy policy argument
// first, and then resolving “LegacyCompat” after parsing the rest of the
// arguments. This works because all interpretations for “LegacyCompat” have the
// same effect on ZTXOSelector construction (in that they don't include
// `AllowLinkingAccountAddresses`).
std::optional<TransactionStrategy>
ReifyPrivacyPolicy(const std::optional<PrivacyPolicy>& defaultPolicy,
                   const std::optional<std::string>& specifiedPolicy)
{
    std::optional<TransactionStrategy> strategy = std::nullopt;
    if (specifiedPolicy.has_value()) {
        auto strategyName = specifiedPolicy.value();
        if (strategyName == "LegacyCompat") {
            strategy = std::nullopt;
        } else {
            strategy = TransactionStrategy::FromString(strategyName);
            if (!strategy.has_value()) {
                throw JSONRPCError(
                    RPC_INVALID_PARAMETER,
                    strprintf("Unknown privacy policy name '%s'", strategyName));
            }
        }
    } else if (defaultPolicy.has_value()) {
        strategy = TransactionStrategy(defaultPolicy.value());
    }

    return strategy;
}

bool
InvolvesUnifiedAddress(
        const std::optional<PaymentAddress>& sender,
        const std::set<PaymentAddress>& recipients)
{
    bool hasUASender =
        sender.has_value() && std::holds_alternative<UnifiedAddress>(sender.value());
    bool hasUARecipient =
        std::find_if(recipients.begin(), recipients.end(),
                     [](const PaymentAddress& addr) {
                         return std::holds_alternative<UnifiedAddress>(addr);
                     })
        != recipients.end();

    return hasUASender || hasUARecipient;
}

// Determines which `TransactionStrategy` should be used for the “LegacyCompat”
// policy given the set of addresses involved.
PrivacyPolicy
InterpretLegacyCompat(const std::optional<PaymentAddress>& sender,
                      const std::set<PaymentAddress>& recipients)
{
    return !fEnableLegacyPrivacyStrategy || InvolvesUnifiedAddress(sender, recipients)
        ? PrivacyPolicy::FullPrivacy
        : PrivacyPolicy::AllowFullyTransparent;
}

// Provides the final `TransactionStrategy` to be used for a transaction.
TransactionStrategy
ResolveTransactionStrategy(
        const std::optional<TransactionStrategy>& maybeStrategy,
        PrivacyPolicy defaultPolicy)
{
    return maybeStrategy.value_or(TransactionStrategy(defaultPolicy));
}

UniValue SendToAddressNoWait(const UniValue& params);

UniValue sendtoaddress(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 2 || params.size() > 5)
        throw runtime_error(
            "sendtoaddress \"zcashaddress\" amount ( \"comment\" \"comment-to\" subtractfeefromamount )\n"
            "\nSend an amount to a given transparent address. The amount is interpreted as a real number\n"
            "and is rounded to the nearest 0.00000001. This API will only select funds from the transparent\n"
            "pool, and all the details of the transaction, including sender, recipient, and amount will be\n"
            "permanently visible on the public chain. THIS API PROVIDES NO PRIVACY, and should only be\n"
            "used when interoperability with legacy Bitcoin infrastructure is required.\n"
            "\nOrdinary (ECC) coins only: a post-quantum coin is spent with z_sendmany from its address, which returns the\n"
            "change to it; with too few ECC coins the call is refused, naming the post-quantum value.\n"
            + HelpRequiringPassphrase()
            + HELP_WAITS_FOR_WALLET +
            "\nArguments:\n"
            "1. \"zcashaddress\"  (string, required) The transparent Ycash address to send to.\n"
            "2. \"amount\"      (numeric, required) The amount in " + CURRENCY_UNIT + " to send. eg 0.1\n"
            "3. \"comment\"     (string, optional) A comment used to store what the transaction is for. \n"
            "                             This is not part of the transaction, just kept in your wallet.\n"
            "4. \"comment-to\"  (string, optional) A comment to store the name of the person or organization \n"
            "                             to which you're sending the transaction. This is not part of the \n"
            "                             transaction, just kept in your wallet.\n"
            "5. subtractfeefromamount  (boolean, optional, default=false) The fee will be deducted from the amount being sent.\n"
            "                             The recipient will receive less Ycash than you enter in the amount field.\n"
            "\nResult:\n"
            "\"transactionid\"  (string) The transaction id.\n"
            "\nExamples:\n"
            + HelpExampleCli("sendtoaddress", "\"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\" 0.1")
            + HelpExampleCli("sendtoaddress", "\"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\" 0.1 \"donation\" \"seans outpost\"")
            + HelpExampleCli("sendtoaddress", "\"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\" 0.1 \"\" \"\" true")
            + HelpExampleRpc("sendtoaddress", "\"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\", 0.1, \"donation\", \"seans outpost\"")
        );

    WaitForWalletBeforeSpend();
    return SendToAddressNoWait(params);
}

/** sendtoaddress without the wait, for zcbenchmark, which holds cs_main. */
UniValue SendToAddressNoWait(const UniValue& params)
{
    LOCK2(cs_main, pwalletMain->cs_wallet);

    KeyIO keyIO(Params());
    auto destStr = params[0].get_str();
    CTxDestination dest = keyIO.DecodeDestination(destStr);
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid " PACKAGE_NAME " transparent address: ") + destStr);
    }
    EnsurePQRecipientPayable(dest);

    // Amount
    CAmount nAmount = AmountFromValue(params[1]);
    if (nAmount <= 0)
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");

    // Wallet comments
    CWalletTx wtx;
    if (params.size() > 2 && !params[2].isNull() && !params[2].get_str().empty())
        wtx.mapValue["comment"] = params[2].get_str();
    if (params.size() > 3 && !params[3].isNull() && !params[3].get_str().empty())
        wtx.mapValue["to"]      = params[3].get_str();

    bool fSubtractFeeFromAmount = false;
    if (params.size() > 4)
        fSubtractFeeFromAmount = params[4].get_bool();

    EnsureWalletIsUnlocked();

    SendMoney(dest, nAmount, fSubtractFeeFromAmount, wtx);

    return wtx.GetHash().GetHex();
}

static std::optional<ReceiverType> ReceiverTypeFromString(const std::string& p)
{
    if (p == "p2pkh") {
        return ReceiverType::P2PKH;
    } else if (p == "p2sh") {
        return ReceiverType::P2SH;
    } else if (p == "sapling") {
        return ReceiverType::Sapling;
    } else if (p == "orchard") {
        return ReceiverType::Orchard;
    } else {
        return std::nullopt;
    }
}

static std::string ReceiverTypeToString(ReceiverType t)
{
    switch(t) {
        case ReceiverType::P2PKH: return "p2pkh";
        case ReceiverType::P2SH: return "p2sh";
        case ReceiverType::Sapling: return "sapling";
        case ReceiverType::Orchard: return "orchard";
    }
}

/// On failure, returns a non-empty set of the strings that don’t represent valid receiver types.
static tl::expected<std::set<ReceiverType>, std::set<std::string>>
ReceiverTypesFromJSON(const UniValue& json)
{
    assert(json.isArray());

    std::set<ReceiverType> receiverTypes;
    std::set<std::string> invalidReceivers;
    for (size_t i = 0; i < json.size(); i++) {
        const std::string& p = json[i].get_str();
        auto t = ReceiverTypeFromString(p);
        if (t.has_value()) {
            receiverTypes.insert(t.value());
        } else {
            invalidReceivers.insert(p);
        }
    }

    if (invalidReceivers.empty()) {
        return {receiverTypes};
    } else {
        return tl::make_unexpected(invalidReceivers);
    }
}

static UniValue ReceiverTypesToJSON(const std::set<ReceiverType>& receiverTypes)
{
    UniValue receiverTypesEntry(UniValue::VARR);
    for (auto t : receiverTypes) {
        receiverTypesEntry.push_back(ReceiverTypeToString(t));
    }
    return receiverTypesEntry;
}

// ---------------------------------------------------------------------------------------------------------------
// Balances and listings by address type (beta2 item 15, address plan W1.5/W2; the ycash-dd reference #162):
// helpers shared by getwalletinfo, z_gettotalbalance, listreceivedbyaddress and listaddresses. Every post-quantum
// figure is the TX_PQPKH share of the existing transparent figure next to it, counted by the same rule; the ECC
// figure is the rest (P2PKH, P2SH), computed as transparent minus post-quantum so the two always add up.
// ---------------------------------------------------------------------------------------------------------------

//! The schemes a balance split reports, all of them and in this order (an unused scheme shows zero): 1 and 2, and 3
//! where this node has Bonsai (WalletPQSchemes, beta7 IN-8 step 4).
static std::vector<uint8_t> PQBalanceSchemes() { return WalletPQSchemes(); }

std::string PQSchemeName(uint8_t scheme)
{
    switch (scheme) {
        case pq::SCHEME_SLH_DSA_SHA2_128S: return "SLH-DSA-SHA2-128s";
        case pq::SCHEME_FN_DSA_512:        return "FN-DSA-512";
        case pq::SCHEME_BONSAI:            return "Bonsai";   // bonsai.md §4.4
        default:                           return "unknown";
    }
}

//! The post-quantum scheme of a TX_PQPKH output script, or nullopt for any other script. The template is checked
//! by its bytes, as script/standard.cpp MatchPayToPQKeyHash checks it (quantum spec §2.1: 0x20 <keyHash:32>
//! OP_1|OP_2 OP_CHECKPQSIG, 35 bytes), so the balance calls pay a byte compare per output, not a Solver call.
//! A Falcon multisig output (TX_PQMULTISIG, 0x20 <policyHash:32> OP_2 OP_CHECKPQMULTISIG) is post-quantum too and
//! counts as scheme 2, FN-DSA-512, where this node has the multisig forms (beta7 MS-6a; the lead architect's ruling:
//! every signature of a multisig spend is Falcon). It is watch-only in the wallet, so it shows in a split only where
//! watch-only coins are counted.
static std::optional<uint8_t> PQSchemeOfScript(const CScript& s)
{
    if (s.size() == 35 && s[0] == 32 && (s[33] == OP_1 || s[33] == OP_2 || (s[33] == OP_3 && pq::BonsaiBuilt())) && s[34] == OP_CHECKPQSIG)
        return (uint8_t)CScript::DecodeOP_N((opcodetype)s[33]);
    if (s.size() == 35 && s[0] == 32 && s[33] == OP_2 && s[34] == OP_CHECKPQMULTISIG && PQMultisigFormsBuilt())
        return pq::SCHEME_FN_DSA_512;
    return std::nullopt;
}

//! Post-quantum amounts by scheme (index = scheme byte).
struct PQAmounts {
    CAmount byScheme[4] = {0, 0, 0, 0};
    void Add(uint8_t scheme, CAmount v) { if (scheme < 4) byScheme[scheme] += v; }
    CAmount Total() const { return byScheme[1] + byScheme[2] + byScheme[3]; }
};

//! getBalanceTaddr(std::nullopt, std::nullopt, minDepth, ignoreUnspendable) and its post-quantum part, in its one
//! AvailableCoins pass (unspent, not locked by lockunspent, mature, depth >= minDepth; watch-only too unless
//! ignoreUnspendable).
struct TransparentSplit {
    CAmount total = 0;
    PQAmounts pq;
};
static TransparentSplit AvailableTransparentSplit(int minDepth, bool ignoreUnspendable)
{
    TransparentSplit r;
    std::vector<COutput> vecOutputs;
    LOCK2(cs_main, pwalletMain->cs_wallet);
    pwalletMain->AvailableCoins(vecOutputs, std::nullopt, false, NULL, true);
    for (const COutput& out : vecOutputs) {
        if (out.nDepth < minDepth) continue;
        if (ignoreUnspendable && !out.fSpendable) continue;
        const CTxOut& txout = out.tx->vout[out.i];
        r.total += txout.nValue;
        if (auto scheme = PQSchemeOfScript(txout.scriptPubKey)) r.pq.Add(*scheme, txout.nValue);
    }
    return r;
}

//! CWallet::GetBalance(asOfHeight) and, without asOfHeight, CWallet::GetUnconfirmedTransparentBalance(), with
//! their post-quantum parts, in one pass over mapWallet (the two functions make one pass each). Same rules:
//! balance = the available credit of every transaction trusted at asOfHeight; unconfirmed = that of every
//! non-final one, or of depth 0 and not trusted. Each transaction's credit and its TX_PQPKH part are counted in
//! one fresh pass (unspent, ISMINE_SPENDABLE, as CWalletTx::GetAvailableCredit counts them, never from its cache).
struct WalletBalanceSplit {
    CAmount balance = 0, unconfirmed = 0;
    PQAmounts pqBalance, pqUnconfirmed;
};
static WalletBalanceSplit GetWalletBalanceSplit(const std::optional<int>& asOfHeight)
{
    WalletBalanceSplit r;
    LOCK2(cs_main, pwalletMain->cs_wallet);
    for (const auto& [hash, wtx] : pwalletMain->mapWallet) {
        const bool trusted = wtx.IsTrusted(asOfHeight);
        const bool unconfirmed = !asOfHeight.has_value() &&
            (!CheckFinalTx(wtx) || (!trusted && wtx.GetDepthInMainChain(std::nullopt) == 0));
        if (!trusted && !unconfirmed) continue;
        // The credit and its post-quantum part in one fresh pass, as CWalletTx::GetAvailableCredit counts the credit
        // (immature coinbase 0; unspent outputs at asOfHeight, ISMINE_SPENDABLE) but never from its cache, which
        // ignores asOfHeight and may lag a spend: the ECC part (total less PQ) can then never go negative.
        if (wtx.IsCoinBase() && wtx.GetBlocksToMaturity(asOfHeight) > 0) continue;
        CAmount credit = 0;
        PQAmounts& pq = trusted ? r.pqBalance : r.pqUnconfirmed;
        for (unsigned int i = 0; i < wtx.vout.size(); i++) {
            if (pwalletMain->IsSpent(hash, i, asOfHeight)) continue;
            const CTxOut& txout = wtx.vout[i];
            const CAmount c = pwalletMain->GetCredit(txout, ISMINE_SPENDABLE);
            credit += c;
            if (!MoneyRange(credit)) throw std::runtime_error("GetWalletBalanceSplit(): value out of range");
            if (auto scheme = PQSchemeOfScript(txout.scriptPubKey)) pq.Add(*scheme, c);
        }
        if (trusted) r.balance += credit; else r.unconfirmed += credit;
    }
    return r;
}

std::set<CScript> YedHolderScripts()
{
    std::set<CScript> out;
    yellowback::YellowbackWallet* yw = yellowback::g_yellowbackWallet;
    if (!yw || !yw->Index()) return out;
    // Review m3: the wallet's own Yellowback-locked outpoints, each looked up in the index, so the cost follows the
    // wallet's tokens rather than every token on the network. A token whose lock was removed (yed_unlockcoin) is not
    // marked until the next reconciliation locks it again.
    const std::set<COutPoint> locked = yw->Locked();
    LOCK(yw->Wallet()->cs_wallet);          // lock order (N25): cs_wallet before cs_yellowback
    LOCK(yw->Index()->cs_yellowback);
    if (!yw->Index()->IsHealthy()) return out;
    yellowback::State st(yw->Index()->View());
    for (const COutPoint& o : locked) {
        std::optional<yellowback::TokenRecord> t = st.GetToken(o);
        if (t.has_value() && yw->IsMineScript(t->scriptPubKey)) out.insert(t->scriptPubKey);
    }
    return out;
}

//! Adds "pqscheme" (number) and "pqschemename" to an object that names a post-quantum address.
static void PushPQScheme(UniValue& obj, uint8_t scheme)
{
    obj.pushKV("pqscheme", (int)scheme);
    obj.pushKV("pqschemename", PQSchemeName(scheme));
}

//! The post-quantum keys of this wallet that received coins (spendable or watch-only), from its transactions: a
//! wallet restored from its seed finds its PQ keys by rescan but does not put them in the address book.
static std::set<CPQKeyID> PQKeysThatReceived()
{
    std::set<CPQKeyID> r;
    for (const auto& [hash, wtx] : pwalletMain->mapWallet) {
        for (const CTxOut& txout : wtx.vout) {
            if (!PQSchemeOfScript(txout.scriptPubKey)) continue;
            CTxDestination dest;
            if (!ExtractDestination(txout.scriptPubKey, dest)) continue;
            const CPQKeyID* id = std::get_if<CPQKeyID>(&dest);
            if (id && pwalletMain->IsMine(txout) != ISMINE_NO) r.insert(*id);
        }
    }
    return r;
}

// ------------------------------------------- end of the by-type helpers -------------------------------------------

UniValue listaddresses(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp)
        throw runtime_error(
            "listaddresses\n"
            "\nLists the addresses managed by this wallet by source, including \n"
            "those generated from randomness by this wallet, Sapling addresses \n"
            "generated from the legacy HD seed, imported watchonly transparent \n"
            "addresses, shielded addresses tracked using imported viewing keys, \n"
            "and addresses derived from the wallet's mnemonic seed for releases \n"
            "version 4.7.0 and above. \n"
            "\nREMINDER: It is recommended that you back up your wallet.dat file \n"
            "regularly. If your wallet was created using zcashd version 4.7.0 \n"
            "or later and you have not imported externally produced keys, it only \n"
            "necessary to have backed up the wallet's emergency recovery phrase.\n"
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"source\": \"imported|imported_watchonly|legacy_random|legacy_seed|mnemonic_seed\"\n"
            "    \"transparent\": {\n"
            "      \"addresses\": [\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\", ...],\n"
            "      \"changeAddresses\": [\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\", ...]\n"
            "    },\n"
            "    \"sprout\": {\n"
            "      \"addresses\": [\"ys1s7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlkngh9slya\", ...]\n"
            "    },\n"
            "    \"sapling\": [ -- each element in this list represents a set of diversified addresses derived from a single IVK. \n"
            "      {\n"
            "        \"zip32KeyPath\": \"m/32'/133'/0'\", -- optional field, not present for imported/watchonly sources,\n"
            "        \"addresses\": [\n"
            "          \"ys1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlknghgfflq\",\n"
            "          ...\n"
            "        ]\n"
            "      },\n"
            "      ...\n"
            "    ],\n"
            "    \"pq\": [ -- post-quantum addresses (sources mnemonic_seed, imported and imported_watchonly only): those\n"
            "              in the address book (getnewaddress \"\" \"pq\" / \"pqslh\") and every one of this wallet that received coins\n"
            "      {\n"
            "        \"address\": \"...\",\n"
            "        \"pqscheme\": n,              (numeric) 1 = SLH-DSA-SHA2-128s, 2 = FN-DSA-512\n"
            "        \"pqschemename\": \"name\",     (string) \"SLH-DSA-SHA2-128s\" or \"FN-DSA-512\"\n"
            "        \"yed_holder\": true          (boolean) Where Yellowback is live, present only on a YED holder key: the\n"
            "                                    Yellowback index holds a YED token of this wallet at this address\n"
            "        \"cosignerkey\": true         (boolean) Present only on a Falcon multisig co-signer key (pqmultisig_newkey)\n"
            "                                    that received coins: spendable as any post-quantum coin; use another\n"
            "                                    address for payments\n"
            "      },\n"
            "      ...\n"
            "    ],\n"
            "    \"unified\": [ -- each element in this list represents a set of diversified Unified Addresses derived from a single UFVK.\n"
            "      {\n"
            "        \"account\": 0,\n"
            "        \"seedfp\": \"hexstring\",\n"
            "        \"addresses\": [\n"
            "          {\n"
            "            \"diversifier_index\": 0,\n"
            "            \"receiver_types\": [\n"
            "              \"sapling\",\n"
            "               ...\n"
            "            ],\n"
            "            \"address\": \"...\"\n"
            "          },\n"
            "          ...\n"
            "        ]\n"
            "      },\n"
            "      ...\n"
            "    ],\n"
            "    ...\n"
            "  },\n"
            "  ...\n"
            "]"
            "\nIn the case that a source does not have addresses for a value pool, the key\n"
            "associated with that pool will be absent.\n"
            "\nExamples:\n"
            + HelpExampleCli("listaddresses", "")
            + HelpExampleRpc("listaddresses", "")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    KeyIO keyIO(Params());

    UniValue ret(UniValue::VARR);

    // Split transparent addresses into several categories:
    // - Generated randomly.
    // - Imported
    // - Imported watchonly.
    // - Derived from mnemonic seed.
    std::set<CTxDestination> t_generated_dests;
    std::set<CTxDestination> t_generated_change_dests;
    std::set<CTxDestination> t_mnemonic_dests;
    std::set<CTxDestination> t_mnemonic_change_dests;
    std::set<CTxDestination> t_imported_dests;
    std::set<CTxDestination> t_watchonly_dests;

    auto GetSourceForDestination = match {
        [&](const CKeyID& addr) -> std::optional<PaymentAddressSource> {
            return GetSourceForPaymentAddress(pwalletMain)(addr);
        },
        [&](const CScriptID& addr) -> std::optional<PaymentAddressSource> {
            return GetSourceForPaymentAddress(pwalletMain)(addr);
        },
        [&](const CNoDestination& addr) -> std::optional<PaymentAddressSource> {
            return std::nullopt;
        },
        // Post-quantum keys are listed in their own "pq" array (beta2 item 15, decision D-1 reverses quantum spec
        // A-15), collected below, not as transparent addresses.
        [&](const CPQKeyID&) -> std::optional<PaymentAddressSource> {
            return std::nullopt;
        },
        [&](const CPQMultisigID&) -> std::optional<PaymentAddressSource> {
            return std::nullopt;
        },
    };

    // Post-quantum addresses (beta2 item 15): those of the address book (getnewaddress "" "pq"/"pqslh", a YED
    // holder's plain-YEC form, an imported key or watched address) and every PQ key of this wallet that received
    // coins (a seed restore finds those by rescan but does not file them). Not the unissued lookahead keys.
    std::set<CPQKeyID> pqDests = PQKeysThatReceived();

    // Get the CTxDestination values for all the entries in the transparent address book.
    // This will include any address that has been generated by this wallet.
    for (const std::pair<CTxDestination, CAddressBookData>& item : pwalletMain->mapAddressBook) {
        if (const CPQKeyID* pq = std::get_if<CPQKeyID>(&item.first)) {
            pqDests.insert(*pq);
            continue;
        }
        std::optional<PaymentAddressSource> source = std::visit(GetSourceForDestination, item.first);
        if (source.has_value()) {
            switch (source.value()) {
                case PaymentAddressSource::Random:
                    t_generated_dests.insert(item.first);
                    break;
                case PaymentAddressSource::Imported:
                    t_imported_dests.insert(item.first);
                    break;
                case PaymentAddressSource::ImportedWatchOnly:
                    t_watchonly_dests.insert(item.first);
                    break;
                case PaymentAddressSource::MnemonicHDSeed:
                    t_mnemonic_dests.insert(item.first);
                    break;
                default:
                    // Not going to be in the address book.
                    assert(false);
            }
        }
    }

    // Ensure we have every address that holds a balance. While this is likely to be redundant
    // with respect to the entries in the address book for addresses generated by this wallet,
    // there is not a guarantee that an externally generated address (such as one associated with
    // a future unified incoming viewing key) will have been added to the address book.
    for (const std::pair<CTxDestination, CAmount>& item : pwalletMain->GetAddressBalances(std::nullopt)) {
        if (t_generated_dests.count(item.first) == 0 &&
            t_mnemonic_dests.count(item.first) == 0 &&
            t_imported_dests.count(item.first) == 0 &&
            t_watchonly_dests.count(item.first) == 0)
        {
            std::optional<PaymentAddressSource> source = std::visit(GetSourceForDestination, item.first);
            if (source.has_value()) {
                switch (source.value()) {
                    case PaymentAddressSource::Random:
                        t_generated_change_dests.insert(item.first);
                        break;
                    case PaymentAddressSource::MnemonicHDSeed:
                        t_mnemonic_change_dests.insert(item.first);
                        break;
                    default:
                        // assume that if we didn't add the address to the addrbook
                        // that it's a change address. Ideally we'd have a better way
                        // of checking this by exploring the transaction graph;
                        break;
                }
            }
        }
    }

    /// sprout addresses
    std::set<libzcash::SproutPaymentAddress> sproutAddresses;
    pwalletMain->GetSproutPaymentAddresses(sproutAddresses);

    /// sapling addresses
    std::set<libzcash::SaplingPaymentAddress> saplingAddresses;
    pwalletMain->GetSaplingPaymentAddresses(saplingAddresses);

    /// post-quantum addresses, by source: a key of this wallet's own seed (it has an HD index) is mnemonic_seed, a
    /// key from elsewhere (z_importpqkey / importwallet store it without an index) is imported, an address watched
    /// without its key (importaddress) is imported_watchonly. Each is {"address", "pqscheme", "pqschemename"}.
    UniValue pq_mnemonic(UniValue::VARR), pq_imported(UniValue::VARR), pq_watchonly(UniValue::VARR);
    const std::set<CScript> yedHolders = YedHolderScripts();
    for (const CPQKeyID& id : pqDests) {
        UniValue* target = nullptr;
        std::vector<unsigned char> pk;
        uint32_t index;
        CPQKey2Meta meta2;
        bool fCosigner = false;
        if (pwalletMain->GetPQKeyInfo(id, pk, index)) {
            target = index != CPQKey::PQ_INDEX_NONE ? &pq_mnemonic : &pq_imported;
        } else if (pwalletMain->GetPQKey2Meta(id, meta2) && meta2.role == PQKEY2_ROLE_COSIGNER) {
            // beta7 MS-6a: someone paid the sqf… address of a co-signer key (multisig spec 4.1): a plain post-quantum
            // balance of this wallet, marked as a co-signer key.
            target = meta2.index != CPQKey::PQ_INDEX_NONE ? &pq_mnemonic : &pq_imported;
            fCosigner = true;
        } else if (::IsMine(*pwalletMain, GetScriptForDestination(id)) & ISMINE_WATCH_ONLY) {
            target = &pq_watchonly;
        }
        if (!target) continue;   // an address-book entry this wallet neither holds nor watches
        UniValue pqEntry(UniValue::VOBJ);
        pqEntry.pushKV("address", keyIO.EncodeDestination(id));
        PushPQScheme(pqEntry, id.scheme);
        if (fCosigner)
            pqEntry.pushKV("cosignerkey", true);   // use another address for payments
        if (yedHolders.count(GetScriptForDestination(id)))
            pqEntry.pushKV("yed_holder", true);   // beta2: a YED holder key (the Yellowback index holds a token of this wallet at it)
        target->push_back(std::move(pqEntry));
    }
    auto add_pq = [](UniValue& pqAddrs, UniValue& entry) {
        if (pqAddrs.empty()) return false;
        entry.pushKV("pq", std::move(pqAddrs));
        return true;
    };

    // legacy_random source
    {
        // Add legacy randomly generated address records to the result.
        // This includes transparent addresses generated by the wallet via
        // the keypool and Sprout addresses for which we have the
        // spending key.
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("source", "legacy_random");
        bool hasData = false;

        UniValue random_t(UniValue::VOBJ);

        if (!t_generated_dests.empty()) {
            UniValue random_t_addrs(UniValue::VARR);
            random_t_addrs.reserve(t_generated_dests.size());
            for (const CTxDestination& dest : t_generated_dests) {
                random_t_addrs.push_back(keyIO.EncodeDestination(dest));
            }
            random_t.pushKV("addresses", std::move(random_t_addrs));
            hasData = true;
        }

        if (!t_generated_change_dests.empty()) {
            UniValue random_t_change_addrs(UniValue::VARR);
            random_t_change_addrs.reserve(t_generated_change_dests.size());
            for (const CTxDestination& dest : t_generated_change_dests) {
                random_t_change_addrs.push_back(keyIO.EncodeDestination(dest));
            }
            random_t.pushKV("changeAddresses", std::move(random_t_change_addrs));
            hasData = true;
        }

        if (!t_generated_dests.empty() || !t_generated_change_dests.empty()) {
            entry.pushKV("transparent", std::move(random_t));
        }

        if (!sproutAddresses.empty()) {
            UniValue random_sprout_addrs(UniValue::VARR);
            random_sprout_addrs.reserve(sproutAddresses.size());
            for (const SproutPaymentAddress& addr : sproutAddresses) {
                if (pwalletMain->HaveSproutSpendingKey(addr)) {
                    random_sprout_addrs.push_back(keyIO.EncodePaymentAddress(addr));
                }
            }

            UniValue random_sprout(UniValue::VOBJ);
            random_sprout.pushKV("addresses", std::move(random_sprout_addrs));

            entry.pushKV("sprout", std::move(random_sprout));
            hasData = true;
        }

        if (hasData) {
            ret.push_back(std::move(entry));
        }
    }

    // Inner function that groups Sapling addresses by IVK for use in all sources
    // that can contain Sapling addresses. Sapling components of unified addresses,
    // i.e. those that are associated with account IDs that are not the legacy account,
    // will not be included in the entry.
    auto add_sapling = [&](
            const std::set<SaplingPaymentAddress>& addrs,
            const PaymentAddressSource source,
            UniValue& entry
            ) {
        bool hasData = false;

        std::map<SaplingIncomingViewingKey, std::vector<SaplingPaymentAddress>> ivkAddrs;
        for (const SaplingPaymentAddress& addr : addrs) {
            if (GetSourceForPaymentAddress(pwalletMain)(addr) == source) {
                SaplingIncomingViewingKey ivkRet;
                if (pwalletMain->GetSaplingIncomingViewingKey(addr, ivkRet)) {
                    // Do not include any address that is associated with a unified key.
                    if (!pwalletMain->GetUFVKMetadataForReceiver(addr).has_value()) {
                        ivkAddrs[ivkRet].push_back(addr);
                    }
                }
            }
        }

        {
            UniValue ivk_groups(UniValue::VARR);
            ivk_groups.reserve(ivkAddrs.size());
            for (const auto& [ivk, addrs] : ivkAddrs) {
                UniValue sapling_addrs(UniValue::VARR);
                sapling_addrs.reserve(addrs.size());
                for (const SaplingPaymentAddress& addr : addrs) {
                    sapling_addrs.push_back(keyIO.EncodePaymentAddress(addr));
                }

                UniValue sapling_obj(UniValue::VOBJ);

                if (source == PaymentAddressSource::LegacyHDSeed || source == PaymentAddressSource::MnemonicHDSeed) {
                    std::string hdKeyPath = pwalletMain->mapSaplingZKeyMetadata[ivk].hdKeypath;
                    if (hdKeyPath != "") {
                        sapling_obj.pushKV("zip32KeyPath", hdKeyPath);
                    }
                }

                sapling_obj.pushKV("addresses", std::move(sapling_addrs));

                ivk_groups.push_back(std::move(sapling_obj));
            }

            if (!ivk_groups.empty()) {
                entry.pushKV("sapling", std::move(ivk_groups));
                hasData = true;
            }
        }

        return hasData;
    };

    /// imported source
    {
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("source", "imported");

        bool hasData = false;

        if (!t_imported_dests.empty()) {
            UniValue t_imported_addrs(UniValue::VARR);
            t_imported_addrs.reserve(t_imported_dests.size());
            for (const CTxDestination& dest: t_imported_dests) {
                t_imported_addrs.push_back(keyIO.EncodeDestination(dest));
            }

            UniValue imported_t(UniValue::VOBJ);
            imported_t.pushKV("addresses", std::move(t_imported_addrs));

            entry.pushKV("transparent", std::move(imported_t));
            hasData = true;
        }

        {
            UniValue imported_sprout_addrs(UniValue::VARR);
            for (const SproutPaymentAddress& addr : sproutAddresses) {
                if (GetSourceForPaymentAddress(pwalletMain)(addr) == PaymentAddressSource::Imported) {
                    imported_sprout_addrs.push_back(keyIO.EncodePaymentAddress(addr));
                }
            }

            if (!imported_sprout_addrs.empty()) {
                UniValue imported_sprout(UniValue::VOBJ);
                imported_sprout.pushKV("addresses", std::move(imported_sprout_addrs));
                entry.pushKV("sprout", std::move(imported_sprout));
                hasData = true;
            }
        }

        hasData |= add_sapling(saplingAddresses, PaymentAddressSource::Imported, entry);
        hasData |= add_pq(pq_imported, entry);

        if (hasData) {
            ret.push_back(std::move(entry));
        }
    }

    /// imported_watchonly source
    {
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("source", "imported_watchonly");
        bool hasData = false;

        if (!t_watchonly_dests.empty()) {
            UniValue watchonly_t_addrs(UniValue::VARR);
            watchonly_t_addrs.reserve(t_watchonly_dests.size());
            for (const CTxDestination& dest: t_watchonly_dests) {
                watchonly_t_addrs.push_back(keyIO.EncodeDestination(dest));
            }

            UniValue watchonly_t(UniValue::VOBJ);
            watchonly_t.pushKV("addresses", std::move(watchonly_t_addrs));

            entry.pushKV("transparent", std::move(watchonly_t));
            hasData = true;
        }

        {
            UniValue watchonly_sprout_addrs(UniValue::VARR);
            for (const SproutPaymentAddress& addr : sproutAddresses) {
                if (GetSourceForPaymentAddress(pwalletMain)(addr) == PaymentAddressSource::ImportedWatchOnly) {
                    watchonly_sprout_addrs.push_back(keyIO.EncodePaymentAddress(addr));
                }
            }

            if (!watchonly_sprout_addrs.empty()) {
                UniValue watchonly_sprout(UniValue::VOBJ);
                watchonly_sprout.pushKV("addresses", std::move(watchonly_sprout_addrs));
                entry.pushKV("sprout", std::move(watchonly_sprout));
                hasData = true;
            }
        }

        hasData |= add_sapling(saplingAddresses, PaymentAddressSource::ImportedWatchOnly, entry);
        hasData |= add_pq(pq_watchonly, entry);

        if (hasData) {
            ret.push_back(std::move(entry));
        }
    }

    /// legacy_hdseed source
    {
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("source", "legacy_hdseed");

        bool hasData = add_sapling(saplingAddresses, PaymentAddressSource::LegacyHDSeed, entry);
        if (hasData) {
            ret.push_back(std::move(entry));
        }
    }

    // mnemonic seed source
    {
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("source", "mnemonic_seed");
        bool hasData = false;

        UniValue mnemonic_transparent(UniValue::VOBJ);

        if (!t_mnemonic_dests.empty()) {
            UniValue mnemonic_taddrs(UniValue::VARR);
            mnemonic_taddrs.reserve(t_mnemonic_dests.size());
            for (const CTxDestination& dest : t_mnemonic_dests) {
                mnemonic_taddrs.push_back(keyIO.EncodeDestination(dest));
            }
            mnemonic_transparent.pushKV("addresses", std::move(mnemonic_taddrs));
            hasData = true;
        }

        if (!t_mnemonic_change_dests.empty()) {
            UniValue mnemonic_change_taddrs(UniValue::VARR);
            mnemonic_change_taddrs.reserve(t_mnemonic_change_dests.size());
            for (const CTxDestination& dest : t_mnemonic_change_dests) {
                mnemonic_change_taddrs.push_back(keyIO.EncodeDestination(dest));
            }
            mnemonic_transparent.pushKV("changeAddresses", std::move(mnemonic_change_taddrs));
            hasData = true;
        }

        if (!t_mnemonic_dests.empty() || !t_mnemonic_change_dests.empty()) {
            entry.pushKV("transparent", std::move(mnemonic_transparent));
        }

        // sapling
        hasData |= add_sapling(saplingAddresses, PaymentAddressSource::MnemonicHDSeed, entry);
        hasData |= add_pq(pq_mnemonic, entry);

        // unified
        // here, we want to use the information in mapUfvkAddressMetadata to report all the unified addresses
        UniValue unified_groups(UniValue::VARR);
        auto hdChain = pwalletMain->GetMnemonicHDChain();
        for (const auto& [ufvkid, addrmeta] : pwalletMain->mapUfvkAddressMetadata) {
            auto account = pwalletMain->GetUnifiedAccountId(ufvkid);
            if (account.has_value() && hdChain.has_value()) {
                // double-check that the ufvkid we get from address metadata is actually
                // associated with the mnemonic HD chain
                auto ufvkCheck = pwalletMain->mapUnifiedAccountKeys.find(
                    std::make_pair(hdChain.value().GetSeedFingerprint(), account.value())
                );
                if (ufvkCheck != pwalletMain->mapUnifiedAccountKeys.end() && ufvkCheck->second == ufvkid) {
                    UniValue unified_group(UniValue::VOBJ);
                    unified_group.pushKV("account", uint64_t(account.value()));
                    unified_group.pushKV("seedfp", hdChain.value().GetSeedFingerprint().GetHex());

                    UniValue unified_addrs(UniValue::VARR);
                    auto ufvk = pwalletMain->GetUnifiedFullViewingKey(ufvkid).value();
                    for (const auto& [j, receiverTypes] : addrmeta.GetKnownReceiverSetsByDiversifierIndex()) {
                        // We know we can use std::get here safely because we previously
                        // generated a valid address for this diversifier & set of
                        // receiver types.
                        UniValue addrEntry(UniValue::VOBJ);
                        auto addr = std::get<std::pair<libzcash::UnifiedAddress, diversifier_index_t>>(
                            ufvk.Address(j, receiverTypes)
                        );
                        {
                            UniValue jVal;
                            jVal.setNumStr(ArbitraryIntStr(std::vector(j.begin(), j.end())));
                            addrEntry.pushKV("diversifier_index", std::move(jVal));
                        }
                        addrEntry.pushKV("receiver_types", ReceiverTypesToJSON(receiverTypes));
                        addrEntry.pushKV("address", keyIO.EncodePaymentAddress(addr.first));
                        unified_addrs.push_back(std::move(addrEntry));
                    }
                    unified_group.pushKV("addresses", std::move(unified_addrs));
                    unified_groups.push_back(std::move(unified_group));
                }
            }
        }

        if (!unified_groups.empty()) {
            entry.pushKV("unified", std::move(unified_groups));
            hasData = true;
        }

        if (hasData) {
            ret.push_back(std::move(entry));
        };
    }

    return ret;
}

UniValue listaddressgroupings(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 1)
        throw runtime_error(
            "listaddressgroupings ( asOfHeight )\n"
            "\nLists groups of transparent addresses which have had their common ownership\n"
            "made public by common use as inputs or as the resulting change in past transactions.\n"
            "\nArguments:\n"
            "1. " + asOfHeightMessage(false) +
            "\nResult:\n"
            "[\n"
            "  [\n"
            "    [\n"
            "      \"ycashaddress\",     (string) The Ycash address\n"
            "      amount,                 (numeric) The amount in " + CURRENCY_UNIT + "\n"
            "    ]\n"
            "    ,...\n"
            "  ]\n"
            "  ,...\n"
            "]\n"
            "\nBitcoin compatibility:\n"
            "The zero-argument form is compatible."
            "\nExamples:\n"
            + HelpExampleCli("listaddressgroupings", "")
            + HelpExampleRpc("listaddressgroupings", "")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    auto asOfHeight = parseAsOfHeight(params, 0);

    KeyIO keyIO(Params());
    UniValue jsonGroupings(UniValue::VARR);
    std::map<CTxDestination, CAmount> balances = pwalletMain->GetAddressBalances(asOfHeight);
    for (const std::set<CTxDestination>& grouping : pwalletMain->GetAddressGroupings()) {
        UniValue jsonGrouping(UniValue::VARR);
        for (const CTxDestination& address : grouping)
        {
            UniValue addressInfo(UniValue::VARR);
            addressInfo.push_back(keyIO.EncodeDestination(address));
            addressInfo.push_back(ValueFromAmount(balances[address]));
            {
                if (pwalletMain->mapAddressBook.find(address) != pwalletMain->mapAddressBook.end()) {
                    addressInfo.push_back(pwalletMain->mapAddressBook.find(address)->second.name);
                }
            }
            jsonGrouping.push_back(addressInfo);
        }
        jsonGroupings.push_back(jsonGrouping);
    }
    return jsonGroupings;
}

UniValue signmessage(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() != 2)
        throw runtime_error(
            "signmessage \"t-addr\" \"message\"\n"
            "\nSign a message with the private key of a t-addr"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. \"t-addr\"  (string, required) The transparent address to use to look up the private key.\n"
            "   that will be used to sign the message.\n"
            "2. \"message\" (string, required) The message to create a signature of.\n"
            "\nResult:\n"
            "\"signature\"  (string) The signature of the message encoded in base 64\n"
            "\nExamples:\n"
            "\nUnlock the wallet for 30 seconds\n"
            + HelpExampleCli("walletpassphrase", "\"mypassphrase\" 30") +
            "\nCreate the signature\n"
            + HelpExampleCli("signmessage", "\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\" \"my message\"") +
            "\nVerify the signature\n"
            + HelpExampleCli("verifymessage", "\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\" \"signature\" \"my message\"") +
            "\nAs json rpc\n"
            + HelpExampleRpc("signmessage", "\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\", \"my message\"")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    EnsureWalletIsUnlocked();

    string strAddress = params[0].get_str();
    string strMessage = params[1].get_str();

    KeyIO keyIO(Params());
    CTxDestination dest = keyIO.DecodeDestination(strAddress);
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid " PACKAGE_NAME " transparent address: ") + strAddress);
    }

    const CKeyID *keyID = std::get_if<CKeyID>(&dest);
    if (!keyID) {
        throw JSONRPCError(RPC_TYPE_ERROR, "Address does not refer to key");
    }

    CKey key;
    if (!pwalletMain->GetKey(*keyID, key)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Private key not available");
    }

    CHashWriter ss(SER_GETHASH, 0);
    ss << strMessageMagic;
    ss << strMessage;

    vector<unsigned char> vchSig;
    if (!key.SignCompact(ss.GetHash(), vchSig))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Sign failed");

    return EncodeBase64(&vchSig[0], vchSig.size());
}

UniValue getreceivedbyaddress(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 1 || params.size() > 4)
        throw runtime_error(
            "getreceivedbyaddress \"zcashaddress\" ( minconf inZat asOfHeight )\n"
            "\nReturns the total amount received by the given transparent Ycash address in transactions with at least minconf confirmations.\n"
            "\nArguments:\n"
            "1. \"zcashaddress\"  (string, required) The Ycash address for transactions.\n"
            "2. minconf         (numeric, optional, default=1) Only include transactions confirmed at least this many times.\n"
            "3. inZat           (bool, optional, default=false) Get the result amount in " + MINOR_CURRENCY_UNIT + " (as an integer).\n"
            "4. " + asOfHeightMessage(true) +
            "\nResult:\n"
            "amount   (numeric) The total amount in " + CURRENCY_UNIT + "(or " + MINOR_CURRENCY_UNIT + " if inZat is true) received at this address.\n"
            "\nBitcoin compatibility:\n"
            "Compatible with up to two arguments."
            "\nExamples:\n"
            "\nThe amount from transactions with at least 1 confirmation\n"
            + HelpExampleCli("getreceivedbyaddress", "\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\"") +
            "\nThe amount including unconfirmed transactions, zero confirmations\n"
            + HelpExampleCli("getreceivedbyaddress", "\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\" 0") +
            "\nThe amount with at least 6 confirmations, very safe\n"
            + HelpExampleCli("getreceivedbyaddress", "\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\" 6") +
            "\nAs a JSON RPC call\n"
            + HelpExampleRpc("getreceivedbyaddress", "\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\", 6")
       );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    KeyIO keyIO(Params());
    // Bitcoin address
    auto destStr = params[0].get_str();
    CTxDestination dest = keyIO.DecodeDestination(destStr);
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid " PACKAGE_NAME " transparent address: ") + destStr);
    }
    CScript scriptPubKey = GetScriptForDestination(dest);
    if (!IsMine(*pwalletMain, scriptPubKey)) {
        return ValueFromAmount(0);
    }

    auto asOfHeight = parseAsOfHeight(params, 3);

    // Minimum confirmations
    int nMinDepth = parseMinconf(1, params, 1, asOfHeight);

    // Tally
    CAmount nAmount = 0;
    for (map<uint256, CWalletTx>::iterator it = pwalletMain->mapWallet.begin(); it != pwalletMain->mapWallet.end(); ++it)
    {
        const CWalletTx& wtx = (*it).second;
        if (wtx.IsCoinBase() || !CheckFinalTx(wtx))
            continue;

        for (const CTxOut& txout : wtx.vout)
            if (txout.scriptPubKey == scriptPubKey)
                if (wtx.GetDepthInMainChain(asOfHeight) >= nMinDepth)
                    nAmount += txout.nValue;
    }

    // inZat
    if (params.size() > 2 && params[2].get_bool()) {
        return nAmount;
    }

    return ValueFromAmount(nAmount);
}

UniValue getbalance(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 5)
        throw runtime_error(
            "getbalance ( \"(dummy)\" minconf includeWatchonly inZat asOfHeight )\n"
            "\nReturns the wallet's available transparent balance. This total\n"
            "currently includes transparent balances associated with unified\n"
            "accounts. Prefer to use `z_getbalanceforaccount` instead.\n"
            "\nArguments:\n"
            "1. (dummy)          (string, optional) Remains for backward compatibility. Must be excluded or set to \"*\" or \"\".\n"
            "2. minconf          (numeric, optional, default=0) Only include transactions confirmed at least this many times.\n"
            "3. includeWatchonly (bool, optional, default=false) Also include balance in watchonly addresses (see 'importaddress')\n"
            "4. inZat            (bool, optional, default=false) Get the result amount in " + MINOR_CURRENCY_UNIT + " (as an integer).\n"
            "5. " + asOfHeightMessage(true) +
            "\nWith asOfHeight each transaction's credit is counted afresh at that height (no cached value is read or\n"
            "written), as getwalletinfo asOfHeight counts it.\n"
            "\nResult:\n"
            "amount              (numeric) The total amount in " + CURRENCY_UNIT + "(or " + MINOR_CURRENCY_UNIT + " if inZat is true) received.\n"
            "\nBitcoin compatibility:\n"
            "Compatible with up to three arguments."
            "\nExamples:\n"
            "\nThe total amount in the wallet\n"
            + HelpExampleCli("getbalance", "*") +
            "\nThe total amount in the wallet at least 5 blocks confirmed\n"
            + HelpExampleCli("getbalance", "\"*\" 6") +
            "\nAs a JSON RPC call\n"
            + HelpExampleRpc("getbalance", "\"*\", 6")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    const UniValue& dummy_value = params[0];
    if (!dummy_value.isNull() && dummy_value.get_str() != "*" && dummy_value.get_str() != "") {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "dummy first argument must be excluded or set to \"*\" or \"\".");
    }

    auto asOfHeight = parseAsOfHeight(params, 4);

    int min_depth = parseMinconf(0, params, 1, asOfHeight);

    isminefilter filter = ISMINE_SPENDABLE;
    if (!params[2].isNull() && params[2].get_bool()) {
        filter = filter | ISMINE_WATCH_ONLY;
    }

    CAmount nBalance = pwalletMain->GetBalance(asOfHeight, filter, min_depth);
    if (!params[3].isNull() && params[3].get_bool()) {
        return nBalance;
    } else {
        return ValueFromAmount(nBalance);
    }
}

// ---------------------------------------------------------------------------
// Legacy Bitcoin-Core-style accounts API (single-bucket emulation).
//
// Upstream Zcash removed the accounts API around v2.0 in favor of the unified-
// address account model. Ycash keeps these RPCs callable for closed-source
// exchange and explorer software that was integrated against the 2018-era
// ycashd API and cannot be expected to update on a schedule.
//
// Emulation rules:
//   - "" is the only valid account name; it represents the entire wallet.
//   - Any non-empty account name is either rejected with an error or returns
//     an empty/zero result, depending on whether silently-empty is plausible.
//   - "move" has no honest single-bucket implementation (it transfers balance
//     between two accounts) so it always errors.
//
// All nine RPCs are gated behind `-allowdeprecated=accounts`, which is on by
// default per DEFAULT_ALLOW_DEPRECATED.
// ---------------------------------------------------------------------------

// The help note of the nine legacy account RPCs (SupportedOnYcash, src/deprecation.h).
static const std::string LEGACY_ACCOUNTS_NOTE =
    "A compatibility shim for integrations written against the\n"
    "2018-era ycashd API: only the default account \"\" exists.";

static void RequireDefaultAccount(const std::string& strAccount)
{
    if (!strAccount.empty()) {
        throw JSONRPCError(RPC_WALLET_ACCOUNTS_UNSUPPORTED,
                           "Only the default account (\"\") is supported. The legacy "
                           "accounts API is provided as a compatibility shim and does "
                           "not maintain separate per-account balances.");
    }
}

// Sum amounts received by any wallet-owned transparent destination, with the
// given minimum confirmation depth. Used by getreceivedbyaccount "" and the
// total in listaccounts / listreceivedbyaccount.
static CAmount GetReceivedByWallet(int nMinDepth)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);

    std::optional<int> asOfHeight = std::nullopt;
    CAmount nTotal = 0;
    for (const auto& [hash, wtx] : pwalletMain->mapWallet) {
        if (wtx.IsCoinBase() || !CheckFinalTx(wtx))
            continue;
        if (wtx.GetDepthInMainChain(asOfHeight) < nMinDepth)
            continue;
        for (const CTxOut& txout : wtx.vout) {
            if (IsMine(*pwalletMain, txout.scriptPubKey))
                nTotal += txout.nValue;
        }
    }
    return nTotal;
}

UniValue getaccount(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableLegacyAccounts || fHelp || params.size() != 1)
        throw runtime_error(
            "getaccount \"ycashaddress\"\n"
            + SupportedOnYcash(fEnableLegacyAccounts, "getaccount", LEGACY_ACCOUNTS_NOTE) +
            "\nReturns the label associated with the given address (legacy \"account\"\n"
            "is just the address label). Returns the label if one is set, otherwise\n"
            "an empty string. NOTE: \"\" does NOT mean the wallet owns the address --\n"
            "a valid address the wallet does not own also returns \"\". Use\n"
            "validateaddress / getaddressesbyaccount to check ownership.\n"
            "\nArguments:\n"
            "1. \"ycashaddress\"  (string, required) The Ycash address for label lookup.\n"
            "\nResult:\n"
            "\"accountname\"        (string) the address label, or \"\" if none.\n"
            "\nExamples:\n"
            + HelpExampleCli("getaccount", "\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\"")
            + HelpExampleRpc("getaccount", "\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\"")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    KeyIO keyIO(Params());
    CTxDestination dest = keyIO.DecodeDestination(params[0].get_str());
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Ycash address");
    }

    std::string strAccount;
    std::map<CTxDestination, CAddressBookData>::iterator mi = pwalletMain->mapAddressBook.find(dest);
    if (mi != pwalletMain->mapAddressBook.end() && !(*mi).second.name.empty()) {
        strAccount = (*mi).second.name;
    }
    return strAccount;
}

UniValue getaccountaddress(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableLegacyAccounts || fHelp || params.size() != 1)
        throw runtime_error(
            "getaccountaddress \"account\"\n"
            + SupportedOnYcash(fEnableLegacyAccounts, "getaccountaddress", LEGACY_ACCOUNTS_NOTE) +
            "\nReturns the current address for receiving payments to this account. Ycash\n"
            "emulates a single default account (\"\"); other account names are rejected.\n"
            "Each call generates a fresh transparent address (no per-account memory).\n"
            "\nArguments:\n"
            "1. \"account\"  (string, required) Must be \"\".\n"
            "\nResult:\n"
            "\"ycashaddress\"   (string) A new transparent Ycash address.\n"
            "\nExamples:\n"
            + HelpExampleCli("getaccountaddress", "\"\"")
            + HelpExampleRpc("getaccountaddress", "\"\"")
        );

    RequireDefaultAccount(params[0].get_str());

    // Delegate to getnewaddress(""). It already handles locking, keypool, etc.
    UniValue inner_params(UniValue::VARR);
    return getnewaddress(inner_params, false);
}

UniValue getaddressesbyaccount(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableLegacyAccounts || fHelp || params.size() != 1)
        throw runtime_error(
            "getaddressesbyaccount \"account\"\n"
            + SupportedOnYcash(fEnableLegacyAccounts, "getaddressesbyaccount", LEGACY_ACCOUNTS_NOTE) +
            "\nReturns the list of transparent addresses in the given account. For the\n"
            "default account \"\" this returns every transparent address the wallet has\n"
            "ever generated or imported. Any non-empty account returns an empty array.\n"
            "\nArguments:\n"
            "1. \"account\"  (string, required) Account name. Only \"\" returns results.\n"
            "\nResult:\n"
            "[\n"
            "  \"ycashaddress\"  (string) a transparent Ycash address belonging to the wallet\n"
            "  ,...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("getaddressesbyaccount", "\"\"")
            + HelpExampleRpc("getaddressesbyaccount", "\"\"")
        );

    UniValue ret(UniValue::VARR);
    if (!params[0].get_str().empty()) {
        return ret;
    }

    LOCK2(cs_main, pwalletMain->cs_wallet);
    KeyIO keyIO(Params());
    for (const auto& [dest, _] : pwalletMain->mapAddressBook) {
        if (IsValidDestination(dest)) {
            ret.push_back(keyIO.EncodeDestination(dest));
        }
    }
    return ret;
}

UniValue getreceivedbyaccount(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableLegacyAccounts || fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "getreceivedbyaccount \"account\" ( minconf )\n"
            + SupportedOnYcash(fEnableLegacyAccounts, "getreceivedbyaccount", LEGACY_ACCOUNTS_NOTE) +
            "\nReturns the total amount received by addresses in the account. For the\n"
            "default account \"\" this sums all transparent receipts across the wallet.\n"
            "Any non-empty account returns 0.\n"
            "\nArguments:\n"
            "1. \"account\"  (string, required) Account name. Only \"\" returns nonzero results.\n"
            "2. minconf    (numeric, optional, default=1) Minimum confirmations.\n"
            "\nResult:\n"
            "amount   (numeric) The total amount in " + CURRENCY_UNIT + " received for this account.\n"
            "\nExamples:\n"
            + HelpExampleCli("getreceivedbyaccount", "\"\"")
            + HelpExampleCli("getreceivedbyaccount", "\"\" 6")
            + HelpExampleRpc("getreceivedbyaccount", "\"\", 6")
        );

    if (!params[0].get_str().empty()) {
        return ValueFromAmount(0);
    }

    LOCK2(cs_main, pwalletMain->cs_wallet);
    int nMinDepth = 1;
    if (params.size() > 1 && !params[1].isNull()) {
        nMinDepth = params[1].get_int();
    }
    return ValueFromAmount(GetReceivedByWallet(nMinDepth));
}

UniValue listaccounts(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableLegacyAccounts || fHelp || params.size() > 2)
        throw runtime_error(
            "listaccounts ( minconf includeWatchonly )\n"
            + SupportedOnYcash(fEnableLegacyAccounts, "listaccounts", LEGACY_ACCOUNTS_NOTE) +
            "\nReturns a JSON object with account names as keys and balances as values.\n"
            "Ycash emulates a single default account, so the result always has exactly\n"
            "one key: \"\".\n"
            "\nArguments:\n"
            "1. minconf          (numeric, optional, default=1) Minimum confirmations.\n"
            "2. includeWatchonly (bool, optional, default=false) Include watch-only addresses.\n"
            "\nResult:\n"
            "{                      (json object where keys are account names, and values are amounts)\n"
            "  \"\": x.xxx,           (numeric) The default account's confirmed transparent balance.\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("listaccounts", "")
            + HelpExampleCli("listaccounts", "6")
            + HelpExampleRpc("listaccounts", "6")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);
    int nMinDepth = 1;
    if (params.size() > 0 && !params[0].isNull()) {
        nMinDepth = params[0].get_int();
    }
    isminefilter filter = ISMINE_SPENDABLE;
    if (params.size() > 1 && params[1].get_bool()) {
        filter = filter | ISMINE_WATCH_ONLY;
    }
    CAmount nBalance = pwalletMain->GetBalance(std::nullopt, filter, nMinDepth);

    UniValue ret(UniValue::VOBJ);
    ret.pushKV("", ValueFromAmount(nBalance));
    return ret;
}

UniValue listreceivedbyaccount(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableLegacyAccounts || fHelp || params.size() > 3)
        throw runtime_error(
            "listreceivedbyaccount ( minconf includeempty includeWatchonly )\n"
            + SupportedOnYcash(fEnableLegacyAccounts, "listreceivedbyaccount", LEGACY_ACCOUNTS_NOTE) +
            "\nList balances by account. Ycash emulates a single default account, so the\n"
            "result is a one-element array describing the wallet's total transparent receipts.\n"
            "\nArguments:\n"
            "1. minconf          (numeric, optional, default=1) Minimum confirmations.\n"
            "2. includeempty     (bool, optional, default=false) Included for compatibility; ignored.\n"
            "3. includeWatchonly (bool, optional, default=false) Included for compatibility; ignored.\n"
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"account\":\"accountname\",  (string) the account name (always \"\")\n"
            "    \"amount\": x.xxx,           (numeric) total amount received\n"
            "    \"amountZat\": xxxx          (numeric) the amount in " + MINOR_CURRENCY_UNIT + "\n"
            "    \"confirmations\": n         (numeric) confirmations of the most recent contributing transaction\n"
            "  }\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("listreceivedbyaccount", "")
            + HelpExampleRpc("listreceivedbyaccount", "6, true, true")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);
    int nMinDepth = 1;
    if (params.size() > 0 && !params[0].isNull()) {
        nMinDepth = params[0].get_int();
    }

    // Single-account ("") emulation, but with the same truthful aggregate
    // ycash-official produces: total received plus the confirmation depth of
    // the most recent contributing transaction. Mirrors the tally in
    // ListReceived collapsed onto one bucket.
    CAmount nTotal = 0;
    int nConf = std::numeric_limits<int>::max();
    for (const std::pair<uint256, CWalletTx>& pairWtx : pwalletMain->mapWallet) {
        const CWalletTx& wtx = pairWtx.second;
        if (wtx.IsCoinBase() || !CheckFinalTx(wtx))
            continue;
        int nDepth = wtx.GetDepthInMainChain(std::nullopt);
        if (nDepth < nMinDepth)
            continue;
        for (const CTxOut& txout : wtx.vout) {
            CTxDestination address;
            if (!ExtractDestination(txout.scriptPubKey, address))
                continue;
            if (!(IsMine(*pwalletMain, address) & ISMINE_SPENDABLE))
                continue;
            nTotal += txout.nValue;
            nConf = min(nConf, nDepth);
        }
    }

    UniValue ret(UniValue::VARR);
    if (nTotal > 0) {
        UniValue entry(UniValue::VOBJ);
        entry.pushKV("account", "");
        entry.pushKV("amount", ValueFromAmount(nTotal));
        entry.pushKV("amountZat", nTotal);
        entry.pushKV("confirmations", (nConf == std::numeric_limits<int>::max() ? 0 : nConf));
        ret.push_back(entry);
    }
    return ret;
}

UniValue setaccount(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableLegacyAccounts || fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "setaccount \"ycashaddress\" \"account\"\n"
            + SupportedOnYcash(fEnableLegacyAccounts, "setaccount", LEGACY_ACCOUNTS_NOTE) +
            "\nAssigns the address to the given account. Ycash emulates a single default\n"
            "account, so only \"\" is accepted; the call is then a no-op that succeeds.\n"
            "Any non-empty account name returns an error.\n"
            "\nArguments:\n"
            "1. \"ycashaddress\"  (string, required) The Ycash address to be associated with the account.\n"
            "2. \"account\"       (string, required) Must be \"\".\n"
            "\nExamples:\n"
            + HelpExampleCli("setaccount", "\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\" \"\"")
            + HelpExampleRpc("setaccount", "\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\", \"\"")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);
    KeyIO keyIO(Params());
    CTxDestination dest = keyIO.DecodeDestination(params[0].get_str());
    if (!IsValidDestination(dest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Ycash address");
    }
    std::string strAccount;
    if (params.size() > 1) {
        strAccount = params[1].get_str();
    }
    RequireDefaultAccount(strAccount);
    return NullUniValue;
}

UniValue sendfrom(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableLegacyAccounts || fHelp || params.size() < 3 || params.size() > 6)
        throw runtime_error(
            "sendfrom \"fromaccount\" \"toycashaddress\" amount ( minconf \"comment\" \"comment-to\" )\n"
            + SupportedOnYcash(fEnableLegacyAccounts, "sendfrom", LEGACY_ACCOUNTS_NOTE) +
            "\nSent an amount from the default account to a transparent address. Ycash\n"
            "emulates a single default account, so the first argument must be \"\".\n"
            "Any non-empty account is rejected.\n"
            + HELP_WAITS_FOR_WALLET +
            "\nArguments:\n"
            "1. \"fromaccount\"      (string, required) Must be \"\".\n"
            "2. \"toycashaddress\"   (string, required) The transparent Ycash address to send to.\n"
            "3. amount              (numeric, required) The amount in " + CURRENCY_UNIT + " to send.\n"
            "4. minconf             (numeric, optional, default=1) Minimum confirmations for inputs.\n"
            "5. \"comment\"          (string, optional) Stored in the wallet, not sent on chain.\n"
            "6. \"comment-to\"       (string, optional) Stored in the wallet, not sent on chain.\n"
            "\nResult:\n"
            "\"transactionid\"  (string) The transaction id.\n"
            "\nExamples:\n"
            + HelpExampleCli("sendfrom", "\"\" \"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\" 0.1")
            + HelpExampleRpc("sendfrom", "\"\", \"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\", 0.1")
        );

    RequireDefaultAccount(params[0].get_str());

    // Delegate to sendtoaddress: signature is (addr, amount, comment, comment-to,
    // subtract_fee_from_amount). minconf is no longer a per-call knob in modern
    // sendtoaddress, so we drop it -- callers receive the wallet's configured
    // default which is at least as safe.
    UniValue inner(UniValue::VARR);
    inner.push_back(params[1]); // address
    inner.push_back(params[2]); // amount
    if (params.size() > 4) inner.push_back(params[4]); else inner.push_back("");
    if (params.size() > 5) inner.push_back(params[5]); else inner.push_back("");
    return sendtoaddress(inner, false);
}

UniValue movecmd(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableLegacyAccounts || fHelp || params.size() < 3 || params.size() > 5)
        throw runtime_error(
            "move \"fromaccount\" \"toaccount\" amount ( minconf \"comment\" )\n"
            + SupportedOnYcash(fEnableLegacyAccounts, "move", LEGACY_ACCOUNTS_NOTE) +
            "\nMove a specified amount between accounts in the wallet. Ycash does not\n"
            "maintain separate per-account balances (the accounts API is emulated as a\n"
            "single default bucket), so this RPC has no honest implementation and\n"
            "always returns an error. Use sendtoaddress for on-chain transfers.\n"
        );

    throw JSONRPCError(RPC_WALLET_ACCOUNTS_UNSUPPORTED,
                       "The accounts API is emulated as a single default account in "
                       "Ycash; per-account moves are not supported. Use sendtoaddress "
                       "for on-chain transfers.");
}

UniValue getunconfirmedbalance(const UniValue &params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 0)
        throw runtime_error(
            "getunconfirmedbalance\n"
            "Returns the server's total unconfirmed transparent balance\n");

    LOCK2(cs_main, pwalletMain->cs_wallet);

    return ValueFromAmount(pwalletMain->GetUnconfirmedTransparentBalance());
}


UniValue sendmany(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 2 || params.size() > 5)
        throw runtime_error(
            "sendmany \"\" {\"address\":amount,...} ( minconf \"comment\" [\"address\",...] )\n"
            "\nSend to multiple transparent recipients, using funds from the legacy transparent\n"
            "value pool. Amounts are decimal numbers with at most 8 digits of precision.\n"
            "Payments sent using this API are visible on-chain and do not otherwise\n"
            "provide privacy protections; it should only be used in circumstances \n"
            "where it is necessary to interoperate with legacy Bitcoin infrastructure.\n"
            "Prefer to use `z_sendmany` instead.\n"
            "\nOrdinary (ECC) coins only: a post-quantum coin is spent with z_sendmany from its address, which returns the\n"
            "change to it; with too few ECC coins the call is refused, naming the post-quantum value.\n"
            + HelpRequiringPassphrase() + "\n"
            + HELP_WAITS_FOR_WALLET +
            "\nArguments:\n"
            "1. \"dummy\"               (string, required) Must be set to \"\" for backwards compatibility.\n"
            "2. \"amounts\"             (string, required) A json object with addresses and amounts\n"
            "    {\n"
            "      \"address\":amount   (numeric) The Ycash address is the key, the numeric amount in " + CURRENCY_UNIT + " is the value\n"
            "      ,...\n"
            "    }\n"
            "3. minconf                 (numeric, optional, default=1) Only use the balance confirmed at least this many times.\n"
            "4. \"comment\"             (string, optional) A comment\n"
            "5. subtractfeefromamount   (string, optional) A json array with addresses.\n"
            "                           The fee will be equally deducted from the amount of each selected address.\n"
            "                           Those recipients will receive less Ycash than you enter in their corresponding amount field.\n"
            "                           If no addresses are specified here, the sender pays the fee.\n"
            "    [\n"
            "      \"address\"            (string) Subtract fee from this address\n"
            "      ,...\n"
            "    ]\n"
            "\nResult:\n"
            "\"transactionid\"          (string) The transaction id for the send. Only 1 transaction is created regardless of \n"
            "                                    the number of addresses.\n"
            "\nExamples:\n"
            "\nSend two amounts to two different addresses:\n"
            + HelpExampleCli("sendmany", "\"\" \"{\\\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\\\":0.01,\\\"s1j145WNXgjEkVRGKiYJHbLXwUYWUWw9rCH\\\":0.02}\"") +
            "\nSend two amounts to two different addresses setting the confirmation and comment:\n"
            + HelpExampleCli("sendmany", "\"\" \"{\\\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\\\":0.01,\\\"s1j145WNXgjEkVRGKiYJHbLXwUYWUWw9rCH\\\":0.02}\" 6 \"testing\"") +
            "\nSend two amounts to two different addresses, subtract fee from amount:\n"
            + HelpExampleCli("sendmany", "\"\" \"{\\\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\\\":0.01,\\\"s1j145WNXgjEkVRGKiYJHbLXwUYWUWw9rCH\\\":0.02}\" 1 \"\" \"[\\\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\\\",\\\"s1j145WNXgjEkVRGKiYJHbLXwUYWUWw9rCH\\\"]\"") +
            "\nAs a JSON RPC call\n"
            + HelpExampleRpc("sendmany", "\"\", \"{\\\"s1bHiHvZu5x8yprHJbAYZtEYgfHKCdUTmkP\\\":0.01,\\\"s1j145WNXgjEkVRGKiYJHbLXwUYWUWw9rCH\\\":0.02}\", 6, \"testing\"")
        );

    WaitForWalletBeforeSpend();

    LOCK2(cs_main, pwalletMain->cs_wallet);

    if (!params[0].isNull() && !params[0].get_str().empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Dummy value must be set to \"\"");
    }
    UniValue sendTo = params[1].get_obj();
    int nMinDepth = parseMinconf(1, params, 2, std::nullopt);

    CWalletTx wtx;
    if (params.size() > 3 && !params[3].isNull() && !params[3].get_str().empty())
        wtx.mapValue["comment"] = params[3].get_str();

    UniValue subtractFeeFromAmount(UniValue::VARR);
    if (params.size() > 4)
        subtractFeeFromAmount = params[4].get_array();

    std::set<CTxDestination> destinations;
    std::vector<CRecipient> vecSend;

    KeyIO keyIO(Params());
    CAmount totalAmount = 0;
    std::vector<std::string> keys = sendTo.getKeys();
    for (const std::string& name_ : keys) {
        CTxDestination dest = keyIO.DecodeDestination(name_);
        if (!IsValidDestination(dest)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid " PACKAGE_NAME " transparent address: ") + name_);
        }
        EnsurePQRecipientPayable(dest);

        if (destinations.count(dest)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameter, duplicated address: ") + name_);
        }
        destinations.insert(dest);

        CScript scriptPubKey = GetScriptForDestination(dest);
        CAmount nAmount = AmountFromValue(sendTo[name_]);
        if (nAmount <= 0)
            throw JSONRPCError(RPC_TYPE_ERROR, "Invalid amount for send");
        totalAmount += nAmount;

        bool fSubtractFeeFromAmount = false;
        for (size_t idx = 0; idx < subtractFeeFromAmount.size(); idx++) {
            const UniValue& addr = subtractFeeFromAmount[idx];
            if (addr.get_str() == name_)
                fSubtractFeeFromAmount = true;
        }

        CRecipient recipient = {scriptPubKey, nAmount, fSubtractFeeFromAmount};
        vecSend.push_back(recipient);
    }

    EnsureWalletIsUnlocked();

    // Check funds
    if (totalAmount > pwalletMain->GetLegacyBalance(ISMINE_SPENDABLE, nMinDepth)) {
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Wallet has insufficient funds");
    }

    // Send
    CReserveKey keyChange(pwalletMain);
    string strFailReason;
    bool fCreated;
    {
        CAmount nFeeRequired = -1; // never used
        int nChangePosRet = -1;    // never used
        fCreated = pwalletMain->CreateTransaction(vecSend, wtx, keyChange, nFeeRequired, nChangePosRet, strFailReason);
    }
    if (!fCreated) {
        EnsureWalletIsUnlocked();   // it locked during this call
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, strFailReason);
    }
    CValidationState state;
    if (!pwalletMain->CommitTransaction(wtx, keyChange, state)) {
        strFailReason = strprintf("Transaction commit failed:: %s", state.GetRejectReason());
        throw JSONRPCError(RPC_WALLET_ERROR, strFailReason);
    }

    return wtx.GetHash().GetHex();
}

// Defined in rpc/misc.cpp
extern CScript _createmultisig_redeemScript(const UniValue& params);

UniValue addmultisigaddress(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 2 || params.size() > 3)
    {
        string msg = "addmultisigaddress nrequired [\"key\",...] ( \"\" )\n"
            "\nAdd a nrequired-to-sign transparent multisignature address to the wallet.\n"
            "Each key is a transparent Ycash address or hex-encoded secp256k1 public key.\n"

            "\nArguments:\n"
            "1. nrequired        (numeric, required) The number of required signatures out of the n keys or addresses.\n"
            "2. \"keysobject\"   (string, required) A json array of Ycash addresses or hex-encoded public keys\n"
            "     [\n"
            "       \"address\"  (string) Ycash address or hex-encoded public key\n"
            "       ...,\n"
            "     ]\n"
            "3. (dummy)        (string, optional) DEPRECATED. If provided, MUST be set to the empty string \"\"."

            "\nResult:\n"
            "\"zcashaddress\"  (string) A Ycash address associated with the keys.\n"

            "\nExamples:\n"
            "\nAdd a multisig address from 2 addresses\n"
            + HelpExampleCli("addmultisigaddress", "2 \"[\\\"s1YdUEzTzjYawpW8wkRjwa6tKJPYPvu3CwB\\\",\\\"s1hfWJ4ej1H3s8XCUb7YnrU68K64AsGVUHE\\\"]\"") +
            "\nAs json rpc call\n"
            + HelpExampleRpc("addmultisigaddress", "2, \"[\\\"s1YdUEzTzjYawpW8wkRjwa6tKJPYPvu3CwB\\\",\\\"s1hfWJ4ej1H3s8XCUb7YnrU68K64AsGVUHE\\\"]\"")
        ;
        throw runtime_error(msg);
    }

    const UniValue& dummy_value = params[2];
    if (!dummy_value.isNull() && dummy_value.get_str() != "") {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "dummy argument must be excluded or set to \"\".");
    }

    LOCK2(cs_main, pwalletMain->cs_wallet);

    // Construct using pay-to-script-hash:
    CScript inner = _createmultisig_redeemScript(params);
    CScriptID innerID(inner);
    if (!pwalletMain->HaveCScript(innerID) && !pwalletMain->AddCScript(inner))
        throw JSONRPCError(RPC_WALLET_ERROR, "Error adding p2sh redeemScript to wallet");

    std::string dummy_account;
    pwalletMain->SetAddressBook(innerID, dummy_account, "send");
    KeyIO keyIO(Params());
    return keyIO.EncodeDestination(innerID);
}


struct tallyitem
{
    CAmount nAmount;
    int nConf;
    vector<uint256> txids;
    bool fIsWatchonly;
    tallyitem()
    {
        nAmount = 0;
        nConf = std::numeric_limits<int>::max();
        fIsWatchonly = false;
    }
};

UniValue ListReceived(const UniValue& params)
{
    if (params.size() > 3 && params[3].get_str() != "") {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "addressFilter must be set to \"\"");
    }

    if (params.size() > 4 && params[4].get_bool() != false) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "includeImmatureCoinbase must be set to false");
    }

    auto asOfHeight = parseAsOfHeight(params, 5);

    // Minimum confirmations
    int nMinDepth = parseMinconf(1, params, 0, asOfHeight);

    // Whether to include empty accounts
    bool fIncludeEmpty = false;
    if (params.size() > 1)
        fIncludeEmpty = params[1].get_bool();

    isminefilter filter = ISMINE_SPENDABLE;
    if(params.size() > 2)
        if(params[2].get_bool())
            filter = filter | ISMINE_WATCH_ONLY;

    // Tally
    std::map<CTxDestination, tallyitem> mapTally;
    for (const std::pair<uint256, CWalletTx>& pairWtx : pwalletMain->mapWallet) {
        const CWalletTx& wtx = pairWtx.second;

        if (wtx.IsCoinBase() || !CheckFinalTx(wtx))
            continue;

        int nDepth = wtx.GetDepthInMainChain(asOfHeight);
        if (nDepth < nMinDepth)
            continue;

        for (const CTxOut& txout : wtx.vout)
        {
            CTxDestination address;
            if (!ExtractDestination(txout.scriptPubKey, address))
                continue;

            isminefilter mine = IsMine(*pwalletMain, address);
            if(!(mine & filter))
                continue;

            tallyitem& item = mapTally[address];
            item.nAmount += txout.nValue;
            item.nConf = min(item.nConf, nDepth);
            item.txids.push_back(wtx.GetHash());
            if (mine & ISMINE_WATCH_ONLY)
                item.fIsWatchonly = true;
        }
    }

    KeyIO keyIO(Params());

    // Reply
    UniValue ret(UniValue::VARR);
    const std::set<CScript> yedHolders = YedHolderScripts();
    // The address book, plus (beta2 item 15) every post-quantum key of this wallet that received coins without an
    // address-book entry: a wallet restored from its seed (-mnemonicfile) finds its PQ keys by rescan but does not
    // file them, and they must still be listed.
    std::vector<CTxDestination> listed;
    for (const std::pair<CTxDestination, CAddressBookData>& item : pwalletMain->mapAddressBook)
        listed.push_back(item.first);
    for (const std::pair<CTxDestination, tallyitem>& t : mapTally)
        if ((std::get_if<CPQKeyID>(&t.first) || std::get_if<CPQMultisigID>(&t.first)) && !pwalletMain->mapAddressBook.count(t.first))
            listed.push_back(t.first);
    for (const CTxDestination& dest : listed) {
        std::map<CTxDestination, tallyitem>::iterator it = mapTally.find(dest);
        if (it == mapTally.end() && !fIncludeEmpty)
            continue;

        CAmount nAmount = 0;
        int nConf = std::numeric_limits<int>::max();
        bool fIsWatchonly = false;
        if (it != mapTally.end())
        {
            nAmount = (*it).second.nAmount;
            nConf = (*it).second.nConf;
            fIsWatchonly = (*it).second.fIsWatchonly;
        }

        UniValue obj(UniValue::VOBJ);
        if(fIsWatchonly)
            obj.pushKV("involvesWatchonly", true);
        obj.pushKV("address",       keyIO.EncodeDestination(dest));
        obj.pushKV("amount",        ValueFromAmount(nAmount));
        obj.pushKV("amountZat",     nAmount);
        obj.pushKV("confirmations", (nConf == std::numeric_limits<int>::max() ? 0 : nConf));
        if (const CPQKeyID* pq = std::get_if<CPQKeyID>(&dest)) {
            PushPQScheme(obj, pq->scheme);    // beta2 item 15: a post-quantum address shows its scheme
            CPQKey2Meta meta2;
            if (pwalletMain->GetPQKey2Meta(*pq, meta2) && meta2.role == PQKEY2_ROLE_COSIGNER)
                obj.pushKV("cosignerkey", true);   // beta7 MS-6a: a co-signer key (multisig spec 4.1)
        } else if (std::holds_alternative<CPQMultisigID>(dest)) {
            PushPQScheme(obj, pq::SCHEME_FN_DSA_512);   // beta7 MS-6a: a Falcon multisig address is post-quantum (FN-DSA-512)
        }
        if (yedHolders.count(GetScriptForDestination(dest)))
            obj.pushKV("yed_holder", true);   // beta2: a YED holder key (the Yellowback index holds a token of this wallet at it)
        UniValue transactions(UniValue::VARR);
        if (it != mapTally.end())
        {
            transactions.reserve((*it).second.txids.size());
            for (const uint256& item : (*it).second.txids)
            {
                transactions.push_back(item.GetHex());
            }
        }
        obj.pushKV("txids", std::move(transactions));
        ret.push_back(std::move(obj));
    }

    return ret;
}

UniValue listreceivedbyaddress(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 6)
        throw runtime_error(
            "listreceivedbyaddress ( minconf includeempty includeWatchonly addressFilter includeImmatureCoinbase asOfHeight )\n"
            "\nList balances by transparent receiving address. This API does not provide\n"
            "any information for associated with shielded addresses and should only be used\n"
            "in circumstances where it is necessary to interoperate with legacy Bitcoin\n"
            "infrastructure.\n"
            "\nArguments:\n"
            "1. minconf       (numeric, optional, default=1) The minimum number of confirmations before payments are included.\n"
            "2. includeempty  (numeric, optional, default=false) Whether to include addresses that haven't received any payments.\n"
            "3. includeWatchonly (bool, optional, default=false) Whether to include watchonly addresses (see 'importaddress').\n"
            "4. addressFilter (string, optional, default=\"\") If present and non-empty, only return information on this address. Currently, only the default value is supported.\n"
            "5. includeImmatureCoinbase (bool, optional, default=false) Include immature coinbase transactions. Currently, only the default value is supported.\n"
            "6. " + asOfHeightMessage(true) +
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"involvesWatchonly\" : true,        (bool) Only returned if imported addresses were involved in transaction\n"
            "    \"address\" : \"receivingaddress\",  (string) The receiving transparent address\n"
            "    \"amount\" : x.xxx,                  (numeric) The total amount in " + CURRENCY_UNIT + " received by the address\n"
            "    \"amountZat\" : xxxx                 (numeric) The amount in " + MINOR_CURRENCY_UNIT + "\n"
            "    \"confirmations\" : n                (numeric) The number of confirmations of the most recent transaction included\n"
            "    \"pqscheme\" : n,                    (numeric) A post-quantum address only: 1 = SLH-DSA-SHA2-128s, 2 = FN-DSA-512\n"
            "    \"pqschemename\" : \"name\",           (string) A post-quantum address only: \"SLH-DSA-SHA2-128s\" or \"FN-DSA-512\"\n"
            "    \"yed_holder\" : true,               (boolean) Where Yellowback is live, present only on a YED holder key: the Yellowback\n"
            "                                         index holds a YED token of this wallet at this address (its token outputs are locked;\n"
            "                                         see yed_listunspent)\n"
            "    \"txids\" : [\"txid\", ...]            (array) The transactions that paid the address\n"
            "  }\n"
            "  ,...\n"
            "]\n"
            "\nWith includeempty, this lists every transparent address of the wallet's address book, ECC and post-quantum,\n"
            "and always every post-quantum address of the wallet that received coins (a seed restore does not file those)\n"
            "(getnewaddress, getnewaddress \"\" \"pq\" / \"pqslh\"); listaddresses lists every address of the wallet by source. amount is\n"
            "what an address received; z_getbalance gives what it holds now.\n"
            "\nBitcoin compatibility:\n"
            "Compatible up to five arguments, but can only use the default value for `addressFilter` and `includeImmatureCoinbase`."
            "\nExamples:\n"
            + HelpExampleCli("listreceivedbyaddress", "")
            + HelpExampleCli("listreceivedbyaddress", "0 true")
            + HelpExampleCli("listreceivedbyaddress", "6 true")
            + HelpExampleRpc("listreceivedbyaddress", "6, true, true")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    return ListReceived(params);
}

static void MaybePushAddress(UniValue & entry, const CTxDestination &dest)
{
    if (IsValidDestination(dest)) {
        KeyIO keyIO(Params());
        entry.pushKV("address", keyIO.EncodeDestination(dest));
    }
}

/**
 * List transactions based on the given criteria.
 *
 * @param  wtx        The wallet transaction.
 * @param  nMinDepth  The minimum confirmation depth.
 * @param  fLong      Whether to include the JSON version of the transaction.
 * @param  ret        The UniValue into which the result is stored.
 * @param  filter     The "is mine" filter flags.
 * @param  asOfHeight The last block to look at.
 */
void ListTransactions(const CWalletTx& wtx, int nMinDepth, bool fLong, UniValue& ret, const isminefilter& filter, const std::optional<int>& asOfHeight)
{
    CAmount nFee;
    std::list<COutputEntry> listReceived;
    std::list<COutputEntry> listSent;

    wtx.GetAmounts(listReceived, listSent, nFee, filter);

    bool involvesWatchonly = wtx.IsFromMe(ISMINE_WATCH_ONLY);

    // Sent
    if ((!listSent.empty() || nFee != 0))
    {
        for (const COutputEntry& s : listSent)
        {
            UniValue entry(UniValue::VOBJ);
            if(involvesWatchonly || (::IsMine(*pwalletMain, s.destination) & ISMINE_WATCH_ONLY)) {
                entry.pushKV("involvesWatchonly", true);
            }
            MaybePushAddress(entry, s.destination);
            entry.pushKV("category", "send");
            entry.pushKV("amount", ValueFromAmount(-s.amount));
            entry.pushKV("amountZat", -s.amount);
            entry.pushKV("vout", s.vout);
            entry.pushKV("fee", ValueFromAmount(-nFee));
            if (fLong)
                WalletTxToJSON(wtx, entry, asOfHeight);
            entry.pushKV("size", static_cast<uint64_t>(GetSerializeSize(static_cast<CTransaction>(wtx), SER_NETWORK, PROTOCOL_VERSION)));
            ret.push_back(std::move(entry));
        }
    }

    // Received
    if (listReceived.size() > 0 && wtx.GetDepthInMainChain(asOfHeight) >= nMinDepth)
    {
        for (const COutputEntry& r : listReceived)
        {
            std::string label;
            if (pwalletMain->mapAddressBook.count(r.destination)) {
                label = pwalletMain->mapAddressBook[r.destination].name;
            }
            UniValue entry(UniValue::VOBJ);
            if (involvesWatchonly || (::IsMine(*pwalletMain, r.destination) & ISMINE_WATCH_ONLY)) {
                entry.pushKV("involvesWatchonly", true);
            }
            MaybePushAddress(entry, r.destination);
            if (wtx.IsCoinBase())
            {
                if (wtx.GetDepthInMainChain(asOfHeight) < 1)
                    entry.pushKV("category", "orphan");
                else if (wtx.GetBlocksToMaturity(asOfHeight) > 0)
                    entry.pushKV("category", "immature");
                else
                    entry.pushKV("category", "generate");
            }
            else
            {
                entry.pushKV("category", "receive");
            }
            entry.pushKV("amount", ValueFromAmount(r.amount));
            entry.pushKV("amountZat", r.amount);
            entry.pushKV("vout", r.vout);
            if (fLong)
                WalletTxToJSON(wtx, entry, asOfHeight);
            entry.pushKV("size", static_cast<uint64_t>(GetSerializeSize(static_cast<CTransaction>(wtx), SER_NETWORK, PROTOCOL_VERSION)));
            ret.push_back(std::move(entry));
        }
    }
}

UniValue listtransactions(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 5)
        throw runtime_error(
            "listtransactions ( \"dummy\" count from includeWatchonly asOfHeight)\n"
            "\nReturns up to 'count' of the most recent transactions associated with legacy transparent\n"
            "addresses of this wallet, skipping the first 'from' transactions.\n"
            "\nThis API does not provide any information about transactions containing shielded inputs\n"
            "or outputs, and should only be used in circumstances where it is necessary to interoperate\n"
            "with legacy Bitcoin infrastructure. Use z_listreceivedbyaddress to obtain information about\n"
            "the wallet's shielded transactions.\n"
            "\nArguments:\n"
            "1. (dummy)        (string, optional) If set, should be \"*\" for backwards compatibility.\n"
            "2. count          (numeric, optional, default=10) The number of transactions to return\n"
            "3. from           (numeric, optional, default=0) The number of transactions to skip\n"
            "4. includeWatchonly (bool, optional, default=false) Include transactions to watchonly addresses (see 'importaddress')\n"
            "5. " + asOfHeightMessage(false) +
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"address\":\"zcashaddress\",    (string) The Ycash address of the transaction. Not present for \n"
            "                                                move transactions (category = move).\n"
            "    \"category\":\"send|receive\",   (string) The transaction category. 'send' and 'receive' transactions are \n"
            "                                              associated with an address, transaction id and block details\n"
            "    \"status\" : \"mined|waiting|expiringsoon|expired\",    (string) The transaction status, can be 'mined', 'waiting', 'expiringsoon' \n"
            "                                                                    or 'expired'. Available for 'send' and 'receive' category of transactions.\n"
            "    \"amount\": x.xxx,          (numeric) The amount in " + CURRENCY_UNIT + ". This is negative for the 'send' category, and for the\n"
            "                                         'move' category for moves outbound. It is positive for the 'receive' category,\n"
            "                                         and for the 'move' category for inbound funds.\n"
            "    \"amountZat\": x.xxx,       (numeric) The amount in " + MINOR_CURRENCY_UNIT + ". Negative and positive are the same as 'amount' field.\n"
            "    \"vout\" : n,               (numeric) the vout value\n"
            "    \"fee\": x.xxx,             (numeric) The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the \n"
            "                                         'send' category of transactions.\n"
            "    \"confirmations\": n,       (numeric) The number of confirmations for the transaction. Available for 'send' and \n"
            "                                         'receive' category of transactions.\n"
            "    \"blockhash\": \"hashvalue\", (string) The block hash containing the transaction. Available for 'send' and 'receive'\n"
            "                                          category of transactions.\n"
            "    \"blockindex\": n,          (numeric) The block index containing the transaction. Available for 'send' and 'receive'\n"
            "                                          category of transactions.\n"
            "    \"txid\": \"transactionid\", (string) The transaction id. Available for 'send' and 'receive' category of transactions.\n"
            "    \"time\": xxx,              (numeric) The transaction time in seconds since epoch (midnight Jan 1 1970 GMT).\n"
            "    \"timereceived\": xxx,      (numeric) The time received in seconds since epoch (midnight Jan 1 1970 GMT). Available \n"
            "                                          for 'send' and 'receive' category of transactions.\n"
            "    \"comment\": \"...\",       (string) If a comment is associated with the transaction.\n"
            "    \"size\": n,                (numeric) Transaction size in bytes\n"
            "  }\n"
            "]\n"
            "\nExamples:\n"
            "\nList the most recent 10 transactions in the systems\n"
            + HelpExampleCli("listtransactions", "") +
            "\nList transactions 100 to 120\n"
            + HelpExampleCli("listtransactions", "\"*\" 20 100") +
            "\nAs a JSON RPC call\n"
            + HelpExampleRpc("listtransactions", "\"*\", 20, 100")
        );

    if (!params[0].isNull() && params[0].get_str() != "*") {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Dummy value must be set to \"*\"");
    }

    int nCount = 10;
    if (params.size() > 1)
        nCount = params[1].get_int();
    int nFrom = 0;
    if (params.size() > 2)
        nFrom = params[2].get_int();
    isminefilter filter = ISMINE_SPENDABLE;
    if(params.size() > 3)
        if(params[3].get_bool())
            filter = filter | ISMINE_WATCH_ONLY;

    auto asOfHeight = parseAsOfHeight(params, 4);

    if (nCount < 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative count");
    if (nFrom < 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative from");

    UniValue ret(UniValue::VARR);
    std::vector<UniValue> yugenRows;
    if (yugenwallet::Exists() && !asOfHeight.has_value()) yugenRows = yugenwallet::TxRows().getValues();

    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        const CWallet::TxItems & txOrdered = pwalletMain->wtxOrdered;

        // iterate backwards until we have nCount items to return:
        for (CWallet::TxItems::const_reverse_iterator it = txOrdered.rbegin(); it != txOrdered.rend(); ++it)
        {
            CWalletTx *const pwtx = (*it).second;
            ListTransactions(*pwtx, 0, true, ret, filter, asOfHeight);
            if ((int)ret.size() >= (nCount+nFrom)) break;
        }
    }

    // ret is newest to oldest. The Yugen account's rows (N-A1; "pool": "yugen") are merged in by confirmations
    // (fewest first, wallet rows first on a tie) before the from/count paging below.
    if (!yugenRows.empty()) {
        std::vector<UniValue> yr = yugenRows;
        std::stable_sort(yr.begin(), yr.end(), [](const UniValue& a, const UniValue& b) {
            return a["confirmations"].get_int() < b["confirmations"].get_int(); });
        const std::vector<UniValue>& wr = ret.getValues();
        UniValue merged(UniValue::VARR);
        size_t i = 0, j = 0;
        while (i < wr.size() || j < yr.size()) {
            const bool takeWallet = j >= yr.size() ||
                (i < wr.size() && (!wr[i]["confirmations"].isNum() || wr[i]["confirmations"].get_int() <= yr[j]["confirmations"].get_int()));
            merged.push_back(takeWallet ? wr[i++] : yr[j++]);
        }
        ret = merged;
    }

    if (nFrom > (int)ret.size())
        nFrom = ret.size();
    if ((nFrom + nCount) > (int)ret.size())
        nCount = ret.size() - nFrom;

    vector<UniValue> arrTmp = ret.getValues();

    vector<UniValue>::iterator first = arrTmp.begin();
    std::advance(first, nFrom);
    vector<UniValue>::iterator last = arrTmp.begin();
    std::advance(last, nFrom+nCount);

    if (last != arrTmp.end()) arrTmp.erase(last, arrTmp.end());
    if (first != arrTmp.begin()) arrTmp.erase(arrTmp.begin(), first);

    std::reverse(arrTmp.begin(), arrTmp.end()); // Return oldest to newest

    ret.clear();
    ret.setArray();
    ret.push_backV(arrTmp);

    return ret;
}


UniValue listsinceblock(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 6)
        throw runtime_error(
            "listsinceblock ( \"blockhash\" target-confirmations includeWatchonly includeRemoved includeChange asOfHeight )\n"
            "\nGet all transactions in blocks since block [blockhash], or all transactions if omitted\n"
            "\nArguments:\n"
            "1. \"blockhash\"   (string, optional) The block hash to list transactions since\n"
            "2. target-confirmations:    (numeric, optional) The confirmations required, must be 1 or more\n"
            "3. includeWatchonly:        (bool, optional, default=false) Include transactions to watchonly addresses (see 'importaddress')"
            "4. includeRemoved           (bool, optional, default=true) Show transactions that were removed due to a reorg in the \"removed\" array (not guaranteed to work on pruned nodes)\n"
            "5. includeChange            (bool, optional, default=false) Also add entries for change outputs. Currently, only the default value is supported.\n"
            "6. " + asOfHeightMessage(false) +
            "\nResult:\n"
            "{\n"
            "  \"transactions\": [\n"
            "    \"address\":\"zcashaddress\",    (string) The Ycash address of the transaction. Not present for move transactions (category = move).\n"
            "    \"category\":\"send|receive\",     (string) The transaction category. 'send' has negative amounts, 'receive' has positive amounts.\n"
            "    \"status\" : \"mined|waiting|expiringsoon|expired\",    (string) The transaction status, can be 'mined', 'waiting', 'expiringsoon' \n"
            "                                                                    or 'expired'. Available for 'send' and 'receive' category of transactions.\n"
            "    \"amount\": x.xxx,          (numeric) The amount in " + CURRENCY_UNIT + ". This is negative for the 'send' category, and for the 'move' category for moves \n"
            "                                          outbound. It is positive for the 'receive' category, and for the 'move' category for inbound funds.\n"
            "    \"amountZat\": x.xxx,       (numeric) The amount in " + MINOR_CURRENCY_UNIT + ". Negative and positive are the same as for the 'amount' field.\n"
            "    \"vout\" : n,               (numeric) the vout value\n"
            "    \"fee\": x.xxx,             (numeric) The amount of the fee in " + CURRENCY_UNIT + ". This is negative and only available for the 'send' category of transactions.\n"
            "    \"confirmations\": n,       (numeric) The number of confirmations for the transaction. Available for 'send' and 'receive' category of transactions.\n"
            "    \"blockhash\": \"hashvalue\",     (string) The block hash containing the transaction. Available for 'send' and 'receive' category of transactions.\n"
            "    \"blockindex\": n,          (numeric) The block index containing the transaction. Available for 'send' and 'receive' category of transactions.\n"
            "    \"blocktime\": xxx,         (numeric) The block time in seconds since epoch (1 Jan 1970 GMT).\n"
            "    \"txid\": \"transactionid\",  (string) The transaction id. Available for 'send' and 'receive' category of transactions.\n"
            "    \"time\": xxx,              (numeric) The transaction time in seconds since epoch (Jan 1 1970 GMT).\n"
            "    \"timereceived\": xxx,      (numeric) The time received in seconds since epoch (Jan 1 1970 GMT). Available for 'send' and 'receive' category of transactions.\n"
            "    \"comment\": \"...\",       (string) If a comment is associated with the transaction.\n"
            "    \"to\": \"...\",            (string) If a comment to is associated with the transaction.\n"
            "  ],\n"
            "  \"removed\": [...]            (array of objects, optional) structure is the same as \"transactions\" above, only present if includeRemoved=true\n"
            "                              Note: currently this only returns an empty array.\n"
            "  \"lastblock\": \"lastblockhash\"     (string) The hash of the last block\n"
            "}\n"
            "\nBitcoin compatibility:\n"
            "Compatible up to five arguments, but can only use the default value for `includeChange`, and only returns an empty array for \"removed\"."
            "\nExamples:\n"
            + HelpExampleCli("listsinceblock", "")
            + HelpExampleCli("listsinceblock", "\"000000000000000bacf66f7497b7dc45ef753ee9a7d38571037cdb1a57f663ad\" 6")
            + HelpExampleRpc("listsinceblock", "\"000000000000000bacf66f7497b7dc45ef753ee9a7d38571037cdb1a57f663ad\", 6")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    CBlockIndex *pindex = NULL;
    int target_confirms = 1;
    isminefilter filter = ISMINE_SPENDABLE;

    if (params.size() > 0)
    {
        uint256 blockId;

        blockId.SetHex(params[0].get_str());
        BlockMap::iterator it = mapBlockIndex.find(blockId);
        if (it != mapBlockIndex.end())
            pindex = it->second;
    }

    if (params.size() > 1)
    {
        target_confirms = params[1].get_int();

        if (target_confirms < 1)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter");
    }

    if(params.size() > 2)
        if(params[2].get_bool())
            filter = filter | ISMINE_WATCH_ONLY;

    bool includeRemoved = true;
    if (params.size() > 3) {
        includeRemoved = params[3].get_bool();
    }

    if (params.size() > 4 && params[4].get_bool() != false) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "includeChange must be set to false");
    }

    auto asOfHeight = parseAsOfHeight(params, 5);

    int depth = pindex ? (1 + chainActive.Height() - pindex->nHeight) : -1;

    UniValue transactions(UniValue::VARR);

    for (const std::pair<const uint256, CWalletTx>& pairWtx : pwalletMain->mapWallet) {
        CWalletTx tx = pairWtx.second;

        if (depth == -1 || tx.GetDepthInMainChain(std::nullopt) < depth) {
            ListTransactions(tx, 0, true, transactions, filter, asOfHeight);
        }
    }

    CBlockIndex *pblockLast = chainActive[chainActive.Height() + 1 - target_confirms];
    uint256 lastblock = pblockLast ? pblockLast->GetBlockHash() : uint256();

    UniValue ret(UniValue::VOBJ);
    ret.pushKV("transactions", transactions);
    if (includeRemoved) {
        ret.pushKV("removed", UniValue(UniValue::VARR));
    }
    ret.pushKV("lastblock", lastblock.GetHex());

    return ret;
}

UniValue gettransaction(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 1 || params.size() > 4)
        throw runtime_error(
            "gettransaction \"txid\" ( includeWatchonly verbose asOfHeight )\n"
            "\nReturns detailed information about in-wallet transaction <txid>. This does not\n"
            "include complete information about shielded components of the transaction; to obtain\n"
            "details about shielded components of the transaction use `z_viewtransaction`.\n"
            "\nArguments:\n"
            "1. \"txid\"    (string, required) The transaction id\n"
            "2. includeWatchonly    (bool, optional, default=false) Whether to include watchonly addresses in balance calculation and details[]\n"
            "3. verbose       (bool, optional, default=false) Whether to include a `decoded` field containing the decoded transaction (equivalent to RPC decoderawtransaction). Currently, only the default value is supported.\n"
            "4. " + asOfHeightMessage(false) +
            "\nResult:\n"
            "{\n"
            "  \"status\" : \"mined|waiting|expiringsoon|expired\",    (string) The transaction status, can be 'mined', 'waiting', 'expiringsoon' or 'expired'\n"
            "  \"version\" : \"x\",       (string) The transaction version\n"
            "  \"amount\" : x.xxx,        (numeric) The transaction amount in " + CURRENCY_UNIT + "\n"
            "  \"amountZat\" : x          (numeric) The amount in " + MINOR_CURRENCY_UNIT + "\n"
            "  \"fee\" : x.xxx,           (numeric) The transaction's fee in " + CURRENCY_UNIT + ", negative: transparent and shielded value in\n"
            "                             less transparent outputs and value into a shielded pool. Only when an input (transparent,\n"
            "                             post-quantum or shielded) is the wallet's and the wallet holds the funding transaction\n"
            "                             of every transparent input; read from the wallet's own records. For a send funded from\n"
            "                             a shielded pool it can differ from details[].fee, which counts the transparent debit only\n"
            "  \"confirmations\" : n,     (numeric) The number of confirmations\n"
            "  \"blockhash\" : \"hash\",  (string) The block hash\n"
            "  \"blockindex\" : xx,       (numeric) The block index\n"
            "  \"blocktime\" : ttt,       (numeric) The time in seconds since epoch (1 Jan 1970 GMT)\n"
            "  \"txid\" : \"transactionid\",   (string) The transaction id.\n"
            "  \"time\" : ttt,            (numeric) The transaction time in seconds since epoch (1 Jan 1970 GMT)\n"
            "  \"timereceived\" : ttt,    (numeric) The time received in seconds since epoch (1 Jan 1970 GMT)\n"
            "  \"details\" : [\n"
            "    {\n"
            "      \"address\" : \"zcashaddress\",   (string) The Ycash address involved in the transaction\n"
            "      \"category\" : \"send|receive\",    (string) The category, either 'send' or 'receive'\n"
            "      \"amount\" : x.xxx                  (numeric) The amount in " + CURRENCY_UNIT + "\n"
            "      \"amountZat\" : x                   (numeric) The amount in " + MINOR_CURRENCY_UNIT + "\n"
            "      \"vout\" : n,                       (numeric) the vout value\n"
            "    }\n"
            "    ,...\n"
            "  ],\n"
            "  \"vjoinsplit\" : (DEPRECATED) [\n"
            "    {\n"
            "      \"anchor\" : \"treestateref\",          (string) Merkle root of note commitment tree\n"
            "      \"nullifiers\" : [ string, ... ]      (string) Nullifiers of input notes\n"
            "      \"commitments\" : [ string, ... ]     (string) Note commitments for note outputs\n"
            "      \"macs\" : [ string, ... ]            (string) Message authentication tags\n"
            "      \"vpub_old\" : x.xxx                  (numeric) The amount removed from the transparent value pool\n"
            "      \"vpub_new\" : x.xxx,                 (numeric) The amount added to the transparent value pool\n"
            "    }\n"
            "    ,...\n"
            "  ],\n"
            "  \"hex\" : \"data\"         (string) Raw data for transaction\n"
            "}\n"
            "\nBitcoin compatibility:\n"
            "Compatible up to three arguments, but can only use the default value for `verbose`."
            "\nExamples:\n"
            + HelpExampleCli("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
            + HelpExampleCli("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\" true")
            + HelpExampleRpc("gettransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
        );

    // A Yugen transaction of the wallet's Yugen account that the transparent wallet does not hold (N-A1).
    UniValue yugenDetail;
    if (yugenwallet::Exists() && params[0].isStr()) yugenDetail = yugenwallet::TxDetail(params[0].get_str());

    LOCK2(cs_main, pwalletMain->cs_wallet);

    uint256 hash;
    hash.SetHex(params[0].get_str());

    isminefilter filter = ISMINE_SPENDABLE;
    if(params.size() > 1)
        if(params[1].get_bool())
            filter = filter | ISMINE_WATCH_ONLY;

    if (params.size() > 2 && params[2].get_bool() != false) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "verbose must be set to false");
    }

    auto asOfHeight = parseAsOfHeight(params, 3);

    UniValue entry(UniValue::VOBJ);
    if (!pwalletMain->mapWallet.count(hash)) {
        if (!yugenDetail.isNull()) return yugenDetail;
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid or non-wallet transaction id");
    }
    const CWalletTx& wtx = pwalletMain->mapWallet[hash];

    CAmount nCredit = wtx.GetCredit(asOfHeight, filter);
    CAmount nDebit = wtx.GetDebit(filter);
    CAmount nNet = nCredit - nDebit;
    // "amount" is unchanged: upstream's figure, the net less GetValueOut() - nDebit when the
    // transaction is from the wallet.
    CAmount nAmount = nNet - (wtx.IsFromMe(filter) ? wtx.GetValueOut() - nDebit : 0);
    // "fee" is the transaction's own fee, shown negative: GetValueOut() (transparent outputs and
    // value moved into a shielded pool) less the transparent value in and the shielded value in
    // (GetShieldedValueIn: a positive Sapling valueBalance, Sprout vpub_new). Upstream subtracted
    // only the wallet's transparent debit, so a Sapling-funded send showed its transparent outputs
    // as the fee (Y6-FEE-DISPLAY). The transparent value in is read from the wallet's own records:
    // each input whose funding transaction the wallet holds (ECC and post-quantum alike); exact for
    // every transaction this wallet built. No chain lookup.
    // An input whose funding transaction the wallet does not hold (another party's coin in a
    // jointly built transaction, or after -zapwallettxes) has no known value: then "fee" is left
    // out rather than shown too small.
    CAmount nFee = 0;
    bool fFeeKnown = wtx.IsFromMe(filter);
    if (fFeeKnown) {
        CAmount nTransparentIn = 0;
        for (const CTxIn& txin : wtx.vin) {
            auto prev = pwalletMain->mapWallet.find(txin.prevout.hash);
            if (prev != pwalletMain->mapWallet.end() && txin.prevout.n < prev->second.vout.size()) {
                nTransparentIn += prev->second.vout[txin.prevout.n].nValue;
            } else {
                fFeeKnown = false;
            }
        }
        nFee = wtx.GetValueOut() - nTransparentIn - wtx.GetShieldedValueIn();
    }

    entry.pushKV("version", wtx.nVersion);
    entry.pushKV("amount", ValueFromAmount(nAmount));
    entry.pushKV("amountZat", nAmount);
    if (fFeeKnown)
        entry.pushKV("fee", ValueFromAmount(nFee));

    WalletTxToJSON(wtx, entry, asOfHeight);

    UniValue details(UniValue::VARR);
    ListTransactions(wtx, 0, false, details, filter, asOfHeight);
    entry.pushKV("details", details);

    string strHex = EncodeHexTx(static_cast<CTransaction>(wtx));
    entry.pushKV("hex", strHex);

    // a Yugen spend or receipt of the wallet's Yugen account in this transaction (N-A1)
    if (!yugenDetail.isNull()) entry.pushKV("yugen", yugenDetail);
    return entry;
}


UniValue backupwallet(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() != 1)
        throw runtime_error(
            "backupwallet \"destination\"\n"
            "\nSafely copies current wallet file to destination filename\n"
            "\nArguments:\n"
            "1. \"destination\"   (string, required) The destination filename, saved in the directory set by -exportdir option.\n"
            "\nResult:\n"
            "\"path\"             (string) The full path of the destination file\n"
            "\nExamples:\n"
            + HelpExampleCli("backupwallet", "\"backupdata\"")
            + HelpExampleRpc("backupwallet", "\"backupdata\"")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    fs::path exportdir;
    try {
        exportdir = GetExportDir();
    } catch (const std::runtime_error& e) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, e.what());
    }
    if (exportdir.empty()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Cannot backup wallet until the -exportdir option has been set");
    }
    std::string unclean = params[0].get_str();
    std::string clean = SanitizeFilename(unclean);
    if (clean.compare(unclean) != 0) {
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Filename is invalid as only alphanumeric characters are allowed.  Try '%s' instead.", clean));
    }
    fs::path exportfilepath = exportdir / clean;

    if (!BackupWallet(*pwalletMain, exportfilepath.string()))
        throw JSONRPCError(RPC_WALLET_ERROR, "Error: Wallet backup failed!");

    return exportfilepath.string();
}


UniValue keypoolrefill(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableKeyPoolRefill || fHelp || params.size() > 1)
        throw runtime_error(
            "keypoolrefill ( newsize )\n"
            + SupportedOnYcash(fEnableKeyPoolRefill,
                               "keypoolrefill",
                               "The transparent keypool supplies getrawchangeaddress, the\n"
                               "transparent change of sendtoaddress / sendmany, and the mining coinbase key.") +
            "\nFills the keypool associated with the legacy transparent value pool. This should only be\n"
            "used when interoperability with legacy Bitcoin infrastructure is required.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments\n"
            "1. newsize     (numeric, optional, default=100) The new keypool size\n"
            "\nExamples:\n"
            + HelpExampleCli("keypoolrefill", "")
            + HelpExampleRpc("keypoolrefill", "")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    EnsureWalletIsBackedUp(Params());

    // 0 is interpreted by TopUpKeyPool() as the default keypool size given by -keypool
    unsigned int kpSize = 0;
    if (params.size() > 0) {
        if (params[0].get_int() < 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected valid size.");
        kpSize = (unsigned int)params[0].get_int();
    }

    EnsureWalletIsUnlocked();
    pwalletMain->TopUpKeyPool(kpSize);

    if (pwalletMain->GetKeyPoolSize() < kpSize)
        throw JSONRPCError(RPC_WALLET_ERROR, "Error refreshing keypool.");

    return NullUniValue;
}


static void LockWallet(CWallet* pWallet)
{
    LOCK(cs_nWalletUnlockTime);
    nWalletUnlockTime = 0;
    pWallet->Lock();
}

UniValue walletpassphrase(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (pwalletMain->IsCrypted() && (fHelp || params.size() != 2))
        throw runtime_error(
            "walletpassphrase \"passphrase\" timeout\n"
            "\nStores the wallet decryption key in memory for 'timeout' seconds.\n"
            "If the wallet is locked, this API must be invoked prior to performing operations\n"
            "that require the availability of private keys, such as sending Ycash.\n"
            "zcashd wallet encryption is experimental, and should be used with caution.\n"
            "\nArguments:\n"
            "1. \"passphrase\"     (string, required) The wallet passphrase\n"
            "2. timeout            (numeric, required) The time to keep the decryption key in seconds.\n"
            "\nNotes:\n"
            "Issuing the walletpassphrase command while the wallet is already unlocked will set a new unlock\n"
            "time that overrides the old one.\n"
            "\nExamples:\n"
            "\nunlock the wallet for 60 seconds\n"
            + HelpExampleCli("walletpassphrase", "\"my pass phrase\" 60") +
            "\nLock the wallet again (before 60 seconds)\n"
            + HelpExampleCli("walletlock", "") +
            "\nAs json rpc call\n"
            + HelpExampleRpc("walletpassphrase", "\"my pass phrase\", 60")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    if (fHelp)
        return true;
    if (!pwalletMain->IsCrypted())
        throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Error: running with an unencrypted wallet, but walletpassphrase was called.");

    // Note that the walletpassphrase is stored in params[0] which is not mlock()ed
    SecureString strWalletPass;
    strWalletPass.reserve(100);
    // TODO: get rid of this .c_str() by implementing SecureString::operator=(std::string)
    // Alternately, find a way to make params[0] mlock()'d to begin with.
    strWalletPass = params[0].get_str().c_str();

    if (strWalletPass.length() > 0)
    {
        if (!pwalletMain->Unlock(strWalletPass))
            throw JSONRPCError(RPC_WALLET_PASSPHRASE_INCORRECT, "Error: The wallet passphrase entered was incorrect.");
    }
    else
        throw runtime_error(
            "walletpassphrase <passphrase> <timeout>\n"
            "Stores the wallet decryption key in memory for <timeout> seconds.");

    // N-A5: a Yugen seed left in the engine's state file by an earlier version moves into the (encrypted) wallet
    {
        std::string yerr;
        if (!yugenwallet::MigrateLegacySeed(yerr)) LogPrintf("Yugen account: seed migration deferred: %s\n", yerr);
    }

    // No need to check return values, because the wallet was unlocked above
    pwalletMain->UpdateNullifierNoteMap();
    pwalletMain->TopUpKeyPool();
    yugenwallet::Wake();   // the Yugen account is made, or its scan goes on, now (N-A6)

    int64_t nSleepTime = params[1].get_int64();
    LOCK(cs_nWalletUnlockTime);
    nWalletUnlockTime = GetTime() + nSleepTime;
    RPCRunLater("lockwallet", boost::bind(LockWallet, pwalletMain), nSleepTime);

    return NullUniValue;
}


UniValue walletpassphrasechange(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (pwalletMain->IsCrypted() && (fHelp || params.size() != 2))
        throw runtime_error(
            "walletpassphrasechange \"oldpassphrase\" \"newpassphrase\"\n"
            "\nChanges the wallet passphrase from 'oldpassphrase' to 'newpassphrase'.\n"
            "\nArguments:\n"
            "1. \"oldpassphrase\"      (string) The current passphrase\n"
            "2. \"newpassphrase\"      (string) The new passphrase\n"
            "\nExamples:\n"
            + HelpExampleCli("walletpassphrasechange", "\"old one\" \"new one\"")
            + HelpExampleRpc("walletpassphrasechange", "\"old one\", \"new one\"")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    if (fHelp)
        return true;
    if (!pwalletMain->IsCrypted())
        throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Error: running with an unencrypted wallet, but walletpassphrasechange was called.");

    // TODO: get rid of these .c_str() calls by implementing SecureString::operator=(std::string)
    // Alternately, find a way to make params[0] mlock()'d to begin with.
    SecureString strOldWalletPass;
    strOldWalletPass.reserve(100);
    strOldWalletPass = params[0].get_str().c_str();

    SecureString strNewWalletPass;
    strNewWalletPass.reserve(100);
    strNewWalletPass = params[1].get_str().c_str();

    if (strOldWalletPass.length() < 1 || strNewWalletPass.length() < 1)
        throw runtime_error(
            "walletpassphrasechange <oldpassphrase> <newpassphrase>\n"
            "Changes the wallet passphrase from <oldpassphrase> to <newpassphrase>.");

    if (!pwalletMain->ChangeWalletPassphrase(strOldWalletPass, strNewWalletPass))
        throw JSONRPCError(RPC_WALLET_PASSPHRASE_INCORRECT, "Error: The wallet passphrase entered was incorrect.");

    return NullUniValue;
}

UniValue walletconfirmbackup(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "walletconfirmbackup \"emergency recovery phrase\" ( acknowledge_imports )\n"
            "\nCAUTION: This is an internal method that is not intended to be called directly by\n"
            "users. Please use the ycashd-wallet-tool utility (built or installed in the same directory\n"
            "as ycashd) instead. In particular, this method should not be used from ycash-cli, in order\n"
            "to avoid exposing the recovery phrase on the command line.\n\n"
            "Notify the wallet that the user has backed up the emergency recovery phrase,\n"
            "which can be obtained by making a call to z_exportwallet. The ycashd embedded wallet\n"
            "requires confirmation that the emergency recovery phrase has been backed up before it\n"
            "will permit new spending keys or addresses to be generated.\n"
            "\nIf the wallet contains keys imported from outside the ZIP-32 derivation tree\n"
            "(see getwalletinfo.has_external_imports), the recovery phrase alone is not a\n"
            "complete backup. In that case this call requires the second argument\n"
            "`acknowledge_imports=true` to confirm the caller understands that wallet.dat\n"
            "or z_exportwallet must also be preserved.\n"
            "\nArguments:\n"
            "1. \"emergency recovery phrase\" (string, required) The full recovery phrase returned as part\n"
            "   of the data returned by z_exportwallet. An error will be returned if the value provided\n"
            "   does not match the wallet's existing emergency recovery phrase.\n"
            "2. acknowledge_imports        (bool, optional, default=false) Must be true if the wallet\n"
            "   contains externally-imported keys; ignored otherwise.\n"
            "\nExamples:\n"
            + HelpExampleRpc("walletconfirmbackup", "\"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art\"")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    EnsureWalletIsUnlocked();

    // If the wallet contains externally-imported keys, the recovery phrase is
    // not a complete backup -- require the caller to acknowledge this before
    // we flip MnemonicVerified to true.
    if (pwalletMain->HasExternalImports()) {
        bool acknowledged = (params.size() > 1 && !params[1].isNull())
                                ? params[1].get_bool()
                                : false;
        if (!acknowledged) {
            throw JSONRPCError(
                    RPC_WALLET_ERROR,
                    "This wallet contains keys imported from outside the ZIP-32 derivation tree. "
                    "The emergency recovery phrase alone will NOT recover funds at imported "
                    "addresses. Back up wallet.dat or run z_exportwallet first, then re-issue "
                    "this call with acknowledge_imports=true.");
        }
    }

    SecureString strMnemonicPhrase(params[0].get_str());
    boost::trim(strMnemonicPhrase);
    if (pwalletMain->VerifyMnemonicSeed(strMnemonicPhrase)) {
        return NullUniValue;
    } else {
        throw JSONRPCError(
                RPC_WALLET_PASSPHRASE_INCORRECT,
                "Error: The emergency recovery phrase entered was incorrect.");
    }
}


UniValue walletlock(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (pwalletMain->IsCrypted() && (fHelp || params.size() != 0))
        throw runtime_error(
            "walletlock\n"
            "\nRemoves the wallet encryption key from memory, locking the wallet.\n"
            "After calling this method, you will need to call walletpassphrase again\n"
            "before being able to call any methods which require the wallet to be unlocked.\n"
            "\nExamples:\n"
            "\nSet the passphrase for 2 minutes to perform a transaction\n"
            + HelpExampleCli("walletpassphrase", "\"my pass phrase\" 120") +
            "\nPerform a send (requires passphrase set)\n"
            + HelpExampleCli("sendtoaddress", "\"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\" 1.0") +
            "\nClear the passphrase since we are done before 2 minutes is up\n"
            + HelpExampleCli("walletlock", "") +
            "\nAs json rpc call\n"
            + HelpExampleRpc("walletlock", "")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    if (fHelp)
        return true;
    if (!pwalletMain->IsCrypted())
        throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Error: running with an unencrypted wallet, but walletlock was called.");

    {
        LOCK(cs_nWalletUnlockTime);
        pwalletMain->Lock();
        nWalletUnlockTime = 0;
    }

    return NullUniValue;
}


UniValue encryptwallet(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    std::string disabledMsg = "";
    if (!fExperimentalDeveloperEncryptWallet) {
        disabledMsg = experimentalDisabledHelpMsg("encryptwallet", {"developerencryptwallet"});
    }

    if (!pwalletMain->IsCrypted() && (fHelp || params.size() != 1))
        throw runtime_error(
            "encryptwallet \"passphrase\"\n"
            + disabledMsg +
            "\nEncrypts the wallet with 'passphrase'. This is for first time encryption.\n"
            "After this, any calls that interact with private keys such as sending or signing \n"
            "will require the passphrase to be set prior the making these calls.\n"
            "Use the walletpassphrase call for this, and then walletlock call.\n"
            "If the wallet is already encrypted, use the walletpassphrasechange call.\n"
            "Note that this will shutdown the server.\n"
            "Wallet encryption is experimental, and this API should be used with caution.\n"
            "\nArguments:\n"
            "1. \"passphrase\"    (string) The pass phrase to encrypt the wallet with. It must be at least 1 character, but should be long.\n"
            "\nExamples:\n"
            "\nEncrypt you wallet\n"
            + HelpExampleCli("encryptwallet", "\"my pass phrase\"") +
            "\nNow set the passphrase to use the wallet, such as for signing or sending Ycash\n"
            + HelpExampleCli("walletpassphrase", "\"my pass phrase\"") +
            "\nNow we can so something like sign\n"
            + HelpExampleCli("signmessage", "\"zcashaddress\" \"test message\"") +
            "\nNow lock the wallet again by removing the passphrase\n"
            + HelpExampleCli("walletlock", "") +
            "\nAs a JSON RPC call\n"
            + HelpExampleRpc("encryptwallet", "\"my pass phrase\"")
        );

    std::optional<yugenwallet::EngineHold> yugenHold;   // the Yugen seed moves with no engine running, before the locks
    if (!fHelp) yugenHold.emplace(60);
    LOCK2(cs_main, pwalletMain->cs_wallet);

    if (fHelp)
        return true;
    if (!fExperimentalDeveloperEncryptWallet) {
        throw JSONRPCError(RPC_WALLET_ENCRYPTION_FAILED, "Error: wallet encryption is disabled.");
    }
    if (pwalletMain->IsCrypted())
        throw JSONRPCError(RPC_WALLET_WRONG_ENC_STATE, "Error: running with an encrypted wallet, but encryptwallet was called.");

    // TODO: get rid of this .c_str() by implementing SecureString::operator=(std::string)
    // Alternately, find a way to make params[0] mlock()'d to begin with.
    SecureString strWalletPass;
    strWalletPass.reserve(100);
    strWalletPass = params[0].get_str().c_str();

    if (strWalletPass.length() < 1)
        throw runtime_error(
            "encryptwallet <passphrase>\n"
            "Encrypts the wallet with <passphrase>.");

    // N-A5: the Yugen seed must be in wallet.dat (not the engine's state file) before the wallet is encrypted
    {
        std::string yerr;
        if (!yugenwallet::MigrateLegacySeed(yerr))
            throw JSONRPCError(RPC_WALLET_ENCRYPTION_FAILED, "Error: the Yugen account seed could not be moved into the wallet: " + yerr);
    }
    if (!pwalletMain->EncryptWallet(strWalletPass))
        throw JSONRPCError(RPC_WALLET_ENCRYPTION_FAILED, "Error: Failed to encrypt the wallet.");

    // BDB seems to have a bad habit of writing old data into
    // slack space in .dat files; that is bad if the old data is
    // unencrypted private keys. So:
    StartShutdown();
    return "wallet encrypted; Ycash server stopping, restart to run with encrypted wallet. The keypool has been flushed, you need to make a new backup.";
}

UniValue lockunspent(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "lockunspent unlock [{\"txid\":\"txid\",\"vout\":n},...]\n"
            "\nUpdates list of temporarily unspendable outputs.\n"
            "Temporarily lock (unlock=false) or unlock (unlock=true) specified transparent transaction outputs.\n"
            "A locked transaction output will not be chosen by automatic coin selection, when spending Ycash.\n"
            "With -yellowback, an outpoint the Yellowback wallet layer holds cannot be unlocked here (yed-locked-outpoint):\n"
            "spending it outside the overlay would burn its YED. Use yed_unlockcoin for that, deliberately.\n"
            "Locks are stored in memory only. Nodes start with zero locked outputs, and the locked output list\n"
            "is always cleared (by virtue of process exit) when a node stops or fails.\n"
            "Also see the listunspent call\n"
            "\nArguments:\n"
            "1. unlock            (boolean, required) Whether to unlock (true) or lock (false) the specified transactions\n"
            "2. \"transactions\"  (string, required) A json array of objects. Each object the txid (string) vout (numeric)\n"
            "     [           (json array of json objects)\n"
            "       {\n"
            "         \"txid\":\"id\",    (string) The transaction id\n"
            "         \"vout\": n         (numeric) The output number\n"
            "       }\n"
            "       ,...\n"
            "     ]\n"

            "\nResult:\n"
            "true|false    (boolean) Whether the command was successful or not\n"

            "\nExamples:\n"
            "\nList the unspent transactions\n"
            + HelpExampleCli("listunspent", "") +
            "\nLock an unspent transaction\n"
            + HelpExampleCli("lockunspent", "false \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"") +
            "\nList the locked transactions\n"
            + HelpExampleCli("listlockunspent", "") +
            "\nUnlock the transaction again\n"
            + HelpExampleCli("lockunspent", "true \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"") +
            "\nAs a JSON RPC call\n"
            + HelpExampleRpc("lockunspent", "false, \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    if (params.size() == 1)
        RPCTypeCheck(params, boost::assign::list_of(UniValue::VBOOL));
    else
        RPCTypeCheck(params, boost::assign::list_of(UniValue::VBOOL)(UniValue::VARR));

    bool fUnlock = params[0].get_bool();

    if (params.size() == 1) {
        if (fUnlock) {
            pwalletMain->UnlockAllCoins();
            // H5: never leave YED spendable as plain YEC — re-apply the overlay's own locks.
            if (yellowback::g_yellowbackWallet) yellowback::g_yellowbackWallet->ReapplyLocks();
        }
        return true;
    }

    UniValue outputs = params[1].get_array();
    std::vector<COutPoint> outpoints;
    for (size_t idx = 0; idx < outputs.size(); idx++) {
        const UniValue& output = outputs[idx];
        if (!output.isObject())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected object");
        const UniValue& o = output.get_obj();

        RPCTypeCheckObj(o, boost::assign::map_list_of("txid", UniValue::VSTR)("vout", UniValue::VNUM));

        string txid = find_value(o, "txid").get_str();
        if (!IsHex(txid))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected hex txid");

        int nOutput = find_value(o, "vout").get_int();
        if (nOutput < 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, vout must be positive");

        COutPoint outpt(uint256S(txid), nOutput);

        // H5: a Yellowback-held outpoint is not *unlockable* here, and a call naming one applies
        // nothing at all (the loop is checked before any lock is touched below). Only unlocking is
        // guarded: unlocking would expose the coin to automatic selection and burn its YED, while
        // locking one is harmless and is what the overlay itself does, so fUnlock gates the check.
        if (fUnlock && yellowback::g_yellowbackWallet && yellowback::g_yellowbackWallet->IsYellowbackLocked(outpt)) {
            throw JSONRPCError(RPC_WALLET_ERROR, "yed-locked-outpoint: " + outpt.ToString() +
                               " holds YED; spending it outside the overlay would burn it. Use"
                               " yed_unlockcoin \"<txid>\" <n> \"I understand this burns YED\" to release it deliberately.");
        }
        outpoints.push_back(outpt);
    }
    for (COutPoint& outpt : outpoints) {
        if (fUnlock)
            pwalletMain->UnlockCoin(outpt);
        else
            pwalletMain->LockCoin(outpt);
    }

    return true;
}

UniValue listlockunspent(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 0)
        throw runtime_error(
            "listlockunspent\n"
            "\nReturns list of temporarily unspendable transparent outputs.\n"
            "See the lockunspent call to lock and unlock transactions for spending.\n"
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"txid\" : \"transactionid\",     (string) The transaction id locked\n"
            "    \"vout\" : n                      (numeric) The vout value\n"
            "  }\n"
            "  ,...\n"
            "]\n"
            "\nExamples:\n"
            "\nList the unspent transactions\n"
            + HelpExampleCli("listunspent", "") +
            "\nLock an unspent transaction\n"
            + HelpExampleCli("lockunspent", "false \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"") +
            "\nList the locked transactions\n"
            + HelpExampleCli("listlockunspent", "") +
            "\nUnlock the transaction again\n"
            + HelpExampleCli("lockunspent", "true \"[{\\\"txid\\\":\\\"a08e6907dbbd3d809776dbfc5d82e371b764ed838b5655e72f463568df1aadf0\\\",\\\"vout\\\":1}]\"") +
            "\nAs a JSON RPC call\n"
            + HelpExampleRpc("listlockunspent", "")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    vector<COutPoint> vOutpts;
    pwalletMain->ListLockedCoins(vOutpts);

    UniValue ret(UniValue::VARR);

    for (COutPoint &outpt : vOutpts) {
        UniValue o(UniValue::VOBJ);

        o.pushKV("txid", outpt.hash.GetHex());
        o.pushKV("vout", (int)outpt.n);
        ret.push_back(o);
    }

    return ret;
}

UniValue settxfee(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableSetTxFee || fHelp || params.size() < 1 || params.size() > 1)
        throw runtime_error(
            "settxfee amount\n"
            + Deprecated(fEnableSetTxFee,
                         "settxfee",
                         "It is strongly recommended to use the default ZIP 317 fee, which is not\n"
                         "expressible using settxfee.") +
            "\nSet the preferred transaction fee rate per 1000 bytes. This is only used by legacy transaction creation APIs (sendtoaddress, sendmany, and fundrawtransaction). Overwrites the paytxfee parameter.\n"
            "\nArguments:\n"
            "1. amount         (numeric, required) The transaction fee rate in " + CURRENCY_UNIT + " per 1000 bytes rounded to the nearest 0.00000001\n"
            "\nResult\n"
            "true|false        (boolean) Returns true if successful\n"
            "\nExamples:\n"
            + HelpExampleCli("settxfee", "0.00001")
            + HelpExampleRpc("settxfee", "0.00001")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    // Amount
    CAmount nAmount = AmountFromValue(params[0]);

    payTxFee = CFeeRate(nAmount, 1000);
    return true;
}

CAmount getBalanceZaddr(std::optional<libzcash::PaymentAddress> address, const std::optional<int>& asOfHeight, int minDepth = 1, int maxDepth = INT_MAX, bool ignoreUnspendable=true);

UniValue getwalletinfo(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 1)
        throw runtime_error(
            "getwalletinfo ( asOfHeight )\n"
            "Returns wallet state information.\n"
            "\nArguments:\n"
            "1. " + asOfHeightMessage(false) +
            "\nWith asOfHeight the balance fields are counted afresh at that height, as getbalance asOfHeight counts them.\n"
            "\nResult:\n"
            "{\n"
            "  \"walletversion\": xxxxx,     (numeric) the wallet version\n"
            "  \"balance\": xxxxxxx,         (numeric) the total confirmed transparent balance of the wallet in " + CURRENCY_UNIT + "\n"
            "  \"unconfirmed_balance\": xxx, (numeric, optional) the total unconfirmed transparent balance of the wallet in " + CURRENCY_UNIT + ".\n"
            "                              Not included if `asOfHeight` is specified.\n"
            "  \"immature_balance\": xxxxxx, (numeric) the total immature transparent balance of the wallet in " + CURRENCY_UNIT + "\n"
            "  \"balance_ecc\": xxxxxxx,     (numeric) balance minus balance_pq: every coin of balance that is not post-quantum\n"
            "                             (P2PKH, P2PK, P2SH)\n"
            "  \"balance_pq\": xxxxxxx,      (numeric) the part of balance held by post-quantum addresses (TX_PQPKH)\n"
            "  \"unconfirmed_balance_ecc\": xxx, (numeric, optional) unconfirmed_balance minus unconfirmed_balance_pq.\n"
            "                              Not included if `asOfHeight` is specified.\n"
            "  \"unconfirmed_balance_pq\": xxx,  (numeric, optional) the part of unconfirmed_balance held by post-quantum addresses.\n"
            "                              Not included if `asOfHeight` is specified.\n"
            "  \"pq_by_scheme\": [           (array) balance_pq and unconfirmed_balance_pq by scheme, both schemes always\n"
            "    {\n"
            "      \"pqscheme\": n,              (numeric) 1 or 2\n"
            "      \"pqschemename\": \"name\",     (string) \"SLH-DSA-SHA2-128s\" (1) or \"FN-DSA-512\" (2)\n"
            "      \"balance_pq\": xxx,          (numeric) this scheme's part of balance_pq\n"
            "      \"unconfirmed_balance_pq\": xxx (numeric, optional) this scheme's part of unconfirmed_balance_pq;\n"
            "                                  not included if `asOfHeight` is specified\n"
            "    }, ...\n"
            "  ],\n"
            "  \"shielded_balance\": xxxxxxx,  (numeric) the total confirmed shielded balance of the wallet in " + CURRENCY_UNIT + "\n"
            "  \"shielded_unconfirmed_balance\": xxx, (numeric, optional) the total unconfirmed shielded balance of the wallet in " + CURRENCY_UNIT + ".\n"
            "                              Not included if `asOfHeight` is specified.\n"
            "  \"txcount\": xxxxxxx,         (numeric) the total number of transactions in the wallet\n"
            "  \"keypoololdest\": xxxxxx,    (numeric) the timestamp (seconds since GMT epoch) of the oldest pre-generated key in the key pool\n"
            "  \"keypoolsize\": xxxx,        (numeric) how many new keys are pre-generated\n"
            "  \"yed_held\": true|false,     (boolean) this wallet has held YED or issued a YED holder key (a write-once\n"
            "                             wallet.dat marker): start-up refuses it where Yellowback is not live, unless -yellowback=0\n"
            "  \"yed_unlocked\": true|false, (boolean) true exactly when yed_held is true and Yellowback is not live (the node was started\n"
            "                             with -yellowback=0, on the command line or in the config file): this wallet's YED outputs are\n"
            "                             not locked, and a send that spends one destroys the YED it carries\n"
            "  \"unlocked_until\": ttt,      (numeric) the timestamp in seconds since epoch (midnight Jan 1 1970 GMT) that the wallet is unlocked for transfers, or 0 if the wallet is locked\n"
            "  \"paytxfee\": x.xxxx,         (numeric) the preferred transaction fee rate used for transactions created by legacy APIs, set in " + CURRENCY_UNIT + " per 1000 bytes\n"
            "  \"mnemonic_seedfp\": \"uint256\", (string) the BLAKE2b-256 hash of the HD seed derived from the wallet's emergency recovery phrase\n"
            "  \"legacy_seedfp\": \"uint256\",   (string, optional) if this wallet was created prior to release 4.5.2, this will contain the BLAKE2b-256\n"
            "                                    hash of the legacy HD seed that was used to derive Sapling addresses prior to the 4.5.2 upgrade to mnemonic\n"
            "                                    emergency recovery phrases. This field was previously named \"seedfp\".\n"
            "  \"has_external_imports\": true,   (bool, optional) only present and true when the wallet contains keys imported from outside the ZIP-32\n"
            "                                    derivation tree (importprivkey, z_importkey, importwallet). When set, the recovery phrase alone is NOT\n"
            "                                    a complete backup. Back up wallet.dat or run z_exportwallet to capture the imported keys.\n"
            "  \"external_imports_warning\": \"...\", (string, optional) human-readable warning, only present when has_external_imports is true.\n"
            "  \"lookahead_incomplete\": true|false, (bool) true when the wallet may have missed a transparent coin: while encrypted and locked\n"
            "                                    (when it cannot derive the keys of the addresses of its seed it has not issued; it\n"
            "                                    watches the next -keypool + 1 of each chain by their key IDs, a payment to one being a\n"
            "                                    watch-only coin until walletpassphrase) it saw a block transaction paying an address of\n"
            "                                    its seed that leaves fewer than -keypool + 1 addresses it holds or watches beyond it, so\n"
            "                                    a later payment past them would be missed; or a write of a key it saw paid failed. An\n"
            "                                    ordinary block, a wallet whose seed no other wallet uses and a locked restart set\n"
            "                                    nothing. (A wallet encrypted by an older release and not unlocked since cannot tell, and\n"
            "                                    is set by a new block with an output it cannot check.) Kept in the wallet file; the remedy\n"
            "                                    is a rescan of the missed range with the wallet unlocked, which clears it: an import RPC\n"
            "                                    with rescan (importprivkey, importpubkey, importaddress, importwallet, z_importkey,\n"
            "                                    z_importviewingkey, z_importwallet) run while unlocked, or -rescan for an unencrypted\n"
            "                                    wallet; an encrypted wallet's start-up scan (-rescan included) always runs locked. Or\n"
            "                                    restore the recovery phrase into a new wallet file (-wallet=<new file> -mnemonicfile=<file>),\n"
            "                                    which finds the coin.\n"
            "  \"restore_in_progress\": true|false, (bool) true while the wallet, created from a recovery phrase (-mnemonicfile), has not\n"
            "                                    completed its scan of the chain from genesis: its balances and transactions may be\n"
            "                                    incomplete. Every start of the node scans from genesis again until one scan completes\n"
            "                                    with the node synced, or with the node at its header tip (blocks >= headers) and peers\n"
            "                                    for 60 s on a chain no new block extends (regtest: at once). An interrupted restore\n"
            "                                    resumes this way; a restore made before the node had the chain completes at the first\n"
            "                                    restart after it has synced, and getinfo's errors asks for that restart once the node\n"
            "                                    has synced).\n"
            "}\n"
            "\nbalance counts confirmed coins and this wallet's own unconfirmed outputs (a transaction whose every input\n"
            "is this wallet's, such as change); unconfirmed_balance counts the other unconfirmed outputs (payments from\n"
            "others). Post-quantum coins are transparent: balance = balance_ecc + balance_pq and\n"
            "unconfirmed_balance = unconfirmed_balance_ecc + unconfirmed_balance_pq, by the same rule.\n"
            "\nExamples:\n"
            + HelpExampleCli("getwalletinfo", "")
            + HelpExampleRpc("getwalletinfo", "")
        );

    auto asOfHeight = parseAsOfHeight(params, 0);

    pwalletMain->MaybeCompleteRestore();   // beta4 item 2b: a restore on a parked chain completes at its header tip
    LOCK2(cs_main, pwalletMain->cs_wallet);

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("walletversion", pwalletMain->GetVersion());
    // = GetBalance(asOfHeight) and, without asOfHeight, GetUnconfirmedTransparentBalance(), in one pass
    const WalletBalanceSplit split = GetWalletBalanceSplit(asOfHeight);
    obj.pushKV("balance",       ValueFromAmount(split.balance));
    if (!asOfHeight.has_value()) {
        obj.pushKV("unconfirmed_balance", ValueFromAmount(split.unconfirmed));
    }
    obj.pushKV("immature_balance",    ValueFromAmount(pwalletMain->GetImmatureBalance(asOfHeight)));
    {
        // The split by address type (beta2 item 15): ECC = the existing figure minus its post-quantum part.
        const PQAmounts& pqBal = split.pqBalance;
        const PQAmounts& pqUnc = split.pqUnconfirmed;
        obj.pushKV("balance_ecc", ValueFromAmount(split.balance - pqBal.Total()));
        obj.pushKV("balance_pq", ValueFromAmount(pqBal.Total()));
        if (!asOfHeight.has_value()) {
            obj.pushKV("unconfirmed_balance_ecc", ValueFromAmount(split.unconfirmed - pqUnc.Total()));
            obj.pushKV("unconfirmed_balance_pq", ValueFromAmount(pqUnc.Total()));
        }
        UniValue byScheme(UniValue::VARR);
        for (uint8_t scheme : PQBalanceSchemes()) {
            UniValue s(UniValue::VOBJ);
            PushPQScheme(s, scheme);
            s.pushKV("balance_pq", ValueFromAmount(pqBal.byScheme[scheme]));
            if (!asOfHeight.has_value())
                s.pushKV("unconfirmed_balance_pq", ValueFromAmount(pqUnc.byScheme[scheme]));
            byScheme.push_back(s);
        }
        obj.pushKV("pq_by_scheme", byScheme);
    }
    obj.pushKV("shielded_balance",    FormatMoney(getBalanceZaddr(std::nullopt, asOfHeight, 1, INT_MAX)));
    if (!asOfHeight.has_value()) {
        obj.pushKV("shielded_unconfirmed_balance", FormatMoney(getBalanceZaddr(std::nullopt, asOfHeight, 0, 0)));
    }
    obj.pushKV("txcount",       (int)pwalletMain->mapWallet.size());
    obj.pushKV("keypoololdest", pwalletMain->GetOldestKeyPoolTime());
    obj.pushKV("keypoolsize",   (int)pwalletMain->GetKeyPoolSize());
    obj.pushKV("yed_held",      pwalletMain->IsYedHeld());
    obj.pushKV("yed_unlocked",  pwalletMain->IsYedHeld() && !yellowback::g_yellowbackLive);
    if (pwalletMain->IsCrypted())
        obj.pushKV("unlocked_until", nWalletUnlockTime);
    obj.pushKV("paytxfee",      ValueFromAmount(payTxFee.GetFeePerK()));
    auto mnemonicChain = pwalletMain->GetMnemonicHDChain();
    if (mnemonicChain.has_value())
         obj.pushKV("mnemonic_seedfp", mnemonicChain.value().GetSeedFingerprint().GetHex());
    // TODO: do we really need to return the legacy seed fingerprint if we're
    // no longer using it to generate any new keys? What do people actually use
    // the fingerprint for?
    auto legacySeed = pwalletMain->GetLegacyHDSeed();
    if (legacySeed.has_value())
        obj.pushKV("legacy_seedfp", legacySeed.value().Fingerprint().GetHex());
    obj.pushKV("lookahead_incomplete", pwalletMain->fLegacyTKeyLookaheadIncomplete);
    obj.pushKV("restore_in_progress", pwalletMain->RestoreInProgress());   // review M-c
    if (pwalletMain->HasExternalImports()) {
        obj.pushKV("has_external_imports", true);
        obj.pushKV("external_imports_warning",
                   "Wallet contains keys imported from outside the ZIP-32 derivation tree. "
                   "Restoring from the emergency recovery phrase alone will NOT recover funds "
                   "at these addresses. Back up wallet.dat or run z_exportwallet to preserve "
                   "the imported keys.");
    }
    return obj;
}

UniValue resendwallettransactions(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() != 0)
        throw runtime_error(
            "resendwallettransactions\n"
            "Immediately re-broadcast unconfirmed wallet transactions to all peers.\n"
            "Intended only for testing; the wallet code periodically re-broadcasts\n"
            "automatically.\n"
            "Returns array of transaction ids that were re-broadcast.\n"
            );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    std::vector<uint256> txids = pwalletMain->ResendWalletTransactionsBefore(GetTime());
    UniValue result(UniValue::VARR);
    for (const uint256& txid : txids)
    {
        result.push_back(txid.ToString());
    }
    return result;
}

UniValue listunspent(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 6)
        throw runtime_error(
            "listunspent ( minconf maxconf [\"address\",...] includeUnsafe queryOptions asOfHeight )\n"
            "\nReturns array of unspent transparent transaction outputs with between minconf and\n"
            "maxconf (inclusive) confirmations. Use `z_listunspent` instead to see information\n"
            "related to unspent shielded notes. Results may be optionally filtered to only include\n"
            "txouts paid to specified addresses.\n"
            "\nArguments:\n"
            "1. minconf          (numeric, optional, default=1) The minimum confirmations to filter\n"
            "2. maxconf          (numeric, optional, default=9999999) The maximum confirmations to filter\n"
            "3. \"addresses\"    (string) A json array of Ycash addresses to filter\n"
            "    [\n"
            "      \"address\"   (string) Ycash address\n"
            "      ,...\n"
            "    ]\n"
            "4. includeUnsafe    (bool, optional, default=true) Include outputs that are not safe to spend. Currently, only the default value is supported.\n"
            "5. queryOptions     (object, optional, default={}) JSON with query options. Currently, only the default value is supported.\n"
            "6. " + asOfHeightMessage(true) +
            "\nResult\n"
            "[                   (array of json object)\n"
            "  {\n"
            "    \"txid\" : \"txid\",          (string) the transaction id \n"
            "    \"vout\" : n,               (numeric) the vout value\n"
            "    \"generated\" : true|false  (boolean) true if txout is a coinbase transaction output\n"
            "    \"address\" : \"address\",    (string) the Ycash address\n"
            "    \"scriptPubKey\" : \"key\",   (string) the script key\n"
            "    \"amount\" : x.xxx,         (numeric) the transaction amount in " + CURRENCY_UNIT + "\n"
            "    \"amountZat\" : xxxx        (numeric) the transaction amount in " + MINOR_CURRENCY_UNIT + "\n"
            "    \"confirmations\" : n,      (numeric) The number of confirmations\n"
            "    \"redeemScript\" : n        (string) The redeemScript if scriptPubKey is P2SH\n"
            "    \"spendable\" : xxx         (bool) Whether we have the private keys to spend this output\n"
            "  }\n"
            "  ,...\n"
            "]\n"
            "\nBitcoin compatibility:\n"
            "Compatible up to five arguments, but can only use the default value for `includeUnsafe` and `queryOptions`."
            "\nExamples\n"
            + HelpExampleCli("listunspent", "")
            + HelpExampleCli("listunspent", "6 9999999 \"[\\\"s1iZaRoYtafWspcieQxg6hhaU4DfZyAdGQf\\\",\\\"s1RSr6xec6Cc98emM4cdq45rkVekHMjRWbw\\\"]\"")
            + HelpExampleRpc("listunspent", "6, 9999999 \"[\\\"s1iZaRoYtafWspcieQxg6hhaU4DfZyAdGQf\\\",\\\"s1RSr6xec6Cc98emM4cdq45rkVekHMjRWbw\\\"]\"")
        );

    RPCTypeCheck(params, boost::assign::list_of(UniValue::VNUM)(UniValue::VNUM)(UniValue::VARR));

    auto asOfHeight = parseAsOfHeight(params, 5);

    int nMinDepth = parseMinconf(1, params, 0, asOfHeight);

    int nMaxDepth = 9999999;
    if (params.size() > 1)
        nMaxDepth = params[1].get_int();

    KeyIO keyIO(Params());
    std::set<CTxDestination> destinations;
    if (params.size() > 2) {
        UniValue inputs = params[2].get_array();
        for (size_t idx = 0; idx < inputs.size(); idx++) {
            auto destStr = inputs[idx].get_str();
            CTxDestination dest = keyIO.DecodeDestination(destStr);
            if (!IsValidDestination(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Ycash transparent address: ") + destStr);
            }
            if (!destinations.insert(dest).second) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameter, duplicated address: ") + destStr);
            }
        }
    }

    if (params.size() > 3 && params[3].get_bool() != false) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "includeUnsafe must be set to false");
    }

    if (params.size() > 4 && !params[4].get_obj().empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "queryOptions must be set to {}");
    }

    LOCK2(cs_main, pwalletMain->cs_wallet);

    UniValue results(UniValue::VARR);
    vector<COutput> vecOutputs;
    pwalletMain->AvailableCoins(
            vecOutputs,
            asOfHeight,
            false,        // fOnlyConfirmed
            nullptr,      // coinControl
            true,         // fIncludeZeroValue
            true,         // fIncludeCoinBase
            false,        // fOnlySpendable
            nMinDepth,
            destinations);
    for (const COutput& out : vecOutputs) {
        if (out.nDepth < nMinDepth || out.nDepth > nMaxDepth)
            continue;

        CTxDestination address;
        const CScript& scriptPubKey = out.tx->vout[out.i].scriptPubKey;
        bool fValidAddress = ExtractDestination(scriptPubKey, address);

        UniValue entry(UniValue::VOBJ);
        entry.pushKV("txid", out.tx->GetHash().GetHex());
        entry.pushKV("vout", out.i);
        entry.pushKV("generated", out.tx->IsCoinBase());

        if (fValidAddress) {
            entry.pushKV("address", keyIO.EncodeDestination(address));

            if (scriptPubKey.IsPayToScriptHash()) {
                const CScriptID& hash = std::get<CScriptID>(address);
                CScript redeemScript;
                if (pwalletMain->GetCScript(hash, redeemScript))
                    entry.pushKV("redeemScript", HexStr(redeemScript.begin(), redeemScript.end()));
            }
        }

        entry.pushKV("scriptPubKey", HexStr(scriptPubKey.begin(), scriptPubKey.end()));
        entry.pushKV("amount", ValueFromAmount(out.tx->vout[out.i].nValue));
        entry.pushKV("amountZat", out.tx->vout[out.i].nValue);
        entry.pushKV("confirmations", out.nDepth);
        entry.pushKV("spendable", out.fSpendable);
        results.push_back(std::move(entry));
    }

    return results;
}

UniValue z_listunspent(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 5)
        throw runtime_error(
            "z_listunspent ( minconf maxconf includeWatchonly [\"zaddr\",...] asOfHeight )\n"
            "\nReturns an array of unspent shielded notes with between minconf and maxconf (inclusive)\n"
            "confirmations. Results may be optionally filtered to only include notes sent to specified\n"
            "addresses.\n"
            "When minconf is 0, unspent notes with zero confirmations are returned, even though they are\n"
            "not immediately spendable.\n"
            "\nArguments:\n"
            "1. minconf          (numeric, optional, default=1) The minimum confirmations to filter\n"
            "2. maxconf          (numeric, optional, default=9999999) The maximum confirmations to filter\n"
            "3. includeWatchonly (bool, optional, default=false) Also include watchonly addresses (see 'z_importviewingkey')\n"
            "4. \"addresses\"      (string) A json array of shielded addresses to filter on.  Duplicate addresses not allowed.\n"
            "    [\n"
            "      \"address\"     (string) Sprout, Sapling, or Unified address\n"
            "      ,...\n"
            "    ]\n"
            "5. " + asOfHeightMessage(true) +
            "\nResult (output indices for only one value pool will be present):\n"
            "[                             (array of json object)\n"
            "  {\n"
            "    \"txid\" : \"txid\",                   (string) the transaction id \n"
            "    \"pool\" : \"sprout|sapling|orchard\",   (string) The shielded value pool\n"
            "    \"jsindex\" (sprout) : n,            (numeric) the joinsplit index\n"
            "    \"jsoutindex\" (sprout) : n,         (numeric) the output index of the joinsplit\n"
            "    \"outindex\" (sapling, orchard) : n, (numeric) the Sapling output or Orchard action index\n"
            "    \"confirmations\" : n,               (numeric) the number of confirmations\n"
            "    \"spendable\" : true|false,          (boolean) true if note can be spent by wallet, false if address is watchonly\n"
            "    \"account\" : n,                     (numeric, optional) the unified account ID, if applicable\n"
            "    \"address\" : \"address\",             (string, optional) the shielded address, omitted if this note was sent to an internal receiver\n"
            "    \"amount\": xxxxx,                   (numeric) the amount of value in the note\n"
            "    \"memo\": \"hexmemo\",                 (string) hexadecimal string representation of memo field\n"
            "    \"memoStr\": \"memo\",                 (string, optional) UTF-8 string representation of memo field (if it contains valid UTF-8).\n"
            "    \"change\": true|false,              (boolean) true if the address that received the note is also one of the sending addresses\n"
            "  }\n"
            "  ,...\n"
            "]\n"

            "\nExamples\n"
            + HelpExampleCli("z_listunspent", "")
            + HelpExampleCli("z_listunspent", "6 9999999 false \"[\\\"ys1s7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlkngh9slya\\\",\\\"ys1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlknghgfflq\\\"]\"")
            + HelpExampleRpc("z_listunspent", "6 9999999 false \"[\\\"ys1s7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlkngh9slya\\\",\\\"ys1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlknghgfflq\\\"]\"")
        );

    RPCTypeCheck(params, boost::assign::list_of(UniValue::VNUM)(UniValue::VNUM)(UniValue::VBOOL)(UniValue::VARR));

    auto asOfHeight = parseAsOfHeight(params, 4);

    int nMinDepth = parseMinconf(1, params, 0, asOfHeight);

    int nMaxDepth = 9999999;
    if (params.size() > 1) {
        nMaxDepth = params[1].get_int();
    }
    if (nMaxDepth < nMinDepth) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Maximum number of confirmations must be greater or equal to the minimum number of confirmations");
    }

    bool fIncludeWatchonly = false;
    if (params.size() > 2) {
        fIncludeWatchonly = params[2].get_bool();
    }

    // The Yugen account's unspent notes (N-A1; "pool": "yugen"), fetched before the locks. A filter of
    // Yugen addresses only lists them; a filter mixing Yugen and other addresses is refused.
    UniValue yugenRows(UniValue::VARR);
    {
        bool yugenOnly = false, anyYugen = false;
        // Only a non-empty array naming a Yugen address takes this path; any other filter is checked as before.
        if (yugenwallet::Configured() && params.size() > 3 && params[3].isArray() && !params[3].empty()) {
            for (const UniValue& o : params[3].getValues())
                anyYugen |= o.isStr() && yugenwallet::LooksLikeYugenAddress(o.get_str());
        }
        if (anyYugen) {
            yugenOnly = true;
            for (const UniValue& o : params[3].getValues()) {
                const bool y = o.isStr() && yugenwallet::LooksLikeYugenAddress(o.get_str());
                if (y && !yugenwallet::IsOwnAddress(o.get_str()))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, Yugen address not in this wallet: " + o.get_str());
                yugenOnly &= y;
            }
            if (!yugenOnly)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, list Yugen addresses apart from other addresses");
        }
        if (yugenwallet::Exists() && (params.size() <= 3 || yugenOnly) && !asOfHeight.has_value()) {
            const UniValue rows = yugenwallet::NoteRows(true, nMinDepth, true);
            for (const auto& r : rows.getValues())
                if (r["confirmations"].get_int() <= nMaxDepth) yugenRows.push_back(r);
        }
        if (yugenOnly) return yugenRows;
    }

    LOCK2(cs_main, pwalletMain->cs_wallet);

    std::optional<NoteFilter> noteFilter = std::nullopt;
    std::set<std::pair<libzcash::SproutPaymentAddress, uint256>> sproutNullifiers;
    std::set<std::pair<libzcash::SaplingPaymentAddress, libzcash::nullifier_t>> saplingNullifiers;

    KeyIO keyIO(Params());
    // User has supplied zaddrs to filter on
    if (params.size() > 3) {
        UniValue addresses = params[3].get_array();
        if (addresses.size() == 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, addresses array is empty.");
        }

        // Sources
        std::vector<libzcash::PaymentAddress> sourceAddrs;
        for (const UniValue& o : addresses.getValues()) {
            if (!o.isStr()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected string");
            }

            auto zaddr = keyIO.DecodePaymentAddress(o.get_str());
            if (!zaddr.has_value()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, string("Invalid parameter, not a valid Ycash address: ") + o.get_str());
            }

            sourceAddrs.push_back(zaddr.value());
        }

        noteFilter = NoteFilter::ForPaymentAddresses(sourceAddrs);
        sproutNullifiers = pwalletMain->GetSproutNullifiers(noteFilter.value().GetSproutAddresses());
        saplingNullifiers = pwalletMain->GetSaplingNullifiers(noteFilter.value().GetSaplingAddresses());

        // If we don't include watchonly addresses, we must reject any address
        // for which we do not have the spending key.
        if (!fIncludeWatchonly && !pwalletMain->HasSpendingKeys(noteFilter.value())) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, string("Invalid parameter, spending key for an address does not belong to the wallet."));
        }
    } else {
        // User did not provide zaddrs, so use default i.e. all addresses
        std::set<libzcash::SproutPaymentAddress> sproutzaddrs = {};
        pwalletMain->GetSproutPaymentAddresses(sproutzaddrs);
        sproutNullifiers = pwalletMain->GetSproutNullifiers(sproutzaddrs);

        // Sapling support
        std::set<libzcash::SaplingPaymentAddress> saplingzaddrs = {};
        pwalletMain->GetSaplingPaymentAddresses(saplingzaddrs);
        saplingNullifiers = pwalletMain->GetSaplingNullifiers(saplingzaddrs);
    }

    UniValue results(UniValue::VARR);

    std::vector<SproutNoteEntry> sproutEntries;
    std::vector<SaplingNoteEntry> saplingEntries;
    std::vector<OrchardNoteMetadata> orchardEntries;
    pwalletMain->GetFilteredNotes(sproutEntries, saplingEntries, orchardEntries, noteFilter, asOfHeight, nMinDepth, nMaxDepth, true, !fIncludeWatchonly, false);
    results.reserve(sproutEntries.size() + saplingEntries.size() + orchardEntries.size());

    for (auto & entry : sproutEntries) {
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("txid", entry.jsop.hash.ToString());
        obj.pushKV("pool", ADDR_TYPE_SPROUT);
        obj.pushKV("jsindex", (int)entry.jsop.js );
        obj.pushKV("jsoutindex", (int)entry.jsop.n);
        obj.pushKV("confirmations", entry.confirmations);
        bool hasSproutSpendingKey = pwalletMain->HaveSproutSpendingKey(entry.address);
        obj.pushKV("spendable", hasSproutSpendingKey);
        obj.pushKV("address", keyIO.EncodePaymentAddress(entry.address));
        obj.pushKV("amount", ValueFromAmount(CAmount(entry.note.value())));
        AddMemo(obj, entry.memo);
        if (hasSproutSpendingKey) {
            obj.pushKV("change", pwalletMain->IsNoteSproutChange(sproutNullifiers, entry.address, entry.jsop));
        }
        results.push_back(std::move(obj));
    }

    for (auto & entry : saplingEntries) {
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("txid", entry.op.hash.ToString());
        obj.pushKV("pool", ADDR_TYPE_SAPLING);
        if (fEnableAddrTypeField) {
            obj.pushKV("type", ADDR_TYPE_SAPLING); //deprecated
        }
        obj.pushKV("outindex", (int)entry.op.n);
        obj.pushKV("confirmations", entry.confirmations);
        bool hasSaplingSpendingKey = pwalletMain->HaveSaplingSpendingKeyForAddress(entry.address);
        obj.pushKV("spendable", hasSaplingSpendingKey);
        auto account = pwalletMain->FindUnifiedAccountByReceiver(entry.address);
        if (account.has_value()) {
            obj.pushKV("account", (uint64_t) account.value());
        }
        auto addr = pwalletMain->GetPaymentAddressForRecipient(entry.op.hash, entry.address);
        if (addr.second != RecipientType::WalletInternalAddress) {
            obj.pushKV("address", keyIO.EncodePaymentAddress(addr.first));
        }
        obj.pushKV("amount", ValueFromAmount(CAmount(entry.note.value()))); // note.value() is equivalent to plaintext.value()
        AddMemo(obj, entry.memo);
        if (hasSaplingSpendingKey) {
            obj.pushKV(
                    "change",
                    pwalletMain->IsNoteSaplingChange(saplingNullifiers, entry.address, entry.op));
        }
        results.push_back(std::move(obj));
    }

    for (auto & entry : orchardEntries) {
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("txid", entry.GetOutPoint().hash.ToString());
        obj.pushKV("pool", ADDR_TYPE_ORCHARD);
        obj.pushKV("outindex", (int)entry.GetOutPoint().n);
        obj.pushKV("confirmations", entry.GetConfirmations());

        // TODO: add a better mechanism for checking whether we have the
        // spending key for an Orchard receiver.
        auto ufvkMeta = pwalletMain->GetUFVKMetadataForReceiver(entry.GetAddress());
        auto account = pwalletMain->GetUnifiedAccountId(ufvkMeta.value().GetUFVKId());
        bool haveSpendingKey = ufvkMeta.has_value() && account.has_value();
        bool isInternal = pwalletMain->IsInternalRecipient(entry.GetAddress());

        std::optional<std::string> addrStr;
        obj.pushKV("spendable", haveSpendingKey);
        if (account.has_value()) {
            obj.pushKV("account", (uint64_t) account.value());
        }
        auto addr = pwalletMain->GetPaymentAddressForRecipient(entry.GetOutPoint().hash, entry.GetAddress());
        if (addr.second != RecipientType::WalletInternalAddress) {
            obj.pushKV("address", keyIO.EncodePaymentAddress(addr.first));
        }
        obj.pushKV("amount", ValueFromAmount(entry.GetNoteValue()));
        AddMemo(obj, entry.GetMemo());
        if (haveSpendingKey) {
            obj.pushKV("change", isInternal);
        }
        results.push_back(std::move(obj));
    }

    results.push_backV(yugenRows.getValues());
    return results;
}


UniValue fundrawtransaction(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableFundRawTransaction || fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "fundrawtransaction \"hexstring\" includeWatching\n"
            + SupportedOnYcash(fEnableFundRawTransaction,
                               "fundrawtransaction",
                               "ycashd has no other call for this raw-transaction step.") +
            "\nAdd transparent inputs to a transaction until it has enough in value to meet its out value.\n"
            "This will not modify existing inputs, and will add one change output to the outputs.\n"
            "The inputs added are ordinary (ECC) coins only: a post-quantum coin is added only when the transaction already names\n"
            "it; with too few ECC coins the call is refused, naming the post-quantum value (spend it with z_sendmany).\n"
            "Note that inputs which were signed may need to be resigned after completion since in/outputs have been added.\n"
            "The inputs added will not be signed, use signrawtransaction for that.\n"
            "Note that all existing inputs must have their previous output transaction be in the wallet.\n"
            "Note that all inputs selected must be of standard form and P2SH scripts must be"
            "in the wallet using importaddress or addmultisigaddress (to calculate fees).\n"
            "Only pay-to-pubkey, multisig, and P2SH versions thereof are currently supported for watch-only\n"
            + HELP_WAITS_FOR_WALLET +
            "\nArguments:\n"
            "1. \"hexstring\"     (string, required) The hex string of the raw transaction\n"
            "2. includeWatching (boolean, optional, default false) Also select inputs which are watch only\n"
            "\nResult:\n"
            "{\n"
            "  \"hex\":       \"value\", (string)  The resulting raw transaction (hex-encoded string)\n"
            "  \"fee\":       n,         (numeric) The fee added to the transaction\n"
            "  \"changepos\": n          (numeric) The position of the added change output, or -1\n"
            "}\n"
            "\"hex\"             \n"
            "\nExamples:\n"
            "\nCreate a transaction with no inputs\n"
            + HelpExampleCli("createrawtransaction", "\"[]\" \"{\\\"myaddress\\\":0.01}\"") +
            "\nAdd sufficient unsigned inputs to meet the output value\n"
            + HelpExampleCli("fundrawtransaction", "\"rawtransactionhex\"") +
            "\nSign the transaction\n"
            + HelpExampleCli("signrawtransaction", "\"fundedtransactionhex\"") +
            "\nSend the transaction\n"
            + HelpExampleCli("sendrawtransaction", "\"signedtransactionhex\"")
            );

    RPCTypeCheck(params, boost::assign::list_of(UniValue::VSTR)(UniValue::VBOOL));

    // parse hex string from parameter
    CTransaction origTx;
    try {
        DecodeHexTx(origTx, params[0].get_str());
    } catch (const std::exception& e) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, std::string("TX decode failed: ") + e.what());
    }

    bool includeWatching = false;
    if (params.size() > 1)
        includeWatching = true;

    WaitForWalletNotified();   // no lock held; the wallet may be locked, as nothing is signed

    CMutableTransaction tx(origTx);
    CAmount nFee = -1;
    string strFailReason;
    int nChangePos = -1;
    if(!pwalletMain->FundTransaction(tx, nFee, nChangePos, strFailReason, includeWatching))
        throw JSONRPCError(RPC_INTERNAL_ERROR, strFailReason);

    UniValue result(UniValue::VOBJ);
    result.pushKV("hex", EncodeHexTx(tx));
    result.pushKV("changepos", nChangePos);
    result.pushKV("fee", ValueFromAmount(nFee));

    return result;
}

UniValue zc_sample_joinsplit(const UniValue& params, bool fHelp)
{
    if (fHelp) {
        throw runtime_error(
            "zcsamplejoinsplit\n"
            "\n"
            "Perform a joinsplit and return the JSDescription.\n"
            );
    }

    LOCK(cs_main);

    ed25519::VerificationKey joinSplitPubKey;
    uint256 anchor = SproutMerkleTree().root();
    std::array<libzcash::JSInput, ZC_NUM_JS_INPUTS> inputs({JSInput(), JSInput()});
    std::array<libzcash::JSOutput, ZC_NUM_JS_OUTPUTS> outputs({JSOutput(), JSOutput()});
    auto samplejoinsplit = JSDescriptionInfo(joinSplitPubKey,
                                  anchor,
                                  inputs,
                                  outputs,
                                  0,
                                  0).BuildDeterministic();

    CDataStream ss(SER_NETWORK, SAPLING_TX_VERSION | (1 << 31));
    ss << samplejoinsplit;

    return HexStr(ss.begin(), ss.end());
}

UniValue zc_benchmark(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp)) {
        return NullUniValue;
    }

    if (fHelp || params.size() < 2) {
        throw runtime_error(
            "zcbenchmark benchmarktype samplecount ( arg )\n"
            "\n"
            "arg (optional): the thread count for createjoinsplit and solveequihash, the JoinSplit hex for\n"
            "verifyjoinsplit.\n"
            "\n"
            "Runs a benchmark of the selected benchmark type samplecount times,\n"
            "returning the running times of each sample.\n"
            "\n"
            "Output: [\n"
            "  {\n"
            "    \"runningtime\": runningtime\n"
            "  },\n"
            "  {\n"
            "    \"runningtime\": runningtime\n"
            "  }\n"
            "  ...\n"
            "]\n"
            );
    }

    LOCK(cs_main);

    std::string benchmarktype = params[0].get_str();
    int samplecount = params[1].get_int();

    if (samplecount <= 0) {
        throw JSONRPCError(RPC_TYPE_ERROR, "Invalid samplecount");
    }

    std::vector<double> sample_times;

    JSDescription samplejoinsplit;

    if (benchmarktype == "verifyjoinsplit") {
        CDataStream ss(ParseHexV(params[2].get_str(), "js"), SER_NETWORK, SAPLING_TX_VERSION | (1 << 31));
        ss >> samplejoinsplit;
    }

    for (int i = 0; i < samplecount; i++) {
        if (benchmarktype == "sleep") {
            sample_times.push_back(benchmark_sleep());
        } else if (benchmarktype == "parameterloading") {
            throw JSONRPCError(RPC_TYPE_ERROR, "Pre-Sapling Sprout parameters have been removed");
        } else if (benchmarktype == "createjoinsplit") {
            if (params.size() < 3) {
                sample_times.push_back(benchmark_create_joinsplit());
            } else {
                int nThreads = params[2].get_int();
                std::vector<double> vals = benchmark_create_joinsplit_threaded(nThreads);
                // Divide by nThreads^2 to get average seconds per JoinSplit because
                // we are running one JoinSplit per thread.
                sample_times.push_back(std::accumulate(vals.begin(), vals.end(), 0.0) / (nThreads*nThreads));
            }
        } else if (benchmarktype == "verifyjoinsplit") {
            sample_times.push_back(benchmark_verify_joinsplit(samplejoinsplit));
#ifdef ENABLE_MINING
        } else if (benchmarktype == "solveequihash") {
            if (params.size() < 3) {
                sample_times.push_back(benchmark_solve_equihash());
            } else {
                int nThreads = params[2].get_int();
                std::vector<double> vals = benchmark_solve_equihash_threaded(nThreads);
                sample_times.insert(sample_times.end(), vals.begin(), vals.end());
            }
#endif
        } else if (benchmarktype == "verifyequihash") {
            sample_times.push_back(benchmark_verify_equihash());
        } else if (benchmarktype == "validatelargetx") {
            // Number of inputs in the spending transaction that we will simulate
            int nInputs = 11130;
            if (params.size() >= 3) {
                nInputs = params[2].get_int();
            }
            sample_times.push_back(benchmark_large_tx(nInputs));
        } else if (benchmarktype == "trydecryptnotes") {
            int nKeys = params[2].get_int();
            sample_times.push_back(benchmark_try_decrypt_sprout_notes(nKeys));
        } else if (benchmarktype == "trydecryptsaplingnotes") {
            int nKeys = params[2].get_int();
            sample_times.push_back(benchmark_try_decrypt_sapling_notes(nKeys));
        } else if (benchmarktype == "incnotewitnesses") {
            int nTxs = params[2].get_int();
            sample_times.push_back(benchmark_increment_sprout_note_witnesses(nTxs));
        } else if (benchmarktype == "incsaplingnotewitnesses") {
            int nTxs = params[2].get_int();
            sample_times.push_back(benchmark_increment_sapling_note_witnesses(nTxs));
        } else if (benchmarktype == "connectblockslow") {
            if (Params().NetworkIDString() != "regtest") {
                throw JSONRPCError(RPC_TYPE_ERROR, "Benchmark must be run in regtest mode");
            }
            sample_times.push_back(benchmark_connectblock_slow());
        } else if (benchmarktype == "connectblocksapling") {
            if (Params().NetworkIDString() != "regtest") {
                throw JSONRPCError(RPC_TYPE_ERROR, "Benchmark must be run in regtest mode");
            }
            sample_times.push_back(benchmark_connectblock_sapling());
        } else if (benchmarktype == "connectblockorchard") {
            if (Params().NetworkIDString() != "regtest") {
                throw JSONRPCError(RPC_TYPE_ERROR, "Benchmark must be run in regtest mode");
            }
            sample_times.push_back(benchmark_connectblock_orchard());
        } else if (benchmarktype == "sendtoaddress") {
            if (Params().NetworkIDString() != "regtest") {
                throw JSONRPCError(RPC_TYPE_ERROR, "Benchmark must be run in regtest mode");
            }
            auto amount = AmountFromValue(params[2]);
            sample_times.push_back(benchmark_sendtoaddress(amount));
        } else if (benchmarktype == "loadwallet") {
            if (Params().NetworkIDString() != "regtest") {
                throw JSONRPCError(RPC_TYPE_ERROR, "Benchmark must be run in regtest mode");
            }
            sample_times.push_back(benchmark_loadwallet());
        } else if (benchmarktype == "listunspent") {
            sample_times.push_back(benchmark_listunspent());
        } else if (benchmarktype == "createsaplingspend") {
            sample_times.push_back(benchmark_create_sapling_spend());
        } else if (benchmarktype == "createsaplingoutput") {
            sample_times.push_back(benchmark_create_sapling_output());
        } else if (benchmarktype == "verifysaplingspend") {
            sample_times.push_back(benchmark_verify_sapling_spend());
        } else if (benchmarktype == "verifysaplingoutput") {
            sample_times.push_back(benchmark_verify_sapling_output());
        } else {
            throw JSONRPCError(RPC_TYPE_ERROR, "Invalid benchmarktype");
        }
    }

    UniValue results(UniValue::VARR);
    for (auto time : sample_times) {
        UniValue result(UniValue::VOBJ);
        result.pushKV("runningtime", time);
        results.push_back(result);
    }

    return results;
}


UniValue z_getnewaddress(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    std::string defaultType = ADDR_TYPE_SAPLING;

    if (!fEnableZGetNewAddress || fHelp || params.size() > 2)
        throw runtime_error(
            "z_getnewaddress ( type {\"onetime\": bool} )\n"
            + SupportedOnYcash(fEnableZGetNewAddress,
                               "z_getnewaddress",
                               "This is the way to get a new Sapling address. Unified-address\n"
                               "accounts (z_getnewaccount, z_getaddressforaccount) need NU5, which has no\n"
                               "activation height on Ycash.") +
            "\nReturns a new shielded address for receiving payments.\n"
            "\nWith no arguments, this currently returns a Sapling address (but that\n"
            "should not be relied on).\n"
            "Generating a Sprout address is not allowed after Canopy has activated.\n"
            "\nArguments:\n"
            "1. \"type\"         (string, optional, default=\"" + defaultType + "\") The type of address. One of [\""
            + ADDR_TYPE_SPROUT + "\", \"" + ADDR_TYPE_SAPLING + "\", \"yugen\"].\n"
            "                   \"yugen\": the wallet's Yugen account (one account, its keys from the wallet seed): its\n"
            "                   default short address (yqf/yqtf/yqrf), the same on every call; needs -yugenprover.\n"
            "2. options        (object, optional, \"yugen\" only) {\"onetime\": true} returns the one-time form instead:\n"
            "                   the short address with a fresh single-payer payment request (paid with no host lookup).\n"
            "\nResult:\n"
            "\"zcashaddress\"    (string) The new shielded address.\n"
            "\nExamples:\n"
            + HelpExampleCli("z_getnewaddress", "")
            + HelpExampleCli("z_getnewaddress", ADDR_TYPE_SAPLING)
            + HelpExampleRpc("z_getnewaddress", "")
        );

    if (params.size() > 0 && params[0].get_str() == "yugen") {
        // The Yugen account (doc/yugen-node.md N-A1): the engine calls back into this node, so no lock is held.
        EnsureWalletIsBackedUp(Params());
        const bool onetime = params.size() > 1 && params[1].isObject() && find_value(params[1], "onetime").isTrue();
        return yugenwallet::NewAddress(onetime);
    }
    if (params.size() > 1)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "options are for the \"yugen\" type only");

    LOCK2(cs_main, pwalletMain->cs_wallet);

    const CChainParams& chainparams = Params();

    EnsureWalletIsUnlocked();
    EnsureWalletIsBackedUp(chainparams);

    auto addrType = defaultType;
    if (params.size() > 0) {
        addrType = params[0].get_str();
    }

    KeyIO keyIO(chainparams);
    if (addrType == ADDR_TYPE_SPROUT) {
        if (chainparams.GetConsensus().NetworkUpgradeActive(chainActive.Height(), Consensus::UPGRADE_CANOPY)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid address type, \""
                               + ADDR_TYPE_SPROUT + "\" is not allowed after Canopy");
        }
        if (IsInitialBlockDownload(Params().GetConsensus())) {
            throw JSONRPCError(RPC_CLIENT_IN_INITIAL_DOWNLOAD, "Error: Creating a Sprout address during initial block download is not supported.");
        }
        return keyIO.EncodePaymentAddress(pwalletMain->GenerateNewSproutZKey());
    } else if (addrType == ADDR_TYPE_SAPLING) {
        auto saplingAddress = pwalletMain->GenerateNewLegacySaplingZKey();
        return keyIO.EncodePaymentAddress(saplingAddress);
    } else {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid address type");
    }
}

// The help note of the four unified-address account RPCs, which EnsureUnifiedAccountsEnabled refuses.
static const std::string NOT_ON_YCASH_NEEDS_NU5 =
    "\nNot available on Ycash (needs NU5): unified-address accounts need the NU5 network upgrade,\n"
    "which has no activation height on Ycash, so this call is refused. Use getnewaddress (transparent,\n"
    "post-quantum) and z_getnewaddress (Sapling) for addresses, and z_getbalance / z_gettotalbalance\n"
    "for balances.\n";

// Unified-address account RPCs are gated off until NU5 activates. On Ycash
// NU5 is configured NO_ACTIVATION_HEIGHT, so UA accounts would mint
// addresses with an unspendable Orchard receiver and Sapling keys derived
// under the ZIP-32 account tree (not recoverable via z_exportkey/
// z_importkey -- only via the mnemonic). Both are fund/backup footguns, so
// the RPCs refuse rather than emit dangerous artifacts.
static void EnsureUnifiedAccountsEnabled()
{
    if (!Params().GetConsensus().NetworkUpgradeActive(
            chainActive.Height(), Consensus::UPGRADE_NU5)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
            "Unified-address accounts require the NU5 network upgrade, which "
            "is not active on Ycash.");
    }
}

UniValue z_getnewaccount(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;
    if (fHelp || params.size() > 0)
        throw runtime_error(
            "z_getnewaccount\n"
            + NOT_ON_YCASH_NEEDS_NU5 +
            "\nPrepares and returns a new account.\n"
            "\nAccounts are numbered starting from zero; this RPC method selects the next"
            "\navailable sequential account number within the UA-compatible HD seed phrase.\n"
            "\nEach new account is a separate group of funds within the wallet, and adds an"
            "\nadditional performance cost to wallet scanning.\n"
            "\nUse the z_getaddressforaccount RPC method to obtain addresses for an account.\n"
            "\nResult:\n"
            "{\n"
            "  \"account\": n,       (numeric) the new account number\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("z_getnewaccount", "")
            + HelpExampleRpc("z_getnewaccount", "")
        );

    EnsureUnifiedAccountsEnabled();

    LOCK(pwalletMain->cs_wallet);

    EnsureWalletIsUnlocked();
    EnsureWalletIsBackedUp(Params());

    // Generate the new account.
    auto ufvkNew = pwalletMain->GenerateNewUnifiedSpendingKey();
    const auto& account = ufvkNew.second;

    UniValue result(UniValue::VOBJ);
    result.pushKV("account", (uint64_t)account);
    return result;
}

UniValue z_getaddressforaccount(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;
    if (fHelp || params.size() < 1 || params.size() > 3)
        throw runtime_error(
            "z_getaddressforaccount account ( [\"receiver_type\", ...] diversifier_index )\n"
            + NOT_ON_YCASH_NEEDS_NU5 +
            "\nFor the given account number, derives a Unified Address in accordance"
            "\nwith the remaining arguments:\n"
            "\n- If no list of receiver types is given (or the empty list \"[]\"), the best"
            "\n  and second-best shielded receiver types, along with the \"p2pkh\" (i.e. transparent) receiver"
            "\n  type, will be used."
            "\n- If no diversifier index is given, the next unused index (that is valid"
            "\n  for the list of receiver types) will be selected.\n"
            "\nThe account number must have been previously generated by a call to the"
            "\nz_getnewaccount RPC method.\n"
            "\nOnce a Unified Address has been derived at a specific diversifier index,"
            "\nre-deriving it (via a subsequent call to z_getaddressforaccount with the"
            "\nsame account and index) will produce the same address with the same list"
            "\nof receiver types. An error will be returned if a different list of receiver"
            "\ntypes is requested.\n"
            "\nResult:\n"
            "{\n"
            "  \"account\": n,                          (numeric) the specified account number\n"
            "  \"diversifier_index\": n,                (numeric) the index specified or chosen\n"
            "  \"receiver_types\": [\"orchard\",...]\",   (json array of string) the receiver types that the UA contains (valid values are \"p2pkh\", \"sapling\", \"orchard\")\n"
            "  \"address\"                              (string) The corresponding address\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("z_getaddressforaccount", "4")
            + HelpExampleCli("z_getaddressforaccount", "4 '[]' 1")
            + HelpExampleCli("z_getaddressforaccount", "4 '[\"p2pkh\",\"sapling\",\"orchard\"]' 1")
            + HelpExampleRpc("z_getaddressforaccount", "4")
        );

    EnsureUnifiedAccountsEnabled();

    // cs_main is required for obtaining the current height, for
    // CWallet::DefaultReceiverTypes
    LOCK2(cs_main, pwalletMain->cs_wallet);

    int64_t accountInt = params[0].get_int64();
    if (accountInt < 0 || accountInt >= ZCASH_LEGACY_ACCOUNT) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid account number, must be 0 <= account <= (2^31)-2.");
    }
    libzcash::AccountId account = accountInt;

    std::set<libzcash::ReceiverType> receiverTypes;
    if (params.size() >= 2) {
        receiverTypes = ReceiverTypesFromJSON(params[1].get_array())
            .map_error([](const std::set<std::string>& invalidReceivers) {
                throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        strprintf(
                            "%s %s. Arguments must be “p2pkh”, “sapling”, or “orchard”",
                            FormatList(
                                    invalidReceivers,
                                    "and",
                                    [](const auto& receiver) { return "“" + receiver + "”"; }),
                            invalidReceivers.size() == 1
                            ? "is an invalid receiver type"
                            : "are invalid receiver types"));
            })
            .value();
    }
    if (receiverTypes.empty()) {
        // Default is the best and second-best shielded receiver types, and the transparent (P2PKH) receiver type.
        receiverTypes = CWallet::DefaultReceiverTypes(chainActive.Height());
    }

    std::optional<libzcash::diversifier_index_t> j = std::nullopt;
    if (params.size() >= 3) {
        if (params[2].getType() != UniValue::VNUM) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid diversifier index, must be an unsigned integer.");
        }
        auto parsed_diversifier_index_opt = ParseArbitraryInt(params[2].getValStr());
        if (!parsed_diversifier_index_opt.has_value()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "diversifier index must be a decimal integer.");
        }
        auto parsed_diversifier_index = parsed_diversifier_index_opt.value();
        if (parsed_diversifier_index.size() > SAPLING_DIVERSIFIER_SIZE) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "diversifier index is too large.");
        }
        // Extend the byte array to the correct length for diversifier_index_t.
        parsed_diversifier_index.resize(SAPLING_DIVERSIFIER_SIZE);
        j = libzcash::diversifier_index_t(parsed_diversifier_index);
    }

    EnsureWalletIsUnlocked();
    EnsureWalletIsBackedUp(Params());

    auto res = pwalletMain->GenerateUnifiedAddress(account, receiverTypes, j);

    UniValue result(UniValue::VOBJ);
    result.pushKV("account", (uint64_t)account);

    examine(res, match {
        [&](std::pair<libzcash::UnifiedAddress, libzcash::diversifier_index_t> addr) {
            result.pushKV("address", KeyIO(Params()).EncodePaymentAddress(addr.first));
            UniValue j;
            j.setNumStr(ArbitraryIntStr(std::vector(addr.second.begin(), addr.second.end())));
            result.pushKV("diversifier_index", j);
        },
        [&](WalletUAGenerationError err) {
            std::string strErr;
            switch (err) {
                case WalletUAGenerationError::NoSuchAccount:
                    strErr = tfm::format("Error: account %d has not been generated by z_getnewaccount.", account);
                    break;
                case WalletUAGenerationError::ExistingAddressMismatch:
                    strErr = tfm::format(
                        "Error: address at diversifier index %s was already generated with different receiver types.",
                        params[2].getValStr());
                    break;
                case WalletUAGenerationError::WalletEncrypted:
                    // By construction, we should never see this error; this case is included
                    // only for future-proofing.
                    strErr = tfm::format("Error: wallet is encrypted.");
            }
            throw JSONRPCError(RPC_WALLET_ERROR, strErr);
        },
        [&](UnifiedAddressGenerationError err) {
            std::string strErr;
            switch (err) {
                case UnifiedAddressGenerationError::NoAddressForDiversifier:
                    strErr = tfm::format(
                        "Error: no address at diversifier index %s.",
                        ArbitraryIntStr(std::vector(j.value().begin(), j.value().end())));
                    break;
                case UnifiedAddressGenerationError::InvalidTransparentChildIndex:
                    strErr = tfm::format(
                        "Error: diversifier index %s cannot generate an address with a transparent receiver.",
                        ArbitraryIntStr(std::vector(j.value().begin(), j.value().end())));
                    break;
                case UnifiedAddressGenerationError::ShieldedReceiverNotFound:
                    strErr = tfm::format(
                        "Error: cannot generate an address containing no shielded receivers.");
                    break;
                case UnifiedAddressGenerationError::ReceiverTypeNotAvailable:
                    strErr = tfm::format(
                        "Error: one or more of the requested receiver types does not have a corresponding spending key in this account.");
                    break;
                case UnifiedAddressGenerationError::ReceiverTypeNotSupported:
                    strErr = tfm::format(
                        "Error: P2SH addresses can not be created using this RPC method.");
                    break;
                case UnifiedAddressGenerationError::DiversifierSpaceExhausted:
                    strErr = tfm::format(
                        "Error: ran out of diversifier indices. Generate a new account with z_getnewaccount");
                    break;
            }
            throw JSONRPCError(RPC_WALLET_ERROR, strErr);
        },
    });

    result.pushKV("receiver_types", ReceiverTypesToJSON(receiverTypes));

    return result;
}

UniValue z_listaccounts(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 1)
        throw runtime_error(
            "z_listaccounts\n"
            + NOT_ON_YCASH_NEEDS_NU5 +
            "\nReturns the list of accounts created with z_getnewaccount.\n"
            "\nResult:\n"
            "[\n"
            "   {\n"
            "     \"account\": \"uint\",           (uint) The account id\n"
            "     \"addresses\": [\n"
            "        {\n"
            "           \"diversifier\":  \"uint\",        (string) A diversifier used in the account\n"
            "           \"ua\":  \"address\",              (string) The unified address corresponding to the diversifier.\n"
            "        }\n"
            "     ]\n"
            "   }\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("z_listaccounts", "")
        );

    EnsureUnifiedAccountsEnabled();

    LOCK(pwalletMain->cs_wallet);

    KeyIO keyIO(Params());
    UniValue ret(UniValue::VARR);

    auto hdChain = pwalletMain->GetMnemonicHDChain();

    for (const auto& [acctKey, ufvkId] : pwalletMain->mapUnifiedAccountKeys) {
        UniValue account(UniValue::VOBJ);

        account.pushKV("account", (int)acctKey.second);

        // Get the receivers for this account.
        auto ufvkMetadataPair = pwalletMain->mapUfvkAddressMetadata.find(ufvkId);
        auto ufvkMetadata = ufvkMetadataPair->second;
        auto diversifiersMap = ufvkMetadata.GetKnownReceiverSetsByDiversifierIndex();

        auto ufvk = pwalletMain->GetUnifiedFullViewingKey(ufvkId).value();

        UniValue addresses(UniValue::VARR);
        addresses.reserve(diversifiersMap.size());
        for (const auto& [j, receiverTypes] : diversifiersMap) {
            UniValue addrEntry(UniValue::VOBJ);

            UniValue jVal;
            jVal.setNumStr(ArbitraryIntStr(std::vector(j.begin(), j.end())));
            addrEntry.pushKV("diversifier_index", std::move(jVal));

            auto uaPair = std::get<std::pair<UnifiedAddress, diversifier_index_t>>(ufvk.Address(j, receiverTypes));
            auto ua = uaPair.first;
            addrEntry.pushKV("ua", keyIO.EncodePaymentAddress(ua));

            addresses.push_back(std::move(addrEntry));
        }
        account.pushKV("addresses", std::move(addresses));

        ret.push_back(std::move(account));
    }

    return ret;
}

UniValue z_listaddresses(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableZListAddresses || fHelp || params.size() > 1)
        throw runtime_error(
            "z_listaddresses ( includeWatchonly )\n"
            + Deprecated(fEnableZListAddresses,
                         "z_listaddresses",
                         "Please use `listaddresses` instead.") +
            "\nReturns the list of shielded addresses belonging to the wallet.\n"
            "\nThis never returns Unified Addresses; see 'listaddresses' for them.\n"
            "\nArguments:\n"
            "1. includeWatchonly (bool, optional, default=false) Also include watchonly addresses (see 'z_importviewingkey')\n"
            "\nResult:\n"
            "[                     (json array of string)\n"
            "  \"zaddr\"           (string) a zaddr belonging to the wallet\n"
            "  ,...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("z_listaddresses", "")
            + HelpExampleRpc("z_listaddresses", "")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    bool fIncludeWatchonly = false;
    if (params.size() > 0) {
        fIncludeWatchonly = params[0].get_bool();
    }

    KeyIO keyIO(Params());
    UniValue ret(UniValue::VARR);
    {
        std::set<libzcash::SproutPaymentAddress> addresses;
        pwalletMain->GetSproutPaymentAddresses(addresses);
        for (auto addr : addresses) {
            if (fIncludeWatchonly || pwalletMain->HaveSproutSpendingKey(addr)) {
                ret.push_back(keyIO.EncodePaymentAddress(addr));
            }
        }
    }
    {
        std::set<libzcash::SaplingPaymentAddress> addresses;
        pwalletMain->GetSaplingPaymentAddresses(addresses);
        for (auto addr : addresses) {
            // Don't show Sapling receivers that are part of an account in the wallet.
            if (pwalletMain->FindUnifiedAddressByReceiver(addr).has_value()
                    || pwalletMain->IsInternalRecipient(addr)) {
                continue;
            }
            if (fIncludeWatchonly || pwalletMain->HaveSaplingSpendingKeyForAddress(addr)) {
                ret.push_back(keyIO.EncodePaymentAddress(addr));
            }
        }
    }
    // The Yugen account's addresses (N-A1): the default short address, then any one-time forms handed out.
    for (const auto& a : yugenwallet::Addresses()) ret.push_back(a);
    return ret;
}

UniValue z_listunifiedreceivers(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 1 || params.size() > 1)
        throw runtime_error(
            "z_listunifiedreceivers unified_address\n"
            "\nReturns a record of the individual receivers contained within the provided UA,"
            "\nkeyed by receiver type. The UA may not have receivers for some receiver types,"
            "\nin which case those keys will be absent.\n"
            "\nTransactions that send funds to any of the receivers returned by this RPC"
            "\nmethod will be detected by the wallet as having been sent to the unified"
            "\naddress.\n"
            "\nArguments:\n"
            "1. unified_address (string) The unified address\n"
            "\nResult:\n"
            "{\n"
            "  \"TRANSPARENT_TYPE\": \"address\", (string) The legacy transparent address (\"p2pkh\" or \"p2sh\", never both)\n"
            "  \"sapling\": \"address\",          (string) The legacy Sapling address\n"
            "  \"orchard\": \"address\"           (string) A single-receiver Unified Address containing the Orchard receiver\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("z_listunifiedreceivers", "")
            + HelpExampleRpc("z_listunifiedreceivers", "")
        );

    KeyIO keyIO(Params());
    auto decoded = keyIO.DecodePaymentAddress(params[0].get_str());
    if (!decoded.has_value()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
    }
    if (!std::holds_alternative<libzcash::UnifiedAddress>(decoded.value())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Address is not a unified address");
    }
    auto ua = std::get<libzcash::UnifiedAddress>(decoded.value());

    UniValue result(UniValue::VOBJ);
    for (const auto& receiver : ua) {
        examine(receiver, match {
            [&](const libzcash::OrchardRawAddress& addr) {
                // Create a single-receiver UA that just contains this Orchard receiver.
                UnifiedAddress singleReceiver;
                singleReceiver.AddReceiver(addr);
                result.pushKV("orchard", keyIO.EncodePaymentAddress(singleReceiver));
            },
            [&](const libzcash::SaplingPaymentAddress& addr) {
                result.pushKV("sapling", keyIO.EncodePaymentAddress(addr));
            },
            [&](const CScriptID& addr) {
                result.pushKV("p2sh", keyIO.EncodePaymentAddress(addr));
            },
            [&](const CKeyID& addr) {
                result.pushKV("p2pkh", keyIO.EncodePaymentAddress(addr));
            },
            [](auto rest) {},
        });
    }
    return result;
}

CAmount getBalanceTaddr(const std::optional<CTxDestination>& taddr, const std::optional<int>& asOfHeight, int minDepth=1, bool ignoreUnspendable=true) {
    vector<COutput> vecOutputs;
    CAmount balance = 0;

    LOCK2(cs_main, pwalletMain->cs_wallet);

    pwalletMain->AvailableCoins(vecOutputs, asOfHeight, false, NULL, true);
    for (const COutput& out : vecOutputs) {
        if (out.nDepth < minDepth) {
            continue;
        }

        if (ignoreUnspendable && !out.fSpendable) {
            continue;
        }

        if (taddr.has_value()) {
            CTxDestination address;
            if (!ExtractDestination(out.tx->vout[out.i].scriptPubKey, address)) {
                continue;
            }

            if (address != taddr.value()) {
                continue;
            }
        }

        CAmount nValue = out.tx->vout[out.i].nValue;
        balance += nValue;
    }
    return balance;
}

CAmount getBalanceZaddr(std::optional<libzcash::PaymentAddress> address, const std::optional<int>& asOfHeight, int minDepth, int maxDepth, bool ignoreUnspendable) {
    CAmount balance = 0;
    std::vector<SproutNoteEntry> sproutEntries;
    std::vector<SaplingNoteEntry> saplingEntries;
    std::vector<OrchardNoteMetadata> orchardEntries;
    LOCK2(cs_main, pwalletMain->cs_wallet);

    std::optional<NoteFilter> noteFilter = std::nullopt;
    if (address.has_value()) {
        noteFilter = NoteFilter::ForPaymentAddresses(std::vector({address.value()}));
    }

    pwalletMain->GetFilteredNotes(sproutEntries, saplingEntries, orchardEntries, noteFilter, asOfHeight, minDepth, maxDepth, true, ignoreUnspendable);
    for (auto & entry : sproutEntries) {
        balance += CAmount(entry.note.value());
    }
    for (auto & entry : saplingEntries) {
        balance += CAmount(entry.note.value());
    }
    for (auto & entry : orchardEntries) {
        balance += entry.GetNoteValue();
    }
    return balance;
}

struct txblock
{
    int height = 0;
    int index = -1;
    int64_t time = 0;

    txblock(uint256 hash)
    {
        if (pwalletMain->mapWallet.count(hash)) {
            const CWalletTx& wtx = pwalletMain->mapWallet[hash];
            if (!wtx.hashBlock.IsNull())
                height = mapBlockIndex[wtx.hashBlock]->nHeight;
            index = wtx.nIndex;
            time = wtx.GetTxTime();
        }
    }
};

UniValue z_listreceivedbyaddress(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() == 0 || params.size() > 3)
        throw runtime_error(
            "z_listreceivedbyaddress \"address\" ( minconf asOfHeight )\n"
            "\nReturn a list of amounts received by a zaddr belonging to the node's wallet.\n"
            "\nArguments:\n"
            "1. \"address\"      (string) The shielded address.\n"
            "2. minconf        (numeric, optional, default=1) Only include transactions confirmed at least this many times.\n"
            "3. " + asOfHeightMessage(true) +
            "\nResult (output indices for only one value pool will be present):\n"
            "[\n"
            "  {\n"
            "    \"pool\": \"pool\"                (string) one of (\"transparent\", \"sprout\", \"sapling\", \"orchard\")\n"
            "    \"txid\": \"txid\",               (string) the transaction id\n"
            "    \"amount\": xxxxx,              (numeric) the amount of value in the note\n"
            "    \"amountZat\" : xxxx            (numeric) The amount in " + MINOR_CURRENCY_UNIT + "\n"
            "    \"memo\": \"hexmemo\",            (string) hexadecimal string representation of memo field\n"
            "    \"memoStr\": \"memo\",            (string, optional) UTF-8 string representation of memo field (if it contains valid UTF-8).\n"
            "    \"confirmations\" : n,          (numeric) the number of confirmations\n"
            "    \"blockheight\": n,             (numeric) The block height containing the transaction\n"
            "    \"blockindex\": n,              (numeric) The block index containing the transaction.\n"
            "    \"blocktime\": xxx,             (numeric) The transaction time in seconds since epoch (midnight Jan 1 1970 GMT).\n"
            "    \"jsindex\" (sprout) : n,       (numeric) the joinsplit index\n"
            "    \"jsoutindex\" (sprout) : n,    (numeric) the output index of the joinsplit\n"
            "    \"outindex\" (sapling, orchard) : n, (numeric) the Sapling output index, or the Orchard action index\n"
            "    \"change\": true|false,         (boolean) true if the output was received to a change address\n"
            "  },\n"
            "...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("z_listreceivedbyaddress", "\"ys1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlknghgfflq\"")
            + HelpExampleRpc("z_listreceivedbyaddress", "\"ys1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlknghgfflq\"")
        );

    if (yugenwallet::LooksLikeYugenAddress(params[0].get_str())) {
        // The Yugen account's received notes (N-A1), every memo (512 bytes) as "memo" hex and "memoStr".
        if (!yugenwallet::Exists() || !yugenwallet::IsOwnAddress(params[0].get_str()))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "From address does not belong to this node, Yugen address not found.");
        return yugenwallet::NoteRows(false, parseMinconf(1, params, 1, std::nullopt), true);
    }

    LOCK2(cs_main, pwalletMain->cs_wallet);

    auto asOfHeight = parseAsOfHeight(params, 2);

    int nMinDepth = parseMinconf(1, params, 1, asOfHeight);

    UniValue result(UniValue::VARR);

    // Check that the from address is valid.
    auto fromaddress = params[0].get_str();

    KeyIO keyIO(Params());
    auto decoded = keyIO.DecodePaymentAddress(fromaddress);
    if (!decoded.has_value()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid zaddr.");
    }

    // A non-unified address argument that is a receiver within a
    // unified address known to this wallet is not allowed.
    if (examine(decoded.value(), match {
        [&](const CKeyID& addr) {
            return pwalletMain->FindUnifiedAddressByReceiver(addr).has_value();
         },
        [&](const CScriptID& addr) {
            return pwalletMain->FindUnifiedAddressByReceiver(addr).has_value();
        },
        [&](const libzcash::SaplingPaymentAddress& addr) {
            return pwalletMain->FindUnifiedAddressByReceiver(addr).has_value();
        },
        [&](const libzcash::SproutPaymentAddress& addr) {
            // A unified address can't contain a Sprout receiver.
            return false;
        },
        [&](const libzcash::UnifiedAddress& addr) {
            // We allow unified addresses themselves, which cannot recurse.
            return false;
        }
    })) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "The provided address is a bare receiver from a Unified Address in this wallet. Provide the full UA instead.");
    }

    // Visitor to support Sprout and Sapling addrs
    if (!std::visit(PaymentAddressBelongsToWallet(pwalletMain), decoded.value())) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "From address does not belong to this node, zaddr spending key or viewing key not found.");
    }

    std::vector<SproutNoteEntry> sproutEntries;
    std::vector<SaplingNoteEntry> saplingEntries;
    std::vector<OrchardNoteMetadata> orchardEntries;

    auto noteFilter = NoteFilter::ForPaymentAddresses(std::vector({decoded.value()}));
    pwalletMain->GetFilteredNotes(sproutEntries, saplingEntries, orchardEntries, noteFilter, asOfHeight, nMinDepth, INT_MAX, false, false);

    auto push_transparent_result = [&](const CTxDestination& dest) -> void {
        const CScript scriptPubKey{GetScriptForDestination(dest)};
        for (const auto& [_txid, wtx] : pwalletMain->mapWallet) {
            if (!CheckFinalTx(wtx))
                continue;

            int nDepth = wtx.GetDepthInMainChain(asOfHeight);
            if (nDepth < nMinDepth) continue;
            for (size_t i = 0; i < wtx.vout.size(); ++i) {
                const CTxOut& txout{wtx.vout[i]};
                if (txout.scriptPubKey == scriptPubKey) {
                    UniValue obj(UniValue::VOBJ);
                    auto txid{wtx.GetHash()};
                    obj.pushKV("pool", "transparent");
                    obj.pushKV("txid", txid.ToString());
                    obj.pushKV("amount", ValueFromAmount(txout.nValue));
                    obj.pushKV("amountZat", txout.nValue);
                    obj.pushKV("outindex", int(i));
                    obj.pushKV("confirmations", nDepth);
                    obj.pushKV("change", pwalletMain->IsChange(txout));

                    txblock BlockData(txid);
                    obj.pushKV("blockheight", BlockData.height);
                    obj.pushKV("blockindex", BlockData.index);
                    obj.pushKV("blocktime", BlockData.time);

                    result.push_back(std::move(obj));
                }
            }
        }
    };

    auto push_sapling_result = [&](const libzcash::SaplingPaymentAddress& addr) -> void {
        bool hasSpendingKey = pwalletMain->HaveSaplingSpendingKeyForAddress(addr);
        std::set<std::pair<libzcash::SaplingPaymentAddress, libzcash::nullifier_t>> nullifierSet;
        if (hasSpendingKey) {
            nullifierSet = pwalletMain->GetSaplingNullifiers({addr});
        }
        for (const SaplingNoteEntry& entry : saplingEntries) {
            UniValue obj(UniValue::VOBJ);
            obj.pushKV("pool", "sapling");
            obj.pushKV("txid", entry.op.hash.ToString());
            obj.pushKV("amount", ValueFromAmount(CAmount(entry.note.value())));
            obj.pushKV("amountZat", CAmount(entry.note.value()));
            AddMemo(obj, entry.memo);
            obj.pushKV("outindex", (int)entry.op.n);
            obj.pushKV("confirmations", entry.confirmations);

            txblock BlockData(entry.op.hash);
            obj.pushKV("blockheight", BlockData.height);
            obj.pushKV("blockindex", BlockData.index);
            obj.pushKV("blocktime", BlockData.time);

            if (hasSpendingKey) {
                obj.pushKV("change", pwalletMain->IsNoteSaplingChange(nullifierSet, entry.address, entry.op));
            }
            result.push_back(std::move(obj));
        }
    };

    auto push_orchard_result = [&](const libzcash::OrchardRawAddress &addr) -> void {
        bool hasSpendingKey = pwalletMain->HaveOrchardSpendingKeyForAddress(addr);

        for (const OrchardNoteMetadata& entry: orchardEntries) {
            auto op = entry.GetOutPoint();

            UniValue obj(UniValue::VOBJ);
            obj.pushKV("pool", "orchard");
            obj.pushKV("txid", op.hash.ToString());
            obj.pushKV("amount", ValueFromAmount(entry.GetNoteValue()));
            obj.pushKV("amountZat", CAmount(entry.GetNoteValue()));
            AddMemo(obj, entry.GetMemo());
            obj.pushKV("outindex", (int)op.n);
            obj.pushKV("confirmations", entry.GetConfirmations());

            txblock BlockData(op.hash);
            obj.pushKV("blockheight", BlockData.height);
            obj.pushKV("blockindex", BlockData.index);
            obj.pushKV("blocktime", BlockData.time);

            if (hasSpendingKey) {
                bool isInternal = pwalletMain->IsInternalRecipient(addr);
                obj.pushKV("change", isInternal);
            }

            result.push_back(std::move(obj));
        }
    };

    examine(decoded.value(), match {
        [&](const CKeyID& addr) { push_transparent_result(addr); },
        [&](const CScriptID& addr) { push_transparent_result(addr); },
        [&](const libzcash::SproutPaymentAddress& addr) {
            bool hasSpendingKey = pwalletMain->HaveSproutSpendingKey(addr);
            std::set<std::pair<libzcash::SproutPaymentAddress, uint256>> nullifierSet;
            if (hasSpendingKey) {
                nullifierSet = pwalletMain->GetSproutNullifiers({addr});
            }
            for (const SproutNoteEntry& entry : sproutEntries) {
                UniValue obj(UniValue::VOBJ);
                obj.pushKV("pool", "sprout");
                obj.pushKV("txid", entry.jsop.hash.ToString());
                obj.pushKV("amount", ValueFromAmount(CAmount(entry.note.value())));
                obj.pushKV("amountZat", CAmount(entry.note.value()));
                AddMemo(obj, entry.memo);
                obj.pushKV("jsindex", entry.jsop.js);
                obj.pushKV("jsoutindex", entry.jsop.n);
                obj.pushKV("confirmations", entry.confirmations);

                txblock BlockData(entry.jsop.hash);
                obj.pushKV("blockheight", BlockData.height);
                obj.pushKV("blockindex", BlockData.index);
                obj.pushKV("blocktime", BlockData.time);

                if (hasSpendingKey) {
                    obj.pushKV("change", pwalletMain->IsNoteSproutChange(nullifierSet, entry.address, entry.jsop));
                }
                result.push_back(std::move(obj));
            }
        },
        [&](const libzcash::SaplingPaymentAddress& addr) {
            push_sapling_result(addr);
        },
        [&](const libzcash::UnifiedAddress& addr) {
            for (const auto& receiver : addr) {
                examine(receiver, match {
                    [&](const libzcash::SaplingPaymentAddress& addr) {
                        push_sapling_result(addr);
                    },
                    [&](const CScriptID& addr) {
                        CTxDestination dest = addr;
                        push_transparent_result(dest);
                    },
                    [&](const CKeyID& addr) {
                        CTxDestination dest = addr;
                        push_transparent_result(dest);
                    },
                    [&](const libzcash::OrchardRawAddress& addr) {
                        push_orchard_result(addr);
                    },
                    [&](const UnknownReceiver& unknown) {}

                });
            }
        }
    });
    return result;
}

UniValue z_getbalance(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableZGetBalance || fHelp || params.size() == 0 || params.size() > 3)
        throw runtime_error(
            "z_getbalance \"address\" ( minconf inZat )\n"
            + SupportedOnYcash(fEnableZGetBalance,
                               "z_getbalance",
                               "Its upstream replacement, z_getbalanceforaccount, needs\n"
                               "NU5, which has no activation height on Ycash.") +
            "\nReturns the balance of a taddr or zaddr belonging to the node's wallet.\n"
            "\nCAUTION: If the wallet has only an incoming viewing key for this address, then spends cannot be"
            "\ndetected, and so the returned balance may be larger than the actual balance."
            "\nArguments:\n"
            "1. \"address\"        (string) The selected address. It may be a transparent address (ECC, or post-quantum of\n"
            "                   either scheme) or a shielded address of this wallet. An address the wallet does not hold is refused:\n"
            "                   transparent or post-quantum (no key and no watch-only script), or shielded (no spending or viewing\n"
            "                   key). A watch-only transparent address answers.\n"
            "2. minconf          (numeric, optional, default=1) Only include transactions confirmed at least this many times\n"
            "                   (as z_gettotalbalance: unconfirmed own change is left out at 1 and counted at 0).\n"
            "3. inZat            (bool, optional, default=false) Get the result amount in " + MINOR_CURRENCY_UNIT + " (as an integer).\n"
            "\nResult:\n"
            "amount              (numeric) The total amount in " + CURRENCY_UNIT + "(or " + MINOR_CURRENCY_UNIT + " if inZat is true) received at this address.\n"
            "                    For a Yugen address error -4, \"the balance is not known yet\", while the account is not scanned to\n"
            "                    the tip or the mailbox hosts are not read (z_gettotalbalance, yugen_status); a locked wallet\n"
            "                    cannot scan. It can take 20 s; ask again later.\n"
            "\nExamples:\n"
            "\nThe total amount received by address \"myaddress\"\n"
            + HelpExampleCli("z_getbalance", "\"myaddress\"") +
            "\nThe total amount received by address \"myaddress\" at least 5 blocks confirmed\n"
            + HelpExampleCli("z_getbalance", "\"myaddress\" 5") +
            "\nAs a JSON RPC call\n"
            + HelpExampleRpc("z_getbalance", "\"myaddress\", 5")
        );

    if (yugenwallet::LooksLikeYugenAddress(params[0].get_str())) {
        // A Yugen address of this wallet's account: the account balance (one account). minconf 0 adds the
        // pending notes (found, not yet under the wallet's anchor, or change of a spend not yet mined).
        if (!yugenwallet::Exists() || !yugenwallet::IsOwnAddress(params[0].get_str()))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "From address does not belong to this node, Yugen address not found.");
        int nMinDepth = parseMinconf(1, params, 1, std::nullopt);
        auto b = yugenwallet::KnownBalances();   // an amount alone cannot say that it is not all (N-A6)
        CAmount v = b.spendable + (nMinDepth == 0 ? b.pending : 0);
        if (params.size() > 2 && params[2].get_bool()) return v;
        return ValueFromAmount(v);
    }

    LOCK2(cs_main, pwalletMain->cs_wallet);

    int nMinDepth = parseMinconf(1, params, 1, std::nullopt);

    KeyIO keyIO(Params());
    // Check that the from address is valid.
    auto fromaddress = params[0].get_str();
    auto pa = keyIO.DecodePaymentAddress(fromaddress);

    CAmount nBalance = 0;
    // beta2 item 15 (finding L-3): a post-quantum address is a transparent address; PaymentAddress has no
    // post-quantum alternative, so it is decoded as a destination. Beta2 (the lead architect, 2026-11-11): a
    // transparent address, ECC or post-quantum, that this wallet does not hold (no key, no watch-only script) is
    // refused, as a shielded one is; a watch-only one still answers.
    const CTxDestination pqDest = pa.has_value() ? CTxDestination(CNoDestination()) : keyIO.DecodeDestination(fromaddress);
    std::optional<CTxDestination> tdest;
    if (std::holds_alternative<CPQKeyID>(pqDest)) {
        tdest = pqDest;
    } else if (pa.has_value()) {
        examine(pa.value(), match {
            [&](const CKeyID& addr) { tdest = CTxDestination(addr); },
            [&](const CScriptID& addr) { tdest = CTxDestination(addr); },
            [](const auto&) {},
        });
    }
    if (tdest.has_value() && IsMine(*pwalletMain, GetScriptForDestination(tdest.value())) == ISMINE_NO) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "From address does not belong to this node, transparent or post-quantum key or watch-only script not found.");
    }
    if (std::holds_alternative<CPQKeyID>(pqDest)) {
        nBalance = getBalanceTaddr(pqDest, std::nullopt, nMinDepth, false);
    } else {
    if (!pa.has_value()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid from address, should be a taddr or zaddr.");
    }
    const bool isTransparent = std::holds_alternative<CKeyID>(pa.value()) || std::holds_alternative<CScriptID>(pa.value());
    if (!isTransparent && !std::visit(PaymentAddressBelongsToWallet(pwalletMain), pa.value())) {
         // beta2: the v4.5.0 line's string (a superset of upstream's "From address does not belong to this node.")
         throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "From address does not belong to this node, spending key or viewing key not found.");
    }

    examine(pa.value(), match {
        [&](const CKeyID& addr) {
            nBalance = getBalanceTaddr(addr, std::nullopt, nMinDepth, false);
        },
        [&](const CScriptID& addr) {
            nBalance = getBalanceTaddr(addr, std::nullopt, nMinDepth, false);
        },
        [&](const libzcash::SproutPaymentAddress& addr) {
            nBalance = getBalanceZaddr(addr, std::nullopt, nMinDepth, INT_MAX, false);
        },
        [&](const libzcash::SaplingPaymentAddress& addr) {
            nBalance = getBalanceZaddr(addr, std::nullopt, nMinDepth, INT_MAX, false);
        },
        [&](const libzcash::UnifiedAddress& addr) {
            auto selector = pwalletMain->ZTXOSelectorForAddress(
                    addr,
                    true,
                    TransparentCoinbasePolicy::Allow,
                    std::nullopt);
            if (!selector.has_value()) {
                throw JSONRPCError(
                    RPC_INVALID_ADDRESS_OR_KEY,
                    "Unified address does not correspond to an account in the wallet");
            }
            auto spendableInputs = pwalletMain->FindSpendableInputs(selector.value(), nMinDepth, std::nullopt);

            for (const auto& t : spendableInputs.utxos) {
                nBalance += t.Value();
            }
            for (const auto& t : spendableInputs.saplingNoteEntries) {
                nBalance += t.note.value();
            }
            for (const auto& t : spendableInputs.orchardNoteMetadata) {
                nBalance += t.GetNoteValue();
            }
        },
    });
    }   // not a post-quantum address

    // inZat
    if (params.size() > 2 && params[2].get_bool()) {
        return nBalance;
    }

    return ValueFromAmount(nBalance);
}

UniValue z_getbalanceforviewingkey(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 1 || params.size() > 3)
        throw runtime_error(
            "z_getbalanceforviewingkey \"fvk\" ( minconf asOfHeight )\n"
            "\nReturns the balance viewable by a full viewing key known to the node's wallet"
            "\nfor each value pool. Sprout viewing keys may be used only if the wallet controls"
            "\nthe corresponding spending key."
            "\nArguments:\n"
            "1. \"fvk\"        (string) The selected full viewing key.\n"
            "2. minconf      (numeric, optional, default=1) Only include transactions confirmed at least this many times.\n"
            "3. " + asOfHeightMessage(true) +
            "\nResult:\n"
            "{\n"
            "  \"pools\": {\n"
            "    \"transparent\": {\n"
            "        \"valueZat\": amount   (numeric) The amount viewable by this FVK held in the transparent value pool\n"
            "    \"},\n"
            "    \"sprout\": {\n"
            "        \"valueZat\": amount   (numeric) The amount viewable by this FVK held in the Sprout value pool\n"
            "    \"},\n"
            "    \"sapling\": {\n"
            "        \"valueZat\": amount   (numeric) The amount viewable by this FVK held in the Sapling value pool\n"
            "    \"},\n"
            "    \"orchard\": {\n"
            "        \"valueZat\": amount   (numeric) The amount viewable by this FVK held in the Orchard value pool\n"
            "    \"}\n"
            "  \"},\n"
            "  \"minimum_confirmations\": n (numeric) The given minconf argument\n"
            "}\n"
            "Result amounts are in units of " + MINOR_CURRENCY_UNIT + ".\n"
            "Pools for which the balance is zero are not shown.\n"
            "\nExamples:\n"
            "\nThe per-pool amount viewable by key \"myfvk\" with at least 1 block confirmed\n"
            + HelpExampleCli("z_getbalanceforviewingkey", "\"myfvk\"") +
            "\nThe per-pool amount viewable by key \"myfvk\" with at least 5 blocks confirmed\n"
            + HelpExampleCli("z_getbalanceforviewingkey", "\"myfvk\" 5") +
            "\nAs a JSON RPC call\n"
            + HelpExampleRpc("z_getbalanceforviewingkey", "\"myfvk\", 5")
        );

    KeyIO keyIO(Params());
    auto decoded = keyIO.DecodeViewingKey(params[0].get_str());
    if (!decoded.has_value()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid full viewing key");
    }
    auto fvk = decoded.value();

    auto asOfHeight = parseAsOfHeight(params, 2);

    int minconf = parseMinconf(1, params, 1, asOfHeight);

    LOCK2(cs_main, pwalletMain->cs_wallet);

    // Sprout viewing keys cannot provide accurate balance information because they
    // cannot detect spends, so we require that the wallet control the spending key
    // in the case that a Sprout viewing key is provided. Sapling and unified
    // FVKs make it possible to correctly determine balance without having the
    // spending key, so we permit that here.
    bool requireSpendingKey = std::holds_alternative<libzcash::SproutViewingKey>(fvk);
    auto selector = pwalletMain->ZTXOSelectorForViewingKey(fvk, requireSpendingKey, TransparentCoinbasePolicy::Allow);
    if (!selector.has_value()) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "Error: the wallet does not recognize the specified viewing key.");
    }

    auto spendableInputs = pwalletMain->FindSpendableInputs(selector.value(), minconf, asOfHeight);

    CAmount transparentBalance = 0;
    CAmount sproutBalance = 0;
    CAmount saplingBalance = 0;
    CAmount orchardBalance = 0;
    for (const auto& t : spendableInputs.utxos) {
        transparentBalance += t.Value();
    }
    for (const auto& t : spendableInputs.sproutNoteEntries) {
        sproutBalance += t.note.value();
    }
    for (const auto& t : spendableInputs.saplingNoteEntries) {
        saplingBalance += t.note.value();
    }
    for (const auto& t : spendableInputs.orchardNoteMetadata) {
        orchardBalance += t.GetNoteValue();
    }

    UniValue pools(UniValue::VOBJ);
    auto renderBalance = [&](std::string poolName, CAmount balance) {
        if (balance > 0) {
            UniValue pool(UniValue::VOBJ);
            pool.pushKV("valueZat", balance);
            pools.pushKV(poolName, pool);
        }
    };
    renderBalance("transparent", transparentBalance);
    renderBalance("sprout", sproutBalance);
    renderBalance("sapling", saplingBalance);
    renderBalance("orchard", orchardBalance);

    UniValue result(UniValue::VOBJ);
    result.pushKV("pools", pools);
    result.pushKV("minimum_confirmations", minconf);

    return result;
}

UniValue z_getbalanceforaccount(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 1 || params.size() > 3)
        throw runtime_error(
            "z_getbalanceforaccount account ( minconf asOfHeight )\n"
            + NOT_ON_YCASH_NEEDS_NU5 +
            "\nReturns the account's spendable balance for each value pool (\"transparent\", \"sapling\", and \"orchard\")."
            "\nArguments:\n"
            "1. account      (numeric) The account number.\n"
            "2. minconf      (numeric, optional, default=1) Only include transactions confirmed at least this many times.\n"
            "3. " + asOfHeightMessage(true) +
            "\nResult:\n"
            "{\n"
            "  \"pools\": {\n"
            "    \"transparent\": {\n"
            "        \"valueZat\": amount   (numeric) The amount held by this account in the transparent value pool\n"
            "    \"},\n"
            "    \"sapling\": {\n"
            "        \"valueZat\": amount   (numeric) The amount held by this account in the Sapling value pool\n"
            "    \"},\n"
            "    \"orchard\": {\n"
            "        \"valueZat\": amount   (numeric) The amount held by this account in the Orchard value pool\n"
            "    \"}\n"
            "  \"},\n"
            "  \"minimum_confirmations\": n (numeric) The given minconf argument\n"
            "}\n"
            "Result amounts are in units of " + MINOR_CURRENCY_UNIT + ".\n"
            "Pools for which the balance is zero are not shown.\n"
            "\nExamples:\n"
            "\nThe per-pool amount received by account 4 with at least 1 block confirmed\n"
            + HelpExampleCli("z_getbalanceforaccount", "4") +
            "\nThe per-pool amount received by account 4 with at least 5 block confirmations\n"
            + HelpExampleCli("z_getbalanceforaccount", "4 5") +
            "\nAs a JSON RPC call\n"
            + HelpExampleRpc("z_getbalanceforaccount", "4 5")
        );

    EnsureUnifiedAccountsEnabled();

    int64_t accountInt = params[0].get_int64();
    if (accountInt < 0 || accountInt >= ZCASH_LEGACY_ACCOUNT) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid account number, must be 0 <= account <= (2^31)-2.");
    }
    libzcash::AccountId account = accountInt;

    auto asOfHeight = parseAsOfHeight(params, 2);

    int minconf = parseMinconf(1, params, 1, asOfHeight);

    LOCK2(cs_main, pwalletMain->cs_wallet);

    // Get the receivers for this account.
    auto selector = pwalletMain->ZTXOSelectorForAccount(account, false, TransparentCoinbasePolicy::Allow);
    if (!selector.has_value()) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            tfm::format("Error: account %d has not been generated by z_getnewaccount.", account));
    }

    auto spendableInputs = pwalletMain->FindSpendableInputs(selector.value(), minconf, asOfHeight);
    // Accounts never contain Sprout notes.
    assert(spendableInputs.sproutNoteEntries.empty());

    CAmount transparentBalance = 0;
    CAmount saplingBalance = 0;
    CAmount orchardBalance = 0;
    for (const auto& t : spendableInputs.utxos) {
        transparentBalance += t.Value();
    }
    for (const auto& t : spendableInputs.saplingNoteEntries) {
        saplingBalance += t.note.value();
    }
    for (const auto& t : spendableInputs.orchardNoteMetadata) {
        orchardBalance += t.GetNoteValue();
    }

    UniValue pools(UniValue::VOBJ);
    auto renderBalance = [&](std::string poolName, CAmount balance) {
        if (balance > 0) {
            UniValue pool(UniValue::VOBJ);
            pool.pushKV("valueZat", balance);
            pools.pushKV(poolName, pool);
        }
    };
    renderBalance("transparent", transparentBalance);
    renderBalance("sapling", saplingBalance);
    renderBalance("orchard", orchardBalance);

    UniValue result(UniValue::VOBJ);
    result.pushKV("pools", pools);
    result.pushKV("minimum_confirmations", minconf);

    return result;
}

UniValue z_gettotalbalance(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (!fEnableZGetTotalBalance || fHelp || params.size() > 2)
        throw runtime_error(
            "z_gettotalbalance ( minconf includeWatchonly )\n"
            + SupportedOnYcash(fEnableZGetTotalBalance,
                               "z_gettotalbalance",
                               "Its upstream replacement, z_getbalanceforaccount, needs\n"
                               "NU5, which has no activation height on Ycash.") +
            "\nReturn the total value of funds stored in the node's wallet.\n"
            "\nCAUTION: If the wallet contains any addresses for which it only has incoming viewing keys,"
            "\nthe returned private balance may be larger than the actual balance, because spends cannot"
            "\nbe detected with incoming viewing keys.\n"
            "\nArguments:\n"
            "1. minconf          (numeric, optional, default=1) Only include private and transparent transactions confirmed at least this many times.\n"
            "2. includeWatchonly (bool, optional, default=false) Also include balance in watchonly addresses (see 'importaddress' and 'z_importviewingkey')\n"
            "\nResult:\n"
            "{\n"
            "  \"transparent\": xxxxx,     (numeric) the total balance of transparent funds\n"
            "  \"private\": xxxxx,         (numeric) the total balance of shielded funds (in all shielded addresses)\n"
            "  \"total\": xxxxx,           (numeric) the total balance of both transparent and shielded funds\n"
            "  \"transparent_ecc\": xxxxx, (numeric) transparent minus transparent_pq: every output of transparent that is not\n"
            "                             post-quantum (P2PKH, P2PK, P2SH; with includeWatchonly any other watched script)\n"
            "  \"transparent_pq\": xxxxx,  (numeric) the part of transparent held by post-quantum addresses (TX_PQPKH)\n"
            "  \"pq_by_scheme\": [         (array) transparent_pq by scheme, both schemes always\n"
            "    {\n"
            "      \"pqscheme\": n,            (numeric) 1 or 2\n"
            "      \"pqschemename\": \"name\",   (string) \"SLH-DSA-SHA2-128s\" (1) or \"FN-DSA-512\" (2)\n"
            "      \"transparent_pq\": xxxxx   (numeric) this scheme's part of transparent_pq\n"
            "    }, ...\n"
            "  ],\n"
            "  \"yugen\": xxxxx,           (string) the Yugen account's spendable notes, in total; this and the yugen_ fields only on\n"
            "                             a node with a Yugen height and -yugenprover\n"
            "  \"yugen_pending\": xxxxx,   (string) its notes not yet spendable\n"
            "  \"yugen_outgoing_pending\": xxxxx, (string) its payments waiting for the next sync\n"
            "  \"yugen_error\": \"text\",   (string, optional) the engine failed; the amounts are those of the last state\n"
            "  \"yugen_status\": \"name\",  (string) whether the Yugen amounts are all: only \"complete\" and \"inactive\" (Yugen is not\n"
            "                             active yet) say so. \"no_account\": no account yet (it is made without any call);\n"
            "                             \"locked\": not scanned to the tip, goes on at the next walletpassphrase; \"scanning\":\n"
            "                             in progress; \"incomplete\": no -yugenhosts, so payments only they show are missing\n"
            "  \"yugen_scanned_height\": n, (numeric or null) the chain is scanned for the account up to this block\n"
            "  \"yugen_last_sync\": n,     (numeric or null) the mailbox hosts are read up to this block\n"
            "  \"yugen_sync_incomplete\": \"text\" (string or null) why the amounts may not be all\n"
            "}\n"
            "\nEvery figure counts an output by its confirmations alone: at minconf 1 (the default) an unconfirmed output\n"
            "is left out even when it is this wallet's own change (getwalletinfo's balance counts that); minconf 0 counts\n"
            "every unconfirmed output. Coins locked with lockunspent and immature coinbase are left out; includeWatchonly\n"
            "adds watch-only coins (getwalletinfo counts locked coins and never watch-only ones). Post-quantum coins are\n"
            "transparent: transparent = transparent_ecc + transparent_pq, each split counted by the same rule.\n"
            "The amounts are strings, as transparent, private and total are.\n"
            "\nExamples:\n"
            "\nThe total amount in the wallet\n"
            + HelpExampleCli("z_gettotalbalance", "") +
            "\nThe total amount in the wallet at least 5 blocks confirmed\n"
            + HelpExampleCli("z_gettotalbalance", "5") +
            "\nAs a JSON RPC call\n"
            + HelpExampleRpc("z_gettotalbalance", "5")
        );

    // The Yugen account (N-A1), fetched before the locks (its engine calls back into this node).
    std::optional<yugenwallet::Balances> yugenBal;
    yugenwallet::ScanStatus yugenScan;   // of the state the amounts are from
    std::string yugenErr;
    if (yugenwallet::Configured()) {
        try { yugenBal = yugenwallet::GetBalances(true, &yugenScan); }
        catch (const UniValue& e) {   // the last state's amounts, not 0; yugen_error and yugen_status say so
            yugenErr = find_value(e, "message").getValStr();
            yugenBal = yugenwallet::GetBalances(false, &yugenScan);
        }
    }

    LOCK2(cs_main, pwalletMain->cs_wallet);

    int nMinDepth = parseMinconf(1, params, 0, std::nullopt);

    bool fIncludeWatchonly = false;
    if (params.size() > 1) {
        fIncludeWatchonly = params[1].get_bool();
    }

    // getbalance and "getbalance * 1 true" should return the same number
    // but they don't because wtx.GetAmounts() does not handle tx where there are no outputs
    // pwalletMain->GetBalance() does not accept min depth parameter
    // so we use our own method to get balance of utxos.
    const TransparentSplit tsplit = AvailableTransparentSplit(nMinDepth, !fIncludeWatchonly);   // = getBalanceTaddr
    CAmount nBalance = tsplit.total;
    CAmount nPrivateBalance = getBalanceZaddr(std::nullopt, std::nullopt, nMinDepth, INT_MAX, !fIncludeWatchonly);
    const CAmount nYugen = yugenBal.has_value() ? yugenBal->spendable + (nMinDepth == 0 ? yugenBal->pending : 0) : 0;
    CAmount nTotalBalance = nBalance + nPrivateBalance + nYugen;
    UniValue result(UniValue::VOBJ);
    result.pushKV("transparent", FormatMoney(nBalance));
    result.pushKV("private", FormatMoney(nPrivateBalance));
    if (yugenwallet::Configured()) {
        // "yugen": the Yugen account's spendable notes (minconf 0 adds the pending ones); in "total".
        result.pushKV("yugen", FormatMoney(nYugen));
        result.pushKV("yugen_pending", FormatMoney(yugenBal.has_value() ? yugenBal->pending : 0));
        result.pushKV("yugen_outgoing_pending", FormatMoney(yugenBal.has_value() ? yugenBal->outgoing : 0));
        if (!yugenErr.empty()) result.pushKV("yugen_error", yugenErr);
        // Whether these amounts are all of it (doc/yugen-node.md N-A6).
        result.pushKV("yugen_status", yugenScan.status);
        result.pushKV("yugen_scanned_height", yugenScan.scanned.has_value() ? UniValue(yugenScan.scanned.value()) : NullUniValue);
        result.pushKV("yugen_last_sync", yugenScan.lastSync.has_value() ? UniValue(yugenScan.lastSync.value()) : NullUniValue);
        result.pushKV("yugen_sync_incomplete", yugenScan.incomplete.empty() ? NullUniValue : UniValue(yugenScan.incomplete));
    }
    result.pushKV("total", FormatMoney(nTotalBalance));
    // The split by address type (beta2 item 15), by the rule transparent follows: ECC = transparent minus its PQ part.
    const PQAmounts& pqBal = tsplit.pq;
    result.pushKV("transparent_ecc", FormatMoney(nBalance - pqBal.Total()));
    result.pushKV("transparent_pq", FormatMoney(pqBal.Total()));
    UniValue byScheme(UniValue::VARR);
    for (uint8_t scheme : PQBalanceSchemes()) {
        UniValue s(UniValue::VOBJ);
        PushPQScheme(s, scheme);
        s.pushKV("transparent_pq", FormatMoney(pqBal.byScheme[scheme]));
        byScheme.push_back(s);
    }
    result.pushKV("pq_by_scheme", byScheme);
    return result;
}

UniValue z_viewtransaction(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() != 1)
        throw runtime_error(
            "z_viewtransaction \"txid\"\n"
            "\nGet detailed shielded information about in-wallet transaction <txid>\n"
            "\nArguments:\n"
            "1. \"txid\"    (string, required) The transaction id\n"
            "\nResult:\n"
            "{\n"
            "  \"txid\" : \"transactionid\",   (string) The transaction id\n"
            "  \"spends\" : [\n"
            "    {\n"
            "      \"pool\" : \"sprout|sapling|orchard\",      (string) The shielded value pool\n"
            "      \"type\" : \"sprout|sapling|orchard\",      (string) The shielded value pool (DEPRECATED legacy attribute)\n"
            "      \"js\" : n,                       (numeric, sprout) the index of the JSDescription within vJoinSplit\n"
            "      \"jsSpend\" : n,                  (numeric, sprout) the index of the spend within the JSDescription\n"
            "      \"spend\" : n,                    (numeric, sapling) the index of the spend within vShieldedSpend\n"
            "      \"action\" : n,                   (numeric, orchard) the index of the action within orchard bundle\n"
            "      \"txidPrev\" : \"transactionid\",   (string) The id for the transaction this note was created in\n"
            "      \"jsPrev\" : n,                   (numeric, sprout) the index of the JSDescription within vJoinSplit\n"
            "      \"jsOutputPrev\" : n,             (numeric, sprout) the index of the output within the JSDescription\n"
            "      \"outputPrev\" : n,               (numeric, sapling) the index of the output within the vShieldedOutput\n"
            "      \"actionPrev\" : n,               (numeric, orchard) the index of the action within the orchard bundle\n"
            "      \"address\" : \"zcashaddress\",     (string) The Ycash address involved in the transaction\n"
            "      \"value\" : x.xxx                 (numeric) The amount in " + CURRENCY_UNIT + "\n"
            "      \"valueZat\" : xxxx               (numeric) The amount in " + MINOR_CURRENCY_UNIT + "\n"
            "    }\n"
            "    ,...\n"
            "  ],\n"
            "  \"outputs\" : [\n"
            "    {\n"
            "      \"pool\" : \"sprout|sapling|orchard\",      (string) The shielded value pool\n"
            "      \"type\" : \"sprout|sapling|orchard\",      (string) The shielded value pool (DEPRECATED legacy attribute)\n"
            "      \"js\" : n,                       (numeric, sprout) the index of the JSDescription within vJoinSplit\n"
            "      \"jsOutput\" : n,                 (numeric, sprout) the index of the output within the JSDescription\n"
            "      \"output\" : n,                   (numeric, sapling) the index of the output within the vShieldedOutput\n"
            "      \"action\" : n,                   (numeric, orchard) the index of the action within the orchard bundle\n"
            "      \"address\" : \"zcashaddress\",     (string) The Ycash address involved in the transaction. Not included for change outputs.\n"
            "      \"outgoing\" : true|false         (boolean) True if the output is not for an address in the wallet\n"
            "      \"walletInternal\" : true|false   (boolean) True if this is a change output.\n"
            "      \"value\" : x.xxx                 (numeric) The amount in " + CURRENCY_UNIT + "\n"
            "      \"valueZat\" : xxxx               (numeric) The amount in " + MINOR_CURRENCY_UNIT + "\n"
            "      \"memo\" : \"hexmemo\",             (string) hexadecimal string representation of the memo field\n"
            "      \"memoStr\" : \"memo\",             (string, optional) UTF-8 string representation of memo field (if it contains valid UTF-8).\n"
            "    }\n"
            "    ,...\n"
            "  ],\n"
            "}\n"

            "\nExamples:\n"
            + HelpExampleCli("z_viewtransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
            + HelpExampleRpc("z_viewtransaction", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    uint256 txid;
    txid.SetHex(params[0].get_str());

    UniValue entry(UniValue::VOBJ);
    if (!pwalletMain->mapWallet.count(txid))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid or non-wallet transaction id");
    const CWalletTx& wtx = pwalletMain->mapWallet[txid];

    entry.pushKV("txid", txid.GetHex());

    UniValue spends(UniValue::VARR);
    UniValue outputs(UniValue::VARR);

    KeyIO keyIO(Params());
    // Sprout spends
    for (size_t i = 0; i < wtx.vJoinSplit.size(); ++i) {
        for (size_t j = 0; j < wtx.vJoinSplit[i].nullifiers.size(); ++j) {
            auto nullifier = wtx.vJoinSplit[i].nullifiers[j];

            // Fetch the note that is being spent, if ours
            auto res = pwalletMain->mapSproutNullifiersToNotes.find(nullifier);
            if (res == pwalletMain->mapSproutNullifiersToNotes.end()) {
                continue;
            }
            auto jsop = res->second;
            auto wtxPrev = pwalletMain->mapWallet.at(jsop.hash);

            auto decrypted = wtxPrev.DecryptSproutNote(jsop);
            auto notePt = decrypted.first;
            auto pa = decrypted.second;

            UniValue entry(UniValue::VOBJ);
            entry.pushKV("pool", ADDR_TYPE_SPROUT);
            if (fEnableAddrTypeField) {
                entry.pushKV("type", ADDR_TYPE_SPROUT); //deprecated
            }
            entry.pushKV("js", (int)i);
            entry.pushKV("jsSpend", (int)j);
            entry.pushKV("txidPrev", jsop.hash.GetHex());
            entry.pushKV("jsPrev", (int)jsop.js);
            entry.pushKV("jsOutputPrev", (int)jsop.n);
            entry.pushKV("address", keyIO.EncodePaymentAddress(pa));
            entry.pushKV("value", ValueFromAmount(notePt.value()));
            entry.pushKV("valueZat", notePt.value());
            spends.push_back(std::move(entry));
        }
    }

    // Sprout outputs
    for (auto & pair : wtx.mapSproutNoteData) {
        JSOutPoint jsop = pair.first;

        auto decrypted = wtx.DecryptSproutNote(jsop);
        auto notePt = decrypted.first;
        auto pa = decrypted.second;

        UniValue entry(UniValue::VOBJ);
        entry.pushKV("pool", ADDR_TYPE_SPROUT);
        if (fEnableAddrTypeField) {
            entry.pushKV("type", ADDR_TYPE_SPROUT); //deprecated
        }
        entry.pushKV("js", (int)jsop.js);
        entry.pushKV("jsOutput", (int)jsop.n);
        entry.pushKV("address", keyIO.EncodePaymentAddress(pa));
        entry.pushKV("value", ValueFromAmount(notePt.value()));
        entry.pushKV("valueZat", notePt.value());
        AddMemo(entry, notePt.memo());
        outputs.push_back(std::move(entry));
    }

    // Collect OutgoingViewingKeys for recovering output information
    std::set<uint256> ovks;
    {
        // Generate the old, pre-UA accounts OVK for recovering t->z outputs.
        HDSeed seed = pwalletMain->GetHDSeedForRPC();
        ovks.insert(ovkForShieldingFromTaddr(seed));

        // Generate the OVKs for shielding from the legacy UA account
        auto legacyKey = pwalletMain->GetLegacyAccountKey().ToAccountPubKey();
        auto legacyAcctOVKs = legacyKey.GetOVKsForShielding();
        ovks.insert(legacyAcctOVKs.first);
        ovks.insert(legacyAcctOVKs.second);

        // Generate the OVKs for shielding for all unified key components
        for (const auto& [_, ufvkid] : pwalletMain->mapUnifiedAccountKeys) {
            auto ufvk = pwalletMain->GetUnifiedFullViewingKey(ufvkid);
            if (ufvk.has_value()) {
                auto tkey = ufvk.value().GetTransparentKey();
                if (tkey.has_value()) {
                    auto tovks = tkey.value().GetOVKsForShielding();
                    ovks.insert(tovks.first);
                    ovks.insert(tovks.second);
                }
                auto skey = ufvk.value().GetSaplingKey();
                if (skey.has_value()) {
                    auto sovks = skey.value().GetOVKs();
                    ovks.insert(sovks.first);
                    ovks.insert(sovks.second);
                }
                auto okey = ufvk.value().GetOrchardKey();
                if (okey.has_value()) {
                    ovks.insert(okey.value().ToExternalOutgoingViewingKey());
                    ovks.insert(okey.value().ToInternalOutgoingViewingKey());
                }
            }
        }
    }

    // Sapling spends
    size_t i = 0;
    for (const auto& spend : wtx.GetSaplingSpends()) {
        // Fetch the note that is being spent
        auto res = pwalletMain->mapSaplingNullifiersToNotes.find(spend.nullifier());
        if (res == pwalletMain->mapSaplingNullifiersToNotes.end()) {
            continue;
        }
        auto op = res->second;
        auto wtxPrev = pwalletMain->mapWallet.at(op.hash);

        // We don't need to constrain the note plaintext lead byte
        // to satisfy the ZIP 212 grace window: if wtx exists in
        // the wallet, it must have been successfully decrypted. This
        // means the note plaintext lead byte was valid at the block
        // height where the note was received.
        // https://zips.z.cash/zip-0212#changes-to-the-process-of-receiving-sapling-or-orchard-notes
        auto decrypted = wtxPrev.DecryptSaplingNote(Params(), op).value();
        auto notePt = decrypted.first;
        auto pa = decrypted.second;

        // Store the OutgoingViewingKey for recovering outputs
        libzcash::SaplingExtendedFullViewingKey extfvk;
        assert(pwalletMain->GetSaplingFullViewingKey(wtxPrev.mapSaplingNoteData.at(op).ivk, extfvk));
        ovks.insert(extfvk.fvk.ovk);

        // Show the address that was cached at transaction construction as the
        // recipient.
        std::optional<std::string> addrStr;
        auto addr = pwalletMain->GetPaymentAddressForRecipient(txid, pa);
        if (addr.second != RecipientType::WalletInternalAddress) {
            addrStr = keyIO.EncodePaymentAddress(addr.first);
        }

        UniValue entry(UniValue::VOBJ);
        entry.pushKV("pool", ADDR_TYPE_SAPLING);
        if (fEnableAddrTypeField) {
            entry.pushKV("type", ADDR_TYPE_SAPLING); //deprecated
        }
        entry.pushKV("spend", (int)i);
        entry.pushKV("txidPrev", op.hash.GetHex());
        entry.pushKV("outputPrev", (int)op.n);
        if (addrStr.has_value()) {
            entry.pushKV("address", addrStr.value());
        }
        entry.pushKV("value", ValueFromAmount(notePt.value()));
        entry.pushKV("valueZat", notePt.value());
        spends.push_back(std::move(entry));
        i++;
    }

    // Sapling outputs
    for (uint32_t i = 0; i < wtx.GetSaplingOutputsCount(); ++i) {
        auto op = SaplingOutPoint(txid, i);

        SaplingNotePlaintext notePt;
        SaplingPaymentAddress pa;
        bool isOutgoing;

        // We don't need to constrain the note plaintext lead byte
        // to satisfy the ZIP 212 grace window: if wtx exists in
        // the wallet, it must have been successfully decrypted. This
        // means the note plaintext lead byte was valid at the block
        // height where the note was received.
        // https://zips.z.cash/zip-0212#changes-to-the-process-of-receiving-sapling-or-orchard-notes
        auto decrypted = wtx.DecryptSaplingNote(Params(), op);
        if (decrypted) {
            notePt = decrypted->first;
            pa = decrypted->second;
            isOutgoing = false;
        } else {
            // Try recovering the output
            auto recovered = wtx.RecoverSaplingNote(Params(), op, ovks);
            if (recovered) {
                notePt = recovered->first;
                pa = recovered->second;
                isOutgoing = true;
            } else {
                // Unreadable
                continue;
            }
        }

        // Show the address that was cached at transaction construction as the
        // recipient.
        std::optional<std::string> addrStr;
        auto addr = pwalletMain->GetPaymentAddressForRecipient(txid, pa);
        if (addr.second != RecipientType::WalletInternalAddress) {
            addrStr = keyIO.EncodePaymentAddress(addr.first);
        }

        UniValue entry(UniValue::VOBJ);
        entry.pushKV("pool", ADDR_TYPE_SAPLING);
        if (fEnableAddrTypeField) {
            entry.pushKV("type", ADDR_TYPE_SAPLING); //deprecated
        }
        entry.pushKV("output", (int)op.n);
        entry.pushKV("outgoing", isOutgoing);
        entry.pushKV("walletInternal", addr.second == RecipientType::WalletInternalAddress);
        if (addrStr.has_value()) {
            entry.pushKV("address", addrStr.value());
        }
        entry.pushKV("value", ValueFromAmount(notePt.value()));
        entry.pushKV("valueZat", notePt.value());
        AddMemo(entry, notePt.memo());
        outputs.push_back(std::move(entry));
    }

    std::vector<uint256> ovksVector(ovks.begin(), ovks.end());
    OrchardActions orchardActions = wtx.RecoverOrchardActions(ovksVector);

    // Orchard spends
    for (auto & pair  : orchardActions.GetSpends()) {
        auto actionIdx = pair.first;
        OrchardActionSpend orchardActionSpend = pair.second;
        auto outpoint = orchardActionSpend.GetOutPoint();
        auto receivedAt = orchardActionSpend.GetReceivedAt();
        auto noteValue = orchardActionSpend.GetNoteValue();

        std::optional<std::string> addrStr;
        auto addr = pwalletMain->GetPaymentAddressForRecipient(txid, receivedAt);
        if (addr.second != RecipientType::WalletInternalAddress) {
            addrStr = keyIO.EncodePaymentAddress(addr.first);
        }

        UniValue entry(UniValue::VOBJ);
        entry.pushKV("pool", ADDR_TYPE_ORCHARD);
        if (fEnableAddrTypeField) {
            entry.pushKV("type", ADDR_TYPE_ORCHARD); //deprecated
        }
        entry.pushKV("action", (int) actionIdx);
        entry.pushKV("txidPrev", outpoint.hash.GetHex());
        entry.pushKV("actionPrev", (int) outpoint.n);
        if (addrStr.has_value()) {
            entry.pushKV("address", addrStr.value());
        }
        entry.pushKV("value", ValueFromAmount(noteValue));
        entry.pushKV("valueZat", noteValue);
        spends.push_back(std::move(entry));
    }

    // Orchard outputs
    for (const auto& [actionIdx, orchardActionOutput]  : orchardActions.GetOutputs()) {
        auto noteValue = orchardActionOutput.GetNoteValue();
        auto recipient = orchardActionOutput.GetRecipient();

        // Show the address that was cached at transaction construction as the
        // recipient.
        std::optional<std::string> addrStr;
        auto addr = pwalletMain->GetPaymentAddressForRecipient(txid, recipient);
        if (addr.second != RecipientType::WalletInternalAddress) {
            addrStr = keyIO.EncodePaymentAddress(addr.first);
        }

        UniValue entry(UniValue::VOBJ);
        entry.pushKV("pool", ADDR_TYPE_ORCHARD);
        if (fEnableAddrTypeField) {
            entry.pushKV("type", ADDR_TYPE_ORCHARD); //deprecated
        }
        entry.pushKV("action", (int) actionIdx);
        entry.pushKV("outgoing", orchardActionOutput.IsOutgoing());
        entry.pushKV("walletInternal", addr.second == RecipientType::WalletInternalAddress);
        if (addrStr.has_value()) {
            entry.pushKV("address", addrStr.value());
        }
        entry.pushKV("value", ValueFromAmount(noteValue));
        entry.pushKV("valueZat", noteValue);
        AddMemo(entry, orchardActionOutput.GetMemo());
        outputs.push_back(std::move(entry));
    }

    entry.pushKV("spends", std::move(spends));
    entry.pushKV("outputs", std::move(outputs));

    return entry;
}

UniValue z_getoperationresult(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 1)
        throw runtime_error(
            "z_getoperationresult ([\"operationid\", ... ]) \n"
            "\nRetrieve the result and status of an operation which has finished, and then remove the operation from memory."
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. \"operationid\"         (array, optional) A list of operation ids we are interested in.  If not provided, examine all operations known to the node.\n"
            "\nResult:\n"
            "\"    [object, ...]\"      (array) A list of JSON objects\n"
            "\nExamples:\n"
            + HelpExampleCli("z_getoperationresult", "'[\"operationid\", ... ]'")
            + HelpExampleRpc("z_getoperationresult", "'[\"operationid\", ... ]'")
        );

    // This call will remove finished operations
    return z_getoperationstatus_IMPL(params, true);
}

UniValue z_getoperationstatus(const UniValue& params, bool fHelp)
{
   if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 1)
        throw runtime_error(
            "z_getoperationstatus ([\"operationid\", ... ]) \n"
            "\nGet operation status and any associated result or error data.  The operation will remain in memory."
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. \"operationid\"         (array, optional) A list of operation ids we are interested in.  If not provided, examine all operations known to the node.\n"
            "\nResult:\n"
            "\"    [object, ...]\"      (array) A list of JSON objects\n"
            "\nExamples:\n"
            + HelpExampleCli("z_getoperationstatus", "'[\"operationid\", ... ]'")
            + HelpExampleRpc("z_getoperationstatus", "'[\"operationid\", ... ]'")
        );

   // This call is idempotent so we don't want to remove finished operations
   return z_getoperationstatus_IMPL(params, false);
}

UniValue z_getoperationstatus_IMPL(const UniValue& params, bool fRemoveFinishedOperations=false)
{
    LOCK2(cs_main, pwalletMain->cs_wallet);

    std::set<AsyncRPCOperationId> filter;
    if (params.size()==1) {
        UniValue ids = params[0].get_array();
        for (const UniValue & v : ids.getValues()) {
            filter.insert(v.get_str());
        }
    }
    bool useFilter = (filter.size()>0);

    UniValue ret(UniValue::VARR);
    std::shared_ptr<AsyncRPCQueue> q = getAsyncRPCQueue();
    std::vector<AsyncRPCOperationId> ids = q->getAllOperationIds();

    for (auto id : ids) {
        if (useFilter && !filter.count(id))
            continue;

        std::shared_ptr<AsyncRPCOperation> operation = q->getOperationForId(id);
        if (!operation) {
            continue;
            // It's possible that the operation was removed from the internal queue and map during this loop
            // throw JSONRPCError(RPC_INVALID_PARAMETER, "No operation exists for that id.");
        }

        UniValue obj = operation->getStatus();
        std::string s = obj["status"].get_str();
        if (fRemoveFinishedOperations) {
            // Caller is only interested in retrieving finished results
            if ("success"==s || "failed"==s || "cancelled"==s) {
                ret.push_back(std::move(obj));
                q->popOperationForId(id);
            }
        } else {
            ret.push_back(std::move(obj));
        }
    }

    std::vector<UniValue> arrTmp = ret.getValues();

    // sort results chronologically by creation_time
    std::sort(arrTmp.begin(), arrTmp.end(), [](UniValue a, UniValue b) -> bool {
        const int64_t t1 = find_value(a.get_obj(), "creation_time").get_int64();
        const int64_t t2 = find_value(b.get_obj(), "creation_time").get_int64();
        return t1 < t2;
    });

    ret.clear();
    ret.setArray();
    ret.push_backV(arrTmp);

    return ret;
}

size_t EstimateTxSize(
        const ZTXOSelector& ztxoSelector,
        const std::vector<Payment>& recipients,
        int nextBlockHeight) {
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nConsensusBranchId = CurrentEpochBranchId(nextBlockHeight, Params().GetConsensus());

    bool fromSprout = ztxoSelector.SelectsSprout();
    bool fromTaddr = ztxoSelector.SelectsTransparent();

    // As a sanity check, estimate and verify that the size of the transaction will be valid.
    // Depending on the input notes, the actual tx size may turn out to be larger and perhaps invalid.
    size_t txsize = 0;
    size_t taddrRecipientCount = 0;
    size_t saplingRecipientCount = 0;
    size_t orchardRecipientCount = 0;
    for (const Payment& recipient : recipients) {
        if (recipient.GetPQAddress() != nullptr) {
            taddrRecipientCount += 1;   // a post-quantum recipient is a transparent output (beta2 D-2)
            continue;
        }
        examine(recipient.GetAddress(), match {
            [&](const CKeyID&) {
                taddrRecipientCount += 1;
            },
            [&](const CScriptID&) {
                taddrRecipientCount += 1;
            },
            [&](const libzcash::SaplingPaymentAddress& addr) {
                saplingRecipientCount += 1;
            },
            [&](const libzcash::SproutPaymentAddress& addr) {
                JSDescription jsdesc;
                jsdesc.proof = GrothProof();
                mtx.vJoinSplit.push_back(jsdesc);
            },
            [&](const libzcash::UnifiedAddress& addr) {
                if (addr.GetOrchardReceiver().has_value()) {
                    orchardRecipientCount += 1;
                } else if (addr.GetSaplingReceiver().has_value()) {
                    saplingRecipientCount += 1;
                } else if (addr.GetP2PKHReceiver().has_value()
                           || addr.GetP2SHReceiver().has_value()) {
                    taddrRecipientCount += 1;
                }
            }
        });
    }

    bool nu5Active = Params().GetConsensus().NetworkUpgradeActive(nextBlockHeight, Consensus::UPGRADE_NU5);

    if (fromSprout || !nu5Active) {
        mtx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
        mtx.nVersion = SAPLING_TX_VERSION;
    } else {
        mtx.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
        mtx.nVersion = ZIP225_TX_VERSION;
    }
    // Fine to call this because we are only testing that `mtx` is a valid size.
    mtx.saplingBundle = sapling::test_only_invalid_bundle(0, saplingRecipientCount, 0);

    CTransaction tx(mtx);
    txsize += GetSerializeSize(tx, SER_NETWORK, tx.nVersion);
    if (fromTaddr) {
        txsize += CTXIN_SPEND_P2PKH_SIZE;
        txsize += CTXOUT_REGULAR_SIZE; // There will probably be taddr change
    }
    txsize += CTXOUT_REGULAR_SIZE * taddrRecipientCount;

    if (orchardRecipientCount > 0) {
        // - The Orchard transaction builder pads to a minimum of 2 actions.
        // - We subtract 1 because `GetSerializeSize(tx, ...)` already counts
        //   `ZC_ZIP225_ORCHARD_NUM_ACTIONS_BASE_SIZE`.
        txsize += ZC_ZIP225_ORCHARD_BASE_SIZE - 1 + ZC_ZIP225_ORCHARD_MARGINAL_SIZE * std::max(2, (int) orchardRecipientCount);
    }
    return txsize;
}

static std::optional<libzcash::Memo> ParseMemo(const UniValue& memoValue)
{
    if (memoValue.isNull()) {
        return std::nullopt;
    } else {
        auto memoStr = memoValue.get_str();
        auto rawMemo = ParseHex(memoStr);

        // If ParseHex comes across a non-hex char, it will stop but still return results so far.
        if (memoStr.size() != rawMemo.size() * 2) {
            throw JSONRPCError(
                    RPC_INVALID_PARAMETER,
                    "Invalid parameter, expected memo data in hexadecimal format.");
        } else {
            return libzcash::Memo::FromBytes(rawMemo)
                .map_error([](auto err) {
                    switch (err) {
                        case libzcash::Memo::ConversionError::MemoTooLong:
                            throw JSONRPCError(
                                    RPC_INVALID_PARAMETER,
                                    strprintf(
                                            "Invalid parameter, memo is longer than the maximum allowed %d bytes.",
                                            libzcash::Memo::SIZE));
                        default:
                            assert(false);
                    }
                })
                .value();
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Yugen payments in z_sendmany (decision Y-9b; doc/yugen-sendmany.md). A recipient that is a
// Yugen address (a payment request, spec 0.5.2 §9, or a static full address, §12.1) is paid in ONE deposit-shape
// Yugen transaction (§7.1: two dummy spends, value_balance = -(amount + transfer fee)) whose value comes from the
// sender's transparent coins (ECC P2PKH, SLH-DSA, FN-DSA), signed by those coins' own keys under ZIP-243 with
// hashYugen (doc/yugen-node.md N-TX). The transfer is built by the yugen-sendbuild helper and proved by the
// wallet's prover binary (yewd-yugen prove a|b), both child processes (-yugenbuilder, -yugenprover); nothing of
// either is linked into ycashd. From a Sapling address the wallet first pays a fresh transparent address of its
// own exactly amount + transfer fee (decision N-S3) and then deposits that coin; the caller sees one operation id.
// ---------------------------------------------------------------------------------------------------------------

static const CAmount YUGEN_LEAF_TRANSFER_FEE = 100000 + 155600;   // BASE_FEE + LEAF_PROOF_FEE (spec 0.5.2 §2, §16.1)
static const uint32_t YUGEN_ANCHOR_GRID = 16, YUGEN_ANCHOR_MIN_DEPTH = 3, YUGEN_ANCHOR_WINDOW = 96;  // spec §2, §8.3

static bool YugenSendConfigured()
{
    return !GetArg("-yugenbuilder", "").empty() && !GetArg("-yugenprover", "").empty();
}

// Runs `yugen-sendbuild <mode> <input file>` without a shell; returns its JSON line; throws the helper's refusal.
// `timeoutSecs` 0: -yugenprovetimeout (a build proves). A timeout, a crash or no answer is RPC_WALLET_ERROR; a refusal
// the helper states is RPC_INVALID_PARAMETER.
static UniValue RunYugenSendBuild(const std::string& mode, const UniValue& input, int64_t timeoutSecs = 0)
{
    fs::path d = GetDataDir() / "yugen-tmp";
    fs::create_directories(d);
    fs::path p = d / strprintf("send-%s-%d.json", mode, GetRand(std::numeric_limits<uint32_t>::max()));
    {
        std::ofstream o(p.string());
        o << input.write();
    }
    std::vector<std::string> argv{GetArg("-yugenbuilder", ""), mode, p.string()};
    std::vector<char*> cargv;
    for (auto& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
    cargv.push_back(nullptr);
    const long maxfd = OpenFdLimit();
    int fd[2];
    pid_t pid;
    {
        std::lock_guard<std::mutex> sg(SpawnMutex());  // no other child inherits this pipe (N-A5)
        if (!PipeCloexec(fd)) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: pipe failed");
        pid = fork();
    }
    if (pid < 0) { close(fd[0]); close(fd[1]); throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: fork failed"); }
    if (pid == 0) {
        setpgid(0, 0);
        dup2(fd[1], 1);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) dup2(devnull, 2);
        CloseFdsFrom(3, maxfd);
        execve(cargv[0], cargv.data(), environ);
        _exit(127);
    }
    close(fd[1]);
    std::string out;
    const int64_t deadline = GetTimeMillis() + 1000 * (timeoutSecs > 0 ? timeoutSecs : GetArg("-yugenprovetimeout", 1800));
    bool timedOut = false;
    char buf[65536];
    for (;;) {
        int64_t left = deadline - GetTimeMillis();
        if (left <= 0) { timedOut = true; break; }
        struct pollfd pf{fd[0], POLLIN, 0};
        int n = poll(&pf, 1, (int)std::min<int64_t>(left, 1000));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (n == 0) continue;
        ssize_t k = read(fd[0], buf, sizeof(buf));
        if (k <= 0) break;
        out.append(buf, k);
    }
    close(fd[0]);
    if (timedOut) kill(-pid, SIGKILL);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    fs::remove(p);
    if (timedOut) throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Yugen: the transfer builder timed out (%s)", mode));
    UniValue v;
    if (!v.read(out.substr(0, out.find('\n'))) || !v.isObject())
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Yugen: the transfer builder failed (exit %d; is -yugenbuilder set?)",
                                                       WIFEXITED(status) ? WEXITSTATUS(status) : -1));
    if (!find_value(v, "error").isNull())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Yugen: " + find_value(v, "error").get_str());
    if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0))
        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: the transfer builder failed");
    return v;
}

static int YugenNetwork()
{
    const std::string n = Params().NetworkIDString();
    return n == "main" ? 0 : n == "test" ? 1 : 2;
}

// The memo of a z_sendmany recipient as hex bytes for the builder ("" for none): hex as z_sendmany takes it.
static std::string YugenMemoHex(const UniValue& memo)
{
    if (memo.isNull()) return "";
    const std::string s = memo.get_str();
    if (!IsHex(s)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected memo data in hexadecimal format.");
    return s;
}

// doc/yugen-bundler-first.md "Deposit tracking": a bundled deposit's z_sendmany operation ends once a bundler has it
// (accepted, or refused for capacity: temporary). The rest (the wait for the block, the capacity resubmission, the
// leaf fallback of rule 5) is this background task's, one record per deposit (by nf1), kept in
// <datadir>/yugen-deposits.json across restarts and read with yugen_depositstatus. ycashd runs one async
// operation at a time (-rpcasyncthreads), so an operation that waited for the block held every other z_* call.
// States: "hop-wait" (a Sapling source's hop coin confirming; keyed "hop:<txid>"), "submitting" (persisted before the
// bundler call), "retry" (every bundler failed at the transport level, busy, or answered another nf1: submitted again
// with a back-off), "capacity-wait", "submitted", "leaf-fallback", "unsent" (no leaf could be sent: the bundler may
// still hold it, so it stays open until it can no longer be mined) and the ends "mined", "forwarded" (a hop record
// whose deposit was built), "failed". Review F1: nothing is "failed" while its nullifier can still be mined.
// Rule 4: a transfer of the wallet's Yugen account, submitted by its engine (submittransfer under the engine's per-call
// credential, YugenEngineSubmitTransfer), is a record of kind "transfer" here: the same bundler route ("leaf": the
// transaction a bundler takes is the leaf itself), back-off, wait and leaf fallback; it has no coins of this wallet.
struct YugenDeposit {
    std::string nf1, opid, state, bundler, txid, why, fallbackReason, hop, to, memo;
    std::string depHex, leafHex;   // the deposit (dep_sighash) and its leaf (ZIP-243), kept until the outcome
    std::vector<COutPoint> ins;
    int64_t amount{0}, created{0}, updated{0};
    int since{-1}, capSince{-1}, retrySince{-1}, expiry{0}, minDepth{1};
    bool sapling{false}, mayBeHeld{false};   // mayBeHeld: a submission went out that a bundler may hold
    bool transfer{false};   // an account transfer (depHex == leafHex), not a deposit
    std::string engineTxid;   // a transfer: the leaf's txid, the one the engine holds its notes pending under
    bool released{false};     // a failed transfer: the engine's pending notes cleared (yugenwallet::ReleasePendingSpend)
    int64_t nextAsk{0}, backoff{0};   // not persisted
    const char* Kind() const { return transfer ? "transfer" : "deposit"; }
};
static std::mutex yugenDepMutex;
static std::map<std::string, YugenDeposit> yugenDeposits;
static std::set<std::string> yugenDepInFlight;   // "submitting" records whose operation is still calling the bundler
static bool yugenDepLoaded = false;
static const int YUGEN_DEPOSIT_REORG_MARGIN = 10;   // blocks past expiry before an unmined deposit is given up

static bool YugenDecodeTx(CMutableTransaction& m, const std::string& hex)
{
    try {
        CTransaction t;
        DecodeHexTx(t, hex);
        m = CMutableTransaction(t);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

static fs::path YugenDepositFile() { return GetDataDir() / "yugen-deposits.json"; }
static bool YugenDepositOpen(const std::string& s)
{
    return s == "hop-wait" || s == "submitting" || s == "retry" || s == "capacity-wait" || s == "submitted" ||
           s == "leaf-fallback" || s == "unsent";
}

static UniValue YugenDepositJSON(const YugenDeposit& d, bool full)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("nf1", d.nf1);
    if (d.transfer) o.pushKV("kind", "transfer");
    if (d.transfer) o.pushKV("transfer_txid", d.engineTxid);
    if (d.transfer && d.state == "failed") o.pushKV("released", d.released);
    o.pushKV("state", d.state);
    o.pushKV("route", d.state == "leaf-fallback" || (!d.fallbackReason.empty() && d.state != "unsent") ? "leaf-fallback" : "bundle");
    if (!d.opid.empty()) o.pushKV("operationid", d.opid);
    if (!d.bundler.empty()) o.pushKV("bundler", d.bundler);
    o.pushKV("txid", d.txid.empty() ? "pending" : d.txid);
    if (!d.to.empty()) o.pushKV("to", d.to);
    o.pushKV("amount", ValueFromAmount(d.amount));
    if (d.since >= 0) o.pushKV("accepted_height", d.since);
    if (d.expiry > 0) o.pushKV("expiry_height", d.expiry);
    if (!d.fallbackReason.empty()) o.pushKV("fallback_reason", d.fallbackReason);
    if (!d.why.empty()) o.pushKV("reason", d.why);
    if (d.sapling) o.pushKV("hop_address", d.hop);
    o.pushKV("created", d.created);
    o.pushKV("updated", d.updated);
    if (full) {
        UniValue ins(UniValue::VARR);
        for (const auto& op : d.ins) ins.push_back(op.hash.GetHex() + ":" + std::to_string(op.n));
        o.pushKV("inputs", ins);
        if (!d.depHex.empty()) o.pushKV("dep_tx", d.depHex);
        if (!d.leafHex.empty()) o.pushKV("leaf_tx", d.leafHex);
        if (!d.memo.empty()) o.pushKV("memo", d.memo);
        o.pushKV("cap_since", d.capSince);
        o.pushKV("retry_since", d.retrySince);
        o.pushKV("min_depth", d.minDepth);
        o.pushKV("sapling", d.sapling);
        o.pushKV("may_be_held", d.mayBeHeld);
    }
    return o;
}

static bool FsyncPath(const fs::path& p, bool dir)
{
    int fd = open(p.string().c_str(), (dir ? O_RDONLY : O_WRONLY) | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = fsync(fd) == 0;
    close(fd);
    return ok;
}

// Called with yugenDepMutex held: the whole set, written to a temporary file, synced, and renamed over the old one
// (review F4: the file and its directory are synced and the rename checked).
static void YugenDepositSave()
{
    UniValue a(UniValue::VARR);
    for (const auto& [k, d] : yugenDeposits) a.push_back(YugenDepositJSON(d, true));
    const fs::path p = YugenDepositFile(), t = p.string() + ".new";
    {
        std::ofstream o(t.string(), std::ios::trunc);
        o << a.write();
        o.flush();
        if (!o.good()) { LogPrintf("Yugen: cannot write %s\n", t.string()); return; }
    }
    if (!FsyncPath(t, false)) LogPrintf("Yugen: cannot sync %s\n", t.string());
    boost::system::error_code ec;
    fs::rename(t, p, ec);
    if (ec) { LogPrintf("Yugen: cannot rename %s: %s\n", t.string(), ec.message()); return; }
    if (!FsyncPath(p.parent_path(), true)) LogPrintf("Yugen: cannot sync %s\n", p.parent_path().string());
}

// Called with yugenDepMutex held, once: the records of the last run; the open deposits' coins locked again.
// Each record is read on its own (review F4): one that does not parse is logged and skipped.
static void YugenDepositLoad()
{
    if (yugenDepLoaded) return;
    yugenDepLoaded = true;
    if (!fs::exists(YugenDepositFile())) return;
    std::ifstream f(YugenDepositFile().string());
    std::string s((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    UniValue a;
    if (!a.read(s) || !a.isArray()) {
        LogPrintf("Yugen: %s is not readable (%d bytes); deposit records skipped\n", YugenDepositFile().string(), s.size());
        if (!s.empty()) {
            boost::system::error_code ec;
            fs::copy_file(YugenDepositFile(), YugenDepositFile().string() + ".bad", fs::copy_options::overwrite_existing, ec);
        }
        return;
    }
    for (const auto& v : a.getValues()) {
        try {
            if (!v.isObject()) throw std::runtime_error("not an object");
            YugenDeposit d;
            auto str = [&](const char* k) { const UniValue& x = find_value(v, k); return x.isStr() ? x.get_str() : std::string(); };
            auto num = [&](const char* k, int64_t dflt) { const UniValue& x = find_value(v, k); return x.isNum() ? x.get_int64() : dflt; };
            d.nf1 = str("nf1"); d.state = str("state"); d.opid = str("operationid"); d.bundler = str("bundler");
            d.txid = str("txid") == "pending" ? "" : str("txid"); d.to = str("to"); d.why = str("reason"); d.memo = str("memo");
            d.fallbackReason = str("fallback_reason"); d.hop = str("hop_address"); d.depHex = str("dep_tx"); d.leafHex = str("leaf_tx");
            d.amount = AmountFromValue(find_value(v, "amount"));
            d.since = num("accepted_height", -1); d.capSince = num("cap_since", -1); d.retrySince = num("retry_since", -1);
            d.expiry = num("expiry_height", 0); d.minDepth = num("min_depth", 1);
            d.created = num("created", 0); d.updated = num("updated", 0);
            d.sapling = find_value(v, "sapling").isTrue();
            d.mayBeHeld = find_value(v, "may_be_held").isTrue();
            d.transfer = str("kind") == "transfer";
            d.engineTxid = str("transfer_txid");
            d.released = find_value(v, "released").isTrue();
            const UniValue& ins = find_value(v, "inputs");
            if (ins.isArray()) for (const auto& i : ins.getValues()) {
                const std::string x = i.get_str();
                const size_t c = x.find(':');
                if (c == std::string::npos) throw std::runtime_error("bad input " + x);
                d.ins.push_back(COutPoint(uint256S(x.substr(0, c)), (uint32_t)atoi(x.substr(c + 1))));
            }
            if (d.nf1.empty() || d.state.empty()) throw std::runtime_error("no nf1 or state");
            if (YugenDepositOpen(d.state) && d.state != "leaf-fallback" && pwalletMain) {
                LOCK(pwalletMain->cs_wallet);
                for (COutPoint op : d.ins) pwalletMain->LockCoin(op);
            }
            yugenDeposits[d.nf1] = d;
        } catch (const std::exception& e) {
            LogPrintf("Yugen: a deposit record in %s is skipped: %s\n", YugenDepositFile().string(), e.what());
        } catch (const UniValue& e) {
            LogPrintf("Yugen: a deposit record in %s is skipped: %s\n", YugenDepositFile().string(), find_value(e, "message").getValStr());
        }
    }
}

// Review F4: read at startup (AppInit2, after the wallet loads) whenever the file exists, so the open deposits'
// coins are locked again before any RPC, with or without -yugenbuilder. True if a record is still open.
bool YugenDepositsInit()
{
    std::lock_guard<std::mutex> g(yugenDepMutex);
    YugenDepositLoad();
    for (const auto& [k, d] : yugenDeposits) if (YugenDepositOpen(d.state)) return true;
    return false;
}

static void YugenDepositAdd(const YugenDeposit& d, bool inFlight = false)
{
    std::lock_guard<std::mutex> g(yugenDepMutex);
    YugenDepositLoad();
    yugenDeposits[d.nf1] = d;
    if (inFlight) yugenDepInFlight.insert(d.nf1); else yugenDepInFlight.erase(d.nf1);
    YugenDepositSave();
}

static void YugenDepositUnlock(const YugenDeposit& d)
{
    LOCK(pwalletMain->cs_wallet);
    for (COutPoint op : d.ins) pwalletMain->UnlockCoin(op);
}

// doc/yugen-bundler-first.md rule 4: -yugenbundler, a comma-separated list, tried in order.
static std::vector<std::string> YugenBundlers()
{
    std::vector<std::string> out;
    for (const std::string& arg : mapMultiArgs.count("-yugenbundler") ? mapMultiArgs.at("-yugenbundler") : std::vector<std::string>()) {
        std::stringstream ss(arg);
        std::string u;
        while (std::getline(ss, u, ',')) {
            u.erase(0, u.find_first_not_of(" \t"));
            u.erase(u.find_last_not_of(" \t") + 1);
            if (!u.empty()) out.push_back(u);
        }
    }
    return out;
}

static int YugenBundlerWait() { return (int)std::max<int64_t>(1, GetArg("-yugenbundlerwait", 8)); }

// One submission (the helper tries the bundlers in order and moves past a busy one). ACCEPTED (duplicate included),
// CAPACITY (ruling 2: temporary), TRANSPORT (every bundler failed or was busy, or a bundler answered another nf1:
// retried with a back-off within -yugenbundlerwait, then rule 5's fallback) or VERDICT (final).
struct YugenSubmitResult { enum Kind { ACCEPTED, CAPACITY, TRANSPORT, VERDICT } kind; std::string bundler, reason; };
static YugenSubmitResult YugenSubmitDeposit(const std::vector<std::string>& bundlers, const std::string& txHex, const std::string& nf1,
                                            bool transfer = false)
{
    if (bundlers.empty()) return {YugenSubmitResult::TRANSPORT, "", "no -yugenbundler configured"};
    UniValue in(UniValue::VOBJ), list(UniValue::VARR);
    for (const auto& u : bundlers) list.push_back(u);
    in.pushKV("bundlers", list);
    in.pushKV("route", transfer ? "leaf" : "deposit");
    in.pushKV("tx", txHex);
    UniValue r;
    try {
        // the helper waits up to 130 s per bundler (connect 10 s, reply 120 s, contrib/yugen-sendbuild/src/bundler.rs)
        r = RunYugenSendBuild("submit", in, 140 * (int64_t)bundlers.size() + 30);
    } catch (const UniValue& e) {
        const std::string m = find_value(e, "message").get_str();
        // Review: no answer (the helper timed out, crashed or printed nothing) is no verdict: a bundler may hold it
        if (find_value(e, "code").get_int() != RPC_INVALID_PARAMETER)
            return {YugenSubmitResult::TRANSPORT, "", "no answer from the bundler client: " + (m.compare(0, 7, "Yugen: ") == 0 ? m.substr(7) : m)};
        const std::string tag = "Yugen: transport: ";
        if (m.compare(0, tag.size(), tag) != 0) return {YugenSubmitResult::VERDICT, "", m.compare(0, 7, "Yugen: ") == 0 ? m.substr(7) : m};
        return {YugenSubmitResult::TRANSPORT, "", m.substr(7)};
    }
    const UniValue& b = find_value(r, "bundler");
    const UniValue& rr = find_value(r, "reason");
    YugenSubmitResult o{YugenSubmitResult::ACCEPTED, b.isStr() ? b.get_str() : "", rr.isStr() ? rr.get_str() : ""};
    if (!find_value(r, "accepted").get_bool()) {
        o.kind = o.reason == "capacity" ? YugenSubmitResult::CAPACITY : o.reason == "busy" ? YugenSubmitResult::TRANSPORT : YugenSubmitResult::VERDICT;
        return o;
    }
    // Review F6: an acceptance names the deposit's nf1; a bundler that names another one did not take ours.
    const UniValue& rn = find_value(r, "nf1");
    if (rn.isStr() && rn.get_str() != nf1) {
        o.kind = YugenSubmitResult::TRANSPORT;
        o.reason = strprintf("the bundler %s answered nf1 %s for %s %s", o.bundler, rn.get_str(), transfer ? "transfer" : "deposit", nf1);
    }
    return o;
}

// The record after one submission at height h (the operation's first call or the background task's retry). Returns
// true if the caller must run rule 5's fallback (the transport retries ran out); a verdict sets "failed".
static bool YugenDepositApplySubmit(YugenDeposit& d, const YugenSubmitResult& r, int h, bool first)
{
    struct MarkHeld {
        YugenDeposit& d; bool on;
        ~MarkHeld() { if (on) d.mayBeHeld = true; }
    } mark{d, r.kind == YugenSubmitResult::ACCEPTED || r.kind == YugenSubmitResult::TRANSPORT};
    switch (r.kind) {
    case YugenSubmitResult::ACCEPTED:
        d.state = "submitted";
        d.bundler = r.bundler;
        d.since = h;
        d.nextAsk = 0;
        LogPrintf("Yugen: %s %s accepted by the bundler %s%s\n", d.Kind(), d.nf1, r.bundler, r.reason.empty() ? "" : " (" + r.reason + ")");
        return false;
    case YugenSubmitResult::CAPACITY:
        if (d.capSince < 0) d.capSince = h;
        d.state = "capacity-wait";
        d.bundler = r.bundler;
        d.nextAsk = GetTimeMillis() + 30000;
        if (h >= d.capSince + YugenBundlerWait() && d.mayBeHeld) {
            // an earlier submission went out (accepted, or no answer): a bundler may still mine it (review F1)
            d.state = "unsent";
            d.why = "the pool is at capacity (value cap or note tree; temporary); an earlier submission may still be mined";
        } else if (h >= d.capSince + YugenBundlerWait()) {
            // never taken by a bundler, refused by the node for the same reason as a leaf: not mineable as sent
            d.state = "failed";
            d.why = "the pool is at capacity (value cap or note tree; temporary): the deposit was not sent, try again later";
            YugenDepositUnlock(d);
        } else {
            LogPrintf("Yugen: the bundler refused %s %s for capacity (temporary); it is submitted again in the background\n", d.Kind(), d.nf1);
        }
        return false;
    case YugenSubmitResult::TRANSPORT:
        if (d.retrySince < 0) d.retrySince = h;
        d.state = "retry";
        d.why = r.reason;
        d.backoff = d.backoff ? std::min<int64_t>(d.backoff * 2, 120000) : 5000;
        d.nextAsk = GetTimeMillis() + d.backoff;
        LogPrintf("Yugen: no bundler took %s %s (%s); submitted again with a back-off\n", d.Kind(), d.nf1, r.reason);
        return h >= d.retrySince + YugenBundlerWait();
    case YugenSubmitResult::VERDICT:
        if (!first || d.mayBeHeld) {
            // Review F1: a refusal of a resubmission (spent, conflict, ...) may mean an earlier copy is on its way
            // into a block: kept open until it can no longer be mined.
            d.state = "unsent";
            d.why = strprintf("the bundler %s refused a resubmission: %s", r.bundler, r.reason.empty() ? "refused" : r.reason);
            return false;
        }
        d.state = "failed";
        d.why = r.bundler.empty() ? r.reason
                                  : strprintf("the bundler %s refused the %s: %s", r.bundler, d.Kind(), r.reason.empty() ? "refused" : r.reason);
        YugenDepositUnlock(d);
        return false;
    }
    return false;
}

struct YugenSendSource {
    std::optional<CTxDestination> taddr;                     // one transparent address (ECC or PQ)
    std::optional<libzcash::SaplingPaymentAddress> sapling;  // a Sapling address (the wallet's own hop)
    bool anyTaddr{false};
};

class AsyncRPCOperation_yugensend : public AsyncRPCOperation {
public:
    struct Coin { COutPoint op; CTxOut out; };
    AsyncRPCOperation_yugensend(YugenSendSource src, std::string to, CAmount amount, std::string memoHex, int minDepth,
                                UniValue contextInfo)
        : src_(src), to_(to), amount_(amount), memo_(memoHex), minDepth_(minDepth), contextinfo_(contextInfo) {}

    // Review F2: the background task builds a Sapling-sourced deposit once its hop coin confirmed, under the
    // operation id of the z_sendmany that paid the hop.
    UniValue ResumeFromHop(const Coin& hop, const std::string& opid) {
        resumeHop_ = hop;
        resumeOpId_ = opid;
        return run();
    }

    virtual void main() {
        if (isCancelled()) return;
        set_state(OperationStatus::EXECUTING);
        start_execution_clock();
        SendBegins();
        bool ok = false;
        try {
            Resolve();
            set_result(run());
            ok = true;
        } catch (const UniValue& objError) {
            set_error_code(find_value(objError, "code").get_int());
            set_error_message(find_value(objError, "message").get_str());
        } catch (const std::exception& e) {
            set_error_code(-1);
            set_error_message(std::string("runtime error: ") + e.what());
        }
        if (!ok && LockedBeforeCommit()) {
            set_error_code(RPC_WALLET_UNLOCK_NEEDED);
            set_error_message(LOCKED_BEFORE_COMMIT);
        }
        stop_execution_clock();
        set_state(ok ? OperationStatus::SUCCESS : OperationStatus::FAILED);
        std::string s = strprintf("%s: z_sendmany to a Yugen address finished (status=%s", getId(), getStateAsString());
        if (ok) s += strprintf(", txid=%s)\n", find_value(getResult(), "txid").get_str());
        else s += strprintf(", error=%s)\n", getErrorMessage());
        LogPrintf("%s", s);
    }

    virtual UniValue getStatus() const {
        UniValue v = AsyncRPCOperation::getStatus();
        UniValue obj = v.get_obj();
        {
            // decision Y-16: a payment to a short Yugen address waits for the next sync; pending, not failed
            LOCK(pendingLock_);
            if (!pendingMsg_.empty() && getState() == OperationStatus::EXECUTING) {
                obj.pushKV("status", "pending");
                obj.pushKV("pending", pendingMsg_);
            }
        }
        if (contextinfo_.isNull()) return obj;
        obj.pushKV("method", "z_sendmany");
        obj.pushKV("params", contextinfo_);
        return obj;
    }

private:
    YugenSendSource src_;
    std::string to_;
    CAmount amount_;
    std::string memo_;
    int minDepth_;
    std::optional<Coin> resumeHop_;
    std::string resumeOpId_;
    UniValue contextinfo_;

    mutable CCriticalSection pendingLock_;
    std::string pendingMsg_;

    // A short Yugen address (UX-1 short form) is resolved through the two mailbox hosts (-yugenhosts) by the helper
    // before any coin moves (decision N-S4, doc/yugen-sendmany.md). decision Y-16: a record not served yet is asked again
    // at the next sync boundary (a height that is a multiple of ANCHOR_GRID); the operation reports "pending" until
    // then and fails only on a refusal or a host fault.
    void Resolve() {
        for (;;) {
            UniValue in(UniValue::VOBJ);
            in.pushKV("network", YugenNetwork());
            in.pushKV("to", to_);
            in.pushKV("amount", (int64_t)amount_);
            if (!memo_.empty()) in.pushKV("memo", memo_);
            in.pushKV("hosts", GetArg("-yugenhosts", ""));
            try {
                UniValue r = RunYugenSendBuild("resolve", in);
                to_ = find_value(r, "to").get_str();
                LOCK(pendingLock_);
                pendingMsg_.clear();
                return;
            } catch (const UniValue& e) {
                const std::string m = find_value(e, "message").get_str();
                // a host fault (the two hosts disagree, e.g. one has not snapshotted the boundary yet, or a failed
                // answer check) is reported and retried at the next sync, as the wallet does (spec §17.8 item 3)
                const std::string tag = "Yugen: pending: ", fault = "Yugen: host fault";
                if (m.compare(0, tag.size(), tag) != 0 && m.compare(0, fault.size(), fault) != 0) throw;
                {
                    LOCK(pendingLock_);
                    pendingMsg_ = m.compare(0, tag.size(), tag) == 0 ? m.substr(7) : "pending: " + m.substr(7) + " (asked again at the next sync)";
                }
                int h0;
                {
                    LOCK(cs_main);
                    h0 = chainActive.Height();
                }
                const int next = (h0 / (int)YUGEN_ANCHOR_GRID + 1) * (int)YUGEN_ANCHOR_GRID;
                for (;;) {
                    if (isCancelled() || ShutdownRequested()) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: cancelled while pending");
                    {
                        LOCK(cs_main);
                        if (chainActive.Height() >= next) break;
                    }
                    MilliSleep(500);
                }
            }
        }
    }

    // Sapling source: pay amount + transfer fee to a fresh transparent key of this wallet, through the stock
    // z_sendmany operation (its own fee, its own proofs), and return that one coin (decision N-S3).
    Coin SaplingHop() {
        CKeyID hop;
        ZTXOSelector selector = [&]() {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            EnsureWalletIsUnlocked();
            hop = pwalletMain->GenerateNewKey(true).GetID();
            auto sel = pwalletMain->ZTXOSelectorForAddress(src_.sapling.value(), true, TransparentCoinbasePolicy::Disallow, std::nullopt);
            if (!sel.has_value())
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid from address, no payment source found for address.");
            return sel.value();
        }();
        std::vector<Payment> pay{Payment(hop, amount_ + YUGEN_LEAF_TRANSFER_FEE, std::nullopt)};
        auto nAnchorDepth = std::min((unsigned int) minDepth_, nAnchorConfirmations);
        AsyncRPCOperation_sendmany op(WalletTxBuilder(Params(), minRelayTxFee), selector, pay, minDepth_, nAnchorDepth,
                                      TransactionStrategy(PrivacyPolicy::AllowRevealedRecipients), std::nullopt);
        op.main();
        if (op.getState() != OperationStatus::SUCCESS)
            throw JSONRPCError(op.getErrorCode() ? op.getErrorCode() : RPC_WALLET_ERROR,
                               "Yugen: the Sapling leg failed: " + op.getErrorMessage());
        uint256 txid = uint256S(find_value(op.getResult(), "txid").get_str());
        LOCK2(cs_main, pwalletMain->cs_wallet);
        auto it = pwalletMain->mapWallet.find(txid);
        if (it == pwalletMain->mapWallet.end()) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: the Sapling leg is not in the wallet");
        const CScript script = GetScriptForDestination(hop);
        for (unsigned int i = 0; i < it->second.vout.size(); i++)
            if (it->second.vout[i].scriptPubKey == script) return Coin{COutPoint(txid, i), it->second.vout[i]};
        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: the Sapling leg pays no hop output");
    }

    // Transparent source: the coins of the from address (or any, for ANY_TADDR), largest first, covering need.
    // §7.9 rule 1c (SPEC-220): the inputs are exactly the change output plus the deposit, so the change is
    // either 0 or an output; a selection whose change would be dust takes the next coin, else is refused.
    std::vector<Coin> SelectTransparent(CAmount need, CAmount& sum, const CScript& changeScript, int minDepth) {
        AssertLockHeld(cs_main);
        AssertLockHeld(pwalletMain->cs_wallet);
        std::vector<COutput> coins;
        std::set<CTxDestination> only;
        if (src_.taddr.has_value()) only.insert(src_.taddr.value());
        pwalletMain->AvailableCoins(coins, std::nullopt, minDepth > 0, nullptr, false, false, true, minDepth, only);
        const bool pq = src_.taddr.has_value() && std::holds_alternative<CPQKeyID>(src_.taddr.value());
        const std::string refusal = DropYellowbackCoins(coins, pq);
        std::sort(coins.begin(), coins.end(), [](const COutput& a, const COutput& b) {
            return a.tx->vout[a.i].nValue > b.tx->vout[b.i].nValue;
        });
        std::vector<Coin> picked;
        sum = 0;
        auto dustChange = [&]() { return sum > need && CTxOut(sum - need, changeScript).IsDust(); };
        for (const COutput& c : coins) {
            if (sum >= need && !dustChange()) break;
            if (pwalletMain->IsLockedCoin(c.tx->GetHash(), c.i)) continue;
            picked.push_back(Coin{COutPoint(c.tx->GetHash(), c.i), c.tx->vout[c.i]});
            sum += c.tx->vout[c.i].nValue;
        }
        if (sum >= need && dustChange())
            throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS,
                               strprintf("The change %s would be dust: a Yugen deposit's inputs are exactly its change and the "
                                         "deposit (amount + the Yugen transfer fee %s); send an amount that leaves no change or more",
                                         FormatMoney(sum - need), FormatMoney(YUGEN_LEAF_TRANSFER_FEE)));
        if (sum < need) {
            std::string m = strprintf("Insufficient funds: have %s, need %s (amount + the Yugen transfer fee %s)",
                                      FormatMoney(sum), FormatMoney(need), FormatMoney(YUGEN_LEAF_TRANSFER_FEE));
            if (!refusal.empty()) m += "; " + refusal;
            throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, m);
        }
        return picked;
    }

    UniValue run() {
        const CChainParams& chainparams = Params();
        const Consensus::Params& consensus = chainparams.GetConsensus();
        const CAmount need = amount_ + YUGEN_LEAF_TRANSFER_FEE;
        std::vector<Coin> ins;
        CAmount sum = 0;
        std::optional<CScript> changeScript;
        // Item 4 (doc/yugen-bundler-first.md): a bundler takes a deposit of confirmed coins only (the node refuses a
        // mempool-only one, deposit-unconfirmed), so the bundler route selects coins with one confirmation or more.
        // Ruling 1 (2026-12-02): a Sapling source pays its hop in a transaction just sent; with a bundler the wallet
        // waits for the hop coin to confirm (about one block) and then sends the deposit through the bundler, never as
        // a leaf.
        std::vector<std::string> bundlers = YugenBundlers();
        const bool saplingViaBundler = (src_.sapling.has_value() || resumeHop_.has_value()) && !bundlers.empty();
        if (resumeHop_.has_value()) {
            ins.push_back(resumeHop_.value());
            sum = ins[0].out.nValue;
        } else if (src_.sapling.has_value()) {
            ins.push_back(SaplingHop());
            sum = ins[0].out.nValue;
            if (saplingViaBundler) {
                // Review F2: the hop's confirmation (about a block) is waited for by the background task, never by the
                // async worker; it then builds the deposit and hands it to the bundler (ThreadYugenDeposits).
                YugenDeposit d;
                d.nf1 = "hop:" + ins[0].op.hash.GetHex();
                d.state = "hop-wait";
                d.opid = getId();
                d.ins.push_back(ins[0].op);
                d.amount = amount_;
                d.to = to_;
                d.memo = memo_;
                d.minDepth = minDepth_;
                d.sapling = true;
                CTxDestination hopDest;
                ExtractDestination(ins[0].out.scriptPubKey, hopDest);
                d.hop = KeyIO(Params()).EncodeDestination(hopDest);
                d.created = d.updated = GetTime();
                {
                    LOCK2(cs_main, pwalletMain->cs_wallet);
                    d.since = chainActive.Height();
                    pwalletMain->LockCoin(ins[0].op);
                }
                YugenDepositAdd(d);
                UniValue o(UniValue::VOBJ);
                o.pushKV("txid", "pending");
                o.pushKV("route", "bundle");
                o.pushKV("state", "hop-wait");
                o.pushKV("hop_txid", ins[0].op.hash.GetHex());
                o.pushKV("deposit", d.nf1);
                return o;
            }
        }
        CMutableTransaction mtx;
        UniValue input(UniValue::VOBJ);
        int nextHeight;
        uint32_t branchId;
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            EnsureWalletIsUnlocked();
            nextHeight = chainActive.Height() + 1;
            if (!consensus.NetworkUpgradeActive(nextHeight, Consensus::UPGRADE_YUGEN))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Yugen is not active for the next block");
            branchId = CurrentEpochBranchId(nextHeight, consensus);
            const uint32_t tip = chainActive.Height();
            const uint32_t ha = tip < YUGEN_ANCHOR_MIN_DEPTH ? 0 : (tip - YUGEN_ANCHOR_MIN_DEPTH) / YUGEN_ANCHOR_GRID * YUGEN_ANCHOR_GRID;
            const auto& st = yugen::Current(chainparams);
            auto rec = st.blocks.find(ha);
            if (rec == st.blocks.end())
                throw JSONRPCError(RPC_WALLET_ERROR, strprintf("Yugen: no anchor yet (anchor height %d has no pool state)", ha));
            uint256 bh = chainActive[ha]->GetBlockHash();
            if (!src_.sapling.has_value()) {
                if (src_.taddr.has_value()) {
                    changeScript = GetScriptForDestination(src_.taddr.value());
                } else {
                    changeScript = GetScriptForDestination(pwalletMain->GenerateNewKey(false).GetID());
                }
                ins = SelectTransparent(need, sum, changeScript.value(), bundlers.empty() ? minDepth_ : std::max(minDepth_, 1));
            }
            for (auto& c : ins) pwalletMain->LockCoin(c.op);
            mtx.fOverwintered = true;
            mtx.nVersion = SAPLING_TX_VERSION;
            mtx.nVersionGroupId = YUGEN_VERSION_GROUP_ID;
            mtx.nLockTime = 0;
            mtx.nExpiryHeight = ha + YUGEN_ANCHOR_WINDOW;
            for (auto& c : ins) mtx.vin.push_back(CTxIn(c.op, CScript(), CTxIn::SEQUENCE_FINAL));
            // §7.9 rule 1c (SPEC-220): any change is an output (never left to the miner); the Sapling hop pays
            // exactly need, so it has none.
            const CAmount change = sum - need;
            if (change > 0) {
                if (!changeScript.has_value())
                    throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: the deposit coin has change but no change address");
                mtx.vout.push_back(CTxOut(change, changeScript.value()));
            }
            CDataStream vs(SER_NETWORK, PROTOCOL_VERSION);
            vs << mtx.vout;
            input.pushKV("prover", GetArg("-yugenprover", ""));
            input.pushKV("branch_id", (int64_t)branchId);
            input.pushKV("network", YugenNetwork());
            input.pushKV("anchor_height", (int64_t)ha);
            input.pushKV("anchor_root", yugen::HexRoot(rec->second.rootAfter));
            input.pushKV("anchor_block_hash", HexStr(bh.begin(), bh.end()));
            input.pushKV("to", to_);
            input.pushKV("amount", (int64_t)amount_);
            if (!memo_.empty()) input.pushKV("memo", memo_);
            input.pushKV("vout", HexStr(vs.begin(), vs.end()));
        }
        auto unlock = [&]() {
            LOCK(pwalletMain->cs_wallet);
            for (auto& c : ins) pwalletMain->UnlockCoin(c.op);
        };
        try {
            // Build and prove with no global lock held (two proofs, seconds to minutes).
            UniValue b = RunYugenSendBuild("build", input);
            mtx.yugen.transfer = ParseHex(find_value(b, "transfer").get_str());
            mtx.yugen.proofA = ParseHex(find_value(b, "proof_a").get_str());
            mtx.yugen.proofB = ParseHex(find_value(b, "proof_b").get_str());
            if (find_value(b, "fee").get_int64() != YUGEN_LEAF_TRANSFER_FEE ||
                find_value(b, "expiry").get_int64() != (int64_t)mtx.nExpiryHeight)
                throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: the transfer builder returned another fee or expiry");
            // §7.9 rule 1c (SPEC-220): the inputs pay the change and exactly the deposit, so the transfer must
            // deposit need (value_balance = -(amount + fee)); refuse any other value balance before signing.
            const auto built = CTransaction(mtx).GetYugenTransfer();
            if (!built.has_value() || built->valueBalance != -need)
                throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: the transfer builder returned another value balance");
            std::vector<CTxOut> spent;
            for (auto& c : ins) spent.push_back(c.out);
            const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | GetVaultScriptFlags(nextHeight, consensus);
            // Sign every transparent input with its own key (ECC, SLH-DSA, FN-DSA), ZIP-243 + hashYugen under the
            // Yugen branch id and the vault script flags of the next block: the leaf (no bundler, or the fallback).
            // Beta7 (SS-4): the coins of an address with two or more inputs first, with one shared signature, when
            // usable at the next block; the leaf may share (shared-signatures.md §2.8), a bundled deposit never does.
            auto signLeaf = [&]() {
                for (auto& in : mtx.vin) in.scriptSig = CScript();
                std::vector<bool> done(mtx.vin.size(), false);
                if (PQShareSigs(nextHeight)) {
                    std::string error;
                    if (!SignPQSharedGroups(*pwalletMain, mtx, spent, branchId, flags, done, error))
                        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: failed to sign transparent inputs with a shared signature: " + error);
                }
                const CTransaction txConst(mtx);
                const PrecomputedTransactionData txdata(txConst, spent);
                for (size_t i = 0; i < ins.size(); i++) {
                    if (done[i]) continue;
                    SignatureData sigdata;
                    const TransactionSignatureCreator creator(pwalletMain, &txConst, txdata, i, ins[i].out.nValue, SIGHASH_ALL);
                    if (!ProduceSignature(creator, ins[i].out.scriptPubKey, sigdata, branchId, flags))
                        throw JSONRPCError(RPC_WALLET_ERROR, creator.SignError().empty() ? "Yugen: failed to sign a transparent input" : creator.SignError());
                    UpdateTransaction(mtx, i, sigdata);
                }
            };
            auto sendLeaf = [&]() {
                const CTransaction tx(mtx);
                LOCK2(cs_main, pwalletMain->cs_wallet);
                if (CurrentEpochBranchId(chainActive.Height() + 1, consensus) != branchId ||
                    (ComputePQShared(tx, spent) && !IsPQFeatureUsable(consensus, PQFeature::SHARED, chainActive.Height() + 1)))
                    throw JSONRPCError(RPC_WALLET_ERROR, "The next block's rules changed while this transaction was built; send it again");
                SendTransaction(tx, std::vector<ResolvedPayment>(), std::nullopt, false);
                return tx.GetHash();
            };
            UniValue o(UniValue::VOBJ);
            o.pushKV("nf1", find_value(b, "nf1"));
            o.pushKV("fee", (int64_t)YUGEN_LEAF_TRANSFER_FEE);
            if (bundlers.empty()) {
                static std::once_flag noBundlerLogged;
                std::call_once(noBundlerLogged, []() { LogPrintf("Yugen: no -yugenbundler configured; deposits are broadcast as leaf transactions\n"); });
                signLeaf();
                const uint256 txid = sendLeaf();
                unlock();
                o.pushKV("txid", txid.GetHex());
                return o;
            }
            // doc/yugen-bundler-first.md: the bundler first (rule 1), the deposit signed over dep_sighash (rule 6). The
            // leaf of rule 5's fallback (ZIP-243) is signed now as well, so that the background task that follows the
            // deposit ("Deposit tracking") can broadcast it without the keys (a locked wallet included); the two are
            // mutually exclusive in consensus (rule 8). A Sapling-sourced deposit has no leaf (ruling 1).
            const auto th = ParseHex(find_value(b, "transfer_hash").isStr() ? find_value(b, "transfer_hash").get_str() : "");
            if (th.size() != 48) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: the transfer builder returned no transfer hash");
            std::array<uint8_t, 48> transferHash;
            std::copy(th.begin(), th.end(), transferHash.begin());
            std::string leafHex;
            if (!saplingViaBundler) {
                signLeaf();
                leafHex = EncodeHexTx(CTransaction(mtx));
            }
            {
                LOCK(pwalletMain->cs_wallet);
                if (!yugen::SignDepositInputs(*pwalletMain, mtx, spent, transferHash, branchId, chainparams, flags))
                    throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: failed to sign a deposit input (dep_sighash)");
            }
            const std::string nf1 = find_value(b, "nf1").get_str();
            const std::string depHex = EncodeHexTx(CTransaction(mtx));
            // Review F4/F6: the record is written ("submitting") before the bundler is called, and every outcome
            // stays a record the background task follows; the operation ends once the first call answered.
            YugenDeposit d;
            d.nf1 = nf1;
            d.opid = resumeOpId_.empty() ? getId() : resumeOpId_;
            d.state = "submitting";
            d.depHex = depHex;
            d.leafHex = leafHex;
            for (const auto& c : ins) d.ins.push_back(c.op);
            d.amount = amount_;
            d.to = to_;
            d.memo = memo_;
            d.minDepth = minDepth_;
            d.expiry = mtx.nExpiryHeight;
            d.sapling = saplingViaBundler;
            if (saplingViaBundler) {
                CTxDestination hopDest;
                ExtractDestination(ins[0].out.scriptPubKey, hopDest);
                d.hop = KeyIO(Params()).EncodeDestination(hopDest);
            }
            d.created = d.updated = GetTime();
            CommitBegins();   // the background task submits a recorded deposit again
            YugenDepositAdd(d, true);
            const YugenSubmitResult sr = YugenSubmitDeposit(bundlers, depHex, nf1);
            int h;
            {
                LOCK(cs_main);
                h = chainActive.Height();
            }
            YugenDepositApplySubmit(d, sr, h, true);
            d.updated = GetTime();
            YugenDepositAdd(d, false);
            if (d.state == "failed") throw JSONRPCError(RPC_VERIFY_REJECTED, "Yugen: " + d.why);
            o.pushKV("txid", "pending");
            o.pushKV("route", "bundle");
            o.pushKV("state", d.state);
            if (!d.bundler.empty()) o.pushKV("bundler", d.bundler);
            return o;
        } catch (...) {
            unlock();
            throw;
        }
    }
};

// The nullifier's block, if any, and the transaction of the Yugen block record that holds it.
static bool YugenNfMined(const std::string& nf1, std::string& txid)
{
    AssertLockHeld(cs_main);
    const auto nfb = ParseHex(nf1);
    std::array<uint8_t, 32> nf{};
    if (nfb.size() != 32) return false;
    std::copy(nfb.begin(), nfb.end(), nf.begin());
    const auto& st = yugen::Current(Params());
    auto at = st.nfHeight.find(nf);
    if (at == st.nfHeight.end()) return false;
    auto rec = st.blocks.find(at->second);
    if (rec != st.blocks.end()) {
        for (const auto& [t, bytes] : rec->second.transfers) {
            std::string why;
            const auto tr = yugen::Decode(bytes, why);
            if (tr && (tr->nf[0] == nf || tr->nf[1] == nf)) { txid = t.GetHex(); break; }
        }
    }
    return true;
}

// Rule 5's fallback for one deposit, outside yugenDepMutex: the leaf (signed under ZIP-243 when the operation built
// it) broadcast once, within its anchor window. Review F1: a deposit that gets no leaf (a Sapling source, ruling 1;
// the window closing; the node refusing the leaf) is "unsent", not "failed": a bundler may still mine it, so its
// coins stay locked until its expiry plus a reorg margin has passed with the nullifier not on chain.
UniValue sendrawtransaction(const UniValue& params, bool fHelp);

static void YugenDepositFallback(YugenDeposit& d, const std::string& why)
{
    d.fallbackReason = why;
    d.state = "unsent";
    if (d.sapling) {
        d.why = strprintf("the deposit was not mined through a bundler (%s); a deposit from Sapling funds is not broadcast as a "
                          "leaf; it stays open until block %d, then its coins are free at this wallet's own transparent "
                          "address %s", why, d.expiry + YUGEN_DEPOSIT_REORG_MARGIN, d.hop);
        return;
    }
    CMutableTransaction mtx;
    if (!YugenDecodeTx(mtx, d.leafHex)) {
        d.why = std::string("the ") + d.Kind() + "'s leaf could not be read back (" + why + ")";
        return;
    }
    const CTransaction tx(mtx);
    try {
        auto checkWindow = [&]() {
            AssertLockHeld(cs_main);
            if (IsExpiringSoonTx(tx, chainActive.Height() + 1))
                throw JSONRPCError(RPC_WALLET_ERROR, strprintf("the %s was not mined through a bundler (%s) and its anchor window "
                                                               "no longer allows a leaf", d.Kind(), why));
            LogPrintf("Yugen: %s %s falls back to a leaf broadcast: %s\n", d.Kind(), d.nf1, why);
        };
        if (d.transfer) {
            // no coin of this wallet: the account's engine follows it by its nullifiers, as submittransfer's leaf
            // (sendrawtransaction takes its own locks)
            {
                LOCK(cs_main);
                checkWindow();
            }
            UniValue p(UniValue::VARR);
            p.push_back(d.leafHex);
            sendrawtransaction(p, false);
        } else {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            checkWindow();
            SendTransaction(tx, std::vector<ResolvedPayment>(), std::nullopt, false);
        }
        d.state = "leaf-fallback";
        d.txid = tx.GetHash().GetHex();
        YugenDepositUnlock(d);   // the wallet's own transaction now spends them
    } catch (const UniValue& e) {
        d.why = find_value(e, "message").getValStr();
        LogPrintf("Yugen: %s %s: no leaf sent (%s); kept open until it can no longer be mined\n", d.Kind(), d.nf1, d.why);
    } catch (const std::exception& e) {
        d.why = e.what();
        LogPrintf("Yugen: %s %s: no leaf sent (%s); kept open until it can no longer be mined\n", d.Kind(), d.nf1, d.why);
    }
}

std::set<std::string> YugenOpenTransferNullifiers()
{
    std::set<std::string> r;
    std::lock_guard<std::mutex> g(yugenDepMutex);
    YugenDepositLoad();
    for (const auto& [k, d] : yugenDeposits) {
        CMutableTransaction mtx;
        if (!d.transfer || !YugenDepositOpen(d.state) || !YugenDecodeTx(mtx, d.depHex)) continue;
        const auto t = CTransaction(mtx).GetYugenTransfer();
        if (t) for (const auto& nf : t->nf) r.insert(HexStr(nf.begin(), nf.end()));
    }
    return r;
}

static void YugenResumeHop(YugenDeposit& d, int h);   // after AsyncRPCOperation_yugensend

// One pass over the open deposits. The bundler calls and the broadcast run without yugenDepMutex held; a record
// is written back only if no one replaced it meanwhile.
static void YugenDepositStep()
{
    std::vector<YugenDeposit> open;
    std::vector<std::pair<std::string, std::string>> release;   // (nf1, transfer txid)
    {
        std::lock_guard<std::mutex> g(yugenDepMutex);
        YugenDepositLoad();
        for (const auto& [k, d] : yugenDeposits) {
            if (YugenDepositOpen(d.state) && !yugenDepInFlight.count(k)) open.push_back(d);
            if (d.transfer && d.state == "failed" && !d.released && !d.engineTxid.empty()) release.emplace_back(k, d.engineTxid);
        }
    }
    // A failed account transfer can no longer be mined: its notes, which the engine holds pending until their
    // nullifiers are mined, are made spendable again (retried while the engine runs).
    for (const auto& [nf1, txid] : release) {
        int n = -1;
        try {
            n = yugenwallet::ReleasePendingSpend(txid);
        } catch (const UniValue& e) {
            LogPrintf("Yugen: transfer %s: its notes could not be released: %s\n", nf1, find_value(e, "message").getValStr());
        }
        if (n < 0) continue;
        std::lock_guard<std::mutex> g(yugenDepMutex);
        auto it = yugenDeposits.find(nf1);
        if (it == yugenDeposits.end() || it->second.state != "failed") continue;
        it->second.released = true;
        it->second.updated = GetTime();
        YugenDepositSave();
    }
    for (YugenDeposit d : open) {
        if (ShutdownRequested()) return;
        const std::string before = YugenDepositJSON(d, true).write();
        int h;
        std::string minedTxid;
        bool mined = false;
        {
            LOCK(cs_main);
            h = chainActive.Height();
            if (d.state != "hop-wait") mined = YugenNfMined(d.nf1, minedTxid);
        }
        bool seen = true;
        if (mined && !minedTxid.empty()) {
            LOCK(pwalletMain->cs_wallet);
            seen = pwalletMain->mapWallet.count(uint256S(minedTxid)) > 0;
        }
        const bool pastExpiry = d.expiry > 0 && h > d.expiry + YUGEN_DEPOSIT_REORG_MARGIN;
        if (mined && !seen && !d.transfer) {
            // the block has not reached the wallet yet (MinedRecordView): the coins stay locked one pass more
        } else if (mined) {
            d.state = "mined";
            if (!minedTxid.empty()) d.txid = minedTxid;
            d.depHex.clear();
            d.leafHex.clear();
            YugenDepositUnlock(d);
        } else if (d.state == "hop-wait") {
            if (GetTimeMillis() >= d.nextAsk) YugenResumeHop(d, h);
        } else if (pastExpiry) {
            // Review F1: past its expiry and a reorg margin, the nullifier not on chain: it can no longer be mined.
            d.state = "failed";
            if (d.why.empty()) d.why = "not mined by its expiry height";
            d.why += strprintf("; not mined by block %d (expiry %d + %d): its coins are free, send it again",
                               d.expiry + YUGEN_DEPOSIT_REORG_MARGIN, d.expiry, YUGEN_DEPOSIT_REORG_MARGIN);
            d.depHex.clear();
            d.leafHex.clear();
            YugenDepositUnlock(d);
        } else if (d.state == "leaf-fallback" || d.state == "unsent") {
            // waiting for a block (the leaf, or a bundle the bundler may still mine) or for the expiry above
        } else if (d.state == "capacity-wait" || d.state == "retry" || d.state == "submitting") {
            if (GetTimeMillis() < d.nextAsk) continue;
            // a resubmission (after a capacity wait, a transport failure, a "dropped" or "unknown" status, or a
            // "submitting" record left by a crash): a verdict now may follow an earlier acceptance (review F1)
            const auto r = YugenSubmitDeposit(YugenBundlers(), d.depHex, d.nf1, d.transfer);
            if (YugenDepositApplySubmit(d, r, h, false))
                YugenDepositFallback(d, r.reason.empty() ? "no bundler took it" : r.reason);
        } else {   // submitted
            if (h >= d.since + YugenBundlerWait()) {
                YugenDepositFallback(d, strprintf("not mined within %d blocks (-yugenbundlerwait)", YugenBundlerWait()));
            } else if (GetTimeMillis() >= d.nextAsk) {
                d.nextAsk = GetTimeMillis() + 5000;
                UniValue q(UniValue::VOBJ);
                q.pushKV("bundler", d.bundler);
                q.pushKV("nf1", d.nf1);
                try {
                    UniValue s = RunYugenSendBuild("status", q, 170);
                    const UniValue& st = find_value(s, "status");
                    if (st.isStr() && st.get_str() == "mined") {
                        // advisory: the record ends only when the nullifier is on this node's chain
                        const UniValue& t = find_value(s, "txid");
                        if (t.isStr()) d.txid = t.get_str();
                    } else if (st.isStr() && (st.get_str() == "dropped" || st.get_str() == "unknown")) {
                        // unknown: a restarted bundler lost it; submitted again before any leaf (as yewd)
                        const UniValue& why = find_value(s, "reason");
                        d.state = "retry";
                        d.why = "the bundler " + st.get_str() + " it" + (why.isStr() ? ": " + why.get_str() : std::string());
                        if (d.retrySince < 0) d.retrySince = h;
                        d.nextAsk = 0;
                    }
                } catch (const UniValue&) {
                    // a status the bundler cannot give now is asked again; the wait bound still holds
                }
            }
        }
        std::lock_guard<std::mutex> g(yugenDepMutex);
        auto it = yugenDeposits.find(d.nf1);
        if (it == yugenDeposits.end()) continue;
        it->second.nextAsk = d.nextAsk;
        it->second.backoff = d.backoff;
        if (YugenDepositJSON(d, true).write() != before && YugenDepositJSON(it->second, true).write() == before) {
            d.updated = GetTime();
            it->second = d;
            if (!YugenDepositOpen(d.state))
                LogPrintf("Yugen: %s %s: %s%s\n", d.Kind(), d.nf1, d.state, d.why.empty() ? (d.txid.empty() ? "" : " in " + d.txid) : " (" + d.why + ")");
            YugenDepositSave();
        }
    }
}

// doc/yugen-bundler-first.md rule 4: a transfer the wallet's Yugen engine submits (submittransfer under the engine's
// per-call credential) goes to the bundlers first, as yewd's transfers do. The engine is told it was submitted (its
// notes stay pending until the nullifiers are mined); the record (kind "transfer", yugen_depositstatus) follows it:
// a transport failure is submitted again with a back-off, an acceptance not mined within -yugenbundlerwait blocks (or
// dropped by the bundler) falls back to the leaf once. A capacity refusal (ruling 2: temporary; the node refuses the
// leaf for the same reason) or a verdict is the engine's error: nothing was sent; the engine holds the notes and
// submits the same transfer again at its later scans, until its own record of it ends.
// nullopt: not routed (no -yugenbundler or -yugenbuilder, or not a leaf transfer); the caller broadcasts the leaf.
std::optional<UniValue> YugenEngineSubmitTransfer(const std::string& txHex)
{
    const std::vector<std::string> bundlers = YugenBundlers();
    if (!pwalletMain || bundlers.empty()) return std::nullopt;
    if (GetArg("-yugenbuilder", "").empty()) {
        static std::once_flag noBuilderLogged;
        std::call_once(noBuilderLogged, []() { LogPrintf("Yugen: -yugenbundler is set but -yugenbuilder (the bundler client) is not; the Yugen account's transfers are broadcast as leaf transactions\n"); });
        return std::nullopt;
    }
    CMutableTransaction mtx;
    if (!YugenDecodeTx(mtx, txHex)) return std::nullopt;   // the leaf route answers the decode error
    const CTransaction tx(mtx);
    const auto t = tx.GetYugenTransfer();
    if (!t) return std::nullopt;
    YugenDeposit d;
    d.transfer = true;
    d.nf1 = HexStr(t->nf[0].begin(), t->nf[0].end());
    d.engineTxid = tx.GetHash().GetHex();
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", d.engineTxid);
    o.pushKV("nf1", d.nf1);
    o.pushKV("route", "bundle");
    {
        std::lock_guard<std::mutex> g(yugenDepMutex);
        YugenDepositLoad();
        auto it = yugenDeposits.find(d.nf1);
        if (it != yugenDeposits.end() && (YugenDepositOpen(it->second.state) || yugenDepInFlight.count(d.nf1))) {
            const YugenDeposit& held = it->second;
            if (!held.transfer || held.depHex != txHex) {
                // Review: the same note in another transaction (the engine rebuilt it after an error, a kill or a
                // restart): the one held is the one a bundler may mine, so this one is refused, never reported sent.
                throw JSONRPCError(RPC_VERIFY_REJECTED, strprintf(
                    "Yugen: transfer %s spends the note of %s %s (nf1 %s), which this node holds for a bundler (state %s); "
                    "it is followed until it is mined or past block %d (yugen_depositstatus), then its notes are spendable again",
                    d.engineTxid, held.Kind(), held.transfer ? held.engineTxid : held.txid, d.nf1, held.state,
                    held.expiry + YUGEN_DEPOSIT_REORG_MARGIN));
            }
            // the engine submitting the same transaction again: it is followed already
            o.pushKV("state", held.state);
            if (!held.bundler.empty()) o.pushKV("bundler", held.bundler);
            return o;
        }
    }
    int h;
    {
        LOCK(cs_main);
        h = chainActive.Height();
    }
    d.depHex = d.leafHex = txHex;
    d.expiry = tx.nExpiryHeight;
    d.created = d.updated = GetTime();
    d.state = "submitting";
    YugenDepositAdd(d, true);
    const YugenSubmitResult r = YugenSubmitDeposit(bundlers, txHex, d.nf1, true);
    if (r.kind == YugenSubmitResult::CAPACITY) {
        d.state = "failed";
        d.bundler = r.bundler;
        d.why = strprintf("the bundler %s refused the transfer for capacity (the Yugen pool's value cap or note tree; temporary): "
                          "not sent, try again later", r.bundler);
    } else {
        YugenDepositApplySubmit(d, r, h, true);
    }
    d.updated = GetTime();
    if (d.state == "failed") d.released = true;   // the engine is answered an error: the notes are its own to release (its record)
    YugenDepositAdd(d);
    if (d.state == "failed") {
        LogPrintf("Yugen: transfer %s: failed (%s)\n", d.nf1, d.why);
        throw JSONRPCError(RPC_VERIFY_REJECTED, d.why);
    }
    o.pushKV("state", d.state);
    if (!d.bundler.empty()) o.pushKV("bundler", d.bundler);
    return o;
}

// Yugen -> Sapling's hop (rule 4): a withdrawal the node handed to a bundler appears in the wallet as the bundle's
// record view, under the bundle's txid, or as its leaf after the fallback. Waits (polling the record the deposit thread
// keeps) until it is one or the other and returns that txid; "" when the withdrawal was not bundled (no record: the
// leaf's own txid is the one). Bounded (review): -yugenbundlerwait + 2 blocks from the start of the wait, by which the
// fallback leaf has been sent if the bundle was not mined; also ends on shutdown or when `cancelled` says so. The
// operation then fails with where the coins go: the withdrawal itself is still followed (yugen_depositstatus).
static std::string YugenWaitBundledTxid(const std::string& nf1, const std::string& hop, const std::function<bool()>& cancelled)
{
    int start;
    {
        LOCK(cs_main);
        start = chainActive.Height();
    }
    const int bound = start + YugenBundlerWait() + 2;
    for (;;) {
        std::string state, txid, why;
        {
            std::lock_guard<std::mutex> g(yugenDepMutex);
            YugenDepositLoad();
            auto it = yugenDeposits.find(nf1);
            if (it == yugenDeposits.end() || !it->second.transfer) return "";
            state = it->second.state; txid = it->second.txid; why = it->second.why;
        }
        if ((state == "mined" || state == "leaf-fallback") && !txid.empty()) return txid;
        int h;
        {
            LOCK(cs_main);
            h = chainActive.Height();
        }
        std::string stop;
        if (!YugenDepositOpen(state)) stop = strprintf("it was not mined (%s%s)", state, why.empty() ? "" : ": " + why);
        else if (h >= bound) stop = strprintf("it was not in a block or sent as a leaf by block %d (state %s)", bound, state);
        else if (ShutdownRequested()) stop = "the node is shutting down";
        else if (cancelled()) stop = "the operation was cancelled";
        if (!stop.empty())
            throw JSONRPCError(RPC_WALLET_ERROR, strprintf(
                "Yugen -> Sapling: the withdrawal (nf1 %s) to this wallet's own transparent address %s is with a bundler; %s. "
                "It is followed by yugen_depositstatus; once mined its coins are at %s, send them on to the Sapling address from there",
                nf1, hop, stop, hop));
        MilliSleep(1000);
    }
}

void ThreadYugenDeposits()
{
    RenameThread("zcash-yugendeposits");
    for (;;) {
        MilliSleep(1000);
        if (!pwalletMain) continue;
        try {
            YugenDepositStep();
        } catch (const boost::thread_interrupted&) {
            throw;
        } catch (const std::exception& e) {
            LogPrintf("Yugen: deposit tracking: %s\n", e.what());
        } catch (const UniValue& e) {
            LogPrintf("Yugen: deposit tracking: %s\n", find_value(e, "message").getValStr());
        }
    }
}

UniValue yugen_depositstatus(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;
    if (fHelp || params.size() > 1)
        throw runtime_error(
            "yugen_depositstatus ( \"nf1\" )\n"
            "\nThe state of this wallet's bundled Yugen deposits (z_sendmany from transparent or Sapling funds with\n"
            "-yugenbundler; doc/yugen-bundler-first.md \"Deposit tracking\"). The z_sendmany operation ends once a\n"
            "bundler has the deposit; the wait for its block, a capacity resubmission and the leaf fallback follow here.\n"
            "The Yugen account's transfers (z_sendmany from the account with -yugenbundler) are followed here too, as\n"
            "records of kind \"transfer\": the bundler first, the leaf only after -yugenbundlerwait blocks (rule 4).\n"
            "\nArguments:\n"
            "1. \"nf1\"   (string, optional) the deposit's first nullifier (the operation result's nf1); none: every deposit\n"
            "\nResult (one object, or an array of them, oldest first):\n"
            "{\n"
            "  \"nf1\": \"hex\",\n"
            "  \"kind\": \"transfer\",   (an account transfer only; absent for a deposit)\n"
            "  \"state\": \"capacity-wait\"|\"submitted\"|\"mined\"|\"leaf-fallback\"|\"failed\",\n"
            "  \"route\": \"bundle\"|\"leaf-fallback\",\n"
            "  \"txid\": \"hex\"|\"pending\",   (the bundle's txid once known, the leaf's after a fallback)\n"
            "  \"bundler\", \"operationid\", \"to\", \"amount\", \"accepted_height\", \"fallback_reason\", \"reason\", \"hop_address\",\n"
            "  \"created\", \"updated\"\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("yugen_depositstatus", "\"<nf1>\"")
            + HelpExampleRpc("yugen_depositstatus", "\"<nf1>\""));
    std::lock_guard<std::mutex> g(yugenDepMutex);
    YugenDepositLoad();
    if (params.size() == 1) {
        auto it = yugenDeposits.find(params[0].get_str());
        if (it == yugenDeposits.end()) throw JSONRPCError(RPC_INVALID_PARAMETER, "No Yugen deposit of this wallet with that nf1");
        return YugenDepositJSON(it->second, false);
    }
    std::vector<const YugenDeposit*> all;
    for (const auto& [k, d] : yugenDeposits) all.push_back(&d);
    std::stable_sort(all.begin(), all.end(), [](const YugenDeposit* a, const YugenDeposit* b) { return a->created < b->created; });
    UniValue a(UniValue::VARR);
    for (const auto* d : all) a.push_back(YugenDepositJSON(*d, false));
    return a;
}

static void YugenResumeHop(YugenDeposit& d, int h)
{
    d.nextAsk = GetTimeMillis() + 2000;
    const COutPoint hop = d.ins.at(0);
    std::optional<AsyncRPCOperation_yugensend::Coin> coin;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        auto it = pwalletMain->mapWallet.find(hop.hash);
        if (it != pwalletMain->mapWallet.end() && it->second.GetDepthInMainChain(std::nullopt) >= 1 && hop.n < it->second.vout.size())
            coin = AsyncRPCOperation_yugensend::Coin{hop, it->second.vout[hop.n]};
    }
    if (!coin) {
        if (h >= d.since + YugenBundlerWait()) {
            d.state = "failed";
            d.why = strprintf("the Sapling hop %s did not confirm within %d blocks; its coins are at this wallet's own transparent "
                              "address %s, send the deposit again from there", hop.hash.GetHex(), YugenBundlerWait(), d.hop);
            YugenDepositUnlock(d);
        }
        return;
    }
    YugenDepositUnlock(d);   // the build selects and locks it again
    UniValue ctx(UniValue::VOBJ);
    AsyncRPCOperation_yugensend op(YugenSendSource(), d.to, d.amount, d.memo, d.minDepth, ctx);
    try {
        UniValue r = op.ResumeFromHop(coin.value(), d.opid);
        d.state = "forwarded";
        d.why = "deposit " + find_value(r, "nf1").getValStr();
    } catch (const UniValue& e) {
        d.state = "failed";
        d.why = find_value(e, "message").getValStr() + strprintf("; the coins are at this wallet's own transparent address %s", d.hop);
    } catch (const std::exception& e) {
        d.state = "failed";
        d.why = std::string(e.what()) + strprintf("; the coins are at this wallet's own transparent address %s", d.hop);
    }
}

// True when `addr` is not a Ycash address of any kind and the Yugen builder takes it as a Yugen address.
static bool IsYugenRecipient(const KeyIO& keyIO, const std::string& addr)
{
    if (IsValidDestination(keyIO.DecodeDestination(addr)) || keyIO.DecodePaymentAddress(addr).has_value()) return false;
    if (!YugenSendConfigured()) return false;
    UniValue in(UniValue::VOBJ);
    in.pushKV("network", YugenNetwork());
    in.pushKV("to", addr);
    in.pushKV("amount", (int64_t)1);
    try {
        RunYugenSendBuild("check", in);
    } catch (const UniValue& e) {
        const std::string m = find_value(e, "message").get_str();
        if (m.find("not a Yugen payment request or static full address") != std::string::npos) return false;
        throw;
    }
    return true;
}

// z_sendmany with a Yugen recipient (called with cs_main and cs_wallet held).
static UniValue YugenSendMany(const UniValue& params, const KeyIO& keyIO)
{
    const UniValue outputs = params[1].get_array();
    if (outputs.size() != 1)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "A send to a Yugen address has exactly one recipient");
    const UniValue& o = outputs[0];
    const std::string to = find_value(o, "address").get_str();
    const CAmount amount = AmountFromValue(find_value(o, "amount"));
    if (amount <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, amount must be positive");
    const std::string memo = YugenMemoHex(find_value(o, "memo"));
    if (params.size() > 3 && !params[3].isNull() && AmountFromValue(params[3]) != YUGEN_LEAF_TRANSFER_FEE)
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("A send to a Yugen address pays the fixed transfer fee %s",
                                                            FormatMoney(YUGEN_LEAF_TRANSFER_FEE)));
    if (!Params().GetConsensus().NetworkUpgradeActive(chainActive.Height() + 1, Consensus::UPGRADE_YUGEN))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Yugen is not active for the next block");
    {
        // Address, memo and request checks up front, so the caller is refused here rather than in the operation.
        UniValue in(UniValue::VOBJ);
        const uint32_t tip = chainActive.Height();
        in.pushKV("network", YugenNetwork());
        in.pushKV("anchor_height", (int64_t)(tip < YUGEN_ANCHOR_MIN_DEPTH ? 0 : (tip - YUGEN_ANCHOR_MIN_DEPTH) / YUGEN_ANCHOR_GRID * YUGEN_ANCHOR_GRID));
        in.pushKV("to", to);
        in.pushKV("amount", (int64_t)amount);
        if (!memo.empty()) in.pushKV("memo", memo);
        RunYugenSendBuild("check", in);
    }
    YugenSendSource src;
    const std::string from = params[0].get_str();
    if (from == "ANY_TADDR") {
        src.anyTaddr = true;
    } else {
        const CTxDestination dest = keyIO.DecodeDestination(from);
        if (IsValidDestination(dest)) {
            if (const CPQKeyID* pq = std::get_if<CPQKeyID>(&dest)) EnsurePQSourceSpendable(dest);
            else if (!std::holds_alternative<CKeyID>(dest))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "A Yugen send spends from a P2PKH, post-quantum or Sapling address");
            src.taddr = dest;
        } else {
            auto pa = keyIO.DecodePaymentAddress(from);
            if (!pa.has_value() || !std::holds_alternative<libzcash::SaplingPaymentAddress>(pa.value()))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "A Yugen send spends from a P2PKH, post-quantum or Sapling address");
            src.sapling = std::get<libzcash::SaplingPaymentAddress>(pa.value());
        }
    }
    const int nMinDepth = parseMinconf(DEFAULT_NOTE_CONFIRMATIONS, params, 2, std::nullopt);
    UniValue ctx(UniValue::VOBJ);
    ctx.pushKV("fromaddress", params[0]);
    ctx.pushKV("amounts", params[1]);
    ctx.pushKV("minconf", nMinDepth);
    std::shared_ptr<AsyncRPCOperation> op(new AsyncRPCOperation_yugensend(src, to, amount, memo, nMinDepth, ctx));
    getAsyncRPCQueue()->addOperation(op);
    return op->getId();
}

// z_sendmany from the wallet's Yugen account (doc/yugen-node.md N-A3): fromaddress is one of the account's
// addresses; one recipient. To a Yugen address: a leaf transfer from the account's notes (a short address
// not yet resolved waits for the next scheduled sync: "pending"). To a transparent address: a withdrawal
// through the turnstile (spec §7.9 rule 4). To a Sapling address: a withdrawal of amount + hop fee to a
// fresh transparent address of this wallet, then a stock z_sendmany of exactly that coin to the Sapling
// address with the memo (as yewd's Y-W9 and N-S3). One operation id; the result names every txid.
UniValue z_sendmany(const UniValue& params, bool fHelp);
static const CAmount YUGEN_SAPLING_HOP_FEE = 1000;   // yewd facade SAPLING_HOP_FEE (Y-W9)

static const std::string YUGEN_NOT_AGAIN = strprintf("pay again only if listtransactions does not show it %d blocks from now", YUGEN_ANCHOR_WINDOW);

class AsyncRPCOperation_yugenaccount : public AsyncRPCOperation {
public:
    enum Kind { TO_YUGEN, TO_TRANSPARENT, TO_SAPLING };
    AsyncRPCOperation_yugenaccount(Kind k, std::string to, CAmount amount, std::string memoText, std::string memoHex, UniValue ctx)
        : kind_(k), to_(to), amount_(amount), memoText_(memoText), memoHex_(memoHex), contextinfo_(ctx) {}

    virtual void main() {
        if (isCancelled()) return;
        set_state(OperationStatus::EXECUTING);
        start_execution_clock();
        bool ok = false;
        try {
            set_result(run());
            ok = true;
        } catch (const UniValue& objError) {
            set_error_code(find_value(objError, "code").get_int());
            set_error_message(find_value(objError, "message").get_str());
        } catch (const std::exception& e) {
            set_error_code(-1);
            set_error_message(std::string("runtime error: ") + e.what());
        }
        stop_execution_clock();
        set_state(ok ? OperationStatus::SUCCESS : OperationStatus::FAILED);
        LogPrintf("%s: z_sendmany from the Yugen account finished (status=%s%s)\n", getId(), getStateAsString(),
                  ok ? ", txid=" + find_value(getResult(), "txid").getValStr() : ", error=" + getErrorMessage());
    }

    virtual UniValue getStatus() const {
        UniValue v = AsyncRPCOperation::getStatus();
        UniValue obj = v.get_obj();
        {
            LOCK(pendingLock_);
            if (!pendingMsg_.empty() && getState() == OperationStatus::EXECUTING) {
                obj.pushKV("status", "pending");
                obj.pushKV("pending", pendingMsg_);
            }
        }
        obj.pushKV("method", "z_sendmany");
        obj.pushKV("params", contextinfo_);
        return obj;
    }

private:
    Kind kind_;
    std::string to_;
    CAmount amount_;
    std::string memoText_, memoHex_;
    UniValue contextinfo_;
    mutable CCriticalSection pendingLock_;
    std::string pendingMsg_;

    static UniValue Arr3(const std::string& a, CAmount v, const std::string& m) {
        UniValue p(UniValue::VARR);
        p.push_back(a);
        p.push_back(FormatMoney(v));
        if (!m.empty()) p.push_back(m);
        return p;
    }

    UniValue run() {
        if (kind_ == TO_YUGEN) {
            UniValue r = yugenwallet::Call("send", Arr3(to_, amount_, memoText_));
            if (!find_value(r, "txid").isNull()) return r;
            // decision Y-16: queued for the next scheduled sync; the scheduler thread sends it
            const std::string id = find_value(r, "id").getValStr();
            {
                LOCK(pendingLock_);
                pendingMsg_ = find_value(r, "message").getValStr();
            }
            for (;;) {
                MilliSleep(2000);
                if (isCancelled() || ShutdownRequested()) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: cancelled while pending (the payment stays queued in the account)");
                UniValue st = yugenwallet::State(false);
                bool found = false;
                const UniValue& ps = find_value(st, "pending_sends");
                if (ps.isArray()) for (const auto& p : ps.getValues()) {
                    if (p["id"].getValStr() != id) continue;
                    const std::string s = p["state"].getValStr();
                    // the engine's states (yew yewd/yugen/wallet/src/store.rs PendingSend): "waiting" is
                    // queued; "submitted" (an earlier engine's "sent") and "mined" carry the txid;
                    // "unmined", "failed" and "invalid-record" end it
                    if (s == "sent" || s == "submitted" || s == "mined") {
                        UniValue o(UniValue::VOBJ);
                        o.pushKV("txid", p["txid"]);
                        o.pushKV("route", "static");
                        o.pushKV("fee", ValueFromAmount(YUGEN_LEAF_TRANSFER_FEE));
                        o.pushKV("queued_at", p["queued"]);
                        return o;
                    }
                    if (s != "waiting" && yugenwallet::UnrecordedTransfer())
                        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: it is not known whether the queued payment was sent (" + p["error"].getValStr() + "); " + YUGEN_NOT_AGAIN);
                    if (s == "unmined" || s == "failed" || s == "invalid-record") {
                        const std::string e = p["error"].getValStr();
                        throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: queued payment " + s + (e.empty() ? "" : ": " + e));
                    }
                    if (s != "waiting") throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: queued payment in unknown state \"" + s + "\"; " + YUGEN_NOT_AGAIN);
                    found = true;
                }
                if (!found) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen: queued payment " + id + " is not in the account's state: it is not known whether it was sent; " + YUGEN_NOT_AGAIN);
            }
        }
        if (kind_ == TO_TRANSPARENT) return yugenwallet::Call("withdraw", Arr3(to_, amount_, ""));
        // TO_SAPLING: the hop
        UniValue none(UniValue::VARR);
        const std::string hop = getnewaddress(none, false).get_str();
        UniValue w = yugenwallet::Call("withdraw", Arr3(hop, amount_ + YUGEN_SAPLING_HOP_FEE, ""));
        std::string wtxid = find_value(w, "txid").get_str();
        // rule 4: a bundled withdrawal reaches the wallet with its bundle (a block or more; the leaf after the
        // fallback): this operation waits for it, as the leaf's mempool copy was waited for
        if (find_value(w, "nf1").isStr()) {
            const std::string btxid = YugenWaitBundledTxid(find_value(w, "nf1").get_str(), hop, [this]() { return isCancelled(); });
            if (!btxid.empty()) wtxid = btxid;
        }
        bool seen = false;
        for (int i = 0; i < 120 && !seen; i++) {
            {
                LOCK2(cs_main, pwalletMain->cs_wallet);
                seen = pwalletMain->mapWallet.count(uint256S(wtxid)) > 0;
            }
            if (!seen) MilliSleep(500);
        }
        if (!seen) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen -> Sapling: the withdrawal " + wtxid + " did not reach this wallet; its coins are at the wallet's own transparent address " + hop);
        UniValue out(UniValue::VOBJ);
        out.pushKV("address", to_);
        out.pushKV("amount", FormatMoney(amount_));
        if (!memoHex_.empty()) out.pushKV("memo", memoHex_);
        UniValue outs(UniValue::VARR);
        outs.push_back(out);
        UniValue p(UniValue::VARR);
        p.push_back(hop);
        p.push_back(outs);
        p.push_back(0);
        p.push_back(ValueFromAmount(YUGEN_SAPLING_HOP_FEE));
        p.push_back("AllowRevealedSenders");
        // The call may refuse the Sapling leg (Sapling no-deposit, when the boundary passed while the withdrawal
        // waited for its bundle; doc/yugen-node.md): the withdrawal is done either way, so say where the coins are.
        std::string opid;
        try {
            opid = z_sendmany(p, false).get_str();
        } catch (const UniValue& e) {
            const UniValue& m = find_value(e, "message");
            throw JSONRPCError(RPC_WALLET_ERROR, "Yugen -> Sapling: the withdrawal " + wtxid + " is done; the Sapling send was refused (" +
                               (m.isStr() ? m.get_str() : e.write()) + "): the coins are at the wallet's own transparent address " + hop);
        } catch (const std::exception& e) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Yugen -> Sapling: the withdrawal " + wtxid + " is done; the Sapling send was refused (" +
                               std::string(e.what()) + "): the coins are at the wallet's own transparent address " + hop);
        }
        // Run the Sapling operation here, not on the queue: this operation holds a queue worker
        // (-rpcasyncthreads defaults to 1), so waiting for the queue would never end.
        auto q = getAsyncRPCQueue();
        auto op = q->popOperationForId(opid);
        if (!op) throw JSONRPCError(RPC_WALLET_ERROR, "Yugen -> Sapling: the Sapling operation vanished");
        if (op->getState() == OperationStatus::READY) op->main();
        while (!op->isSuccess() && !op->isFailed() && !op->isCancelled()) MilliSleep(500);
        {
            if (op->isSuccess()) {
                const std::string stxid = find_value(op->getResult(), "txid").getValStr();
                UniValue r(UniValue::VOBJ);
                r.pushKV("operation", "yugen-to-sapling");
                r.pushKV("txid", stxid);
                r.pushKV("withdraw_txid", wtxid);
                r.pushKV("sapling_txid", stxid);
                r.pushKV("amount", ValueFromAmount(amount_));
                r.pushKV("fee", ValueFromAmount(YUGEN_LEAF_TRANSFER_FEE + YUGEN_SAPLING_HOP_FEE));
                return r;
            }
            {
                throw JSONRPCError(RPC_WALLET_ERROR, "Yugen -> Sapling: the withdrawal " + wtxid + " is done; the Sapling send failed (" +
                                   op->getErrorMessage() + "): the coins are at the wallet's own transparent address " + hop);
            }
        }
    }
};

static bool IsUtf8(const std::string& s)
{
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = s[i];
        int n = c < 0x80 ? 0 : (c >> 5) == 6 ? 1 : (c >> 4) == 14 ? 2 : (c >> 3) == 30 ? 3 : -1;
        if (n < 0 || i + n >= s.size()) return false;
        for (int k = 1; k <= n; k++) if (i + k >= s.size() || ((unsigned char)s[i + k] >> 6) != 2) return false;
        i += n + 1;
    }
    return true;
}

static UniValue YugenAccountSendMany(const UniValue& params)
{
    const std::string from = params[0].get_str();
    if (!yugenwallet::Exists() || !yugenwallet::IsOwnAddress(from))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid from address: not a Yugen address of this wallet's Yugen account");
    // N-A5: the Yugen seed is encrypted with the wallet; a spend needs it unlocked (refused now, not in the operation)
    if (yugenwallet::Locked())
        throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED, "Error: Please enter the wallet passphrase with walletpassphrase first.");
    const UniValue outputs = params[1].get_array();
    if (outputs.size() != 1)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "A send from the Yugen account has exactly one recipient");
    const UniValue& o = outputs[0];
    if (!o.isObject() || !find_value(o, "address").isStr())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected object with an address");
    const std::string to = find_value(o, "address").get_str();
    const CAmount amount = AmountFromValue(find_value(o, "amount"));
    if (amount <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, amount must be positive");
    std::string memoHex = find_value(o, "memo").isStr() ? find_value(o, "memo").get_str() : "";
    std::string memoText;
    if (!memoHex.empty()) {
        if (!IsHex(memoHex) || memoHex.size() > 1024) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, memo must be hex, at most 512 bytes");
        auto b = ParseHex(memoHex);
        while (!b.empty() && b.back() == 0) b.pop_back();
        memoText.assign(b.begin(), b.end());
        if (!IsUtf8(memoText) || memoText.find('\0') != std::string::npos)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, a Yugen memo from the account is UTF-8 text (no NUL bytes)");
    }
    if (params.size() > 3 && !params[3].isNull() && AmountFromValue(params[3]) != YUGEN_LEAF_TRANSFER_FEE)
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("A send from the Yugen account pays the fixed transfer fee %s",
                                                            FormatMoney(YUGEN_LEAF_TRANSFER_FEE)));
    KeyIO keyIO(Params());
    AsyncRPCOperation_yugenaccount::Kind k = AsyncRPCOperation_yugenaccount::TO_YUGEN;
    if (IsValidDestination(keyIO.DecodeDestination(to))) {
        k = AsyncRPCOperation_yugenaccount::TO_TRANSPARENT;
        if (!memoHex.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "memo refused: a transparent output carries no memo");
    } else if (auto pa = keyIO.DecodePaymentAddress(to); pa.has_value()) {
        if (!std::holds_alternative<libzcash::SaplingPaymentAddress>(pa.value()))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "A send from the Yugen account goes to a Yugen, transparent or Sapling address");
        k = AsyncRPCOperation_yugenaccount::TO_SAPLING;
    }
    {
        LOCK(cs_main);
        if (!Params().GetConsensus().NetworkUpgradeActive(chainActive.Height() + 1, Consensus::UPGRADE_YUGEN))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Yugen is not active for the next block");
        // Sapling no-deposit (doc/yugen-node.md): the Sapling leg of Yugen -> Sapling adds value to Sapling.
        if (k == AsyncRPCOperation_yugenaccount::TO_SAPLING && IsSaplingNoDepositActive(Params().GetConsensus(), chainActive.Height() + 1))
            throw JSONRPCError(RPC_INVALID_PARAMETER, SaplingNoDepositMessage(Params().GetConsensus(), amount));
    }
    UniValue ctx(UniValue::VOBJ);
    ctx.pushKV("fromaddress", params[0]);
    ctx.pushKV("amounts", params[1]);
    std::shared_ptr<AsyncRPCOperation> op(new AsyncRPCOperation_yugenaccount(k, to, amount, memoText, memoHex, ctx));
    getAsyncRPCQueue()->addOperation(op);
    return op->getId();
}

UniValue z_sendmany(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 2 || params.size() > 5)
        throw runtime_error(
            "z_sendmany \"fromaddress\" [{\"address\":... ,\"amount\":...},...] ( minconf ) ( fee ) ( privacyPolicy )\n"
            "\nSend a transaction with multiple recipients. Amounts are decimal numbers with at"
            "\nmost 8 digits of precision. Change generated from one or more transparent"
            "\naddresses flows to a new transparent address, while change generated from a"
            "\nlegacy Sapling address returns to itself. When sending from a unified address,"
            "\nchange is returned to the internal-only address for the associated unified account."
            "\nWhere coinbase must be shielded (the PQREADY coinbase rule, doc/pqready.md), spending coinbase UTXOs permits"
            "\nonly shielded recipients and no change: the entire value of the coinbase UTXO(s) must be consumed. That holds"
            "\nfor a legacy transparent coinbase until the post-quantum-only coinbase height (step 2), from which a legacy"
            "\naddress's mature coinbase is spent to any recipient, with change; and for a post-quantum coinbase until the"
            "\npost-quantum coinbase height (step 1), from which it is spent as any other coin."
            "\nA post-quantum from address spends its own coins and its change returns to itself; the fee of"
            "\nsuch a send is priced on its size (the default is raised to it, an explicit fee below it is refused)."
            "\nBefore step 1 the mature coinbase of a post-quantum from address (a block reward a pool paid to it) is spent only"
            "\nwhen every recipient is shielded and the address's other coins do not cover the send; the amounts must then add"
            "\nup to the selected coins less the fee, and a send that would leave change is refused with that amount in the message."
            + HelpRequiringPassphrase() + "\n"
            + HELP_WAITS_FOR_WALLET +
            "\nArguments:\n"
            "1. \"fromaddress\"         (string, required) The transparent (ECC or post-quantum) or shielded address to send the funds from.\n"
            "                           The following special strings are also accepted:\n"
            "                               - \"ANY_TADDR\": Select non-coinbase UTXOs from any ECC transparent addresses belonging to the wallet.\n"
            "                                              Use z_shieldcoinbase to shield coinbase UTXOs from multiple transparent addresses.\n"
            "                           If a unified address is provided for this argument, the TXOs to be spent will be selected from those\n"
            "                           associated with the account corresponding to that unified address, from value pools corresponding\n"
            "                           to the receivers included in the UA.\n"
            "2. \"amounts\"             (array, required) An array of json objects representing the amounts to send.\n"
            "    [{\n"
            "      \"address\":address  (string, required) The address is a taddr (ECC or post-quantum), zaddr, or Unified Address\n"
            "      \"amount\":amount    (numeric, required) The numeric amount in " + CURRENCY_UNIT + " is the value\n"
            "      \"memo\":memo        (string, optional) If the address is a zaddr, raw data represented in hexadecimal string format. If\n"
            "                           the output is being sent to a transparent address, it’s an error to include this field.\n"
            "    }, ... ]\n"
            "3. minconf               (numeric, optional, default=" + strprintf("%u", DEFAULT_NOTE_CONFIRMATIONS) + ") Only use funds confirmed at least this many times.\n"
            "4. fee                   (numeric, optional, default=null) The fee amount in " + CURRENCY_UNIT + " to attach to this transaction. The default behavior\n"
            "                         is the fee for the active -feepolicy: the Ycash per-Sapling-output\n"
            "                         fee (peroutput, the default), or ZIP 317 (zip317).\n"
            "5. privacyPolicy         (string, optional, default=\"LegacyCompat\") Policy for what information leakage is acceptable.\n"
            "                         One of the following strings:\n"
            "                               - \"FullPrivacy\": Only allow fully-shielded transactions (involving a single shielded value pool).\n"
            "                               - \"LegacyCompat\": If the transaction involves any Unified Addresses, this is equivalent to\n"
            "                                 \"FullPrivacy\". Otherwise, this is equivalent to \"AllowFullyTransparent\".\n"
            "                               - \"AllowRevealedAmounts\": Allow funds to cross between shielded value pools, revealing the amount\n"
            "                                 that crosses pools.\n"
            "                               - \"AllowRevealedRecipients\": Allow transparent recipients. This also implies revealing\n"
            "                                 information described under \"AllowRevealedAmounts\".\n"
            "                               - \"AllowRevealedSenders\": Allow transparent funds to be spent, revealing the sending\n"
            "                                 addresses and amounts. This implies revealing information described under \"AllowRevealedAmounts\".\n"
            "                               - \"AllowFullyTransparent\": Allow transaction to both spend transparent funds and have\n"
            "                                 transparent recipients. This implies revealing information described under \"AllowRevealedSenders\"\n"
            "                                 and \"AllowRevealedRecipients\".\n"
            "                               - \"AllowLinkingAccountAddresses\": Allow selecting transparent coins from the full account,\n"
            "                                 rather than just the funds sent to the transparent receiver in the provided Unified Address.\n"
            "                                 This implies revealing information described under \"AllowRevealedSenders\".\n"
            "                               - \"NoPrivacy\": Allow the transaction to reveal any information necessary to create it.\n"
            "                                 This implies revealing information described under \"AllowFullyTransparent\" and\n"
            "                                 \"AllowLinkingAccountAddresses\".\n"
            "\nResult:\n"
            "\"operationid\"          (string) An operationid to pass to z_getoperationstatus to get the result of the operation.\n"
            "\nExamples:\n"
            + HelpExampleCli("z_sendmany", "\"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\" '[{\"address\": \"ys1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlknghgfflq\", \"amount\": 5.0}]'")
            + HelpExampleCli("z_sendmany", "\"ANY_TADDR\" '[{\"address\": \"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\", \"amount\": 2.0}]'")
            + HelpExampleCli("z_sendmany", "\"ANY_TADDR\" '[{\"address\": \"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\", \"amount\": 2.0}]' 1 null 'AllowFullyTransparent'")
            + HelpExampleCli("z_sendmany", "\"ANY_TADDR\" '[{\"address\": \"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\", \"amount\": 2.0}]' 1 0.00001000")
            + HelpExampleRpc("z_sendmany", "\"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\", [{\"address\": \"ys1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlknghgfflq\", \"amount\": 5.0}]")
        );

    // From the wallet's Yugen account (N-A3): before the locks, the engine calls back into this node.
    if (params[0].isStr() && yugenwallet::LooksLikeYugenAddress(params[0].get_str()))
        return YugenAccountSendMany(params);

    WaitForWalletBeforeSpend();

    LOCK2(cs_main, pwalletMain->cs_wallet);

    const auto& chainparams = Params();
    int nextBlockHeight = chainActive.Height() + 1;

    ThrowIfInitialBlockDownload();
    if (!chainparams.GetConsensus().NetworkUpgradeActive(nextBlockHeight, Consensus::UPGRADE_SAPLING)) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER, "Cannot create shielded transactions before Sapling has activated");
    }

    KeyIO keyIO(chainparams);

    UniValue outputs = params[1].get_array();
    if (outputs.size() == 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, amounts array is empty.");
    }

    // A Yugen recipient (decision Y-9b): one deposit-shape Yugen transaction (YugenSendMany).
    for (const UniValue& o : outputs.getValues()) {
        if (o.isObject() && find_value(o, "address").isStr() && IsYugenRecipient(keyIO, find_value(o, "address").get_str()))
            return YugenSendMany(params, keyIO);
    }

    std::set<PaymentAddress> recipientAddrs;
    std::set<CScript> pqRecipientAddrs;   // post-quantum recipients, by script
    std::vector<Payment> recipients;
    bool hasTransparentRecipient = false;
    CAmount nTotalOut = 0;
    size_t nOrchardOutputs = 0;
    for (const UniValue& o : outputs.getValues()) {
        if (!o.isObject())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected object");

        // sanity check, report error if unknown key-value pairs
        for (const std::string& s : o.getKeys()) {
            if (s != "address" && s != "amount" && s != "memo")
                throw JSONRPCError(RPC_INVALID_PARAMETER, string("Invalid parameter, unknown key: ") + s);
        }

        std::string addrStr = find_value(o, "address").get_str();
        // A post-quantum recipient is a transparent (TX_PQPKH) output (beta2 D-2; reverses quantum spec A-15).
        const CTxDestination pqDest = keyIO.DecodeDestination(addrStr);
        // beta7 MS-6a: a Falcon multisig address (TX_PQMULTISIG) is paid like a post-quantum key, once multisig is
        // usable at the next block (EnsurePQRecipientPayable: pq-multisig-not-yet before H_U).
        std::optional<PQRecipient> pq;
        if (const CPQKeyID* key = std::get_if<CPQKeyID>(&pqDest)) pq = *key;
        if (const CPQMultisigID* ms = std::get_if<CPQMultisigID>(&pqDest)) pq = *ms;
        if (pq.has_value()) {
            EnsurePQRecipientPayable(pqDest);
            if (!pqRecipientAddrs.insert(GetScriptForDestination(pqDest)).second) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, string("Invalid parameter, duplicated recipient address: ") + addrStr);
            }
            if (!find_value(o, "memo").isNull()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Memos cannot be sent to transparent addresses.");
            }
            CAmount nAmount = AmountFromValue(find_value(o, "amount"));
            if (nAmount < 0) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, amount must be positive");
            }
            EnsurePQAmountNotDust(pqDest, nAmount);
            hasTransparentRecipient = true;
            recipients.push_back(Payment(*pq, nAmount));
            nTotalOut += nAmount;
            continue;
        }
        auto addr = keyIO.DecodePaymentAddress(addrStr);
        if (!addr.has_value()) {
            throw JSONRPCError(
                    RPC_INVALID_PARAMETER,
                    std::string("Invalid parameter, unknown address format: ") + addrStr);
        }

        if (!recipientAddrs.insert(addr.value()).second) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, string("Invalid parameter, duplicated recipient address: ") + addrStr);
        }

        auto memo = ParseMemo(find_value(o, "memo"));

        UniValue av = find_value(o, "amount");
        CAmount nAmount = AmountFromValue( av );
        if (nAmount < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, amount must be positive");
        }

        hasTransparentRecipient = hasTransparentRecipient || examine(addr.value(), match {
            [](const CKeyID &) { return true; },
            [](const CScriptID &) { return true; },
            [&](const UnifiedAddress &ua) {
                auto preferredRecipient =
                    ua.GetPreferredRecipientAddress(chainparams.GetConsensus(), nextBlockHeight);
                return preferredRecipient.has_value()
                        && examine(preferredRecipient.value(), match {
                            [](const CKeyID &) { return true; },
                            [](const CScriptID &) { return true; },
                            [](const auto &) { return false; }
                        });
            },
            [](const auto &) { return false; }
        });

        recipients.push_back(Payment(addr.value(), nAmount, memo));
        nTotalOut += nAmount;
    }
    if (recipients.empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "No recipients");
    }

    // Check that the from address is valid.
    // Unified address (UA) allowed here (#5185)
    auto fromaddress = params[0].get_str();
    std::optional<PaymentAddress> sender;
    // A post-quantum from address spends its own TX_PQPKH coins (beta2 D-2; reverses quantum spec A-15).
    std::optional<CPQKeyID> pqSender;
    const CTxDestination fromDest = keyIO.DecodeDestination(fromaddress);
    if (const CPQKeyID* pq = std::get_if<CPQKeyID>(&fromDest)) {
        EnsurePQSourceSpendable(fromDest);
        pqSender = *pq;
        // The PQ inputs are signed after Build(); a Sprout output is not built that way (refused up front).
        for (const PaymentAddress& r : recipientAddrs) {
            if (std::holds_alternative<libzcash::SproutPaymentAddress>(r)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "A post-quantum from address cannot pay a Sprout address");
            }
        }
    } else if (fromaddress != "ANY_TADDR") {
        auto decoded = keyIO.DecodePaymentAddress(fromaddress);
        if (decoded.has_value()) {
            sender = decoded.value();
        } else {
            throw JSONRPCError(
                    RPC_INVALID_ADDRESS_OR_KEY,
                    "Invalid from address: should be a taddr, zaddr, UA, or the string 'ANY_TADDR'.");
        }
    }

    // Sapling no-deposit (doc/yugen-node.md): a from address that holds no Sapling notes (ANY_TADDR, a
    // transparent or post-quantum address) can only add value to Sapling by paying a Sapling address. Refused
    // here; a send from a Sapling address is checked on its selected notes before any proof (ApproveAndBuild).
    if (IsSaplingNoDepositActive(chainparams.GetConsensus(), nextBlockHeight)) {
        const bool senderHasNoSapling = !sender.has_value() || examine(sender.value(), match {
            [](const CKeyID&) { return true; },
            [](const CScriptID&) { return true; },
            [](const auto&) { return false; },
        });
        CAmount toSapling = 0;
        for (const Payment& r : recipients) {
            if (r.GetPQAddress() == nullptr && std::holds_alternative<libzcash::SaplingPaymentAddress>(r.GetAddress()))
                toSapling += r.GetAmount();
        }
        if (senderHasNoSapling && toSapling > 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, SaplingNoDepositMessage(chainparams.GetConsensus(), toSapling));
        }
    }

    auto strategy =
        ResolveTransactionStrategy(
                ReifyPrivacyPolicy(
                        std::nullopt,
                        params.size() > 4 ? std::optional(params[4].get_str()) : std::nullopt),
                InterpretLegacyCompat(sender, recipientAddrs));

    auto ztxoSelector = [&]() {
        if (!sender.has_value()) {
            // ANY_TADDR; for a post-quantum from address only a placeholder (PreparePQTransaction selects).
            return CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Disallow);
        } else {
            auto ztxoSelectorOpt = pwalletMain->ZTXOSelectorForAddress(
                sender.value(),
                true,
                // The PQREADY coinbase rule, step 2: from that height no coinbase coin must be shielded
                // (IsCoinbaseShieldingWaived), so a transparent recipient no longer keeps the address's
                // mature coinbase out of the selection.
                strategy.AllowRevealedSenders() &&
                    (!hasTransparentRecipient || IsPQCoinbaseStep2Active(chainparams.GetConsensus(), nextBlockHeight))
                ? TransparentCoinbasePolicy::Allow
                : TransparentCoinbasePolicy::Disallow,
                strategy.PermittedAccountSpendingPolicy());
            if (!ztxoSelectorOpt.has_value()) {
                throw JSONRPCError(
                        RPC_INVALID_ADDRESS_OR_KEY,
                        "Invalid from address, no payment source found for address.");
            }

            auto selectorAccount = pwalletMain->FindAccountForSelector(ztxoSelectorOpt.value());
            bool unknownOrLegacy = !selectorAccount.has_value() || selectorAccount.value() == ZCASH_LEGACY_ACCOUNT;
            examine(sender.value(), match {
                [&](const libzcash::UnifiedAddress& ua) {
                    if (unknownOrLegacy) {
                        throw JSONRPCError(
                                RPC_INVALID_ADDRESS_OR_KEY,
                                "Invalid from address, UA does not correspond to a known account.");
                    }
                },
                [&](const auto& other) {
                    if (!unknownOrLegacy) {
                        throw JSONRPCError(
                                RPC_INVALID_ADDRESS_OR_KEY,
                                "Invalid from address: is a bare receiver from a Unified Address in this wallet. Provide the UA as returned by z_getaddressforaccount instead.");
                    }
                }
            });

            return ztxoSelectorOpt.value();
        }
    }();

    // Sanity check for transaction size
    // TODO: move this to the builder?
    auto txsize = EstimateTxSize(ztxoSelector, recipients, nextBlockHeight);
    if (txsize > MAX_TX_SIZE_AFTER_SAPLING) {
        throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                strprintf("Too many outputs, size of raw transaction would be larger than limit of %d bytes", MAX_TX_SIZE_AFTER_SAPLING));
    }

    // Minimum confirmations
    int nMinDepth = parseMinconf(DEFAULT_NOTE_CONFIRMATIONS, params, 2, std::nullopt);

    std::optional<CAmount> nFee;
    if (params.size() > 3 && !params[3].isNull()) {
        nFee = AmountFromValue( params[3] );
    }
    // Beta2 (audit H1): a post-quantum spend is committed only within PQMaxTxFee(); refuse a larger fee here rather
    // than build, sign and fail at the commit.
    if (pqSender.has_value() && nFee.has_value()) EnsurePQFeeWithinCap(nFee.value());

    // Use input parameters as the optional context info to be returned by z_getoperationstatus and z_getoperationresult.
    UniValue o(UniValue::VOBJ);
    o.pushKV("fromaddress", params[0]);
    o.pushKV("amounts", params[1]);
    o.pushKV("minconf", nMinDepth);
    if (nFee.has_value()) {
        o.pushKV("fee", ValueFromAmount(nFee.value()));
    }
    UniValue contextInfo = o;

    // Create operation and add to global queue
    auto nAnchorDepth = std::min((unsigned int) nMinDepth, nAnchorConfirmations);
    WalletTxBuilder builder(chainparams, minRelayTxFee);

    std::shared_ptr<AsyncRPCQueue> q = getAsyncRPCQueue();
    std::shared_ptr<AsyncRPCOperation> operation(
            new AsyncRPCOperation_sendmany(
                std::move(builder), ztxoSelector, recipients, nMinDepth, nAnchorDepth, strategy, nFee, contextInfo, pqSender)
            );
    q->addOperation(operation);
    AsyncRPCOperationId operationId = operation->getId();
    return operationId;
}

UniValue z_setmigration(const UniValue& params, bool fHelp) {
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;
    if (fHelp || params.size() != 1)
        throw runtime_error(
            "z_setmigration enabled\n"
            "When enabled the Sprout to Sapling migration will attempt to migrate all funds from this wallet’s\n"
            "Sprout addresses to either the address for Sapling account 0 or the address specified by the parameter\n"
            "'-migrationdestaddress'.\n"
            "\n"
            "This migration is designed to minimize information leakage. As a result for wallets with a significant\n"
            "Sprout balance, this process may take several hours. The migration works by sending, up to 5, as many\n"
            "transactions as possible whenever the blockchain reaches a height equal to 99 modulo 100. The transaction\n"
            "amounts are picked according to the random distribution specified in ZIP 308. The migration will end once\n"
            "the wallet’s Sprout balance is below " + strprintf("%s %s", FormatMoney(CENT), CURRENCY_UNIT) + ".\n"
            "\nArguments:\n"
            "1. enabled  (boolean, required) 'true' or 'false' to enable or disable respectively.\n"
        );
    LOCK(pwalletMain->cs_wallet);
    pwalletMain->fSaplingMigrationEnabled = params[0].get_bool();
    return NullUniValue;
}

UniValue z_getmigrationstatus(const UniValue& params, bool fHelp) {
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;
    if (fHelp || params.size() > 1)
        throw runtime_error(
            "z_getmigrationstatus ( asOfHeight )\n"
            "Returns information about the status of the Sprout to Sapling migration.\n"
            "Note: A transaction is defined as finalized if it has at least ten confirmations.\n"
            "Also, it is possible that manually created transactions involving this wallet\n"
            "will be included in the result.\n"
            "\nArguments:\n"
            "1. " + asOfHeightMessage(false) +
            "\nResult:\n"
            "{\n"
            "  \"enabled\": true|false,                    (boolean) Whether or not migration is enabled\n"
            "  \"destination_address\": \"zaddr\",           (string) The Sapling address that will receive Sprout funds\n"
            "  \"unmigrated_amount\": nnn.n,               (numeric) The total amount of unmigrated " + CURRENCY_UNIT +" \n"
            "  \"unfinalized_migrated_amount\": nnn.n,     (numeric) The total amount of unfinalized " + CURRENCY_UNIT + " \n"
            "  \"finalized_migrated_amount\": nnn.n,       (numeric) The total amount of finalized " + CURRENCY_UNIT + " \n"
            "  \"finalized_migration_transactions\": nnn,  (numeric) The number of migration transactions involving this wallet\n"
            "  \"time_started\": ttt,                      (numeric, optional) The block time of the first migration transaction as a Unix timestamp\n"
            "  \"migration_txids\": [txids]                (json array of strings) An array of all migration txids involving this wallet\n"
            "}\n"
        );
    LOCK2(cs_main, pwalletMain->cs_wallet);

    auto asOfHeight = parseAsOfHeight(params, 0);

    UniValue migrationStatus(UniValue::VOBJ);
    migrationStatus.pushKV("enabled", pwalletMain->fSaplingMigrationEnabled);
    //  The "destination_address" field MAY be omitted if the "-migrationdestaddress"
    // parameter is not set and no default address has yet been generated.
    // Note: The following function may return the default address even if it has not been added to the wallet
    auto destinationAddress = AsyncRPCOperation_saplingmigration::getMigrationDestAddress(pwalletMain->GetHDSeedForRPC());
    KeyIO keyIO(Params());
    migrationStatus.pushKV("destination_address", keyIO.EncodePaymentAddress(destinationAddress));
    //  The values of "unmigrated_amount" and "migrated_amount" MUST take into
    // account failed transactions, that were not mined within their expiration
    // height.
    {
        std::vector<SproutNoteEntry> sproutEntries;
        std::vector<SaplingNoteEntry> saplingEntries;
        std::vector<OrchardNoteMetadata> orchardEntries;
        // Here we are looking for any and all Sprout notes for which we have the spending key, including those
        // which are locked and/or only exist in the mempool, as they should be included in the unmigrated amount.
        pwalletMain->GetFilteredNotes(sproutEntries, saplingEntries, orchardEntries, std::nullopt, asOfHeight, 0, INT_MAX, true, true, false);
        CAmount unmigratedAmount = 0;
        for (const auto& sproutEntry : sproutEntries) {
            unmigratedAmount += sproutEntry.note.value();
        }
        migrationStatus.pushKV("unmigrated_amount", FormatMoney(unmigratedAmount));
    }
    //  "migration_txids" is a list of strings representing transaction IDs of all
    // known migration transactions involving this wallet, as lowercase hexadecimal
    // in RPC byte order.
    UniValue migrationTxids(UniValue::VARR);
    CAmount unfinalizedMigratedAmount = 0;
    CAmount finalizedMigratedAmount = 0;
    int numFinalizedMigrationTxs = 0;
    uint64_t timeStarted = 0;
    for (const auto& txPair : pwalletMain->mapWallet) {
        CWalletTx tx = txPair.second;
        // A given transaction is defined as a migration transaction iff it has:
        // * one or more Sprout JoinSplits with nonzero vpub_new field; and
        // * no Sapling Spends, and;
        // * one or more Sapling Outputs.
        if (tx.vJoinSplit.size() > 0 && tx.GetSaplingSpendsCount() == 0 && tx.GetSaplingOutputsCount() > 0) {
            bool nonZeroVPubNew = false;
            for (const auto& js : tx.vJoinSplit) {
                if (js.vpub_new > 0) {
                    nonZeroVPubNew = true;
                    break;
                }
            }
            if (!nonZeroVPubNew) {
                continue;
            }
            migrationTxids.push_back(txPair.first.ToString());
            //  A transaction is "finalized" iff it has at least 10 confirmations.
            // TODO: subject to change, if the recommended number of confirmations changes.
            if (tx.GetDepthInMainChain(asOfHeight) >= 10) {
                finalizedMigratedAmount -= tx.GetValueBalanceSapling();
                ++numFinalizedMigrationTxs;
            } else {
                unfinalizedMigratedAmount -= tx.GetValueBalanceSapling();
            }
            // If the transaction is in the mempool it will not be associated with a block yet
            if (tx.hashBlock.IsNull() || mapBlockIndex[tx.hashBlock] == nullptr) {
                continue;
            }
            CBlockIndex* blockIndex = mapBlockIndex[tx.hashBlock];
            //  The value of "time_started" is the earliest Unix timestamp of any known
            // migration transaction involving this wallet; if there is no such transaction,
            // then the field is absent.
            if (timeStarted == 0 || timeStarted > blockIndex->GetBlockTime()) {
                timeStarted = blockIndex->GetBlockTime();
            }
        }
    }
    migrationStatus.pushKV("unfinalized_migrated_amount", FormatMoney(unfinalizedMigratedAmount));
    migrationStatus.pushKV("finalized_migrated_amount", FormatMoney(finalizedMigratedAmount));
    migrationStatus.pushKV("finalized_migration_transactions", numFinalizedMigrationTxs);
    if (timeStarted > 0) {
        migrationStatus.pushKV("time_started", timeStarted);
    }
    migrationStatus.pushKV("migration_txids", migrationTxids);
    return migrationStatus;
}

/**
 * Beta4 (item 7a): z_shieldcoinbase from a post-quantum address, as yewd serves it (yew #57). The address's mature
 * coinbase (largest first, at most `limit`, MAX_PQ_INPUTS_PER_TX and the standard sigops) moves to one Sapling address,
 * the amount the coins less the fee, so there is no change: the transaction an exact-amount z_sendmany from the address
 * builds when it selects the same coins, at the same fee (PQBuilderFee(fee or LEGACY_DEFAULT_FEE) on its shape: the PQ
 * inputs, no transparent output, one Sapling output padded to two; an explicit fee below it, or above PQMaxTxFee(), is
 * refused). Built and committed by z_mergetoaddress's operation (its PQ builder path, beta2 D-6). Locks held.
 */
static UniValue ShieldPQCoinbase(
        const UniValue& params,
        const CTxDestination& source,
        const std::optional<Memo>& memo,
        const TransactionStrategy& strategy)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    EnsurePQSourceSpendable(source);
    KeyIO keyIO(Params());
    const std::string destStr = params[1].get_str();
    if (IsPQKeyDestination(keyIO.DecodeDestination(destStr))) {
        throw JSONRPCError(RPC_TRANSACTION_ERROR, "Cannot shield coinbase output to a post-quantum address.");
    }
    const auto decoded = keyIO.DecodePaymentAddress(destStr);
    const libzcash::SaplingPaymentAddress* sapling =
        decoded.has_value() ? std::get_if<libzcash::SaplingPaymentAddress>(&decoded.value()) : nullptr;
    if (sapling == nullptr) {
        // a coinbase is spent only into the shielded pool, here to one Sapling address
        if (decoded.has_value() && std::holds_alternative<CScriptID>(decoded.value())) {
            throw JSONRPCError(RPC_TRANSACTION_ERROR, "Cannot shield coinbase output to a p2sh address.");
        } else if (decoded.has_value() && std::holds_alternative<CKeyID>(decoded.value())) {
            throw JSONRPCError(RPC_TRANSACTION_ERROR, "Cannot shield coinbase output to a p2pkh address.");
        }
        throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameter, unknown address format: ") + destStr);
    }
    std::optional<CAmount> fee;
    if (params.size() > 2 && !params[2].isNull()) {
        fee = AmountFromValue(params[2]);
    }
    const int nLimit = params.size() > 3 && !params[3].isNull() ? params[3].get_int() : SHIELD_COINBASE_DEFAULT_LIMIT;
    if (nLimit < 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Limit on maximum number of utxos cannot be negative");
    }

    // The coins: the address's mature coinbase, unlocked and unspent (AvailableCoins), never a Yellowback output.
    const CScript script = GetScriptForDestination(source);
    std::vector<COutput> coins;
    pwalletMain->AvailableCoins(coins, std::nullopt, true, nullptr, false, true);
    coins.erase(std::remove_if(coins.begin(), coins.end(), [&](const COutput& o) {
        return !o.fSpendable || !o.fIsCoinbase || o.tx->vout[o.i].scriptPubKey != script;
    }), coins.end());
    const std::string yedRefusal = DropYellowbackCoins(coins, true);
    std::sort(coins.begin(), coins.end(), [](const COutput& i, const COutput& j) {
        if (i.Value() != j.Value()) return i.Value() > j.Value();
        if (i.tx->GetHash() != j.tx->GetHash()) return i.tx->GetHash() < j.tx->GetHash();
        return i.i < j.i;
    });
    const size_t maxInputs = nLimit == 0 ? MAX_PQ_INPUTS_PER_TX : std::min<size_t>(nLimit, MAX_PQ_INPUTS_PER_TX);
    SpendableInputs selected;
    std::vector<std::pair<CScript, CAmount>> shapeIns;
    std::vector<CScript> prevScripts;
    CAmount shieldingValue = 0;
    CAmount remainingValue = 0;
    unsigned int sigops = 1;   // one left for the output's script, as z_mergetoaddress counts
    // Beta7 (SS-4): with shared signatures only the first coin counts its sigops; PQFeeShape prices the others empty.
    const bool sharePQ = PQShareSigs(chainActive.Height() + 1);
    for (const COutput& o : coins) {
        const unsigned int n = sharePQ && !selected.utxos.empty() ? 0 : GetPQSigOpCount(script);
        if (selected.utxos.size() < maxInputs && sigops + n <= MAX_STANDARD_TX_SIGOPS) {
            selected.utxos.push_back(o);
            shapeIns.emplace_back(script, o.Value());
            prevScripts.push_back(script);
            shieldingValue += o.Value();
            sigops += n;
        } else {
            remainingValue += o.Value();
        }
    }
    const size_t numUtxos = selected.utxos.size();
    if (numUtxos == 0) {
        if (!yedRefusal.empty()) throw JSONRPCError(RPC_WALLET_ERROR, yedRefusal);
        int blocksToGo = 0;
        const CAmount immature = PQImmatureCoinbase(*pwalletMain, script, &blocksToGo);
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS,
            "Could not find any coinbase funds to shield." + PQShieldImmatureTail(immature, blocksToGo));
    }

    const int nextBlockHeight = chainActive.Height() + 1;
    if (fee.has_value()) EnsurePQFeeWithinCap(fee.value());
    // 6.x: the Sapling builder pads a lone output to two.
    const CTransaction shape = PQFeeShape(nextBlockHeight, shapeIns, {}, 0, 2);
    EnsurePQShapeStandard(shape, prevScripts, numUtxos);
    const CAmount needed = PQBuilderFee(fee.value_or(LEGACY_DEFAULT_FEE), shape);
    if (fee.has_value() && needed > fee.value()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf(
            "Fee %s is below the %s this post-quantum spend needs", FormatMoney(fee.value()), FormatMoney(needed)));
    }
    EnsurePQFeeWithinCap(needed);
    const CAmount nFee = fee.value_or(needed);
    if (shieldingValue <= nFee) {
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS,
            strprintf("Insufficient coinbase funds, have %s, which is less than miners fee %s",
            FormatMoney(shieldingValue), FormatMoney(nFee)));
    }

    UniValue contextInfo(UniValue::VOBJ);
    contextInfo.pushKV("fromaddress", params[0]);
    contextInfo.pushKV("toaddress", params[1]);
    contextInfo.pushKV("fee", ValueFromAmount(nFee));

    const ZTXOSelector selector = CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Require);
    WalletTxBuilder builder(Params(), minRelayTxFee);
    auto effects = builder.PrepareTransaction(
            *pwalletMain,
            selector,
            selected,
            Recipients(NetAmountRecipient(decoded.value(), memo)),
            chainActive,
            strategy,
            nFee,
            nAnchorConfirmations)
        .map_error([&](const auto& err) {
            ThrowInputSelectionError(err, selector, strategy);
        })
        .value();
    // Sapling no-deposit: shielding into Sapling adds value to it (doc/yugen-node.md).
    if (auto refusal = effects.SaplingNoDepositRefusal(Params().GetConsensus(), chainActive.Height() + 1)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, refusal.value());
    }
    auto merge = new AsyncRPCOperation_mergetoaddress(*pwalletMain, strategy, effects, contextInfo);
    merge->method = "z_shieldcoinbase";
    std::shared_ptr<AsyncRPCOperation> operation(merge);
    getAsyncRPCQueue()->addOperation(operation);

    UniValue o(UniValue::VOBJ);
    o.pushKV("remainingUTXOs", static_cast<uint64_t>(coins.size() - numUtxos));
    o.pushKV("remainingValue", ValueFromAmount(remainingValue));
    o.pushKV("shieldingUTXOs", static_cast<uint64_t>(numUtxos));
    o.pushKV("shieldingValue", ValueFromAmount(shieldingValue));
    o.pushKV("opid", operation->getId());
    return o;
}

UniValue z_shieldcoinbase(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 2 || params.size() > 6)
        throw runtime_error(
            "z_shieldcoinbase \"fromaddress\" \"tozaddress\" ( fee ) ( limit ) ( memo ) ( privacyPolicy )\n"
            "\nShield transparent coinbase funds by sending to a shielded zaddr.  This is an asynchronous operation and utxos"
            "\nselected for shielding will be locked.  If there is an error, they are unlocked.  The RPC call `listlockunspent`"
            "\ncan be used to return a list of locked utxos.  The number of coinbase utxos selected for shielding can be limited"
            "\nby the caller. Any limit is constrained by the consensus rule defining a maximum"
            "\ntransaction size of "
            + strprintf("%d bytes before Sapling, and %d bytes once Sapling activates.", MAX_TX_SIZE_BEFORE_SAPLING, MAX_TX_SIZE_AFTER_SAPLING)
            + HelpRequiringPassphrase() + "\n"
            + HELP_WAITS_FOR_WALLET +
            "\nArguments:\n"
            "1. \"fromaddress\"         (string, required) The address is a taddr or \"*\" for all ECC taddrs belonging to the wallet.\n"
            "                         A post-quantum address shields its own mature coinbase (mining rewards) to one Sapling\n"
            "                         toaddress at the exact amount, the coins less the fee, with no change (largest first, at most\n"
            "                         " + strprintf("%d", MAX_PQ_INPUTS_PER_TX) + " per transaction); \"*\" never takes them.\n"
            "2. \"toaddress\"           (string, required) The address is a zaddr.\n"
            "3. fee                   (numeric, optional, default=null) The fee amount in " + CURRENCY_UNIT + " to attach to this transaction. The default behavior\n"
            "                         is the fee for the active -feepolicy: the Ycash per-Sapling-output\n"
            "                         fee (peroutput, the default), or ZIP 317 (zip317). From a post-quantum address the fee\n"
            "                         is priced on the transaction's size (the default is raised to it, an explicit fee below\n"
            "                         it is refused).\n"
            "4. limit                 (numeric, optional, default="
            + strprintf("%d", SHIELD_COINBASE_DEFAULT_LIMIT) + ") Limit on the maximum number of utxos to shield.  Set to 0 to use as many as will fit in the transaction.\n"
            "5. \"memo\"                (string, optional) Encoded as hex. This will be stored in the memo field of the new note.\n"
            "6. privacyPolicy         (string, optional, default=\"AllowRevealedSenders\") Policy for what information leakage is acceptable.\n"
            "                         This allows the same values as z_sendmany, but only \"AllowRevealedSenders\" and \"AllowLinkingAccountAddresses\"\n"
            "                         are relevant.\n"
            "\nResult:\n"
            "{\n"
            "  \"remainingUTXOs\": xxx    (numeric) Number of coinbase utxos still available for shielding.\n"
            "  \"remainingValue\": xxx    (numeric) Value of coinbase utxos still available for shielding.\n"
            "  \"shieldingUTXOs\": xxx    (numeric) Number of coinbase utxos being shielded.\n"
            "  \"shieldingValue\": xxx    (numeric) Value of coinbase utxos being shielded.\n"
            "  \"opid\": xxx          (string) An operationid to pass to z_getoperationstatus to get the result of the operation.\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("z_shieldcoinbase", "\"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\" \"ys1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlknghgfflq\"")
            + HelpExampleRpc("z_shieldcoinbase", "\"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\", \"ys1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlknghgfflq\"")
        );

    WaitForWalletBeforeSpend();

    LOCK2(cs_main, pwalletMain->cs_wallet);

    ThrowIfInitialBlockDownload();
    const auto chainparams = Params();
    const auto consensus = chainparams.GetConsensus();
    int nextBlockHeight = chainActive.Height() + 1;

    // This API cannot be used to create coinbase shielding transactions before Sapling
    // activation.
    if (!consensus.NetworkUpgradeActive(nextBlockHeight, Consensus::UPGRADE_SAPLING)) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER, "Cannot create shielded transactions before Sapling has activated");
    }

    std::optional<Memo> memo;
    if (params.size() > 4) {
        memo = ParseMemo(params[4]);
    }

    auto strategy =
        ResolveTransactionStrategy(
                ReifyPrivacyPolicy(
                        PrivacyPolicy::AllowRevealedSenders,
                        params.size() > 5 ? std::optional(params[5].get_str()) : std::nullopt),
                // This has identical behavior to `AllowRevealedSenders` for this operation, but
                // technically, this is what “LegacyCompat” means, so just for consistency.
                PrivacyPolicy::AllowFullyTransparent);

    // Validate the from address
    auto fromaddress = params[0].get_str();
    bool isFromWildcard = fromaddress == "*";
    bool involvesOrchard{false};
    KeyIO keyIO(Params());

    // Beta4 (item 7a): a post-quantum address shields its own mature coinbase at the exact amount (yewd's extension).
    if (const CTxDestination pqSource = keyIO.DecodeDestination(fromaddress); !isFromWildcard && IsPQKeyDestination(pqSource)) {
        return ShieldPQCoinbase(params, pqSource, memo, strategy);
    }

    // Set of source addresses to filter utxos by
    ZTXOSelector ztxoSelector = [&]() {
        if (isFromWildcard) {
            return CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Require);
        } else {
            auto decoded = keyIO.DecodePaymentAddress(fromaddress);
            if (!decoded.has_value()) {
                throw JSONRPCError(
                        RPC_INVALID_ADDRESS_OR_KEY,
                        "Invalid from address: should be a taddr, zaddr, UA, or the string 'ANY_TADDR'.");
            }

            auto ztxoSelectorOpt = pwalletMain->ZTXOSelectorForAddress(
                decoded.value(),
                true,
                TransparentCoinbasePolicy::Require,
                strategy.PermittedAccountSpendingPolicy());

            if (!ztxoSelectorOpt.has_value()) {
                throw JSONRPCError(
                        RPC_INVALID_ADDRESS_OR_KEY,
                        "Invalid from address, no payment source found for address.");
            }

            auto selectorAccount = pwalletMain->FindAccountForSelector(ztxoSelectorOpt.value());
            examine(decoded.value(), match {
                [&](const libzcash::UnifiedAddress&) {
                    if (!selectorAccount.has_value() || selectorAccount.value() == ZCASH_LEGACY_ACCOUNT) {
                        throw JSONRPCError(
                                RPC_INVALID_ADDRESS_OR_KEY,
                                "Invalid from address, UA does not correspond to a known account.");
                    }
                },
                [&](const auto&) {
                    if (selectorAccount.has_value() && selectorAccount.value() != ZCASH_LEGACY_ACCOUNT) {
                        throw JSONRPCError(
                                RPC_INVALID_ADDRESS_OR_KEY,
                                "Invalid from address: is a bare receiver from a Unified Address in this wallet. Provide the UA as returned by z_getaddressforaccount instead.");
                    }
                }
            });

            return ztxoSelectorOpt.value();
        }
    }();

    // Validate the destination address
    auto destStr = params[1].get_str();
    auto destaddress = keyIO.DecodePaymentAddress(destStr);
    if (!destaddress.has_value()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, string("Invalid parameter, unknown address format: ") + destStr);
    }
    // Sapling no-deposit (doc/yugen-node.md): shielding transparent coinbase into Sapling adds its value to
    // the pool. From step 2, which is never above this height, coinbase needs no shielding (doc/pqready.md).
    if (IsSaplingNoDepositActive(consensus, nextBlockHeight) &&
        std::holds_alternative<libzcash::SaplingPaymentAddress>(destaddress.value())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf(
            "Sapling no longer accepts new funds: from height %d no transaction may add value to the Sapling pool, so coinbase is not "
            "shielded into Sapling (bad-txns-sapling-no-deposit). Coinbase needs no shielding from that height: spend it "
            "with z_sendmany or sendtoaddress.",
            consensus.nSaplingNoDepositHeight));
    }

    std::optional<CAmount> nFee;
    if (params.size() > 2 && !params[2].isNull()) {
        nFee = AmountFromValue( params[2] );
    }

    int nUTXOLimit = params.size() > 3 && !params[3].isNull()
        ? params[3].get_int()
        : SHIELD_COINBASE_DEFAULT_LIMIT;
    if (nUTXOLimit < 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Limit on maximum number of utxos cannot be negative");
    }

    // Keep record of parameters in context object
    UniValue contextInfo(UniValue::VOBJ);
    contextInfo.pushKV("fromaddress", params[0]);
    contextInfo.pushKV("toaddress", params[1]);
    if (nFee.has_value()) {
        contextInfo.pushKV("fee", ValueFromAmount(nFee.value()));
    }

    // Create the wallet builder
    WalletTxBuilder builder(chainparams, minRelayTxFee);

    auto async_shieldcoinbase =
        new AsyncRPCOperation_shieldcoinbase(
                std::move(builder), ztxoSelector, destaddress.value(), memo, strategy, nUTXOLimit, nFee, contextInfo);
    std::optional<Remaining> prepared;
    try {
        prepared = async_shieldcoinbase->prepare(*pwalletMain);
    } catch (const UniValue& objError) {
        // Beta4 (REPORT item 7): "*" never takes the mining rewards a pool paid to a post-quantum address; when they are
        // all the wallet has, say so and what moves them, instead of only "have 0.00".
        if (!isFromWildcard || find_value(objError, "code").get_int() != RPC_INVALID_PARAMETER) throw;
        CAmount pqCoinbase = 0;
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            std::vector<COutput> coins;
            pwalletMain->AvailableCoins(coins, std::nullopt, true, nullptr, false, true);
            for (const COutput& o : coins) {
                if (o.fSpendable && o.tx->IsCoinBase() && IsPQKeyScript(o.tx->vout[o.i].scriptPubKey)) {
                    pqCoinbase += o.tx->vout[o.i].nValue;
                }
            }
        }
        const std::string note = PQCoinbaseShieldNote(pqCoinbase);
        if (note.empty()) throw;
        throw JSONRPCError(RPC_INVALID_PARAMETER, find_value(objError, "message").get_str() + note);
    }
    const Remaining& results = prepared.value();

    // Create operation and add to global queue
    std::shared_ptr<AsyncRPCQueue> q = getAsyncRPCQueue();
    std::shared_ptr<AsyncRPCOperation> operation(async_shieldcoinbase);
    q->addOperation(operation);
    AsyncRPCOperationId operationId = operation->getId();

    // Return continuation information
    UniValue o(UniValue::VOBJ);
    o.pushKV("remainingUTXOs", static_cast<uint64_t>(results.utxoCounter - results.numUtxos));
    o.pushKV("remainingValue", ValueFromAmount(results.remainingValue));
    o.pushKV("shieldingUTXOs", static_cast<uint64_t>(results.numUtxos));
    o.pushKV("shieldingValue", ValueFromAmount(results.shieldingValue));
    o.pushKV("opid", operationId);
    return o;
}


#define MERGE_TO_ADDRESS_DEFAULT_TRANSPARENT_LIMIT 50
#define MERGE_TO_ADDRESS_DEFAULT_SPROUT_LIMIT 20
#define MERGE_TO_ADDRESS_DEFAULT_SAPLING_LIMIT 200

UniValue z_mergetoaddress(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() < 2 || params.size() > 7)
        throw runtime_error(
            "z_mergetoaddress [\"fromaddress\", ... ] \"toaddress\" ( fee ) ( transparent_limit ) ( shielded_limit ) ( memo ) ( privacyPolicy )\n"
            "\nMerge multiple UTXOs and notes into a single UTXO or note.  Coinbase UTXOs are ignored; use `z_shieldcoinbase`"
            "\nto combine those into a single note."
            "\n\nThis is an asynchronous operation, and UTXOs selected for merging will be locked.  If there is an error, they"
            "\nare unlocked.  The RPC call `listlockunspent` can be used to return a list of locked UTXOs."
            "\n\nThe number of UTXOs and notes selected for merging can be limited by the caller.  If the transparent limit"
            "\nparameter is set to zero will mean limit the number of UTXOs based on the size of the transaction.  Any limit is"
            "\nconstrained by the consensus rule defining a maximum transaction size of "
            + strprintf("%d bytes before Sapling, and %d", MAX_TX_SIZE_BEFORE_SAPLING, MAX_TX_SIZE_AFTER_SAPLING)
            + "\nbytes once Sapling activates. A post-quantum address merges its own coins (at most "
            + strprintf("%d", MAX_PQ_INPUTS_PER_TX) + " per transaction, within the"
            + "\nstandard signature-operation limit); the fee of such a merge is priced on its size (the default is raised to it,"
            + "\nan explicit fee below it is refused)."
            + HelpRequiringPassphrase() + "\n"
            + HELP_WAITS_FOR_WALLET +
            "\nArguments:\n"
            "1. fromaddresses         (array, required) A JSON array with addresses.\n"
            "                         The following special strings are accepted inside the array:\n"
            "                             - \"ANY_TADDR\":   Merge UTXOs from any ECC taddrs belonging to the wallet (not post-quantum ones).\n"
            "                             - \"ANY_SPROUT\":  Merge notes from any Sprout zaddrs belonging to the wallet.\n"
            "                             - \"ANY_SAPLING\": Merge notes from any Sapling zaddrs belonging to the wallet.\n"
            "                         While it is possible to use a variety of different combinations of addresses and the above values,\n"
            "                         it is not possible to send funds from both sprout and sapling addresses simultaneously. If a special\n"
            "                         string is given, any given addresses of that address type will be counted as duplicates and cause an error.\n"
            "    [\n"
            "      \"address\"          (string) Can be a taddr (ECC or post-quantum) or a zaddr\n"
            "      ,...\n"
            "    ]\n"
            "2. \"toaddress\"           (string, required) The taddr (ECC or post-quantum) or zaddr to send the funds to.\n"
            "3. fee                   (numeric, optional, default=null) The fee amount in " + CURRENCY_UNIT + " to attach to this transaction. The default behavior\n"
            "                         is the fee for the active -feepolicy: the Ycash per-Sapling-output\n"
            "                         fee (peroutput, the default), or ZIP 317 (zip317).\n"
            "4. transparent_limit     (numeric, optional, default="
            + strprintf("%d", MERGE_TO_ADDRESS_DEFAULT_TRANSPARENT_LIMIT) + ") Limit on the maximum number of UTXOs to merge.  Set to 0 to use as many as will fit in the transaction.\n"
            "5. shielded_limit        (numeric, optional, default="
            + strprintf("%d Sprout or %d Sapling Notes", MERGE_TO_ADDRESS_DEFAULT_SPROUT_LIMIT, MERGE_TO_ADDRESS_DEFAULT_SAPLING_LIMIT) + ") Limit on the maximum number of notes to merge.  Set to 0 to merge as many as will fit in the transaction.\n"
            "6. \"memo\"                (string, optional) Encoded as hex. When toaddress is a zaddr, this will be stored in the memo field of the new note.\n"
            "7. privacyPolicy         (string, optional, default=\"LegacyCompat\") Policy for what information leakage is acceptable.\n"
            "                         One of the following strings:\n"
            "                               - \"FullPrivacy\": Only allow fully-shielded transactions (involving a single shielded value pool).\n"
            "                               - \"LegacyCompat\": If the transaction involves any Unified Addresses, this is equivalent to\n"
            "                                 \"FullPrivacy\". Otherwise, this is equivalent to \"AllowFullyTransparent\".\n"
            "                               - \"AllowRevealedAmounts\": Allow funds to cross between shielded value pools, revealing the amount\n"
            "                                 that crosses pools.\n"
            "                               - \"AllowRevealedRecipients\": Allow transparent recipients. This also implies revealing\n"
            "                                 information described under \"AllowRevealedAmounts\".\n"
            "                               - \"AllowRevealedSenders\": Allow transparent funds to be spent, revealing the sending\n"
            "                                 addresses and amounts. This implies revealing information described under \"AllowRevealedAmounts\".\n"
            "                               - \"AllowFullyTransparent\": Allow transaction to both spend transparent funds and have\n"
            "                                 transparent recipients. This implies revealing information described under \"AllowRevealedSenders\"\n"
            "                                 and \"AllowRevealedRecipients\".\n"
            "                               - \"AllowLinkingAccountAddresses\": Allow selecting transparent coins from the full account,\n"
            "                                 rather than just the funds sent to the transparent receiver in the provided Unified Address.\n"
            "                                 This implies revealing information described under \"AllowRevealedSenders\".\n"
            "                               - \"NoPrivacy\": Allow the transaction to reveal any information necessary to create it.\n"
            "                                 This implies revealing information described under \"AllowFullyTransparent\" and\n"
            "                                 \"AllowLinkingAccountAddresses\".\n"
            "\nResult:\n"
            "{\n"
            "  \"remainingUTXOs\": xxx               (numeric) Number of UTXOs still available for merging.\n"
            "  \"remainingTransparentValue\": xxx    (numeric) Value of UTXOs still available for merging.\n"
            "  \"remainingNotes\": xxx               (numeric) Number of notes still available for merging.\n"
            "  \"remainingShieldedValue\": xxx       (numeric) Value of notes still available for merging.\n"
            "  \"mergingUTXOs\": xxx                 (numeric) Number of UTXOs being merged.\n"
            "  \"mergingTransparentValue\": xxx      (numeric) Value of UTXOs being merged.\n"
            "  \"mergingNotes\": xxx                 (numeric) Number of notes being merged.\n"
            "  \"mergingShieldedValue\": xxx         (numeric) Value of notes being merged.\n"
            "  \"opid\": xxx                         (string) An operationid to pass to z_getoperationstatus to get the result of the operation.\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("z_mergetoaddress", "'[\"ANY_SAPLING\", \"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\"]' ytestsapling19rnyu293v44f0kvtmszhx35lpdug574twc0lwyf4s7w0umtkrdq5nfcauxrxcyfmh3m7s4t7xhr")
            + HelpExampleRpc("z_mergetoaddress", "[\"ANY_SAPLING\", \"s1kTb43xroRcuscGeiajocxn3PkRhZ9eRNw\"], \"ytestsapling19rnyu293v44f0kvtmszhx35lpdug574twc0lwyf4s7w0umtkrdq5nfcauxrxcyfmh3m7s4t7xhr\"")
        );

    WaitForWalletBeforeSpend();

    LOCK2(cs_main, pwalletMain->cs_wallet);

    ThrowIfInitialBlockDownload();

    bool useAnyUTXO = false;
    bool useAnySprout = false;
    bool useAnySapling = false;
    std::set<CTxDestination> taddrs;
    std::vector<libzcash::PaymentAddress> zaddrs;

    UniValue addresses = params[0].get_array();
    if (addresses.size()==0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, fromaddresses array is empty.");

    // Keep track of addresses to spot duplicates
    std::set<std::string> setAddress;
    std::set<ReceiverType> receiverTypes;

    const auto chainparams = Params();
    KeyIO keyIO(chainparams);
    // Sources
    for (const UniValue& o : addresses.getValues()) {
        if (!o.isStr())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, expected string");

        std::string address = o.get_str();

        if (address == "ANY_TADDR") {
            receiverTypes.insert({ReceiverType::P2PKH, ReceiverType::P2SH});
            useAnyUTXO = true;
        } else if (address == "ANY_SPROUT") {
            // TODO: How can we add sprout addresses?
            // receiverTypes.insert(ReceiverType::Sprout);
            useAnySprout = true;
        } else if (address == "ANY_SAPLING") {
            receiverTypes.insert(ReceiverType::Sapling);
            useAnySapling = true;
        } else if (const CTxDestination pqSource = keyIO.DecodeDestination(address); IsPQKeyDestination(pqSource)) {
            // A post-quantum source merges its own TX_PQPKH coins (beta2 D-6; reverses quantum spec A-15).
            EnsurePQSourceSpendable(pqSource);
            taddrs.insert(pqSource);
        } else {
            auto addr = keyIO.DecodePaymentAddress(address);
            if (addr.has_value()) {
                examine(addr.value(), match {
                    [&](const CKeyID& taddr) {
                        taddrs.insert(taddr);
                    },
                    [&](const CScriptID& taddr) {
                        taddrs.insert(taddr);
                    },
                    [&](const libzcash::SaplingPaymentAddress& zaddr) {
                        zaddrs.push_back(zaddr);
                    },
                    [&](const libzcash::SproutPaymentAddress& zaddr) {
                        zaddrs.push_back(zaddr);
                    },
                    [&](libzcash::UnifiedAddress) {
                        throw JSONRPCError(
                                RPC_INVALID_PARAMETER,
                                "Funds belonging to unified addresses can not be merged in z_mergetoaddress");
                    }
                });
            } else {
                throw JSONRPCError(RPC_INVALID_PARAMETER, string("Unknown address format: ") + address);
            }
        }

        if (setAddress.count(address))
            throw JSONRPCError(RPC_INVALID_PARAMETER, string("Invalid parameter, duplicated address: ") + address);
        setAddress.insert(address);
    }

    if (useAnyUTXO && taddrs.size() > 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot specify specific taddrs when using \"ANY_TADDR\"");
    }
    if ((useAnySprout || useAnySapling) && zaddrs.size() > 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot specify specific zaddrs when using \"ANY_SPROUT\" or \"ANY_SAPLING\"");
    }

    const int nextBlockHeight = chainActive.Height() + 1;
    const bool overwinterActive = chainparams.GetConsensus().NetworkUpgradeActive(nextBlockHeight, Consensus::UPGRADE_OVERWINTER);
    const bool saplingActive =  chainparams.GetConsensus().NetworkUpgradeActive(nextBlockHeight, Consensus::UPGRADE_SAPLING);
    const bool canopyActive = chainparams.GetConsensus().NetworkUpgradeActive(nextBlockHeight, Consensus::UPGRADE_CANOPY);

    // Validate the destination address
    auto destStr = params[1].get_str();
    // A post-quantum destination receives the merge as one TX_PQPKH output (beta2 D-6).
    const CTxDestination pqDest = keyIO.DecodeDestination(destStr);
    // beta7 MS-6a: a Falcon multisig address receives the merge as one TX_PQMULTISIG output, as a key does.
    std::optional<PQRecipient> pqDestKey;
    if (const CPQKeyID* key = std::get_if<CPQKeyID>(&pqDest)) pqDestKey = *key;
    if (const CPQMultisigID* ms = std::get_if<CPQMultisigID>(&pqDest)) pqDestKey = *ms;
    auto destaddress = pqDestKey ? std::nullopt : keyIO.DecodePaymentAddress(destStr);
    bool isToTaddr = false;
    bool isToSprout = false;
    size_t estimatedTxSize = 200;  // tx overhead + wiggle room

    if (pqDestKey) {
        EnsurePQRecipientPayable(pqDest);
        isToTaddr = true;
    } else if (destaddress.has_value()) {
        examine(destaddress.value(), match {
            [&](CKeyID addr) {
                isToTaddr = true;
            },
            [&](CScriptID addr) {
                isToTaddr = true;
            },
            [&](libzcash::SaplingPaymentAddress addr) {
                // If Sapling is not active, do not allow sending to a sapling addresses.
                if (!saplingActive) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, Sapling has not activated");
                }
                estimatedTxSize += OUTPUTDESCRIPTION_SIZE * 2;
            },
            [&](libzcash::SproutPaymentAddress) { isToSprout = true; },
            [&](libzcash::UnifiedAddress) {
                estimatedTxSize += ZC_ZIP225_ORCHARD_BASE_SIZE + ZC_ZIP225_ORCHARD_MARGINAL_SIZE * 2;
            }
        });
    } else {
        throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                string("Invalid parameter, unknown address format: ") + destStr);
    }

    std::optional<CAmount> nFee;
    if (params.size() > 2 && !params[2].isNull()) {
        nFee = AmountFromValue( params[2] );
    }

    int nUTXOLimit = MERGE_TO_ADDRESS_DEFAULT_TRANSPARENT_LIMIT;
    if (params.size() > 3 && !params[3].isNull()) {
        nUTXOLimit = params[3].get_int();
        if (nUTXOLimit < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Limit on maximum number of UTXOs cannot be negative");
        }
    }

    int sproutNoteLimit = MERGE_TO_ADDRESS_DEFAULT_SPROUT_LIMIT;
    int saplingNoteLimit = MERGE_TO_ADDRESS_DEFAULT_SAPLING_LIMIT;
    if (params.size() > 4 && !params[4].isNull()) {
        int nNoteLimit = params[4].get_int();
        if (nNoteLimit < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Limit on maximum number of notes cannot be negative");
        }
        sproutNoteLimit = nNoteLimit;
        saplingNoteLimit = nNoteLimit;
    }

    std::optional<libzcash::Memo> memo;
    if (params.size() > 5) {
        memo = ParseMemo(params[5]);
    }

    if (pqDestKey && memo.has_value()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Memos cannot be sent to transparent addresses.");
    }

    // Prepare to get UTXOs and notes
    SpendableInputs allInputs;
    CAmount mergedUTXOValue = 0;
    CAmount mergedNoteValue = 0;
    CAmount remainingUTXOValue = 0;
    CAmount remainingNoteValue = 0;
    size_t utxoCounter = 0;
    size_t noteCounter = 0;
    bool maxedOutUTXOsFlag = false;
    bool maxedOutNotesFlag = false;
    const size_t mempoolLimit = nUTXOLimit;

    unsigned int max_tx_size = saplingActive ? MAX_TX_SIZE_AFTER_SAPLING : MAX_TX_SIZE_BEFORE_SAPLING;

    // Post-quantum inputs (beta2 D-6): at most MAX_PQ_INPUTS_PER_TX of them, and the policy sigops of the selected
    // inputs (pq::SIGOP_COST per OP_CHECKPQSIG, a P2SH input's redeem-script sigops) within MAX_STANDARD_TX_SIGOPS,
    // one left for the destination output's script. A coin past either limit stays for a later merge.
    size_t numPQUtxos = 0;
    unsigned int selectedSigOps = 1;

    std::string yedRefusal;
    if (useAnyUTXO || taddrs.size() > 0) {
        // Get available utxos
        vector<COutput> vecOutputs;
        pwalletMain->AvailableCoins(vecOutputs, std::nullopt, true, NULL, false, false);
        // The Yellowback second check (review m2, audit L-ii): a YED token, vault or carrier whose coin lock was removed
        // is never merged as plain YEC; the merge goes on with the other coins and is refused, naming them, only if
        // nothing else is left to merge. A merge naming a post-quantum address is refused outright while the
        // Yellowback index is unhealthy (as z_sendmany from one).
        bool namesPQ = false;
        for (const CTxDestination& d : taddrs) namesPQ = namesPQ || IsPQKeyDestination(d);
        // only the coins this merge could take are judged (a PQ coin only from its named address)
        vecOutputs.erase(std::remove_if(vecOutputs.begin(), vecOutputs.end(), [&](const COutput& out) {
            CTxDestination a;
            if (!out.fSpendable || !ExtractDestination(out.tx->vout[out.i].scriptPubKey, a)) return true;
            return (IsPQKeyDestination(a) || taddrs.size() > 0) && !taddrs.count(a);
        }), vecOutputs.end());
        yedRefusal = DropYellowbackCoins(vecOutputs, namesPQ);
        // Beta7 (SS-4): with shared signatures the first coin of a post-quantum address merged is a full input and
        // every further one 41 bytes with no sigop. The post-quantum coins are taken largest first (in the places
        // they hold among the others), so that the first of each address, the one priced in full, is its largest:
        // it must beat the full price, each further one only the 41-byte price, and an address whose largest coin
        // does not is not merged at all.
        const bool sharePQ = PQShareSigs(nextBlockHeight);
        std::set<CScript> pqLed;        // the addresses with a coin merged
        std::set<CScript> pqUnled;      // the addresses whose largest coin is below the full price
        if (sharePQ) {
            std::vector<size_t> pqAt;
            std::vector<COutput> pqCoins;
            for (size_t k = 0; k < vecOutputs.size(); k++) {
                if (IsPQKeyScript(vecOutputs[k].tx->vout[vecOutputs[k].i].scriptPubKey)) {
                    pqAt.push_back(k);
                    pqCoins.push_back(vecOutputs[k]);
                }
            }
            std::stable_sort(pqCoins.begin(), pqCoins.end(), [](const COutput& a, const COutput& b) { return a.Value() > b.Value(); });
            for (size_t k = 0; k < pqAt.size(); k++) vecOutputs[pqAt[k]] = pqCoins[k];
        }

        // Find unspent utxos and update estimated size
        for (const COutput& out : vecOutputs) {
            if (!out.fSpendable) {
                continue;
            }

            CScript scriptPubKey = out.tx->vout[out.i].scriptPubKey;

            CTxDestination address;
            if (!ExtractDestination(scriptPubKey, address)) {
                continue;
            }
            // A TX_PQPKH coin is merged only from its named post-quantum address (beta2 D-6); ANY_TADDR
            // merges ECC (P2PKH, P2SH) coins only.
            const bool isPQ = IsPQKeyDestination(address);
            if (isPQ && (!taddrs.count(address) || !IsPQKeyScript(scriptPubKey))) {
                continue;
            }
            // Audit A-M2: a post-quantum coin worth no more than the fee its own input adds is not merged.
            const bool pqFurther = isPQ && sharePQ && pqLed.count(scriptPubKey);
            if (isPQ && pqUnled.count(scriptPubKey)) {
                continue;
            }
            if (isPQ && out.tx->vout[out.i].nValue <= PQInputMarginalFee(std::get<CPQKeyID>(address).scheme, pqFurther)) {
                if (sharePQ && !pqFurther) pqUnled.insert(scriptPubKey);
                continue;
            }
            // If taddr is not wildcard "*", filter utxos
            if (taddrs.size() > 0 && !taddrs.count(address)) {
                continue;
            }

            utxoCounter++;
            CAmount nValue = out.tx->vout[out.i].nValue;

            if (!maxedOutUTXOsFlag) {
                size_t increase = pqFurther ? PQ_SHARED_MEMBER_INPUT_SIZE :
                                  isPQ ? PQSpendInputSize(std::get<CPQKeyID>(address).scheme) :
                                  (std::get_if<CScriptID>(&address) != nullptr) ? CTXIN_SPEND_P2SH_SIZE : CTXIN_SPEND_P2PKH_SIZE;
                unsigned int sigops = 0;
                if (isPQ) {
                    sigops = pqFurther ? 0 : GetPQSigOpCount(scriptPubKey);
                } else if (const CScriptID* sid = std::get_if<CScriptID>(&address)) {
                    CScript redeem;
                    sigops = pwalletMain->GetCScript(*sid, redeem) ? redeem.GetSigOpCount(true) : MAX_P2SH_SIGOPS;
                }
                if (estimatedTxSize + increase >= max_tx_size ||
                    (mempoolLimit > 0 && utxoCounter > mempoolLimit) ||
                    (isPQ && numPQUtxos >= MAX_PQ_INPUTS_PER_TX) ||
                    selectedSigOps + sigops > MAX_STANDARD_TX_SIGOPS)
                {
                    maxedOutUTXOsFlag = true;
                } else {
                    estimatedTxSize += increase;
                    allInputs.utxos.push_back(out);
                    mergedUTXOValue += nValue;
                    selectedSigOps += sigops;
                    if (isPQ) numPQUtxos++;
                    if (isPQ) pqLed.insert(scriptPubKey);
                }
            }

            if (maxedOutUTXOsFlag) {
                remainingUTXOValue += nValue;
            }
        }
    }

    if (useAnySprout || useAnySapling || zaddrs.size() > 0) {
        // Get available notes
        std::optional<NoteFilter> noteFilter =
            useAnySprout || useAnySapling ?
                std::nullopt :
                std::optional(NoteFilter::ForPaymentAddresses(zaddrs));

        std::vector<SproutNoteEntry> sproutCandidateNotes;
        std::vector<SaplingNoteEntry> saplingCandidateNotes;
        std::vector<OrchardNoteMetadata> orchardCandidateNotes;
        pwalletMain->GetFilteredNotes(
                sproutCandidateNotes,
                saplingCandidateNotes,
                orchardCandidateNotes,
                noteFilter,
                std::nullopt,
                nAnchorConfirmations);

        // If Sapling is not active, do not allow sending from a sapling addresses.
        if (!saplingActive && saplingCandidateNotes.size() > 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid parameter, Sapling has not activated");
        }
        // Do not include Sprout/Sapling notes if using "ANY_SAPLING"/"ANY_SPROUT" respectively
        if (useAnySprout) {
            saplingCandidateNotes.clear();
        }
        if (useAnySapling) {
            sproutCandidateNotes.clear();
        }
        // Sending from both Sprout and Sapling is currently unsupported using z_mergetoaddress
        if ((sproutCandidateNotes.size() > 0 && saplingCandidateNotes.size() > 0) || (useAnySprout && useAnySapling)) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                "Cannot send from both Sprout and Sapling addresses using z_mergetoaddress");
        }

        // Find unspent notes and update estimated size
        for (const SproutNoteEntry& entry : sproutCandidateNotes) {
            noteCounter++;
            CAmount nValue = entry.note.value();

            if (!maxedOutNotesFlag) {
                // If we haven't added any notes yet and the merge is to a
                // z-address, we have already accounted for the first JoinSplit.
                size_t increase = allInputs.sproutNoteEntries.empty() || allInputs.sproutNoteEntries.size() % 2 == 0 ?
                    JOINSPLIT_SIZE(SAPLING_TX_VERSION) : 0;
                if (estimatedTxSize + increase >= max_tx_size ||
                    (sproutNoteLimit > 0 && noteCounter > sproutNoteLimit))
                {
                    maxedOutNotesFlag = true;
                } else {
                    estimatedTxSize += increase;
                    auto zaddr = entry.address;
                    SproutSpendingKey zkey;
                    pwalletMain->GetSproutSpendingKey(zaddr, zkey);
                    allInputs.sproutNoteEntries.push_back(entry);
                    mergedNoteValue += nValue;
                }
            }

            if (maxedOutNotesFlag) {
                remainingNoteValue += nValue;
            }
        }

        for (const SaplingNoteEntry& entry : saplingCandidateNotes) {
            noteCounter++;
            CAmount nValue = entry.note.value();
            if (!maxedOutNotesFlag) {
                size_t increase = SPENDDESCRIPTION_SIZE;
                if (estimatedTxSize + increase >= max_tx_size ||
                    (saplingNoteLimit > 0 && noteCounter > saplingNoteLimit))
                {
                    maxedOutNotesFlag = true;
                } else {
                    estimatedTxSize += increase;
                    libzcash::SaplingExtendedSpendingKey extsk;
                    if (!pwalletMain->GetSaplingExtendedSpendingKey(entry.address, extsk)) {
                        EnsureWalletIsUnlocked();   // it locked during this call
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "Could not find spending key for payment address.");
                    }
                    allInputs.saplingNoteEntries.push_back(entry);
                    mergedNoteValue += nValue;
                }
            }

            if (maxedOutNotesFlag) {
                remainingNoteValue += nValue;
            }
        }
    }

    size_t numUtxos = allInputs.utxos.size();
    size_t numNotes = allInputs.sproutNoteEntries.size() + allInputs.saplingNoteEntries.size();

    if (numUtxos == 0 && numNotes == 0) {
        if (!yedRefusal.empty()) throw JSONRPCError(RPC_WALLET_ERROR, yedRefusal);
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, "Could not find any funds to merge.");
    }

    // Sanity check: Don't do anything if:
    // - We only have one from address
    // - It's equal to toaddress
    // - The address only contains a single UTXO or note
    // TODO: Move this to WalletTxBuilder
    if (setAddress.size() == 1 && setAddress.count(destStr) && (numUtxos + numNotes) == 1) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Destination address is also the only source address, and all its funds are already merged.");
    }

    // A merge with post-quantum inputs pays the fee rule of a PQ spend on its real size (beta2 D-6): the default
    // fee is raised to it, an explicit fee below it is refused. The default base is LEGACY_DEFAULT_FEE, the
    // -feepolicy default of a one-output merge (peroutput; under zip317 the conventional fee, which the rule
    // already floors at).
    const CAmount mergedValue = mergedUTXOValue + mergedNoteValue;
    if (numPQUtxos > 0) {
        // The PQ inputs are signed after Build(); a Sprout transaction is not built that way.
        if (!allInputs.sproutNoteEntries.empty() || isToSprout) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Post-quantum coins cannot be merged with Sprout notes or into a Sprout address");
        }
        std::vector<std::pair<CScript, CAmount>> shapeIns;
        std::vector<CScript> prevScripts;
        for (const COutput& out : allInputs.utxos) {
            shapeIns.emplace_back(out.tx->vout[out.i].scriptPubKey, out.Value());
            prevScripts.push_back(out.tx->vout[out.i].scriptPubKey);
        }
        std::vector<CTxOut> shapeOuts;
        bool toSapling = false;
        if (pqDestKey) {
            shapeOuts.emplace_back(mergedValue, GetScriptForDestination(pqDest));
        } else {
            examine(destaddress.value(), match {
                [&](const CKeyID& addr) { shapeOuts.emplace_back(mergedValue, GetScriptForDestination(addr)); },
                [&](const CScriptID& addr) { shapeOuts.emplace_back(mergedValue, GetScriptForDestination(addr)); },
                [&](const libzcash::SaplingPaymentAddress&) { toSapling = true; },
                [&](const libzcash::UnifiedAddress& ua) {
                    // The receiver the builder pays (its preferred one at the next block): count its output.
                    const auto r = ua.GetPreferredRecipientAddress(chainparams.GetConsensus(), nextBlockHeight);
                    if (!r.has_value()) return;
                    examine(r.value(), match {
                        [&](const CKeyID& addr) { shapeOuts.emplace_back(mergedValue, GetScriptForDestination(addr)); },
                        [&](const CScriptID& addr) { shapeOuts.emplace_back(mergedValue, GetScriptForDestination(addr)); },
                        [&](const libzcash::SaplingPaymentAddress&) { toSapling = true; },
                        [](const auto&) {},
                    });
                },
                [](const auto&) {},
            });
        }
        // 6.x: the Sapling builder pads a lone output to two.
        const size_t saplingSpends = allInputs.saplingNoteEntries.size();
        const size_t saplingOuts = (toSapling || saplingSpends > 0) ? 2 : 0;
        const CTransaction shape = PQFeeShape(nextBlockHeight, shapeIns, shapeOuts, saplingSpends, saplingOuts);
        EnsurePQShapeStandard(shape, prevScripts, numPQUtxos);
        if (nFee.has_value()) EnsurePQFeeWithinCap(nFee.value());   // beta2 (audit H1): never build what the commit refuses
        const CAmount needed = PQBuilderFee(nFee.value_or(LEGACY_DEFAULT_FEE), shape);
        if (nFee.has_value() && needed > nFee.value()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf(
                "Fee %s is below the %s this post-quantum spend needs", FormatMoney(nFee.value()), FormatMoney(needed)));
        }
        nFee = needed;
        EnsurePQFeeWithinCap(needed);   // beta2 (review L-1): a computed fee too, before anything is signed
    }
    if (pqDestKey && nFee.has_value()) {
        // With the fee known here (given, or priced for PQ inputs) the dust check runs before building; with the
        // -feepolicy default the builder checks the net amount on the fee it computes (ResolveNetPQPayment).
        EnsurePQAmountNotDust(pqDest, mergedValue - nFee.value());
    }

    // Keep record of parameters in context object
    UniValue contextInfo(UniValue::VOBJ);
    contextInfo.pushKV("fromaddresses", params[0]);
    contextInfo.pushKV("toaddress", params[1]);
    if (nFee.has_value()) {
        contextInfo.pushKV("fee", ValueFromAmount(nFee.value()));
    }

    // The privacy policy is determined early so as to be able to use it
    // for selector construction.
    auto strategy =
        ResolveTransactionStrategy(
                ReifyPrivacyPolicy(
                        std::nullopt,
                        params.size() > 6 ? std::optional(params[6].get_str()) : std::nullopt),
                InterpretLegacyCompat(std::nullopt, pqDestKey ? std::set<PaymentAddress>{} : std::set<PaymentAddress>{destaddress.value()}));

    WalletTxBuilder builder(Params(), minRelayTxFee);

    // The ZTXOSelector here is only used to determine whether or not Sprout can be selected. It
    // should not be used for other purposes (e.g., note selection or finding a change address).
    // TODO: Add a ZTXOSelector that can support the full range of `z_mergetoaddress` behavior and
    //       use it instead of `GetFilteredNotes`.
    std::optional<ZTXOSelector> ztxoSelector;
    if (allInputs.sproutNoteEntries.size() > 0) {
        ztxoSelector = pwalletMain->ZTXOSelectorForAddress(
                allInputs.sproutNoteEntries[0].address,
                true,
                TransparentCoinbasePolicy::Disallow,
                strategy.PermittedAccountSpendingPolicy());
    } else if (allInputs.saplingNoteEntries.size() > 0) {
        ztxoSelector = pwalletMain->ZTXOSelectorForAddress(
                allInputs.saplingNoteEntries[0].address,
                true,
                TransparentCoinbasePolicy::Disallow,
                strategy.PermittedAccountSpendingPolicy());
    } else {
        ztxoSelector = CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Disallow);
    }

    if (!ztxoSelector.has_value()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Missing spending key for an address to be merged.");
    }

    // Create operation and add to global queue
    auto effects = builder.PrepareTransaction(
            *pwalletMain,
            ztxoSelector.value(),
            allInputs,
            pqDestKey ? Recipients(NetAmountPQRecipient(*pqDestKey)) : Recipients(NetAmountRecipient(destaddress.value(), memo)),
            chainActive,
            strategy,
            nFee,
            nAnchorConfirmations)
        .map_error([&](const auto& err) {
            ThrowInputSelectionError(err, ztxoSelector.value(), strategy);
        })
        .value();
    // Sapling no-deposit: a merge into Sapling of more than the Sapling notes it spends (doc/yugen-node.md).
    if (auto refusal = effects.SaplingNoDepositRefusal(Params().GetConsensus(), chainActive.Height() + 1)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, refusal.value());
    }

    std::shared_ptr<AsyncRPCQueue> q = getAsyncRPCQueue();
    std::shared_ptr<AsyncRPCOperation> operation(
            new AsyncRPCOperation_mergetoaddress(*pwalletMain, strategy, effects, contextInfo));
    q->addOperation(operation);
    AsyncRPCOperationId operationId = operation->getId();

    // Return continuation information
    UniValue o(UniValue::VOBJ);
    o.pushKV("remainingUTXOs", static_cast<uint64_t>(utxoCounter - numUtxos));
    o.pushKV("remainingTransparentValue", ValueFromAmount(remainingUTXOValue));
    o.pushKV("remainingNotes", static_cast<uint64_t>(noteCounter - numNotes));
    o.pushKV("remainingShieldedValue", ValueFromAmount(remainingNoteValue));
    o.pushKV("mergingUTXOs", static_cast<uint64_t>(numUtxos));
    o.pushKV("mergingTransparentValue", ValueFromAmount(mergedUTXOValue));
    o.pushKV("mergingNotes", static_cast<uint64_t>(numNotes));
    o.pushKV("mergingShieldedValue", ValueFromAmount(mergedNoteValue));
    o.pushKV("opid", operationId);
    return o;
}


UniValue z_listoperationids(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 1)
        throw runtime_error(
            "z_listoperationids ( \"status\" )\n"
            "\nReturns the list of operation ids currently known to the wallet.\n"
            "\nArguments:\n"
            "1. \"status\"         (string, optional) Filter result by the operation's state e.g. \"success\".\n"
            "\nResult:\n"
            "[                     (json array of string)\n"
            "  \"operationid\"       (string) an operation id belonging to the wallet\n"
            "  ,...\n"
            "]\n"
            "\nExamples:\n"
            + HelpExampleCli("z_listoperationids", "")
            + HelpExampleRpc("z_listoperationids", "")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    std::string filter;
    bool useFilter = false;
    if (params.size()==1) {
        filter = params[0].get_str();
        useFilter = true;
    }

    UniValue ret(UniValue::VARR);
    std::shared_ptr<AsyncRPCQueue> q = getAsyncRPCQueue();
    std::vector<AsyncRPCOperationId> ids = q->getAllOperationIds();
    for (auto id : ids) {
        std::shared_ptr<AsyncRPCOperation> operation = q->getOperationForId(id);
        if (!operation) {
            continue;
        }
        std::string state = operation->getStateAsString();
        if (useFilter && filter.compare(state)!=0)
            continue;
        ret.push_back(id);
    }

    return ret;
}


UniValue z_getnotescount(const UniValue& params, bool fHelp)
{
    if (!EnsureWalletIsAvailable(fHelp))
        return NullUniValue;

    if (fHelp || params.size() > 2)
        throw runtime_error(
            "z_getnotescount ( minconf asOfHeight )\n"
            "\nReturns the number of notes available in the wallet for each shielded value pool.\n"
            "\nArguments:\n"
            "1. minconf      (numeric, optional, default=1) Only include notes in transactions confirmed at least this many times.\n"
            "2. " + asOfHeightMessage(true) +
            "\nResult:\n"
            "{\n"
            "  \"sprout\"      (numeric) the number of Sprout notes in the wallet\n"
            "  \"sapling\"     (numeric) the number of Sapling notes in the wallet\n"
            "  \"orchard\"     (numeric) the number of Orchard notes in the wallet\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("z_getnotescount", "0")
            + HelpExampleRpc("z_getnotescount", "0")
        );

    LOCK2(cs_main, pwalletMain->cs_wallet);

    auto asOfHeight = parseAsOfHeight(params, 1);

    int nMinDepth = parseMinconf(1, params, 0, asOfHeight);

    int sprout = 0;
    int sapling = 0;
    int orchard = 0;
    for (auto& wtx : pwalletMain->mapWallet) {
        if (wtx.second.GetDepthInMainChain(asOfHeight) >= nMinDepth) {
            sprout += wtx.second.mapSproutNoteData.size();
            sapling += wtx.second.mapSaplingNoteData.size();
            orchard += wtx.second.orchardTxMeta.GetMyActionIVKs().size();
        }
    }
    UniValue ret(UniValue::VOBJ);
    ret.pushKV("sprout", sprout);
    ret.pushKV("sapling", sapling);
    ret.pushKV("orchard", orchard);

    return ret;
}

extern UniValue dumpprivkey(const UniValue& params, bool fHelp); // in rpcdump.cpp
extern UniValue importprivkey(const UniValue& params, bool fHelp);
extern UniValue importaddress(const UniValue& params, bool fHelp);
extern UniValue importpubkey(const UniValue& params, bool fHelp);
extern UniValue dumpwallet(const UniValue& params, bool fHelp);
extern UniValue importwallet(const UniValue& params, bool fHelp);
extern UniValue z_exportkey(const UniValue& params, bool fHelp);
extern UniValue z_importkey(const UniValue& params, bool fHelp);
extern UniValue z_exportviewingkey(const UniValue& params, bool fHelp);
extern UniValue z_importviewingkey(const UniValue& params, bool fHelp);
extern UniValue z_exportivk(const UniValue& params, bool fHelp);
extern UniValue z_importivk(const UniValue& params, bool fHelp);
extern UniValue z_getalldiversifiedaddresses(const UniValue& params, bool fHelp);
extern UniValue z_getnewdiversifiedaddress(const UniValue& params, bool fHelp);
extern UniValue z_exportwallet(const UniValue& params, bool fHelp);
extern UniValue z_importwallet(const UniValue& params, bool fHelp);
extern UniValue z_importpqkey(const UniValue& params, bool fHelp);

extern UniValue z_getpaymentdisclosure(const UniValue& params, bool fHelp); // in rpcdisclosure.cpp
extern UniValue z_validatepaymentdisclosure(const UniValue &params, bool fHelp);

static const CRPCCommand commands[] =
{ //  category              name                        actor (function)           okSafeMode
    //  --------------------- ------------------------    -----------------------    ----------
    { "rawtransactions",    "fundrawtransaction",       &fundrawtransaction,       false },
    { "hidden",             "resendwallettransactions", &resendwallettransactions, true  },
    // Legacy Bitcoin-Core-style accounts API (single-bucket emulation).
    // Gated behind `-allowdeprecated=accounts`; on by default.
    { "wallet-legacy",      "getaccount",               &getaccount,               true  },
    { "wallet-legacy",      "getaccountaddress",        &getaccountaddress,        true  },
    { "wallet-legacy",      "getaddressesbyaccount",    &getaddressesbyaccount,    true  },
    { "wallet-legacy",      "getreceivedbyaccount",     &getreceivedbyaccount,     false },
    { "wallet-legacy",      "listaccounts",             &listaccounts,             false },
    { "wallet-legacy",      "listreceivedbyaccount",    &listreceivedbyaccount,    false },
    { "wallet-legacy",      "move",                     &movecmd,                  false },
    { "wallet-legacy",      "sendfrom",                 &sendfrom,                 false },
    { "wallet-legacy",      "setaccount",               &setaccount,               true  },
    { "wallet",             "addmultisigaddress",       &addmultisigaddress,       true  },
    { "wallet",             "backupwallet",             &backupwallet,             true  },
    { "wallet",             "dumpprivkey",              &dumpprivkey,              true  },
    { "hidden",             "dumpwallet",               &dumpwallet,               true  },
    { "wallet",             "encryptwallet",            &encryptwallet,            true  },
    { "wallet",             "z_converttex",             &z_converttex,             true  },
    { "wallet",             "getbalance",               &getbalance,               false },
    { "wallet",             "getnewaddress",            &getnewaddress,            true  },
    { "wallet",             "getrawchangeaddress",      &getrawchangeaddress,      true  },
    { "wallet",             "getreceivedbyaddress",     &getreceivedbyaddress,     false },
    { "wallet",             "gettransaction",           &gettransaction,           false },
    { "wallet",             "getunconfirmedbalance",    &getunconfirmedbalance,    false },
    { "wallet",             "getwalletinfo",            &getwalletinfo,            false },
    { "wallet",             "importprivkey",            &importprivkey,            true  },
    { "wallet",             "importwallet",             &importwallet,             true  },
    { "wallet",             "importaddress",            &importaddress,            true  },
    { "wallet",             "importpubkey",             &importpubkey,             true  },
    { "wallet",             "keypoolrefill",            &keypoolrefill,            true  },
    { "wallet",             "listaddresses",            &listaddresses,            true  },
    { "wallet",             "listaddressgroupings",     &listaddressgroupings,     false },
    { "wallet",             "listlockunspent",          &listlockunspent,          false },
    { "wallet",             "listreceivedbyaddress",    &listreceivedbyaddress,    false },
    { "wallet",             "listsinceblock",           &listsinceblock,           false },
    { "wallet",             "listtransactions",         &listtransactions,         false },
    { "wallet",             "listunspent",              &listunspent,              false },
    { "wallet",             "lockunspent",              &lockunspent,              true  },
    { "wallet",             "sendmany",                 &sendmany,                 false },
    { "wallet",             "sendtoaddress",            &sendtoaddress,            false },
    { "wallet",             "settxfee",                 &settxfee,                 true  },
    { "wallet",             "signmessage",              &signmessage,              true  },
    { "wallet",             "walletlock",               &walletlock,               true  },
    { "wallet",             "walletpassphrasechange",   &walletpassphrasechange,   true  },
    { "wallet",             "walletpassphrase",         &walletpassphrase,         true  },
    { "wallet",             "walletconfirmbackup",      &walletconfirmbackup,      true  },
    { "wallet",             "zcbenchmark",              &zc_benchmark,             true  },
    { "wallet",             "zcsamplejoinsplit",        &zc_sample_joinsplit,      true  },
    { "wallet",             "z_listreceivedbyaddress",  &z_listreceivedbyaddress,  false },
    { "wallet",             "z_listunspent",            &z_listunspent,            false },
    { "wallet",             "z_getbalance",             &z_getbalance,             false },
    { "wallet",             "z_gettotalbalance",        &z_gettotalbalance,        false },
    { "wallet",             "z_getbalanceforviewingkey",&z_getbalanceforviewingkey,false },
    { "wallet",             "z_getbalanceforaccount",   &z_getbalanceforaccount,   false },
    { "wallet",             "z_mergetoaddress",         &z_mergetoaddress,         false },
    { "wallet",             "z_sendmany",               &z_sendmany,               false },
    { "wallet",             "yugen_depositstatus",      &yugen_depositstatus,      true  },
    { "wallet",             "z_setmigration",           &z_setmigration,           false },
    { "wallet",             "z_getmigrationstatus",     &z_getmigrationstatus,     false },
    { "wallet",             "z_shieldcoinbase",         &z_shieldcoinbase,         false },
    { "wallet",             "z_getoperationstatus",     &z_getoperationstatus,     true  },
    { "wallet",             "z_getoperationresult",     &z_getoperationresult,     true  },
    { "wallet",             "z_listoperationids",       &z_listoperationids,       true  },
    { "wallet",             "z_getnewaddress",          &z_getnewaddress,          true  },
    { "wallet",             "z_getnewaccount",          &z_getnewaccount,          true  },
    { "wallet",             "z_listaccounts",           &z_listaccounts,           true  },
    { "wallet",             "z_listaddresses",          &z_listaddresses,          true  },
    { "wallet",             "z_listunifiedreceivers",   &z_listunifiedreceivers,   true  },
    { "wallet",             "z_getaddressforaccount",   &z_getaddressforaccount,   true  },
    { "wallet",             "z_exportkey",              &z_exportkey,              true  },
    { "wallet",             "z_importkey",              &z_importkey,              true  },
    { "wallet",             "z_exportviewingkey",       &z_exportviewingkey,       true  },
    { "wallet",             "z_importviewingkey",       &z_importviewingkey,       true  },
    // IVK-only round-trip for Sapling, ported from ycash-official.
    { "wallet",             "z_exportivk",              &z_exportivk,              true  },
    { "wallet",             "z_importivk",              &z_importivk,              true  },
    // Diversified Sapling addresses, ported from ycash-official b9f0860fb.
    { "wallet",             "z_getalldiversifiedaddresses", &z_getalldiversifiedaddresses, true },
    { "wallet",             "z_getnewdiversifiedaddress",   &z_getnewdiversifiedaddress,   true },
    { "wallet",             "z_exportwallet",           &z_exportwallet,           true  },
    { "wallet",             "z_importwallet",           &z_importwallet,           true  },
    { "wallet",             "z_importpqkey",            &z_importpqkey,            true  },
    { "wallet",             "z_viewtransaction",        &z_viewtransaction,        false },
    { "wallet",             "z_getnotescount",          &z_getnotescount,          false },
    // TODO: rearrange into another category
    { "disclosure",         "z_getpaymentdisclosure",   &z_getpaymentdisclosure,   true  },
    { "disclosure",         "z_validatepaymentdisclosure", &z_validatepaymentdisclosure, true }
};

void OnWalletRPCPreCommand(const CRPCCommand& cmd)
{
    // Disable wallet methods that rely on accurate chain state while
    // the node is reindexing.
    if (!cmd.okSafeMode && IsInitialBlockDownload(Params().GetConsensus())) {
        for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++) {
            if (cmd.name == commands[vcidx].name) {
                throw JSONRPCError(RPC_IN_WARMUP, "This wallet operation is disabled while reindexing.");
            }
        }
    }
}

void RegisterWalletRPCCommands(CRPCTable &tableRPC)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        tableRPC.appendCommand(commands[vcidx].name, &commands[vcidx]);
    RegisterPQMultisigWalletRPCCommands(tableRPC);   // beta7 MS-6a, MS-6b: wallet/rpcpqmultisig.cpp
    RPCServer::OnPreCommand(&OnWalletRPCPreCommand);
}
