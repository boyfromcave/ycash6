// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2019-2023 The Zcash developers
// Copyright (c) 2019-present The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "amount.h"
#include "chainparams.h"
#include "consensus/consensus.h"
#include "consensus/merkle.h"
#include "consensus/validation.h"
#include "core_io.h"
#ifdef ENABLE_MINING
#include "crypto/equihash.h"
#endif
#include "deprecation.h"
#include "init.h"
#include "key_io.h"
#include "main.h"
#include "metrics.h"
#include "miner.h"
#include "yugen/state.h"
#include "net.h"
#include "pow.h"
#include "rpc/server.h"
#include "script/standard.h"
#include "txmempool.h"
#include "util/match.h"
#include "util/system.h"
#include "validationinterface.h"
#ifdef ENABLE_WALLET
#include "wallet/wallet.h"
#endif
#include "yellowback/index.h"
#include "yellowback/policy.h"

#include <stdint.h>
#include <optional>
#include <set>
#include <variant>

#include <boost/assign/list_of.hpp>
#include <boost/shared_ptr.hpp>

#include <univalue.h>

using namespace std;

/**
 * Return average network hashes per second based on the last 'lookup' blocks,
 * or over the difficulty averaging window if 'lookup' is nonpositive.
 * If 'height' is nonnegative, compute the estimate at the time when a given block was found.
 */
int64_t GetNetworkHashPS(int lookup, int height) {
    CBlockIndex *pb = chainActive.Tip();

    if (height >= 0 && height < chainActive.Height())
        pb = chainActive[height];

    if (pb == NULL || !pb->nHeight)
        return 0;

    // If lookup is nonpositive, then use difficulty averaging window.
    if (lookup <= 0)
        lookup = Params().GetConsensus().nPowAveragingWindow;

    // If lookup is larger than chain, then set it to chain length.
    if (lookup > pb->nHeight)
        lookup = pb->nHeight;

    CBlockIndex *pb0 = pb;
    int64_t minTime = pb0->GetBlockTime();
    int64_t maxTime = minTime;
    for (int i = 0; i < lookup; i++) {
        pb0 = pb0->pprev;
        int64_t time = pb0->GetBlockTime();
        minTime = std::min(time, minTime);
        maxTime = std::max(time, maxTime);
    }

    // In case there's a situation where minTime == maxTime, we don't want a divide by zero exception.
    if (minTime == maxTime)
        return 0;

    arith_uint256 workDiff = pb->nChainWork - pb0->nChainWork;
    int64_t timeDiff = maxTime - minTime;

    return (int64_t)(workDiff.getdouble() / timeDiff);
}

UniValue getlocalsolps(const UniValue& params, bool fHelp)
{
    if (fHelp)
        throw runtime_error(
            "getlocalsolps\n"
            "\nReturns the average local solutions per second since this node was started.\n"
            "This is the same information shown on the metrics screen (if enabled).\n"
            "\nResult:\n"
            "xxx.xxxxx     (numeric) Solutions per second average\n"
            "\nExamples:\n"
            + HelpExampleCli("getlocalsolps", "")
            + HelpExampleRpc("getlocalsolps", "")
       );

    LOCK(cs_main);
    return GetLocalSolPS();
}

UniValue getnetworksolps(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() > 2)
        throw runtime_error(
            "getnetworksolps ( blocks height )\n"
            "\nReturns the estimated network solutions per second based on the last n blocks.\n"
            "Pass in [blocks] to override # of blocks, -1 specifies over difficulty averaging window.\n"
            "Pass in [height] to estimate the network speed at the time when a certain block was found.\n"
            "\nArguments:\n"
            "1. blocks     (numeric, optional, default=120) The number of blocks, or -1 for blocks over difficulty averaging window.\n"
            "2. height     (numeric, optional, default=-1) To estimate at the time of the given height.\n"
            "\nResult:\n"
            "x             (numeric) Solutions per second estimated\n"
            "\nExamples:\n"
            + HelpExampleCli("getnetworksolps", "")
            + HelpExampleRpc("getnetworksolps", "")
       );

    LOCK(cs_main);
    return GetNetworkHashPS(params.size() > 0 ? params[0].get_int() : 120, params.size() > 1 ? params[1].get_int() : -1);
}

UniValue getnetworkhashps(const UniValue& params, bool fHelp)
{
    if (!fEnableGetNetworkHashPS || fHelp || params.size() > 2)
        throw runtime_error(
            "getnetworkhashps ( blocks height )\n"
            + Deprecated(fEnableGetNetworkHashPS,
                         "getnetworkhashps",
                         "Please use getnetworksolps instead.") +
            "\nReturns the estimated network solutions per second based on the last n blocks.\n"
            "Pass in [blocks] to override # of blocks, -1 specifies over difficulty averaging window.\n"
            "Pass in [height] to estimate the network speed at the time when a certain block was found.\n"
            "\nArguments:\n"
            "1. blocks     (numeric, optional, default=120) The number of blocks, or -1 for blocks over difficulty averaging window.\n"
            "2. height     (numeric, optional, default=-1) To estimate at the time of the given height.\n"
            "\nResult:\n"
            "x             (numeric) Solutions per second estimated\n"
            "\nExamples:\n"
            + HelpExampleCli("getnetworkhashps", "")
            + HelpExampleRpc("getnetworkhashps", "")
        );

    LOCK(cs_main);
    return GetNetworkHashPS(params.size() > 0 ? params[0].get_int() : 120, params.size() > 1 ? params[1].get_int() : -1);
}

#ifdef ENABLE_MINING
UniValue getgenerate(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "getgenerate\n"
            "\nReturn if the server is set to generate coins or not. The default is false.\n"
            "It is set with the command line argument -gen (or " + std::string(BITCOIN_CONF_FILENAME) + " setting gen)\n"
            "It can also be set with the setgenerate call.\n"
            "\nResult\n"
            "true|false      (boolean) If the server is set to generate coins or not\n"
            "\nExamples:\n"
            + HelpExampleCli("getgenerate", "")
            + HelpExampleRpc("getgenerate", "")
        );

    LOCK(cs_main);
    return GetBoolArg("-gen", DEFAULT_GENERATE);
}

UniValue generate(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 1)
        throw runtime_error(
            "generate numblocks\n"
            "\nMine blocks immediately (before the RPC call returns)\n"
            "\nNote: this function can only be used on the regtest network\n"
            "\nArguments:\n"
            "1. numblocks    (numeric, required) How many blocks are generated immediately.\n"
            "\nResult\n"
            "[ blockhashes ]     (array) hashes of blocks generated\n"
            "\nExamples:\n"
            "\nGenerate 11 blocks\n"
            + HelpExampleCli("generate", "11")
        );

    if (!Params().MineBlocksOnDemand())
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "This method can only be used on regtest");

    int nHeightStart = 0;
    int nHeightEnd = 0;
    int nHeight = 0;
    int nGenerate = params[0].get_int();

    std::optional<MinerAddress> maybeMinerAddress;
    GetMainSignals().AddressForMining(maybeMinerAddress);

    // Throw an error if no address valid for mining was provided.
    if (!maybeMinerAddress.has_value()) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "No miner address available (mining requires a wallet or -mineraddress)");
    } else {
        // Detect and handle keypool exhaustion separately from IsValidMinerAddress().
        auto resv = std::get_if<boost::shared_ptr<CReserveScript>>(&maybeMinerAddress.value());
        if (resv && !resv->get()) {
            throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");
        }

        // Catch any other invalid miner address issues.
        if (!std::visit(IsValidMinerAddress(), maybeMinerAddress.value())) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Miner address is invalid");
        }
    }
    auto minerAddress = maybeMinerAddress.value();

    {   // Don't keep cs_main locked
        LOCK(cs_main);
        nHeightStart = chainActive.Height();
        nHeight = nHeightStart;
        nHeightEnd = nHeightStart+nGenerate;
    }
    unsigned int nExtraNonce = 0;
    UniValue blockHashes(UniValue::VARR);
    while (nHeight < nHeightEnd)
    {
        // The mining address is resolved again where the next block cannot pay the one in hand (RefreshMinerAddress:
        // the wallet's post-quantum mining address from step 2 of the PQREADY coinbase rule), under cs_main so that
        // the template is built on the tip it was resolved for.
        std::unique_ptr<CBlockTemplate> pblocktemplate;
        {
            LOCK(cs_main);
            RefreshMinerAddress(minerAddress, chainActive.Height() + 1, Params().GetConsensus());
            pblocktemplate.reset(BlockAssembler(Params()).CreateNewBlock(minerAddress));
        }
        if (!pblocktemplate.get())
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Couldn't create new block");
        CBlock *pblock = &pblocktemplate->block;
        {
            LOCK(cs_main);
            IncrementExtraNonce(pblocktemplate.get(), chainActive.Tip(), nExtraNonce, Params().GetConsensus());
        }

        // Equihash (N, K) for the height of the block we're about to mine.
        // Ycash changes these at UPGRADE_YCASH, so they must be re-read
        // per block rather than cached outside the loop.
        const unsigned int n = Params().EquihashN(nHeight + 1);
        const unsigned int k = Params().EquihashK(nHeight + 1);

        // Hash state
        eh_HashState eh_state = EhInitialiseState(n, k);

        // I = the block header minus nonce and solution.
        CEquihashInput I{*pblock};
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << I;

        // H(I||...
        eh_state.Update((unsigned char*)&ss[0], ss.size());

        while (true) {
            // Yes, there is a chance every nonce could fail to satisfy the -regtest
            // target -- 1 in 2^(2^256). That ain't gonna happen
            pblock->nNonce = ArithToUint256(UintToArith256(pblock->nNonce) + 1);

            // H(I||V||...
            eh_HashState curr_state(eh_state);
            curr_state.Update(pblock->nNonce.begin(), pblock->nNonce.size());

            // (x_1, x_2, ...) = A(I, V, n, k)
            std::function<bool(std::vector<unsigned char>)> validBlock =
                    [&pblock](std::vector<unsigned char> soln) {
                pblock->nSolution = soln;
                solutionTargetChecks.increment();
                return CheckProofOfWork(pblock->GetHash(), pblock->nBits, Params().GetConsensus());
            };
            bool found = EhBasicSolveUncancellable(n, k, curr_state, validBlock);
            ehSolverRuns.increment();
            if (found) {
                goto endloop;
            }
        }
endloop:
        CValidationState state;
        if (!ProcessNewBlock(state, Params(), NULL, pblock, true, NULL))
            throw JSONRPCError(RPC_INTERNAL_ERROR, "ProcessNewBlock, block not accepted");
        ++nHeight;
        blockHashes.push_back(pblock->GetHash().GetHex());

        //mark miner address as important because it was used at least for one coinbase output
        std::visit(KeepMinerAddress(), minerAddress);
    }
    return blockHashes;
}

UniValue setgenerate(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "setgenerate generate ( genproclimit )\n"
            "\nSet 'generate' true or false to turn generation on or off.\n"
            "Generation is limited to 'genproclimit' processors, -1 is unlimited.\n"
            "See the getgenerate call for the current setting.\n"
            "\nArguments:\n"
            "1. generate         (boolean, required) Set to true to turn on generation, off to turn off.\n"
            "2. genproclimit     (numeric, optional) Set the processor limit for when generation is on. Can be -1 for unlimited.\n"
            "\nExamples:\n"
            "\nSet the generation on with a limit of one processor\n"
            + HelpExampleCli("setgenerate", "true 1") +
            "\nCheck the setting\n"
            + HelpExampleCli("getgenerate", "") +
            "\nTurn off generation\n"
            + HelpExampleCli("setgenerate", "false") +
            "\nUsing json rpc\n"
            + HelpExampleRpc("setgenerate", "true, 1")
        );

    if (Params().MineBlocksOnDemand())
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Use the generate method instead of setgenerate on this network");

    bool fGenerate = true;
    if (params.size() > 0)
        fGenerate = params[0].get_bool();

    int nGenProcLimit = GetArg("-genproclimit", DEFAULT_GENERATE_THREADS);
    if (params.size() > 1)
    {
        nGenProcLimit = params[1].get_int();
        if (nGenProcLimit == 0)
            fGenerate = false;
    }

    mapArgs["-gen"] = (fGenerate ? "1" : "0");
    mapArgs ["-genproclimit"] = itostr(nGenProcLimit);
    GenerateBitcoins(fGenerate, nGenProcLimit, Params());

    return NullUniValue;
}
#endif

UniValue getmininginfo(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 0)
        throw runtime_error(
            "getmininginfo\n"
            "\nReturns a json object containing mining-related information."
            "\nResult:\n"
            "{\n"
            "  \"blocks\": nnn,             (numeric) The current block\n"
            "  \"currentblocksize\": nnn,   (numeric, optional) The block size of the last assembled block (only present if a block was ever assembled)\n"
            "  \"currentblocktx\": nnn,     (numeric, optional) The number of block non-coinbase transactions of the last assembled block (only present if a block was ever assembled)\n"
            "  \"difficulty\": xxx.xxxxx    (numeric) The current difficulty\n"
            "  \"errors\": \"...\"          (string) Current errors\n"
            "  \"generate\": true|false     (boolean) If the generation is on or off (see getgenerate or setgenerate calls)\n"
            "  \"genproclimit\": n          (numeric) The processor limit for generation. -1 if no generation. (see getgenerate or setgenerate calls)\n"
            "  \"localsolps\": xxx.xxxxx    (numeric) The average local solution rate in Sol/s since this node was started\n"
            "  \"networksolps\": x          (numeric) The estimated network solution rate in Sol/s\n"
            "  \"pooledtx\": n              (numeric) The size of the mem pool\n"
            "  \"testnet\": true|false      (boolean) If using testnet or not\n"
            "  \"chain\": \"xxxx\",         (string) current network name as defined in BIP70 (main, test, regtest)\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("getmininginfo", "")
            + HelpExampleRpc("getmininginfo", "")
        );


    LOCK(cs_main);

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("blocks",           (int)chainActive.Height());
    if (last_block_size.has_value()) obj.pushKV("currentblocksize", last_block_size.value());
    if (last_block_num_txs.has_value()) obj.pushKV("currentblocktx", last_block_num_txs.value());
    obj.pushKV("difficulty",       (double)GetNetworkDifficulty());
    auto warnings = GetWarnings("statusbar");
    obj.pushKV("errors",           warnings.first);
    obj.pushKV("errorstimestamp",  warnings.second);
    obj.pushKV("genproclimit",     (int)GetArg("-genproclimit", DEFAULT_GENERATE_THREADS));
    obj.pushKV("localsolps"  ,     getlocalsolps(params, false));
    obj.pushKV("networksolps",     getnetworksolps(params, false));
    obj.pushKV("networkhashps",    getnetworksolps(params, false));
    obj.pushKV("pooledtx",         (uint64_t)mempool.size());
    obj.pushKV("testnet",          Params().TestnetToBeDeprecatedFieldRPC());
    obj.pushKV("chain",            Params().NetworkIDString());
#ifdef ENABLE_MINING
    obj.pushKV("generate",         getgenerate(params, false));
#endif
    return obj;
}


// NOTE: Unlike wallet RPCs (which use YEC values), mining RPCs follow GBT (BIP 22) in using yoshi amounts.
UniValue prioritisetransaction(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 3)
        throw std::runtime_error(
            "prioritisetransaction <txid> <priority delta> <fee delta>\n"
            "Accepts the transaction into mined blocks at a higher (or lower) priority\n"
            "\nArguments:\n"
            "1. \"txid\"       (string, required) The transaction id.\n"
            "2. priority_delta (numeric, optional) Fee-independent priority adjustment. Not supported, so must be zero or null.\n"
            "3. fee_delta      (numeric, required) The fee value (in " + MINOR_CURRENCY_UNIT + ") to add (or subtract, if negative).\n"
            "                  The modified fee is not actually paid, only the algorithm for selecting transactions into a block\n"
            "                  considers the transaction as it would have paid a higher (or lower) fee.\n"
            "\nResult\n"
            "true              (boolean) Returns true\n"
            "\nExamples:\n"
            + HelpExampleCli("prioritisetransaction", "\"txid\" 0.0 10000")
            + HelpExampleRpc("prioritisetransaction", "\"txid\", 0.0, 10000")
        );

    LOCK(cs_main);

    uint256 hash = ParseHashStr(params[0].get_str(), "txid");
    CAmount nAmount = params[2].get_int64();

    if (!(params[1].isNull() || params[1].get_real() == 0)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Priority is not supported, and adjustment thereof must be zero.");
    }

    mempool.PrioritiseTransaction(hash, params[0].get_str(), nAmount);
    return true;
}


// NOTE: Assumes a conclusive result; if result is inconclusive, it must be handled by caller
static UniValue BIP22ValidationResult(const CValidationState& state)
{
    if (state.IsValid())
        return NullUniValue;

    std::string strRejectReason = state.GetRejectReason();
    if (state.IsError())
        throw JSONRPCError(RPC_VERIFY_ERROR, strRejectReason);
    if (state.IsInvalid())
    {
        if (strRejectReason.empty())
            return "rejected";
        return strRejectReason;
    }
    // Should be impossible
    return "valid?";
}

/** The PQREADY coinbase rule as a pool reads it (doc/pqready.md, "RPC"): the step in force at nHeight (0: the
 *  old rule; 1: a post-quantum payout is spent without shielding; 2: a coinbase pays post-quantum addresses
 *  only) and the network's two heights, -1 for one that is not set. */
static UniValue PQCoinbaseInfo(const Consensus::Params& consensus, int nHeight)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("step", IsPQCoinbaseStep2Active(consensus, nHeight) ? 2 : IsPQCoinbaseStep1Active(consensus, nHeight) ? 1 : 0);
    o.pushKV("step1height", consensus.nPQCoinbaseHeight == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT ? -1 : consensus.nPQCoinbaseHeight);
    o.pushKV("step2height", consensus.nPQCoinbaseOnlyHeight == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT ? -1 : consensus.nPQCoinbaseOnlyHeight);
    return o;
}

UniValue getblocktemplate(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() > 1)
        throw runtime_error(
            "getblocktemplate ( \"jsonrequestobject\" )\n"
            "\nIf the request parameters include a 'mode' key, that is used to explicitly select between the default 'template' request or a 'proposal'.\n"
            "It returns data needed to construct a block to work on.\n"
            "See https://en.bitcoin.it/wiki/BIP_0022 for full specification.\n"

            "\nTo obtain information about founder's reward or funding stream\n"
            "amounts, use 'getblocksubsidy HEIGHT' passing in the height returned\n"
            "by this API.\n"

            "\nThe roots returned in 'defaultroots' are only valid if the block template is\n"
            "used unmodified. If any part of the block template marked as 'mutable' in the\n"
            "output is mutated, these roots may need to be recomputed. For more information\n"
            "on the derivation process, see ZIP 244.\n"

            "\nArguments:\n"
            "1. \"jsonrequestobject\"       (string, optional) A json object in the following spec\n"
            "     {\n"
            "       \"mode\":\"template,\"    (string, optional) This must be set to \"template\" or omitted\n"
            "       \"capabilities\":[      (array, optional) A list of strings\n"
            "           \"support\"         (string) client side supported feature, 'longpoll', 'coinbasetxn', 'coinbasevalue', 'proposal', 'serverlist', 'workid'\n"
            "           ,...\n"
            "         ],\n"
            "       \"longpollid\":\"id\"     (string, optional) id to wait for\n"
            "     }\n"
            "\n"

            "\nResult:\n"
            "{\n"
            "  \"version\" : n,                     (numeric) The block version\n"
            "  \"previousblockhash\" : \"xxxx\",      (string) The hash of current highest block\n"
            "  \"blockcommitmentshash\" : \"xxxx\",   (string) (DEPRECATED) The hash of the block commitments field in the block header\n"
            "  \"lightclientroothash\" : \"xxxx\",    (string) (DEPRECATED) The hash of the light client root field in the block header\n"
            "  \"finalsaplingroothash\" : \"xxxx\",   (string) (DEPRECATED) The hash of the light client root field in the block header\n"
            "  \"defaultroots\" : {                 (json object) root hashes that need to be recomputed if the transaction set is modified\n"
            "     \"merkleroot\" : \"xxxx\"           (string) The hash of the transactions in the block header\n"
            "     \"chainhistoryroot\" : \"xxxx\"     (string) The hash of the chain history\n"
            "     \"authdataroot\" : \"xxxx\"         (string) (From NU5) The hash of the authorizing data merkel tree\n"
            "     \"blockcommitmentshash\" : \"xxxx\" (string) (From NU5) The hash of the block commitments field in the block header\n"
            "  }\n"
            "  \"transactions\" : [                 (array) contents of non-coinbase transactions that should be included in the next block\n"
            "      {\n"
            "         \"data\" : \"xxxx\",            (string) transaction data encoded in hexadecimal (byte-for-byte)\n"
            "         \"hash\" : \"xxxx\",            (string) hash/id encoded in little-endian hexadecimal\n"
            "         \"depends\" : [               (array) array of numbers \n"
            "             n                       (numeric) transactions before this one (by 1-based index in 'transactions' list) that must be present in the final block if this one is\n"
            "             ,...\n"
            "         ],\n"
            "         \"fee\": n,                   (numeric) difference in value between transaction inputs and outputs (in " + MINOR_CURRENCY_UNIT + "); for coinbase transactions, this is a negative Number of the total collected block fees (i.e., not including the block subsidy); if key is not present, fee is unknown and clients MUST NOT assume there isn't one\n"
            "         \"sigops\" : n,               (numeric) total number of SigOps, as counted for purposes of block limits (including 20 policy sigops per OP_CHECKPQSIG); if key is not present, sigop count is unknown and clients MUST NOT assume there aren't any\n"
            "         \"required\" : true|false     (boolean) if provided and true, this transaction must be in the final block\n"
            "      }\n"
            "      ,...\n"
            "  ],\n"
//            "  \"coinbaseaux\" : {                  (json object) data that should be included in the coinbase's scriptSig content\n"
//            "      \"flags\" : \"flags\"            (string) \n"
//            "  },\n"
//            "  \"coinbasevalue\" : n,               (numeric) maximum allowable input to coinbase transaction, including the generation award and transaction fees (in " + MINOR_CURRENCY_UNIT + ")\n"
            "  \"coinbasetxn\" : { ... },           (json object) information for coinbase transaction\n"
            "  \"target\" : \"xxxx\",                 (string) The hash target\n"
            "  \"longpollid\" : \"str\",              (string) an id to include with a request to longpoll on an update to this template\n"
            "  \"mintime\" : xxx,                   (numeric) The minimum timestamp appropriate for next block time in seconds since epoch (Jan 1 1970 GMT)\n"
            "  \"mutable\" : [                      (array of string) list of ways the block template may be changed \n"
            "     \"value\"                         (string) A way the block template may be changed, e.g. 'time', 'transactions', 'prevblock'\n"
            "     ,...\n"
            "  ],\n"
            "  \"noncerange\" : \"00000000ffffffff\", (string) A range of valid nonces\n"
            "  \"sigoplimit\" : n,                  (numeric) limit of sigops in blocks\n"
            "  \"sizelimit\" : n,                   (numeric) limit of block size\n"
            "  \"curtime\" : ttt,                   (numeric) current timestamp in seconds since epoch (Jan 1 1970 GMT)\n"
            "  \"bits\" : \"xxx\",                    (string) compressed target of next block\n"
            "  \"height\" : n,                      (numeric) The height of the next block\n"
            "  \"pqcoinbase\" : {                   (json object) The post-quantum coinbase rule at that height; present only on a network that has a step 1 height\n"
            "    \"step\" : n,                      (numeric) 0: coinbase as before; 1: a coinbase output paying a post-quantum address is spent without being shielded; 2: a coinbase pays post-quantum addresses only\n"
            "    \"step1height\" : n,               (numeric) the height step 1 applies from, -1 if this network has none\n"
            "    \"step2height\" : n                (numeric) the height step 2 applies from, -1 if this network has none\n"
            "  }\n"
            "}\n"

            "\nExamples:\n"
            + HelpExampleCli("getblocktemplate", "")
            + HelpExampleRpc("getblocktemplate", "")
         );

    LOCK(cs_main);

    // The YED module is consensus at UPGRADE_VAULT (upgrade plan U-21): an index that cannot evaluate it
    // cannot build a valid template (-yellowbackrequirehealthy is retired; this is always on).
    if (yellowback::g_yellowback && !yellowback::g_yellowback->IsHealthy())
        throw JSONRPCError(RPC_VERIFY_REJECTED, "yellowback-unhealthy: " + yellowback::g_yellowback->UnhealthyReason() + "; restart with -reindex-yellowback");

    // Wallet or miner address is required because we support coinbasetxn
    if (GetArg("-mineraddress", "").empty()) {
#ifdef ENABLE_WALLET
        if (!pwalletMain) {
            throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Wallet disabled and -mineraddress not set");
        }
#else
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "ycashd compiled without wallet and -mineraddress not set");
#endif
    }

    std::string strMode = "template";
    UniValue lpval = NullUniValue;
    // TODO: Re-enable coinbasevalue once a specification has been written
    bool coinbasetxn = true;
    if (params.size() > 0)
    {
        const UniValue& oparam = params[0].get_obj();
        const UniValue& modeval = find_value(oparam, "mode");
        if (modeval.isStr())
            strMode = modeval.get_str();
        else if (modeval.isNull())
        {
            /* Do nothing */
        }
        else
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid mode");
        lpval = find_value(oparam, "longpollid");

        if (strMode == "proposal")
        {
            const UniValue& dataval = find_value(oparam, "data");
            if (!dataval.isStr())
                throw JSONRPCError(RPC_TYPE_ERROR, "Missing data String key for proposal");

            CBlock block;
            if (!DecodeHexBlk(block, dataval.get_str()))
                throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Block decode failed");

            uint256 hash = block.GetHash();
            BlockMap::iterator mi = mapBlockIndex.find(hash);
            if (mi != mapBlockIndex.end()) {
                CBlockIndex *pindex = mi->second;
                if (pindex->IsValid(BLOCK_VALID_CONSENSUS))
                    return "duplicate";
                if (pindex->nStatus & BLOCK_FAILED_MASK)
                    return "duplicate-invalid";
                return "duplicate-inconclusive";
            }

            // TestNewBlockAtTipValidity only supports blocks built on the current Tip
            if (block.hashPrevBlock != chainActive.Tip()->GetBlockHash())
                return "inconclusive-not-best-prevblk";

            CValidationState state;
            TestNewBlockAtTipValidity(state, Params(), block, false);
            return BIP22ValidationResult(state);
        }
    }

    if (strMode != "template")
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid mode");

    if (Params().NetworkIDString() != "regtest" && vNodes.empty())
        throw JSONRPCError(RPC_CLIENT_NOT_CONNECTED, "Ycash is not connected!");

    if (IsInitialBlockDownload(Params().GetConsensus()))
        throw JSONRPCError(RPC_CLIENT_IN_INITIAL_DOWNLOAD, "Ycash is downloading blocks...");

    std::optional<MinerAddress> maybeMinerAddress;
    GetMainSignals().AddressForMining(maybeMinerAddress);

    // Throw an error if no address valid for mining was provided.
    if (!(maybeMinerAddress.has_value() && std::visit(IsValidMinerAddress(), maybeMinerAddress.value()))) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "No miner address available (getblocktemplate requires a wallet or -mineraddress)");
    }
    auto minerAddress = maybeMinerAddress.value();

    static unsigned int nTransactionsUpdatedLast;
    static std::optional<CMutableTransaction> cached_next_cb_mtx;
    static int cached_next_cb_height;

    // Use the cached shielded coinbase only if the height hasn't changed.
    const int nHeight = chainActive.Tip()->nHeight;
    if (cached_next_cb_height != nHeight + 2) {
        cached_next_cb_mtx = nullopt;
    }

    std::optional<CMutableTransaction> next_cb_mtx(cached_next_cb_mtx);

    if (!lpval.isNull())
    {
        // Wait to respond until either the best block changes, OR some time passes and there are more transactions
        uint256 hashWatchedChain;
        std::chrono::steady_clock::time_point checktxtime;
        unsigned int nTransactionsUpdatedLastLP;

        if (lpval.isStr())
        {
            // Format: <hashBestChain><nTransactionsUpdatedLast>
            std::string lpstr = lpval.get_str();

            hashWatchedChain.SetHex(lpstr.substr(0, 64));
            nTransactionsUpdatedLastLP = atoi64(lpstr.substr(64));
        }
        else
        {
            // NOTE: Spec does not specify behaviour for non-string longpollid, but this makes testing easier
            hashWatchedChain = chainActive.Tip()->GetBlockHash();
            nTransactionsUpdatedLastLP = nTransactionsUpdatedLast;
        }

        // Release the main lock while waiting
        // Don't call chainActive->Tip() without holding cs_main
        LEAVE_CRITICAL_SECTION(cs_main);
        {
            checktxtime = std::chrono::steady_clock::now() + std::chrono::seconds(10);

            WAIT_LOCK(g_best_block_mutex, lock);
            while (g_best_block == hashWatchedChain && IsRPCRunning())
            {
                // Before waiting, generate the coinbase for the block following the next
                // block (since this is cpu-intensive), so that when next block arrives,
                // we can quickly respond with a template for following block.
                // Note that the time to create the coinbase tx here does not add to,
                // but instead is included in, the 10 second delay, since we're waiting
                // until an absolute time is reached.
                if (!cached_next_cb_mtx && IsShieldedMinerAddress(minerAddress)) {
                    cached_next_cb_height = nHeight + 2;
                    cached_next_cb_mtx = CreateCoinbaseTransaction(
                        Params(), CAmount{0}, minerAddress, cached_next_cb_height);
                    next_cb_mtx = cached_next_cb_mtx;
                }
                bool timedout = g_best_block_cv.wait_until(lock, checktxtime) == std::cv_status::timeout;

                // Optimization: even if timed out, a new block may have arrived
                // while waiting for cs_main; if so, don't discard next_cb_mtx.
                if (g_best_block != hashWatchedChain) break;

                // Timeout: Check transactions for update
                if (timedout && mempool.GetTransactionsUpdated() != nTransactionsUpdatedLastLP) {
                    // Create a non-empty block.
                    next_cb_mtx = nullopt;
                    break;
                }
                checktxtime += std::chrono::seconds(10);
            }
            if (g_best_block_height != nHeight + 1) {
                // Unexpected height (reorg or >1 blocks arrived while waiting) invalidates coinbase tx.
                next_cb_mtx = nullopt;
            }
        }
        ENTER_CRITICAL_SECTION(cs_main);

        if (!IsRPCRunning())
            throw JSONRPCError(RPC_CLIENT_NOT_CONNECTED, "Shutting down");
        // The tip may have moved under the wait: the mining address resolved before it is resolved again where
        // the next block cannot pay it (RefreshMinerAddress; step 2 of the PQREADY coinbase rule).
        RefreshMinerAddress(minerAddress, chainActive.Height() + 1, Params().GetConsensus());
        // TODO: Maybe recheck connections/IBD and (if something wrong) send an expires-immediately template to stop miners?
    }

    // Update block
    static CBlockIndex* pindexPrev;
    static int64_t nStart;
    static CBlockTemplate* pblocktemplate;
    // D-U6: a new or cleared pool quote (yed_setquote) rebuilds the cached template at once.
    static uint64_t nQuoteGenerationLast = 0;
    const uint64_t nQuoteGeneration = yellowback::g_yellowback ? yellowback::g_yellowback->QuoteGeneration() : 0;
    if (!lpval.isNull() || pindexPrev != chainActive.Tip() || nQuoteGeneration != nQuoteGenerationLast ||
        (mempool.GetTransactionsUpdated() != nTransactionsUpdatedLast && GetTime() - nStart > 5))
    {
        // Clear pindexPrev so future calls make a new block, despite any failures from here on
        pindexPrev = nullptr;

        nTransactionsUpdatedLast = mempool.GetTransactionsUpdated();
        nQuoteGenerationLast = nQuoteGeneration;

        // If we're going to use the precomputed coinbase (empty block) and there are
        // transactions waiting in the mempool, make sure that on the next call to this
        // RPC, we consider the transaction count to have changed so we return a new
        // template (that includes these transactions) so they don't get stuck.
        if (next_cb_mtx && mempool.size() > 0) nTransactionsUpdatedLast = 0;

        CBlockIndex* pindexPrevNew = chainActive.Tip();
        nStart = GetTime();

        // Create new block
        if(pblocktemplate)
        {
            delete pblocktemplate;
            pblocktemplate = nullptr;
        }

        // Throw an error if no address valid for mining was provided.
        if (!std::visit(IsValidMinerAddress(), minerAddress)) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "No miner address available (mining requires a wallet or -mineraddress)");
        }

        pblocktemplate = BlockAssembler(Params()).CreateNewBlock(minerAddress, next_cb_mtx);
        if (!pblocktemplate)
            throw JSONRPCError(RPC_OUT_OF_MEMORY, "Out of memory");

        // Mark script as important because it was used at least for one coinbase output
        std::visit(KeepMinerAddress(), minerAddress);

        // Need to update only after we know CreateNewBlock succeeded
        pindexPrev = pindexPrevNew;
    }
    CBlock* pblock = &pblocktemplate->block; // pointer for convenience

    const Consensus::Params& consensus = Params().GetConsensus();

    // Update nTime
    UpdateTime(pblock, consensus, pindexPrev);
    pblock->nNonce = uint256();

    UniValue aCaps(UniValue::VARR); aCaps.push_back("proposal");

    UniValue txCoinbase = NullUniValue;
    UniValue transactions(UniValue::VARR);
    map<uint256, int64_t> setTxIndex;
    int i = 0;
    for (const CTransaction& tx : pblock->vtx) {
        uint256 txHash = tx.GetHash();
        setTxIndex[txHash] = i++;

        if (tx.IsCoinBase() && !coinbasetxn)
            continue;

        UniValue entry(UniValue::VOBJ);

        entry.pushKV("data", EncodeHexTx(tx));
        // Yugen (spec 0.5.1 §15.1, §16.2): the proofs the transaction commits to, block sidecar data.
        if (tx.IsYugenBundle()) {
            if (auto proofs = yugen::GetProofs(tx.GetHash())) {
                UniValue ps(UniValue::VARR);
                for (const auto& p : *proofs) ps.push_back(HexStr(p));
                entry.pushKV("proofs", ps);
                entry.pushKV("weight", (int64_t)(::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION) + yugen::TxProofBytes(tx)));
            }
        }

        entry.pushKV("hash", txHash.GetHex());
        entry.pushKV("authdigest", tx.GetAuthDigest().GetHex());

        UniValue deps(UniValue::VARR);
        deps.reserve(tx.vin.size());
        for (const CTxIn &in : tx.vin)
        {
            if (setTxIndex.count(in.prevout.hash))
                deps.push_back(setTxIndex[in.prevout.hash]);
        }
        entry.pushKV("depends", std::move(deps));

        int index_in_template = i - 1;
        entry.pushKV("fee", pblocktemplate->vTxFees[index_in_template]);
        entry.pushKV("sigops", pblocktemplate->vTxSigOps[index_in_template]);

        if (tx.IsCoinBase()) {
            // Show founders' / YDF reward if it is required at this height.
            auto nextHeight = pindexPrev->nHeight+1;
            CAmount nBlockSubsidy = consensus.GetBlockSubsidy(nextHeight);
            if (!consensus.NetworkUpgradeActive(nextHeight, Consensus::UPGRADE_YCASH)) {
                if (nextHeight > 0 && nextHeight <= consensus.GetLastFoundersRewardBlockHeight(nextHeight)) {
                    entry.pushKV("foundersreward", nBlockSubsidy / 5);
                }
            } else if (nextHeight < Params().GetYdfMandateEndHeight()) {
                entry.pushKV("foundersreward", nBlockSubsidy / 20);
            }
            entry.pushKV("required", true);
            txCoinbase = std::move(entry);
        } else {
            transactions.push_back(std::move(entry));
        }
    }

    UniValue aux(UniValue::VOBJ);
    const CScript auxFlags = yellowback::g_yellowback ? yellowback::CoinbaseFlagsOf(pblock->vtx[0].vin[0].scriptSig) : COINBASE_FLAGS;
    aux.pushKV("flags", HexStr(auxFlags.begin(), auxFlags.end()));

    arith_uint256 hashTarget = arith_uint256().SetCompact(pblock->nBits);

    static UniValue aMutable(UniValue::VARR);
    if (aMutable.empty())
    {
        aMutable.push_back("time");
        aMutable.push_back("transactions");
        aMutable.push_back("prevblock");
        if (yellowback::g_yellowback) aMutable.push_back("coinbase/append");
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("capabilities", aCaps);
    result.pushKV("version", pblock->nVersion);
    result.pushKV("previousblockhash", pblock->hashPrevBlock.GetHex());
    // The following 3 are deprecated; remove in a future release.
    if (fEnableGbtOldHashes) {
        result.pushKV("blockcommitmentshash", pblock->hashBlockCommitments.GetHex());
        result.pushKV("lightclientroothash", pblock->hashBlockCommitments.GetHex());
        result.pushKV("finalsaplingroothash", pblock->hashBlockCommitments.GetHex());
    }
    {
        // These are items in the result object that are valid only if the
        // block template returned by this RPC is used unmodified. Otherwise,
        // these values must be recomputed.
        UniValue defaults(UniValue::VOBJ);
        defaults.pushKV("merkleroot", BlockMerkleRoot(*pblock).GetHex());
        defaults.pushKV("chainhistoryroot", pblocktemplate->hashChainHistoryRoot.GetHex());
        if (consensus.NetworkUpgradeActive(pindexPrev->nHeight+1, Consensus::UPGRADE_NU5)) {
            defaults.pushKV("authdataroot", pblocktemplate->hashAuthDataRoot.GetHex());
            defaults.pushKV("blockcommitmentshash", pblock->hashBlockCommitments.GetHex());
        }
        result.pushKV("defaultroots", defaults);
    }
    result.pushKV("transactions", transactions);
    if (coinbasetxn) {
        assert(txCoinbase.isObject());
        result.pushKV("coinbasetxn", txCoinbase);
        if (yellowback::g_yellowback) result.pushKV("coinbaseaux", aux);
    } else {
        result.pushKV("coinbaseaux", aux);
        result.pushKV("coinbasevalue", (int64_t)pblock->vtx[0].vout[0].nValue);
    }
    result.pushKV("longpollid", chainActive.Tip()->GetBlockHash().GetHex() + i64tostr(nTransactionsUpdatedLast));
    result.pushKV("target", hashTarget.GetHex());
    result.pushKV("mintime", (int64_t)pindexPrev->GetMedianTimePast()+1);
    result.pushKV("mutable", aMutable);
    result.pushKV("noncerange", "00000000ffffffff");
    result.pushKV("sigoplimit", (int64_t)MAX_BLOCK_SIGOPS);
    result.pushKV("sizelimit", (int64_t)MAX_BLOCK_SIZE);
    if (Params().GetConsensus().NetworkUpgradeActive(pindexPrev->nHeight + 1, Consensus::UPGRADE_YUGEN))
        result.pushKV("weightlimit", (int64_t)yugen::BLOCK_WEIGHT_MAX);
    result.pushKV("curtime", pblock->GetBlockTime());
    result.pushKV("bits", strprintf("%08x", pblock->nBits));
    result.pushKV("height", (int64_t)(pindexPrev->nHeight+1));
    if (yellowback::g_yellowback) result.pushKV("yellowback", yellowback::g_yellowback->TemplateInfo(GetTime(), pblock->vtx[0].vin[0].scriptSig));
    // Only on a network that has the rule (a step 1 height): elsewhere the template's key set is the stock one.
    if (consensus.nPQCoinbaseHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT)
        result.pushKV("pqcoinbase", PQCoinbaseInfo(consensus, pindexPrev->nHeight + 1));

    return result;
}

class submitblock_StateCatcher : public CValidationInterface
{
public:
    uint256 hash;
    bool found;
    CValidationState state;

    submitblock_StateCatcher(const uint256 &hashIn) : hash(hashIn), found(false), state() {};

protected:
    virtual void BlockChecked(const CBlock& block, const CValidationState& stateIn) {
        if (block.GetHash() != hash)
            return;
        found = true;
        state = stateIn;
    };
};

UniValue submitblock(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "submitblock \"hexdata\" ( \"jsonparametersobject\" )\n"
            "\nAttempts to submit new block to network.\n"
            "The 'jsonparametersobject' parameter is currently ignored.\n"
            "See https://en.bitcoin.it/wiki/BIP_0022 for full specification.\n"

            "\nArguments\n"
            "1. \"hexdata\"    (string, required) the hex-encoded block data to submit\n"
            "2. \"jsonparametersobject\"     (string, optional) object of optional parameters\n"
            "    {\n"
            "      \"workid\" : \"id\"    (string, optional) if the server provided a workid, it MUST be included with submissions\n"
            "    }\n"
            "\nResult:\n"
            "\"duplicate\" - node already has valid copy of block\n"
            "\"duplicate-invalid\" - node already has block, but it is invalid\n"
            "\"duplicate-inconclusive\" - node already has block but has not validated it\n"
            "\"inconclusive\" - node has not validated the block, it may not be on the node's current best chain\n"
            "\"rejected\" - block was rejected as invalid\n"
            "For more information on submitblock parameters and results, see: https://github.com/bitcoin/bips/blob/master/bip-0022.mediawiki#block-submission\n"
            "\nExamples:\n"
            + HelpExampleCli("submitblock", "\"mydata\"")
            + HelpExampleRpc("submitblock", "\"mydata\"")
        );

    CBlock block;
    if (!DecodeHexBlk(block, params[0].get_str()))
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Block decode failed");

    uint256 hash = block.GetHash();
    bool fBlockPresent = false;
    {
        LOCK(cs_main);
        BlockMap::iterator mi = mapBlockIndex.find(hash);
        if (mi != mapBlockIndex.end()) {
            CBlockIndex *pindex = mi->second;
            if (pindex->IsValid(BLOCK_VALID_CONSENSUS))
                return "duplicate";
            if (pindex->nStatus & BLOCK_FAILED_MASK)
                return "duplicate-invalid";
            // Otherwise, we might only have the header - process the block before returning
            fBlockPresent = true;
        }
    }

    CValidationState state;
    submitblock_StateCatcher sc(block.GetHash());
    RegisterValidationInterface(&sc);
    bool fAccepted = ProcessNewBlock(state, Params(), NULL, &block, true, NULL);
    UnregisterValidationInterface(&sc);
    if (fBlockPresent)
    {
        if (fAccepted && !sc.found)
            return "duplicate-inconclusive";
        return "duplicate";
    }
    if (fAccepted)
    {
        if (!sc.found)
            return "inconclusive";
        state = sc.state;
    }
    return BIP22ValidationResult(state);
}

UniValue getblocksubsidy(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() > 1)
        throw runtime_error(
            "getblocksubsidy height\n"
            "\nReturns block subsidy reward, taking into account the mining slow start and the founders reward, of block at index provided.\n"
            "\nArguments:\n"
            "1. height         (numeric, optional) The block height.  If not provided, defaults to the current height of the chain.\n"
            "\nResult:\n"
            "{\n"
            "  \"miner\" : x.xxx,              (numeric) The mining reward amount in " + CURRENCY_UNIT + ".\n"
            "  \"founders\" : x.xxx,           (numeric) The founders' reward amount in " + CURRENCY_UNIT + " (during the Ycash Development Fund mandate the required 5%; after it the share this node's -ydf setting donates, default 0).\n"
            "  \"totalblocksubsidy\" : x.xxx,  (numeric) The total value of the block subsidy in " + CURRENCY_UNIT + ".\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("getblocksubsidy", "1000")
            + HelpExampleRpc("getblocksubsidy", "1000")
        );

    LOCK(cs_main);
    int nHeight = (params.size()==1) ? params[0].get_int() : chainActive.Height();
    if (nHeight < 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Block height out of range");

    const Consensus::Params& consensus = Params().GetConsensus();
    CAmount nBlockSubsidy = consensus.GetBlockSubsidy(nHeight);
    CAmount nFoundersReward = 0;

    UniValue result(UniValue::VOBJ);
    if (!consensus.NetworkUpgradeActive(nHeight, Consensus::UPGRADE_YCASH)) {
        // Pre-Ycash-fork: inherited Zcash 20% founders reward, if within
        // the founders schedule.
        if (nHeight > 0 && nHeight <= consensus.GetLastFoundersRewardBlockHeight(nHeight)) {
            nFoundersReward = nBlockSubsidy / 5; // 20% to Zcash founders multisig
        }
    } else if (nHeight < Params().GetYdfMandateEndHeight()) {
        // Post-Ycash-fork, pre-mandate-end: 5% YDF.
        nFoundersReward = nBlockSubsidy / 20;
    } else {
        // Post-mandate: optional YDF, the miner's -ydf=<n> percent of the
        // subsidy (0..100, default 0). The RPC reports the
        // configured value so external callers see what this node would
        // include in a coinbase template.
        unsigned int nYdfFeePercentage =
            GetArg("-ydf", DEFAULT_YDF_FEE_PERCENTAGE);
        nFoundersReward = nBlockSubsidy * nYdfFeePercentage / 100;
        // From step 2 of the PQREADY coinbase rule the node's coinbase leaves the output out (miner.cpp).
        if (IsPQCoinbaseStep2Active(consensus, nHeight) && !IsPQCoinbaseScript(consensus, nHeight, Params().GetFoundersRewardScriptAtHeight(nHeight)))
            nFoundersReward = 0;
    }
    CAmount nMinerReward = nBlockSubsidy - nFoundersReward;
    result.pushKV("miner", ValueFromAmount(nMinerReward));
    result.pushKV("founders", ValueFromAmount(nFoundersReward));
    result.pushKV("totalblocksubsidy", ValueFromAmount(nBlockSubsidy));
    return result;
}

/** The serialized size of a block header of this network at nHeight: 140 bytes and the Equihash solution with its length prefix. */
static uint64_t BlockHeaderSizeAtHeight(const CChainParams& chainparams, int nHeight)
{
    const uint64_t n = chainparams.EquihashN(nHeight);
    const uint64_t k = chainparams.EquihashK(nHeight);
    const uint64_t nSolutionSize = (uint64_t(1) << k) * (n / (k + 1) + 1) / 8;
    return 140 + GetSizeOfCompactSize(nSolutionSize) + nSolutionSize;
}

static bool IsHash64(const UniValue& v)
{
    return v.isStr() && v.get_str().size() == 64 && IsHex(v.get_str());
}

UniValue getcoinbasetemplatefor(const UniValue& params, bool fHelp)
{
    if (fHelp || params.size() != 2)
        throw runtime_error(
            "getcoinbasetemplatefor \"address\" {\"previousblockhash\":\"hex\",\"txids\":[\"hex\",...]}\n"
            "\nReturns a complete coinbase transaction that pays \"address\" for the block template the caller names.\n"
            "A pool calls it once per miner and template and pairs the answer with the header fields and the\n"
            "transactions of the getblocktemplate reply it holds; getblocktemplate and submitblock are unchanged.\n"
            "The node keeps nothing between calls. There is no amount argument: the node derives the amount itself, the\n"
            "block subsidy plus the fee of every named transaction (from its own mempool), less the development-fund\n"
            "output this node's own coinbase carries at that height (required during the mandate; afterwards the -ydf\n"
            "share, 0 by default).\n"
            "Needs neither a wallet nor -mineraddress.\n"

            "\nArguments:\n"
            "1. \"address\"      (string, required) The payout address: transparent (P2PKH or P2SH), Sapling, or a\n"
            "                    post-quantum YEC address. A Sapling address needs Heartwood active at the next height,\n"
            "                    a post-quantum one the PQREADY upgrade (and its signature scheme active there). From the\n"
            "                    post-quantum-only coinbase height (step 2, \"pqcoinbase\" below) only a post-quantum one.\n"
            "2. template        (json object, required) Exactly these two keys; any other key is refused.\n"
            "     {\n"
            "       \"previousblockhash\" : \"hex\",   (string, required) previousblockhash of the getblocktemplate reply\n"
            "       \"txids\" : [\"hex\", ...]         (array, required) the hash of every entry of that reply's transactions, in order (at most 50000)\n"
            "     }\n"

            "\nResult:\n"
            "{\n"
            "  \"data\" : \"hex\",               (string) the serialized coinbase transaction, complete and valid as returned\n"
            "  \"hash\" : \"hex\",               (string) its transaction id\n"
            "  \"height\" : n,                 (numeric) the height the coinbase is for: the tip's height plus one\n"
            "  \"previousblockhash\" : \"hex\",  (string) echo of the request\n"
            "  \"addresstype\" : \"type\",       (string) \"p2pkh\", \"p2sh\", \"sapling\" or \"pq\"\n"
            "  \"subsidy\" : n,                (numeric) the block subsidy at height, in " + MINOR_CURRENCY_UNIT + "\n"
            "  \"fund\" : n,                   (numeric) the value of the coinbase's development-fund output, whichever rule put it there;\n"
            "                                0 exactly when the coinbase has no such output\n"
            "  \"fundrule\" : \"rule\",          (string) \"mandated\" (consensus requires the output at height: subsidy / 20), \"optional\" (the mandate\n"
            "                                has ended and this node's -ydf is above 0: that share of the subsidy) or \"none\"\n"
            "  \"fees\" : n,                   (numeric) the sum of the fees of the named transactions\n"
            "  \"amount\" : n,                 (numeric) what the address receives: subsidy - fund + fees - yugenrun - yugenwithheld, under every fundrule\n"
            "  \"yugenrun\" : n,               (numeric) the total of the Yugen record run, the coinbase's last outputs (provers' pay); 0 before Yugen\n"
            "  \"yugenwithheld\" : n,          (numeric) the Yugen fees no coinbase output may claim: those of the bundled transfers the block skips\n"
            "  \"txcount\" : n,                (numeric) the number of transaction ids the amount was derived from\n"
            "  \"flags\" : \"hex\",              (string) the scriptSig bytes after <height> OP_0 (the Yellowback quote tag, or empty), as getblocktemplate's coinbaseaux.flags\n"
            "  \"sigops\" : n,                 (numeric) the coinbase's legacy signature-operation count\n"
            "  \"pqcoinbase\" : {\"step\" : n, \"step1height\" : n, \"step2height\" : n}   (json object) the post-quantum coinbase rule at height, as in getblocktemplate (present only on a network that has a step 1 height)\n"
            "}\n"
            "\nFrom step 2 of the post-quantum coinbase rule (pqcoinbase.step2height) only a post-quantum address is paid: any other\n"
            "kind is refused with \"Address type cannot receive a coinbase at height ...\", the coinbase carries no development-fund\n"
            "output, and \"pq-coinbase-record-run-not-pq: ...\" means a named Yugen bundle pays a prover at a script that is not post-quantum.\n"
            "At any step a post-quantum address whose signature scheme is not active at the height is refused (\"... pq (the address's\n"
            "signature scheme is not active at that height)\"), and from step 1 \"pq-coinbase-record-run-scheme-inactive: ...\" means a named\n"
            "Yugen bundle pays a prover at such a script.\n"
            "\nA reference that no longer holds is refused with \"template-stale: ...\" (the tip moved, or a named\n"
            "transaction left the mempool): fetch getblocktemplate again. \"coinbase-does-not-fit: ...\" means the block\n"
            "of the named transactions has no room for this coinbase. \"yugen-template-trial-failed: <reason>\" (past Yugen's\n"
            "activation) means the named Yugen transactions fail as one block at height (a refused transfer, a helper fault or\n"
            "timeout, a state error): no coinbase over them is valid; getblocktemplate leaves them out, so ask with the next template.\n"
            "\"fees\" is the named transactions' full mempool fees; the coinbase's value is subsidy + fees - yugenwithheld.\n"
            "getblocktemplate reports each bundle's fee and its coinbasetxn fee without the skipped transfers' fees, so the\n"
            "sum of its transaction fees is fees - yugenwithheld. The Yugen transactions are tried in the order of \"txids\"\n"
            "and their skips (so yugenrun and yugenwithheld) depend on it: the block must keep that order.\n"
            "\"coinbase-amount-negative: ...\" means the record run and the withheld fees exceed the named transactions' fees.\n"

            "\nExamples:\n"
            + HelpExampleCli("getcoinbasetemplatefor", "\"address\" '{\"previousblockhash\":\"hash\",\"txids\":[\"txid\"]}'")
            + HelpExampleRpc("getcoinbasetemplatefor", "\"address\", {\"previousblockhash\":\"hash\",\"txids\":[\"txid\"]}")
        );

    // ---- 1. Parse (no lock). Shape errors first, then the address. ----
    const UniValue& tmpl = params[1];
    if (!tmpl.isObject() || tmpl.size() != 2 || !tmpl.exists("previousblockhash") || !tmpl.exists("txids"))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "template must be an object with exactly the keys previousblockhash and txids");
    const UniValue& prevValue = find_value(tmpl, "previousblockhash");
    if (!IsHash64(prevValue))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "previousblockhash must be 64 hex characters");
    const uint256 hashPrevBlock = uint256S(prevValue.get_str());
    const UniValue& txidsValue = find_value(tmpl, "txids");
    if (!txidsValue.isArray())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "txids must be an array of strings of 64 hex characters");
    for (size_t i = 0; i < txidsValue.size(); i++) {
        if (!IsHash64(txidsValue[i]))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "txids must be an array of strings of 64 hex characters");
    }
    if (txidsValue.size() > 50000)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "txids has more than 50000 entries");
    std::vector<uint256> vTxids;
    vTxids.reserve(txidsValue.size());
    for (size_t i = 0; i < txidsValue.size(); i++)
        vTxids.push_back(uint256S(txidsValue[i].get_str()));

    // The payout address: what the coinbase builder is given (a script or a Sapling address) and the kind's name.
    const CChainParams& chainparams = Params();
    const Consensus::Params& consensus = chainparams.GetConsensus();
    std::optional<MinerAddress> minerAddress;
    std::string strAddressType;
    {
        if (!params[0].isStr())
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
        KeyIO keyIO(chainparams);
        const CTxDestination dest = keyIO.DecodeDestination(params[0].get_str());
        if (std::holds_alternative<CPQMultisigID>(dest))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "a multisig address cannot receive a coinbase");
        if (IsValidDestination(dest)) {
            strAddressType = std::holds_alternative<CKeyID>(dest) ? "p2pkh" : std::holds_alternative<CScriptID>(dest) ? "p2sh" : "pq";
            boost::shared_ptr<CReserveScript> payoutScript(new CReserveScript());
            payoutScript->reserveScript = GetScriptForDestination(dest);
            minerAddress = MinerAddress(payoutScript);
        } else {
            const std::optional<libzcash::PaymentAddress> zaddr = keyIO.DecodePaymentAddress(params[0].get_str());
            if (!zaddr.has_value()) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
            } else if (const libzcash::SaplingPaymentAddress* sapling = std::get_if<libzcash::SaplingPaymentAddress>(&zaddr.value())) {
                strAddressType = "sapling";
                minerAddress = MinerAddress(*sapling);
            } else if (std::holds_alternative<libzcash::SproutPaymentAddress>(zaddr.value())) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Address type cannot receive a coinbase: sprout");
            } else if (std::holds_alternative<libzcash::UnifiedAddress>(zaddr.value())) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Address type cannot receive a coinbase: unified");
            } else {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address");
            }
        }
    }

    // ---- 2. Refuse as getblocktemplate does. ----
    if (chainparams.NetworkIDString() != "regtest" && vNodes.empty())
        throw JSONRPCError(RPC_CLIENT_NOT_CONNECTED, "Ycash is not connected!");

    if (IsInitialBlockDownload(consensus))
        throw JSONRPCError(RPC_CLIENT_IN_INITIAL_DOWNLOAD, "Ycash is downloading blocks...");

    // ---- 3. Under cs_main and mempool.cs, read only. Nothing of getblocktemplate's is read or written. ----
    int nHeight;
    CAmount nFees = 0;
    uint64_t nTxsSize = 0;
    uint64_t nTxsSigOps = 0;
    CScript coinbaseFlags;
    yugen::CoinbaseTail yugenTail;
    {
        LOCK2(cs_main, mempool.cs);

        if (yellowback::g_yellowback && !yellowback::g_yellowback->IsHealthy())
            throw JSONRPCError(RPC_VERIFY_REJECTED, "yellowback-unhealthy: " + yellowback::g_yellowback->UnhealthyReason() + "; restart with -reindex-yellowback");

        const CBlockIndex* pindexPrev = chainActive.Tip();
        if (pindexPrev == nullptr || pindexPrev->GetBlockHash() != hashPrevBlock)
            throw JSONRPCError(RPC_MISC_ERROR, "template-stale: previousblockhash is not the tip");
        nHeight = pindexPrev->nHeight + 1;

        if ((strAddressType == "pq" && !consensus.NetworkUpgradeActive(nHeight, Consensus::UPGRADE_PQREADY)) ||
            (strAddressType == "sapling" && !consensus.NetworkUpgradeActive(nHeight, Consensus::UPGRADE_HEARTWOOD)))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Address type cannot receive a coinbase at height %d: %s", nHeight, strAddressType));
        // The PQREADY coinbase rule, step 2: a coinbase pays post-quantum addresses only.
        if (IsPQCoinbaseStep2Active(consensus, nHeight) && strAddressType != "pq")
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Address type cannot receive a coinbase at height %d: %s (a coinbase pays post-quantum addresses only from height %d)", nHeight, strAddressType, consensus.nPQCoinbaseOnlyHeight));
        // A post-quantum address of a scheme that is not active at nHeight: from step 1 consensus refuses the
        // output (bad-cb-pq-scheme-inactive); before it the coin could not be spent until the scheme is admitted.
        if (strAddressType == "pq" &&
            IsPQCoinbaseSchemeUnusable(consensus, nHeight, std::get<boost::shared_ptr<CReserveScript>>(minerAddress.value())->reserveScript))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Address type cannot receive a coinbase at height %d: pq (the address's signature scheme is not active at that height)", nHeight));

        // From NU5 the header commits to the coinbase (hashBlockCommitments), so a coinbase cannot be paired
        // with another template's header fields. No Ycash network activates NU5.
        if (consensus.NetworkUpgradeActive(nHeight, Consensus::UPGRADE_NU5))
            throw JSONRPCError(RPC_MISC_ERROR, strprintf("unsupported: the header commits to the coinbase at height %d", nHeight));

        // The fee of every named transaction, from this node's mempool: the number getblocktemplate prints per
        // transaction and consensus sums into the coinbase limit. Signature operations as ConnectBlock counts them:
        // legacy plus P2SH, over the chain and the mempool. Not the mempool entry's count, which adds the policy's
        // 20 per OP_CHECKPQSIG (AcceptToMemoryPool); consensus does not count those.
        CCoinsViewMemPool viewMemPool(pcoinsTip, mempool);
        CCoinsViewCache view(&viewMemPool);
        std::set<uint256> setSeen;
        std::vector<CTransaction> yugenTxs;
        for (const uint256& txid : vTxids) {
            CTxMemPool::indexed_transaction_set::const_iterator it = mempool.mapTx.find(txid);
            if (it == mempool.mapTx.end() || !view.HaveInputs(it->GetTx()))
                throw JSONRPCError(RPC_MISC_ERROR, "template-stale: transaction is not in the mempool: " + txid.GetHex());
            if (!setSeen.insert(txid).second)
                throw JSONRPCError(RPC_INVALID_PARAMETER, "txids names a transaction twice: " + txid.GetHex());
            nFees += it->GetFee();
            if (it->GetTx().IsYugen()) yugenTxs.push_back(it->GetTx());
            nTxsSize += it->GetTxSize();
            nTxsSigOps += GetLegacySigOpCount(it->GetTx()) + GetP2SHSigOpCount(it->GetTx(), view);
        }

        // Yugen: the record run the block owes its bundles' provers (spec 0.5.1 §13.3.12).
        // and the skipped bundled transfers' fees, which no coinbase output may claim.
        yugenTail = yugen::TemplateCoinbaseTail(yugenTxs, nHeight, chainparams);
        // No coinbase over these transactions is valid (getblocktemplate leaves them out).
        if (!yugenTail.ok)
            throw JSONRPCError(RPC_MISC_ERROR, "yugen-template-trial-failed: " + yugenTail.reason);
        // The PQREADY coinbase rule, step 2: the record run is coinbase outputs, so no coinbase over a bundle that
        // pays a prover at another kind of script is valid (getblocktemplate leaves such a bundle out). From step 1
        // the same for a prover's script whose scheme is not active (yugen::RecordRunCoinbaseRefusal).
        const std::string runRefusal = yugen::RecordRunCoinbaseRefusal(yugenTail.run, nHeight, consensus);
        if (runRefusal == "pq-coinbase-record-run-not-pq")
            throw JSONRPCError(RPC_MISC_ERROR, runRefusal + ": a named Yugen bundle pays a prover at a script that is not post-quantum");
        if (!runRefusal.empty())
            throw JSONRPCError(RPC_MISC_ERROR, runRefusal + ": a named Yugen bundle pays a prover at a post-quantum script whose scheme is not active");

        // The tag a coinbase built now carries: what CreateNewBlock would write, read into a local.
        if (yellowback::g_yellowback)
            coinbaseFlags = yellowback::policy::TagScript(*yellowback::g_yellowback);
    }

    // ---- 4. No lock held: build the coinbase with the node's own builder (for a Sapling address, the proof). ----
    // A coinbase never pays a negative amount: refused before the builder is asked for one.
    {
        CAmount nOwed = yugenTail.withheldFees;
        for (const auto& r : yugenTail.run) nOwed += r.first;
        if (yugenTail.withheldFees < 0 || nOwed < 0 || nOwed > nFees)
            throw JSONRPCError(RPC_MISC_ERROR, "coinbase-amount-negative: the Yugen record run and withheld fees exceed the fees");
    }
    CMutableTransaction mtx;
    try {
        mtx = CreateCoinbaseTransaction(chainparams, nFees - yugenTail.withheldFees, minerAddress.value(), nHeight, coinbaseFlags, yugenTail.run);
    } catch (const std::exception& e) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, std::string("coinbase construction failed: ") + e.what());
    }
    const CTransaction txCoinbase(mtx);

    // What the address receives, read back from the built transaction, and the development-fund output beside
    // it. The two must add up to the subsidy plus the fees: the builder is never trusted to have paid less.
    const CAmount nSubsidy = consensus.GetBlockSubsidy(nHeight);
    const bool fSapling = strAddressType == "sapling";
    if (fSapling ? (txCoinbase.GetSaplingOutputsCount() != 1) : (txCoinbase.vout.empty() || txCoinbase.GetSaplingOutputsCount() != 0))
        throw JSONRPCError(RPC_INTERNAL_ERROR, "coinbase construction failed: unexpected outputs");
    // The Yugen record run (the coinbase's last outputs) is not the fund.
    const size_t nTail = yugenTail.run.size();
    CAmount nRun = 0;
    for (const auto& r : yugenTail.run) nRun += r.first;
    if (txCoinbase.vout.size() < nTail + (fSapling ? 0 : 1))
        throw JSONRPCError(RPC_INTERNAL_ERROR, "coinbase construction failed: unexpected outputs");
    const CAmount nAmount = fSapling ? -txCoinbase.GetValueBalanceSapling() : txCoinbase.vout[0].nValue;
    CAmount nFund = 0;
    for (size_t i = fSapling ? 0 : 1; i + nTail < txCoinbase.vout.size(); i++)
        nFund += txCoinbase.vout[i].nValue;
    if (nAmount < 0)
        throw JSONRPCError(RPC_MISC_ERROR, "coinbase-amount-negative: the Yugen record run and withheld fees exceed the subsidy and the fees");
    if (nAmount != nSubsidy - nFund + nFees - yugenTail.withheldFees - nRun || nFund < 0 || nFund > nSubsidy)
        throw JSONRPCError(RPC_INTERNAL_ERROR, "coinbase construction failed: outputs do not add up to subsidy plus fees");

    // Why the fund output is there: consensus requires it at this height (the founders' reward before the Ycash
    // upgrade, the development fund's mandate after it), or the node's own -ydf added it, as in its stock coinbase.
    const bool fFundMandated = consensus.NetworkUpgradeActive(nHeight, Consensus::UPGRADE_YCASH)
        ? nHeight < chainparams.GetYdfMandateEndHeight()
        : nHeight <= consensus.GetLastFoundersRewardBlockHeight(nHeight);
    const std::string strFundRule = nFund == 0 ? "none" : fFundMandated ? "mandated" : "optional";

    // ---- 5. The block of a header, this coinbase and the named transactions must respect the limits. ----
    const unsigned int nCoinbaseSigOps = GetLegacySigOpCount(txCoinbase);
    const uint64_t nBlockSize = BlockHeaderSizeAtHeight(chainparams, nHeight) + GetSizeOfCompactSize(vTxids.size() + 1) +
                                ::GetSerializeSize(txCoinbase, SER_NETWORK, PROTOCOL_VERSION) + nTxsSize;
    if (nBlockSize > MAX_BLOCK_SIZE)
        throw JSONRPCError(RPC_MISC_ERROR, strprintf("coinbase-does-not-fit: block size %u exceeds %u", nBlockSize, MAX_BLOCK_SIZE));
    if (nTxsSigOps + nCoinbaseSigOps > MAX_BLOCK_SIGOPS)
        throw JSONRPCError(RPC_MISC_ERROR, strprintf("coinbase-does-not-fit: sigops %u exceed %u", nTxsSigOps + nCoinbaseSigOps, MAX_BLOCK_SIGOPS));

    // ---- 6. The tip must still be the one the coinbase was built for. ----
    {
        LOCK(cs_main);
        if (chainActive.Tip() == nullptr || chainActive.Tip()->GetBlockHash() != hashPrevBlock)
            throw JSONRPCError(RPC_MISC_ERROR, "template-stale: previousblockhash is not the tip");
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("data", EncodeHexTx(txCoinbase));
    result.pushKV("hash", txCoinbase.GetHash().GetHex());
    result.pushKV("height", nHeight);
    result.pushKV("previousblockhash", hashPrevBlock.GetHex());
    result.pushKV("addresstype", strAddressType);
    result.pushKV("subsidy", (int64_t)nSubsidy);
    result.pushKV("fund", (int64_t)nFund);
    result.pushKV("fundrule", strFundRule);
    result.pushKV("fees", (int64_t)nFees);
    result.pushKV("amount", (int64_t)nAmount);
    // Yugen: the record run's total, and the fees no output claims (the skipped bundled transfers').
    result.pushKV("yugenrun", (int64_t)nRun);
    result.pushKV("yugenwithheld", (int64_t)yugenTail.withheldFees);
    result.pushKV("txcount", (int64_t)vTxids.size());
    result.pushKV("flags", HexStr(coinbaseFlags.begin(), coinbaseFlags.end()));
    result.pushKV("sigops", (int64_t)nCoinbaseSigOps);
    if (consensus.nPQCoinbaseHeight != Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT)
        result.pushKV("pqcoinbase", PQCoinbaseInfo(consensus, nHeight));
    return result;
}

static const CRPCCommand commands[] =
{ //  category              name                      actor (function)         okSafeMode
  //  --------------------- ------------------------  -----------------------  ----------
    { "mining",             "getlocalsolps",          &getlocalsolps,          true  },
    { "mining",             "getnetworksolps",        &getnetworksolps,        true  },
    { "mining",             "getnetworkhashps",       &getnetworkhashps,       true  },
    { "mining",             "getmininginfo",          &getmininginfo,          true  },
    { "mining",             "prioritisetransaction",  &prioritisetransaction,  true  },
    { "mining",             "getblocktemplate",       &getblocktemplate,       true  },
    { "mining",             "submitblock",            &submitblock,            true  },
    { "mining",             "getblocksubsidy",        &getblocksubsidy,        true  },
    { "mining",             "getcoinbasetemplatefor", &getcoinbasetemplatefor, true  },

#ifdef ENABLE_MINING
    { "generating",         "getgenerate",            &getgenerate,            true  },
    { "generating",         "setgenerate",            &setgenerate,            true  },
    { "generating",         "generate",               &generate,               true  },
#endif
};

void RegisterMiningRPCCommands(CRPCTable &tableRPC)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        tableRPC.appendCommand(commands[vcidx].name, &commands[vcidx]);
}
