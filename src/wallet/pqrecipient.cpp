// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "wallet/pqrecipient.h"

#include "chainparams.h"
#include "crypto/pq/bonsai.h"
#include "crypto/pq/scheme.h"
#include "main.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "rpc/protocol.h"
#include "tinyformat.h"
#include "util/moneystr.h"

std::optional<PQRefusal> PQAmountDustRefusal(const CTxDestination& dest, CAmount amount)
{
    if (!IsPQRecipientDestination(dest))
        return std::nullopt;
    const CScript script = GetScriptForDestination(dest);
    if (script.empty())   // no output form for it on this node: refused as not payable, never priced
        return PQRefusal{PQRefusal::Kind::NOT_PAYABLE, "this node cannot make an output for this post-quantum address"};
    const CTxOut out(amount, script);
    const CAmount dust = GetPQDustThreshold(out, ::minRelayTxFee);
    if (amount < dust)
        return PQRefusal{PQRefusal::Kind::DUST, strprintf("Invalid parameter, amount %s is below the dust threshold %s of a post-quantum output",
                                                          FormatMoney(amount), FormatMoney(dust))};
    return std::nullopt;
}

bool IsPQRecipientDestination(const CTxDestination& dest)
{
    return std::holds_alternative<CPQKeyID>(dest) || std::holds_alternative<CPQMultisigID>(dest);
}

std::optional<PQRefusal> PQRecipientRefusal(const CTxDestination& dest, std::optional<CAmount> amount, int nNextHeight)
{
    const Consensus::Params& params = Params().GetConsensus();
    auto notPayable = [](const std::string& text) { return PQRefusal{PQRefusal::Kind::NOT_PAYABLE, text}; };
    if (const CPQKeyID* pq = std::get_if<CPQKeyID>(&dest)) {
        if (!params.NetworkUpgradeActive(nNextHeight, Consensus::UPGRADE_PQREADY))
            return notPayable("post-quantum addresses can be paid only once the PQREADY upgrade is active at the next block");
        if (pq->scheme == pq::SCHEME_FN_DSA_512 && !IsPQFalconActive(params, nNextHeight))
            return notPayable("an FN-DSA-512 (scheme 2) post-quantum address can be paid only once Falcon is active at the next block");
        if (pq->scheme == pq::SCHEME_BONSAI && !IsPQFeatureUsable(params, PQFeature::BONSAI, nNextHeight))
            return notPayable("pq-bonsai-not-yet: a Bonsai (scheme 3) post-quantum address can be paid only once Bonsai is usable at the next block");
        if (!pq::IsPlainScheme(pq->scheme))
            return notPayable(strprintf("post-quantum scheme %d is not known", (int)pq->scheme));
    } else if (const CPQMultisigID* ms = std::get_if<CPQMultisigID>(&dest)) {
        if (!IsPQFeatureUsable(params, PQFeature::MULTISIG, nNextHeight))
            return notPayable("pq-multisig-not-yet: a Falcon multisig address can be paid only once multisig is usable at the next block");
        if (ms->scheme != pq::SCHEME_FN_DSA_512)
            return notPayable(strprintf("a multisig address of scheme %d is not known", (int)ms->scheme));
    } else {
        return std::nullopt;
    }
    if (amount.has_value())
        return PQAmountDustRefusal(dest, amount.value());
    return std::nullopt;
}

std::vector<uint8_t> WalletPQSchemes()
{
    std::vector<uint8_t> schemes{pq::SCHEME_SLH_DSA_SHA2_128S, pq::SCHEME_FN_DSA_512};
    if (pq::BonsaiBuilt())
        schemes.push_back(pq::SCHEME_BONSAI);
    return schemes;
}

void EnsurePQRecipientPayable(const CTxDestination& dest)
{
    if (!IsPQRecipientDestination(dest)) return;
    AssertLockHeld(cs_main);
    if (const std::optional<PQRefusal> r = PQRecipientRefusal(dest, std::nullopt, chainActive.Height() + 1))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, r->text);
}

void EnsurePQAmountNotDust(const CTxDestination& dest, CAmount amount)
{
    if (const std::optional<PQRefusal> r = PQAmountDustRefusal(dest, amount))
        throw JSONRPCError(r->kind == PQRefusal::Kind::DUST ? RPC_INVALID_PARAMETER : RPC_INVALID_ADDRESS_OR_KEY, r->text);
}
