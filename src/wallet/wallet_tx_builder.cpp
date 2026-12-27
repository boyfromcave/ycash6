// Copyright (c) 2022 The Zcash developers
// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "wallet/wallet_tx_builder.h"

#include "consensus/upgrades.h"
#include "main.h"
#include "policy/policy.h"
#include "rpc/protocol.h"
#include "rpc/server.h"
#include "wallet/asyncrpcoperation_common.h"
#include "wallet/rpcwallet.h"
#include "script/sign.h"
#include "util/moneystr.h"
#include "zip317.h"

using namespace libzcash;

/** A spending key that cannot be read: the wallet locked since the inputs were selected (the timer of
 *  walletpassphrase locks it without cs_wallet). The operation unlocks its coins and notes and fails. */
[[noreturn]] static void ThrowKeyNotReadable()
{
    throw JSONRPCError(RPC_WALLET_UNLOCK_NEEDED,
        "Error: The wallet was locked before the transaction was built; nothing was sent. "
        "Please enter the wallet passphrase with walletpassphrase first.");
}

static std::pair<uint256, uint256> LegacyOVKsForShielding(const CWallet& wallet)
{
    try {
        return wallet.GetLegacyAccountKey().ToAccountPubKey().GetOVKsForShielding();
    } catch (const std::runtime_error&) {
        if (wallet.IsLocked()) ThrowKeyNotReadable();   // the seed cannot be read
        throw;
    }
}

int GetAnchorHeight(const CChain& chain, uint32_t anchorConfirmations)
{
    int nextBlockHeight = chain.Height() + 1;
    return std::max(0, nextBlockHeight - (int) anchorConfirmations);
}

static size_t PadCount(size_t n)
{
    return n == 1 ? 2 : n;
}

static CAmount
CalcZIP317Fee(
        const CWallet& wallet,
        const std::optional<SpendableInputs>& inputs,
        const std::vector<ResolvedPayment>& payments,
        const std::optional<ChangeAddress>& changeAddr,
        uint32_t consensusBranchId,
        const std::vector<PQPayment>& pqPayments = {},
        bool sharePQ = false)
{
    std::vector<CTxOut> vout{};
    size_t sproutOutputCount{}, saplingOutputCount{}, orchardOutputCount{};
    for (const PQPayment& pq : pqPayments) {
        vout.emplace_back(pq.amount, GetScriptForDestination(PQRecipientDestination(pq.address)));
    }
    for (const auto& payment : payments) {
        std::visit(match {
            [&](const CKeyID& addr) {
                vout.emplace_back(payment.amount, GetScriptForDestination(addr));
            },
            [&](const CScriptID& addr) {
                vout.emplace_back(payment.amount, GetScriptForDestination(addr));
            },
            [&](const libzcash::SaplingPaymentAddress&) {
                ++saplingOutputCount;
            },
            [&](const libzcash::OrchardRawAddress&) {
                ++orchardOutputCount;
            }
        }, payment.address);
    }

    if (changeAddr.has_value()) {
        examine(changeAddr.value(), match {
            [&](const SproutPaymentAddress&) { ++sproutOutputCount; },
            [&](const RecipientAddress& addr) {
                examine(addr, match {
                    [&](const CKeyID& taddr) {
                        vout.emplace_back(0, GetScriptForDestination(taddr));
                    },
                    [&](const CScriptID taddr) {
                        vout.emplace_back(0, GetScriptForDestination(taddr));
                    },
                    [&](const libzcash::SaplingPaymentAddress&) { ++saplingOutputCount; },
                    [&](const libzcash::OrchardRawAddress&) { ++orchardOutputCount; }
                });
            }
        });
    }

    std::vector<CTxIn> vin{};
    size_t sproutInputCount = 0;
    size_t saplingInputCount = 0;
    size_t orchardInputCount = 0;
    if (inputs.has_value()) {
        // Beta7 (SS-4): with shared signatures a further coin of a post-quantum address is an empty input.
        std::vector<CScript> prevScripts;
        for (const auto& utxo : inputs.value().utxos) prevScripts.push_back(utxo.tx->vout[utxo.i].scriptPubKey);
        const std::vector<bool> member = sharePQ ? PQSharedMembers(prevScripts) : std::vector<bool>(prevScripts.size(), false);
        size_t n = 0;
        for (const auto& utxo : inputs.value().utxos) {
            if (member[n++]) {
                vin.emplace_back(COutPoint(utxo.tx->GetHash(), utxo.i), CScript());
                continue;
            }
            SignatureData sigdata;
            ProduceSignature(
                    DummySignatureCreator(&wallet),
                    utxo.tx->vout[utxo.i].scriptPubKey,
                    sigdata,
                    consensusBranchId);
            vin.emplace_back(COutPoint(utxo.tx->GetHash(), utxo.i), sigdata.scriptSig);
        }
        sproutInputCount = inputs.value().sproutNoteEntries.size();
        saplingInputCount = inputs.value().saplingNoteEntries.size();
        orchardInputCount = inputs.value().orchardNoteMetadata.size();
    }
    size_t paddedSaplingOutputCount = PadCount(saplingOutputCount);

    size_t logicalActionCount = CalculateLogicalActionCount(
            vin,
            vout,
            std::max(sproutInputCount, sproutOutputCount),
            saplingInputCount,
            paddedSaplingOutputCount,
            PadCount(std::max(orchardInputCount, orchardOutputCount)));

    // -feepolicy=zip317: plain ZIP 317 conventional fee at the configured
    // MARGINAL_FEE. Not the default on Ycash; opt-in per node. Returned on
    // its own -- the per-Sapling-output floor is not mixed in.
    if (nFeePolicy == FeePolicy::ZIP317) {
        return CalculateConventionalFee(logicalActionCount);
    }

    // -feepolicy=peroutput (default): the Ycash v4.5.0 z_sendmany default-fee
    // contract, verbatim:
    //     nFee = max(DEFAULT_FEE, nSaplingOutputsFee)
    //     nSaplingOutputsFee = (count > 50) ? (count-50)*1000 : 1000
    // It is a FLAT 1000 yoshi for any transaction with <= 50 Sapling outputs
    // -- including a transparent-only tx (count == 0): v4.5.0's else-branch
    // returns DEFAULT_PER_SAPLING_OUTPUT_FEE, not 0, and DEFAULT_FEE alone is
    // already 1000. Not per-kB and not per-input. The padded Sapling output
    // count already folds in v4.5.0's "+1 for potential change". No ZIP 317
    // mixed in. An explicit user-supplied fee is never clamped here
    // (CalcZIP317Fee is consulted only when no fee was specified).
    CAmount saplingOutputsFee =
        (paddedSaplingOutputCount > DEFAULT_EXEMPT_SAPLING_OUTPUTS)
            ? (CAmount)(paddedSaplingOutputCount - DEFAULT_EXEMPT_SAPLING_OUTPUTS) * DEFAULT_PER_SAPLING_OUTPUT_FEE
            : DEFAULT_PER_SAPLING_OUTPUT_FEE;

    return std::max((CAmount) DEFAULT_PER_SAPLING_OUTPUT_FEE, saplingOutputsFee);
}

static tl::expected<ResolvedPayment, AddressResolutionError>
ResolvePayment(
        const Payment& payment,
        bool canResolveOrchard,
        const TransactionStrategy& strategy,
        CAmount& maxSaplingAvailable,
        CAmount& maxOrchardAvailable,
        uint32_t& orchardOutputs)
{
    return examine(payment.GetAddress(), match {
        [&](const CKeyID& p2pkh) -> tl::expected<ResolvedPayment, AddressResolutionError> {
            if (strategy.AllowRevealedRecipients()) {
                return {{std::nullopt, p2pkh, payment.GetAmount(), payment.GetMemo(), false}};
            } else {
                return tl::make_unexpected(AddressResolutionError::TransparentRecipientNotAllowed);
            }
        },
        [&](const CScriptID& p2sh) -> tl::expected<ResolvedPayment, AddressResolutionError> {
            if (strategy.AllowRevealedRecipients()) {
                return {{std::nullopt, p2sh, payment.GetAmount(), payment.GetMemo(), false}};
            } else {
                return tl::make_unexpected(AddressResolutionError::TransparentRecipientNotAllowed);
            }
        },
        [&](const SproutPaymentAddress&) -> tl::expected<ResolvedPayment, AddressResolutionError> {
            return tl::make_unexpected(AddressResolutionError::SproutRecipientsNotSupported);
        },
        [&](const SaplingPaymentAddress& addr)
            -> tl::expected<ResolvedPayment, AddressResolutionError> {
            if (strategy.AllowRevealedAmounts() || payment.GetAmount() <= maxSaplingAvailable) {
                if (!strategy.AllowRevealedAmounts()) {
                    maxSaplingAvailable -= payment.GetAmount();
                }
                return {{std::nullopt, addr, payment.GetAmount(), payment.GetMemo(), false}};
            } else {
                return tl::make_unexpected(AddressResolutionError::RevealingSaplingAmountNotAllowed);
            }
        },
        [&](const UnifiedAddress& ua) -> tl::expected<ResolvedPayment, AddressResolutionError> {
            if (canResolveOrchard
                && ua.GetOrchardReceiver().has_value()
                && (strategy.AllowRevealedAmounts() || payment.GetAmount() <= maxOrchardAvailable)
                ) {
                if (!strategy.AllowRevealedAmounts()) {
                    maxOrchardAvailable -= payment.GetAmount();
                }
                orchardOutputs += 1;
                return {{
                    ua,
                    ua.GetOrchardReceiver().value(),
                    payment.GetAmount(),
                    payment.GetMemo(),
                    false
                }};
            } else if (ua.GetSaplingReceiver().has_value()
                && (strategy.AllowRevealedAmounts() || payment.GetAmount() <= maxSaplingAvailable)
                ) {
                if (!strategy.AllowRevealedAmounts()) {
                    maxSaplingAvailable -= payment.GetAmount();
                }
                return {{ua, ua.GetSaplingReceiver().value(), payment.GetAmount(), payment.GetMemo(), false}};
            } else {
                if (strategy.AllowRevealedRecipients()) {
                    if (ua.GetP2SHReceiver().has_value()) {
                        return {{
                            ua, ua.GetP2SHReceiver().value(), payment.GetAmount(), std::nullopt, false}};
                    } else if (ua.GetP2PKHReceiver().has_value()) {
                        return {{
                            ua, ua.GetP2PKHReceiver().value(), payment.GetAmount(), std::nullopt, false}};
                    } else {
                        // This should only occur when we have
                        // • an Orchard-only UA,
                        // • `AllowRevealedRecipients`, and
                        // • can’t resolve Orchard (which means either a Sprout selector or pre-NU5).
                        return tl::make_unexpected(AddressResolutionError::CouldNotResolveReceiver);
                    }
                } else if (strategy.AllowRevealedAmounts()) {
                    return tl::make_unexpected(AddressResolutionError::TransparentReceiverNotAllowed);
                } else {
                    return tl::make_unexpected(AddressResolutionError::RevealingReceiverAmountsNotAllowed);
                }
            }
        }
    });
}

InvalidFundsError ReportInvalidFunds(
        const SpendableInputs& spendable,
        bool hasPhantomChange,
        CAmount fee,
        CAmount dustThreshold,
        CAmount targetAmount,
        CAmount changeAmount)
{
    return InvalidFundsError(
            spendable.Total(),
            hasPhantomChange
            // TODO: NEED TESTS TO EXERCISE THIS
            ? InvalidFundsReason(PhantomChangeError(fee, dustThreshold))
            : (changeAmount > 0 && changeAmount < dustThreshold
               // TODO: we should provide the option for the caller to explicitly forego change
               // (definitionally an amount below the dust amount) and send the extra to the
               // recipient or the miner fee to avoid creating dust change, rather than prohibit
               // them from sending entirely in this circumstance. (Daira disagrees, as this could
               // leak information to the recipient or publicly in the fee.)
               ? InvalidFundsReason(DustThresholdError(dustThreshold, changeAmount))
               : InvalidFundsReason(InsufficientFundsError(targetAmount))));
}

static tl::expected<void, InputSelectionError>
ValidateAmount(const SpendableInputs& spendable, const CAmount& fee)
{
    // TODO: The actual requirement should probably be higher than simply `fee` – do we need to
    //       take into account the dustThreshold when adding an output? But, this was the
    //       pre-WalletTxBuilder behavior, so it’s fine to maintain it for now.
    auto targetAmount = fee;
    if (spendable.Total() < targetAmount)
        return tl::make_unexpected(ReportInvalidFunds(spendable, false, fee, 0, targetAmount, 0));
    else
        return {};
}

static tl::expected<std::pair<ResolvedPayment, CAmount>, InputSelectionError>
ResolveNetPayment(
        const CWallet& wallet,
        const ZTXOSelector& selector,
        const SpendableInputs& spendable,
        const NetAmountRecipient& netpay,
        const std::optional<CAmount>& fee,
        const TransactionStrategy& strategy,
        bool afterNU5,
        uint32_t consensusBranchId)
{
    bool canResolveOrchard = afterNU5 && !selector.SelectsSprout();
    CAmount maxSaplingAvailable = spendable.GetSaplingTotal();
    CAmount maxOrchardAvailable = spendable.GetOrchardTotal();
    uint32_t orchardOutputs{0};

    // We initially resolve the payment with `MINIMUM_FEE` so that we can use the payment to
    // calculate the actual fee.
    auto initialFee = fee.value_or(MINIMUM_FEE);
    return ValidateAmount(spendable, initialFee)
        .and_then([&](void) {
            // Needed so that the initial call to `ResolvePayment` (which is just a placeholder used
            // to help calculate the fee) doesn’t accidentally decrement funds.
            CAmount tempMaxSapling = maxSaplingAvailable;
            CAmount tempMaxOrchard = maxOrchardAvailable;
            return ResolvePayment(
                    Payment(netpay.first, spendable.Total() - initialFee, netpay.second),
                    canResolveOrchard,
                    strategy,
                    tempMaxSapling,
                    tempMaxOrchard,
                    orchardOutputs)
                .map_error([](const auto& error) -> InputSelectionError { return error; })
                .and_then([&](const auto& rpayment) {
                    auto finalFee = fee.value_or(CalcZIP317Fee(wallet, spendable, {rpayment}, std::nullopt, consensusBranchId));
                    return ValidateAmount(spendable, finalFee)
                        .and_then([&](void) {
                            return ResolvePayment(
                                    Payment(netpay.first, spendable.Total() - finalFee, netpay.second),
                                    canResolveOrchard,
                                    strategy,
                                    maxSaplingAvailable,
                                    maxOrchardAvailable,
                                    orchardOutputs)
                                .map([&](const auto& actualPayment) {
                                    return std::make_pair(actualPayment, finalFee);
                                })
                                .map_error([](const auto& error) -> InputSelectionError { return error; });
                        });
                });
        });
}

// z_mergetoaddress into a post-quantum address (beta2 D-6): the net amount as one TX_PQPKH output, a transparent
// recipient for the privacy policy (D-5).
static tl::expected<InputSelection, InputSelectionError>
ResolveNetPQPayment(
        const CWallet& wallet,
        const SpendableInputs& spendable,
        const NetAmountPQRecipient& pq,
        const std::optional<CAmount>& fee,
        const TransactionStrategy& strategy,
        uint32_t consensusBranchId)
{
    if (!strategy.AllowRevealedRecipients()) {
        return tl::make_unexpected(AddressResolutionError::TransparentRecipientNotAllowed);
    }
    auto initialFee = fee.value_or(MINIMUM_FEE);
    auto valid = ValidateAmount(spendable, initialFee);
    if (!valid.has_value()) {
        return tl::make_unexpected(valid.error());
    }
    auto finalFee = fee.value_or(CalcZIP317Fee(
            wallet, spendable, {}, std::nullopt, consensusBranchId, {{pq, spendable.Total() - initialFee, false}}));
    auto validFinal = ValidateAmount(spendable, finalFee);
    if (!validFinal.has_value()) {
        return tl::make_unexpected(validFinal.error());
    }
    // The net amount against the dust threshold of a PQ output, on the fee this merge really pays.
    EnsurePQAmountNotDust(PQRecipientDestination(pq), spendable.Total() - finalFee);
    Payments payments({});
    payments.AddPQPayment({pq, spendable.Total() - finalFee, false});
    return InputSelection(spendable, payments, finalFee, std::nullopt);
}

tl::expected<ChangeAddress, AddressResolutionError>
WalletTxBuilder::GetChangeAddress(
        CWallet& wallet,
        const ZTXOSelector& selector,
        const SpendableInputs& spendable,
        const Payments& resolvedPayments,
        const TransactionStrategy& strategy,
        bool afterNU5) const
{
    // Determine the account we're sending from.
    auto sendFromAccount = wallet.FindAccountForSelector(selector).value_or(ZCASH_LEGACY_ACCOUNT);

    // Sapling no-deposit (doc/yugen-node.md): from the height, change is kept out of Sapling where the selected
    // Sapling notes might not cover the Sapling payments and the change (the bound leaves out the fee, so it errs
    // towards transparent change), and a transparent change pool is allowed: transparent change is always valid,
    // Sapling change there could be a deposit. Only a source that can hold transparent coins and Sapling notes
    // together reaches this (a unified address or viewing key); a Sapling address's change stays at that address
    // (its notes cover it) and a transparent address's change is transparent.
    bool steerChangeFromSapling = false;
    {
        AssertLockHeld(cs_main);
        if (IsSaplingNoDepositActive(params.GetConsensus(), chainActive.Height() + 1)) {
            // Payments::Total() already counts the post-quantum payments (AddPQPayment adds them to the transparent total).
            const CAmount changeBound = spendable.Total() - resolvedPayments.Total();
            steerChangeFromSapling = spendable.GetSaplingTotal() < resolvedPayments.GetSaplingTotal() + changeBound;
        }
    }

    auto getAllowedChangePools = [&](const std::set<ReceiverType>& receiverTypes, bool steer) {
        std::set<OutputPool> result{resolvedPayments.GetRecipientPools()};
        // We always allow shielded change when not sending from the legacy account.
        if (sendFromAccount != ZCASH_LEGACY_ACCOUNT) {
            result.insert(OutputPool::Sapling);
        }
        for (ReceiverType rtype : receiverTypes) {
            switch (rtype) {
                case ReceiverType::P2PKH:
                case ReceiverType::P2SH:
                    if (strategy.AllowRevealedRecipients()) {
                        result.insert(OutputPool::Transparent);
                    }
                    break;
                case ReceiverType::Sapling:
                    if (!spendable.saplingNoteEntries.empty() || strategy.AllowRevealedAmounts()) {
                        result.insert(OutputPool::Sapling);
                    }
                    break;
                case ReceiverType::Orchard:
                    if (afterNU5
                        && (!spendable.orchardNoteMetadata.empty() || strategy.AllowRevealedAmounts())) {
                        result.insert(OutputPool::Orchard);
                    }
                    break;
            }
        }
        if (steer && result.count(OutputPool::Transparent) > 0) {
            result.erase(OutputPool::Sapling);
        }
        return result;
    };

    auto changeAddressForTransparentSelector = [&](const std::set<ReceiverType>& receiverTypes)
        -> tl::expected<ChangeAddress, AddressResolutionError> {
        // -sendchangeback: return transparent change to the address of the
        // largest-value input being spent rather than generating a new one,
        // so an operator finds change on an address it already uses. This is
        // the modern (WalletTxBuilder) counterpart of the same option in
        // CWallet::CreateTransaction; ported from ycash-official 31bacc765.
        if (GetBoolArg("-sendchangeback", DEFAULT_SEND_CHANGE_BACK)) {
            CAmount nMaxValue = 0;
            std::optional<RecipientAddress> changeBack;
            for (const COutput& utxo : spendable.utxos) {
                if (utxo.destination.has_value() && utxo.Value() > nMaxValue) {
                    if (auto keyId = std::get_if<CKeyID>(&utxo.destination.value())) {
                        changeBack = *keyId;
                        nMaxValue = utxo.Value();
                    } else if (auto scriptId = std::get_if<CScriptID>(&utxo.destination.value())) {
                        changeBack = *scriptId;
                        nMaxValue = utxo.Value();
                    }
                }
            }
            if (changeBack.has_value()) {
                return {changeBack.value()};
            }
            // Fall through to a generated address if no transparent input
            // destination could be extracted.
        }
        auto addr = wallet.GenerateChangeAddressForAccount(
                sendFromAccount,
                getAllowedChangePools(receiverTypes, false));
        if (addr.has_value()) {
            return {addr.value()};
        } else {
            return tl::make_unexpected(AddressResolutionError::TransparentChangeNotAllowed);
        }
    };

    auto changeAddressForSaplingAddress = [&](const libzcash::SaplingPaymentAddress& addr)
        -> RecipientAddress {
        // for Sapling, if using a legacy address, return change to the
        // originating address; otherwise return it to the Sapling internal
        // address corresponding to the UFVK.
        if (sendFromAccount == ZCASH_LEGACY_ACCOUNT) {
            return addr;
        } else {
            auto addr = wallet.GenerateChangeAddressForAccount(
                    sendFromAccount,
                    getAllowedChangePools({ReceiverType::Sapling}, false));
            assert(addr.has_value());
            return addr.value();
        }
    };

    auto changeAddressForZUFVK = [&](
            const ZcashdUnifiedFullViewingKey& zufvk,
            const std::set<ReceiverType>& receiverTypes) {
        // No-deposit steering first; a key with no transparent part falls back to the usual pools (a Sapling
        // change that is then refused by name, SaplingNoDepositRefusal).
        auto addr = steerChangeFromSapling ? zufvk.GetChangeAddress(getAllowedChangePools(receiverTypes, true)) : std::nullopt;
        if (!addr.has_value()) addr = zufvk.GetChangeAddress(getAllowedChangePools(receiverTypes, false));
        assert(addr.has_value());
        return addr.value();
    };

    return examine(selector.GetPattern(), match {
        [&](const CKeyID&) {
            return changeAddressForTransparentSelector({ReceiverType::P2PKH});
        },
        [&](const CScriptID&) {
            return changeAddressForTransparentSelector({ReceiverType::P2SH});
        },
        [](const libzcash::SproutPaymentAddress& addr)
            -> tl::expected<ChangeAddress, AddressResolutionError> {
            // for Sprout, we return change to the originating address using the tx builder.
            return addr;
        },
        [](const libzcash::SproutViewingKey& vk)
            -> tl::expected<ChangeAddress, AddressResolutionError> {
            // for Sprout, we return change to the originating address using the tx builder.
            return vk.address();
        },
        [&](const libzcash::SaplingPaymentAddress& addr)
            -> tl::expected<ChangeAddress, AddressResolutionError> {
            return changeAddressForSaplingAddress(addr);
        },
        [&](const libzcash::SaplingExtendedFullViewingKey& fvk)
            -> tl::expected<ChangeAddress, AddressResolutionError> {
            return changeAddressForSaplingAddress(fvk.DefaultAddress());
        },
        [&](const libzcash::UnifiedAddress& ua)
            -> tl::expected<ChangeAddress, AddressResolutionError> {
            auto zufvk = wallet.GetUFVKForAddress(ua);
            assert(zufvk.has_value());
            return changeAddressForZUFVK(zufvk.value(), ua.GetKnownReceiverTypes());
        },
        [&](const libzcash::UnifiedFullViewingKey& fvk)
            -> tl::expected<ChangeAddress, AddressResolutionError> {
            return changeAddressForZUFVK(
                    ZcashdUnifiedFullViewingKey::FromUnifiedFullViewingKey(params, fvk),
                    fvk.GetKnownReceiverTypes());
        },
        [&](const AccountZTXOPattern& acct) -> tl::expected<ChangeAddress, AddressResolutionError> {
            // An account makes no transparent change (GenerateChangeAddressForAccount), so no-deposit steering
            // does not apply; accounts need NU5, which Ycash does not activate.
            return wallet.GenerateChangeAddressForAccount(
                    acct.GetAccountId(),
                    getAllowedChangePools(acct.GetReceiverTypes(), false))
                .map_error([](auto err) {
                    switch (err) {
                        case AccountChangeAddressFailure::DisjointReceivers:
                            return AddressResolutionError::CouldNotResolveReceiver;
                        case AccountChangeAddressFailure::TransparentChangeNotPermitted:
                            return AddressResolutionError::TransparentChangeNotAllowed;
                        case AccountChangeAddressFailure::NoSuchAccount:
                            throw std::runtime_error("Selector account doesn’t exist.");
                    }
                });

        }
    });
}

tl::expected<TransactionEffects, InputSelectionError>
WalletTxBuilder::PrepareTransaction(
        CWallet& wallet,
        const ZTXOSelector& selector,
        const SpendableInputs& spendable,
        const Recipients& payments,
        const CChain& chain,
        const TransactionStrategy& strategy,
        const std::optional<CAmount>& fee,
        uint32_t anchorConfirmations) const
{
    if (fee.has_value()) {
        if (SpendsPQCoin(spendable)) {
            // Beta2 (audit H1): a merge with post-quantum coins is bounded by the PQ cap, not -maxtxfee.
            EnsurePQFeeWithinCap(fee.value());
        } else if (maxTxFee < fee.value()) {
            return tl::make_unexpected(MaxFeeError(fee.value()));
        }
        if (!MoneyRange(fee.value())) {
            // TODO: This check will be obviated by #6579.
            return tl::make_unexpected(InvalidFeeError(fee.value()));
        }
    }

    auto consensus = params.GetConsensus();
    int anchorHeight = GetAnchorHeight(chain, anchorConfirmations);
    bool afterNU5 = consensus.NetworkUpgradeActive(anchorHeight, Consensus::UPGRADE_NU5);
    auto consensusBranchId = CurrentEpochBranchId(chain.Height(), consensus);
    auto selected = examine(payments, match {
            [&](const std::vector<Payment>& payments) {
                return ResolveInputsAndPayments(
                        wallet,
                        selector,
                        spendable,
                        payments,
                        strategy,
                        fee,
                        afterNU5,
                        consensusBranchId);
            },
            [&](const NetAmountRecipient& netRecipient) {
                return ResolveNetPayment(wallet, selector, spendable, netRecipient, fee, strategy, afterNU5, consensusBranchId)
                    .map([&](const auto& pair) {
                        const auto& [payment, finalFee] = pair;
                        return InputSelection(spendable, {{payment}}, finalFee, std::nullopt);
                    });
            },
            [&](const NetAmountPQRecipient& pq) {
                return ResolveNetPQPayment(wallet, spendable, pq, fee, strategy, consensusBranchId);
            },
        });
    return selected.map([&](const InputSelection& resolvedSelection) {
        auto ovks = SelectOVKs(wallet, selector, spendable);

        return TransactionEffects(
                anchorConfirmations,
                resolvedSelection.GetInputs(),
                resolvedSelection.GetPayments(),
                resolvedSelection.GetChangeAddress(),
                resolvedSelection.GetFee(),
                ovks.first,
                ovks.second,
                anchorHeight);
    });
}

tl::expected<TransactionEffects, InputSelectionError>
WalletTxBuilder::PreparePQTransaction(
        CWallet& wallet,
        const CPQKeyID& source,
        const std::vector<Payment>& payments,
        const CChain& chain,
        const TransactionStrategy& strategy,
        const std::optional<CAmount>& fee,
        int32_t minDepth,
        uint32_t anchorConfirmations) const
{
    if (fee.has_value()) {
        // Beta2 (audit H1): a post-quantum spend is bounded by the PQ cap (the reference line's rule), not -maxtxfee.
        EnsurePQFeeWithinCap(fee.value());
        if (!MoneyRange(fee.value())) {
            return tl::make_unexpected(InvalidFeeError(fee.value()));
        }
    }

    LOCK2(cs_main, wallet.cs_wallet);
    const auto& consensus = params.GetConsensus();
    const int nHeight = chain.Height() + 1;
    const int anchorHeight = GetAnchorHeight(chain, anchorConfirmations);
    const bool afterNU5 = consensus.NetworkUpgradeActive(anchorHeight, Consensus::UPGRADE_NU5);
    const uint32_t consensusBranchId = CurrentEpochBranchId(nHeight, consensus);

    // The payments: a PQ source has no shielded funds, so a shielded recipient reveals the amount (D-5).
    CAmount maxSaplingAvailable = 0;
    CAmount maxOrchardAvailable = 0;
    uint32_t orchardOutputs{0};
    std::vector<ResolvedPayment> resolvedPayments;
    std::vector<PQPayment> pqPayments;
    CAmount sendAmount = 0;
    for (const auto& payment : payments) {
        sendAmount += payment.GetAmount();
        if (const PQRecipient* pq = payment.GetPQAddress()) {
            if (!strategy.AllowRevealedRecipients()) {
                return tl::make_unexpected(AddressResolutionError::TransparentRecipientNotAllowed);
            }
            pqPayments.push_back({*pq, payment.GetAmount(), false});
            continue;
        }
        auto res = ResolvePayment(payment, afterNU5, strategy, maxSaplingAvailable, maxOrchardAvailable, orchardOutputs);
        if (!res.has_value()) {
            return tl::make_unexpected(res.error());
        }
        resolvedPayments.push_back(res.value());
    }
    if (orchardOutputs > this->maxOrchardActions) {
        return tl::make_unexpected(ExcessOrchardActionsError(ActionSide::Output, orchardOutputs, this->maxOrchardActions));
    }

    // The source's own coins.
    std::vector<COutput> coins;
    wallet.AvailableCoins(
            coins,
            std::nullopt,       // asOfHeight
            false,              // fOnlyConfirmed
            nullptr,            // coinControl
            true,               // fIncludeZeroValue
            true,               // fIncludeCoinBase (mature only; kept apart below)
            true,               // fOnlySpendable
            minDepth,           // nMinDepth
            {CTxDestination(source)});
    coins.erase(std::remove_if(coins.begin(), coins.end(), [](const COutput& o) {
        return !IsPQKeyScript(o.tx->vout[o.i].scriptPubKey);
    }), coins.end());
    // Beta3: a pool may pay a block reward to a post-quantum address (getcoinbasetemplatefor). Its mature coinbase is
    // spent only when every recipient is shielded and only with no change (the rule a transparent coinbase is under
    // where coinbase must be shielded, applied on every network as z_sendmany applies it to an ECC address), and only
    // when the address's other coins do not cover the send. It never enters a send with a transparent recipient.
    const bool shieldedOnly = pqPayments.empty() && std::none_of(
        resolvedPayments.begin(), resolvedPayments.end(), [](const ResolvedPayment& r) {
            return std::holds_alternative<CKeyID>(r.address) || std::holds_alternative<CScriptID>(r.address);
        });
    int immatureBlocks = 0;
    const CAmount immatureCoinbase = PQImmatureCoinbase(wallet, GetScriptForDestination(source), &immatureBlocks);
    // Defence in depth (the coin locks already keep every YED output out of AvailableCoins): a coin the Yellowback
    // index knows as a token or vault, an unconfirmed output a Yellowback payload assigns YED, or a carrier, is never
    // spent as plain YEC; the send goes on with the other coins and is refused, naming them, only if it needs them.
    const std::string yedRefusal = DropYellowbackCoins(coins, true);
    // Audit A-M2: a coin worth no more than the fee its own input adds is never selected (PQInputMarginalFee). After
    // the Yellowback drop: at an attested price a Falcon token is such a coin, and its refusal must name it.
    // Beta7 (SS-4): with shared signatures every coin after the first is a 41-byte input, so a coin need only beat that
    // price; the largest coin, the one selection takes first, must beat the full price (checkLeader below).
    const bool sharePQ = PQShareSigs(nHeight);
    const CAmount marginal = PQInputMarginalFee(source.scheme);
    const CAmount further = sharePQ ? PQInputMarginalFee(source.scheme, true) : marginal;
    coins.erase(std::remove_if(coins.begin(), coins.end(), [&](const COutput& o) { return o.Value() <= further; }), coins.end());
    // A coin below the full price is never selected alone: without a larger coin to lead, such coins are not spendable.
    const auto checkLeader = [&](std::vector<COutput>& candidates) {
        if (std::none_of(candidates.begin(), candidates.end(), [&](const COutput& o) { return o.Value() > marginal; }))
            candidates.clear();
    };
    // The PQREADY coinbase rule: from step 1 this address's mature coinbase is under no shielding rule
    // (IsCoinbaseShieldingWaived at the next height), so it stays among the candidates as any other coin.
    const bool coinbaseFree = IsCoinbaseShieldingWaived(consensus, nHeight, GetScriptForDestination(source));
    std::vector<COutput> coinbaseCoins;     // mature coinbase of this address, not yet among the candidates
    CAmount coinbaseValue = 0;
    for (const COutput& c : coins) {
        if (c.fIsCoinbase && !coinbaseFree) {
            coinbaseCoins.push_back(c);
            coinbaseValue += c.Value();
        }
    }
    coins.erase(std::remove_if(coins.begin(), coins.end(), [&](const COutput& o) { return o.fIsCoinbase && !coinbaseFree; }), coins.end());
    checkLeader(coins);
    // Largest first: each post-quantum input costs its full signature in size and fee.
    const auto largestFirst = [](const COutput& i, const COutput& j) -> bool {
        return i.Value() > j.Value();
    };
    // The ordinary coins fall short and every recipient is shielded: the mature coinbase joins the candidates.
    const auto addCoinbase = [&]() -> bool {
        if (!shieldedOnly || coinbaseCoins.empty()) return false;
        coins.insert(coins.end(), coinbaseCoins.begin(), coinbaseCoins.end());
        coinbaseCoins.clear();
        std::sort(coins.begin(), coins.end(), largestFirst);
        checkLeader(coins);
        return true;
    };
    // Beta4 (REPORT item 7): what the refusal names. For mature coinbase left out (a recipient is transparent): the one
    // amount that moves the rewards (largest first, as many as one transaction carries) to one Sapling address with no
    // change, priced as that send is (no transparent output, one Sapling output padded to two).
    const auto leftOut = [&](bool withCoinbase) -> PQFundsLeftOut {
        PQFundsLeftOut left;
        left.immature = immatureCoinbase;
        left.immatureBlocks = immatureBlocks;
        left.belowMinconf = PQBelowMinconf(wallet, GetScriptForDestination(source), minDepth);
        left.minDepth = minDepth;
        if (!withCoinbase || coinbaseCoins.empty()) return left;
        left.coinbase = coinbaseValue;
        left.coinbaseCoins = coinbaseCoins.size();
        std::vector<COutput> cb = coinbaseCoins;
        std::sort(cb.begin(), cb.end(), largestFirst);
        if (cb.size() > MAX_PQ_INPUTS_PER_TX) cb.erase(cb.begin() + MAX_PQ_INPUTS_PER_TX, cb.end());
        const std::vector<ResolvedPayment> toSapling = {
            ResolvedPayment(std::nullopt, libzcash::SaplingPaymentAddress(), 0, std::nullopt, false)};
        while (!cb.empty()) {
            std::vector<std::pair<CScript, CAmount>> ins;
            std::vector<CScript> prevScripts;
            SpendableInputs cbInputs;
            CAmount sum = 0;
            for (const COutput& c : cb) {
                ins.emplace_back(c.tx->vout[c.i].scriptPubKey, c.Value());
                prevScripts.push_back(c.tx->vout[c.i].scriptPubKey);
                cbInputs.utxos.push_back(c);
                sum += c.Value();
            }
            const CTransaction shape = PQFeeShape(nHeight, ins, {}, 0, PadCount(1));
            try {
                EnsurePQShapeStandard(shape, prevScripts, cb.size());
            } catch (const UniValue&) {
                cb.pop_back();
                continue;
            }
            const CAmount base = fee.has_value() ? fee.value() :
                CalcZIP317Fee(wallet, cbInputs, toSapling, std::nullopt, consensusBranchId, {}, sharePQ);
            const CAmount needed = PQBuilderFee(base, shape);
            const CAmount cbFee = fee.has_value() ? std::max(fee.value(), needed) : needed;
            if (sum > cbFee) {
                left.coinbaseSend = sum - cbFee;
                left.coinbaseSelected = sum;
                left.coinbaseFee = cbFee;
                left.coinbaseSelectedCoins = cb.size();
            }
            break;
        }
        return left;
    };
    if (coins.empty() && !addCoinbase()) {
        if (!yedRefusal.empty()) throw JSONRPCError(RPC_WALLET_ERROR, yedRefusal);
        throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, PQInsufficientFunds(
            "Insufficient transparent funds, no UTXOs found for taddr from address.", true, leftOut(true)));
    }
    std::sort(coins.begin(), coins.end(), largestFirst);

    std::vector<CTxOut> tOuts;
    size_t saplingOutputs = 0;
    for (const ResolvedPayment& r : resolvedPayments) {
        examine(r.address, match {
            [&](const CKeyID& addr) { tOuts.emplace_back(r.amount, GetScriptForDestination(addr)); },
            [&](const CScriptID& addr) { tOuts.emplace_back(r.amount, GetScriptForDestination(addr)); },
            [&](const libzcash::SaplingPaymentAddress&) { ++saplingOutputs; },
            [&](const libzcash::OrchardRawAddress&) {},
        });
    }
    for (const PQPayment& pq : pqPayments) {
        tOuts.emplace_back(pq.amount, GetScriptForDestination(PQRecipientDestination(pq.address)));
    }
    const CScript changeScript = GetScriptForDestination(source);

    // The fee depends on the inputs and the change output, and the selection on the fee: repeat until the fee
    // covers the transaction it pays for (it only grows, so this settles in a few rounds).
    CAmount curFee = fee.value_or(LEGACY_DEFAULT_FEE);
    std::vector<COutput> selected;
    CAmount change = 0;
    for (int round = 0; ; round++) {
        if (round >= 16) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Could not settle the fee of this post-quantum spend");
        }
        // The fewest coins (largest first) that cover the target. Change below the dust threshold is folded into the
        // fee below rather than avoided by adding a coin: another PQ input costs more than the dust it would save.
        const CAmount target = sendAmount + curFee;
        selected.clear();
        CAmount sum = 0;
        for (const COutput& c : coins) {
            if (sum >= target) break;
            selected.push_back(c);
            sum += c.Value();
        }
        if (sum < target) {
            if (addCoinbase()) {
                // Start again with the coinbase among the candidates (the fee is settled anew).
                curFee = fee.value_or(LEGACY_DEFAULT_FEE);
                round = -1;
                continue;
            }
            if (!yedRefusal.empty()) throw JSONRPCError(RPC_WALLET_ERROR, yedRefusal);
            throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, PQInsufficientFunds(
                               strprintf("Insufficient transparent funds, have %s, need %s",
                                         FormatMoney(sum), FormatMoney(target)),
                               false, leftOut(!coinbaseCoins.empty())));
        }
        // A send that spends coinbase makes no change output: what is left over is refused below.
        const bool spendsCoinbase = !coinbaseFree && std::any_of(selected.begin(), selected.end(), [](const COutput& o) { return o.fIsCoinbase; });
        change = sum - target;
        // Change below the post-quantum dust threshold (priced on the real spend size) goes to the fee, as
        // sendtoaddress does: no dust output is made.
        CAmount dustToFee = 0;
        if (change > 0 && change < GetPQDustThreshold(CTxOut(change, changeScript), ::minRelayTxFee)) {
            dustToFee = change;
            change = 0;
        }

        std::vector<std::pair<CScript, CAmount>> ins;
        std::vector<CScript> prevScripts;
        SpendableInputs selectedInputs;
        for (const COutput& c : selected) {
            ins.emplace_back(c.tx->vout[c.i].scriptPubKey, c.Value());
            prevScripts.push_back(c.tx->vout[c.i].scriptPubKey);
            selectedInputs.utxos.push_back(c);
        }
        std::vector<CTxOut> outs = tOuts;
        std::vector<PQPayment> pqOuts = pqPayments;
        if (change > 0 && !spendsCoinbase) {
            outs.emplace_back(change, changeScript);
            pqOuts.push_back({source, change, true});
        }
        // 6.x: the Sapling builder pads a lone output to two (as CalcZIP317Fee counts them).
        const CTransaction shape = PQFeeShape(nHeight, ins, outs, 0, PadCount(saplingOutputs));
        EnsurePQShapeStandard(shape, prevScripts, selected.size());
        // The fee this shape pays without a PQ input (the -feepolicy default) is the base of the PQ rule.
        const CAmount base = fee.has_value() ? fee.value() :
            CalcZIP317Fee(wallet, selectedInputs, resolvedPayments, std::nullopt, consensusBranchId, pqOuts, sharePQ);
        const CAmount needed = PQBuilderFee(base, shape);
        if (needed <= curFee) {
            if (spendsCoinbase && change > 0) {
                throw JSONRPCError(RPC_WALLET_ERROR, PQCoinbaseChangeRefusal(change, sum, curFee));
            }
            curFee += dustToFee;
            break;
        }
        if (fee.has_value()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf(
                "Fee %s is below the %s this post-quantum spend needs", FormatMoney(fee.value()), FormatMoney(needed)));
        }
        curFee = needed;
    }
    // Beta2 (review L-1): the fee this send pays, computed or given, within the PQ cap before anything is signed.
    EnsurePQFeeWithinCap(curFee);

    SpendableInputs spendable;
    spendable.utxos = selected;
    Payments resolved(resolvedPayments);
    for (const PQPayment& pq : pqPayments) {
        resolved.AddPQPayment(pq);
    }
    if (change > 0) {
        // beta2 D-4: change from a post-quantum address returns to that address (same scheme, no new key).
        resolved.AddPQPayment({source, change, true});
    }
    const auto ovks = LegacyOVKsForShielding(wallet);
    // Lock the selected coins before cs_wallet is released: the operation signs them for up to ~33 s (100 SLH-DSA
    // inputs) after this returns, and a concurrent send from the same address would otherwise select the same coins
    // and fail only after its own signing. The operation's LockSpendable re-locks them (a no-op) and its
    // UnlockSpendable releases them after the broadcast or on any failure, as for every other send.
    for (const COutput& c : selected) {
        COutPoint outpt(c.tx->GetHash(), c.i);
        wallet.LockCoin(outpt);
    }
    return TransactionEffects(
            anchorConfirmations,
            spendable,
            resolved,
            std::nullopt,
            curFee,
            ovks.first,
            ovks.second,
            anchorHeight);
}

const SpendableInputs& InputSelection::GetInputs() const {
    return inputs;
}

const Payments& InputSelection::GetPayments() const {
    return payments;
}

CAmount InputSelection::GetFee() const {
    return fee;
}

const std::optional<ChangeAddress> InputSelection::GetChangeAddress() const {
    return changeAddr;
}

CAmount WalletTxBuilder::DefaultDustThreshold() const {
    CKey secret{CKey::TestOnlyRandomKey(true)};
    CScript scriptPubKey = GetScriptForDestination(secret.GetPubKey().GetID());
    CTxOut txout(CAmount(1), scriptPubKey);
    return txout.GetDustThreshold();
}

SpendableInputs WalletTxBuilder::FindAllSpendableInputs(
        const CWallet& wallet,
        const ZTXOSelector& selector,
        int32_t minDepth) const
{
    LOCK2(cs_main, wallet.cs_wallet);
    return wallet.FindSpendableInputs(selector, minDepth, std::nullopt);
}

CAmount GetConstrainedFee(
        const CWallet& wallet,
        const std::optional<SpendableInputs>& inputs,
        const std::vector<ResolvedPayment>& payments,
        const std::optional<ChangeAddress>& changeAddr,
        uint32_t consensusBranchId,
        const std::vector<PQPayment>& pqPayments = {})
{
    // We know that minRelayFee <= MINIMUM_FEE <= conventional_fee, so we can use an arbitrary
    // transaction size when constraining the fee, because we are guaranteed to already satisfy the
    // lower bound.
    constexpr unsigned int DUMMY_TX_SIZE = 1;

    return CWallet::ConstrainFee(
            CalcZIP317Fee(wallet, inputs, payments, changeAddr, consensusBranchId, pqPayments),
            DUMMY_TX_SIZE);
}

/** The PQREADY coinbase rule, step 2 (doc/pqready.md): from that height no coinbase coin is under the shielding
 *  rule, whatever its script (IsCoinbaseShieldingWaived), so a selection that holds transparent coinbase may pay
 *  a transparent recipient and make change like any other. cs_main is held (ResolveInputsAndPayments). */
static bool CoinbaseReleasedNext()
{
    AssertLockHeld(cs_main);
    return IsPQCoinbaseStep2Active(Params().GetConsensus(), chainActive.Height() + 1);
}

static tl::expected<void, InputSelectionError>
AddChangePayment(
        const SpendableInputs& spendable,
        Payments& resolvedPayments,
        const ChangeAddress& changeAddr,
        CAmount changeAmount,
        CAmount targetAmount)
{
    assert(changeAmount > 0);

    // When spending transparent coinbase outputs, all inputs must be fully consumed.
    if (spendable.HasTransparentCoinbase() && !CoinbaseReleasedNext()) {
        return tl::make_unexpected(ChangeNotAllowedError(spendable.Total(), targetAmount));
    }

    examine(changeAddr, match {
        // TODO: Once we can add Sprout change to `resolvedPayments`, we don’t need to pass
        //       `changeAddr` around the rest of these functions.
        [](const libzcash::SproutPaymentAddress&) {},
        [](const libzcash::SproutViewingKey&) {},
        [&](const auto& sendTo) {
            resolvedPayments.AddPayment(
                    ResolvedPayment(std::nullopt, sendTo, changeAmount, std::nullopt, true));
        }
    });

    return {};
}

/// On the initial call, we haven’t yet selected inputs, so we assume the outputs dominate the
/// actions.
///
/// 1. calc fee using only resolvedPayments to set a lower bound on the actual fee
///    • this also needs to know which pool change is going to, so it can determine what the fee is
///      with change _if_ there is change
/// 2. iterate over LimitToAmount until the updated fee (now including spends) matches the expected
///    fee
tl::expected<
    std::tuple<SpendableInputs, CAmount, std::optional<ChangeAddress>>,
    InputSelectionError>
WalletTxBuilder::IterateLimit(
        CWallet& wallet,
        const ZTXOSelector& selector,
        const TransactionStrategy& strategy,
        CAmount sendAmount,
        CAmount dustThreshold,
        const SpendableInputs& spendable,
        Payments& resolved,
        bool afterNU5,
        uint32_t consensusBranchId) const
{
    SpendableInputs spendableMut;

    auto previousFee = MINIMUM_FEE;
    auto updatedFee = GetConstrainedFee(wallet, std::nullopt, resolved.GetResolvedPayments(), std::nullopt, consensusBranchId, resolved.GetPQPayments());
    // This is used to increase the target amount just enough (generally by 0 or 1) to force
    // selection of additional notes.
    CAmount bumpTargetAmount{0};
    std::optional<ChangeAddress> changeAddr;
    CAmount changeAmount{0};
    CAmount targetAmount{0};

    do {
        // NB: This makes a fresh copy so that we start from the full set of notes when we re-limit.
        spendableMut = spendable;

        targetAmount = sendAmount + updatedFee;

        // TODO: the set of recipient pools is not quite sufficient information here; we should
        // probably perform note selection at the same time as we're performing resolved payment
        // construction above.
        bool foundSufficientFunds =
            spendableMut.LimitToAmount(
                    targetAmount + bumpTargetAmount,
                    dustThreshold,
                    resolved.GetRecipientPools());
        changeAmount = spendableMut.Total() - targetAmount;
        if (foundSufficientFunds) {
            // Don’t want to generate a change address if we don’t need one (because it could be
            // fresh) and once we generate it, hold onto it. But we still don’t have a guarantee
            // that we won’t end up discarding it.
            if (changeAmount > 0 && !changeAddr.has_value()) {
                auto maybeChangeAddr = GetChangeAddress(
                        wallet,
                        selector,
                        spendableMut,
                        resolved,
                        strategy,
                        afterNU5);

                if (maybeChangeAddr.has_value()) {
                    changeAddr = maybeChangeAddr.value();
                } else {
                    return tl::make_unexpected(maybeChangeAddr.error());
                }
            }
            previousFee = updatedFee;
            updatedFee = GetConstrainedFee(
                    wallet,
                    spendableMut,
                    resolved.GetResolvedPayments(),
                    changeAmount > 0 ? changeAddr : std::nullopt,
                    consensusBranchId,
                    resolved.GetPQPayments());
        } else {
            return tl::make_unexpected(
                    ReportInvalidFunds(
                            spendableMut,
                            bumpTargetAmount != 0,
                            previousFee,
                            dustThreshold,
                            targetAmount,
                            changeAmount));
        }
        // This happens when we have exactly `MARGINAL_FEE` change, then add a change output that
        // causes the conventional fee to consume that change, leaving us with no change, which then
        // lowers the fee.
        if (updatedFee < previousFee) {
            // Bump the updated fee so that we don’t exit the loop, but should force us to take an
            // extra note (or fail) in the next `LimitToAmount`.
            bumpTargetAmount = 1;
        }
    } while (updatedFee != previousFee);

    if (changeAmount > 0) {
        assert(changeAddr.has_value());

        auto changeRes =
            AddChangePayment(spendableMut, resolved, changeAddr.value(), changeAmount, targetAmount);
        if (!changeRes.has_value()) {
            return tl::make_unexpected(changeRes.error());
        }
    }

    return std::make_tuple(spendableMut, updatedFee, changeAddr);
}

tl::expected<InputSelection, InputSelectionError>
WalletTxBuilder::ResolveInputsAndPayments(
        CWallet& wallet,
        const ZTXOSelector& selector,
        const SpendableInputs& spendable,
        const std::vector<Payment>& payments,
        const TransactionStrategy& strategy,
        const std::optional<CAmount>& fee,
        bool afterNU5,
        uint32_t consensusBranchId) const
{
    LOCK2(cs_main, wallet.cs_wallet);

    // This is a simple greedy algorithm to attempt to preserve requested
    // transactional privacy while moving as much value to the most recent pool
    // as possible.  This will also perform opportunistic shielding if the
    // transaction strategy permits.

    CAmount maxSaplingAvailable = spendable.GetSaplingTotal();
    CAmount maxOrchardAvailable = spendable.GetOrchardTotal();
    uint32_t orchardOutputs{0};

    // we can only select Orchard addresses if we’re not sending from Sprout, since there is no tx
    // version where both Sprout and Orchard are valid.
    bool canResolveOrchard = afterNU5 && !selector.SelectsSprout();
    std::vector<ResolvedPayment> resolvedPayments;
    std::vector<PQPayment> pqPayments;
    std::optional<AddressResolutionError> resolutionError;
    for (const auto& payment : payments) {
        if (const PQRecipient* pq = payment.GetPQAddress()) {
            // A post-quantum recipient is a transparent recipient (beta2 D-5).
            if (!strategy.AllowRevealedRecipients()) {
                return tl::make_unexpected(AddressResolutionError::TransparentRecipientNotAllowed);
            }
            pqPayments.push_back({*pq, payment.GetAmount(), false});
            continue;
        }
        auto res = ResolvePayment(payment, canResolveOrchard, strategy, maxSaplingAvailable, maxOrchardAvailable, orchardOutputs);
        (void)res.map([&](const ResolvedPayment& rpayment) { resolvedPayments.emplace_back(rpayment); });
        if (!res.has_value()) {
            return tl::make_unexpected(res.error());
        }
    }
    auto resolved = Payments(resolvedPayments);
    for (const PQPayment& pq : pqPayments) {
        resolved.AddPQPayment(pq);
    }

    if (orchardOutputs > this->maxOrchardActions) {
        return tl::make_unexpected(
                ExcessOrchardActionsError(
                        ActionSide::Output,
                        orchardOutputs,
                        this->maxOrchardActions));
    }

    // Set the dust threshold so that we can select enough inputs to avoid
    // creating dust change amounts.
    CAmount dustThreshold{this->DefaultDustThreshold()};

    // Determine the target totals
    CAmount sendAmount{0};
    for (const auto& payment : payments) {
        sendAmount += payment.GetAmount();
    }

    SpendableInputs spendableMut;
    CAmount finalFee;
    CAmount targetAmount;
    std::optional<ChangeAddress> changeAddr;
    if (fee.has_value()) {
        spendableMut = spendable;
        finalFee = fee.value();
        targetAmount = sendAmount + finalFee;
        // TODO: the set of recipient pools is not quite sufficient information here; we should
        // probably perform note selection at the same time as we're performing resolved payment
        // construction above.
        bool foundSufficientFunds = spendableMut.LimitToAmount(
                targetAmount,
                dustThreshold,
                resolved.GetRecipientPools());
        CAmount changeAmount{spendableMut.Total() - targetAmount};
        if (!foundSufficientFunds) {
            return tl::make_unexpected(
                    ReportInvalidFunds(
                            spendableMut,
                            false,
                            finalFee,
                            dustThreshold,
                            targetAmount,
                            changeAmount));
        }
        if (changeAmount > 0) {
            auto maybeChangeAddr = GetChangeAddress(
                    wallet,
                    selector,
                    spendableMut,
                    resolved,
                    strategy,
                    afterNU5);

            if (maybeChangeAddr.has_value()) {
                changeAddr = maybeChangeAddr.value();
            } else {
                return tl::make_unexpected(maybeChangeAddr.error());
            }

            // TODO: This duplicates the check in the `else` branch of the containing `if`. Until we
            //       can add Sprout change to `Payments` (#5660), we need to check this before
            //       adding the change payment. We can remove this check and make the later one
            //       unconditional once that’s fixed.
            auto conventionalFee =
                CalcZIP317Fee(wallet, spendableMut, resolved.GetResolvedPayments(), changeAddr, consensusBranchId, resolved.GetPQPayments());
            if (finalFee > WEIGHT_RATIO_CAP * conventionalFee) {
                return tl::make_unexpected(AbsurdFeeError(conventionalFee, finalFee));
            }
            auto changeRes =
                AddChangePayment(spendableMut, resolved, changeAddr.value(), changeAmount, targetAmount);
            if (!changeRes.has_value()) {
                return tl::make_unexpected(changeRes.error());
            }
        } else {
            auto conventionalFee =
                CalcZIP317Fee(wallet, spendableMut, resolved.GetResolvedPayments(), std::nullopt, consensusBranchId, resolved.GetPQPayments());
            if (finalFee > WEIGHT_RATIO_CAP * conventionalFee) {
                return tl::make_unexpected(AbsurdFeeError(resolved.Total(), finalFee));
            }
        }
    } else {
        auto limitResult = IterateLimit(wallet, selector, strategy, sendAmount, dustThreshold, spendable, resolved, afterNU5, consensusBranchId);
        if (limitResult.has_value()) {
            std::tie(spendableMut, finalFee, changeAddr) = limitResult.value();
            targetAmount = sendAmount + finalFee;
        } else {
            return tl::make_unexpected(limitResult.error());
        }
    }

    // When spending transparent coinbase outputs they may only be sent to shielded recipients.
    if (spendableMut.HasTransparentCoinbase() && resolved.HasTransparentRecipient() && !CoinbaseReleasedNext()) {
        return tl::make_unexpected(AddressResolutionError::TransparentRecipientNotAllowed);
    }

    if (spendableMut.orchardNoteMetadata.size() > this->maxOrchardActions) {
        return tl::make_unexpected(
                ExcessOrchardActionsError(
                        ActionSide::Input,
                        spendableMut.orchardNoteMetadata.size(),
                        this->maxOrchardActions));
    }

    return InputSelection(spendableMut, resolved, finalFee, changeAddr);
}

std::pair<uint256, uint256>
GetOVKsForUFVK(const UnifiedFullViewingKey& ufvk, const SpendableInputs& spendable)
{
    if (!spendable.orchardNoteMetadata.empty()) {
        auto fvk = ufvk.GetOrchardKey();
        // Orchard notes will not have been selected if the UFVK does not contain an Orchard key.
        assert(fvk.has_value());
        return std::make_pair(
                fvk.value().ToInternalOutgoingViewingKey(),
                fvk.value().ToExternalOutgoingViewingKey());
    } else if (!spendable.saplingNoteEntries.empty()) {
        auto dfvk = ufvk.GetSaplingKey();
        // Sapling notes will not have been selected if the UFVK does not contain a Sapling key.
        assert(dfvk.has_value());
        return dfvk.value().GetOVKs();
    } else if (!spendable.utxos.empty()) {
        // Transparent UTXOs will not have been selected if the UFVK does not contain a transparent
        // key.
        auto tfvk = ufvk.GetTransparentKey();
        assert(tfvk.has_value());
        return tfvk.value().GetOVKsForShielding();
    } else {
        // This should be unreachable.
        throw std::runtime_error("No spendable inputs.");
    }
}

std::pair<uint256, uint256> WalletTxBuilder::SelectOVKs(
        const CWallet& wallet,
        const ZTXOSelector& selector,
        const SpendableInputs& spendable) const
{
    return examine(selector.GetPattern(), match {
        [&](const CKeyID& keyId) {
            return LegacyOVKsForShielding(wallet);
        },
        [&](const CScriptID& keyId) {
            return LegacyOVKsForShielding(wallet);
        },
        [&](const libzcash::SproutPaymentAddress&) {
            return LegacyOVKsForShielding(wallet);
        },
        [&](const libzcash::SproutViewingKey&) {
            return LegacyOVKsForShielding(wallet);
        },
        [&](const libzcash::SaplingPaymentAddress& addr) {
            libzcash::SaplingExtendedSpendingKey extsk;
            if (!wallet.GetSaplingExtendedSpendingKey(addr, extsk)) ThrowKeyNotReadable();
            return extsk.ToXFVK().GetOVKs();
        },
        [](const libzcash::SaplingExtendedFullViewingKey& sxfvk) {
            return sxfvk.GetOVKs();
        },
        [&](const UnifiedAddress& ua) {
            auto ufvk = wallet.GetUFVKForAddress(ua);
            // This is safe because spending key checks will have ensured that we have a UFVK
            // corresponding to this address.
            assert(ufvk.has_value());
            return GetOVKsForUFVK(ufvk.value().ToFullViewingKey(), spendable);
        },
        [&](const UnifiedFullViewingKey& ufvk) {
            return GetOVKsForUFVK(ufvk, spendable);
        },
        [&](const AccountZTXOPattern& acct) {
            if (acct.GetAccountId() == ZCASH_LEGACY_ACCOUNT) {
                return LegacyOVKsForShielding(wallet);
            } else {
                auto ufvk = wallet.GetUnifiedFullViewingKeyByAccount(acct.GetAccountId());
                // By definition, we have a UFVK for every known non-legacy account.
                assert(ufvk.has_value());
                return GetOVKsForUFVK(ufvk.value().ToFullViewingKey(), spendable);
            }
        },
    });
}

PrivacyPolicy TransactionEffects::GetRequiredPrivacyPolicy() const
{
    if (!spendable.utxos.empty()) {
        std::set<CTxDestination> receivedAddrs;
        for (const auto& utxo : spendable.utxos) {
            if (utxo.destination.has_value()) {
                receivedAddrs.insert(utxo.destination.value());
            } else {
                throw std::runtime_error("Can’t spend a multisig UTXO via WalletTxBuilder.");
            }
        }

        if (receivedAddrs.size() > 1) {
            if (payments.HasTransparentRecipient()) {
                return PrivacyPolicy::NoPrivacy;
            } else {
                return PrivacyPolicy::AllowLinkingAccountAddresses;
            }
        } else if (payments.HasTransparentRecipient()) {
            return PrivacyPolicy::AllowFullyTransparent;
        } else {
            return PrivacyPolicy::AllowRevealedSenders;
        }
    } else if (payments.HasTransparentRecipient()) {
        return PrivacyPolicy::AllowRevealedRecipients;
    } else if (!spendable.orchardNoteMetadata.empty() && payments.HasSaplingRecipient()
               || !spendable.saplingNoteEntries.empty() && payments.HasOrchardRecipient()
               || !spendable.sproutNoteEntries.empty() && payments.HasSaplingRecipient()) {
        // TODO: This should only trigger when there is a non-zero valueBalance.
        return PrivacyPolicy::AllowRevealedAmounts;
    } else {
        return PrivacyPolicy::FullPrivacy;
    }
}

bool TransactionEffects::InvolvesOrchard() const
{
    return spendable.GetOrchardTotal() > 0 || payments.HasOrchardRecipient();
}

std::string SaplingNoDepositMessage(const Consensus::Params& consensus, CAmount added)
{
    return strprintf(
        "Sapling no longer accepts new funds: from height %d no transaction may add value to the Sapling pool, and this one "
        "would add %s YEC (bad-txns-sapling-no-deposit). Send to a transparent, post-quantum or Yugen address; "
        "Sapling notes can still be spent, with Sapling change.",
        consensus.nSaplingNoDepositHeight, FormatMoney(added));
}

std::optional<std::string> TransactionEffects::SaplingNoDepositRefusal(const Consensus::Params& consensus, int nextHeight) const
{
    if (!IsSaplingNoDepositActive(consensus, nextHeight)) return std::nullopt;
    const CAmount added = payments.GetSaplingTotal() - spendable.GetSaplingTotal();
    if (added <= 0) return std::nullopt;
    return SaplingNoDepositMessage(consensus, added);
}

TransactionBuilderResult TransactionEffects::ApproveAndBuild(
        const CChainParams& params,
        const CWallet& wallet,
        const CChain& chain,
        const TransactionStrategy& strategy) const
{
    auto requiredPrivacy = this->GetRequiredPrivacyPolicy();
    if (!strategy.IsCompatibleWith(requiredPrivacy)) {
        return TransactionBuilderResult(strprintf(
            "The specified privacy policy, %s, does not permit the creation of "
            "the requested transaction. Select %s to allow this transaction "
            "to be constructed.",
            strategy.PolicyName(),
            TransactionStrategy::ToString(requiredPrivacy)
            + (requiredPrivacy == PrivacyPolicy::NoPrivacy ? "" : " or weaker")));
    }

    int nextBlockHeight = chain.Height() + 1;

    // Sapling no-deposit: refused here, before any proof is made.
    if (auto refusal = SaplingNoDepositRefusal(params.GetConsensus(), nextBlockHeight)) {
        return TransactionBuilderResult(refusal.value());
    }

    // Allow Orchard recipients by setting an Orchard anchor.
    std::optional<uint256> orchardAnchor;
    if (spendable.sproutNoteEntries.empty()
        && (InvolvesOrchard() || nPreferredTxVersion > ZIP225_MIN_TX_VERSION)
        && this->anchorConfirmations > 0)
    {
        LOCK(cs_main);
        auto anchorBlockIndex = chain[this->anchorHeight];
        assert(anchorBlockIndex != nullptr);
        orchardAnchor = anchorBlockIndex->hashFinalOrchardRoot;
    }

    // Track the total of notes that we've added to the builder. This
    // shouldn't strictly be necessary, given `spendable.LimitToAmount`
    CAmount totalSpend = 0;

    // Create Sapling outpoints
    std::vector<SaplingOutPoint> saplingOutPoints;
    std::vector<SaplingNote> saplingNotes;
    std::vector<SaplingExtendedSpendingKey> saplingKeys;

    for (const auto& t : spendable.saplingNoteEntries) {
        saplingOutPoints.push_back(t.op);
        saplingNotes.push_back(t.note);

        libzcash::SaplingExtendedSpendingKey saplingKey;
        if (!wallet.GetSaplingExtendedSpendingKey(t.address, saplingKey)) ThrowKeyNotReadable();
        saplingKeys.push_back(saplingKey);

        totalSpend += t.note.value();
    }

    // Fetch Sapling anchor and witnesses, and Orchard Merkle paths.
    uint256 saplingAnchor;
    std::vector<std::optional<SaplingWitness>> witnesses;
    std::vector<std::pair<libzcash::OrchardSpendingKey, orchard::SpendInfo>> orchardSpendInfo;
    {
        LOCK(wallet.cs_wallet);
        if (!wallet.GetSaplingNoteWitnesses(
                    saplingOutPoints,
                    anchorConfirmations,
                    witnesses,
                    saplingAnchor)) {
            // This error should not appear once we're nAnchorConfirmations blocks past
            // Sapling activation.
            return TransactionBuilderResult("Insufficient Sapling witnesses.");
        }

        if (orchardAnchor.has_value()) {
            orchardSpendInfo = wallet.GetOrchardSpendInfo(
                    spendable.orchardNoteMetadata,
                    anchorConfirmations,
                    orchardAnchor.value());
        }
    }

    auto builder = TransactionBuilder(params, nextBlockHeight, orchardAnchor, saplingAnchor, &wallet);
    builder.SetFee(fee);

    // Add Orchard spends
    for (size_t i = 0; i < orchardSpendInfo.size(); i++) {
        auto spendInfo = std::move(orchardSpendInfo[i]);
        if (!builder.AddOrchardSpend(
            std::move(spendInfo.first),
            std::move(spendInfo.second)))
        {
            return TransactionBuilderResult(
                strprintf("Failed to add Orchard note to transaction (check %s for details)", GetDebugLogPath())
            );
        } else {
            totalSpend += spendInfo.second.Value();
        }
    }

    // Add Sapling spends
    for (size_t i = 0; i < saplingNotes.size(); i++) {
        if (!witnesses[i]) {
            return TransactionBuilderResult(strprintf(
                "Missing witness for Sapling note at outpoint %s",
                spendable.saplingNoteEntries[i].op.ToString()
            ));
        }

        builder.AddSaplingSpend(saplingKeys[i], saplingNotes[i], witnesses[i].value());
    }

    // Add outputs
    for (const auto& r : payments.GetResolvedPayments()) {
        std::optional<TransactionBuilderResult> result;
        examine(r.address, match {
            [&](const CKeyID& keyId) {
                if (r.memo.has_value()) {
                    result = TransactionBuilderResult("Memos cannot be sent to transparent addresses.");
                } else {
                    builder.AddTransparentOutput(keyId, r.amount);
                }
            },
            [&](const CScriptID& scriptId) {
                if (r.memo.has_value()) {
                    result = TransactionBuilderResult("Memos cannot be sent to transparent addresses.");
                } else {
                    builder.AddTransparentOutput(scriptId, r.amount);
                }
            },
            [&](const libzcash::SaplingPaymentAddress& addr) {
                builder.AddSaplingOutput(
                        r.isInternal ? internalOVK : externalOVK,
                        addr,
                        r.amount,
                        r.memo);
            },
            [&](const libzcash::OrchardRawAddress& addr) {
                builder.AddOrchardOutput(
                        r.isInternal ? internalOVK : externalOVK,
                        addr,
                        r.amount,
                        r.memo);
            },
        });
        if (result.has_value()) {
            return result.value();
        }
    }
    // Post-quantum (TX_PQPKH) outputs, change included (beta2 D-2, D-4).
    for (const PQPayment& pq : payments.GetPQPayments()) {
        builder.AddTransparentOutput(GetScriptForDestination(PQRecipientDestination(pq.address)), pq.amount);
    }

    // Add transparent utxos. A post-quantum coin is added unsigned and signed after Build() under the vault
    // flags (beta2 D-2, D-6; SignPQBuilderInputs); every other one is signed by Build().
    std::vector<PQBuilderInput> pqInputs;
    std::vector<CTxOut> spentOutputs;
    for (const auto& out : spendable.utxos) {
        const CTxOut& txOut = out.tx->vout[out.i];
        const COutPoint outPoint(out.tx->GetHash(), out.i);
        if (IsPQKeyScript(txOut.scriptPubKey)) {
            pqInputs.push_back(PQBuilderInput{spentOutputs.size(), outPoint, txOut.scriptPubKey, txOut.nValue});
            builder.AddTransparentInputUnsigned(outPoint, txOut.scriptPubKey, txOut.nValue);
        } else {
            builder.AddTransparentInput(outPoint, txOut.scriptPubKey, txOut.nValue);
        }
        spentOutputs.push_back(txOut);

        totalSpend += txOut.nValue;
    }

    // Find Sprout witnesses
    // When spending notes, take a snapshot of note witnesses and anchors as the treestate will
    // change upon arrival of new blocks which contain joinsplit transactions.  This is likely
    // to happen as creating a chained joinsplit transaction can take longer than the block interval.
    // So, we need to take locks on cs_main and wallet.cs_wallet so that the witnesses aren't
    // updated.
    //
    // TODO: these locks would ideally be shared for selection of Sapling anchors and witnesses
    // as well.
    std::vector<std::optional<SproutWitness>> vSproutWitnesses;
    {
        LOCK2(cs_main, wallet.cs_wallet);
        std::vector<JSOutPoint> vOutPoints;
        for (const auto& t : spendable.sproutNoteEntries) {
            vOutPoints.push_back(t.jsop);
        }

        // inputAnchor is not needed by builder.AddSproutInput as it is for Sapling.
        uint256 inputAnchor;
        if (!wallet.GetSproutNoteWitnesses(vOutPoints, anchorConfirmations, vSproutWitnesses, inputAnchor)) {
            // This error should not appear once we're nAnchorConfirmations blocks past
            // Sprout activation.
            return TransactionBuilderResult("Insufficient Sprout witnesses.");
        }
    }

    // Add Sprout spends
    for (int i = 0; i < spendable.sproutNoteEntries.size(); i++) {
        const auto& t = spendable.sproutNoteEntries[i];
        libzcash::SproutSpendingKey sk;
        if (!wallet.GetSproutSpendingKey(t.address, sk)) ThrowKeyNotReadable();

        builder.AddSproutInput(sk, t.note, vSproutWitnesses[i].value());

        totalSpend += t.note.value();
    }

    // TODO: We currently can’t store Sprout change in `Payments`, so we only validate the
    //       spend/output balance in the case that `TransactionBuilder` doesn’t need to
    //       (re)calculate the change. In future, we shouldn’t rely on `TransactionBuilder` ever
    //       calculating change. (#5660)
    if (changeAddr.has_value()) {
        examine(changeAddr.value(), match {
            [&](const SproutPaymentAddress& addr) {
                builder.SendChangeToSprout(addr);
            },
            [&](const RecipientAddress&) {
                assert(totalSpend == payments.Total() + fee);
            }
        });
    }

    if (!pqInputs.empty() && totalSpend != payments.Total() + fee) {
        return TransactionBuilderResult("Post-quantum input does not match the built transaction");
    }

    // Build the transaction (Sapling proofs are made here, with no lock held)
    auto result = builder.Build();

    if (result.IsTx() && !pqInputs.empty()) {
        // The post-quantum inputs, signed under the vault flags of the builder's height (beta2 D-2), and the
        // signed transaction re-priced: the estimate must cover it.
        CMutableTransaction mtx(result.GetTxOrThrow());
        SignPQBuilderInputs(mtx, pqInputs, spentOutputs, nextBlockHeight);
        const CTransaction signedTx(mtx);
        const CAmount needed = PQBuilderFee(fee, signedTx);
        if (needed > fee) {
            throw JSONRPCError(RPC_WALLET_ERROR, strprintf(
                "Post-quantum fee estimate %s fell short of the %s the signed transaction needs",
                FormatMoney(fee), FormatMoney(needed)));
        }
        result = TransactionBuilderResult(signedTx);
    }

    if (result.IsTx()) {
        auto minRelayFee =
            ::minRelayTxFee.GetFeeForRelay(
                    ::GetSerializeSize(result.GetTxOrThrow(), SER_NETWORK, PROTOCOL_VERSION));
        // This should only be possible if a user has provided an explicit fee.
        if (fee < minRelayFee) {
            return TransactionBuilderResult(
                    strprintf(
                            "Fee (%s) is below the minimum relay fee for this transaction (%s)",
                            DisplayMoney(fee),
                            DisplayMoney(minRelayFee)));
        }
    }

    return result;
}

// TODO: Lock Orchard notes (#6226)
void TransactionEffects::LockSpendable(CWallet& wallet) const
{
    LOCK2(cs_main, wallet.cs_wallet);
    for (auto utxo : spendable.utxos) {
        COutPoint outpt(utxo.tx->GetHash(), utxo.i);
        wallet.LockCoin(outpt);
    }
    for (auto note : spendable.sproutNoteEntries) {
        wallet.LockNote(note.jsop);
    }
    for (auto note : spendable.saplingNoteEntries) {
        wallet.LockNote(note.op);
    }
}

// TODO: Unlock Orchard notes (#6226)
void TransactionEffects::UnlockSpendable(CWallet& wallet) const
{
    LOCK2(cs_main, wallet.cs_wallet);
    for (auto utxo : spendable.utxos) {
        COutPoint outpt(utxo.tx->GetHash(), utxo.i);
        wallet.UnlockCoin(outpt);
    }
    for (auto note : spendable.sproutNoteEntries) {
        wallet.UnlockNote(note.jsop);
    }
    for (auto note : spendable.saplingNoteEntries) {
        wallet.UnlockNote(note.op);
    }
}
