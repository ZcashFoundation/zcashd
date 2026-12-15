// Copyright (c) 2022 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "wallet/wallet_tx_builder.h"

#include "init.h"
#include "main.h"
#include "policy/policy.h"
#include "script/sign.h"
#include "util/moneystr.h"
#include "support/cleanse.h"
#include "zcash/Zcash.h"
#include "zip317.h"

#include <rust/bridge.h>

using namespace libzcash;

const std::string IRONWOOD_WALLET_UNSUPPORTED =
    "This transfer to an Orchard receiver is unsupported from NU6.3. For Ironwood, use "
    "z_shieldcoinbase to shield rewards, z_sendmany from transparent funds to one of this wallet's "
    "Unified Addresses with transparent change, or z_sendmany to pay transparent recipients.";

bool SelectsOnlyTransparent(const ZTXOSelector& selector)
{
    return selector.SelectsTransparent() && !selector.SelectsSprout() &&
        !selector.SelectsSapling() && !selector.SelectsOrchard();
}

bool IsIronwoodSweepPayment(const CWallet& wallet, const std::vector<Payment>& payments)
{
    if (payments.size() != 1) return false;
    const auto* ua = std::get_if<UnifiedAddress>(&payments[0].GetAddress());
    auto receiver = ua ? ua->GetOrchardReceiver() : std::nullopt;
    if (!receiver.has_value()) return false;
    LOCK(wallet.cs_wallet);
    return wallet.GetUFVKMetadataForReceiver(receiver.value()).has_value();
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

// The wallet's limits are the mempool's (D-14).
static_assert(PQ_WALLET_MAX_TX_BYTES == MAX_MEMPOOL_TX_SIZE, "wallet and mempool size limits differ");
static_assert(WALLET_MAX_PACKAGE_TRANSACTIONS == MAX_MEMPOOL_PACKAGE_TRANSACTIONS,
              "wallet and mempool package limits differ");

size_t PqSingleKeyScriptSize()
{
    static const size_t size = wallet_v7::pq_single_key_script_size(PQ_SCHEME_BONSAI);
    return size;
}

size_t PqSingleKeyInputSize()
{
    const size_t script = PqSingleKeyScriptSize();
    return PQ_INPUT_FIXED_SIZE + GetSizeOfCompactSize(script) + script;
}

static CAmount
CalcZIP317Fee(
        const CWallet& wallet,
        const std::optional<SpendableInputs>& inputs,
        const std::vector<ResolvedPayment>& payments,
        const std::optional<ChangeAddress>& changeAddr,
        bool nu8Active,
        uint32_t consensusBranchId)
{
    std::vector<CTxOut> vout{};
    size_t sproutOutputCount{}, saplingOutputCount{}, orchardOutputCount{}, pqOutputCount{};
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
            },
            [&](const libzcash::PqTransparentReceiver&) {
                ++pqOutputCount;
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
                    [&](const libzcash::OrchardRawAddress&) { ++orchardOutputCount; },
                    [&](const libzcash::PqTransparentReceiver&) { ++pqOutputCount; }
                });
            }
        });
    }

    std::vector<CTxIn> vin{};
    std::vector<size_t> pqInputScriptSizes;
    size_t sproutInputCount = 0;
    size_t saplingInputCount = 0;
    size_t orchardInputCount = 0;
    if (inputs.has_value()) {
        for (const auto& utxo : inputs.value().utxos) {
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
        pqInputScriptSizes.assign(inputs.value().pqCoins.size(), PqSingleKeyScriptSize());
    }
    // Common's v7 builder pads a Sapling bundle with spends to two outputs, and Zakura
    // counts the padding.
    size_t saplingOutputs = PadCount(saplingOutputCount);
    if ((!pqInputScriptSizes.empty() || pqOutputCount > 0) && saplingInputCount > 0) {
        saplingOutputs = std::max<size_t>(saplingOutputs, 2);
    }
    // From NU8, ZIP 317 counts 800 PQ input bytes or 160 legacy input bytes per
    // action. Like Common, we budget a sighash record for every legacy input
    // (`FeeRule::fee_required`, `InputSize::for_legacy_spend_at`).
    size_t logicalActionCount = CalculateLogicalActionCount(
            vin,
            vout,
            std::max(sproutInputCount, sproutOutputCount),
            saplingInputCount,
            saplingOutputs,
            PadCount(std::max(orchardInputCount, orchardOutputCount)),
            pqInputScriptSizes,
            pqOutputCount,
            nu8Active ? V7_SIGHASH_INFO_SIZE : 0,
            nu8Active ? TRANSPARENT_INPUT_BYTES_PER_ACTION : P2PKH_STANDARD_INPUT_SIZE);

    return CalculateConventionalFee(logicalActionCount);
}

/**
 * Returns true if the v7 builder can spend every input of `spendable`: no Sprout notes, no
 * Orchard notes from before NU6.3, and only P2PKH coins of compressed keys. It spends
 * Ironwood notes, as wallet-libraries `propose` does (iw6-1).
 */
static bool V7CanSpend(const CWallet& wallet, const SpendableInputs& spendable)
{
    if (!spendable.sproutNoteEntries.empty()) {
        return false;
    }
    for (const auto& note : spendable.orchardNoteMetadata) {
        if (!note.IsIronwood()) return false;
    }
    for (const auto& out : spendable.utxos) {
        CTxDestination dest;
        if (!ExtractDestination(out.tx->vout[out.i].scriptPubKey, dest)) return false;
        const CKeyID* keyId = std::get_if<CKeyID>(&dest);
        CPubKey pubKey;
        if (keyId == nullptr || !wallet.GetPubKey(*keyId, pubKey) || !pubKey.IsCompressed()) {
            return false;
        }
    }
    return true;
}

/**
 * Returns true if a send from `spendable` pays an Orchard receiver into Ironwood through the
 * v7 builder: NU8 is active at the next height and the inputs are PQ coins only. Zakura's
 * wallet prefers a payable shielded receiver to the PQ receiver of a Unified Address, and
 * pays PQ coins into Ironwood (wallet-libraries `from_payment_address` and `propose`;
 * case-189, iw6-2). This holds for another wallet's address too: from NU6.3 every wallet
 * pays an Orchard receiver into Ironwood.
 *
 * The rule needs PQ coins alone, because selection runs after resolution: from inputs
 * that also hold legacy coins or notes, selection may drop every PQ coin and leave an
 * Orchard payment that only the v7 builder can make. Such a send pays the PQ receiver.
 */
static bool PaysIronwoodFromPq(const SpendableInputs& spendable, bool afterNU5, bool nu8Active)
{
    return afterNU5 && nu8Active && spendable.HasPqInputs()
        && spendable.utxos.empty() && spendable.sproutNoteEntries.empty()
        && spendable.saplingNoteEntries.empty() && spendable.orchardNoteMetadata.empty();
}

/**
 * `avoidSapling` is set from NU8 when non-Sapling inputs are required. ZIP 219 then
 * forbids a Sapling output, so a Unified Address without a user-supplied memo resolves
 * to its PQ or transparent receiver when the strategy reveals recipients. Payments
 * carrying a memo stay Sapling rather than silently discarding the memo.
 *
 * `pqActive` is set when NU8 is active at the next height. A Unified Address then resolves
 * to its PQ receiver after its shielded receivers and before its legacy transparent ones
 * (wallet-libraries `from_payment_address`). The wallet refuses a PQ receiver of an unknown
 * scheme when the address has no legacy transparent receiver, and a PQ payment below the
 * PQ dust limit (wd-12).
 *
 * `v7Spendable` is false when the inputs include coins that the v7 builder cannot spend.
 * The address then resolves to its legacy transparent receiver, if it has one, so that a
 * send that worked before NU8 still builds.
 */
static tl::expected<ResolvedPayment, InputSelectionError>
ResolvePayment(
        const Payment& payment,
        bool orchardCompatible,
        bool allowOrchard,
        const TransactionStrategy& strategy,
        CAmount& maxSaplingAvailable,
        CAmount& maxOrchardAvailable,
        uint32_t& orchardOutputs,
        bool avoidSapling = false,
        bool pqActive = false,
        bool v7Spendable = true)
{
    return examine(payment.GetAddress(), match {
        [&](const CKeyID& p2pkh) -> tl::expected<ResolvedPayment, InputSelectionError> {
            if (strategy.AllowRevealedRecipients()) {
                return {{std::nullopt, p2pkh, payment.GetAmount(), payment.GetMemo(), false}};
            } else {
                return tl::make_unexpected(AddressResolutionError::TransparentRecipientNotAllowed);
            }
        },
        [&](const CScriptID& p2sh) -> tl::expected<ResolvedPayment, InputSelectionError> {
            if (strategy.AllowRevealedRecipients()) {
                return {{std::nullopt, p2sh, payment.GetAmount(), payment.GetMemo(), false}};
            } else {
                return tl::make_unexpected(AddressResolutionError::TransparentRecipientNotAllowed);
            }
        },
        [&](const SproutPaymentAddress&) -> tl::expected<ResolvedPayment, InputSelectionError> {
            return tl::make_unexpected(AddressResolutionError::SproutRecipientsNotSupported);
        },
        [&](const SaplingPaymentAddress& addr)
            -> tl::expected<ResolvedPayment, InputSelectionError> {
            if (strategy.AllowRevealedAmounts() || payment.GetAmount() <= maxSaplingAvailable) {
                if (!strategy.AllowRevealedAmounts()) {
                    maxSaplingAvailable -= payment.GetAmount();
                }
                return {{std::nullopt, addr, payment.GetAmount(), payment.GetMemo(), false}};
            } else {
                return tl::make_unexpected(AddressResolutionError::RevealingSaplingAmountNotAllowed);
            }
        },
        [&](const UnifiedAddress& ua) -> tl::expected<ResolvedPayment, InputSelectionError> {
            // ZIP 316 Address Expiry items are must-understand. The wallet cannot honour
            // them yet, so it refuses the address (wd-11; im-wallet-4).
            if (ua.GetExpiryHeight().has_value() || ua.GetExpiryTime().has_value()) {
                return tl::make_unexpected(AddressResolutionError::ExpiringAddressNotSupported);
            }
            if (!allowOrchard && ua.GetOrchardReceiver() && ua.GetKnownReceiverTypes().size() == 1) {
                return tl::make_unexpected(IronwoodUnsupportedError::UnsupportedReceiver);
            }
            if (orchardCompatible && allowOrchard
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
            }
            auto pq = ua.GetPqReceiver();
            const bool pqPayable = pqActive && pq.has_value() && pq->scheme == PQ_SCHEME_BONSAI;
            if (ua.GetSaplingReceiver().has_value()
                && (strategy.AllowRevealedAmounts() || payment.GetAmount() <= maxSaplingAvailable)
                && !(avoidSapling && strategy.AllowRevealedRecipients()
                     && !payment.GetMemo().has_value()
                     && (ua.GetP2SHReceiver().has_value() || ua.GetP2PKHReceiver().has_value()
                         || pqPayable))
                ) {
                if (!strategy.AllowRevealedAmounts()) {
                    maxSaplingAvailable -= payment.GetAmount();
                }
                return {{ua, ua.GetSaplingReceiver().value(), payment.GetAmount(), payment.GetMemo(), false}};
            } else {
                if (strategy.AllowRevealedRecipients()) {
                    const bool legacyTransparent =
                        ua.GetP2SHReceiver().has_value() || ua.GetP2PKHReceiver().has_value();
                    if (pq.has_value() && !legacyTransparent) {
                        if (!pqActive) {
                            return tl::make_unexpected(PqSendError::BeforeNU8);
                        } else if (!pqPayable) {
                            return tl::make_unexpected(PqSendError::UnknownScheme);
                        }
                    }
                    if (pqPayable && (v7Spendable || !legacyTransparent)) {
                        if (payment.GetAmount() < PQ_WALLET_DUST_LIMIT) {
                            return tl::make_unexpected(PqSendError::PaymentBelowDust);
                        }
                        // A PQ output copies the receiver's scheme and commitment (ZIP 273).
                        return {{ua, pq.value(), payment.GetAmount(), payment.GetMemo(), false}};
                    } else if (ua.GetP2SHReceiver().has_value()) {
                        return {{
                            ua, ua.GetP2SHReceiver().value(), payment.GetAmount(), payment.GetMemo(), false}};
                    } else if (ua.GetP2PKHReceiver().has_value()) {
                        return {{
                            ua, ua.GetP2PKHReceiver().value(), payment.GetAmount(), payment.GetMemo(), false}};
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
        bool allowOrchard,
        bool nu8Active,
        uint32_t consensusBranchId)
{
    bool orchardCompatible = afterNU5 && !selector.SelectsSprout();
    const bool avoidSapling =
        nu8Active && spendable.HasNonSaplingInputs() && !spendable.HasTransparentCoinbase();
    CAmount maxSaplingAvailable = spendable.GetSaplingTotal();
    CAmount maxOrchardAvailable = spendable.GetOrchardTotal();
    uint32_t orchardOutputs{0};
    const bool pqActive = nu8Active;
    const bool v7Spendable = V7CanSpend(wallet, spendable);
    // A send from PQ coins pays an Orchard receiver into Ironwood through the v7 builder.
    const bool allowOrchardRecipient = allowOrchard || PaysIronwoodFromPq(spendable, afterNU5, nu8Active);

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
                    orchardCompatible,
                    allowOrchardRecipient,
                    strategy,
                    tempMaxSapling,
                    tempMaxOrchard,
                    orchardOutputs,
                    avoidSapling,
                    pqActive,
                    v7Spendable)
                .and_then([&](const auto& rpayment) {
                    auto finalFee = fee.value_or(CalcZIP317Fee(wallet, spendable, {rpayment}, std::nullopt, nu8Active, consensusBranchId));
                    return ValidateAmount(spendable, finalFee)
                        .and_then([&](void) {
                            return ResolvePayment(
                                    Payment(netpay.first, spendable.Total() - finalFee, netpay.second),
                                    orchardCompatible,
                                    allowOrchardRecipient,
                                    strategy,
                                    maxSaplingAvailable,
                                    maxOrchardAvailable,
                                    orchardOutputs,
                                    avoidSapling,
                                    pqActive,
                                    v7Spendable)
                                .map([&](const auto& actualPayment) {
                                    return std::make_pair(actualPayment, finalFee);
                                });
                        });
                });
        });
}

/**
 * The size of the mempool dependency group that a transaction spending `parents` would
 * join: the mempool transactions connected to them through parents or children (Zakura
 * `VerifiedSet::dependency_group`). Counting stops at `WALLET_MAX_PACKAGE_TRANSACTIONS`.
 * A transaction's parents come from every outpoint it spends, PQ inputs included.
 */
static size_t MempoolDependencyGroupSize(const std::set<uint256>& parents)
{
    LOCK(mempool.cs);
    std::set<uint256> group;
    std::vector<uint256> pending(parents.begin(), parents.end());
    while (!pending.empty() && group.size() < WALLET_MAX_PACKAGE_TRANSACTIONS) {
        auto txid = pending.back();
        pending.pop_back();
        auto it = mempool.mapTx.find(txid);
        if (it == mempool.mapTx.end() || !group.insert(txid).second) {
            continue;
        }
        for (const auto& prevout : it->GetTx().GetAllPrevouts()) {
            pending.push_back(prevout.hash);
        }
        for (const auto& child : mempool.GetMemPoolChildren(it)) {
            pending.push_back(child->GetTx().GetHash());
        }
    }
    return group.size();
}

/** The transactions whose outputs `inputs` spend. */
static std::set<uint256> InputParents(const SpendableInputs& inputs)
{
    std::set<uint256> parents;
    for (const auto& utxo : inputs.utxos) {
        parents.insert(utxo.tx->GetHash());
    }
    for (const auto& coin : inputs.pqCoins) {
        parents.insert(coin.outpoint.hash);
    }
    return parents;
}

/**
 * An upper bound on the size of the v7 transaction that `inputs` and `payments` make: its
 * header, its transparent and PQ parts, and its shielded parts. The PQ inputs dominate it.
 */
static size_t EstimateV7Size(const SpendableInputs& inputs, const Payments& payments)
{
    // Header, counts, sighash records and the empty bundles' fields.
    size_t size = 100;
    size += inputs.utxos.size() * (P2PKH_STANDARD_INPUT_SIZE + 2);
    size += inputs.pqCoins.size() * PqSingleKeyInputSize();
    size_t saplingOutputs = 0;
    size_t ironwoodOutputs = 0;
    for (const auto& payment : payments.GetResolvedPayments()) {
        examine(payment.address, match {
            [&](const libzcash::PqTransparentReceiver&) { size += PQ_OUTPUT_SIZE; },
            [&](const libzcash::SaplingPaymentAddress&) { ++saplingOutputs; },
            [&](const libzcash::OrchardRawAddress&) { ++ironwoodOutputs; },
            [&](const auto&) { size += P2PKH_STANDARD_OUTPUT_SIZE + 2; },
        });
    }
    if (!inputs.saplingNoteEntries.empty() || saplingOutputs > 0) {
        size += inputs.saplingNoteEntries.size() * 384 + std::max<size_t>(saplingOutputs, 2) * 948 + 100;
    }
    // An Ironwood action is ZC_ZIP225_ORCHARD_MARGINAL_SIZE bytes (action, spend
    // authorization signature, proof share); the bundle adds ZC_ZIP225_ORCHARD_BASE_SIZE
    // bytes for the proof base, anchor, value balance, flags and binding signature. The
    // builder pads to two actions.
    const size_t ironwoodActions = std::max(inputs.orchardNoteMetadata.size(), ironwoodOutputs);
    if (ironwoodActions > 0) {
        size += std::max<size_t>(ironwoodActions, 2) * ZC_ZIP225_ORCHARD_MARGINAL_SIZE
            + ZC_ZIP225_ORCHARD_BASE_SIZE + 10;
    }
    return size;
}

tl::expected<ChangeAddress, AddressResolutionError>
WalletTxBuilder::GetChangeAddress(
        CWallet& wallet,
        const ZTXOSelector& selector,
        const SpendableInputs& spendable,
        const Payments& resolvedPayments,
        const TransactionStrategy& strategy,
        bool afterNU5,
        bool allowOrchard,
        bool nu8Active) const
{
    // Determine the account we're sending from.
    auto sendFromAccount = wallet.FindAccountForSelector(selector).value_or(ZCASH_LEGACY_ACCOUNT);

    // Return PQ change to the issued external index zero of a spent account,
    // including when every selected coin came from a historical higher index.
    if (spendable.HasPqInputs()) {
        auto lowest = std::min_element(
                spendable.pqCoins.begin(), spendable.pqCoins.end(),
                [](const PqCoin& a, const PqCoin& b) { return a.origin < b.origin; });
        // A PQ coinbase coin pays no transparent or PQ output where coinbase must be
        // shielded (ZIP 213, ZIP 273), so its change goes to the account's internal
        // Ironwood address (iw6-3).
        if (spendable.HasPqCoinbase()) {
            auto ironwood = wallet.GenerateChangeAddressForAccount(
                    lowest->origin.account, {OutputPool::Orchard});
            if (!ironwood.has_value()) {
                return tl::make_unexpected(AddressResolutionError::CouldNotResolveReceiver);
            }
            return ironwood.value();
        }
        if (!strategy.AllowRevealedRecipients()) {
            return tl::make_unexpected(AddressResolutionError::TransparentChangeNotAllowed);
        }
        const auto& origin = lowest->origin;
        LOCK(wallet.cs_wallet);
        auto address = wallet.GetIssuedPqAddress(PqKeyOrigin(origin.seedFp, origin.account, 0));
        auto receiver = address.has_value() ? address->GetPqReceiver() : std::nullopt;
        if (!receiver.has_value()) {
            return tl::make_unexpected(AddressResolutionError::CouldNotResolveReceiver);
        }
        return RecipientAddress(receiver.value());
    }

    // ZIP 219: from NU8, change goes to Sapling only when every input is a Sapling note.
    // Without another change pool, Sapling change stays, and PrepareTransaction refuses
    // the transaction with Zip219SaplingOutputError.
    bool dropSaplingChange = nu8Active && spendable.HasNonSaplingInputs();

    auto getAllowedChangePools = [&](const std::set<ReceiverType>& receiverTypes) {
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
                    if (afterNU5 && allowOrchard
                        && (!spendable.orchardNoteMetadata.empty() || strategy.AllowRevealedAmounts())) {
                        result.insert(OutputPool::Orchard);
                    }
                    break;
                case ReceiverType::PQ:
                    // PQ change is handled by the spendable.HasPqInputs() early return above.
                    break;
            }
        }
        if (dropSaplingChange) {
            result.erase(OutputPool::Sapling);
        }
        return result;
    };

    auto generateAccountChangeAddress = [&](
            libzcash::AccountId accountId,
            const std::set<ReceiverType>& receiverTypes)
        -> tl::expected<ChangeAddress, AddressResolutionError> {
        return wallet.GenerateChangeAddressForAccount(
                accountId,
                getAllowedChangePools(receiverTypes))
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
    };

    auto changeAddressForTransparentSelector = [&](const std::set<ReceiverType>& receiverTypes)
        -> tl::expected<ChangeAddress, AddressResolutionError> {
        auto addr = wallet.GenerateChangeAddressForAccount(
                sendFromAccount,
                getAllowedChangePools(receiverTypes));
        if (addr.has_value()) {
            return {addr.value()};
        } else {
            return tl::make_unexpected(AddressResolutionError::TransparentChangeNotAllowed);
        }
    };

    auto changeAddressForSaplingAddress = [&](const libzcash::SaplingPaymentAddress& addr)
        -> tl::expected<ChangeAddress, AddressResolutionError> {
        // for Sapling, if using a legacy address, return change to the
        // originating address; otherwise return it to the Sapling internal
        // address corresponding to the UFVK.
        if (sendFromAccount == ZCASH_LEGACY_ACCOUNT) {
            return addr;
        } else {
            return generateAccountChangeAddress(sendFromAccount, {ReceiverType::Sapling});
        }
    };

    auto changeAddressForZUFVK = [&](
            const ZcashdUnifiedFullViewingKey& zufvk,
            const std::set<ReceiverType>& receiverTypes)
        -> tl::expected<ChangeAddress, AddressResolutionError> {
        auto allowedPools = getAllowedChangePools(receiverTypes);
        // Never emit a transparent change address from a viewing key that is not backed
        // by a wallet account with a spending key; the wallet would neither own nor
        // track that transparent key.
        allowedPools.erase(OutputPool::Transparent);
        auto addr = zufvk.GetChangeAddress(allowedPools);
        if (!addr.has_value()) {
            return tl::make_unexpected(AddressResolutionError::CouldNotResolveReceiver);
        }
        return addr.value();
    };

    auto resolve = [&]() { return examine(selector.GetPattern(), match {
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
            if (sendFromAccount != ZCASH_LEGACY_ACCOUNT) {
                return generateAccountChangeAddress(sendFromAccount, ua.GetKnownReceiverTypes());
            }
            auto zufvk = wallet.GetUFVKForAddress(ua);
            assert(zufvk.has_value());
            return changeAddressForZUFVK(zufvk.value(), ua.GetKnownReceiverTypes());
        },
        [&](const libzcash::UnifiedFullViewingKey& fvk)
            -> tl::expected<ChangeAddress, AddressResolutionError> {
            if (sendFromAccount != ZCASH_LEGACY_ACCOUNT) {
                return generateAccountChangeAddress(sendFromAccount, fvk.GetKnownReceiverTypes());
            }
            return changeAddressForZUFVK(
                    ZcashdUnifiedFullViewingKey::FromUnifiedFullViewingKey(params, fvk),
                    fvk.GetKnownReceiverTypes());
        },
        [&](const AccountZTXOPattern& acct) -> tl::expected<ChangeAddress, AddressResolutionError> {
            return generateAccountChangeAddress(acct.GetAccountId(), acct.GetReceiverTypes());
        }
    }); };

    auto result = resolve();
    if (!result.has_value() && dropSaplingChange) {
        dropSaplingChange = false;
        result = resolve();
    }
    return result;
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
        uint32_t anchorConfirmations,
        bool enableIronwood) const
{
    if (fee.has_value()) {
        if (maxTxFee < fee.value()) {
            return tl::make_unexpected(MaxFeeError(fee.value()));
        } else if (!MoneyRange(fee.value())) {
            // TODO: This check will be obviated by #6579.
            return tl::make_unexpected(InvalidFeeError(fee.value()));
        }
    }

    auto consensus = params.GetConsensus();
    const bool nu7Active = consensus.NetworkUpgradeActive(chain.Height() + 1, Consensus::UPGRADE_NU7);
    if (nu7Active && selector.SelectsSprout()) {
        return tl::make_unexpected(SproutUnsupportedError());
    }
    const bool nu8Active = consensus.NetworkUpgradeActive(chain.Height() + 1, Consensus::UPGRADE_NU8);
    int anchorHeight = GetAnchorHeight(chain, anchorConfirmations);
    const bool afterNU63 = consensus.NetworkUpgradeActive(chain.Height() + 1, Consensus::UPGRADE_NU6_3);
    // Common proves Orchard only with the NU6.3 circuit (zakura-core/common #553), so
    // before NU6.3 the wallet neither spends nor pays Orchard, as before NU5.
    bool afterNU5 = afterNU63 && consensus.NetworkUpgradeActive(anchorHeight, Consensus::UPGRADE_NU5);
    const bool useIronwood = afterNU63 && enableIronwood;
    const bool allowOrchard = !afterNU63 || useIronwood;
    SpendableInputs selectable = spendable;
    auto& notes = selectable.orchardNoteMetadata;
    notes.erase(std::remove_if(notes.begin(), notes.end(), [&](const OrchardNoteMetadata& note) {
        return !afterNU5 || !allowOrchard || note.IsIronwood() != useIronwood;
    }), notes.end());
    const bool transparentSource = SelectsOnlyTransparent(selector);
    if (useIronwood && std::holds_alternative<std::vector<Payment>>(payments) && !transparentSource) {
        // A payout debits only the sweep account's confirmed Ironwood notes.
        selectable.saplingNoteEntries.clear();
        selectable.sproutNoteEntries.clear();
        selectable.utxos.clear();
        selectable.pqCoins.clear();
        notes.erase(std::remove_if(notes.begin(), notes.end(), [&](const OrchardNoteMetadata& note) {
            return note.GetConfirmations() < static_cast<int>(std::max<uint32_t>(1, anchorConfirmations));
        }), notes.end());
    }
    auto consensusBranchId = CurrentEpochBranchId(chain.Height() + 1, consensus);
    auto selected = examine(payments, match {
            [&](const std::vector<Payment>& payments) {
                return ResolveInputsAndPayments(
                        wallet,
                        selector,
                        selectable,
                        payments,
                        strategy,
                        fee,
                        afterNU5,
                        allowOrchard,
                        nu8Active,
                        consensusBranchId);
            },
            [&](const NetAmountRecipient& netRecipient) {
                return ResolveNetPayment(
                        wallet,
                        selector,
                        selectable,
                        netRecipient,
                        fee,
                        strategy,
                        afterNU5,
                        allowOrchard,
                        nu8Active,
                        consensusBranchId)
                    .map([&](const auto& pair) {
                        const auto& [payment, finalFee] = pair;
                        return InputSelection(selectable, {{payment}}, finalFee, std::nullopt);
                    });
            },
        });
    if (!selected.has_value()) {
        // If supported pools cannot fund the transaction but adding the excluded
        // Orchard balance would have made the amount sufficient, report the
        // intentional NU6.3 wallet restriction rather than "insufficient funds".
        // This keeps Orchard-only and Orchard-dependent accounts fail-closed
        // without hiding the actual reason their visible balance cannot be spent.
        const bool historicalOrchard = std::any_of(spendable.orchardNoteMetadata.begin(),
            spendable.orchardNoteMetadata.end(), [](const auto& note) { return !note.IsIronwood(); });
        if (afterNU63 && historicalOrchard && !(useIronwood && spendable.hasReceivedIronwood)) {
            const auto* invalidFunds = std::get_if<InvalidFundsError>(&selected.error());
            if (invalidFunds != nullptr) {
                const auto* insufficient =
                    std::get_if<InsufficientFundsError>(&invalidFunds->reason);
                if (insufficient != nullptr) {
                    auto total = useIronwood ? spendable.GetOrchardTotal() : spendable.Total();
                    auto required = insufficient->required;
                    if (total == required
                        || (total > required
                            && total - required > DefaultDustThreshold()))
                    {
                        return tl::make_unexpected(IronwoodUnsupportedError::HistoricalOrchardSpend);
                    }
                }
            }
        }
        return tl::make_unexpected(selected.error());
    }
    const auto& resolvedSelection = selected.value();

    // Transparent funds sent into Ironwood create one Ironwood output; change stays transparent.
    // PQ coins go through the v7 builder, whose change goes to PQ or Ironwood (iw6-3).
    if (useIronwood && transparentSource && !resolvedSelection.GetInputs().HasPqInputs()) {
        auto changeAddr = resolvedSelection.GetChangeAddress();
        bool shieldedChange = changeAddr.has_value() && examine(changeAddr.value(), match {
            [](const RecipientAddress& addr) {
                return !std::holds_alternative<CKeyID>(addr) && !std::holds_alternative<CScriptID>(addr);
            },
            [](const SproutPaymentAddress&) { return true; },
        });
        if (shieldedChange) {
            return tl::make_unexpected(IronwoodUnsupportedError::UnsupportedReceiver);
        }
    }

    // Historical Orchard funds and unsupported operations stay outside the Ironwood builder.
    // A transaction with a PQ part goes through the v7 builder, which pays Ironwood itself.
    const auto& selectedInputs = resolvedSelection.GetInputs();
    const auto& selectedPayments = resolvedSelection.GetPayments();
    const bool v7 = selectedInputs.HasPqInputs() || selectedPayments.HasPqRecipient();
    if (afterNU63 && !useIronwood && !v7) {
        bool orchardChange =
            resolvedSelection.GetChangeAddress().has_value() &&
            examine(resolvedSelection.GetChangeAddress().value(), match {
                [](const RecipientAddress& addr) {
                    return std::holds_alternative<OrchardRawAddress>(addr);
                },
                [](const SproutPaymentAddress&) { return false; },
            });
        if (resolvedSelection.GetInputs().GetOrchardTotal() > 0
            || resolvedSelection.GetPayments().HasOrchardRecipient()
            || orchardChange)
        {
            return tl::make_unexpected(IronwoodUnsupportedError::UnsupportedReceiver);
        }
    }

    // ZIP 219: from NU8 a wallet MUST NOT create a transaction with Sapling outputs and any
    // input from outside the Sapling pool. Change is among the resolved payments. The
    // builder's padding outputs carry no value, so they do not count.
    if (nu8Active
        && resolvedSelection.GetPayments().HasSaplingRecipient()
        && resolvedSelection.GetInputs().HasNonSaplingInputs())
    {
        return tl::make_unexpected(Zip219SaplingOutputError());
    }

    // A transaction with a PQ part is v7, so NU8 must be active at the next height (ZIP 248).
    // The v7 builder spends Ironwood notes and pays Orchard receivers into Ironwood, as
    // wallet-libraries `propose` does; it spends no Sprout notes and no Orchard notes from
    // before NU6.3 (iw6-1). Outside Regtest a PQ coinbase coin pays only shielded outputs
    // (wd-18). Zakura's mempool admits at most PQ_WALLET_MAX_TX_BYTES (D-14).
    if (v7) {
        if (!consensus.NetworkUpgradeActive(chain.Height() + 1, Consensus::UPGRADE_NU8)) {
            return tl::make_unexpected(PqSendError::BeforeNU8);
        }
        const bool historicalOrchard = std::any_of(
            selectedInputs.orchardNoteMetadata.begin(), selectedInputs.orchardNoteMetadata.end(),
            [](const OrchardNoteMetadata& note) { return !note.IsIronwood(); });
        if (!selectedInputs.sproutNoteEntries.empty() || historicalOrchard) {
            return tl::make_unexpected(PqSendError::UnsupportedPool);
        }
        if (selectedInputs.HasPqCoinbase() && consensus.fCoinbaseMustBeShielded
            && selectedPayments.HasTransparentRecipient())
        {
            return tl::make_unexpected(PqSendError::CoinbaseToTransparent);
        }
        auto size = EstimateV7Size(selectedInputs, selectedPayments);
        if (size > PQ_WALLET_MAX_TX_BYTES) {
            return tl::make_unexpected(TransactionTooLargeError(size, PQ_WALLET_MAX_TX_BYTES));
        }
    }

    // Zakura admits a transaction only if the mempool dependency group of its unconfirmed
    // parents holds fewer than WALLET_MAX_PACKAGE_TRANSACTIONS transactions (D-14). The
    // wallet refuses such a send of every kind before it builds it.
    {
        auto groupSize = MempoolDependencyGroupSize(InputParents(selectedInputs));
        if (groupSize >= WALLET_MAX_PACKAGE_TRANSACTIONS) {
            return tl::make_unexpected(PackageLimitError(groupSize));
        }
    }

    // ZIP 218: from NU7 a block holds at most SAPLING_BLOCK_IO_LIMIT Sapling spends and
    // outputs, so a transaction with more could never be mined. Change is among the
    // resolved payments, and the builder pads a bundle to two outputs.
    if (nu7Active) {
        const uint64_t ironwoodSpends = resolvedSelection.GetInputs().orchardNoteMetadata.size();
        uint64_t ironwoodOutputs = 0;
        for (const auto& payment : resolvedSelection.GetPayments().GetResolvedPayments()) {
            if (std::holds_alternative<OrchardRawAddress>(payment.address)) {
                ironwoodOutputs++;
            }
        }
        const uint64_t ironwoodActions = std::max(ironwoodSpends, ironwoodOutputs);
        if ((useIronwood || v7) && ironwoodActions > ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT) {
            return tl::make_unexpected(ExcessShieldedActionsError(
                ironwoodActions, ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT, true));
        }
        uint64_t saplingSpends = resolvedSelection.GetInputs().saplingNoteEntries.size();
        uint64_t saplingOutputs = 0;
        for (const auto& payment : resolvedSelection.GetPayments().GetResolvedPayments()) {
            if (std::holds_alternative<SaplingPaymentAddress>(payment.address)) {
                saplingOutputs++;
            }
        }
        if (saplingSpends > 0 || saplingOutputs > 0) {
            saplingOutputs = std::max<uint64_t>(saplingOutputs, 2);
        }
        if (saplingSpends + saplingOutputs > SAPLING_BLOCK_IO_LIMIT) {
            return tl::make_unexpected(
                ExcessShieldedActionsError(saplingSpends + saplingOutputs, SAPLING_BLOCK_IO_LIMIT));
        }
    }

    auto ovks = SelectOVKs(wallet, selector, (useIronwood || v7) ? resolvedSelection.GetInputs() : spendable);

    return TransactionEffects(
            anchorConfirmations,
            resolvedSelection.GetInputs(),
            resolvedSelection.GetPayments(),
            resolvedSelection.GetChangeAddress(),
            resolvedSelection.GetFee(),
            ovks.first,
            ovks.second,
            anchorHeight,
            useIronwood);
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
        bool nu8Active,
        uint32_t consensusBranchId)
{
    // We know that minRelayFee <= MINIMUM_FEE <= conventional_fee, so we can use an arbitrary
    // transaction size when constraining the fee, because we are guaranteed to already satisfy the
    // lower bound.
    constexpr unsigned int DUMMY_TX_SIZE = 1;

    return CWallet::ConstrainFee(
            CalcZIP317Fee(wallet, inputs, payments, changeAddr, nu8Active, consensusBranchId),
            DUMMY_TX_SIZE);
}

static bool IsPqChange(const std::optional<ChangeAddress>& changeAddr)
{
    if (!changeAddr.has_value()) return false;
    auto recipient = std::get_if<RecipientAddress>(&changeAddr.value());
    return recipient != nullptr && std::holds_alternative<PqTransparentReceiver>(*recipient);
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

    // When spending transparent coinbase outputs, all inputs must be fully consumed. A PQ
    // coinbase coin may have change only in Ironwood (iw6-3).
    const auto* recipient = std::get_if<RecipientAddress>(&changeAddr);
    const bool ironwoodChange =
        recipient != nullptr && std::holds_alternative<OrchardRawAddress>(*recipient);
    if (spendable.HasTransparentCoinbase() || (spendable.HasPqCoinbase() && !ironwoodChange)) {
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

/// With no fee given, a send whose notes cover the amount but not the conventional fee pays what
/// is left over as its fee, if the unpaid actions that leaves fit `-txunpaidactionlimit`, the
/// limit this node's mempool applies when the wallet commits it. Pool software such as s-nomp
/// sends a balance minus a fixed reserve; Sapling sends of that shape already reach the mempool
/// because their fee estimate does not count output padding. The default limit of 0 keeps the
/// full conventional fee.
static std::optional<std::tuple<SpendableInputs, CAmount, std::optional<ChangeAddress>>>
SelectWithinUnpaidActionLimit(
        const CWallet& wallet,
        const SpendableInputs& spendable,
        Payments& resolved,
        CAmount sendAmount,
        CAmount dustThreshold,
        bool allowOrchard,
        bool nu8Active,
        uint32_t consensusBranchId)
{
    if (nTxUnpaidActionLimit <= 0) {
        return std::nullopt;
    }
    SpendableInputs selected = spendable;
    if (!selected.LimitToAmount(sendAmount, dustThreshold, resolved.GetRecipientPools(), allowOrchard)) {
        return std::nullopt;
    }
    CAmount fee = selected.Total() - sendAmount;
    if (fee <= 0) {
        return std::nullopt;
    }
    // Unpaid actions at the wallet's MARGINAL_FEE (1,000 zatoshis per logical action,
    // with at least GRACE_ACTIONS). Because MARGINAL_FEE >= MEMPOOL_MARGINAL_FEE (400),
    // staying within nTxUnpaidActionLimit here also satisfies CTxMemPoolEntry::GetUnpaidActionCount.
    CAmount conventionalFee =
        GetConstrainedFee(wallet, selected, resolved.GetResolvedPayments(), std::nullopt, nu8Active, consensusBranchId);
    if (fee >= conventionalFee) {
        return std::nullopt;
    }
    CAmount unpaidActions = conventionalFee / MARGINAL_FEE - fee / MARGINAL_FEE;
    if (unpaidActions > nTxUnpaidActionLimit) {
        return std::nullopt;
    }
    return std::make_tuple(selected, fee, std::optional<ChangeAddress>());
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
        bool allowOrchard,
        bool nu8Active,
        uint32_t consensusBranchId) const
{
    SpendableInputs spendablePool = spendable;
    SpendableInputs spendableMut;

    auto previousFee = MINIMUM_FEE;
    auto updatedFee = GetConstrainedFee(wallet, std::nullopt, resolved.GetResolvedPayments(), std::nullopt, nu8Active, consensusBranchId);
    // This is used to increase the target amount just enough (generally by 0 or 1) to force
    // selection of additional notes.
    CAmount bumpTargetAmount{0};
    std::optional<ChangeAddress> changeAddr;
    CAmount changeAmount{0};
    CAmount targetAmount{0};

    using LimitResult = std::tuple<SpendableInputs, CAmount, std::optional<ChangeAddress>>;
    auto converge = [&]() -> tl::expected<std::optional<LimitResult>, InputSelectionError> {
        do {
            // NB: This makes a fresh copy so that we start from the full set of notes when we re-limit.
            spendableMut = spendablePool;

            targetAmount = sendAmount + updatedFee;

            // TODO: the set of recipient pools is not quite sufficient information here; we should
            // probably perform note selection at the same time as we're performing resolved payment
            // construction above.
            bool foundSufficientFunds =
                spendableMut.LimitToAmount(
                        targetAmount + bumpTargetAmount,
                        dustThreshold,
                        resolved.GetRecipientPools(),
                        allowOrchard);
            changeAmount = spendableMut.Total() - targetAmount;
            if (foundSufficientFunds) {
                if (spendableMut.HasPqInputs()) {
                    // Once notes could not cover the required amount and PQ coins were selected,
                    // keep notes excluded so a lower PQ fee cannot oscillate back to notes.
                    spendablePool.sproutNoteEntries.clear();
                    spendablePool.saplingNoteEntries.clear();
                    spendablePool.orchardNoteMetadata.clear();
                }
                // Don’t want to generate a change address if we don’t need one (because it could be
                // fresh) and once we generate it, hold onto it. But we still don’t have a guarantee
                // that we won’t end up discarding it.
                //
                // With PQ inputs, `GetChangeAddress` is deterministic (index zero of a spent account,
                // or the account's internal Ironwood address when a PQ coinbase coin is selected)
                // and allocates no fresh key, so always re-resolve it in case a later fee iteration
                // transitions from notes to PQ or pulls in a PQ coinbase coin or changes the spent account.
                if (changeAmount > 0 && (!changeAddr.has_value() || spendableMut.HasPqInputs())) {
                    auto maybeChangeAddr = GetChangeAddress(
                            wallet,
                            selector,
                            spendableMut,
                            resolved,
                            strategy,
                            afterNU5,
                            allowOrchard,
                            nu8Active);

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
                        nu8Active,
                        consensusBranchId);
            } else {
                if (auto underpaid = SelectWithinUnpaidActionLimit(
                        wallet, spendable, resolved, sendAmount, dustThreshold, allowOrchard, nu8Active, consensusBranchId)) {
                    return underpaid;
                }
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
        return std::nullopt;
    };

    auto firstPass = converge();
    if (!firstPass.has_value()) {
        return tl::make_unexpected(firstPass.error());
    }
    if (firstPass.value().has_value()) {
        return firstPass.value().value();
    }

    // ZIP 219: the loop keeps the change address of its first iteration with change. If
    // that was Sapling change and the inputs later gained a non-Sapling input, choose the
    // change address again for the final inputs. Pinning a non-Sapling change address once
    // (monotonically) avoids pool oscillation while letting fee increases re-converge.
    auto isSaplingChange = [](const ChangeAddress& addr) {
        auto recipient = std::get_if<RecipientAddress>(&addr);
        return recipient != nullptr && std::holds_alternative<SaplingPaymentAddress>(*recipient);
    };
    if (changeAmount > 0 && nu8Active
        && spendableMut.HasNonSaplingInputs() && isSaplingChange(changeAddr.value())) {
        auto otherChange = GetChangeAddress(
                wallet, selector, spendableMut, resolved, strategy, afterNU5, allowOrchard,
                nu8Active);
        if (otherChange.has_value() && !isSaplingChange(otherChange.value())) {
            auto otherFee = GetConstrainedFee(
                    wallet, spendableMut, resolved.GetResolvedPayments(), otherChange.value(),
                    nu8Active, consensusBranchId);
            auto otherChangeAmount = spendableMut.Total() - sendAmount - otherFee;
            if (otherChangeAmount > dustThreshold) {
                changeAddr = otherChange.value();
                updatedFee = otherFee;
                targetAmount = sendAmount + otherFee;
                changeAmount = otherChangeAmount;
            } else {
                // Switching pools raised the fee enough to push change to or below
                // `dustThreshold`. Pin the non-Sapling change address and re-run input
                // selection / fee convergence from `otherFee`.
                changeAddr = otherChange.value();
                updatedFee = otherFee;
                bumpTargetAmount = 0;
                auto secondPass = converge();
                if (!secondPass.has_value()) {
                    return tl::make_unexpected(secondPass.error());
                }
                if (secondPass.value().has_value()) {
                    return secondPass.value().value();
                }
            }
        }
    }

    // PQ change below the PQ dust limit goes to the fee (wd-12).
    if (changeAmount > 0 && IsPqChange(changeAddr) && changeAmount < PQ_WALLET_DUST_LIMIT) {
        updatedFee += changeAmount;
        changeAmount = 0;
        changeAddr = std::nullopt;
    }

    if (changeAmount > 0) {
        assert(changeAddr.has_value());

        auto changeRes =
            AddChangePayment(spendableMut, resolved, changeAddr.value(), changeAmount, targetAmount);
        if (!changeRes.has_value()) {
            return tl::make_unexpected(changeRes.error());
        }
    } else {
        changeAddr = std::nullopt;
    }

    return std::make_tuple(spendableMut, updatedFee, changeAmount > 0 ? changeAddr : std::nullopt);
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
        bool allowOrchard,
        bool nu8Active,
        uint32_t consensusBranchId) const
{
    LOCK2(cs_main, wallet.cs_wallet);

    // This is a simple greedy algorithm to attempt to preserve requested
    // transactional privacy while moving as much value to the most recent pool
    // as possible.  This will also perform opportunistic shielding if the
    // transaction strategy permits.

    // we can only select Orchard addresses if we’re not sending from Sprout, since there is no tx
    // version where both Sprout and Orchard are valid.
    bool orchardCompatible = afterNU5 && !selector.SelectsSprout();
    const bool v7Spendable = V7CanSpend(wallet, spendable);
    const bool allowOrchardRecipient = allowOrchard || PaysIronwoodFromPq(spendable, afterNU5, nu8Active);

    // Set the dust threshold so that we can select enough inputs to avoid
    // creating dust change amounts.
    CAmount dustThreshold{this->DefaultDustThreshold()};

    // Determine the target totals
    CAmount sendAmount{0};
    for (const auto& payment : payments) {
        sendAmount += payment.GetAmount();
    }

    auto resolveAndSelect = [&](bool avoidSapling) -> tl::expected<InputSelection, InputSelectionError> {
        CAmount maxSaplingAvailable = spendable.GetSaplingTotal();
        CAmount maxOrchardAvailable = spendable.GetOrchardTotal();
        uint32_t orchardOutputs{0};
        std::vector<ResolvedPayment> resolvedPayments;
        for (const auto& payment : payments) {
            auto res = ResolvePayment(
                    payment, orchardCompatible, allowOrchardRecipient, strategy,
                    maxSaplingAvailable, maxOrchardAvailable, orchardOutputs, avoidSapling,
                    nu8Active, v7Spendable);
            if (!res.has_value()) {
                return tl::make_unexpected(res.error());
            }
            resolvedPayments.emplace_back(res.value());
        }
        auto resolved = Payments(resolvedPayments);

        if (orchardOutputs > this->maxOrchardActions) {
            return tl::make_unexpected(
                    ExcessOrchardActionsError(
                            ActionSide::Output,
                            orchardOutputs,
                            this->maxOrchardActions));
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
                    resolved.GetRecipientPools(),
                    allowOrchard);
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
                        afterNU5,
                        allowOrchard,
                        nu8Active);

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
                    CalcZIP317Fee(wallet, spendableMut, resolved.GetResolvedPayments(), changeAddr, nu8Active, consensusBranchId);
                if (finalFee > EXPLICIT_FEE_RATIO_CAP * conventionalFee) {
                    return tl::make_unexpected(AbsurdFeeError(conventionalFee, finalFee));
                }
                if (IsPqChange(changeAddr) && changeAmount < PQ_WALLET_DUST_LIMIT) {
                    // PQ change below the PQ dust limit goes to the fee (wd-12).
                    finalFee += changeAmount;
                    changeAddr = std::nullopt;
                } else {
                    auto changeRes =
                        AddChangePayment(spendableMut, resolved, changeAddr.value(), changeAmount, targetAmount);
                    if (!changeRes.has_value()) {
                        return tl::make_unexpected(changeRes.error());
                    }
                }
            } else {
                auto conventionalFee =
                    CalcZIP317Fee(wallet, spendableMut, resolved.GetResolvedPayments(), std::nullopt, nu8Active, consensusBranchId);
                if (finalFee > EXPLICIT_FEE_RATIO_CAP * conventionalFee) {
                    return tl::make_unexpected(AbsurdFeeError(conventionalFee, finalFee));
                }
            }
        } else {
            auto limitResult = IterateLimit(
                    wallet,
                    selector,
                    strategy,
                    sendAmount,
                    dustThreshold,
                    spendable,
                    resolved,
                    afterNU5,
                    allowOrchard,
                    nu8Active,
                    consensusBranchId);
            if (limitResult.has_value()) {
                std::tie(spendableMut, finalFee, changeAddr) = limitResult.value();
                targetAmount = sendAmount + finalFee;
            } else {
                return tl::make_unexpected(limitResult.error());
            }
        }

        // When spending transparent coinbase outputs they may only be sent to shielded recipients.
        if (spendableMut.HasTransparentCoinbase() && resolved.HasTransparentRecipient()) {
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
    };

    auto hasPayableNonSaplingReceiver = [&](const UnifiedAddress& ua) {
        auto pq = ua.GetPqReceiver();
        const bool pqPayable = nu8Active && pq.has_value() && pq->scheme == PQ_SCHEME_BONSAI;
        return ua.GetP2SHReceiver().has_value() || ua.GetP2PKHReceiver().has_value() || pqPayable;
    };

    auto hasRedirectableSaplingUA = [&](const Payments& resolved) {
        if (!strategy.AllowRevealedRecipients()) {
            return false;
        }
        for (const auto& r : resolved.GetResolvedPayments()) {
            if (!r.isInternal
                && std::holds_alternative<SaplingPaymentAddress>(r.address)
                && !r.memo.has_value()
                && r.ua.has_value()
                && hasPayableNonSaplingReceiver(r.ua.value()))
            {
                return true;
            }
        }
        return false;
    };

    auto hasCandidateSaplingUA = [&]() {
        if (!strategy.AllowRevealedRecipients()) {
            return false;
        }
        for (const auto& p : payments) {
            if (p.GetMemo().has_value()) {
                continue;
            }
            const auto* ua = std::get_if<UnifiedAddress>(&p.GetAddress());
            if (ua != nullptr
                && !(orchardCompatible && allowOrchardRecipient && ua->GetOrchardReceiver().has_value())
                && ua->GetSaplingReceiver().has_value()
                && hasPayableNonSaplingReceiver(*ua))
            {
                return true;
            }
        }
        return false;
    };

    // Resolve with `avoidSapling = false` first so that Sapling-fundable UA sends stay
    // shielded even if unselected transparent coins exist in `spendable`. Only re-resolve
    // with `avoidSapling = true` if non-Sapling inputs are actually required and a UA
    // recipient without a memo can move to transparent.
    auto selection = resolveAndSelect(false);
    if (nu8Active) {
        if (selection.has_value()) {
            if (selection->GetInputs().HasNonSaplingInputs()
                && !selection->GetInputs().HasTransparentCoinbase()
                && hasRedirectableSaplingUA(selection->GetPayments()))
            {
                return resolveAndSelect(true);
            }
        } else if (std::holds_alternative<InvalidFundsError>(selection.error())
            && spendable.HasNonSaplingInputs()
            && !spendable.HasTransparentCoinbase()
            && hasCandidateSaplingUA())
        {
            return resolveAndSelect(true);
        }
    }

    return selection;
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
    } else if (!spendable.pqCoins.empty()) {
        // PQ coins have no viewing key of their own. Ironwood outputs paid from them take
        // the account's OVKs as a transparent spend that shields does (ZIP 316).
        if (auto tfvk = ufvk.GetTransparentKey()) {
            return tfvk.value().GetOVKsForShielding();
        } else if (auto fvk = ufvk.GetOrchardKey()) {
            return std::make_pair(
                    fvk.value().ToInternalOutgoingViewingKey(),
                    fvk.value().ToExternalOutgoingViewingKey());
        } else if (auto dfvk = ufvk.GetSaplingKey()) {
            return dfvk.value().GetOVKs();
        }
        return std::make_pair(uint256(), uint256());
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
            return wallet.GetLegacyAccountKey().ToAccountPubKey().GetOVKsForShielding();
        },
        [&](const CScriptID& keyId) {
            return wallet.GetLegacyAccountKey().ToAccountPubKey().GetOVKsForShielding();
        },
        [&](const libzcash::SproutPaymentAddress&) {
            return wallet.GetLegacyAccountKey().ToAccountPubKey().GetOVKsForShielding();
        },
        [&](const libzcash::SproutViewingKey&) {
            return wallet.GetLegacyAccountKey().ToAccountPubKey().GetOVKsForShielding();
        },
        [&](const libzcash::SaplingPaymentAddress& addr) {
            libzcash::SaplingExtendedSpendingKey extsk;
            assert(wallet.GetSaplingExtendedSpendingKey(addr, extsk));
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
                return wallet.GetLegacyAccountKey().ToAccountPubKey().GetOVKsForShielding();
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
    // A PQ input reveals its sender as a transparent input does. A PQ output reveals its
    // recipient, and PQ change counts as transparent change: both are transparent
    // recipients in `payments`.
    if (!spendable.utxos.empty() || !spendable.pqCoins.empty()) {
        std::set<CTxDestination> receivedAddrs;
        for (const auto& utxo : spendable.utxos) {
            if (utxo.destination.has_value()) {
                receivedAddrs.insert(utxo.destination.value());
            } else {
                throw std::runtime_error("Can’t spend a multisig UTXO via WalletTxBuilder.");
            }
        }
        std::set<uint256> pqCommitments;
        for (const auto& coin : spendable.pqCoins) {
            pqCommitments.insert(coin.commitment);
        }

        if (receivedAddrs.size() + pqCommitments.size() > 1) {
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

    if (HasPqPart()) {
        return BuildV7(params, wallet, chain);
    }

    int nextBlockHeight;
    {
        LOCK(cs_main);
        nextBlockHeight = chain.Height() + 1;
    }
    if (useIronwood && InvolvesOrchard() && anchorConfirmations == 0) {
        return TransactionBuilderResult("Ironwood payouts require a confirmed anchor (minconf at least 1).");
    }
    if (InvolvesOrchard() && useIronwood !=
        params.GetConsensus().NetworkUpgradeActive(nextBlockHeight, Consensus::UPGRADE_NU6_3))
    {
        return TransactionBuilderResult("The target height crossed NU6.3 during transaction construction. Retry the operation.");
    }
    if (params.GetConsensus().NetworkUpgradeActive(nextBlockHeight, Consensus::UPGRADE_NU8)
        && payments.HasSaplingRecipient()
        && spendable.HasNonSaplingInputs())
    {
        return TransactionBuilderResult("The target height crossed NU8 during transaction construction. Retry the operation.");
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
        if (useIronwood && !params.GetConsensus().NetworkUpgradeActive(anchorHeight, Consensus::UPGRADE_NU6_3)) {
            orchardAnchor = IronwoodMerkleFrontier::empty_root();
        } else {
            orchardAnchor = useIronwood ? anchorBlockIndex->hashFinalIronwoodRoot : anchorBlockIndex->hashFinalOrchardRoot;
        }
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
        assert(wallet.GetSaplingExtendedSpendingKey(t.address, saplingKey));
        saplingKeys.push_back(saplingKey);

        totalSpend += t.note.value();
    }

    // Fetch Sapling anchor and witnesses, and Orchard Merkle paths.
    uint256 saplingAnchor;
    std::vector<std::optional<SaplingWitness>> witnesses;
    std::vector<std::pair<libzcash::OrchardSpendingKey, orchard::SpendInfo>> orchardSpendInfo;
    {
        LOCK(wallet.cs_wallet);

        // Refuse to gather spend inputs once a shutdown has been requested.
        // Shutdown is asynchronous, so the node may still be up, but shielded proof
        // construction is slow relative to the shutdown process, so a transaction
        // started now is unlikely to complete. More importantly, when the shutdown
        // was triggered by a detected Orchard note commitment tree divergence (see
        // OrchardNoteCommitmentTreeDiverged), the wallet's tree is known to be
        // inconsistent, so reading it to select anchors and witnesses would build
        // against bad state. The divergence detector requests the shutdown while
        // holding cs_wallet (in CWallet::IncrementNoteWitnesses); checking here
        // under the same lock that guards the witness reads below ensures any spend
        // that begins after detection observes the request.
        if (ShutdownRequested()) {
            return TransactionBuilderResult(
                "Cannot create a shielded transaction while the node is shutting down.");
        }

        if (!wallet.GetSaplingNoteWitnesses(
                    saplingOutPoints,
                    anchorConfirmations,
                    witnesses,
                    saplingAnchor)) {
            // This error should not appear once we're nAnchorConfirmations blocks past
            // Sapling activation.
            return TransactionBuilderResult("Insufficient Sapling witnesses.");
        }

        // An Ironwood shield has no spend witnesses and can target the activation block,
        // before the wallet has its first Ironwood checkpoint.
        if (orchardAnchor && !(useIronwood && spendable.orchardNoteMetadata.empty())) {
            orchardSpendInfo = wallet.GetOrchardSpendInfo(
                    spendable.orchardNoteMetadata,
                    orchardAnchor.value(),
                    anchorHeight);
        }
    }

    auto pool = InvolvesOrchard() && useIronwood ? orchard::OrchardValuePool::Ironwood : orchard::OrchardValuePool::Orchard;
    auto builder = TransactionBuilder(params, nextBlockHeight, orchardAnchor, saplingAnchor, &wallet, nullptr, nullptr, pool);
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
                if (!builder.AddOrchardOutput(
                        r.isInternal ? internalOVK : externalOVK,
                        addr,
                        r.amount,
                        r.memo))
                {
                    result = TransactionBuilderResult("Failed to add the shielded output.");
                }
            },
            [&](const libzcash::PqTransparentReceiver&) {
                result = TransactionBuilderResult("The wallet cannot pay a PQ receiver yet.");
            },
        });
        if (result.has_value()) {
            return result.value();
        }
    }

    // Add transparent utxos
    for (const auto& out : spendable.utxos) {
        const CTxOut& txOut = out.tx->vout[out.i];
        builder.AddTransparentInput(COutPoint(out.tx->GetHash(), out.i), txOut.scriptPubKey, txOut.nValue);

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
        assert(wallet.GetSproutSpendingKey(t.address, sk));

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

    // Build the transaction
    auto result = builder.Build();

    if (result.IsTx()) {
        auto txSize = ::GetSerializeSize(result.GetTxOrThrow(), SER_NETWORK, PROTOCOL_VERSION);
        if (txSize > PQ_WALLET_MAX_TX_BYTES) {
            return TransactionBuilderResult(strprintf(
                "The transaction is %d bytes, more than the %d bytes that the mempool admits.",
                txSize, PQ_WALLET_MAX_TX_BYTES));
        }
        auto minRelayFee =
            ::minRelayTxFee.GetFeeForRelay(txSize);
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

template<size_t N>
static std::array<uint8_t, N> ToArray(const unsigned char* bytes)
{
    std::array<uint8_t, N> result;
    std::copy(bytes, bytes + N, result.begin());
    return result;
}

TransactionBuilderResult TransactionEffects::BuildV7(
        const CChainParams& params,
        const CWallet& wallet,
        const CChain& chain) const
{
    const auto& consensus = params.GetConsensus();
    int nextBlockHeight = chain.Height() + 1;
    // Common signs with the branch of the target height, so a PQ part needs NU8 there.
    if (!consensus.NetworkUpgradeActive(nextBlockHeight, Consensus::UPGRADE_NU8)) {
        return TransactionBuilderResult(
            "A transaction with a PQ input or a PQ output needs NU8 to be active at the next block height.");
    }
    const bool historicalOrchard = std::any_of(
        spendable.orchardNoteMetadata.begin(), spendable.orchardNoteMetadata.end(),
        [](const OrchardNoteMetadata& note) { return !note.IsIronwood(); });
    if (!spendable.sproutNoteEntries.empty() || historicalOrchard) {
        return TransactionBuilderResult(
            "A transaction with a PQ input or a PQ output cannot spend Sprout notes or Orchard "
            "notes from before NU6.3.");
    }
    const bool ironwoodSpends = !spendable.orchardNoteMetadata.empty();
    if (ironwoodSpends && anchorConfirmations == 0) {
        return TransactionBuilderResult("Ironwood payouts require a confirmed anchor (minconf at least 1).");
    }

    // Signing any input requires access to spending keys (or the mnemonic seed for PQ keys),
    // which a locked wallet does not hold.
    std::optional<MnemonicSeed> seed;
    if (!spendable.utxos.empty() || spendable.HasPqInputs() || !spendable.saplingNoteEntries.empty()) {
        LOCK(wallet.cs_wallet);
        if (wallet.IsLocked()) {
            return TransactionBuilderResult(
                "Error: Please enter the wallet passphrase with walletpassphrase first.");
        }
        if (spendable.HasPqInputs()) {
            seed = wallet.GetMnemonicSeed();
            if (!seed.has_value()) {
                return TransactionBuilderResult("The wallet has no mnemonic seed to derive its PQ keys from.");
            }
            auto budget = wallet.CheckPqSignatureBudget(spendable.pqCoins);
            if (budget.has_value()) {
                return TransactionBuilderResult(budget.value());
            }
        }
    }

    // Fetch the Sapling anchor and witnesses.
    std::vector<SaplingOutPoint> saplingOutPoints;
    for (const auto& t : spendable.saplingNoteEntries) {
        saplingOutPoints.push_back(t.op);
    }
    uint256 saplingAnchor;
    std::vector<std::optional<SaplingWitness>> witnesses;
    const bool sapling = !spendable.saplingNoteEntries.empty() || payments.HasSaplingRecipient();
    if (sapling) {
        LOCK(wallet.cs_wallet);
        if (ShutdownRequested()) {
            return TransactionBuilderResult(
                "Cannot create a shielded transaction while the node is shutting down.");
        }
        if (!wallet.GetSaplingNoteWitnesses(saplingOutPoints, anchorConfirmations, witnesses, saplingAnchor)) {
            return TransactionBuilderResult("Insufficient Sapling witnesses.");
        }
    }

    // Fetch the Ironwood anchor and the Merkle paths of the Ironwood notes. A bundle that
    // spends no note is anchored at the empty tree, as wallet-libraries `propose` anchors it;
    // every node knows that root.
    const bool ironwood = ironwoodSpends || payments.HasOrchardRecipient();
    uint256 ironwoodAnchor = IronwoodMerkleFrontier::empty_root();
    std::vector<std::pair<libzcash::OrchardSpendingKey, orchard::SpendInfo>> ironwoodSpendInfo;
    if (ironwoodSpends) {
        LOCK2(cs_main, wallet.cs_wallet);
        if (ShutdownRequested()) {
            return TransactionBuilderResult(
                "Cannot create a shielded transaction while the node is shutting down.");
        }
        auto anchorBlockIndex = chain[this->anchorHeight];
        if (anchorBlockIndex == nullptr) {
            return TransactionBuilderResult("The Ironwood anchor block is not in the chain.");
        }
        if (consensus.NetworkUpgradeActive(anchorHeight, Consensus::UPGRADE_NU6_3)) {
            ironwoodAnchor = anchorBlockIndex->hashFinalIronwoodRoot;
        }
        try {
            ironwoodSpendInfo = wallet.GetOrchardSpendInfo(
                    spendable.orchardNoteMetadata, ironwoodAnchor, anchorHeight);
        } catch (const std::runtime_error& e) {
            return TransactionBuilderResult(e.what());
        }
        if (ironwoodSpendInfo.size() != spendable.orchardNoteMetadata.size()) {
            return TransactionBuilderResult("Insufficient Ironwood witnesses.");
        }
    }

    uint32_t expiryHeight;
    try {
        expiryHeight = CreateNewContextualCMutableTransaction(consensus, nextBlockHeight, false).nExpiryHeight;
    } catch (const std::runtime_error& e) {
        return TransactionBuilderResult(e.what());
    }

    try {
        auto anchorBytes = saplingAnchor.GetRawBytes();
        auto ironwoodAnchorBytes = ironwoodAnchor.GetRawBytes();
        auto builder = wallet_v7::new_builder(
                *params.RustNetwork(),
                nextBlockHeight,
                expiryHeight,
                sapling ? rust::Slice<const uint8_t>(anchorBytes.data(), anchorBytes.size())
                        : rust::Slice<const uint8_t>(),
                ironwood ? rust::Slice<const uint8_t>(ironwoodAnchorBytes.data(), ironwoodAnchorBytes.size())
                         : rust::Slice<const uint8_t>());
        CAmount totalSpend = 0;

        // Ironwood notes: Rust takes each spend info and signs with the note's spending key.
        for (auto& [sk, spendInfo] : ironwoodSpendInfo) {
            const CAmount value = spendInfo.Value();
            struct CleansedKeyBytes {
                std::array<uint8_t, 32> bytes;
                ~CleansedKeyBytes() { memory_cleanse(bytes.data(), bytes.size()); }
            } skBytes{sk.ToBytes()};
            builder->add_ironwood_spend(
                    spendInfo.Release(),
                    rust::Slice<const uint8_t>(skBytes.bytes.data(), skBytes.bytes.size()));
            totalSpend += value;
        }

        // Legacy coins: the v7 builder signs P2PKH coins with compressed keys.
        for (const auto& out : spendable.utxos) {
            const CTxOut& txOut = out.tx->vout[out.i];
            CTxDestination dest;
            const CKeyID* keyId = nullptr;
            if (ExtractDestination(txOut.scriptPubKey, dest)) {
                keyId = std::get_if<CKeyID>(&dest);
            }
            CKey key;
            if (keyId == nullptr || !wallet.GetKey(*keyId, key) || !key.IsCompressed()) {
                return TransactionBuilderResult(
                    "A transaction with a PQ input or a PQ output spends only legacy P2PKH coins "
                    "of compressed keys.");
            }
            std::vector<uint8_t> script(txOut.scriptPubKey.begin(), txOut.scriptPubKey.end());
            builder->add_legacy_input(
                    rust::Slice<const uint8_t>(key.begin(), key.size()),
                    out.tx->GetHash().GetRawBytes(),
                    out.i,
                    txOut.nValue,
                    rust::Slice<const uint8_t>(script.data(), script.size()));
            totalSpend += txOut.nValue;
        }

        // PQ coins: Rust derives each signing key from the seed and the key origin.
        if (spendable.HasPqInputs()) {
            auto rawSeed = seed->RawSeed();
            auto seedFp = seed->Fingerprint();
            std::string network = params.NetworkIDString();
            for (const auto& coin : spendable.pqCoins) {
                std::optional<PqKeyMode> mode;
                {
                    LOCK(wallet.cs_wallet);
                    mode = wallet.GetPqKeyMode(coin.origin);
                }
                if (coin.origin.seedFp != seedFp || !mode.has_value()) {
                    return TransactionBuilderResult(
                        "The wallet cannot derive the key of a selected PQ coin from its mnemonic seed.");
                }
                builder->add_pq_input(
                        network,
                        rust::Slice<const uint8_t>(rawSeed.data(), rawSeed.size()),
                        coin.origin.account,
                        coin.origin.index,
                        static_cast<uint8_t>(mode.value()),
                        coin.outpoint.hash.GetRawBytes(),
                        coin.outpoint.n,
                        coin.value,
                        coin.scheme,
                        coin.commitment.GetRawBytes());
                totalSpend += coin.value;
            }
        }

        // Sapling notes.
        for (size_t i = 0; i < spendable.saplingNoteEntries.size(); i++) {
            const auto& t = spendable.saplingNoteEntries[i];
            if (!witnesses[i]) {
                return TransactionBuilderResult(strprintf(
                    "Missing witness for Sapling note at outpoint %s", t.op.ToString()));
            }
            libzcash::SaplingExtendedSpendingKey extsk;
            {
                LOCK(wallet.cs_wallet);
                if (!wallet.GetSaplingExtendedSpendingKey(t.address, extsk)) {
                    return TransactionBuilderResult("The wallet has no spending key for a selected Sapling note.");
                }
            }
            CDataStream ssExtSk(SER_NETWORK, PROTOCOL_VERSION);
            ssExtSk << extsk;
            CDataStream ssPath(SER_NETWORK, PROTOCOL_VERSION);
            ssPath << witnesses[i].value().path();
            std::array<uint8_t, 1065> merklePath;
            if (ssPath.size() != merklePath.size()) {
                return TransactionBuilderResult("Invalid Sapling Merkle path.");
            }
            std::copy(ssPath.begin(), ssPath.end(), merklePath.begin());
            libzcash::SaplingPaymentAddress recipient(t.note.d, t.note.pk_d);
            builder->add_sapling_spend(
                    rust::Slice<const uint8_t>(reinterpret_cast<const uint8_t*>(ssExtSk.data()), ssExtSk.size()),
                    recipient.GetRawBytes(),
                    t.note.value(),
                    t.note.rcm().GetRawBytes(),
                    merklePath);
            totalSpend += t.note.value();
        }

        // Outputs. The wallet never sets a ZIP 233 amount (wd-16).
        for (const auto& r : payments.GetResolvedPayments()) {
            std::optional<std::string> error;
            examine(r.address, match {
                [&](const CKeyID& keyId) {
                    if (r.memo.has_value()) {
                        error = "Memos cannot be sent to transparent addresses.";
                    } else {
                        builder->add_legacy_output(0, ToArray<20>(keyId.begin()), r.amount);
                    }
                },
                [&](const CScriptID& scriptId) {
                    if (r.memo.has_value()) {
                        error = "Memos cannot be sent to transparent addresses.";
                    } else {
                        builder->add_legacy_output(1, ToArray<20>(scriptId.begin()), r.amount);
                    }
                },
                [&](const libzcash::SaplingPaymentAddress& addr) {
                    builder->add_sapling_output(
                            (r.isInternal ? internalOVK : externalOVK).GetRawBytes(),
                            addr.GetRawBytes(),
                            r.amount,
                            libzcash::Memo::ToBytes(r.memo));
                },
                [&](const libzcash::OrchardRawAddress& addr) {
                    // An Orchard receiver is paid into the Ironwood pool (ZIP 219).
                    CDataStream ssAddr(SER_NETWORK, PROTOCOL_VERSION);
                    ssAddr << addr;
                    std::array<uint8_t, 43> raw;
                    if (ssAddr.size() != raw.size()) {
                        error = "Invalid Orchard receiver.";
                        return;
                    }
                    std::copy(ssAddr.begin(), ssAddr.end(), raw.begin());
                    builder->add_ironwood_output(
                            (r.isInternal ? internalOVK : externalOVK).GetRawBytes(),
                            raw,
                            r.amount,
                            libzcash::Memo::ToBytes(r.memo));
                },
                [&](const libzcash::PqTransparentReceiver& pq) {
                    if (r.memo.has_value()) {
                        error = "Memos cannot be sent to PQ receivers.";
                    } else {
                        builder->add_pq_output(pq.scheme, pq.commitment.GetRawBytes(), r.amount);
                    }
                },
            });
            if (error.has_value()) {
                return TransactionBuilderResult(error.value());
            }
        }
        if (totalSpend != payments.Total() + fee) {
            return TransactionBuilderResult(strprintf(
                "The selected inputs (%s) do not pay the outputs (%s) and the fee (%s).",
                FormatMoney(totalSpend), FormatMoney(payments.Total()), FormatMoney(fee)));
        }

        auto bytes = wallet_v7::build(
                std::move(builder),
                fee,
                v7RngSeed.has_value()
                ? rust::Slice<const uint8_t>(v7RngSeed->data(), v7RngSeed->size())
                : rust::Slice<const uint8_t>());
        CDataStream ss(reinterpret_cast<const char*>(bytes.data()),
                       reinterpret_cast<const char*>(bytes.data() + bytes.size()),
                       SER_NETWORK, PROTOCOL_VERSION);
        CTransaction tx;
        ss >> tx;
        if (!ss.empty() || !tx.IsV7()) {
            return TransactionBuilderResult("The v7 builder returned a malformed transaction.");
        }
        auto txSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
        if (txSize > PQ_WALLET_MAX_TX_BYTES) {
            return TransactionBuilderResult(strprintf(
                "The transaction is %d bytes, more than the %d bytes that the mempool admits.",
                txSize, PQ_WALLET_MAX_TX_BYTES));
        }
        auto minRelayFee = ::minRelayTxFee.GetFeeForRelay(txSize);
        if (fee < minRelayFee) {
            return TransactionBuilderResult(strprintf(
                "Fee (%s) is below the minimum relay fee for this transaction (%s)",
                DisplayMoney(fee), DisplayMoney(minRelayFee)));
        }
        return TransactionBuilderResult(tx);
    } catch (const rust::Error& e) {
        return TransactionBuilderResult(strprintf("Could not build the v7 transaction: %s", e.what()));
    } catch (const std::ios_base::failure& e) {
        return TransactionBuilderResult(strprintf("Could not parse the v7 transaction: %s", e.what()));
    }
}

// TODO: Lock Orchard notes (#6226)
void TransactionEffects::LockSpendable(CWallet& wallet) const
{
    LOCK2(cs_main, wallet.cs_wallet);
    for (const auto& note : spendable.orchardNoteMetadata) {
        if (note.IsIronwood() && (wallet.IsIronwoodNoteLocked(note.GetOutPoint()) ||
                                 wallet.IsOrchardSpent(note.GetOutPoint(), std::nullopt, true))) {
            throw std::runtime_error("An Ironwood note selected for this payout is already spent or reserved.");
        }
    }
    for (const auto& coin : spendable.pqCoins) {
        if (wallet.IsLockedCoin(coin.outpoint.hash, coin.outpoint.n) ||
            wallet.IsSpent(coin.outpoint.hash, coin.outpoint.n, std::nullopt)) {
            throw std::runtime_error("A PQ coin selected for this transaction is already spent or reserved.");
        }
    }
    for (const auto& note : spendable.orchardNoteMetadata) {
        if (note.IsIronwood()) wallet.LockIronwoodNote(note.GetOutPoint());
    }
    for (auto utxo : spendable.utxos) {
        COutPoint outpt(utxo.tx->GetHash(), utxo.i);
        wallet.LockCoin(outpt);
    }
    // Locking keeps a concurrent send from signing the same PQ coin, which would spend
    // signatures of a limited budget (ZIP 274) on a double spend.
    for (auto coin : spendable.pqCoins) {
        wallet.LockCoin(coin.outpoint);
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
    for (const auto& note : spendable.orchardNoteMetadata) {
        if (note.IsIronwood()) wallet.UnlockIronwoodNote(note.GetOutPoint());
    }
    for (auto utxo : spendable.utxos) {
        COutPoint outpt(utxo.tx->GetHash(), utxo.i);
        wallet.UnlockCoin(outpt);
    }
    for (auto coin : spendable.pqCoins) {
        wallet.UnlockCoin(coin.outpoint);
    }
    for (auto note : spendable.sproutNoteEntries) {
        wallet.UnlockNote(note.jsop);
    }
    for (auto note : spendable.saplingNoteEntries) {
        wallet.UnlockNote(note.op);
    }
}
