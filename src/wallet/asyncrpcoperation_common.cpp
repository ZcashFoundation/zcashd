#include "asyncrpcoperation_common.h"

#include "core_io.h"
#include "init.h"
#include "rpc/protocol.h"
#include "util/moneystr.h"
#include "zip317.h"

extern UniValue signrawtransaction(const UniValue& params, bool fHelp);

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
        const TransactionStrategy& strategy)
{
    examine(err, match {
        [&](const AddressResolutionError& err) {
            switch (err) {
                case AddressResolutionError::SproutRecipientsNotSupported:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        "Sending funds into the Sprout pool is no longer supported.");
                case AddressResolutionError::ExpiringAddressNotSupported:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        "The recipient Unified Address carries an address expiry, which this "
                        "wallet does not support yet.");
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
                    + (selector.TransparentCoinbasePolicy() == TransparentCoinbasePolicy::Disallow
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
                       : "."));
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
                    "than the total amount of ZEC that will ever be available.",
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
                    EXPLICIT_FEE_RATIO_CAP,
                    FormatMoney(err.conventionalFee)));
        },
        [](const MaxFeeError& err) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                strprintf(
                    "Fee (%s) is greater than the maximum fee allowed by this instance (%s). Run "
                    "zcashd with `-maxtxfee` to adjust this limit.",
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
        },
        [](const IronwoodUnsupportedError& err) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, err == IronwoodUnsupportedError::HistoricalOrchardSpend
                ? "Historical Orchard notes cannot be spent from NU6.3."
                : IRONWOOD_WALLET_UNSUPPORTED);
        },
        [](const SproutUnsupportedError&) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                "Sprout funds can no longer be spent: from NU7, ZIP 2003 makes v4 "
                "transactions, the only ones that carry Sprout JoinSplits, invalid.");
        },
        [](const ExcessShieldedActionsError& err) {
            if (err.ironwood) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf(
                    "This payout requires %u Ironwood actions. From NU7 a block holds at most %u. "
                    "Reduce the payout amount so fewer notes are needed.", err.actions, err.limit));
            }
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                strprintf(
                    "This transaction would have %u Sapling spends and outputs, but from NU7 "
                    "a block can hold at most %u (ZIP 218), so it could never be mined. Send "
                    "to fewer Sapling recipients, or first merge notes into fewer, larger ones.",
                    err.actions,
                    err.limit));
        },
        [](const Zip219SaplingOutputError&) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                "From NU8, ZIP 219 forbids a transaction with Sapling outputs, change included, "
                "and inputs from outside the Sapling pool. Send to a receiver in another pool, "
                "or spend only Sapling notes.");
        },
        [](const PqSendError& err) {
            switch (err) {
                case PqSendError::BeforeNU8:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        "A transaction with a PQ input or a PQ output needs NU8 to be active at "
                        "the next block height.");
                case PqSendError::UnknownScheme:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        "The recipient's PQ receiver names a signature scheme that this wallet "
                        "does not know.");
                case PqSendError::PaymentBelowDust:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        strprintf("A payment to a PQ receiver must be at least %d zatoshis.",
                                  PQ_WALLET_DUST_LIMIT));
                case PqSendError::CoinbaseToTransparent:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        "PQ coinbase coins may only be sent to shielded recipients.");
                case PqSendError::UnsupportedPool:
                    throw JSONRPCError(
                        RPC_INVALID_PARAMETER,
                        "A transaction with a PQ input or a PQ output cannot spend Sprout notes "
                        "or Orchard notes from before NU6.3.");
            }
        },
        [](const TransactionTooLargeError& err) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                strprintf("The transaction would be %d bytes, more than the %d bytes that the "
                          "mempool admits. Send a smaller amount, or merge coins first.",
                          err.size, err.limit));
        },
        [](const PackageLimitError& err) {
            throw JSONRPCError(
                RPC_WALLET_ERROR,
                strprintf("The transaction would spend unconfirmed coins of a mempool group "
                          "that already holds %d transactions, the most the mempool admits. "
                          "Wait for a block, or raise minconf.",
                          err.transactions));
        }
    });
}
