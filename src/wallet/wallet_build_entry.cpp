// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "wallet/wallet_build_entry.h"

#include "chainparams.h"
#include "consensus/upgrades.h"
#include "key_io.h"
#include "main.h"
#include "rpc/protocol.h"
#include "streams.h"
#include "univalue.h"
#include "util/test.h"
#include "version.h"
#include "wallet/asyncrpcoperation_common.h"
#include "wallet/pq_wallet.h"
#include "wallet/wallet.h"
#include "wallet/wallet_tx_builder.h"

#include <deque>
#include <limits>

namespace {

/** The largest next height a request may name, which bounds the synthetic chain. */
constexpr uint32_t MAX_NEXT_HEIGHT = 1000;
/** Bounds on the parts of a request, so that one input cannot exhaust memory. */
constexpr size_t MAX_ACCOUNTS = 4;
constexpr uint32_t MAX_PQ_KEYS = 8;
constexpr size_t MAX_COINS = 64;
constexpr size_t MAX_RECIPIENTS = 16;

/** A request that the entry point refuses to read as a wallet. */
class MalformedRequest : public std::runtime_error {
public:
    explicit MalformedRequest(const std::string& what) : std::runtime_error(what) {}
};

/**
 * Regtest with every upgrade before NU8 active from height 1 and NU8 at `nu8Height`. The
 * destructor restores Regtest's heights and selects Regtest again, which the deactivation
 * helper leaves for Mainnet.
 */
class ScopedUpgrades {
public:
    explicit ScopedUpgrades(int nu8Height) { (void) RegtestActivateNU8(false, nu8Height); }
    ~ScopedUpgrades()
    {
        RegtestDeactivateNU8();
        SelectParams(CBaseChainParams::REGTEST);
    }
};

/** A chain of `tipHeight + 1` synthetic block indices, for heights and depths only. */
class SyntheticChain {
    std::deque<CBlockIndex> indices;
    std::deque<uint256> hashes;

public:
    CChain chain;

    explicit SyntheticChain(int tipHeight)
    {
        for (int height = 0; height <= tipHeight; height++) {
            indices.emplace_back();
            hashes.push_back(ArithToUint256(arith_uint256(height + 1)));
            CBlockIndex& index = indices.back();
            index.phashBlock = &hashes.back();
            index.pprev = height == 0 ? nullptr : &indices[height - 1];
            index.nHeight = height;
        }
        chain.SetTip(&indices.back());
    }
};

/** The message of the RPC error that `z_sendmany` reports for `err`. */
std::string DescribeRefusal(const InputSelectionError& err, const ZTXOSelector& selector, const TransactionStrategy& strategy)
{
    try {
        ThrowInputSelectionError(err, selector, strategy);
    } catch (const UniValue& objError) {
        return find_value(objError, "message").get_str();
    }
    return "refused";
}

int Build(
    const WalletBuildRequest& req,
    std::vector<unsigned char>& txOut,
    std::vector<uint256>& anchorsOut,
    std::string& errorOut)
{
    if (req.network != Params().NetworkIDString() || req.network != "regtest") {
        throw MalformedRequest("version 1 builds on Regtest only, with Regtest selected");
    }
    if (req.nextHeight < 2 || req.nextHeight > MAX_NEXT_HEIGHT || req.nu8Height < 1 ||
        req.nu8Height > static_cast<uint32_t>(std::numeric_limits<int>::max())) {
        throw MalformedRequest("heights out of range");
    }
    if (req.accounts.size() > MAX_ACCOUNTS || req.legacyCoins.size() > MAX_COINS ||
        req.pqCoins.size() > MAX_COINS || req.recipients.empty() || req.recipients.size() > MAX_RECIPIENTS) {
        throw MalformedRequest("too many or too few parts");
    }
    if (req.fromAccount < -1 || req.fromAccount >= static_cast<int32_t>(req.accounts.size())) {
        throw MalformedRequest("unknown sender");
    }
    if (req.hasFee && !MoneyRange(req.fee)) {
        throw MalformedRequest("fee out of range");
    }
    auto strategy = TransactionStrategy::FromString(req.privacyPolicy);
    if (!strategy.has_value()) {
        throw MalformedRequest("unknown privacy policy");
    }

    ScopedUpgrades upgrades(static_cast<int>(req.nu8Height));
    const auto& params = Params();
    SyntheticChain synthetic(req.nextHeight - 1);
    const CChain& chain = synthetic.chain;
    KeyIO keyIO(params);

    // Recipients, read before the wallet so that a bad address is a malformed request.
    std::vector<Payment> payments;
    for (const auto& r : req.recipients) {
        auto addr = keyIO.DecodePaymentAddress(r.address);
        if (!addr.has_value() || !MoneyRange(r.amount) || r.memo.size() > Memo::SIZE) {
            throw MalformedRequest("bad recipient");
        }
        std::optional<Memo> memo;
        if (!r.memo.empty()) {
            auto parsed = Memo::FromBytes(r.memo);
            if (!parsed.has_value()) {
                throw MalformedRequest("bad memo");
            }
            memo = parsed.value();
        }
        payments.emplace_back(addr.value(), r.amount, memo);
    }

    // The wallet: a mnemonic seed, its unified accounts, and their PQ keys.
    RawHDSeed entropy(req.seedEntropy.begin(), req.seedEntropy.end());
    auto seed = MnemonicSeed::FromEntropy(entropy, params.BIP44CoinType());
    if (!seed.has_value()) {
        throw MalformedRequest("the entropy gives no usable mnemonic seed");
    }
    CWallet wallet(params);
    LOCK2(cs_main, wallet.cs_wallet);
    if (!wallet.SetMnemonicSeed(seed.value())) {
        throw MalformedRequest("the wallet refused the seed");
    }
    wallet.SetMnemonicHDChain(CHDChain(seed->Fingerprint(), 1), true);
    const auto seedFp = seed->Fingerprint();
    for (size_t account = 0; account < req.accounts.size(); account++) {
        const auto& a = req.accounts[account];
        if (a.pqMode > 1 || a.pqKeys > MAX_PQ_KEYS || a.signatureCounts.size() > a.pqKeys) {
            throw MalformedRequest("bad account");
        }
        if (wallet.GenerateNewUnifiedSpendingKey().second != account) {
            throw MalformedRequest("account numbering");
        }
        auto mode = static_cast<PqKeyMode>(a.pqMode);
        wallet.LoadPqAccount(seedFp, account, PqAccount(mode));
        for (uint32_t index = 0; index < a.pqKeys; index++) {
            PqKeyOrigin origin(seedFp, account, index);
            auto derived = PqDeriveKey(req.network, seed.value(), origin, mode);
            if (std::holds_alternative<PqKeyError>(derived)) {
                throw MalformedRequest(std::get<PqKeyError>(derived).message);
            }
            auto record = PqCommitKey(std::get<PqDerivedKey>(derived));
            if (std::holds_alternative<PqKeyError>(record)) {
                throw MalformedRequest(std::get<PqKeyError>(record).message);
            }
            wallet.LoadPqKey(std::get<PqKeyRecord>(record));
            // PQ change goes only to an issued index 0.
            wallet.LoadPqIssued(origin, PqIssuance());
            if (index < a.signatureCounts.size()) {
                wallet.LoadPqSigCount(origin, a.signatureCounts[index]);
            }
        }
    }

    // The coins. Each legacy coin is output 0 of its own transaction, which the wallet's
    // legacy account owns; PQ coins name their own outpoints.
    std::deque<CWalletTx> funding;
    SpendableInputs spendable;
    for (size_t i = 0; i < req.legacyCoins.size(); i++) {
        const auto& c = req.legacyCoins[i];
        CKey key;
        key.Set(c.secretKey.begin(), c.secretKey.end(), true);
        if (!key.IsValid() || !MoneyRange(c.value) || c.depth > req.nextHeight) {
            throw MalformedRequest("bad legacy coin");
        }
        wallet.AddKey(key);
        CMutableTransaction mtx;
        mtx.vout.emplace_back(c.value, GetScriptForDestination(key.GetPubKey().GetID()));
        mtx.nLockTime = i;
        funding.emplace_back(&wallet, CTransaction(mtx));
        spendable.utxos.emplace_back(
            &funding.back(), 0, CTxDestination(key.GetPubKey().GetID()), c.depth, true, c.coinbase);
    }
    for (const auto& c : req.pqCoins) {
        if (!MoneyRange(c.value) || c.height > req.nextHeight - 1) {
            throw MalformedRequest("bad PQ coin");
        }
        if (c.account >= req.accounts.size() || c.index >= req.accounts[c.account].pqKeys) {
            throw MalformedRequest("a PQ coin of an unknown key");
        }
        if (req.fromAccount < 0 || c.account != static_cast<uint32_t>(req.fromAccount)) {
            continue;
        }
        int depth = c.height == 0 ? 0 : req.nextHeight - c.height;
        spendable.pqCoins.push_back(PqCoin{
            nullptr, COutPoint(c.txid, c.n), c.value, c.scheme, c.commitment,
            PqKeyOrigin(seedFp, c.account, c.index), depth, c.coinbase});
    }

    auto selector = req.fromAccount < 0
        ? CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Allow)
        : wallet.ZTXOSelectorForAccount(
              req.fromAccount, true, TransparentCoinbasePolicy::Allow,
              {ReceiverType::P2PKH, ReceiverType::PQ}).value();

    WalletTxBuilder builder(params, minRelayTxFee);
    auto effects = builder.PrepareTransaction(
        wallet, selector, spendable, payments, chain, strategy.value(),
        req.hasFee ? std::optional(req.fee) : std::nullopt, 1);
    if (!effects.has_value()) {
        errorOut = DescribeRefusal(effects.error(), selector, strategy.value());
        return WALLET_BUILD_REFUSED;
    }
    effects->SetV7RngSeed(req.rngSeed);
    auto result = effects->ApproveAndBuild(params, wallet, chain, strategy.value());
    if (result.IsError()) {
        errorOut = result.GetError();
        return WALLET_BUILD_REFUSED;
    }
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << result.GetTxOrThrow();
    txOut.assign(ss.begin(), ss.end());
    anchorsOut.clear();
    return WALLET_BUILD_BUILT;
}

} // namespace

int BuildWalletTransactionForFuzz(
    const unsigned char* request,
    size_t requestLen,
    std::vector<unsigned char>& txOut,
    std::vector<uint256>& anchorsOut,
    std::string& errorOut)
{
    txOut.clear();
    anchorsOut.clear();
    errorOut.clear();
    if (request == nullptr) {
        errorOut = "null request";
        return WALLET_BUILD_MALFORMED;
    }
    WalletBuildRequest req;
    try {
        CDataStream ss(
            reinterpret_cast<const char*>(request),
            reinterpret_cast<const char*>(request) + requestLen,
            SER_NETWORK, PROTOCOL_VERSION);
        ss >> req;
        if (!ss.empty()) {
            errorOut = "trailing bytes after the request";
            return WALLET_BUILD_MALFORMED;
        }
    } catch (const std::exception& e) {
        errorOut = e.what();
        return WALLET_BUILD_MALFORMED;
    }
    try {
        return Build(req, txOut, anchorsOut, errorOut);
    } catch (const MalformedRequest& e) {
        errorOut = e.what();
        return WALLET_BUILD_MALFORMED;
    } catch (const std::exception& e) {
        txOut.clear();
        errorOut = std::string("the wallet failed: ") + e.what();
        return WALLET_BUILD_REFUSED;
    } catch (...) {
        txOut.clear();
        errorOut = "the wallet failed";
        return WALLET_BUILD_REFUSED;
    }
}
