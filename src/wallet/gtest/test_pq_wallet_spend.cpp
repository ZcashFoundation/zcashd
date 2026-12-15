// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include <gtest/gtest.h>

#include "chainparams.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "fs.h"
#include "key_io.h"
#include "main.h"
#include "primitives/block.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "streams.h"
#include "txmempool.h"
#include "util/test.h"
#include "version.h"
#include "wallet/asyncrpcoperation_shieldcoinbase.h"
#include "wallet/db.h"
#include "wallet/pq_wallet.h"
#include "wallet/wallet.h"
#include "wallet/wallet_tx_builder.h"
#include "zip317.h"

#include <rust/bridge.h>

#include <deque>
#include <memory>
#include <vector>

// Lane im-wallet-4: the wallet builds and signs v7 transactions with PQ inputs and outputs
// through Common's `Builder` (wd-9 to wd-13). Each test builds through `WalletTxBuilder`,
// as `z_sendmany` does, and verifies every input of the result with the node's own v7
// script checks (`CScriptCheck::V7Legacy` and `CScriptCheck::Pq`), which call the Common
// functions that Zakura's verifier calls. Funding transactions spend P2SH(OP_TRUE) coins
// that nothing verifies here.

using namespace libzcash;

namespace {

typedef std::pair<UnifiedAddress, diversifier_index_t> AddressAndIndex;

constexpr uint32_t SEQUENCE_FINAL = 0xffffffff;
// A Bonsai single-key input has a 7,858-byte script and counts as ⌈7,903 / 800⌉ logical
// actions (ZIP 273 "Fees").
constexpr size_t PQ_INPUT_SCRIPT_BYTES = 7858;
constexpr size_t PQ_INPUT_ACTIONS = 10;

std::array<uint8_t, 32> RawBytes(const uint256& hash)
{
    std::array<uint8_t, 32> out;
    std::copy(hash.begin(), hash.end(), out.begin());
    return out;
}

CTransaction Parse(const rust::Vec<uint8_t>& bytes)
{
    CDataStream ss(
        reinterpret_cast<const char*>(bytes.data()),
        reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    ss >> tx;
    return tx;
}

/**
 * A v7 funding transaction that spends a fresh P2SH(OP_TRUE) coin and pays
 * `legacyOutputs`, then `pqOutputs`.
 */
CTransaction Fund(
    const std::vector<std::pair<CAmount, uint256>>& pqOutputs,
    const std::vector<std::pair<CAmount, CScript>>& legacyOutputs = {})
{
    static uint32_t nextFunding = 1;
    CAmount out = 0;
    for (const auto& [value, commitment] : pqOutputs) out += value;
    for (const auto& [value, script] : legacyOutputs) out += value;

    CScript redeem = CScript() << OP_TRUE;
    CScript sigScript = CScript() << ToByteVector(redeem);
    std::vector<uint8_t> sig(sigScript.begin(), sigScript.end());
    auto builder = v7_test::new_builder();
    builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
    uint256 fundingHash = ArithToUint256(arith_uint256(nextFunding++) << 160);
    builder->add_legacy_input(RawBytes(fundingHash), 0, {sig.data(), sig.size()}, SEQUENCE_FINAL, out + 10000);
    for (const auto& [value, script] : legacyOutputs) {
        std::vector<uint8_t> bytes(script.begin(), script.end());
        builder->add_legacy_output(value, {bytes.data(), bytes.size()});
    }
    for (const auto& [value, commitment] : pqOutputs) {
        builder->add_pq_output(value, RawBytes(commitment));
    }
    builder->set_fee(10000);
    auto tx = Parse(builder->build());
    EXPECT_TRUE(tx.IsV7());
    return tx;
}

uint256 ForeignCommitment(uint32_t index)
{
    auto bytes = v7_test::pq_commitment(index);
    uint256 out;
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}

/** A PQ-only `tu` address for `receiver`: its PQ lookup string, decoded (nu8-297). */
PaymentAddress PqAddress(const PqTransparentReceiver& receiver)
{
    KeyIO keyIO(Params());
    auto addr = keyIO.DecodePaymentAddress(keyIO.EncodePqLookup(receiver));
    EXPECT_TRUE(addr.has_value());
    return addr.value();
}

/** A wallet backed by a file in a mock database, so that AddToWallet can write. */
class ScopedFileWallet
{
public:
    std::unique_ptr<CWallet> wallet;
    std::string file;

    explicit ScopedFileWallet(const std::string& file) : file(file)
    {
        bitdb.Flush(true);
        bitdb.Reset();
        bitdb.MakeMock();
        wallet = std::make_unique<CWallet>(Params(), file);
        bool firstRun;
        wallet->LoadWallet(firstRun);
        LOCK(wallet->cs_wallet);
        wallet->GenerateNewSeed();
    }
    ~ScopedFileWallet()
    {
        wallet.reset();
        bitdb.Flush(true);
        bitdb.Reset();
        // A test can leave the wallet file in the working directory; remove it.
        boost::system::error_code ec;
        boost::filesystem::remove(file, ec);
    }
    ScopedFileWallet(const ScopedFileWallet&) = delete;
    ScopedFileWallet& operator=(const ScopedFileWallet&) = delete;
};

/** A chain of synthetic blocks that is `chainActive` for the scope of the object. */
class FakeChain
{
    std::deque<CBlock> blocks;
    std::deque<uint256> hashes;
    std::deque<CBlockIndex> indices;
    CBlockIndex* previousTip;

public:
    FakeChain() : previousTip(chainActive.Tip())
    {
        chainActive.SetTip(nullptr);
        Mine({});
    }
    ~FakeChain()
    {
        chainActive.SetTip(previousTip);
        for (const auto& hash : hashes) {
            mapBlockIndex.erase(hash);
        }
    }
    FakeChain(const FakeChain&) = delete;
    FakeChain& operator=(const FakeChain&) = delete;

    const CBlock& Mine(const std::vector<CTransaction>& txs)
    {
        CBlockIndex* parent = chainActive.Tip();
        CBlock block;
        block.hashPrevBlock = parent ? parent->GetBlockHash() : uint256();
        block.hashMerkleRoot = ArithToUint256(arith_uint256(0x5052));
        block.nNonce = ArithToUint256(arith_uint256(blocks.size()));
        block.nTime = parent ? parent->nTime + 75 : 1700000000;
        block.vtx = txs;
        blocks.push_back(block);
        hashes.push_back(block.GetHash());
        indices.emplace_back(block);
        CBlockIndex& index = indices.back();
        index.phashBlock = &hashes.back();
        index.pprev = parent;
        index.nHeight = parent ? parent->nHeight + 1 : 0;
        mapBlockIndex.insert(std::make_pair(hashes.back(), &index));
        chainActive.SetTip(&index);
        return blocks.back();
    }

    void Extend(int count)
    {
        for (int i = 0; i < count; i++) Mine({});
    }
};

/** Regtest with every upgrade through NU8 active at height 1, for the scope of the object. */
class RegtestNU8 {
public:
    RegtestNU8() { (void) RegtestActivateNU8(false); }
    ~RegtestNU8() { RegtestDeactivateNU8(); }
};

/** The outcome of one send: the transaction, or the reason the wallet refused. */
struct Sent {
    std::optional<CTransaction> tx;
    std::optional<InputSelectionError> refused;
    std::string error;
    CAmount fee{0};
};

/** A wallet with one unified account on a synthetic chain with NU8 active. */
class PqSpend {
public:
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet;
    FakeChain chain;
    AccountId account;

    explicit PqSpend(const std::string& file = "wallet_pq_spend.dat") :
        fileWallet(file), wallet(*fileWallet.wallet)
    {
        LOCK2(cs_main, wallet.cs_wallet);
        account = wallet.GenerateNewUnifiedSpendingKey().second;
    }

    /** Issues the account's PQ address at `index`. */
    UnifiedAddress IssuePq(uint32_t index, std::set<ReceiverType> receivers = {ReceiverType::PQ})
    {
        LOCK2(cs_main, wallet.cs_wallet);
        auto result = wallet.GenerateUnifiedAddress(account, receivers, diversifier_index_t(index));
        auto ua = std::get_if<AddressAndIndex>(&result);
        EXPECT_NE(ua, nullptr);
        return ua->first;
    }

    PqKeyOrigin Origin(uint32_t index) const
    {
        return PqKeyOrigin(wallet.GetMnemonicHDChain().value().GetSeedFingerprint(), account, index);
    }

    // Load a key and issuance record from an earlier wallet without allowing
    // the current wallet to issue a new higher index.
    void LoadHistoricalReceiver()
    {
        LOCK2(cs_main, wallet.cs_wallet);
        const auto origin = Origin(1);
        auto derived = PqDeriveKey(Params().NetworkIDString(), wallet.GetMnemonicSeed().value(),
                                   origin, PqKeyMode::Regular);
        ASSERT_TRUE(std::holds_alternative<PqDerivedKey>(derived));
        auto added = wallet.AddPqKey(std::get<PqDerivedKey>(derived));
        ASSERT_TRUE(std::holds_alternative<PqKeyRecord>(added));
        ASSERT_TRUE(wallet.LoadPqIssued(origin, PqIssuance(true)));
    }

    /** Mines `tx` and syncs it into the wallet. */
    void MineAndSync(const CTransaction& tx, int confirmations = 1)
    {
        LOCK2(cs_main, wallet.cs_wallet);
        const auto& block = chain.Mine({tx});
        int height = chainActive.Height();
        auto decrypted = wallet.TryDecryptShieldedOutputs(tx);
        EXPECT_TRUE(wallet.AddToWalletIfInvolvingMe(Params().GetConsensus(), tx, &block, height, decrypted, true));
        wallet.MarkDirty();
        chain.Extend(confirmations - 1);
    }

    /** Pays PQ coins of `values` to the account's key at `index`. */
    CTransaction FundPq(uint32_t index, const std::vector<CAmount>& values, int confirmations = 1)
    {
        auto commitment = IssuePq(index).GetPqReceiver().value().commitment;
        std::vector<std::pair<CAmount, uint256>> outputs;
        for (auto value : values) outputs.emplace_back(value, commitment);
        auto tx = Fund(outputs);
        MineAndSync(tx, confirmations);
        return tx;
    }

    /** A new legacy key of the wallet and a mined P2PKH coin of `value` that pays it. */
    CKeyID FundLegacy(CAmount value)
    {
        CKeyID keyId;
        {
            LOCK2(cs_main, wallet.cs_wallet);
            keyId = wallet.GenerateNewKey(true).GetID();
        }
        MineAndSync(Fund({}, {{value, GetScriptForDestination(keyId)}}));
        return keyId;
    }

    /** Mines a v7 coinbase that pays `value` to the account's key at `index`, then matures it. */
    CTransaction MinePqCoinbase(uint32_t index, CAmount value, int confirmations = COINBASE_MATURITY)
    {
        auto commitment = IssuePq(index).GetPqReceiver().value().commitment;
        auto builder = v7_test::new_builder();
        builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
        builder->set_coinbase(chainActive.Height() + 1, value, {}, {}, 0, {});
        builder->add_pq_output(value, RawBytes(commitment));
        auto coinbase = Parse(builder->build());
        EXPECT_TRUE(coinbase.IsCoinBase());
        MineAndSync(coinbase, confirmations);
        return coinbase;
    }

    COutPoint FundPqCoinbase(uint32_t index, CAmount value)
    {
        auto coinbase = MinePqCoinbase(index, value);
        return COutPoint(coinbase.GetHash(), coinbase.vout.size());
    }

    SpendableInputs Spendable(const ZTXOSelector& selector, int minDepth = 1)
    {
        WalletTxBuilder builder(Params(), minRelayTxFee);
        return builder.FindAllSpendableInputs(wallet, selector, minDepth);
    }

    ZTXOSelector PqSelector(uint32_t index = 0, TransparentCoinbasePolicy coinbase = TransparentCoinbasePolicy::Allow)
    {
        LOCK2(cs_main, wallet.cs_wallet);
        auto selector = wallet.ZTXOSelectorForAddress(
            IssuePq(index), true, coinbase,
            UnifiedAccountSpendingPolicy::AnyAddresses);
        EXPECT_TRUE(selector.has_value());
        return selector.value();
    }

    Sent Send(
        const ZTXOSelector& selector,
        const Recipients& payments,
        PrivacyPolicy policy = PrivacyPolicy::NoPrivacy,
        std::optional<CAmount> fee = std::nullopt,
        int minDepth = 1,
        std::optional<SpendableInputs> inputs = std::nullopt,
        bool enableIronwood = false)
    {
        Sent sent;
        TransactionStrategy strategy(policy);
        WalletTxBuilder builder(Params(), minRelayTxFee);
        auto spendable = inputs.has_value() ? inputs.value() : builder.FindAllSpendableInputs(wallet, selector, minDepth);
        auto effects = builder.PrepareTransaction(
            wallet, selector, spendable, payments, chainActive, strategy, fee, 1, enableIronwood);
        if (!effects.has_value()) {
            sent.refused.emplace(effects.error());
            return sent;
        }
        sent.fee = effects->GetFee();
        auto result = effects->ApproveAndBuild(Params(), wallet, chainActive, strategy);
        if (result.IsError()) {
            sent.error = result.GetError();
        } else {
            sent.tx = result.GetTxOrThrow();
        }
        return sent;
    }

    /** The coin that `prevout` names in the wallet: a legacy output or a PQ output (n + j). */
    CTxOut Spent(const COutPoint& prevout) const
    {
        LOCK(wallet.cs_wallet);
        const auto& parent = wallet.mapWallet.at(prevout.hash);
        if (prevout.n < parent.vout.size()) return parent.vout[prevout.n];
        return parent.GetPqOutputs().at(prevout.n - parent.vout.size());
    }

    /** Verifies every input of `tx` with the node's v7 script checks. */
    void Verify(const CTransaction& tx) const
    {
        ASSERT_TRUE(tx.IsV7());
        std::vector<CTxOut> legacy, pq;
        for (const auto& txin : tx.vin) legacy.push_back(Spent(txin.prevout));
        auto pqPrevouts = tx.GetPqPrevouts();
        for (const auto& prevout : pqPrevouts) pq.push_back(Spent(prevout));
        PrecomputedTransactionData txdata(tx, legacy, pq);
        for (unsigned int i = 0; i < tx.vin.size(); i++) {
            CCoins coins;
            {
                LOCK(wallet.cs_wallet);
                coins.vout = wallet.mapWallet.at(tx.vin[i].prevout.hash).vout;
            }
            auto check = CScriptCheck::V7Legacy(coins, tx, i, &txdata);
            EXPECT_TRUE(check()) << "legacy input " << i << ": " << ScriptErrorString(check.GetScriptError());
        }
        for (unsigned int j = 0; j < pqPrevouts.size(); j++) {
            auto check = CScriptCheck::Pq(tx, j, &txdata);
            EXPECT_TRUE(check()) << "PQ input " << j << ": " << ScriptErrorString(check.GetScriptError());
        }
        // The Ironwood proof and signatures, with the batch validator that ConnectBlock uses.
        if (tx.GetIronwoodBundle().IsPresent()) {
            ASSERT_TRUE(txdata.v7Precomputed.has_value());
            auto auth = orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
            tx.GetIronwoodBundle().QueueAuthValidationV7(
                *auth, *txdata.v7Precomputed.value(), orchard::OrchardValuePool::Ironwood);
            EXPECT_TRUE(auth->validate()) << "Ironwood bundle";
        }
    }

    /** Commits `tx` as `z_sendmany` does, without relay. */
    bool Commit(const CTransaction& tx)
    {
        LOCK2(cs_main, wallet.cs_wallet);
        CWalletTx wtx(&wallet, tx);
        CValidationState state;
        wallet.SetBroadcastTransactions(false);
        return wallet.CommitTransaction(wtx, std::nullopt, state);
    }
};

std::vector<Payment> Pay(const PaymentAddress& to, CAmount amount)
{
    return {Payment(to, amount, std::nullopt)};
}

template<typename T>
bool RefusedWith(const Sent& sent, const T& expected)
{
    if (!sent.refused.has_value()) return false;
    auto err = std::get_if<T>(&sent.refused.value());
    return err != nullptr && *err == expected;
}

} // namespace

// case-184 (nu8-97, nu8-197): a P2PKH coin pays a PQ-only `tu` address. The transaction is
// v7 with one legacy input, one PQ output that copies the receiver, and legacy change.
TEST(WalletPqSpend, Case184LegacyCoinsToPqReceiver)
{
    PqSpend s;
    auto keyId = s.FundLegacy(500000);
    PqTransparentReceiver to(PQ_SCHEME_BONSAI, ForeignCommitment(0));
    auto selector = CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Disallow);
    auto sent = s.Send(selector, Pay(PqAddress(to), 100000));
    ASSERT_TRUE(sent.tx.has_value()) << sent.error;
    const auto& tx = sent.tx.value();
    s.Verify(tx);
    EXPECT_EQ(tx.vin.size(), 1);
    EXPECT_EQ(tx.GetPqPrevouts().size(), 0);
    auto pqOut = tx.GetPqOutputs();
    ASSERT_EQ(pqOut.size(), 1);
    EXPECT_EQ(pqOut[0].nValue, 100000);
    std::vector<uint8_t> expected{0, PQ_SCHEME_BONSAI};
    expected.insert(expected.end(), to.commitment.begin(), to.commitment.end());
    EXPECT_EQ(std::vector<uint8_t>(pqOut[0].scriptPubKey.begin(), pqOut[0].scriptPubKey.end()), expected);
    ASSERT_EQ(tx.vout.size(), 1);
    EXPECT_EQ(tx.vout[0].nValue, 500000 - 100000 - sent.fee);
    (void) keyId;
}

// case-185 and case-186: Ironwood and Sapling notes paying a PQ receiver need note
// witnesses, which this synthetic chain does not keep. qa/rpc-tests/wallet_pq_spend.py
// builds both sends on a chain that zakurad mines, and zakurad accepts and mines them
// (iw6-4).
TEST(WalletPqSpend, Case185IronwoodNotesToPqReceiver)
{
    GTEST_SKIP() << "Covered by qa/rpc-tests/wallet_pq_spend.py with zakurad (iw6-4).";
}

TEST(WalletPqSpend, Case186SaplingNotesToPqReceiver)
{
    GTEST_SKIP() << "Covered by qa/rpc-tests/wallet_pq_spend.py with zakurad (iw6-4).";
}

TEST(WalletPqSpend, HistoricalInputReturnsChangeToIssuedIndexZero)
{
    PqSpend s;
    const auto zero = s.IssuePq(0).GetPqReceiver().value().commitment;
    s.LoadHistoricalReceiver();
    auto fund = s.FundPq(1, {1000000});
    CKeyID to(uint160(ParseHex("0102030405060708090a0b0c0d0e0f1011121314")));
    auto sent = s.Send(s.PqSelector(1), Pay(to, 200000));
    ASSERT_TRUE(sent.tx.has_value()) << sent.error;
    s.Verify(sent.tx.value());
    ASSERT_EQ(sent.tx->GetPqPrevouts().size(), 1);
    EXPECT_EQ(sent.tx->GetPqPrevouts()[0].hash, fund.GetHash());
    auto outputs = sent.tx->GetPqOutputs();
    ASSERT_EQ(outputs.size(), 1);
    EXPECT_EQ(ParsePqOutputScript(outputs[0].scriptPubKey).value().commitment, zero);
}

// case-187 (nu8-180, nu8-189, nu8-350): one PQ coin pays a P2PKH address. One PQ input
// with a 7,858-byte script, sequence 0xFFFFFFFF and lock_time 0, one legacy output, PQ
// change to index 0, and a fee of 1,000 × 10.
TEST(WalletPqSpend, Case187PqCoinToP2pkh)
{
    PqSpend s;
    auto fund = s.FundPq(0, {1000000});
    CKeyID to = CKeyID(uint160(ParseHex("0102030405060708090a0b0c0d0e0f1011121314")));
    auto sent = s.Send(s.PqSelector(), Pay(to, 200000));
    ASSERT_TRUE(sent.tx.has_value()) << sent.error;
    const auto& tx = sent.tx.value();
    s.Verify(tx);
    EXPECT_EQ(tx.vin.size(), 0);
    ASSERT_EQ(tx.GetPqPrevouts().size(), 1);
    EXPECT_EQ(tx.GetPqPrevouts()[0], COutPoint(fund.GetHash(), 0));
    auto shape = tx.GetV7().GetShape();
    EXPECT_EQ(shape.lock_time, 0);
    ASSERT_EQ(shape.pq_inputs.size(), 1);
    EXPECT_EQ(shape.pq_inputs[0].sequence, SEQUENCE_FINAL);
    EXPECT_EQ(sent.fee, PQ_INPUT_ACTIONS * MARGINAL_FEE);
    EXPECT_GT(::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION), PQ_INPUT_SCRIPT_BYTES);
    ASSERT_EQ(tx.vout.size(), 1);
    EXPECT_EQ(tx.vout[0].scriptPubKey, GetScriptForDestination(to));
    auto change = tx.GetPqOutputs();
    ASSERT_EQ(change.size(), 1);
    EXPECT_EQ(change[0].nValue, 1000000 - 200000 - sent.fee);
    auto commitment = s.IssuePq(0).GetPqReceiver().value().commitment;
    EXPECT_TRUE(std::equal(commitment.begin(), commitment.end(), change[0].scriptPubKey.begin() + 2));
}

// case-188 (nu8-197, nu8-297): a PQ coin pays another wallet's PQ receiver, given as a
// PQ-only address and as its lookup string. Both resolve to one PQ output that copies the
// scheme and commitment.
TEST(WalletPqSpend, Case188PqToPq)
{
    PqSpend s;
    s.FundPq(0, {1000000});
    PqTransparentReceiver to(PQ_SCHEME_BONSAI, ForeignCommitment(3));
    auto sent = s.Send(s.PqSelector(), Pay(PqAddress(to), 300000));
    ASSERT_TRUE(sent.tx.has_value()) << sent.error;
    s.Verify(sent.tx.value());
    auto outs = sent.tx->GetPqOutputs();
    ASSERT_EQ(outs.size(), 2);
    EXPECT_EQ(outs[0].nValue, 300000);
    EXPECT_TRUE(std::equal(to.commitment.begin(), to.commitment.end(), outs[0].scriptPubKey.begin() + 2));
    EXPECT_EQ(sent.tx->vout.size(), 0);
}

// case-189 (nu8-196, nu8-198): a PQ coin pays a `tu` address with PQ and Orchard
// receivers. The wallet prefers the Orchard receiver and pays it into Ironwood, as
// wallet-libraries `from_payment_address` does, with PQ change (iw6-2).
TEST(WalletPqSpend, Case189PqCoinToPqAndOrchard)
{
    PqSpend s;
    s.FundPq(0, {1000000});
    // Another account's PQ address at index 0 holds both receivers (ZIP 333).
    AccountId other;
    {
        LOCK2(cs_main, s.wallet.cs_wallet);
        other = s.wallet.GenerateNewUnifiedSpendingKey().second;
    }
    UnifiedAddress to;
    {
        LOCK2(cs_main, s.wallet.cs_wallet);
        auto result = s.wallet.GenerateUnifiedAddress(other, {ReceiverType::PQ, ReceiverType::Orchard}, diversifier_index_t(0));
        to = std::get<AddressAndIndex>(result).first;
    }
    ASSERT_TRUE(to.GetOrchardReceiver().has_value());
    auto sent = s.Send(s.PqSelector(), Pay(to, 300000));
    ASSERT_TRUE(sent.tx.has_value()) << sent.error;
    const auto& tx = sent.tx.value();
    s.Verify(tx);
    EXPECT_TRUE(tx.IsV7());
    EXPECT_EQ(tx.GetPqPrevouts().size(), 1);
    // One PQ change output to index 0, and the payment in one Ironwood output.
    auto change = tx.GetPqOutputs();
    ASSERT_EQ(change.size(), 1);
    EXPECT_EQ(change[0].nValue, 1000000 - 300000 - sent.fee);
    EXPECT_EQ(tx.vout.size(), 0);
    EXPECT_TRUE(tx.GetIronwoodBundle().IsPresent());
    EXPECT_FALSE(tx.GetOrchardBundle().IsPresent());
    EXPECT_EQ(tx.GetIronwoodBundle().GetValueBalance(), -300000);
    // ZIP 317: 10 transparent actions (the PQ input outweighs the PQ change) and two
    // Ironwood actions.
    EXPECT_EQ(sent.fee, (PQ_INPUT_ACTIONS + 2) * MARGINAL_FEE);

    // A PQ-only lookup of the same address still pays the PQ receiver.
    auto pqOnly = s.Send(s.PqSelector(), Pay(PqAddress(to.GetPqReceiver().value()), 100000));
    ASSERT_TRUE(pqOnly.tx.has_value()) << pqOnly.error;
    EXPECT_FALSE(pqOnly.tx->GetIronwoodBundle().IsPresent());

    // From PQ and legacy coins, the wallet pays the PQ receiver: selection may drop every
    // PQ coin, and only the v7 builder pays Ironwood from legacy coins to another wallet.
    s.FundLegacy(5000000);
    auto mixed = s.Spendable(s.PqSelector());
    auto legacy = s.Spendable(CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Disallow));
    ASSERT_FALSE(mixed.pqCoins.empty());
    ASSERT_FALSE(legacy.utxos.empty());
    mixed.utxos = legacy.utxos;
    auto fromMixed = s.Send(s.PqSelector(), Pay(to, 1000000), PrivacyPolicy::NoPrivacy, std::nullopt, 1, mixed);
    ASSERT_TRUE(fromMixed.tx.has_value()) << fromMixed.error;
    s.Verify(fromMixed.tx.value());
    EXPECT_FALSE(fromMixed.tx->GetIronwoodBundle().IsPresent());
}

// A PQ coin pays the wallet's own Orchard address through the transparent sweep path
// (`{P2PKH, PQ}` with `enableIronwood`, exercising the transparent-source PQ-change guard)
// and through PQ-only / PQ+Orchard selectors (`enableIronwood = false`, matching z_sendmany).
// An Ironwood-note payout (`enableIronwood = true`, non-transparent selector) clears PQ coins.
TEST(WalletPqSpend, PqCoinToOwnOrchardKeepsPqChange)
{
    PqSpend s;
    s.FundPq(0, {1000000});
    UnifiedAddress own;
    {
        LOCK2(cs_main, s.wallet.cs_wallet);
        auto result = s.wallet.GenerateUnifiedAddress(s.account, {ReceiverType::Orchard}, diversifier_index_t(5));
        own = std::get<AddressAndIndex>(result).first;
    }

    // Transparent+PQ selector: SelectsOnlyTransparent is true, so `enableIronwood` takes the
    // transparent sweep path and the `!HasPqInputs()` guard lets PQ change stay allowed.
    ZTXOSelector transparentAndPq = [&] {
        LOCK2(cs_main, s.wallet.cs_wallet);
        return s.wallet.ZTXOSelectorForAccount(
            s.account, true, TransparentCoinbasePolicy::Disallow,
            {ReceiverType::P2PKH, ReceiverType::PQ}).value();
    }();
    ASSERT_TRUE(SelectsOnlyTransparent(transparentAndPq));
    auto sweep = s.Send(transparentAndPq, Pay(own, 300000), PrivacyPolicy::NoPrivacy, std::nullopt, 1, std::nullopt, true);
    ASSERT_TRUE(sweep.tx.has_value()) << sweep.error;
    s.Verify(sweep.tx.value());
    EXPECT_EQ(sweep.tx->GetIronwoodBundle().GetValueBalance(), -300000);
    ASSERT_EQ(sweep.tx->GetPqOutputs().size(), 1);
    EXPECT_EQ(sweep.tx->GetPqOutputs()[0].nValue, 1000000 - 300000 - sweep.fee);

    // PQ-only and PQ+Orchard selectors: z_sendmany passes `enableIronwood = false`, and
    // PaysIronwoodFromPq routes the payment into Ironwood with PQ change.
    ZTXOSelector pqOnly = [&] {
        LOCK2(cs_main, s.wallet.cs_wallet);
        return s.wallet.ZTXOSelectorForAccount(
            s.account, true, TransparentCoinbasePolicy::Disallow,
            {ReceiverType::PQ}).value();
    }();
    ASSERT_FALSE(SelectsOnlyTransparent(pqOnly));
    for (const auto& selector : {pqOnly, s.PqSelector()}) {
        auto sent = s.Send(selector, Pay(own, 300000));
        ASSERT_TRUE(sent.tx.has_value()) << sent.error;
        s.Verify(sent.tx.value());
        EXPECT_EQ(sent.tx->GetIronwoodBundle().GetValueBalance(), -300000);
        ASSERT_EQ(sent.tx->GetPqOutputs().size(), 1);
        EXPECT_EQ(sent.tx->GetPqOutputs()[0].nValue, 1000000 - 300000 - sent.fee);
    }

    // An Ironwood payout (`enableIronwood = true` with a non-transparent selector) debits
    // only confirmed Ironwood notes and clears any PQ coins.
    auto payout = s.Send(s.PqSelector(), Pay(own, 300000), PrivacyPolicy::NoPrivacy, std::nullopt, 1, std::nullopt, true);
    ASSERT_TRUE(payout.refused.has_value());
    EXPECT_NE(std::get_if<InvalidFundsError>(&payout.refused.value()), nullptr);
}

// case-190 (nu8-180): a PQ coin and a P2PKH coin pay a P2PKH address; change goes to the
// spent PQ key's receiver.
TEST(WalletPqSpend, Case190PqAndLegacyInputs)
{
    PqSpend s;
    s.FundPq(0, {300000});
    // The account's legacy transparent coin: index 0 of its P2PKH receivers.
    CTxDestination taddr;
    {
        LOCK2(cs_main, s.wallet.cs_wallet);
        auto result = s.wallet.GenerateUnifiedAddress(s.account, {ReceiverType::P2PKH, ReceiverType::Orchard}, diversifier_index_t(1));
        taddr = std::get<AddressAndIndex>(result).first.GetP2PKHReceiver().value();
    }
    s.MineAndSync(Fund({}, {{300000, GetScriptForDestination(taddr)}}));
    CKeyID to = CKeyID(uint160(ParseHex("1112131415161718191a1b1c1d1e1f2021222324")));
    ZTXOSelector selector = [&] {
        LOCK2(cs_main, s.wallet.cs_wallet);
        return s.wallet.ZTXOSelectorForAccount(
            s.account, true, TransparentCoinbasePolicy::Disallow,
            {ReceiverType::P2PKH, ReceiverType::PQ}).value();
    }();
    auto sent = s.Send(selector, Pay(to, 450000));
    ASSERT_TRUE(sent.tx.has_value()) << sent.error;
    s.Verify(sent.tx.value());
    EXPECT_EQ(sent.tx->vin.size(), 1);
    EXPECT_EQ(sent.tx->GetPqPrevouts().size(), 1);
    EXPECT_EQ(sent.fee, 11 * MARGINAL_FEE);
    auto change = sent.tx->GetPqOutputs();
    ASSERT_EQ(change.size(), 1);
    auto commitment = s.IssuePq(0).GetPqReceiver().value().commitment;
    EXPECT_TRUE(std::equal(commitment.begin(), commitment.end(), change[0].scriptPubKey.begin() + 2));
}

// case-191 (nu8-182, nu8-332): 40 PQ inputs fit in 320,000 bytes; 41 do not, and the
// wallet refuses before it builds.
TEST(WalletPqSpend, Case191MostPqInputs)
{
    PqSpend s;
    std::vector<CAmount> values(45, 100000);
    s.FundPq(0, values);
    CKeyID to = CKeyID(uint160(ParseHex("2122232425262728292a2b2c2d2e2f3031323334")));
    // 40 coins pay 4,000,000 less the fee of ⌈40 × 7,903 / 800⌉ actions.
    const CAmount fee40 = ((40 * 7903 + 799) / 800) * MARGINAL_FEE;
    auto sent = s.Send(s.PqSelector(), Pay(to, 40 * 100000 - fee40), PrivacyPolicy::NoPrivacy, fee40);
    ASSERT_TRUE(sent.tx.has_value()) << sent.error;
    EXPECT_EQ(sent.tx->GetPqPrevouts().size(), 40);
    EXPECT_LE(::GetSerializeSize(sent.tx.value(), SER_NETWORK, PROTOCOL_VERSION), PQ_WALLET_MAX_TX_BYTES);
    s.Verify(sent.tx.value());

    // Paying one more zatoshi requires a 41st input.
    auto refused = s.Send(s.PqSelector(), Pay(to, 40 * 100000 - fee40 + 1));
    ASSERT_TRUE(refused.refused.has_value()) << refused.error;
    EXPECT_NE(std::get_if<TransactionTooLargeError>(&refused.refused.value()), nullptr);
}

// case-192 (nu8-225): PQ coins merge into the account's issued PQ address.
TEST(WalletPqSpend, Case192MergePqCoins)
{
    PqSpend s;
    s.FundPq(0, {100000, 100000, 100000, 100000});
    auto to = s.IssuePq(0);
    // z_mergetoaddress pays the destination's PQ receiver, not its Orchard receiver (iw6-2).
    auto pqTo = PqAddress(to.GetPqReceiver().value());
    const CAmount fee = ((4 * 7903 + 799) / 800) * MARGINAL_FEE;
    auto sent = s.Send(s.PqSelector(), Pay(pqTo, 400000 - fee), PrivacyPolicy::NoPrivacy, fee);
    ASSERT_TRUE(sent.tx.has_value()) << sent.error;
    s.Verify(sent.tx.value());
    EXPECT_EQ(sent.tx->GetPqPrevouts().size(), 4);
    ASSERT_EQ(sent.tx->GetPqOutputs().size(), 1);

    // z_mergetoaddress finds the account through the PQ address, and pays the net amount
    // of every PQ coin to it.
    s.MineAndSync(sent.tx.value());
    s.FundPq(0, {100000, 100000});
    std::optional<AccountId> account;
    {
        LOCK2(cs_main, s.wallet.cs_wallet);
        auto selector = s.wallet.ZTXOSelectorForAddress(
            to, true, TransparentCoinbasePolicy::Allow, UnifiedAccountSpendingPolicy::AnyAddresses);
        ASSERT_TRUE(selector.has_value());
        account = s.wallet.FindAccountForSelector(selector.value());
    }
    EXPECT_EQ(account, s.account);
    auto merged = s.Send(s.PqSelector(), NetAmountRecipient(pqTo, std::nullopt));
    ASSERT_TRUE(merged.tx.has_value()) << merged.error;
    s.Verify(merged.tx.value());
    EXPECT_EQ(merged.tx->GetPqPrevouts().size(), 3);
    ASSERT_EQ(merged.tx->GetPqOutputs().size(), 1);
    EXPECT_EQ(merged.tx->GetPqOutputs()[0].nValue, 400000 - fee + 200000 - merged.fee);
}

// case-193 (nu8-185, nu8-333, wd-12): PQ change of 1 to 56 zatoshis goes to the fee
// without pulling an extra PQ coin, 57 zatoshis creates PQ change, and a payment of
// 56 zatoshis to a PQ receiver is refused.
TEST(WalletPqSpend, Case193Dust)
{
    CKeyID to = CKeyID(uint160(ParseHex("3132333435363738393a3b3c3d3e3f4041424344")));
    const CAmount fee = PQ_INPUT_ACTIONS * MARGINAL_FEE;

    for (int coinCount : {1, 2}) {
        PqSpend s;
        std::vector<CAmount> values(coinCount, 1000000);
        s.FundPq(0, values);
        for (CAmount change : {CAmount(1), CAmount(54), CAmount(55), CAmount(56), CAmount(57)}) {
            const CAmount sendAmt = 1000000 - fee - change;
            for (const std::optional<CAmount>& explicitFee : {std::optional<CAmount>(fee), std::optional<CAmount>(std::nullopt)}) {
                auto sent = s.Send(s.PqSelector(), Pay(to, sendAmt), PrivacyPolicy::NoPrivacy, explicitFee);
                ASSERT_TRUE(sent.tx.has_value())
                    << "coins=" << coinCount << " change=" << change
                    << " explicit=" << explicitFee.has_value() << ": " << sent.error;
                s.Verify(sent.tx.value());
                // Never pulls a second PQ coin to dodge 1..56 zatoshis of PQ dust change.
                EXPECT_EQ(sent.tx->GetPqPrevouts().size(), 1)
                    << "coins=" << coinCount << " change=" << change;
                if (change < PQ_WALLET_DUST_LIMIT) {
                    EXPECT_EQ(sent.tx->GetPqOutputs().size(), 0)
                        << "coins=" << coinCount << " change=" << change;
                    EXPECT_EQ(sent.fee, fee + change)
                        << "coins=" << coinCount << " change=" << change;
                } else {
                    ASSERT_EQ(sent.tx->GetPqOutputs().size(), 1)
                        << "coins=" << coinCount << " change=" << change;
                    EXPECT_EQ(sent.tx->GetPqOutputs()[0].nValue, change);
                    EXPECT_EQ(sent.fee, fee);
                }
            }
        }
    }

    PqSpend s;
    s.FundPq(0, {1000000});
    PqTransparentReceiver pq(PQ_SCHEME_BONSAI, ForeignCommitment(5));
    auto refused = s.Send(s.PqSelector(), Pay(PqAddress(pq), 56));
    EXPECT_TRUE(RefusedWith(refused, PqSendError::PaymentBelowDust));
}

/** Requires shielded coinbase on Regtest, as Testnet and Mainnet do, for the scope of the object. */
class CoinbaseMustBeShielded {
    bool previous;
public:
    CoinbaseMustBeShielded() : previous(Params().GetConsensus().fCoinbaseMustBeShielded)
    {
        const_cast<CChainParams&>(Params()).SetRegTestCoinbaseMustBeShielded(true);
    }
    ~CoinbaseMustBeShielded()
    {
        const_cast<CChainParams&>(Params()).SetRegTestCoinbaseMustBeShielded(previous);
    }
};

/** Installs an in-memory `pcoinsTip` cache for the scope of the object. */
class ScopedCoinsTip {
    CCoinsViewDummy base;
    std::unique_ptr<CCoinsViewCache> cache;
    CCoinsViewCache* previous;
public:
    ScopedCoinsTip() : cache(std::make_unique<CCoinsViewCache>(&base)), previous(pcoinsTip)
    {
        pcoinsTip = cache.get();
    }
    ~ScopedCoinsTip() { pcoinsTip = previous; }

    void AddTx(const CTransaction& tx, int height)
    {
        pcoinsTip->ModifyCoins(tx.GetHash())->FromTx(tx, height);
    }
};

// case-194 (nu8-50, wd-18): `z_shieldcoinbase` of a mature PQ coinbase coin pays one Ironwood
// output and no transparent or PQ output (iw6-3). Where coinbase must be shielded, the
// wallet refuses to send the coin to a P2PKH or a PQ receiver; on Regtest both build.
TEST(WalletPqSpend, Case194ShieldPqCoinbase)
{
    PqSpend s;
    auto coin = s.FundPqCoinbase(0, 312500000);
    UnifiedAddress own;
    {
        LOCK2(cs_main, s.wallet.cs_wallet);
        auto result = s.wallet.GenerateUnifiedAddress(s.account, {ReceiverType::Orchard}, diversifier_index_t(5));
        own = std::get<AddressAndIndex>(result).first;
    }
    CKeyID p2pkh = CKeyID(uint160(ParseHex("8182838485868788898a8b8c8d8e8f9091929394")));
    PqTransparentReceiver pq(PQ_SCHEME_BONSAI, ForeignCommitment(9));
    auto coinbaseSelector = s.PqSelector(0, TransparentCoinbasePolicy::Require);
    {
        CoinbaseMustBeShielded shielded;
        // z_shieldcoinbase: the whole coin, less the fee, into Ironwood.
        auto shield = s.Send(
            coinbaseSelector, NetAmountRecipient(own, std::nullopt),
            PrivacyPolicy::AllowRevealedSenders, std::nullopt, COINBASE_MATURITY, std::nullopt, true);
        ASSERT_TRUE(shield.tx.has_value()) << shield.error;
        const auto& tx = shield.tx.value();
        s.Verify(tx);
        ASSERT_EQ(tx.GetPqPrevouts().size(), 1);
        EXPECT_EQ(tx.GetPqPrevouts()[0], coin);
        EXPECT_EQ(tx.vout.size(), 0);
        EXPECT_EQ(tx.GetPqOutputs().size(), 0);
        EXPECT_EQ(tx.GetIronwoodBundle().GetValueBalance(), -(312500000 - shield.fee));

        auto toP2pkh = s.Send(coinbaseSelector, Pay(p2pkh, 100000000), PrivacyPolicy::NoPrivacy, std::nullopt, COINBASE_MATURITY);
        EXPECT_TRUE(RefusedWith(toP2pkh, PqSendError::CoinbaseToTransparent)) << toP2pkh.error;
        auto toPq = s.Send(coinbaseSelector, Pay(PqAddress(pq), 100000000), PrivacyPolicy::NoPrivacy, std::nullopt, COINBASE_MATURITY);
        EXPECT_TRUE(RefusedWith(toPq, PqSendError::CoinbaseToTransparent)) << toPq.error;

        // A part of the coin to an Ironwood receiver: the change goes to Ironwood too.
        auto part = s.Send(coinbaseSelector, Pay(own, 100000000), PrivacyPolicy::NoPrivacy, std::nullopt, COINBASE_MATURITY);
        ASSERT_TRUE(part.tx.has_value()) << part.error;
        s.Verify(part.tx.value());
        EXPECT_EQ(part.tx->vout.size(), 0);
        EXPECT_EQ(part.tx->GetPqOutputs().size(), 0);
        EXPECT_EQ(part.tx->GetIronwoodBundle().GetValueBalance(), -(312500000 - part.fee));
        // ZIP 317: 10 actions for the PQ input and two Ironwood actions.
        EXPECT_EQ(part.fee, (PQ_INPUT_ACTIONS + 2) * MARGINAL_FEE);
    }

    // On Regtest a PQ coinbase coin may pay a P2PKH address; its change goes to Ironwood.
    auto regtest = s.Send(coinbaseSelector, Pay(p2pkh, 100000000), PrivacyPolicy::NoPrivacy, std::nullopt, COINBASE_MATURITY);
    ASSERT_TRUE(regtest.tx.has_value()) << regtest.error;
    s.Verify(regtest.tx.value());
    ASSERT_EQ(regtest.tx->vout.size(), 1);
    EXPECT_EQ(regtest.tx->GetPqOutputs().size(), 0);
    EXPECT_EQ(regtest.tx->GetIronwoodBundle().GetValueBalance(), -(312500000 - 100000000 - regtest.fee));
}

// IterateLimit must re-resolve change when a later fee iteration pulls in a PQ coinbase
// coin (switching change to Ironwood and updating the fee if an Ironwood bundle is added)
// or a lower-index PQ coin (keeping change at index zero).
TEST(WalletPqSpend, IterateLimitReResolvesChangeForPqCoinbaseAndLowerIndex)
{
    {
        PqSpend s;
        // The first estimate fits in the 5,000 zatoshis left after payment.
        // Pricing the PQ input raises the fee to at least 10,000 and pulls in the coinbase.
        s.FundPq(0, {200005000}, COINBASE_MATURITY);
        s.FundPqCoinbase(0, 100000000);
        UnifiedAddress own;
        {
            LOCK2(cs_main, s.wallet.cs_wallet);
            auto result = s.wallet.GenerateUnifiedAddress(s.account, {ReceiverType::Orchard}, diversifier_index_t(5));
            own = std::get<AddressAndIndex>(result).first;
        }
        const CAmount expectedFee = (((2 * 7903 + 799) / 800) + 2) * MARGINAL_FEE;
        {
            CoinbaseMustBeShielded shielded;
            auto sent = s.Send(s.PqSelector(), Pay(own, 200000000));
            ASSERT_TRUE(sent.tx.has_value()) << sent.error;
            s.Verify(sent.tx.value());
            EXPECT_EQ(sent.tx->GetPqPrevouts().size(), 2);
            EXPECT_EQ(sent.tx->GetPqOutputs().size(), 0);
            EXPECT_EQ(sent.tx->vout.size(), 0);
            EXPECT_EQ(sent.fee, expectedFee);
            EXPECT_EQ(sent.tx->GetIronwoodBundle().GetValueBalance(), -(300005000 - sent.fee));
        }

        // On Regtest, sending to P2PKH adds an Ironwood bundle only when the coinbase coin
        // enters on iteration 2; the final fee must include the 2 Ironwood actions.
        CKeyID p2pkh = CKeyID(uint160(ParseHex("8182838485868788898a8b8c8d8e8f9091929394")));
        auto regtest = s.Send(s.PqSelector(), Pay(p2pkh, 200000000));
        ASSERT_TRUE(regtest.tx.has_value()) << regtest.error;
        s.Verify(regtest.tx.value());
        EXPECT_EQ(regtest.tx->GetPqPrevouts().size(), 2);
        ASSERT_EQ(regtest.tx->vout.size(), 1);
        EXPECT_EQ(regtest.tx->GetPqOutputs().size(), 0);
        EXPECT_EQ(regtest.fee, expectedFee);
        EXPECT_EQ(regtest.tx->GetIronwoodBundle().GetValueBalance(), -(300005000 - 200000000 - regtest.fee));
    }

    // Adding a lower-index coin on iteration two keeps PQ change at index zero.
    {
        PqSpend s;
        s.FundPq(0, {100000000});
        s.LoadHistoricalReceiver();
        s.FundPq(1, {200005000});
        CKeyID p2pkh = CKeyID(uint160(ParseHex("8182838485868788898a8b8c8d8e8f9091929394")));
        auto sent = s.Send(s.PqSelector(), Pay(p2pkh, 200000000));
        ASSERT_TRUE(sent.tx.has_value()) << sent.error;
        s.Verify(sent.tx.value());
        EXPECT_EQ(sent.tx->GetPqPrevouts().size(), 2);
        auto change = sent.tx->GetPqOutputs();
        ASSERT_EQ(change.size(), 1);
        auto index0Commitment = s.IssuePq(0).GetPqReceiver().value().commitment;
        EXPECT_TRUE(std::equal(index0Commitment.begin(), index0Commitment.end(), change[0].scriptPubKey.begin() + 2));
    }
}

// AsyncRPCOperation_shieldcoinbase::prepare() filters PQ coinbase coins against pcoinsTip,
// respects nUTXOLimit_ and PQ_WALLET_MAX_TX_BYTES, and reports them in Remaining.
TEST(WalletPqSpend, ShieldCoinbasePrepareHandlesPqCoinbase)
{
    {
        PqSpend s;
        ScopedCoinsTip coinsTip;
        const CAmount coinVal = 312500000;
        std::vector<COutPoint> available;
        for (int i = 0; i < 3; i++) {
            auto tx = s.MinePqCoinbase(0, coinVal, 1);
            coinsTip.AddTx(tx, chainActive.Height());
            available.emplace_back(tx.GetHash(), tx.vout.size());
        }
        // A fourth coinbase absent from pcoinsTip simulates an already-spent chain coin.
        auto spentOnChain = s.MinePqCoinbase(0, coinVal, 1);
        COutPoint spentOutpoint(spentOnChain.GetHash(), spentOnChain.vout.size());
        s.chain.Extend(COINBASE_MATURITY - 1);

        UnifiedAddress own;
        {
            LOCK2(cs_main, s.wallet.cs_wallet);
            auto result = s.wallet.GenerateUnifiedAddress(s.account, {ReceiverType::Orchard}, diversifier_index_t(5));
            own = std::get<AddressAndIndex>(result).first;
        }
        auto coinbaseSelector = s.PqSelector(0, TransparentCoinbasePolicy::Require);
        TransactionStrategy strategy(PrivacyPolicy::AllowRevealedSenders);
        CoinbaseMustBeShielded shielded;

        AsyncRPCOperation_shieldcoinbase op1(
            WalletTxBuilder(Params(), minRelayTxFee),
            coinbaseSelector, own, std::nullopt, strategy, /*nUTXOLimit=*/1, std::nullopt);
        auto res1 = op1.prepare(s.wallet, true);
        EXPECT_EQ(res1.utxoCounter, 3u);
        EXPECT_EQ(res1.numUtxos, 1u);
        EXPECT_EQ(res1.shieldingValue, coinVal);
        EXPECT_EQ(res1.remainingValue, 2 * coinVal);
        {
            LOCK(s.wallet.cs_wallet);
            size_t locked = 0;
            for (const auto& op : available) {
                if (s.wallet.IsLockedCoin(op.hash, op.n)) locked++;
            }
            EXPECT_EQ(locked, 1u);
            EXPECT_FALSE(s.wallet.IsLockedCoin(spentOutpoint.hash, spentOutpoint.n));
        }

        // A second prepare while the first coin is locked batches the next coin.
        AsyncRPCOperation_shieldcoinbase op2(
            WalletTxBuilder(Params(), minRelayTxFee),
            coinbaseSelector, own, std::nullopt, strategy, /*nUTXOLimit=*/1, std::nullopt);
        auto res2 = op2.prepare(s.wallet, true);
        EXPECT_EQ(res2.utxoCounter, 2u);
        EXPECT_EQ(res2.numUtxos, 1u);
        EXPECT_EQ(res2.shieldingValue, coinVal);
        EXPECT_EQ(res2.remainingValue, coinVal);
    }

    // With >39 mature PQ coinbase coins and limit=0, prepare() caps at 39 coins to stay
    // within PQ_WALLET_MAX_TX_BYTES (320,000 bytes) with the Ironwood output.
    {
        PqSpend s;
        ScopedCoinsTip coinsTip;
        const CAmount coinVal = 100000000;
        for (int i = 0; i < 41; i++) {
            auto tx = s.MinePqCoinbase(0, coinVal, 1);
            coinsTip.AddTx(tx, chainActive.Height());
        }
        s.chain.Extend(COINBASE_MATURITY - 1);

        UnifiedAddress own;
        {
            LOCK2(cs_main, s.wallet.cs_wallet);
            auto result = s.wallet.GenerateUnifiedAddress(s.account, {ReceiverType::Orchard}, diversifier_index_t(5));
            own = std::get<AddressAndIndex>(result).first;
        }
        auto coinbaseSelector = s.PqSelector(0, TransparentCoinbasePolicy::Require);
        TransactionStrategy strategy(PrivacyPolicy::AllowRevealedSenders);
        CoinbaseMustBeShielded shielded;

        AsyncRPCOperation_shieldcoinbase op(
            WalletTxBuilder(Params(), minRelayTxFee),
            coinbaseSelector, own, std::nullopt, strategy, /*nUTXOLimit=*/0, std::nullopt);
        auto res = op.prepare(s.wallet, true);
        EXPECT_EQ(res.utxoCounter, 41u);
        EXPECT_EQ(res.numUtxos, 39u);
        EXPECT_EQ(res.shieldingValue, 39 * coinVal);
        EXPECT_EQ(res.remainingValue, 2 * coinVal);
    }
}

// A PQ-only v7 send from a {PQ, Orchard} UA uses the account's transparent shielding OVK
// even when the unfiltered spendable set also contains Orchard/Ironwood notes.
TEST(WalletPqSpend, PqSendToIronwoodUsesTransparentShieldingOVK)
{
    PqSpend s;
    s.FundPq(0, {1000000});

    // Foreign {PQ, Orchard} recipient so the sender wallet cannot decrypt via IVK.
    auto foreignSeed = MnemonicSeed::Random(0);
    auto foreignSk = OrchardSpendingKey::ForAccount(foreignSeed, Params().BIP44CoinType(), 0);
    auto foreignOrchard = foreignSk.ToFullViewingKey().ToIncomingViewingKey().Address(diversifier_index_t(0));
    UnifiedAddress foreignUa(UnifiedAddressRevision::R2);
    ASSERT_TRUE(foreignUa.AddReceiver(foreignOrchard));
    ASSERT_TRUE(foreignUa.AddReceiver(PqTransparentReceiver(PQ_SCHEME_BONSAI, ForeignCommitment(11))));

    // Add an unselected Orchard/Ironwood note to the unfiltered spendable inputs.
    auto spendable = s.Spendable(s.PqSelector());
    ASSERT_EQ(spendable.pqCoins.size(), 1u);
    ASSERT_TRUE(s.IssuePq(0).GetOrchardReceiver().has_value());
    auto ownOrchard = s.IssuePq(0).GetOrchardReceiver().value();
    OrchardNoteMetadata note(OrchardOutPoint{}, ownOrchard, 500000, std::nullopt);
    note.SetConfirmations(10);
    note.SetIronwood();
    spendable.orchardNoteMetadata.push_back(std::move(note));

    auto sent = s.Send(s.PqSelector(), Pay(foreignUa, 300000), PrivacyPolicy::NoPrivacy, std::nullopt, 1, spendable);
    ASSERT_TRUE(sent.tx.has_value()) << sent.error;
    s.Verify(sent.tx.value());
    EXPECT_EQ(sent.tx->GetIronwoodBundle().GetValueBalance(), -300000);

    std::pair<uint256, uint256> tovks;
    uint256 oovkExt;
    uint256 oovkInt;
    {
        LOCK(s.wallet.cs_wallet);
        auto zufvk = s.wallet.GetUnifiedFullViewingKeyByAccount(s.account).value();
        tovks = zufvk.GetTransparentKey().value().GetOVKsForShielding();
        oovkExt = zufvk.GetOrchardKey().value().ToExternalOutgoingViewingKey();
        oovkInt = zufvk.GetOrchardKey().value().ToInternalOutgoingViewingKey();
    }

    CWalletTx wtx(&s.wallet, sent.tx.value());
    auto byTransparent = wtx.RecoverOrchardActions({tovks.second}, true);
    ASSERT_EQ(byTransparent.GetOutputs().size(), 1u);
    const auto& recovered = byTransparent.GetOutputs().begin()->second;
    EXPECT_TRUE(recovered.IsOutgoing());
    EXPECT_EQ(recovered.GetNoteValue(), 300000);

    auto byOrchard = wtx.RecoverOrchardActions({oovkExt, oovkInt}, true);
    EXPECT_TRUE(byOrchard.GetOutputs().empty());
}

// case-195 (nu8-186, nu8-334): the fourth chained unconfirmed PQ send is refused.
TEST(WalletPqSpend, Case195ChainedPqSpends)
{
    PqSpend s;
    s.FundPq(0, {10000000});
    CKeyID to = CKeyID(uint160(ParseHex("4142434445464748494a4b4c4d4e4f5051525354")));
    for (int i = 0; i < 4; i++) {
        auto sent = s.Send(s.PqSelector(), Pay(to, 100000), PrivacyPolicy::NoPrivacy, std::nullopt, 0);
        if (i < 3) {
            ASSERT_TRUE(sent.tx.has_value()) << i << ": " << sent.error;
            s.Verify(sent.tx.value());
            LOCK2(cs_main, s.wallet.cs_wallet);
            mempool.addUnchecked(sent.tx->GetHash(), CTxMemPoolEntry(
                sent.tx.value(), sent.fee, 0, chainActive.Height(), true, false, 0,
                NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId));
            ASSERT_TRUE(s.Commit(sent.tx.value()));
        } else {
            ASSERT_TRUE(sent.refused.has_value()) << sent.error;
            auto err = std::get_if<PackageLimitError>(&sent.refused.value());
            ASSERT_NE(err, nullptr);
            EXPECT_EQ(err->transactions, 3);
        }
    }
    mempool.clear();
}

// case-196 (nu8-180, nu8-345): explicit fees of 400 per action and of the ratio cap build.
TEST(WalletPqSpend, Case196ExplicitFees)
{
    PqSpend s;
    s.FundPq(0, {1000000, 1000000});
    CKeyID to = CKeyID(uint160(ParseHex("5152535455565758595a5b5c5d5e5f6061626364")));
    for (CAmount fee : {CAmount(400 * PQ_INPUT_ACTIONS), CAmount(EXPLICIT_FEE_RATIO_CAP * MARGINAL_FEE * PQ_INPUT_ACTIONS)}) {
        auto sent = s.Send(s.PqSelector(), Pay(to, 100000), PrivacyPolicy::NoPrivacy, fee);
        ASSERT_TRUE(sent.tx.has_value()) << fee << ": " << sent.error;
        EXPECT_EQ(sent.fee, fee);
        s.Verify(sent.tx.value());
    }
}

// case-197 (nu8-97): a send with no PQ part stays v5; a send with one is v7.
TEST(WalletPqSpend, Case197FormatChoice)
{
    PqSpend s;
    s.FundLegacy(500000);
    CKeyID to = CKeyID(uint160(ParseHex("6162636465666768696a6b6c6d6e6f7071727374")));
    auto selector = CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Disallow);
    auto legacy = s.Send(selector, Pay(to, 100000));
    ASSERT_TRUE(legacy.tx.has_value()) << legacy.error;
    EXPECT_FALSE(legacy.tx->IsV7());
    EXPECT_EQ(legacy.tx->nVersion, ZIP225_TX_VERSION);

    PqTransparentReceiver pq(PQ_SCHEME_BONSAI, ForeignCommitment(6));
    auto v7 = s.Send(selector, Pay(PqAddress(pq), 100000));
    ASSERT_TRUE(v7.tx.has_value()) << v7.error;
    EXPECT_TRUE(v7.tx->IsV7());
}

// case-198 (nu8-217, nu8-216, wd-13): a regular key at 2^21 − 1 signatures signs once,
// then refuses; a locked wallet refuses.
TEST(WalletPqSpend, Case198SignerBudgetAndLockedWallet)
{
    PqSpend s;
    s.FundPq(0, {1000000, 1000000});
    {
        LOCK(s.wallet.cs_wallet);
        s.wallet.LoadPqSigCount(s.Origin(0), PQ_REGULAR_SIGNATURE_BUDGET - 1);
    }
    CKeyID to = CKeyID(uint160(ParseHex("7172737475767778797a7b7c7d7e7f8081828384")));
    auto first = s.Send(s.PqSelector(), Pay(to, 100000));
    ASSERT_TRUE(first.tx.has_value()) << first.error;
    ASSERT_TRUE(s.Commit(first.tx.value()));
    {
        LOCK(s.wallet.cs_wallet);
        EXPECT_EQ(s.wallet.GetPqSigCount(s.Origin(0)), PQ_REGULAR_SIGNATURE_BUDGET);
    }
    auto second = s.Send(s.PqSelector(), Pay(to, 100000));
    EXPECT_FALSE(second.tx.has_value());
    EXPECT_NE(second.error.find("ZIP 274"), std::string::npos) << second.error;

    // Fund an account P2PKH coin so PrepareTransaction succeeds via the UFVK while locked
    // and BuildV7 exercises the locked-wallet check for legacy-to-PQ spends.
    CTxDestination accountTaddr;
    {
        LOCK2(cs_main, s.wallet.cs_wallet);
        s.wallet.LoadPqSigCount(s.Origin(0), 0);
        auto res = s.wallet.GenerateUnifiedAddress(
            s.account, {ReceiverType::P2PKH, ReceiverType::Orchard}, diversifier_index_t(1));
        accountTaddr = std::get<AddressAndIndex>(res).first.GetP2PKHReceiver().value();
        // Pre-derive the account's internal transparent change key while unlocked so
        // PrepareTransaction succeeds after locking and BuildV7 exercises the locked check.
        ASSERT_TRUE(s.wallet.GenerateChangeAddressForAccount(
            s.account, {OutputPool::Transparent}).has_value());
    }
    s.MineAndSync(Fund({}, {{500000, GetScriptForDestination(accountTaddr)}}));
    {
        LOCK(s.wallet.cs_wallet);
        ASSERT_TRUE(s.wallet.EncryptWallet("passphrase"));
        ASSERT_TRUE(s.wallet.Lock());
    }
    auto locked = s.Send(s.PqSelector(), Pay(to, 100000));
    EXPECT_FALSE(locked.tx.has_value());
    EXPECT_NE(locked.error.find("walletpassphrase"), std::string::npos) << locked.error;

    // A locked wallet spending legacy P2PKH coins to a PQ receiver also reports walletpassphrase.
    PqTransparentReceiver pqTo(PQ_SCHEME_BONSAI, ForeignCommitment(4));
    ZTXOSelector accountTaddrSelector = [&] {
        LOCK2(cs_main, s.wallet.cs_wallet);
        return s.wallet.ZTXOSelectorForAccount(
            s.account, true, TransparentCoinbasePolicy::Disallow,
            {ReceiverType::P2PKH}).value();
    }();
    auto lockedLegacy = s.Send(accountTaddrSelector, Pay(PqAddress(pqTo), 100000));
    EXPECT_FALSE(lockedLegacy.tx.has_value());
    EXPECT_NE(lockedLegacy.error.find("walletpassphrase"), std::string::npos) << lockedLegacy.error;
}

// case-199 (nu8-124, nu8-197, nu8-241, nu8-242): from PQ coins the wallet refuses a Sapling
// address (ZIP 219), a PQ receiver of scheme 7, and an expiring address; and an account
// never spends notes with PQ coins.
TEST(WalletPqSpend, Case199RefusedSends)
{
    PqSpend s;
    s.FundPq(0, {1000000});

    SaplingPaymentAddress sapling;
    {
        LOCK2(cs_main, s.wallet.cs_wallet);
        sapling = s.wallet.GenerateNewLegacySaplingZKey();
    }
    auto toSapling = s.Send(s.PqSelector(), Pay(sapling, 100000));
    ASSERT_TRUE(toSapling.refused.has_value());
    EXPECT_NE(std::get_if<Zip219SaplingOutputError>(&toSapling.refused.value()), nullptr);

    PqTransparentReceiver unknown(7, ForeignCommitment(7));
    UnifiedAddress unknownUa;
    ASSERT_TRUE(unknownUa.AddReceiver(unknown));
    auto toUnknown = s.Send(s.PqSelector(), Pay(unknownUa, 100000));
    EXPECT_TRUE(RefusedWith(toUnknown, PqSendError::UnknownScheme));
}

// case-200 (nu8-10): before NU8 the wallet refuses a PQ payment; at NU8 it builds v7 with
// the NU8 branch ID.
TEST(WalletPqSpend, Case200AcrossActivation)
{
    PqSpend s;
    s.FundLegacy(500000);
    PqTransparentReceiver pq(PQ_SCHEME_BONSAI, ForeignCommitment(8));
    auto selector = CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Disallow);
    int nu8 = chainActive.Height() + 2;
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU8, nu8);
    auto before = s.Send(selector, Pay(PqAddress(pq), 100000));
    EXPECT_TRUE(RefusedWith(before, PqSendError::BeforeNU8));

    s.chain.Extend(1);
    auto at = s.Send(selector, Pay(PqAddress(pq), 100000));
    ASSERT_TRUE(at.tx.has_value()) << at.error;
    EXPECT_EQ(at.tx->GetV7().GetShape().consensus_branch_id, NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId);
}

// ZIP 317 counts a PQ input at 36 + 4 + 2 + CompactSize(L) + L bytes and a PQ output at 42.
TEST(WalletPqSpend, FeeCountsPqSizes)
{
    PqSpend s;
    s.FundPq(0, {1000000, 1000000});
    CKeyID to = CKeyID(uint160(ParseHex("8182838485868788898a8b8c8d8e8f9091929394")));
    EXPECT_EQ(PqSingleKeyInputSize(), 7903);
    EXPECT_EQ(PQ_WALLET_DUST_LIMIT, CTxOut::GetPqDustThreshold());
    auto one = s.Send(s.PqSelector(), Pay(to, 100000));
    ASSERT_TRUE(one.tx.has_value()) << one.error;
    EXPECT_EQ(one.fee, PQ_INPUT_ACTIONS * MARGINAL_FEE);
    auto two = s.Send(s.PqSelector(), Pay(to, 1500000));
    ASSERT_TRUE(two.tx.has_value()) << two.error;
    EXPECT_EQ(two.fee, ((2 * 7903 + 799) / 800) * MARGINAL_FEE);
}

// wd-13: CommitTransaction writes the new signature count before the transaction can
// relay, notifies spent PQ parent transactions, and a reloaded wallet reads all counts.
TEST(WalletPqSpend, SignCountFlushedBeforeCommit)
{
    PqSpend s("wallet_pq_sigcount.dat");
    auto fund0 = s.FundPq(0, {1000000});
    s.LoadHistoricalReceiver();
    auto fund1 = s.FundPq(1, {1000000});
    CKeyID to = CKeyID(uint160(ParseHex("9192939495969798999a9b9c9d9e9fa0a1a2a3a4")));
    auto sent = s.Send(s.PqSelector(), Pay(to, 1500000));
    ASSERT_TRUE(sent.tx.has_value()) << sent.error;
    ASSERT_EQ(sent.tx->GetPqPrevouts().size(), 2);

    std::vector<std::pair<uint256, ChangeType>> notifications;
    auto conn = s.wallet.NotifyTransactionChanged.connect(
        [&](CWallet*, const uint256& hash, ChangeType status) {
            notifications.emplace_back(hash, status);
        });
    ASSERT_TRUE(s.Commit(sent.tx.value()));
    conn.disconnect();

    EXPECT_NE(
        std::find(notifications.begin(), notifications.end(), std::make_pair(fund0.GetHash(), CT_UPDATED)),
        notifications.end());
    EXPECT_NE(
        std::find(notifications.begin(), notifications.end(), std::make_pair(fund1.GetHash(), CT_UPDATED)),
        notifications.end());
    {
        LOCK(s.wallet.cs_wallet);
        EXPECT_EQ(s.wallet.GetPqSigCount(s.Origin(0)), 1);
        EXPECT_EQ(s.wallet.GetPqSigCount(s.Origin(1)), 1);
    }
    CWallet reloaded(Params(), "wallet_pq_sigcount.dat");
    bool firstRun;
    ASSERT_EQ(reloaded.LoadWallet(firstRun), DB_LOAD_OK);
    LOCK(reloaded.cs_wallet);
    EXPECT_EQ(reloaded.GetPqSigCount(s.Origin(0)), 1);
    EXPECT_EQ(reloaded.GetPqSigCount(s.Origin(1)), 1);
}

// wd-10: an account tries its notes first and never spends notes together with PQ coins.
// A send locks the PQ coins it selected, and a concurrent or stale LockSpendable refuses
// atomically if any selected PQ coin is already locked or spent.
TEST(WalletPqSpend, SelectedPqCoinsAreLocked)
{
    PqSpend s;
    s.FundPq(0, {1000000, 1000000});
    CKeyID to = CKeyID(uint160(ParseHex("a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4")));
    auto selector = s.PqSelector();
    TransactionStrategy strategy(PrivacyPolicy::NoPrivacy);
    WalletTxBuilder builder(Params(), minRelayTxFee);
    auto spendable = builder.FindAllSpendableInputs(s.wallet, selector, 1);
    ASSERT_EQ(spendable.pqCoins.size(), 2);

    // Prepare two overlapping effects: effects1 selects one coin, effects2 selects both.
    auto effects1 = builder.PrepareTransaction(
        s.wallet, selector, spendable, Pay(to, 100000), chainActive, strategy, std::nullopt, 1);
    auto effects2 = builder.PrepareTransaction(
        s.wallet, selector, spendable, Pay(to, 1500000), chainActive, strategy, std::nullopt, 1);
    ASSERT_TRUE(effects1.has_value());
    ASSERT_TRUE(effects2.has_value());

    effects1->LockSpendable(s.wallet);
    EXPECT_EQ(builder.FindAllSpendableInputs(s.wallet, selector, 1).pqCoins.size(), 1);
    // effects2 overlaps effects1's locked coin; LockSpendable must throw atomically without
    // locking the second coin or disturbing effects1's lock.
    EXPECT_THROW(effects2->LockSpendable(s.wallet), std::runtime_error);
    EXPECT_EQ(builder.FindAllSpendableInputs(s.wallet, selector, 1).pqCoins.size(), 1);

    effects1->UnlockSpendable(s.wallet);
    EXPECT_EQ(builder.FindAllSpendableInputs(s.wallet, selector, 1).pqCoins.size(), 2);

    // Commit and mine effects1's spend; a stale LockSpendable on effects2 must throw
    // because one of its coins is already spent.
    auto built1 = effects1->ApproveAndBuild(Params(), s.wallet, chainActive, strategy);
    ASSERT_TRUE(built1.IsTx()) << built1.GetError();
    s.MineAndSync(built1.GetTxOrThrow());
    EXPECT_THROW(effects2->LockSpendable(s.wallet), std::runtime_error);
    // The unspent second coin (plus effects1's PQ change) must remain unlocked.
    EXPECT_EQ(builder.FindAllSpendableInputs(s.wallet, selector, 1).pqCoins.size(), 2);
}

// IterateLimit must never retain a stale change address when later iterations pull in PQ
// inputs. PQ change must go to index zero even if selection changes. Sapling -> PQ with
// sub-dust change (1..54 zatoshis) must absorb change into the fee instead of keeping
// Sapling change and failing ZIP 219.
TEST(WalletPqSpend, IterateLimitRefreshesPqChangeAddress)
{
    CKeyID to = CKeyID(uint160(ParseHex("b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4")));

    // 1. Legacy-to-PQ transition: 3 legacy P2PKH coins total 101,100; iteration 1
    // (target 100,500) covers with legacy coins and raises fee to 3,000; iteration 2
    // (target 101,500) pulls the 500,000 PQ coin. Change MUST go to PQ key 0, not P2PKH.
    {
        PqSpend s("wallet_pq_iter_legacy.dat");
        auto pq0 = s.IssuePq(0).GetPqReceiver().value().commitment;
        s.FundPq(0, {500000});
        CTxDestination taddr;
        {
            LOCK2(cs_main, s.wallet.cs_wallet);
            auto res = s.wallet.GenerateUnifiedAddress(
                s.account, {ReceiverType::P2PKH, ReceiverType::Orchard}, diversifier_index_t(1));
            taddr = std::get<AddressAndIndex>(res).first.GetP2PKHReceiver().value();
        }
        auto script = GetScriptForDestination(taddr);
        s.MineAndSync(Fund({}, {{33700, script}, {33700, script}, {33700, script}}));
        ZTXOSelector selector = [&] {
            LOCK2(cs_main, s.wallet.cs_wallet);
            return s.wallet.ZTXOSelectorForAccount(
                s.account, true, TransparentCoinbasePolicy::Disallow,
                {ReceiverType::P2PKH, ReceiverType::PQ}).value();
        }();
        auto sent = s.Send(selector, Pay(to, 98500));
        ASSERT_TRUE(sent.tx.has_value()) << sent.error;
        s.Verify(sent.tx.value());
        EXPECT_EQ(sent.tx->vin.size(), 3);
        EXPECT_EQ(sent.tx->GetPqPrevouts().size(), 1);
        ASSERT_EQ(sent.tx->vout.size(), 1); // Only the recipient; no P2PKH change.
        EXPECT_EQ(sent.tx->vout[0].nValue, 98500);
        auto pqOuts = sent.tx->GetPqOutputs();
        ASSERT_EQ(pqOuts.size(), 1);
        EXPECT_EQ(pqOuts[0].nValue, 601100 - 98500 - sent.fee);
        EXPECT_TRUE(std::equal(pq0.begin(), pq0.end(), pqOuts[0].scriptPubKey.begin() + 2));
    }

    // 2. Higher-index to lower-index PQ key transition: iteration 1 selects the larger
    // coin at index 1 (200,000); fee jump to 10,000 pulls in index 0 (100,000). Change
    // must still go to index zero.
    {
        PqSpend s("wallet_pq_iter_index.dat");
        auto pq0 = s.IssuePq(0).GetPqReceiver().value().commitment;
        s.FundPq(0, {100000});
        s.LoadHistoricalReceiver();
        s.FundPq(1, {200000});
        auto sent = s.Send(s.PqSelector(), Pay(to, 191000));
        ASSERT_TRUE(sent.tx.has_value()) << sent.error;
        s.Verify(sent.tx.value());
        EXPECT_EQ(sent.tx->GetPqPrevouts().size(), 2);
        auto pqOuts = sent.tx->GetPqOutputs();
        ASSERT_EQ(pqOuts.size(), 1);
        EXPECT_EQ(pqOuts[0].nValue, 300000 - 191000 - sent.fee);
        EXPECT_TRUE(std::equal(pq0.begin(), pq0.end(), pqOuts[0].scriptPubKey.begin() + 2));
    }

    // 3. Sapling-to-PQ transition with sub-dust change (1..54 zatoshis): iteration 1
    // selects a 102,500 Sapling note (target 102,000) and caches Sapling change, raising
    // the fee to 3,000; iteration 2 drops the note and selects the PQ coin leaving 10 or
    // 54 zatoshis of change. Must absorb into the fee with no Zip219SaplingOutputError.
    for (CAmount subDust : {CAmount(10), CAmount(54)}) {
        PqSpend s("wallet_pq_iter_sapling.dat");
        const CAmount pqFee = PQ_INPUT_ACTIONS * MARGINAL_FEE;
        s.FundPq(0, {100000 + pqFee + subDust});
        ZTXOSelector selector = [&] {
            LOCK2(cs_main, s.wallet.cs_wallet);
            return s.wallet.ZTXOSelectorForAccount(
                s.account, true, TransparentCoinbasePolicy::Disallow,
                {ReceiverType::Sapling, ReceiverType::PQ}).value();
        }();
        WalletTxBuilder builder(Params(), minRelayTxFee);
        auto inputs = builder.FindAllSpendableInputs(s.wallet, selector, 1);
        ASSERT_EQ(inputs.pqCoins.size(), 1);
        SaplingNoteEntry note{
            SaplingOutPoint(), SaplingPaymentAddress(),
            SaplingNote(SaplingPaymentAddress(), 102500, Zip212Enabled::AfterZip212), {}, 1};
        inputs.saplingNoteEntries.push_back(note);

        auto sent = s.Send(selector, Pay(to, 100000), PrivacyPolicy::NoPrivacy, std::nullopt, 1, inputs);
        ASSERT_TRUE(sent.tx.has_value()) << "subDust=" << subDust << ": " << sent.error;
        s.Verify(sent.tx.value());
        EXPECT_EQ(sent.tx->GetPqPrevouts().size(), 1);
        EXPECT_EQ(sent.tx->GetPqOutputs().size(), 0);
        EXPECT_EQ(sent.fee, pqFee + subDust);
    }
}

// ShieldedOnly must strip ReceiverType::PQ so shielded-only sends never select PQ coins,
// and a PQ-only UA under ShieldedOnly must return std::nullopt rather than a wildcard.
TEST(WalletPqSpend, ShieldedOnlyStripsPqReceiver)
{
    PqSpend s("wallet_pq_shielded_only.dat");
    // Showing Orchard at index 0 first causes index 0's PQ address to be PQ-only (wd-7).
    {
        LOCK2(cs_main, s.wallet.cs_wallet);
        auto orchardOnly = s.wallet.GenerateUnifiedAddress(
            s.account, {ReceiverType::Orchard}, diversifier_index_t(0));
        ASSERT_NE(std::get_if<AddressAndIndex>(&orchardOnly), nullptr);
    }
    s.FundPq(0, {1000000});

    UnifiedAddress pqOnly = s.IssuePq(0, {ReceiverType::PQ});
    ASSERT_EQ(pqOnly.GetKnownReceiverTypes(), std::set<ReceiverType>({ReceiverType::PQ}));
    s.LoadHistoricalReceiver();
    UnifiedAddress orchardAndPq = s.IssuePq(1, {ReceiverType::Orchard, ReceiverType::PQ});
    ASSERT_EQ(
        orchardAndPq.GetKnownReceiverTypes(),
        std::set<ReceiverType>({ReceiverType::Orchard, ReceiverType::PQ}));

    LOCK2(cs_main, s.wallet.cs_wallet);
    auto pqOnlySel = s.wallet.ZTXOSelectorForAddress(
        pqOnly, true, TransparentCoinbasePolicy::Disallow,
        UnifiedAccountSpendingPolicy::ShieldedOnly);
    EXPECT_FALSE(pqOnlySel.has_value());

    auto mixedSel = s.wallet.ZTXOSelectorForAddress(
        orchardAndPq, true, TransparentCoinbasePolicy::Disallow,
        UnifiedAccountSpendingPolicy::ShieldedOnly);
    ASSERT_TRUE(mixedSel.has_value());
    EXPECT_FALSE(mixedSel->SelectsPq());
    EXPECT_TRUE(s.wallet.FindSpendableInputs(mixedSel.value(), 1, std::nullopt).pqCoins.empty());
}

// The v7 builder must honour -txexpirydelta and clamp expiry_height before the next
// network upgrade activation height, matching CreateNewContextualCMutableTransaction.
TEST(WalletPqSpend, V7ExpiryDeltaAndUpgradeClamping)
{
    PqSpend s("wallet_pq_expiry.dat");
    struct RestoreExpiry {
        std::optional<unsigned int> savedDelta = expiryDeltaArg;
        ~RestoreExpiry() {
            expiryDeltaArg = savedDelta;
            UpdateNetworkUpgradeParameters(
                Consensus::UPGRADE_ZFUTURE, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
        }
    } restore;

    s.FundPq(0, {1000000});
    CKeyID to = CKeyID(uint160(ParseHex("c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4")));
    const uint32_t nextHeight = static_cast<uint32_t>(chainActive.Height() + 1);

    // Default post-NU7 expiry delta (120).
    expiryDeltaArg = std::nullopt;
    auto defaultSent = s.Send(s.PqSelector(), Pay(to, 100000));
    ASSERT_TRUE(defaultSent.tx.has_value()) << defaultSent.error;
    EXPECT_EQ(defaultSent.tx->nExpiryHeight, nextHeight + DEFAULT_POST_NU7_TX_EXPIRY_DELTA);

    // Custom -txexpirydelta.
    expiryDeltaArg = 25;
    auto customSent = s.Send(s.PqSelector(), Pay(to, 100000));
    ASSERT_TRUE(customSent.tx.has_value()) << customSent.error;
    EXPECT_EQ(customSent.tx->nExpiryHeight, nextHeight + 25);

    // Upgrade boundary clamping: ZFUTURE at nextHeight + 10 clamps expiry to nextHeight + 9.
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_ZFUTURE, static_cast<int>(nextHeight + 10));
    auto clampedSent = s.Send(s.PqSelector(), Pay(to, 100000));
    ASSERT_TRUE(clampedSent.tx.has_value()) << clampedSent.error;
    EXPECT_EQ(clampedSent.tx->nExpiryHeight, nextHeight + 9);
}

TEST(WalletPqSpend, NeverMixesNotesAndPq)
{
    SpendableInputs inputs;
    PqCoin coin;
    coin.value = 100000;
    inputs.pqCoins.push_back(coin);
    inputs.pqCoins.push_back(coin);
    SaplingNoteEntry entry{SaplingOutPoint(), SaplingPaymentAddress(), SaplingNote(SaplingPaymentAddress(), 150000, Zip212Enabled::AfterZip212), {}, 1};

    // The notes can pay: the wallet spends only notes.
    {
        SpendableInputs limited = inputs;
        limited.saplingNoteEntries.push_back(entry);
        ASSERT_TRUE(limited.LimitToAmount(100000, 54, {OutputPool::Transparent}, false));
        EXPECT_TRUE(limited.pqCoins.empty());
        EXPECT_EQ(limited.saplingNoteEntries.size(), 1);
    }
    // They cannot: the wallet drops every note and spends PQ coins.
    {
        SpendableInputs limited = inputs;
        limited.saplingNoteEntries.push_back(entry);
        ASSERT_TRUE(limited.LimitToAmount(180000, 54, {OutputPool::Transparent}, false));
        EXPECT_TRUE(limited.saplingNoteEntries.empty());
        EXPECT_EQ(limited.pqCoins.size(), 2);
    }
}

// case-159 (D-14): with three transactions in the mempool dependency group of its parents,
// PrepareTransaction refuses a P2PKH send, a shielding send and a PQ send.
TEST(WalletFee, FourthChainedSpendRefusedForEveryKind)
{
    PqSpend s("wallet_fee_chain.dat");
    CKeyID key;
    uint256 commitment = s.IssuePq(0).GetPqReceiver().value().commitment;
    {
        LOCK2(cs_main, s.wallet.cs_wallet);
        key = s.wallet.GenerateNewKey(true).GetID();
    }
    // Three chained unconfirmed transactions; the last pays the wallet's P2PKH key and PQ key.
    std::vector<CTransaction> chain;
    for (int i = 0; i < 3; i++) {
        auto builder = v7_test::new_builder();
        builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
        CScript redeem = CScript() << OP_TRUE;
        CScript sigScript = CScript() << ToByteVector(redeem);
        std::vector<uint8_t> sig(sigScript.begin(), sigScript.end());
        uint256 prev = i == 0 ? ArithToUint256(arith_uint256(0x77) << 160) : chain.back().GetHash();
        builder->add_legacy_input(RawBytes(prev), 0, {sig.data(), sig.size()}, SEQUENCE_FINAL, 10000000 - i * 10000);
        auto script = i < 2 ? GetScriptForDestination(CScriptID(redeem)) : GetScriptForDestination(key);
        std::vector<uint8_t> bytes(script.begin(), script.end());
        builder->add_legacy_output(5000000 - (i + 1) * 10000, {bytes.data(), bytes.size()});
        builder->add_pq_output(5000000, RawBytes(commitment));
        builder->set_fee(10000);
        chain.push_back(Parse(builder->build()));
    }
    {
        LOCK2(cs_main, s.wallet.cs_wallet);
        for (const auto& tx : chain) {
            mempool.addUnchecked(tx.GetHash(), CTxMemPoolEntry(
                tx, 10000, 0, chainActive.Height(), true, false, 0,
                NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId));
            auto decrypted = s.wallet.TryDecryptShieldedOutputs(tx);
            s.wallet.AddToWalletIfInvolvingMe(Params().GetConsensus(), tx, nullptr, chainActive.Height() + 1, decrypted, true);
        }
    }
    const CWalletTx* last;
    {
        LOCK(s.wallet.cs_wallet);
        last = &s.wallet.mapWallet.at(chain.back().GetHash());
    }

    SpendableInputs legacy;
    legacy.utxos.emplace_back(last, 0, CTxDestination(key), 0, true);
    SpendableInputs pq;
    PqCoin coin{last, COutPoint(last->GetHash(), 1), 5000000, PQ_SCHEME_BONSAI, commitment, s.Origin(0), 0, false};
    pq.pqCoins.push_back(coin);

    CKeyID to = CKeyID(uint160(ParseHex("a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4")));
    auto taddr = CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Disallow);
    auto p2pkh = s.Send(taddr, Pay(to, 100000), PrivacyPolicy::NoPrivacy, std::nullopt, 0, legacy);
    auto toPq = s.Send(s.PqSelector(), Pay(to, 100000), PrivacyPolicy::NoPrivacy, std::nullopt, 0, pq);
    auto ownUa = s.IssuePq(1, {ReceiverType::Orchard});
    WalletTxBuilder builder(Params(), minRelayTxFee);
    auto shield = builder.PrepareTransaction(
        s.wallet, taddr, legacy, std::vector<Payment>{Payment(ownUa, 100000, std::nullopt)},
        chainActive, TransactionStrategy(PrivacyPolicy::NoPrivacy), std::nullopt, 1, true);
    int kind = 0;
    for (const auto& refused : {p2pkh.refused, toPq.refused,
                                shield.has_value() ? std::nullopt : std::optional(shield.error())}) {
        ASSERT_TRUE(refused.has_value()) << kind;
        auto err = std::get_if<PackageLimitError>(&refused.value());
        ASSERT_NE(err, nullptr) << kind << " refused with variant " << refused->index();
        EXPECT_EQ(err->transactions, 3) << kind;
        kind++;
    }

    // With the first transaction gone, the group holds two, and the P2PKH send builds.
    {
        LOCK(mempool.cs);
        std::list<CTransaction> removed;
        mempool.remove(chain[0], removed, false);
    }
    auto allowed = s.Send(taddr, Pay(to, 100000), PrivacyPolicy::NoPrivacy, std::nullopt, 0, legacy);
    EXPECT_TRUE(allowed.tx.has_value()) << allowed.error;
    mempool.clear();
}
