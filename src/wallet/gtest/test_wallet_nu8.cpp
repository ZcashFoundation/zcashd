// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include <gtest/gtest.h>

#include "chainparams.h"
#include "clientversion.h"
#include "consensus/merkle.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "gtest/utils.h"
#include "main.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/standard.h"
#include "streams.h"
#include "transaction_builder.h"
#include "util/test.h"
#include "version.h"
#include "wallet/db.h"
#include "wallet/wallet.h"
#include "wallet/wallet_tx_builder.h"
#include "zip317.h"

#include <rust/bridge.h>

#include <array>
#include <ios>
#include <memory>
#include <vector>

// Lane im-wallet-1: the wallet reads v7 transactions (ZIP 248) and applies the ZIP 219
// wallet rules from NU8. A v7 transaction's `vout` holds only its legacy outputs, so a
// legacy output is (txid, i) with i < n, and the PQ output j has index n + j (nu8-61).

using namespace libzcash;

namespace {

constexpr uint32_t NU8_BRANCH_ID = 0x42e13092;
constexpr uint32_t NU7_BRANCH_ID = 0x77190ad9;

using Bytes = std::vector<uint8_t>;

rust::Slice<const uint8_t> Slice(const Bytes& bytes)
{
    return {bytes.data(), bytes.size()};
}

Bytes ToBytes(const CScript& script)
{
    return Bytes(script.begin(), script.end());
}

Bytes ToBytes(const rust::Vec<uint8_t>& vec)
{
    return Bytes(vec.begin(), vec.end());
}

std::array<uint8_t, 32> Filled(uint8_t byte)
{
    std::array<uint8_t, 32> out;
    out.fill(byte);
    return out;
}

CTransaction ParseTx(const Bytes& bytes)
{
    CDataStream ss(
        reinterpret_cast<const char*>(bytes.data()),
        reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    ss >> tx;
    return tx;
}

Bytes Serialize(const CTransaction& tx)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << tx;
    return Bytes(ss.begin(), ss.end());
}

/** The little-endian encoding of `value`, as v7 encodes value pool deltas. */
Bytes LittleEndian(int64_t value)
{
    Bytes out(8);
    for (size_t i = 0; i < 8; i++) {
        out[i] = (static_cast<uint64_t>(value) >> (8 * i)) & 0xff;
    }
    return out;
}

/** A scriptSig that spends a P2SH(OP_TRUE) coin. */
Bytes OpTrueScriptSig()
{
    CScript redeem = CScript() << OP_TRUE;
    return ToBytes(CScript() << ToByteVector(redeem));
}

/**
 * A wallet backed by a file in a mock database environment, so that AddToWallet can
 * write transactions to wallet.dat.
 */
class ScopedFileWallet
{
public:
    std::unique_ptr<CWallet> wallet;

    ScopedFileWallet()
    {
        bitdb.Flush(true);
        bitdb.Reset();
        bitdb.MakeMock();
        wallet = std::make_unique<CWallet>(Params(), "wallet_nu8.dat");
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
    }
    ScopedFileWallet(const ScopedFileWallet&) = delete;
    ScopedFileWallet& operator=(const ScopedFileWallet&) = delete;
};

/** Makes `block` the chain tip for the scope of the object. */
class ScopedFakeTip
{
    uint256 hash;
    CBlockIndex index;
    CBlockIndex* previous;

public:
    explicit ScopedFakeTip(const CBlock& block, CBlockIndex* parent = nullptr) :
        hash(block.GetHash()), index(block), previous(chainActive.Tip())
    {
        index.pprev = parent;
        index.nHeight = parent ? parent->nHeight + 1 : 0;
        mapBlockIndex.insert(std::make_pair(hash, &index));
        chainActive.SetTip(&index);
    }
    ~ScopedFakeTip()
    {
        chainActive.SetTip(previous);
        mapBlockIndex.erase(hash);
    }
    CBlockIndex* Index() { return &index; }
    ScopedFakeTip(const ScopedFakeTip&) = delete;
    ScopedFakeTip& operator=(const ScopedFakeTip&) = delete;
};

/** RAII guard that activates NU8 on regtest and always deactivates it on scope exit. */
class ScopedNu8Regtest
{
public:
    explicit ScopedNu8Regtest(int nu8Height)
    {
        RegtestActivateNU8(false, nu8Height);
    }
    ~ScopedNu8Regtest()
    {
        RegtestDeactivateNU8();
    }
    ScopedNu8Regtest(const ScopedNu8Regtest&) = delete;
    ScopedNu8Regtest& operator=(const ScopedNu8Regtest&) = delete;
};

/** RAII guard for LoadGlobalWallet / UnloadGlobalWallet. */
class ScopedGlobalWallet
{
public:
    ScopedGlobalWallet()
    {
        LoadGlobalWallet();
    }
    ~ScopedGlobalWallet()
    {
        UnloadGlobalWallet();
    }
    ScopedGlobalWallet(const ScopedGlobalWallet&) = delete;
    ScopedGlobalWallet& operator=(const ScopedGlobalWallet&) = delete;
};

/** The fee of the transaction that V7PayingLegacyAndPq builds. */
constexpr int64_t V7_FEE = 200000 - 40000 - 2 * 50000;

/**
 * A v7 transaction that spends a P2SH(OP_TRUE) coin of 200,000 zatoshis into one legacy
 * output of 40,000 to `legacyScript` (index 0), two PQ outputs of 50,000 each (indices 1
 * and 2), and a fee of V7_FEE.
 */
rust::Box<v7_test::V7TestBuilder> V7PayingLegacyAndPq(const CScript& legacyScript)
{
    auto builder = v7_test::new_builder();
    builder->set_header(NU8_BRANCH_ID, 100);
    auto scriptSig = OpTrueScriptSig();
    builder->add_legacy_input(Filled(0x11), 0, Slice(scriptSig), 0xffffffff, 200000);
    auto script = ToBytes(legacyScript);
    builder->add_legacy_output(40000, Slice(script));
    builder->add_pq_output(50000, v7_test::pq_commitment(0));
    builder->add_pq_output(50000, v7_test::pq_commitment(1));
    builder->set_fee(V7_FEE);
    return builder;
}

} // namespace

// case-157: a v7 transaction pays the wallet through a legacy output, and the wallet
// credits it like the output of any other version.
TEST(WalletV7, CreditsLegacyOutputOfV7)
{
    const auto& consensus = RegtestActivateNU8(false);
    {
        ScopedFileWallet fileWallet;
        CWallet& wallet = *fileWallet.wallet;
        LOCK2(cs_main, wallet.cs_wallet);
        CKey key = AddTestCKeyToKeyStore(wallet);
        auto script = GetScriptForDestination(key.GetPubKey().GetID());

        auto tx = ParseTx(ToBytes(V7PayingLegacyAndPq(script)->build()));
        ASSERT_TRUE(tx.IsV7());
        ASSERT_EQ(tx.vout.size(), 1);
        EXPECT_EQ(tx.GetV7().GetShape().pq_outputs.size(), 2);

        EXPECT_EQ(wallet.IsMine(tx.vout[0]), ISMINE_SPENDABLE);
        EXPECT_EQ(wallet.GetCredit(tx, ISMINE_SPENDABLE), 40000);
        auto decrypted = wallet.TryDecryptShieldedOutputs(tx);
        ASSERT_TRUE(wallet.AddToWalletIfInvolvingMe(consensus, tx, nullptr, 1, decrypted, false));
        ASSERT_EQ(wallet.mapWallet.count(tx.GetHash()), 1);

        // The wallet stores the transaction in wallet.dat through Common's v7 encoding.
        const CWalletTx& wtx = wallet.mapWallet.at(tx.GetHash());
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << wtx;
        CWalletTx restored;
        ss >> restored;
        EXPECT_TRUE(restored.IsV7());
        EXPECT_EQ(restored.GetHash(), tx.GetHash());
        EXPECT_EQ(restored.vout.size(), 1);

        // Mined, the legacy output is the only coin the wallet can spend.
        CBlock block;
        block.vtx.push_back(tx);
        block.hashMerkleRoot = BlockMerkleRoot(block);
        ScopedFakeTip tip(block);
        wallet.mapWallet.at(tx.GetHash()).SetMerkleBranch(block);
        std::vector<COutput> coins;
        wallet.AvailableCoins(coins, std::nullopt, true);
        ASSERT_EQ(coins.size(), 1);
        EXPECT_EQ(coins[0].tx->GetHash(), tx.GetHash());
        EXPECT_EQ(coins[0].i, 0);
        EXPECT_EQ(coins[0].Value(), 40000);
    }
    RegtestDeactivateNU8();
}

// case-158 and nu8-61: with n = 1 legacy output and two PQ outputs, (txid, 1) and
// (txid, 2) name PQ outputs. The wallet treats only (txid, 0) as its coin, so a legacy
// input that names (txid, 1) or (txid, 2) is not from the wallet.
TEST(WalletV7, NeverCreditsPqIndexAsLegacy)
{
    const auto& consensus = RegtestActivateNU8(false);
    {
        ScopedFileWallet fileWallet;
        CWallet& wallet = *fileWallet.wallet;
        LOCK2(cs_main, wallet.cs_wallet);
        CKey key = AddTestCKeyToKeyStore(wallet);
        auto script = GetScriptForDestination(key.GetPubKey().GetID());
        auto tx = ParseTx(ToBytes(V7PayingLegacyAndPq(script)->build()));

        auto decrypted = wallet.TryDecryptShieldedOutputs(tx);
        ASSERT_TRUE(wallet.AddToWalletIfInvolvingMe(consensus, tx, nullptr, 1, decrypted, false));

        const auto txid = tx.GetHash();
        EXPECT_EQ(wallet.IsMine(CTxIn(COutPoint(txid, 0))), ISMINE_SPENDABLE);
        EXPECT_EQ(wallet.GetDebit(CTxIn(COutPoint(txid, 0)), ISMINE_SPENDABLE), 40000);
        for (uint32_t n : {1, 2, 3}) {
            EXPECT_EQ(wallet.IsMine(CTxIn(COutPoint(txid, n))), ISMINE_NO) << n;
            EXPECT_EQ(wallet.GetDebit(CTxIn(COutPoint(txid, n)), ISMINE_SPENDABLE), 0) << n;
        }

        // A v5 transaction that spends (txid, 1) is not from the wallet; one that spends
        // (txid, 0) is.
        CMutableTransaction spendPq = CreateNewContextualCMutableTransaction(consensus, 2, false);
        spendPq.vin.push_back(CTxIn(COutPoint(txid, 1)));
        spendPq.vout.push_back(CTxOut(10000, script));
        EXPECT_FALSE(wallet.IsFromMe(CTransaction(spendPq)));
        CMutableTransaction spendLegacy = spendPq;
        spendLegacy.vin[0] = CTxIn(COutPoint(txid, 0));
        EXPECT_TRUE(wallet.IsFromMe(CTransaction(spendLegacy)));
    }
    RegtestDeactivateNU8();
}

// case-157 and nu8-99: Common refuses an unknown bundle type or variant when it parses a
// v7 transaction, so the wallet never receives one.
TEST(WalletV7, UnknownBundleTypeNeverReachesWallet)
{
    RegtestActivateNU8(false);
    {
        auto valid = ToBytes(V7PayingLegacyAndPq(CScript() << OP_TRUE)->build());
        EXPECT_NO_THROW(ParseTx(valid));

        // The fee delta is bundle type 5, variant 0, with value -fee.
        Bytes fee{0x05, 0x00};
        auto value = LittleEndian(-V7_FEE);
        fee.insert(fee.end(), value.begin(), value.end());
        for (const auto& [type, variant] : {std::pair<uint8_t, uint8_t>{0x07, 0x00}, {0x05, 0x01}}) {
            Bytes edited{type, variant};
            edited.insert(edited.end(), value.begin(), value.end());
            auto mutated = ToBytes(v7_test::mutate(Slice(valid), Slice(fee), Slice(edited)));
            EXPECT_THROW(ParseTx(mutated), std::ios_base::failure)
                << "bundle type " << int(type) << " variant " << int(variant);
        }
    }
    RegtestDeactivateNU8();
}

// case-157: the wallet decrypts the Sapling and Ironwood outputs of a v7 transaction.
// The bundles come from a v6 transaction that the wallet's builder made at NU8, so their
// notes are real; only their signatures fail in the v7 transaction, which the wallet
// never checks. The transaction goes through the batch scanner, as a block's does.
TEST(WalletV7, ScansIronwoodAndSaplingInV7)
{
    LoadProofParameters();
    RegtestActivateNU8(false);
    {
        ScopedFileWallet fileWallet;
        CWallet& wallet = *fileWallet.wallet;
        CBasicKeyStore keystore;
        CKey key = AddTestCKeyToKeyStore(keystore);
        auto fundingScript = GetScriptForDestination(key.GetPubKey().GetID());

        CTransaction source;
        {
            LOCK2(cs_main, wallet.cs_wallet);
            auto [ufvk, account] = wallet.GenerateNewUnifiedSpendingKey();
            auto saplingAddress =
                ufvk.GetSaplingKey().value().FindAddress(diversifier_index_t{0}).first;
            auto orchardAddress = ufvk.GetOrchardKey().value()
                .ToIncomingViewingKey()
                .Address(diversifier_index_t{0});

            auto builder = TransactionBuilder(
                Params(), 1, uint256(), SaplingMerkleTree::empty_root(), &keystore,
                nullptr, nullptr, orchard::OrchardValuePool::Ironwood);
            builder.AddTransparentInput(COutPoint(uint256S("1234"), 0), fundingScript, 100000);
            builder.AddSaplingOutput(uint256(), saplingAddress, 20000, std::nullopt);
            ASSERT_TRUE(builder.AddOrchardOutput(std::nullopt, orchardAddress, 30000, std::nullopt));
            builder.AddTransparentOutput(key.GetPubKey().GetID(), 40000);
            builder.SetFee(10000);
            source = builder.Build().GetTxOrThrow();
        }
        ASSERT_EQ(source.nVersion, V6_TX_VERSION);

        auto v7 = v7_test::new_builder();
        v7->set_header(NU8_BRANCH_ID, 100);
        auto scriptSig = OpTrueScriptSig();
        v7->add_legacy_input(Filled(0x22), 0, Slice(scriptSig), 0xffffffff, 100000);
        auto change = ToBytes(CScript() << OP_TRUE);
        v7->add_legacy_output(40000, Slice(change));
        auto sourceBytes = Serialize(source);
        v7->copy_shielded_bundles(Slice(sourceBytes));
        v7->set_fee(10000);
        auto tx = ParseTx(ToBytes(v7->build()));
        ASSERT_TRUE(tx.IsV7());
        EXPECT_EQ(tx.GetSaplingBundle().GetValueBalance(), -20000);
        EXPECT_EQ(tx.GetIronwoodBundle().GetValueBalance(), -30000);

        // The batch scanner parses the v7 bytes in Rust to trial-decrypt Sapling outputs.
        auto* scanner = wallet.GetBatchScanner();
        auto bytes = Serialize(tx);
        scanner->AddTransaction(tx, std::vector<unsigned char>(bytes.begin(), bytes.end()), uint256(), 1);
        scanner->Flush();
        scanner->SyncTransaction(tx, nullptr, 1);

        LOCK2(cs_main, wallet.cs_wallet);
        ASSERT_EQ(wallet.mapWallet.count(tx.GetHash()), 1);
        const CWalletTx& wtx = wallet.mapWallet.at(tx.GetHash());
        ASSERT_EQ(wtx.mapSaplingNoteData.size(), 1);
        auto saplingNote = wtx.DecryptSaplingNote(Params(), wtx.mapSaplingNoteData.begin()->first);
        ASSERT_TRUE(saplingNote.has_value());
        EXPECT_EQ(saplingNote->first.value(), 20000);
        EXPECT_EQ(wtx.ironwoodTxMeta.GetMyActionIVKs().size(), 1);
        EXPECT_TRUE(wtx.orchardTxMeta.GetMyActionIVKs().empty());
    }
    RegtestDeactivateNU8();
}

// case-152, nu8-252 and nu8-301: from NU8 the wallet's builder makes a transparent send
// as v5 with the NU8 branch ID, the 120-block default expiry, and the NU7 ZIP 317 fee of
// 1,000 zatoshis per logical action.
TEST(WalletNu8, TransparentSendKeepsV5AndDefaultExpiry)
{
    const auto& consensus = RegtestActivateNU8(false);
    {
        CBasicKeyStore keystore;
        CKey key = AddTestCKeyToKeyStore(keystore);
        auto script = GetScriptForDestination(key.GetPubKey().GetID());

        auto builder = TransactionBuilder(Params(), 10, std::nullopt, SaplingMerkleTree::empty_root(), &keystore);
        builder.AddTransparentInput(COutPoint(uint256S("1234"), 0), script, 50000);
        builder.AddTransparentOutput(key.GetPubKey().GetID(), 48000);
        builder.SetFee(2000);
        auto tx = builder.Build().GetTxOrThrow();

        EXPECT_EQ(tx.nVersion, ZIP225_TX_VERSION);
        EXPECT_EQ(tx.GetConsensusBranchId(), NU8_BRANCH_ID);
        EXPECT_EQ(DEFAULT_POST_NU7_TX_EXPIRY_DELTA, 120);
        EXPECT_EQ(tx.nExpiryHeight, 10 + 120);
        EXPECT_EQ(MARGINAL_FEE, 1000);
        EXPECT_EQ(tx.GetConventionalFee(), 2 * MARGINAL_FEE);

        CValidationState state;
        EXPECT_TRUE(ContextualCheckTransaction(tx, state, Params(), 10, true));
        EXPECT_EQ(state.GetRejectReason(), "");
    }
    RegtestDeactivateNU8();
}

// case-160: a transaction built for the block before NU8 expires at that block, so it
// never enters an NU8 block under the NU7 branch ID. From NU8 the full delta applies.
TEST(WalletNu8, ExpiryStopsBeforeNu8)
{
    const int nu8 = 20;
    const auto& consensus = RegtestActivateNU8(false, nu8);
    {
        auto before = CreateNewContextualCMutableTransaction(consensus, nu8 - 1, false);
        EXPECT_EQ(before.nConsensusBranchId, NU7_BRANCH_ID);
        EXPECT_EQ(before.nExpiryHeight, nu8 - 1);

        auto at = CreateNewContextualCMutableTransaction(consensus, nu8, false);
        EXPECT_EQ(at.nConsensusBranchId, NU8_BRANCH_ID);
        EXPECT_EQ(at.nExpiryHeight, nu8 + 120);
    }
    RegtestDeactivateNU8();
}

// From NU8 the wallet counts transparent inputs as Common's wallet does: 160 bytes per
// action, with a 2-byte sighash record on each legacy input. Before NU8 it divides by 150.
// 27 dummy-signed 148-byte P2PKH inputs take ceil(3,996 / 150) = 27 actions before NU8, and
// ceil(27 * 150 / 160) = 26 from it (25 without the sighash records). The payment and the
// transparent change take 2.
TEST(WalletNu8, TransparentInputFeeCounts160BytesFromNu8)
{
    for (const auto& [nu8Height, actions] : std::vector<std::pair<int, CAmount>>{{2, 27}, {1, 26}}) {
        ScopedNu8Regtest nu8Guard(nu8Height);
        ScopedGlobalWallet globalWallet;
        LOCK2(cs_main, pwalletMain->cs_wallet);

        // A legacy transparent address has no shielded pool for change, before NU8 too.
        auto taddr = pwalletMain->GenerateNewKey(true).GetID();
        auto selector = pwalletMain->ZTXOSelectorForAddress(
            taddr, true, TransparentCoinbasePolicy::Allow, std::nullopt).value();
        auto recipient = pwalletMain->GenerateNewKey(true).GetID();

        // 27 coins of 10,000 and a 240,000 payment: 26 coins cannot pay their fee too.
        std::vector<CWalletTx> coins;
        coins.reserve(27);
        for (int i = 0; i < 27; i++) {
            CMutableTransaction mtx =
                CreateNewContextualCMutableTransaction(Params().GetConsensus(), 1, false);
            mtx.nLockTime = i;
            mtx.vout.push_back(CTxOut(10000, GetScriptForDestination(taddr)));
            coins.emplace_back(pwalletMain, mtx);
            pwalletMain->LoadWalletTx(coins.back());
        }
        CBlock block;
        block.vtx.push_back(coins[0]);
        block.hashMerkleRoot = BlockMerkleRoot(block);
        ScopedFakeTip tip(block);
        ASSERT_EQ(
            Params().GetConsensus().NetworkUpgradeActive(chainActive.Height() + 1, Consensus::UPGRADE_NU8),
            nu8Height == 1);

        SpendableInputs inputs;
        for (const auto& coin : coins) {
            inputs.utxos.emplace_back(&coin, 0, taddr, 100, true);
        }
        WalletTxBuilder builder(Params(), minRelayTxFee);
        auto res = builder.PrepareTransaction(
            *pwalletMain,
            selector,
            inputs,
            std::vector<Payment>{Payment(recipient, 240000, std::nullopt)},
            chainActive,
            TransactionStrategy(PrivacyPolicy::AllowFullyTransparent),
            std::nullopt,
            1);
        ASSERT_TRUE(res.has_value()) << nu8Height;
        EXPECT_EQ(res->GetSpendable().utxos.size(), 27u) << nu8Height;
        EXPECT_EQ(res->GetFee(), actions * MARGINAL_FEE) << nu8Height;
    }
}

// case-155 and nu8-302: from NU8 the builder proves Ironwood and makes v6 with the NU8
// branch ID, which NU8 accepts.
TEST(WalletNu8, IronwoodSendIsV6)
{
    LoadProofParameters();
    const auto& consensus = RegtestActivateNU8(false);
    {
        CBasicKeyStore keystore;
        CKey key = AddTestCKeyToKeyStore(keystore);
        auto script = GetScriptForDestination(key.GetPubKey().GetID());
        auto seed = MnemonicSeed::Random(Params().BIP44CoinType());
        auto recipient = OrchardSpendingKey::ForAccount(seed, Params().BIP44CoinType(), 0)
            .ToFullViewingKey()
            .ToIncomingViewingKey()
            .Address(diversifier_index_t{0});

        auto builder = TransactionBuilder(
            Params(), 10, uint256(), SaplingMerkleTree::empty_root(), &keystore,
            nullptr, nullptr, orchard::OrchardValuePool::Ironwood);
        builder.AddTransparentInput(COutPoint(uint256S("1234"), 0), script, 50000);
        ASSERT_TRUE(builder.AddOrchardOutput(std::nullopt, recipient, 47000, std::nullopt));
        builder.SetFee(3000);
        auto tx = builder.Build().GetTxOrThrow();

        EXPECT_EQ(tx.nVersion, V6_TX_VERSION);
        EXPECT_EQ(tx.nVersionGroupId, V6_VERSION_GROUP_ID);
        EXPECT_EQ(tx.GetConsensusBranchId(), NU8_BRANCH_ID);
        EXPECT_EQ(tx.GetIronwoodBundle().GetValueBalance(), -47000);

        CValidationState state;
        EXPECT_TRUE(ContextualCheckTransaction(tx, state, Params(), 10, true));
        EXPECT_EQ(state.GetRejectReason(), "");
    }
    RegtestDeactivateNU8();
}

// case-154 and nu8-125: from NU8 the wallet's new Unified Addresses have no Sapling
// receiver by default.
TEST(WalletZip219, DefaultReceiverTypesDropSaplingAtNu8)
{
    const int nu8 = 10;
    RegtestActivateNU8(false, nu8);
    std::set<ReceiverType> before{ReceiverType::P2PKH, ReceiverType::Sapling, ReceiverType::Orchard};
    std::set<ReceiverType> after{ReceiverType::P2PKH, ReceiverType::Orchard};
    EXPECT_EQ(CWallet::DefaultReceiverTypes(nu8 - 1), before);
    EXPECT_EQ(CWallet::DefaultReceiverTypes(nu8), after);
    EXPECT_EQ(CWallet::DefaultReceiverTypes(nu8 + 1), after);
    RegtestDeactivateNU8();
}

// case-153 and case-156, nu8-124: from NU8 the wallet refuses a transaction with a Sapling
// output, change included, and any input from outside the Sapling pool, even when the
// Sapling pool balance stays nonnegative. Sapling-only sends and sends out of Sapling
// still build, and before NU8 every one of these sends builds.
TEST(WalletZip219, RefusesSaplingOutputWithNonSaplingInput)
{
    for (bool nu8Active : {true, false}) {
        // The fake tip is block 0, so the next block is 1.
        ScopedNu8Regtest nu8Guard(nu8Active ? 1 : 2);
        ScopedGlobalWallet globalWallet;
        {
            LOCK2(cs_main, pwalletMain->cs_wallet);
            if (!pwalletMain->HaveMnemonicSeed()) {
                pwalletMain->GenerateNewSeed();
            }

            auto generatedAccount = pwalletMain->GenerateNewUnifiedSpendingKey();
            const UnifiedFullViewingKey& ufvk = generatedAccount.first;
            const libzcash::AccountId account = generatedAccount.second;
            auto selector = pwalletMain->ZTXOSelectorForAccount(
                    account, true, TransparentCoinbasePolicy::Allow).value();
            auto ufvkSelector = pwalletMain->ZTXOSelectorForViewingKey(
                    ufvk, true, TransparentCoinbasePolicy::Allow).value();
            auto saplingSource = ufvk.GetSaplingKey().value().FindAddress(diversifier_index_t{0}).first;
            auto taddr = pwalletMain->GenerateNewKey(true).GetID();

            // Two transparent coins: a regular one and a coinbase one.
            CMutableTransaction mtx = CreateNewContextualCMutableTransaction(Params().GetConsensus(), 1, false);
            mtx.vout.push_back(CTxOut(COIN, GetScriptForDestination(taddr)));
            CWalletTx wtx(pwalletMain, mtx);
            CMutableTransaction coinbase;
            coinbase.vin.push_back(CTxIn(COutPoint(), CScript() << OP_1));
            coinbase.vout.push_back(CTxOut(COIN, GetScriptForDestination(taddr)));
            CWalletTx coinbaseWtx(pwalletMain, coinbase);
            ASSERT_TRUE(coinbaseWtx.IsCoinBase());
            pwalletMain->LoadWalletTx(wtx);
            pwalletMain->LoadWalletTx(coinbaseWtx);

            CBlock block;
            block.vtx.push_back(coinbaseWtx);
            block.vtx.push_back(wtx);
            block.hashMerkleRoot = BlockMerkleRoot(block);
            ScopedFakeTip tip(block);
            ASSERT_EQ(chainActive.Height(), 0);

            auto saplingNote = [&](CAmount value = COIN) {
                SaplingNoteEntry entry{
                    SaplingOutPoint{},
                    saplingSource,
                    SaplingNote(saplingSource, value, Zip212Enabled::AfterZip212),
                    {},
                    100};
                return entry;
            };
            SpendableInputs saplingOnly;
            saplingOnly.saplingNoteEntries.push_back(saplingNote());
            SpendableInputs saplingAndTransparent = saplingOnly;
            saplingAndTransparent.utxos.emplace_back(&wtx, 0, std::nullopt, 100, true);
            SpendableInputs transparentOnly;
            transparentOnly.utxos.emplace_back(&wtx, 0, std::nullopt, 100, true);
            SpendableInputs coinbaseOnly;
            coinbaseOnly.utxos.emplace_back(&coinbaseWtx, 0, std::nullopt, 100, true, true);

            auto [otherUfvk, otherAccount] = pwalletMain->GenerateNewUnifiedSpendingKey();
            auto otherSelector = pwalletMain->ZTXOSelectorForAccount(
                    otherAccount, true, TransparentCoinbasePolicy::Allow).value();
            auto saplingRecipient = otherUfvk.GetSaplingKey().value().FindAddress(diversifier_index_t{0}).first;
            auto transparentRecipient = pwalletMain->GenerateNewKey(true).GetID();

            WalletTxBuilder builder(Params(), minRelayTxFee);
            auto prepare = [&](const SpendableInputs& inputs, const Recipients& recipients) {
                return builder.PrepareTransaction(
                        *pwalletMain,
                        selector,
                        inputs,
                        recipients,
                        chainActive,
                        TransactionStrategy(PrivacyPolicy::AllowFullyTransparent),
                        std::nullopt,
                        1);
            };
            auto describe = [&](const auto& result) -> std::string {
                if (result.has_value()) return "ok";
                return std::to_string(result.error().index());
            };
            auto refused = [&](const auto& result) {
                return !result.has_value()
                    && std::holds_alternative<Zip219SaplingOutputError>(result.error());
            };
            auto verifyOwnedAccountChange = [&](const TransactionEffects& effects) {
                const ResolvedPayment* changePayment = nullptr;
                for (const auto& p : effects.GetPayments().GetResolvedPayments()) {
                    if (p.isInternal) {
                        changePayment = &p;
                    }
                }
                ASSERT_NE(changePayment, nullptr);
                const auto* changeKeyId = std::get_if<CKeyID>(&changePayment->address);
                ASSERT_NE(changeKeyId, nullptr);
                EXPECT_TRUE(pwalletMain->HaveKey(*changeKeyId));
                CTxOut changeOut(changePayment->amount, GetScriptForDestination(*changeKeyId));
                EXPECT_EQ(pwalletMain->IsMine(changeOut), ISMINE_SPENDABLE);
                EXPECT_TRUE(pwalletMain->IsChange(changeOut));
                EXPECT_TRUE(pwalletMain->IsInternalRecipient(*changeKeyId));
                EXPECT_EQ(
                    pwalletMain->GetPaymentAddressForRecipient(uint256(), *changeKeyId).second,
                    RecipientType::WalletInternalAddress);
                EXPECT_TRUE(pwalletMain->SelectorMatchesAddress(selector, *changeKeyId));
                EXPECT_TRUE(pwalletMain->SelectorMatchesAddress(ufvkSelector, *changeKeyId));
                EXPECT_FALSE(pwalletMain->SelectorMatchesAddress(
                    CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Allow),
                    *changeKeyId));
                EXPECT_FALSE(pwalletMain->SelectorMatchesAddress(otherSelector, *changeKeyId));
            };

            std::vector<Payment> toSapling{Payment(saplingRecipient, COIN / 2, std::nullopt)};
            std::vector<Payment> allToSapling{Payment(saplingRecipient, COIN, std::nullopt)};
            std::vector<Payment> toTransparent{Payment(transparentRecipient, COIN / 2, std::nullopt)};

            // (a) Sapling to Sapling, with Sapling change.
            auto a = prepare(saplingOnly, toSapling);
            EXPECT_TRUE(a.has_value()) << nu8Active;
            // (b) Sapling to P2PKH.
            EXPECT_TRUE(prepare(saplingOnly, toTransparent).has_value()) << nu8Active;
            // (c) P2PKH to Sapling.
            auto c = prepare(transparentOnly, toSapling);
            EXPECT_EQ(refused(c), nu8Active) << describe(c);
            // (d) Sapling to Sapling, with a transparent input for the fee. The Sapling
            // pool balance stays nonnegative.
            auto d = prepare(saplingAndTransparent, allToSapling);
            EXPECT_EQ(refused(d), nu8Active) << describe(d);
            if (!nu8Active) {
                ASSERT_TRUE(d.has_value());
                EXPECT_FALSE(d->GetSpendable().utxos.empty());
            }
            // case-156: shielding coinbase coins to Sapling.
            auto shield = prepare(coinbaseOnly, NetAmountRecipient(saplingRecipient, std::nullopt));
            EXPECT_EQ(refused(shield), nu8Active);
            // An account's transparent send gets Sapling change before NU8 and owned,
            // tracked internal transparent change from NU8.
            auto t = prepare(transparentOnly, toTransparent);
            ASSERT_TRUE(t.has_value()) << nu8Active << describe(t);
            EXPECT_EQ(t->GetPayments().GetResolvedPayments().size(), 2);
            EXPECT_EQ(t->GetPayments().HasSaplingRecipient(), !nu8Active);
            if (nu8Active) {
                verifyOwnedAccountChange(t.value());
            }

            // The Sapling note covers the payment and the fee without inputs, so the first
            // fee iteration picks Sapling change. The fee for the Sapling spend then needs
            // the transparent coin, and from NU8 the change moves out of Sapling.
            SpendableInputs saplingShortAndTransparent;
            saplingShortAndTransparent.saplingNoteEntries.push_back(
                    saplingNote(COIN / 2 + 2 * MARGINAL_FEE + 600));
            saplingShortAndTransparent.utxos.emplace_back(&wtx, 0, std::nullopt, 100, true);
            auto iterated = prepare(saplingShortAndTransparent, toTransparent);
            ASSERT_TRUE(iterated.has_value()) << nu8Active << describe(iterated);
            EXPECT_FALSE(iterated->GetSpendable().utxos.empty());
            EXPECT_EQ(iterated->GetPayments().HasSaplingRecipient(), !nu8Active);
            if (nu8Active) {
                verifyOwnedAccountChange(iterated.value());
            }

            // From NU8, a Unified Address with transparent and Sapling receivers resolves to
            // its transparent receiver when the inputs are transparent.
            auto uaRecipient = std::get<std::pair<UnifiedAddress, diversifier_index_t>>(
                    ZcashdUnifiedFullViewingKey::FromUnifiedFullViewingKey(Params(), otherUfvk)
                        .FindAddress(diversifier_index_t{0},
                            {ReceiverType::P2PKH, ReceiverType::Sapling, ReceiverType::Orchard})).first;
            std::vector<Payment> toUa{Payment(uaRecipient, COIN / 2, std::nullopt)};
            auto ua = prepare(transparentOnly, toUa);
            ASSERT_TRUE(ua.has_value()) << nu8Active << describe(ua);
            EXPECT_EQ(ua->GetPayments().HasSaplingRecipient(), !nu8Active);
            if (nu8Active) {
                verifyOwnedAccountChange(ua.value());
            }
            // From Sapling inputs it still pays the Sapling receiver.
            auto uaFromSapling = prepare(saplingOnly, toUa);
            ASSERT_TRUE(uaFromSapling.has_value()) << nu8Active << describe(uaFromSapling);
            EXPECT_TRUE(uaFromSapling->GetPayments().HasSaplingRecipient());

            // When both Sapling and transparent inputs are available but Sapling alone
            // funds the UA send, avoidSapling must NOT prematurely downgrade to transparent.
            auto uaFromMixed = prepare(saplingAndTransparent, toUa);
            ASSERT_TRUE(uaFromMixed.has_value()) << nu8Active << describe(uaFromMixed);
            EXPECT_TRUE(uaFromMixed->GetSpendable().utxos.empty());
            EXPECT_TRUE(uaFromMixed->GetPayments().HasSaplingRecipient());
            EXPECT_FALSE(uaFromMixed->GetPayments().HasTransparentRecipient());

            // A memo-bearing UA payment stays Sapling when Sapling alone funds it, and is
            // refused cleanly with Zip219SaplingOutputError (never silently dropping the
            // memo) when non-Sapling inputs are required at NU8.
            auto memo = Memo::FromText("deposit-123").value();
            std::vector<Payment> toUaWithMemo{Payment(uaRecipient, COIN / 2, memo)};
            auto uaMemoMixed = prepare(saplingAndTransparent, toUaWithMemo);
            ASSERT_TRUE(uaMemoMixed.has_value()) << nu8Active << describe(uaMemoMixed);
            EXPECT_TRUE(uaMemoMixed->GetSpendable().utxos.empty());
            EXPECT_TRUE(uaMemoMixed->GetPayments().HasSaplingRecipient());
            EXPECT_EQ(uaMemoMixed->GetPayments().GetResolvedPayments()[0].memo, memo);

            auto uaMemoFromTransparent = prepare(transparentOnly, toUaWithMemo);
            EXPECT_EQ(refused(uaMemoFromTransparent), nu8Active) << describe(uaMemoFromTransparent);
            if (!nu8Active) {
                ASSERT_TRUE(uaMemoFromTransparent.has_value());
                EXPECT_EQ(uaMemoFromTransparent->GetPayments().GetResolvedPayments()[0].memo, memo);
            }

            // When Sapling notes are insufficient so transparent inputs are required, a UA
            // without a memo redirects to transparent at NU8, while a memo-bearing UA refuses.
            SpendableInputs smallSaplingAndTransparent;
            smallSaplingAndTransparent.saplingNoteEntries.push_back(saplingNote(COIN / 4));
            smallSaplingAndTransparent.utxos.emplace_back(&wtx, 0, std::nullopt, 100, true);
            auto uaMixedNeedsT = prepare(smallSaplingAndTransparent, toUa);
            ASSERT_TRUE(uaMixedNeedsT.has_value()) << nu8Active << describe(uaMixedNeedsT);
            EXPECT_FALSE(uaMixedNeedsT->GetSpendable().utxos.empty());
            EXPECT_EQ(uaMixedNeedsT->GetPayments().HasSaplingRecipient(), !nu8Active);
            auto uaMemoMixedNeedsT = prepare(smallSaplingAndTransparent, toUaWithMemo);
            EXPECT_EQ(refused(uaMemoMixedNeedsT), nu8Active) << describe(uaMemoMixedNeedsT);

            // NetAmountRecipient (mirroring z_mergetoaddress) from transparent inputs to a
            // pre-NU8 UA resolves to transparent from NU8 unless a memo or coinbase input
            // prevents transparent resolution.
            auto mergeUa = prepare(transparentOnly, NetAmountRecipient(uaRecipient, std::nullopt));
            ASSERT_TRUE(mergeUa.has_value()) << nu8Active << describe(mergeUa);
            EXPECT_EQ(mergeUa->GetPayments().HasSaplingRecipient(), !nu8Active);
            EXPECT_EQ(mergeUa->GetPayments().HasTransparentRecipient(), nu8Active);
            auto mergeUaMemo = prepare(transparentOnly, NetAmountRecipient(uaRecipient, memo));
            EXPECT_EQ(refused(mergeUaMemo), nu8Active) << describe(mergeUaMemo);
            auto shieldCoinbaseUa = prepare(coinbaseOnly, NetAmountRecipient(uaRecipient, std::nullopt));
            EXPECT_EQ(refused(shieldCoinbaseUa), nu8Active) << describe(shieldCoinbaseUa);

            // A legacy transparent send keeps transparent change, at NU8 too.
            auto legacy = builder.PrepareTransaction(
                    *pwalletMain,
                    CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Disallow),
                    transparentOnly,
                    toTransparent,
                    chainActive,
                    TransactionStrategy(PrivacyPolicy::AllowFullyTransparent),
                    std::nullopt,
                    1);
            ASSERT_TRUE(legacy.has_value()) << nu8Active << describe(legacy);
            // The payment and its transparent change.
            EXPECT_EQ(legacy->GetPayments().GetResolvedPayments().size(), 2);
            EXPECT_FALSE(legacy->GetPayments().HasSaplingRecipient());
        }
    }
}

// Unified account / UA / UFVK internal transparent change at NU8 is persisted, recognized
// as spendable change, attributed to the originating account across wallet reloads
// (LoadWallet -> LoadCaches), and never emitted for watch-only non-account UFVKs.
TEST(WalletZip219, InternalTransparentChangeSurvivesReloadAndSelectors)
{
    ScopedNu8Regtest nu8Guard(1);
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;

    CKeyID changeKeyId;
    libzcash::AccountId account0;
    libzcash::AccountId account1;
    std::optional<UnifiedFullViewingKey> ufvk0;
    CBlock block;
    CTransaction changeTx;
    {
        LOCK2(cs_main, wallet.cs_wallet);
        auto [fvk0, acct0] = wallet.GenerateNewUnifiedSpendingKey();
        auto [fvk1, acct1] = wallet.GenerateNewUnifiedSpendingKey();
        ufvk0 = fvk0;
        account0 = acct0;
        account1 = acct1;

        auto uaRes = wallet.GenerateUnifiedAddress(
            account0, {ReceiverType::P2PKH, ReceiverType::Orchard});
        auto uaPair = std::get<std::pair<UnifiedAddress, diversifier_index_t>>(uaRes);
        auto ua0 = uaPair.first;
        auto uaP2pkh = ua0.GetP2PKHReceiver().value();

        CMutableTransaction fundingMtx =
            CreateNewContextualCMutableTransaction(Params().GetConsensus(), 1, false);
        fundingMtx.vout.push_back(CTxOut(COIN, GetScriptForDestination(uaP2pkh)));
        CWalletTx fundingWtx(&wallet, fundingMtx);
        wallet.LoadWalletTx(fundingWtx);

        block.vtx.push_back(fundingWtx);
        block.hashMerkleRoot = BlockMerkleRoot(block);
        ScopedFakeTip tip(block);
        ASSERT_EQ(chainActive.Height(), 0);

        SpendableInputs transparentOnly;
        transparentOnly.utxos.emplace_back(&fundingWtx, 0, uaP2pkh, 100, true);
        auto recipient = wallet.GenerateNewKey(true).GetID();
        std::vector<Payment> toTransparent{Payment(recipient, COIN / 2, std::nullopt)};
        WalletTxBuilder builder(Params(), minRelayTxFee);

        auto acctSelector = wallet.ZTXOSelectorForAccount(
            account0, true, TransparentCoinbasePolicy::Allow).value();
        auto uaSelector = wallet.ZTXOSelectorForAddress(
            ua0,
            true,
            TransparentCoinbasePolicy::Allow,
            UnifiedAccountSpendingPolicy::ShieldedWithSingleTransparentAddress).value();
        ASSERT_TRUE(std::holds_alternative<UnifiedAddress>(uaSelector.GetPattern()));
        auto ufvkSelector = wallet.ZTXOSelectorForViewingKey(
            ufvk0.value(), true, TransparentCoinbasePolicy::Allow).value();

        auto checkSelector = [&](const ZTXOSelector& sel) -> CKeyID {
            auto res = builder.PrepareTransaction(
                wallet,
                sel,
                transparentOnly,
                toTransparent,
                chainActive,
                TransactionStrategy(PrivacyPolicy::AllowFullyTransparent),
                std::nullopt,
                1);
            EXPECT_TRUE(res.has_value());
            if (!res.has_value()) return CKeyID();
            EXPECT_FALSE(res->GetPayments().HasSaplingRecipient());
            for (const auto& p : res->GetPayments().GetResolvedPayments()) {
                if (p.isInternal) {
                    const auto* keyId = std::get_if<CKeyID>(&p.address);
                    EXPECT_NE(keyId, nullptr);
                    if (keyId != nullptr) return *keyId;
                }
            }
            return CKeyID();
        };

        changeKeyId = checkSelector(acctSelector);
        ASSERT_FALSE(changeKeyId.IsNull());
        EXPECT_EQ(checkSelector(uaSelector), changeKeyId);
        EXPECT_EQ(checkSelector(ufvkSelector), changeKeyId);

        EXPECT_TRUE(wallet.HaveKey(changeKeyId));
        CTxOut changeOut(COIN / 4, GetScriptForDestination(changeKeyId));
        EXPECT_EQ(wallet.IsMine(changeOut), ISMINE_SPENDABLE);
        EXPECT_TRUE(wallet.IsChange(changeOut));
        EXPECT_TRUE(wallet.IsInternalRecipient(changeKeyId));

        // Watch-only UFVK not backed by a wallet account must never emit an unowned
        // transparent change address; it refuses cleanly under ZIP 219 instead.
        auto foreignSeed = MnemonicSeed::Random(Params().BIP44CoinType());
        auto foreignUfvk = ZcashdUnifiedSpendingKey::ForAccount(
            foreignSeed, Params().BIP44CoinType(), 0).value().ToFullViewingKey();
        ASSERT_TRUE(wallet.AddUnifiedFullViewingKey(foreignUfvk));
        auto foreignZufvk =
            ZcashdUnifiedFullViewingKey::FromUnifiedFullViewingKey(Params(), foreignUfvk);
        auto foreignChangeKeyId =
            foreignZufvk.GetTransparentKey().value().GetChangeAddress(diversifier_index_t(0)).value();
        auto foreignUfvkSelector = wallet.ZTXOSelectorForViewingKey(
            foreignUfvk, false, TransparentCoinbasePolicy::Allow).value();
        ASSERT_TRUE(std::holds_alternative<UnifiedFullViewingKey>(foreignUfvkSelector.GetPattern()));
        auto watchOnlyRes = builder.PrepareTransaction(
            wallet,
            foreignUfvkSelector,
            transparentOnly,
            toTransparent,
            chainActive,
            TransactionStrategy(PrivacyPolicy::AllowFullyTransparent),
            std::nullopt,
            1);
        ASSERT_FALSE(watchOnlyRes.has_value());
        EXPECT_TRUE(std::holds_alternative<Zip219SaplingOutputError>(watchOnlyRes.error()));
        EXPECT_FALSE(wallet.HaveKey(foreignChangeKeyId));

        // Verify the UnifiedFullViewingKey arm of SelectorMatchesAddress consults the
        // internal transparent address map.
        EXPECT_FALSE(wallet.SelectorMatchesAddress(foreignUfvkSelector, foreignChangeKeyId));
        ASSERT_TRUE(wallet.AddInternalTransparentAddressForUFVK(
            foreignZufvk.GetKeyID(), foreignChangeKeyId));
        EXPECT_TRUE(wallet.SelectorMatchesAddress(foreignUfvkSelector, foreignChangeKeyId));

        // Persist a transaction paying the internal transparent change address.
        CMutableTransaction changeMtx =
            CreateNewContextualCMutableTransaction(Params().GetConsensus(), 1, false);
        changeMtx.vin.push_back(CTxIn(COutPoint(uint256S("abcd"), 0)));
        changeMtx.vout.push_back(changeOut);
        changeTx = CTransaction(changeMtx);
        auto decrypted = wallet.TryDecryptShieldedOutputs(changeTx);
        ASSERT_TRUE(wallet.AddToWalletIfInvolvingMe(
            Params().GetConsensus(), changeTx, nullptr, 1, decrypted, false));
    }

    // Flush and reload wallet_nu8.dat from scratch through LoadWallet -> LoadCaches.
    wallet.Flush();
    CWallet reloaded(Params(), "wallet_nu8.dat");
    bool firstRun = false;
    ASSERT_EQ(reloaded.LoadWallet(firstRun), DB_LOAD_OK);
    ASSERT_TRUE(reloaded.HaveMnemonicSeed());

    {
        LOCK2(cs_main, reloaded.cs_wallet);
        CBlock changeBlock;
        changeBlock.vtx.push_back(changeTx);
        changeBlock.hashMerkleRoot = BlockMerkleRoot(changeBlock);
        ScopedFakeTip tip(changeBlock);
        ASSERT_EQ(reloaded.mapWallet.count(changeTx.GetHash()), 1);
        reloaded.mapWallet.at(changeTx.GetHash()).SetMerkleBranch(changeBlock);

        EXPECT_TRUE(reloaded.HaveKey(changeKeyId));
        CTxOut changeOut(COIN / 4, GetScriptForDestination(changeKeyId));
        EXPECT_EQ(reloaded.IsMine(changeOut), ISMINE_SPENDABLE);
        EXPECT_TRUE(reloaded.IsChange(changeOut));
        EXPECT_TRUE(reloaded.IsInternalRecipient(changeKeyId));
        EXPECT_EQ(
            reloaded.GetPaymentAddressForRecipient(changeTx.GetHash(), changeKeyId).second,
            RecipientType::WalletInternalAddress);

        auto acct0Selector = reloaded.ZTXOSelectorForAccount(
            account0, true, TransparentCoinbasePolicy::Allow).value();
        auto acct1Selector = reloaded.ZTXOSelectorForAccount(
            account1, true, TransparentCoinbasePolicy::Allow).value();
        auto ufvk0Selector = reloaded.ZTXOSelectorForViewingKey(
            ufvk0.value(), true, TransparentCoinbasePolicy::Allow).value();
        auto legacySelector = CWallet::LegacyTransparentZTXOSelector(
            true, TransparentCoinbasePolicy::Allow);

        auto acct0Inputs = reloaded.FindSpendableInputs(acct0Selector, 1, std::nullopt);
        ASSERT_EQ(acct0Inputs.utxos.size(), 1);
        EXPECT_EQ(acct0Inputs.utxos[0].tx->GetHash(), changeTx.GetHash());
        EXPECT_EQ(acct0Inputs.utxos[0].i, 0);

        auto ufvk0Inputs = reloaded.FindSpendableInputs(ufvk0Selector, 1, std::nullopt);
        ASSERT_EQ(ufvk0Inputs.utxos.size(), 1);
        EXPECT_EQ(ufvk0Inputs.utxos[0].tx->GetHash(), changeTx.GetHash());

        EXPECT_TRUE(reloaded.FindSpendableInputs(acct1Selector, 1, std::nullopt).utxos.empty());
        EXPECT_TRUE(reloaded.FindSpendableInputs(legacySelector, 1, std::nullopt).utxos.empty());
    }

    // A pre-mnemonic wallet (no mnemonicHDChain) using LegacyTransparentZTXOSelector
    // must not throw in GetUnifiedFullViewingKeyByAccount during change resolution.
    CWallet preMnemonicWallet(Params());
    {
        LOCK2(cs_main, preMnemonicWallet.cs_wallet);
        CKey legacyKey = AddTestCKeyToKeyStore(preMnemonicWallet);
        auto legacyDest = legacyKey.GetPubKey().GetID();
        CMutableTransaction mtx =
            CreateNewContextualCMutableTransaction(Params().GetConsensus(), 1, false);
        mtx.vout.push_back(CTxOut(COIN, GetScriptForDestination(legacyDest)));
        CWalletTx wtx(&preMnemonicWallet, mtx);
        preMnemonicWallet.LoadWalletTx(wtx);
        CBlock legacyBlock;
        legacyBlock.vtx.push_back(wtx);
        legacyBlock.hashMerkleRoot = BlockMerkleRoot(legacyBlock);
        ScopedFakeTip tip(legacyBlock);

        SpendableInputs legacyInputs;
        legacyInputs.utxos.emplace_back(&wtx, 0, legacyDest, 100, true);
        std::vector<Payment> toSapling{
            Payment(ufvk0.value().GetSaplingKey().value().FindAddress(diversifier_index_t{0}).first,
                    COIN / 2, std::nullopt)};
        WalletTxBuilder builder(Params(), minRelayTxFee);
        auto res = builder.PrepareTransaction(
            preMnemonicWallet,
            CWallet::LegacyTransparentZTXOSelector(true, TransparentCoinbasePolicy::Disallow),
            legacyInputs,
            toSapling,
            chainActive,
            TransactionStrategy(PrivacyPolicy::AllowRevealedSenders),
            std::nullopt,
            1);
        ASSERT_FALSE(res.has_value());
        EXPECT_EQ(
            std::get<AddressResolutionError>(res.error()),
            AddressResolutionError::TransparentChangeNotAllowed);
    }
}

// ApproveAndBuild re-checks ZIP 219 against the current chain tip height so a transaction
// prepared at H_NU8 - 1 cannot be built if the tip crosses H_NU8 before approval.
TEST(WalletZip219, ApproveAndBuildRejectsNu8BoundaryCrossing)
{
    // NU8 activates at height 2: tip height 0 -> nextBlockHeight 1 (pre-NU8);
    // advancing tip to height 1 -> nextBlockHeight 2 (NU8 active).
    ScopedNu8Regtest nu8Guard(2);
    ScopedGlobalWallet globalWallet;

    std::optional<TransactionEffects> effects;
    CBlock block0;
    CBlock block1;
    std::unique_ptr<ScopedFakeTip> tip0;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        auto [ufvk, account] = pwalletMain->GenerateNewUnifiedSpendingKey();
        auto selector = pwalletMain->ZTXOSelectorForAccount(
            account, true, TransparentCoinbasePolicy::Allow).value();
        auto taddr = pwalletMain->GenerateNewKey(true).GetID();
        auto saplingRecipient = ufvk.GetSaplingKey().value().FindAddress(diversifier_index_t{0}).first;

        CMutableTransaction mtx =
            CreateNewContextualCMutableTransaction(Params().GetConsensus(), 1, false);
        mtx.vout.push_back(CTxOut(COIN, GetScriptForDestination(taddr)));
        CWalletTx wtx(pwalletMain, mtx);
        pwalletMain->LoadWalletTx(wtx);

        block0.vtx.push_back(wtx);
        block0.hashMerkleRoot = BlockMerkleRoot(block0);
        tip0 = std::make_unique<ScopedFakeTip>(block0);
        ASSERT_EQ(chainActive.Height(), 0);

        SpendableInputs transparentOnly;
        transparentOnly.utxos.emplace_back(&wtx, 0, taddr, 100, true);
        std::vector<Payment> toSapling{Payment(saplingRecipient, COIN / 2, std::nullopt)};
        WalletTxBuilder builder(Params(), minRelayTxFee);
        auto prepared = builder.PrepareTransaction(
            *pwalletMain,
            selector,
            transparentOnly,
            toSapling,
            chainActive,
            TransactionStrategy(PrivacyPolicy::AllowFullyTransparent),
            std::nullopt,
            1);
        ASSERT_TRUE(prepared.has_value());
        EXPECT_TRUE(prepared->GetPayments().HasSaplingRecipient());
        EXPECT_TRUE(prepared->GetSpendable().HasNonSaplingInputs());
        effects = std::move(prepared.value());
    }

    // Advance the chain tip to height 1 so nextBlockHeight == 2 (NU8).
    block1.hashPrevBlock = block0.GetHash();
    block1.nTime = block0.nTime + 1;
    ScopedFakeTip tip1(block1, tip0->Index());
    ASSERT_EQ(chainActive.Height(), 1);

    auto built = effects->ApproveAndBuild(
        Params(),
        *pwalletMain,
        chainActive,
        TransactionStrategy(PrivacyPolicy::AllowFullyTransparent));
    EXPECT_FALSE(built.IsTx());
    EXPECT_EQ(
        built.GetError(),
        "The target height crossed NU8 during transaction construction. Retry the operation.");
}

// In IterateLimit, switching change from Sapling to transparent when inputs gain a
// transparent coin can raise the conventional fee by 1,000 zats (e.g., 2 Sapling spends +
// 1 transparent input + 2 transparent recipient outputs: 4 -> 5 logical actions). Pinning
// the non-Sapling change address and re-running convergence must either pull an extra note
// or report the accurate InvalidFundsError rather than falling back to Sapling change.
TEST(WalletZip219, IterateLimitChangeSwitchFeeIncrease)
{
    ScopedNu8Regtest nu8Guard(1);
    ScopedGlobalWallet globalWallet;
    LOCK2(cs_main, pwalletMain->cs_wallet);

    auto [ufvk, account] = pwalletMain->GenerateNewUnifiedSpendingKey();
    auto selector = pwalletMain->ZTXOSelectorForAccount(
        account, true, TransparentCoinbasePolicy::Allow).value();
    auto saplingSource = ufvk.GetSaplingKey().value().FindAddress(diversifier_index_t{0}).first;
    auto taddr = pwalletMain->GenerateNewKey(true).GetID();
    auto tRecip1 = pwalletMain->GenerateNewKey(true).GetID();
    auto tRecip2 = pwalletMain->GenerateNewKey(true).GetID();

    auto makeUtxoTx = [&](CAmount value) {
        CMutableTransaction mtx =
            CreateNewContextualCMutableTransaction(Params().GetConsensus(), 1, false);
        mtx.vout.push_back(CTxOut(value, GetScriptForDestination(taddr)));
        CWalletTx wtx(pwalletMain, mtx);
        pwalletMain->LoadWalletTx(wtx);
        return wtx;
    };
    auto saplingNote = [&](CAmount value) {
        return SaplingNoteEntry{
            SaplingOutPoint{},
            saplingSource,
            SaplingNote(saplingSource, value, Zip212Enabled::AfterZip212),
            {},
            100};
    };

    CWalletTx wtx2000 = makeUtxoTx(2000);
    CWalletTx wtx1500 = makeUtxoTx(1500);
    CWalletTx wtx2030 = makeUtxoTx(2030);
    CWalletTx wtx5500 = makeUtxoTx(5500);
    CWalletTx wtx52000 = makeUtxoTx(52000);

    CBlock block;
    block.vtx.push_back(wtx2000);
    block.hashMerkleRoot = BlockMerkleRoot(block);
    ScopedFakeTip tip(block);
    ASSERT_EQ(chainActive.Height(), 0);

    std::vector<Payment> twoTransparent{
        Payment(tRecip1, 100000, std::nullopt),
        Payment(tRecip2, 100000, std::nullopt),
    };
    WalletTxBuilder builder(Params(), minRelayTxFee);
    auto prepare = [&](const SpendableInputs& inputs, const std::vector<Payment>& payments) {
        return builder.PrepareTransaction(
            *pwalletMain,
            selector,
            inputs,
            payments,
            chainActive,
            TransactionStrategy(PrivacyPolicy::AllowFullyTransparent),
            std::nullopt,
            1);
    };

    // Case 1: 2 Sapling notes (101,500 + 101,500 = 203,000) + 1 transparent coin (2,000) = 205,000.
    // Switching from Sapling change (fee 4,000, change 1,000) to transparent change (fee 5,000,
    // change 0) produces phantom change, so PrepareTransaction reports PhantomChangeError.
    {
        SpendableInputs inputs;
        inputs.saplingNoteEntries.push_back(saplingNote(101500));
        inputs.saplingNoteEntries.push_back(saplingNote(101500));
        inputs.utxos.emplace_back(&wtx2000, 0, taddr, 100, true);
        auto res = prepare(inputs, twoTransparent);
        ASSERT_FALSE(res.has_value());
        ASSERT_TRUE(std::holds_alternative<InvalidFundsError>(res.error()));
        EXPECT_TRUE(std::holds_alternative<PhantomChangeError>(
            std::get<InvalidFundsError>(res.error()).reason));
    }

    // Case 2: Total 204,500 -> transparent change fee 5,000 leaves -500 -> InsufficientFundsError.
    {
        SpendableInputs inputs;
        inputs.saplingNoteEntries.push_back(saplingNote(101500));
        inputs.saplingNoteEntries.push_back(saplingNote(101500));
        inputs.utxos.emplace_back(&wtx1500, 0, taddr, 100, true);
        auto res = prepare(inputs, twoTransparent);
        ASSERT_FALSE(res.has_value());
        ASSERT_TRUE(std::holds_alternative<InvalidFundsError>(res.error()));
        EXPECT_TRUE(std::holds_alternative<InsufficientFundsError>(
            std::get<InvalidFundsError>(res.error()).reason));
    }

    // Case 3: Total 205,030 -> transparent change fee 5,000 leaves 30 (< dust) -> DustThresholdError.
    {
        SpendableInputs inputs;
        inputs.saplingNoteEntries.push_back(saplingNote(101500));
        inputs.saplingNoteEntries.push_back(saplingNote(101500));
        inputs.utxos.emplace_back(&wtx2030, 0, taddr, 100, true);
        auto res = prepare(inputs, twoTransparent);
        ASSERT_FALSE(res.has_value());
        ASSERT_TRUE(std::holds_alternative<InvalidFundsError>(res.error()));
        EXPECT_TRUE(std::holds_alternative<DustThresholdError>(
            std::get<InvalidFundsError>(res.error()).reason));
    }

    // Case 4: Extra unused Sapling note available (S1=100,000, S2=99,500, S3=3,500, T=5,500).
    // First loop exits with Sapling change using T + S1 + S2 = 205,000 (leaving S3 unused).
    // Switching to transparent change raises fee to 5,000 (change 0), so pinned re-convergence
    // pulls in S3 and converges to fee 6,000 with 2,500 transparent change and no Sapling output.
    {
        SpendableInputs inputs;
        inputs.saplingNoteEntries.push_back(saplingNote(100000));
        inputs.saplingNoteEntries.push_back(saplingNote(99500));
        inputs.saplingNoteEntries.push_back(saplingNote(3500));
        inputs.utxos.emplace_back(&wtx5500, 0, taddr, 100, true);
        auto res = prepare(inputs, twoTransparent);
        ASSERT_TRUE(res.has_value());
        EXPECT_EQ(res->GetSpendable().saplingNoteEntries.size(), 3);
        EXPECT_EQ(res->GetSpendable().utxos.size(), 1);
        EXPECT_EQ(res->GetFee(), 6000);
        EXPECT_FALSE(res->GetPayments().HasSaplingRecipient());
        ASSERT_EQ(res->GetPayments().GetResolvedPayments().size(), 3);
        const auto& change = res->GetPayments().GetResolvedPayments().back();
        EXPECT_TRUE(change.isInternal);
        EXPECT_EQ(change.amount, 2500);
        const auto* changeKeyId = std::get_if<CKeyID>(&change.address);
        ASSERT_NE(changeKeyId, nullptr);
        EXPECT_TRUE(pwalletMain->HaveKey(*changeKeyId));
        EXPECT_TRUE(pwalletMain->IsChange(CTxOut(change.amount, GetScriptForDestination(*changeKeyId))));
    }

    // Case 5: Exact-funds transparent send (52,000) to a pre-NU8 UA (50,000, no memo).
    // Pass 1 (Sapling receiver) needs 53,000 and fails with InvalidFundsError; Pass 2
    // (avoidSapling = true, transparent receiver) needs 52,000 and succeeds.
    {
        auto [otherUfvk, otherAccount] = pwalletMain->GenerateNewUnifiedSpendingKey();
        auto uaRecipient = std::get<std::pair<UnifiedAddress, diversifier_index_t>>(
            ZcashdUnifiedFullViewingKey::FromUnifiedFullViewingKey(Params(), otherUfvk)
                .FindAddress(diversifier_index_t{0},
                    {ReceiverType::P2PKH, ReceiverType::Sapling, ReceiverType::Orchard})).first;
        SpendableInputs exactTransparent;
        exactTransparent.utxos.emplace_back(&wtx52000, 0, taddr, 100, true);
        std::vector<Payment> toUa{Payment(uaRecipient, 50000, std::nullopt)};
        auto res = prepare(exactTransparent, toUa);
        ASSERT_TRUE(res.has_value());
        EXPECT_EQ(res->GetFee(), 2000);
        EXPECT_FALSE(res->GetPayments().HasSaplingRecipient());
        EXPECT_TRUE(res->GetPayments().HasTransparentRecipient());
    }
}

// Falling back from a UA without a usable shielded receiver (e.g. NU8 default {P2PKH, Orchard}
// when Orchard sending is not enabled) to its transparent receiver must preserve the caller's
// memo so ApproveAndBuild rejects it rather than silently dropping the memo.
TEST(WalletZip219, UaTransparentFallbackPreservesAndRejectsMemo)
{
    ScopedNu8Regtest nu8Guard(1);
    ScopedGlobalWallet globalWallet;
    LOCK2(cs_main, pwalletMain->cs_wallet);

    auto [ufvk, account] = pwalletMain->GenerateNewUnifiedSpendingKey();
    auto selector = pwalletMain->ZTXOSelectorForAccount(
        account, true, TransparentCoinbasePolicy::Allow).value();
    auto taddr = pwalletMain->GenerateNewKey(true).GetID();

    auto [otherUfvk, otherAccount] = pwalletMain->GenerateNewUnifiedSpendingKey();
    auto uaRecipient = std::get<std::pair<UnifiedAddress, diversifier_index_t>>(
        ZcashdUnifiedFullViewingKey::FromUnifiedFullViewingKey(Params(), otherUfvk)
            .FindAddress(diversifier_index_t{0},
                {ReceiverType::P2PKH, ReceiverType::Orchard})).first;

    CMutableTransaction mtx =
        CreateNewContextualCMutableTransaction(Params().GetConsensus(), 1, false);
    mtx.vout.push_back(CTxOut(COIN, GetScriptForDestination(taddr)));
    CWalletTx wtx(pwalletMain, mtx);
    pwalletMain->LoadWalletTx(wtx);

    CBlock block;
    block.vtx.push_back(wtx);
    block.hashMerkleRoot = BlockMerkleRoot(block);
    ScopedFakeTip tip(block);
    ASSERT_EQ(chainActive.Height(), 0);

    SpendableInputs transparentOnly;
    transparentOnly.utxos.emplace_back(&wtx, 0, taddr, 100, true);
    auto memo = Memo::FromBytes({0x68, 0x69});
    std::vector<Payment> toUaWithMemo{Payment(uaRecipient, COIN / 2, memo)};
    WalletTxBuilder builder(Params(), minRelayTxFee);
    auto prepared = builder.PrepareTransaction(
        *pwalletMain,
        selector,
        transparentOnly,
        toUaWithMemo,
        chainActive,
        TransactionStrategy(PrivacyPolicy::AllowFullyTransparent),
        std::nullopt,
        1);
    ASSERT_TRUE(prepared.has_value());
    ASSERT_FALSE(prepared->GetPayments().GetResolvedPayments().empty());
    const auto& resolved = prepared->GetPayments().GetResolvedPayments().front();
    EXPECT_TRUE(std::holds_alternative<CKeyID>(resolved.address));
    EXPECT_EQ(resolved.memo, memo);

    auto built = prepared->ApproveAndBuild(
        Params(),
        *pwalletMain,
        chainActive,
        TransactionStrategy(PrivacyPolicy::AllowFullyTransparent));
    EXPECT_FALSE(built.IsTx());
    EXPECT_EQ(built.GetError(), "Memos cannot be sent to transparent addresses.");
}
