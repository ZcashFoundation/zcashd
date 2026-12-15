// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include <gtest/gtest.h>

#include "chainparams.h"
#include "consensus/upgrades.h"
#include "fs.h"
#include "key_io.h"
#include "main.h"
#include "primitives/block.h"
#include "rpc/server.h"
#include "script/standard.h"
#include "streams.h"
#include "txmempool.h"
#include "util/moneystr.h"
#include "util/test.h"
#include "version.h"
#include "wallet/db.h"
#include "wallet/pq_wallet.h"
#include "wallet/wallet.h"

#include <rust/bridge.h>

#include <deque>
#include <functional>
#include <memory>
#include <vector>

// Lane im-wallet-3: the wallet tracks PQ coins (ZIP 273) and watches the keys of the ZIP
// 333 window. A v7 transaction keeps its PQ outputs out of `vout`, so PQ output j of a
// transaction with n legacy outputs is the coin (txid, n + j) (nu8-61). The PQ input scripts
// here are unsigned OP_TRUE, which nothing verifies before lane scripts-1 (ci-5).

using namespace libzcash;

namespace {

typedef std::pair<UnifiedAddress, diversifier_index_t> AddressAndIndex;

constexpr uint32_t SEQUENCE_FINAL = 0xffffffff;
constexpr CAmount FEE = 10000;

std::array<uint8_t, 32> RawBytes(const uint256& hash)
{
    std::array<uint8_t, 32> out;
    std::copy(hash.begin(), hash.end(), out.begin());
    return out;
}

std::vector<uint8_t> OpTrueScriptSig()
{
    CScript redeem = CScript() << OP_TRUE;
    CScript sig = CScript() << ToByteVector(redeem);
    return std::vector<uint8_t>(sig.begin(), sig.end());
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
 * A v7 transaction that spends `pqInputs` and a fresh P2SH(OP_TRUE) legacy coin, and pays
 * `legacyOutputs` and then `pqOutputs`, with a fee of FEE. The legacy coin makes every
 * transaction distinct.
 */
CTransaction BuildV7(
    const std::vector<std::pair<COutPoint, CAmount>>& pqInputs,
    const std::vector<std::pair<CAmount, uint256>>& pqOutputs,
    const std::vector<std::pair<CAmount, CScript>>& legacyOutputs = {})
{
    static uint32_t nextFunding = 1;
    CAmount in = 0, out = 0;
    for (const auto& [prevout, value] : pqInputs) in += value;
    for (const auto& [value, commitment] : pqOutputs) out += value;
    for (const auto& [value, script] : legacyOutputs) out += value;
    CAmount funding = std::max<CAmount>(1, out + FEE - in);

    auto builder = v7_test::new_builder();
    builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
    auto sig = OpTrueScriptSig();
    uint256 fundingHash = ArithToUint256(arith_uint256(nextFunding++) << 128);
    builder->add_legacy_input(RawBytes(fundingHash), 0, {sig.data(), sig.size()}, SEQUENCE_FINAL, funding);
    for (const auto& [prevout, value] : pqInputs) {
        builder->add_pq_input(RawBytes(prevout.hash), prevout.n, {sig.data(), sig.size()}, SEQUENCE_FINAL, value);
    }
    for (const auto& [value, script] : legacyOutputs) {
        std::vector<uint8_t> bytes(script.begin(), script.end());
        builder->add_legacy_output(value, {bytes.data(), bytes.size()});
    }
    for (const auto& [value, commitment] : pqOutputs) {
        builder->add_pq_output(value, RawBytes(commitment));
    }
    builder->set_fee(in + funding - out);
    auto tx = Parse(builder->build());
    EXPECT_TRUE(tx.IsV7());
    return tx;
}

/** A v7 coinbase transaction for the block at `height` whose PQ output pays `commitment`. */
CTransaction BuildV7Coinbase(
    int height,
    CAmount value,
    const uint256& commitment,
    const std::vector<std::pair<CAmount, CScript>>& legacyOutputs = {})
{
    CAmount subsidy = value;
    for (const auto& [legacyValue, script] : legacyOutputs) subsidy += legacyValue;
    auto builder = v7_test::new_builder();
    builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
    builder->set_coinbase(height, subsidy, {}, {}, 0, {});
    for (const auto& [legacyValue, script] : legacyOutputs) {
        std::vector<uint8_t> bytes(script.begin(), script.end());
        builder->add_legacy_output(legacyValue, {bytes.data(), bytes.size()});
    }
    builder->add_pq_output(value, RawBytes(commitment));
    auto tx = Parse(builder->build());
    EXPECT_TRUE(tx.IsCoinBase());
    return tx;
}

uint256 Commitment(uint32_t foreignIndex)
{
    auto bytes = v7_test::pq_commitment(foreignIndex);
    uint256 out;
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}

/** A wallet backed by a file in a mock database, so that AddToWallet can write. */
class ScopedFileWallet
{
public:
    std::unique_ptr<CWallet> wallet;

    explicit ScopedFileWallet(const std::string& file = "wallet_pq_receive.dat")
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
    }
    ScopedFileWallet(const ScopedFileWallet&) = delete;
    ScopedFileWallet& operator=(const ScopedFileWallet&) = delete;
};

/**
 * A chain of synthetic blocks that becomes `chainActive` for the scope of the object, so
 * that wallet transactions have depths. Block hashes are distinct across forks.
 */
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

    /** Appends a block that holds `txs` to the tip, and makes it the tip. */
    const CBlock& Mine(const std::vector<CTransaction>& txs)
    {
        CBlockIndex* parent = chainActive.Tip();
        CBlock block;
        block.hashPrevBlock = parent ? parent->GetBlockHash() : uint256();
        block.hashMerkleRoot = ArithToUint256(arith_uint256(0x5051));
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

    /** Disconnects the blocks above `height`, as a reorg does before it connects a fork. */
    void Rewind(int height)
    {
        chainActive.SetTip(chainActive[height]);
    }
};

/** Syncs `tx` as the wallet's validation interface does, in `block` or unmined. */
bool Sync(CWallet& wallet, const CTransaction& tx, const CBlock* block = nullptr)
{
    int height = block ? mapBlockIndex.at(block->GetHash())->nHeight : chainActive.Height() + 1;
    auto decrypted = wallet.TryDecryptShieldedOutputs(tx);
    bool added = wallet.AddToWalletIfInvolvingMe(Params().GetConsensus(), tx, block, height, decrypted, true);
    wallet.MarkDirty();
    return added;
}

void AddToMempool(const CTransaction& tx)
{
    mempool.addUnchecked(tx.GetHash(), CTxMemPoolEntry(
        tx, FEE, 0, chainActive.Height(), true, false, 0,
        NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId));
}

void RemoveFromMempool(const CTransaction& tx)
{
    std::list<CTransaction> removed;
    mempool.remove(tx, removed, true);
}

/** The account's PQ coins that FindSpendableInputs selects. */
std::vector<PqCoin> PqCoins(
    const CWallet& wallet,
    AccountId account,
    TransparentCoinbasePolicy policy = TransparentCoinbasePolicy::Allow,
    uint32_t minDepth = 0)
{
    auto selector = wallet.ZTXOSelectorForAccount(account, true, policy, {ReceiverType::PQ});
    EXPECT_TRUE(selector.has_value());
    return wallet.FindSpendableInputs(selector.value(), minDepth, std::nullopt).pqCoins;
}

AddressAndIndex IssuePq(CWallet& wallet, AccountId account, std::set<ReceiverType> receivers = {ReceiverType::PQ})
{
    auto result = wallet.GenerateUnifiedAddress(account, receivers);
    auto ua = std::get_if<AddressAndIndex>(&result);
    EXPECT_NE(ua, nullptr);
    return *ua;
}

uint256 CommitmentAt(const CWallet& wallet, AccountId account, uint32_t index)
{
    PqKeyOrigin origin(wallet.GetMnemonicHDChain().value().GetSeedFingerprint(), account, index);
    return wallet.mapPqKeys.at(origin).commitment;
}

/** Regtest with every upgrade through NU8 active, for the scope of the object. */
class RegtestNU8 {
public:
    RegtestNU8() { (void) RegtestActivateNU8(false); }
    ~RegtestNU8() { RegtestDeactivateNU8(); }
};

} // namespace

// case-201 (nu8-229, nu8-363): the wallet detects a PQ output that pays one of its keys,
// at outpoint (txid, n + j), first unconfirmed and then mined, and shows it only to the
// account that owns the key and only under "pq".
TEST(WalletPq, DetectsPqOutput)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;

    // Account A showed Orchard 0 first, so its PQ address holds only the PQ receiver;
    // account B is new, so its PQ address also holds Orchard 0 (ZIP 333 "Unified Addresses").
    auto accountA = wallet.GenerateNewUnifiedSpendingKey().second;
    (void) wallet.GenerateUnifiedAddress(accountA, {ReceiverType::Orchard});
    auto uaA = IssuePq(wallet, accountA, {ReceiverType::PQ, ReceiverType::Orchard});
    EXPECT_FALSE(uaA.first.GetOrchardReceiver().has_value());
    auto accountB = wallet.GenerateNewUnifiedSpendingKey().second;
    auto uaB = IssuePq(wallet, accountB, {ReceiverType::PQ, ReceiverType::Orchard});
    EXPECT_TRUE(uaB.first.GetOrchardReceiver().has_value());
    uint256 commitmentA = uaA.first.GetPqReceiver().value().commitment;
    uint256 commitmentB = uaB.first.GetPqReceiver().value().commitment;
    EXPECT_EQ(commitmentA, CommitmentAt(wallet, accountA, 0));

    // One legacy output to a foreign script, then PQ outputs to B, a foreign key and A.
    CScript foreign = CScript() << OP_TRUE;
    auto tx = BuildV7({}, {{30000, commitmentB}, {40000, Commitment(0)}, {50000, commitmentA}}, {{20000, foreign}});
    ASSERT_EQ(tx.vout.size(), 1);
    EXPECT_TRUE(wallet.IsMine(tx));
    EXPECT_EQ(wallet.GetCredit(tx, ISMINE_SPENDABLE), 80000);
    EXPECT_EQ(wallet.GetCredit(tx, ISMINE_WATCH_ONLY), 0);
    EXPECT_FALSE(wallet.IsFromMe(tx));

    // Unconfirmed, in the mempool.
    AddToMempool(tx);
    ASSERT_TRUE(Sync(wallet, tx));
    const uint256 txid = tx.GetHash();
    EXPECT_EQ(wallet.mapPqCoins.size(), 2);
    EXPECT_EQ(wallet.mapPqCoins.count(COutPoint(txid, 1)), 1);
    EXPECT_EQ(wallet.mapPqCoins.count(COutPoint(txid, 3)), 1);
    EXPECT_EQ(wallet.mapPqCoins.count(COutPoint(txid, 2)), 0);

    auto coinsA = PqCoins(wallet, accountA);
    ASSERT_EQ(coinsA.size(), 1);
    EXPECT_EQ(coinsA[0].outpoint, COutPoint(txid, 3));
    EXPECT_EQ(coinsA[0].value, 50000);
    EXPECT_EQ(coinsA[0].scheme, PQ_SCHEME_BONSAI);
    EXPECT_EQ(coinsA[0].commitment, commitmentA);
    EXPECT_EQ(coinsA[0].origin.account, accountA);
    EXPECT_EQ(coinsA[0].origin.index, 0);
    EXPECT_EQ(coinsA[0].depth, 0);
    EXPECT_FALSE(coinsA[0].isCoinbase);
    auto coinsB = PqCoins(wallet, accountB);
    ASSERT_EQ(coinsB.size(), 1);
    EXPECT_EQ(coinsB[0].outpoint, COutPoint(txid, 1));
    EXPECT_EQ(coinsB[0].value, 30000);
    EXPECT_EQ(PqCoins(wallet, accountA, TransparentCoinbasePolicy::Allow, 1).size(), 0);
    // The total counts PQ coins, which the v7 builder spends (wd-9).
    auto selectorA = wallet.ZTXOSelectorForAccount(accountA, true, TransparentCoinbasePolicy::Allow, {ReceiverType::PQ});
    auto inputsA = wallet.FindSpendableInputs(selectorA.value(), 0, std::nullopt);
    EXPECT_EQ(inputsA.GetPqTotal(), 50000);
    EXPECT_EQ(inputsA.Total(), 50000);

    // Mined.
    RemoveFromMempool(tx);
    const auto& block = chain.Mine({tx});
    ASSERT_TRUE(Sync(wallet, tx, &block));
    coinsA = PqCoins(wallet, accountA, TransparentCoinbasePolicy::Allow, 1);
    ASSERT_EQ(coinsA.size(), 1);
    EXPECT_EQ(coinsA[0].depth, 1);

    // Selectors that do not name the PQ receiver type select no PQ coin.
    auto all = wallet.ZTXOSelectorForAccount(accountA, true, TransparentCoinbasePolicy::Allow, {});
    EXPECT_TRUE(wallet.FindSpendableInputs(all.value(), 0, std::nullopt).pqCoins.empty());

    // The legacy views leave PQ coins out (wd-8).
    EXPECT_EQ(wallet.GetLegacyBalance(ISMINE_SPENDABLE, 0), 0);
    EXPECT_EQ(wallet.mapWallet.at(txid).GetAvailableCredit(std::nullopt, false, ISMINE_SPENDABLE), 0);
    std::vector<COutput> legacyCoins;
    wallet.AvailableCoins(legacyCoins, std::nullopt, false, nullptr, true, true);
    EXPECT_TRUE(legacyCoins.empty());
}

// case-207 (nu8-61, nu8-362): a v7 transaction pays the wallet through a legacy output and
// pays foreign commitments through PQ outputs. The wallet credits and selects only the
// legacy coin (txid, i), and never a foreign PQ output.
TEST(WalletPq, IgnoresForeignCommitment)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    (void) IssuePq(wallet, account);
    CKey key = AddTestCKeyToKeyStore(wallet);
    CScript mine = GetScriptForDestination(key.GetPubKey().GetID());

    auto tx = BuildV7({}, {{40000, Commitment(0)}, {50000, Commitment(1)}}, {{20000, mine}});
    const auto& block = chain.Mine({tx});
    ASSERT_TRUE(Sync(wallet, tx, &block));

    EXPECT_EQ(wallet.GetCredit(tx, ISMINE_SPENDABLE), 20000);
    EXPECT_EQ(wallet.GetPqCredit(tx), 0);
    EXPECT_TRUE(wallet.mapPqCoins.empty());
    EXPECT_TRUE(PqCoins(wallet, account).empty());
    for (const auto& out : tx.GetPqOutputs()) {
        EXPECT_FALSE(wallet.GetPqOutputOrigin(out).has_value());
    }
    EXPECT_FALSE(wallet.GetPqCoin(COutPoint(tx.GetHash(), 1)).has_value());
    EXPECT_FALSE(wallet.GetPqCoin(COutPoint(tx.GetHash(), 2)).has_value());

    std::vector<COutput> legacyCoins;
    wallet.AvailableCoins(legacyCoins, std::nullopt, false, nullptr, true, true);
    ASSERT_EQ(legacyCoins.size(), 1);
    EXPECT_EQ(legacyCoins[0].i, 0);
    EXPECT_EQ(wallet.GetLegacyBalance(ISMINE_SPENDABLE, 0), 20000);

    // A script of the PQ shape that is not output format 0 matches no key.
    auto commitment = CommitmentAt(wallet, account, 0);
    CScript wrongFormat;
    wrongFormat.push_back(1);
    wrongFormat.push_back(PQ_SCHEME_BONSAI);
    wrongFormat.insert(wrongFormat.end(), commitment.begin(), commitment.end());
    EXPECT_FALSE(wallet.GetPqOutputOrigin(CTxOut(1000, wrongFormat)).has_value());
    CScript rightFormat = wrongFormat;
    rightFormat[0] = PQ_OUTPUT_FORMAT_0;
    EXPECT_TRUE(wallet.GetPqOutputOrigin(CTxOut(1000, rightFormat)).has_value());
    rightFormat[1] = 2;
    EXPECT_FALSE(wallet.GetPqOutputOrigin(CTxOut(1000, rightFormat)).has_value());
}

// case-206 (nu8-364): another holder of the seed spends the wallet's PQ coin. The wallet
// sees the spend as its own debit, marks the coin spent, and stops selecting it. Wallet
// locks cover PQ outpoints too.
TEST(WalletPq, MarksPqSpend)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    uint256 commitment = IssuePq(wallet, account).first.GetPqReceiver().value().commitment;
    auto payment = BuildV7({}, {{70000, commitment}});
    const auto& paid = chain.Mine({payment});
    ASSERT_TRUE(Sync(wallet, payment, &paid));
    const COutPoint coin(payment.GetHash(), payment.vout.size());
    ASSERT_EQ(PqCoins(wallet, account).size(), 1);

    // A locked PQ coin is not selected.
    COutPoint locked = coin;
    wallet.LockCoin(locked);
    EXPECT_TRUE(PqCoins(wallet, account).empty());
    wallet.UnlockCoin(locked);
    EXPECT_EQ(PqCoins(wallet, account).size(), 1);

    // The spend pays a foreign key; it is from the wallet only through its PQ input.
    auto spend = BuildV7({{coin, 70000}}, {{60000, Commitment(2)}});
    EXPECT_FALSE(wallet.IsMine(spend));
    EXPECT_TRUE(wallet.IsFromMe(spend));
    EXPECT_EQ(wallet.GetDebit(spend, ISMINE_SPENDABLE), 70000);
    EXPECT_EQ(wallet.GetPqDebit(spend), 70000);
    EXPECT_EQ(wallet.GetDebit(spend, ISMINE_WATCH_ONLY), 0);

    const auto& spentIn = chain.Mine({spend});
    ASSERT_TRUE(Sync(wallet, spend, &spentIn));
    EXPECT_TRUE(wallet.IsSpent(coin.hash, coin.n, std::nullopt));
    EXPECT_TRUE(PqCoins(wallet, account).empty());
    const auto& wtx = wallet.mapWallet.at(spend.GetHash());
    EXPECT_EQ(wtx.GetDebit(ISMINE_SPENDABLE), 70000);
    EXPECT_TRUE(wtx.IsFromMe(ISMINE_ALL));
    // Spending PQ coins leaves the legacy balance unchanged (wd-8).
    EXPECT_EQ(wallet.GetLegacyBalance(ISMINE_SPENDABLE, 0), 0);
}

// case-202 (nu8-50, nu8-365): a v7 coinbase pays the wallet through a PQ output. The coin
// is immature for 99 confirmations and spendable from 100, when the next block may spend it
// (wallet-libraries `COINBASE_MATURITY_BLOCKS`). Selectors that disallow coinbase coins
// never select it, and the legacy immature balance leaves it out (wd-8).
TEST(WalletPq, CoinbaseMaturity)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    uint256 commitment = IssuePq(wallet, account).first.GetPqReceiver().value().commitment;
    auto coinbase = BuildV7Coinbase(chainActive.Height() + 1, 312500000, commitment);
    const auto& block = chain.Mine({coinbase});
    ASSERT_TRUE(Sync(wallet, coinbase, &block));
    const COutPoint coin(coinbase.GetHash(), coinbase.vout.size());
    EXPECT_EQ(wallet.mapPqCoins.count(coin), 1);

    chain.Extend(98);
    EXPECT_EQ(wallet.mapWallet.at(coinbase.GetHash()).GetDepthInMainChain(std::nullopt), 99);
    EXPECT_TRUE(PqCoins(wallet, account, TransparentCoinbasePolicy::Allow).empty());
    EXPECT_TRUE(PqCoins(wallet, account, TransparentCoinbasePolicy::Require).empty());
    EXPECT_EQ(wallet.mapWallet.at(coinbase.GetHash()).GetImmatureCredit(std::nullopt, false), 0);

    chain.Extend(1);
    auto coins = PqCoins(wallet, account, TransparentCoinbasePolicy::Allow);
    ASSERT_EQ(coins.size(), 1);
    EXPECT_EQ(coins[0].outpoint, coin);
    EXPECT_TRUE(coins[0].isCoinbase);
    EXPECT_EQ(coins[0].depth, 100);
    EXPECT_EQ(PqCoins(wallet, account, TransparentCoinbasePolicy::Require).size(), 1);
    EXPECT_TRUE(PqCoins(wallet, account, TransparentCoinbasePolicy::Disallow).empty());
    EXPECT_EQ(wallet.GetLegacyBalance(ISMINE_SPENDABLE, 0), 0);
}

TEST(WalletPq, OnlyEarlierDraftRecoveryFollowsSettledReceipts)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    auto first = IssuePq(wallet, account);
    auto seedFp = wallet.GetMnemonicHDChain().value().GetSeedFingerprint();
    PqKeyOrigin next(seedFp, account, 1);

    // The key at index 1, as a second wallet with the same seed derives it.
    auto derived = PqDeriveKey(Params().NetworkIDString(), wallet.GetMnemonicSeed().value(), next, PqKeyMode::Regular);
    ASSERT_TRUE(std::holds_alternative<PqDerivedKey>(derived));
    auto nextRecord = PqCommitKey(std::get<PqDerivedKey>(derived));
    ASSERT_TRUE(std::holds_alternative<PqKeyRecord>(nextRecord));
    uint256 nextCommitment = std::get<PqKeyRecord>(nextRecord).commitment;
    auto paysNext = BuildV7({}, {{25000, nextCommitment}});
    EXPECT_FALSE(wallet.IsMine(paysNext));

    auto payment = BuildV7({}, {{70000, first.first.GetPqReceiver().value().commitment}});
    const auto& paid = chain.Mine({payment});
    ASSERT_TRUE(Sync(wallet, payment, &paid));

    auto expectNoNewAddress = [&]() {
        auto result = wallet.GenerateUnifiedAddress(account, {ReceiverType::PQ});
        ASSERT_TRUE(std::holds_alternative<WalletUAGenerationError>(result));
        EXPECT_EQ(std::get<WalletUAGenerationError>(result), WalletUAGenerationError::PqNoNewReceiver);
        auto again = wallet.GenerateUnifiedAddress(account, {ReceiverType::PQ}, diversifier_index_t(0));
        ASSERT_TRUE(std::holds_alternative<AddressAndIndex>(again));
        EXPECT_EQ(std::get<AddressAndIndex>(again).first, first.first);
    };

    // Depth 99: index 1 is neither watched nor issued.
    chain.Extend(98);
    wallet.UpdatePqWatchWindow();
    EXPECT_EQ(wallet.GetPqPaymentDepths(account).at(0), 99);
    EXPECT_EQ(wallet.mapPqKeys.count(next), 0);
    EXPECT_FALSE(wallet.IsMine(paysNext));
    expectNoNewAddress();

    chain.Extend(1);
    wallet.UpdatePqWatchWindow();
    EXPECT_EQ(wallet.mapPqKeys.count(next), 0);
    EXPECT_FALSE(wallet.nPqNextWatchHeight.has_value());
    expectNoNewAddress();

    // Earlier-draft recovery can discover key one but cannot issue it.
    wallet.recoverLegacyPq = true;
    wallet.UpdatePqWatchWindow();
    ASSERT_EQ(wallet.mapPqKeys.count(next), 1);
    EXPECT_EQ(wallet.mapPqKeys.at(next).commitment, nextCommitment);
    EXPECT_FALSE(wallet.mapPqKeys.at(next).issued);
    EXPECT_EQ(wallet.mapPqKeys.at(next).mode, PqKeyMode::Regular);
    EXPECT_TRUE(wallet.IsMine(paysNext));
    expectNoNewAddress();
    const auto& paidNext = chain.Mine({paysNext});
    ASSERT_TRUE(Sync(wallet, paysNext, &paidNext));
    auto coins = PqCoins(wallet, account);
    ASSERT_EQ(coins.size(), 2);
    EXPECT_EQ(wallet.GetPqPaymentDepths(account).at(1), 1);

    // The window moved by one key only: index 2 waits for the payment to index 1 to settle.
    wallet.UpdatePqWatchWindow();
    EXPECT_EQ(wallet.mapPqKeys.count(PqKeyOrigin(seedFp, account, 2)), 0);

    chain.Extend(899);
    EXPECT_EQ(wallet.GetPqPaymentDepths(account).at(0), 1000);
    expectNoNewAddress();
    auto request = wallet.GenerateUnifiedAddress(account, {ReceiverType::PQ}, diversifier_index_t(1));
    EXPECT_EQ(std::get<WalletUAGenerationError>(request), WalletUAGenerationError::PqIndexNotIssuable);
    wallet.recoverLegacyPq = false;
    wallet.UpdatePqWatchWindow();
    EXPECT_EQ(PqCoins(wallet, account).size(), 2);
    EXPECT_EQ(wallet.mapPqKeys.count(PqKeyOrigin(seedFp, account, 2)), 0);
    expectNoNewAddress();
}

// ZIP 333 "Window" while the wallet is locked: deriving needs the mnemonic seed, so the
// wallet queues the new key and derives it at the next unlock.
TEST(WalletPq, LockedWalletDerivesAtUnlock)
{
    RegtestNU8 regtest;
    // EncryptWallet rewrites the wallet file outside the mock database, in the working
    // directory; remove it afterwards.
    const std::string file = "wallet_pq_locked.dat";
    struct RemoveFile {
        std::string name;
        ~RemoveFile() { fs::remove(name); fs::remove(name + ".rewrite"); }
    } removeFile{file};
    ScopedFileWallet fileWallet(file);
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    auto first = IssuePq(wallet, account);
    auto seedFp = wallet.GetMnemonicHDChain().value().GetSeedFingerprint();
    auto payment = BuildV7({}, {{70000, first.first.GetPqReceiver().value().commitment}});
    const auto& paid = chain.Mine({payment});
    ASSERT_TRUE(Sync(wallet, payment, &paid));
    chain.Extend(99);

    SecureString passphrase;
    passphrase.reserve(100);
    passphrase = "pq-watch";
    ASSERT_TRUE(wallet.EncryptWallet(passphrase));
    ASSERT_TRUE(wallet.IsLocked());

    wallet.UpdatePqWatchWindow();
    PqKeyOrigin next(seedFp, account, 1);
    EXPECT_EQ(wallet.mapPqKeys.count(next), 0);
    EXPECT_TRUE(wallet.mapPqPendingWatch.empty());
    wallet.recoverLegacyPq = true;
    wallet.UpdatePqWatchWindow();
    // The queue holds the window end and the height of the payment that moved the window.
    auto pending = wallet.mapPqPendingWatch.at(std::make_pair(seedFp, account));
    EXPECT_EQ(pending.first, 2);
    EXPECT_EQ(pending.second, 1);
    EXPECT_FALSE(wallet.nPqRescanHeight.has_value());

    ASSERT_TRUE(wallet.Unlock(passphrase));
    EXPECT_EQ(wallet.mapPqKeys.count(next), 1);
    EXPECT_TRUE(wallet.mapPqPendingWatch.empty());
    // walletpassphrase rescans from there for the payments the locked wallet missed.
    EXPECT_EQ(wallet.nPqRescanHeight, 1);
}

// A wallet transaction spends a PQ coin of a key that the wallet watches only later: when
// the window reaches the key, the funding transaction's credit and the spender's cached
// debit both count the PQ coin.
TEST(WalletPq, NewKeyRefreshesCachedDebit)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    auto first = IssuePq(wallet, account);
    auto seedFp = wallet.GetMnemonicHDChain().value().GetSeedFingerprint();
    CKey key = AddTestCKeyToKeyStore(wallet);
    CScript mine = GetScriptForDestination(key.GetPubKey().GetID());

    // The funding transaction pays a legacy coin and a PQ coin to index 1, which the
    // wallet does not watch yet. The spend of the PQ coin pays change to a legacy key, so
    // the wallet holds it, but its debit does not count the PQ coin yet.
    auto derived = PqDeriveKey(Params().NetworkIDString(), wallet.GetMnemonicSeed().value(),
        PqKeyOrigin(seedFp, account, 1), PqKeyMode::Regular);
    uint256 nextCommitment = std::get<PqKeyRecord>(PqCommitKey(std::get<PqDerivedKey>(derived))).commitment;
    auto funding = BuildV7({}, {{25000, nextCommitment}}, {{40000, mine}});
    const auto& funded = chain.Mine({funding});
    ASSERT_TRUE(Sync(wallet, funding, &funded));
    auto spend = BuildV7({{COutPoint(funding.GetHash(), 1), 25000}}, {}, {{10000, mine}});
    const auto& spent = chain.Mine({spend});
    ASSERT_TRUE(Sync(wallet, spend, &spent));
    EXPECT_EQ(wallet.mapWallet.at(spend.GetHash()).GetDebit(ISMINE_SPENDABLE), 0);
    const auto& wtxFunding = wallet.mapWallet.at(funding.GetHash());
    EXPECT_EQ(wtxFunding.GetCredit(std::nullopt, ISMINE_SPENDABLE), 40000);

    // Replay a receipt under the earlier recovery rules.
    wallet.recoverLegacyPq = true;
    auto payment = BuildV7({}, {{70000, first.first.GetPqReceiver().value().commitment}});
    const auto& paid = chain.Mine({payment});
    ASSERT_TRUE(Sync(wallet, payment, &paid));
    chain.Extend(99);
    wallet.UpdatePqWatchWindow();
    ASSERT_EQ(wallet.mapPqKeys.count(PqKeyOrigin(seedFp, account, 1)), 1);

    EXPECT_EQ(wallet.mapPqCoins.count(COutPoint(funding.GetHash(), 1)), 1);
    EXPECT_EQ(wtxFunding.GetCredit(std::nullopt, ISMINE_SPENDABLE), 65000);
    EXPECT_EQ(wallet.mapWallet.at(spend.GetHash()).GetDebit(ISMINE_SPENDABLE), 25000);
    EXPECT_TRUE(wallet.IsSpent(funding.GetHash(), 1, std::nullopt));
}

// case-208 (nu8-252, nu8-364, nu8-366): the wallet's own PQ spend expires unmined, and
// separately a conflicting spend by another holder of the seed is mined and then dropped.
// Each time the coin returns as spendable, and it is never counted twice.
TEST(WalletPq, ConflictReturnsCoin)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    uint256 commitment = IssuePq(wallet, account).first.GetPqReceiver().value().commitment;
    auto payment = BuildV7({}, {{70000, commitment}});
    const auto& paid = chain.Mine({payment});
    ASSERT_TRUE(Sync(wallet, payment, &paid));
    const COutPoint coin(payment.GetHash(), payment.vout.size());
    const int paidHeight = chainActive.Height();

    // The wallet's own spend, unmined in the mempool, spends the coin.
    auto own = BuildV7({{coin, 70000}}, {{60000, Commitment(3)}});
    AddToMempool(own);
    ASSERT_TRUE(Sync(wallet, own));
    EXPECT_TRUE(wallet.IsSpent(coin.hash, coin.n, std::nullopt));
    EXPECT_TRUE(PqCoins(wallet, account).empty());

    // It expires: it leaves the mempool unmined, and the coin returns.
    RemoveFromMempool(own);
    EXPECT_EQ(wallet.mapWallet.at(own.GetHash()).GetDepthInMainChain(std::nullopt), -1);
    EXPECT_FALSE(wallet.IsSpent(coin.hash, coin.n, std::nullopt));
    EXPECT_EQ(PqCoins(wallet, account).size(), 1);

    // A conflicting spend by another holder of the seed is mined.
    auto other = BuildV7({{coin, 70000}}, {{65000, Commitment(4)}});
    const auto& conflicted = chain.Mine({other});
    ASSERT_TRUE(Sync(wallet, other, &conflicted));
    EXPECT_TRUE(wallet.IsSpent(coin.hash, coin.n, std::nullopt));
    EXPECT_TRUE(PqCoins(wallet, account).empty());
    auto conflicts = wallet.mapWallet.at(own.GetHash()).GetConflicts();
    EXPECT_EQ(conflicts, std::set<uint256>({other.GetHash()}));

    // The block with the conflicting spend leaves the chain: the coin returns once.
    chain.Rewind(paidHeight);
    ASSERT_TRUE(Sync(wallet, other));
    auto coins = PqCoins(wallet, account);
    ASSERT_EQ(coins.size(), 1);
    EXPECT_EQ(coins[0].outpoint, coin);
    EXPECT_EQ(coins[0].value, 70000);
}

// Mixed legacy+PQ v7 coinbase: GetImmatureCredit counts only the legacy coinbase output
// and leaves the PQ output out (wd-8).
TEST(WalletPq, MixedCoinbaseImmatureCredit)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    uint256 commitment = IssuePq(wallet, account).first.GetPqReceiver().value().commitment;
    CKey legacyKey = AddTestCKeyToKeyStore(wallet);
    CScript legacyScript = GetScriptForDestination(legacyKey.GetPubKey().GetID());

    const CAmount legacyVal = 100000;
    const CAmount pqVal = 312400000;
    auto coinbase = BuildV7Coinbase(
        chainActive.Height() + 1, pqVal, commitment, {{legacyVal, legacyScript}});
    const auto& block = chain.Mine({coinbase});
    ASSERT_TRUE(Sync(wallet, coinbase, &block));

    const auto& wtx = wallet.mapWallet.at(coinbase.GetHash());
    EXPECT_EQ(wallet.GetCredit(coinbase, ISMINE_SPENDABLE), legacyVal + pqVal);
    EXPECT_EQ(wallet.GetPqCredit(coinbase), pqVal);
    EXPECT_EQ(wtx.GetImmatureCredit(std::nullopt, false), legacyVal);
    EXPECT_EQ(wtx.GetImmatureCredit(std::nullopt, true), legacyVal);
    EXPECT_EQ(wallet.GetLegacyBalance(ISMINE_SPENDABLE, 0), 0);

    // At depth 100, PQ coinbase is mature for FindSpendableInputs while legacy stays immature.
    chain.Extend(99);
    EXPECT_EQ(wtx.GetDepthInMainChain(std::nullopt), 100);
    EXPECT_EQ(PqCoins(wallet, account, TransparentCoinbasePolicy::Allow).size(), 1);
    EXPECT_EQ(wtx.GetImmatureCredit(std::nullopt, false), legacyVal);
    EXPECT_EQ(wallet.GetLegacyBalance(ISMINE_SPENDABLE, 0), 0);

    // At depth 101, legacy coinbase matures and still excludes the PQ coin.
    chain.Extend(1);
    EXPECT_EQ(wtx.GetImmatureCredit(std::nullopt, false), 0);
    EXPECT_EQ(wallet.GetLegacyBalance(ISMINE_SPENDABLE, 0), legacyVal);
}

// ZTXOSelectorForAddress + FindSpendableInputs privacy policies for PQ-only and
// PQ+Orchard Unified Addresses: ShieldedOnly excludes PQ, ShieldedWithSingleTransparentAddress
// and std::nullopt select only that UA's PQ receiver (never another PQ address in the same
// account), and AnyAddresses selects all PQ addresses of the account.
TEST(WalletPq, SelectorPoliciesForPqUnifiedAddresses)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;

    // Account 0: issue Orchard index 0 first so its PQ UAs are PQ-only ({PQ}).
    auto accountOnly = wallet.GenerateNewUnifiedSpendingKey().second;
    (void) wallet.GenerateUnifiedAddress(accountOnly, {ReceiverType::Orchard});
    auto uaOnly0 = IssuePq(wallet, accountOnly, {ReceiverType::PQ, ReceiverType::Orchard}).first;
    ASSERT_FALSE(uaOnly0.GetOrchardReceiver().has_value());
    ASSERT_TRUE(uaOnly0.GetPqReceiver().has_value());

    // Account 1: fresh account so its PQ UAs are PQ+Orchard ({PQ, Orchard}).
    auto accountPaired = wallet.GenerateNewUnifiedSpendingKey().second;
    auto uaPaired0 = IssuePq(wallet, accountPaired, {ReceiverType::PQ, ReceiverType::Orchard}).first;
    ASSERT_TRUE(uaPaired0.GetOrchardReceiver().has_value());
    ASSERT_TRUE(uaPaired0.GetPqReceiver().has_value());

    // Recover two accounts that issued index one under the earlier draft.
    auto pay0 = BuildV7({}, {
        {50000, uaOnly0.GetPqReceiver().value().commitment},
        {60000, uaPaired0.GetPqReceiver().value().commitment},
    });
    const auto& block0 = chain.Mine({pay0});
    ASSERT_TRUE(Sync(wallet, pay0, &block0));
    chain.Extend(PQ_WATCH_SETTLEMENT_DEPTH - 1);
    wallet.recoverLegacyPq = true;
    wallet.UpdatePqWatchWindow();
    wallet.recoverLegacyPq = false;

    const auto fp = wallet.GetMnemonicHDChain().value().GetSeedFingerprint();
    const PqKeyOrigin only(fp, accountOnly, 1);
    const PqKeyOrigin paired(fp, accountPaired, 1);
    ASSERT_TRUE(wallet.LoadPqIssued(only, PqIssuance(false)));
    ASSERT_TRUE(wallet.LoadPqIssued(paired, PqIssuance(true)));
    // Rebuild receiver-to-account mappings as wallet startup does.
    ASSERT_TRUE(wallet.LoadCaches());
    auto shown = wallet.GenerateUnifiedAddress(accountOnly, {ReceiverType::PQ}, diversifier_index_t(1));
    ASSERT_TRUE(std::holds_alternative<AddressAndIndex>(shown));
    auto uaOnly1 = std::get<AddressAndIndex>(shown).first;
    ASSERT_FALSE(uaOnly1.GetOrchardReceiver().has_value());
    ASSERT_TRUE(uaOnly1.GetPqReceiver().has_value());

    auto uaPaired1 = wallet.GetIssuedPqAddress(paired).value();
    ASSERT_TRUE(uaPaired1.GetOrchardReceiver().has_value());
    ASSERT_TRUE(uaPaired1.GetPqReceiver().has_value());

    // Pay index 1 of both accounts.
    auto pay1 = BuildV7({}, {
        {30000, uaOnly1.GetPqReceiver().value().commitment},
        {40000, uaPaired1.GetPqReceiver().value().commitment},
    });
    const auto& block1 = chain.Mine({pay1});
    ASSERT_TRUE(Sync(wallet, pay1, &block1));

    const COutPoint coinOnly0(pay0.GetHash(), pay0.vout.size() + 0);
    const COutPoint coinPaired0(pay0.GetHash(), pay0.vout.size() + 1);
    const COutPoint coinOnly1(pay1.GetHash(), pay1.vout.size() + 0);
    const COutPoint coinPaired1(pay1.GetHash(), pay1.vout.size() + 1);

    // 1. ShieldedOnly: PQ-only UA returns std::nullopt; PQ+Orchard selects Orchard only (no PQ coins).
    EXPECT_FALSE(wallet.ZTXOSelectorForAddress(
        uaOnly0, true, TransparentCoinbasePolicy::Allow,
        UnifiedAccountSpendingPolicy::ShieldedOnly).has_value());

    auto pairedShielded = wallet.ZTXOSelectorForAddress(
        uaPaired0, true, TransparentCoinbasePolicy::Allow,
        UnifiedAccountSpendingPolicy::ShieldedOnly);
    ASSERT_TRUE(pairedShielded.has_value());
    ASSERT_TRUE(std::holds_alternative<AccountZTXOPattern>(pairedShielded->GetPattern()));
    EXPECT_EQ(std::get<AccountZTXOPattern>(pairedShielded->GetPattern()).GetReceiverTypes(),
              std::set<ReceiverType>({ReceiverType::Orchard}));
    EXPECT_FALSE(pairedShielded->SelectsPq());
    EXPECT_TRUE(pairedShielded->SelectsOrchard());
    EXPECT_TRUE(wallet.FindSpendableInputs(pairedShielded.value(), 0, std::nullopt).pqCoins.empty());

    // 2. ShieldedWithSingleTransparentAddress and std::nullopt: keep UA directly and select
    //    ONLY the coin paying that UA's PQ receiver (never another PQ address of the account).
    for (auto policy : std::vector<std::optional<UnifiedAccountSpendingPolicy>>{
             UnifiedAccountSpendingPolicy::ShieldedWithSingleTransparentAddress,
             std::nullopt}) {
        auto selOnly0 = wallet.ZTXOSelectorForAddress(uaOnly0, true, TransparentCoinbasePolicy::Allow, policy);
        ASSERT_TRUE(selOnly0.has_value());
        ASSERT_TRUE(std::holds_alternative<UnifiedAddress>(selOnly0->GetPattern()));
        EXPECT_TRUE(selOnly0->SelectsPq());
        EXPECT_FALSE(selOnly0->SelectsOrchard());
        auto inputsOnly0 = wallet.FindSpendableInputs(selOnly0.value(), 0, std::nullopt);
        ASSERT_EQ(inputsOnly0.pqCoins.size(), 1);
        EXPECT_EQ(inputsOnly0.pqCoins[0].outpoint, coinOnly0);
        EXPECT_EQ(inputsOnly0.GetPqTotal(), 50000);

        auto selOnly1 = wallet.ZTXOSelectorForAddress(uaOnly1, true, TransparentCoinbasePolicy::Allow, policy);
        ASSERT_TRUE(selOnly1.has_value());
        auto inputsOnly1 = wallet.FindSpendableInputs(selOnly1.value(), 0, std::nullopt);
        ASSERT_EQ(inputsOnly1.pqCoins.size(), 1);
        EXPECT_EQ(inputsOnly1.pqCoins[0].outpoint, coinOnly1);
        EXPECT_EQ(inputsOnly1.GetPqTotal(), 30000);

        auto selPaired0 = wallet.ZTXOSelectorForAddress(uaPaired0, true, TransparentCoinbasePolicy::Allow, policy);
        ASSERT_TRUE(selPaired0.has_value());
        ASSERT_TRUE(std::holds_alternative<UnifiedAddress>(selPaired0->GetPattern()));
        EXPECT_TRUE(selPaired0->SelectsPq());
        EXPECT_TRUE(selPaired0->SelectsOrchard());
        auto inputsPaired0 = wallet.FindSpendableInputs(selPaired0.value(), 0, std::nullopt);
        ASSERT_EQ(inputsPaired0.pqCoins.size(), 1);
        EXPECT_EQ(inputsPaired0.pqCoins[0].outpoint, coinPaired0);
        EXPECT_EQ(inputsPaired0.GetPqTotal(), 60000);

        auto selPaired1 = wallet.ZTXOSelectorForAddress(uaPaired1, true, TransparentCoinbasePolicy::Allow, policy);
        ASSERT_TRUE(selPaired1.has_value());
        auto inputsPaired1 = wallet.FindSpendableInputs(selPaired1.value(), 0, std::nullopt);
        ASSERT_EQ(inputsPaired1.pqCoins.size(), 1);
        EXPECT_EQ(inputsPaired1.pqCoins[0].outpoint, coinPaired1);
        EXPECT_EQ(inputsPaired1.GetPqTotal(), 40000);
    }

    // TransparentCoinbasePolicy::Require is allowed for a PQ UA selector since SelectsPq() is true.
    auto reqCoinbase = wallet.ZTXOSelectorForAddress(
        uaOnly0, true, TransparentCoinbasePolicy::Require,
        UnifiedAccountSpendingPolicy::ShieldedWithSingleTransparentAddress);
    ASSERT_TRUE(reqCoinbase.has_value());
    EXPECT_TRUE(reqCoinbase->SelectsPq());
    EXPECT_TRUE(wallet.FindSpendableInputs(reqCoinbase.value(), 0, std::nullopt).pqCoins.empty());

    // 3. AnyAddresses: AccountZTXOPattern selects BOTH PQ addresses of the account.
    auto selOnlyAny = wallet.ZTXOSelectorForAddress(
        uaOnly0, true, TransparentCoinbasePolicy::Allow,
        UnifiedAccountSpendingPolicy::AnyAddresses);
    ASSERT_TRUE(selOnlyAny.has_value());
    ASSERT_TRUE(std::holds_alternative<AccountZTXOPattern>(selOnlyAny->GetPattern()));
    EXPECT_TRUE(selOnlyAny->SelectsPq());
    EXPECT_FALSE(selOnlyAny->SelectsOrchard());
    auto inputsOnlyAny = wallet.FindSpendableInputs(selOnlyAny.value(), 0, std::nullopt);
    EXPECT_EQ(inputsOnlyAny.pqCoins.size(), 2);
    EXPECT_EQ(inputsOnlyAny.GetPqTotal(), 80000);

    auto selPairedAny = wallet.ZTXOSelectorForAddress(
        uaPaired0, true, TransparentCoinbasePolicy::Allow,
        UnifiedAccountSpendingPolicy::AnyAddresses);
    ASSERT_TRUE(selPairedAny.has_value());
    ASSERT_TRUE(std::holds_alternative<AccountZTXOPattern>(selPairedAny->GetPattern()));
    EXPECT_TRUE(selPairedAny->SelectsPq());
    EXPECT_TRUE(selPairedAny->SelectsOrchard());
    auto inputsPairedAny = wallet.FindSpendableInputs(selPairedAny.value(), 0, std::nullopt);
    EXPECT_EQ(inputsPairedAny.pqCoins.size(), 2);
    EXPECT_EQ(inputsPairedAny.GetPqTotal(), 100000);
}

// Watch-window edge cases:
// - maxDepth == 0 (missing index 0) sets rescanHeight = 0 instead of chainActive.Height() + 1;
// - queued rescanHeight is lowered even when windowEnd is unchanged;
// - DerivePqWatchKeys returns false on derivation error (does not set nPqRescanHeight);
// - RescanForPqWatchKeys handles an empty chain and pruned blocks without asserting or throwing.
TEST(WalletPq, WatchWindowEdgeCases)
{
    RegtestNU8 regtest;
    const std::string file = "wallet_pq_edge_cases.dat";
    struct RemoveFile {
        std::string name;
        ~RemoveFile() { fs::remove(name); fs::remove(name + ".rewrite"); }
    } removeFile{file};
    ScopedFileWallet fileWallet(file);
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;

    auto seedFp = wallet.GetMnemonicHDChain().value().GetSeedFingerprint();
    wallet.recoverLegacyPq = true;
    // Account 0: simulate a missing index 0 (e.g. salvaged pqaccount without pqkey 0).
    auto accountMissing0 = wallet.GenerateNewUnifiedSpendingKey().second;
    wallet.mapPqAccounts[std::make_pair(seedFp, accountMissing0)] = PqAccount(PqKeyMode::Regular);

    // Account 1: normal account with index 0 issued.
    auto account1 = wallet.GenerateNewUnifiedSpendingKey().second;
    auto ua1 = IssuePq(wallet, account1);
    uint256 c0 = ua1.first.GetPqReceiver().value().commitment;

    // Mine an earlier payment block (which we will sync later) and a later payment block,
    // then advance until the later payment reaches depth 100.
    chain.Extend(9);
    auto earlierPay = BuildV7({}, {{15000, c0}});
    const auto& earlierBlock = chain.Mine({earlierPay});
    const int earlierHeight = chainActive.Height();
    chain.Extend(38);
    auto laterPay = BuildV7({}, {{70000, c0}});
    const auto& laterBlock = chain.Mine({laterPay});
    const int laterHeight = chainActive.Height();
    ASSERT_TRUE(Sync(wallet, laterPay, &laterBlock));
    chain.Extend(99); // laterPay has depth 100

    SecureString passphrase;
    passphrase.reserve(100);
    passphrase = "pq-edge";
    ASSERT_TRUE(wallet.EncryptWallet(passphrase));
    ASSERT_TRUE(wallet.IsLocked());

    // 1. maxDepth == 0 produces rescanHeight == 0 (not chainActive.Height() + 1).
    //    Account 1 queues (windowEnd = 2, rescanHeight = laterHeight).
    wallet.UpdatePqWatchWindow();
    auto pending0 = wallet.mapPqPendingWatch.at(std::make_pair(seedFp, accountMissing0));
    EXPECT_EQ(pending0.first, 1);
    EXPECT_EQ(pending0.second, 0);
    auto pending1 = wallet.mapPqPendingWatch.at(std::make_pair(seedFp, account1));
    EXPECT_EQ(pending1.first, 2);
    EXPECT_EQ(pending1.second, laterHeight);

    // 2. Discovering a deeper payment for the same windowEnd = 2 lowers pending rescanHeight.
    ASSERT_TRUE(Sync(wallet, earlierPay, &earlierBlock));
    wallet.UpdatePqWatchWindow();
    pending1 = wallet.mapPqPendingWatch.at(std::make_pair(seedFp, account1));
    EXPECT_EQ(pending1.first, 2);
    EXPECT_EQ(pending1.second, earlierHeight);

    // 3. An unknown key mode prevents derivation. Unlock must preserve both pending windows.
    auto& mode0 = wallet.mapPqAccounts.at(std::make_pair(seedFp, accountMissing0)).mode;
    auto& mode1 = wallet.mapPqAccounts.at(std::make_pair(seedFp, account1)).mode;
    mode0 = mode1 = static_cast<PqKeyMode>(2);
    ASSERT_TRUE(wallet.Unlock(passphrase));
    mode0 = mode1 = PqKeyMode::Regular;
    EXPECT_FALSE(wallet.nPqRescanHeight.has_value());
    EXPECT_EQ(wallet.mapPqKeys.count(PqKeyOrigin(seedFp, accountMissing0, 0)), 0);
    EXPECT_EQ(wallet.mapPqKeys.count(PqKeyOrigin(seedFp, account1, 1)), 0);
    EXPECT_EQ(wallet.mapPqPendingWatch.size(), 2);

    // 4. Re-lock and unlock with valid modes: now derivation succeeds and sets nPqRescanHeight = 0.
    ASSERT_TRUE(wallet.Lock());
    ASSERT_TRUE(wallet.Unlock(passphrase));
    EXPECT_EQ(wallet.mapPqKeys.count(PqKeyOrigin(seedFp, accountMissing0, 0)), 1);
    EXPECT_EQ(wallet.mapPqKeys.count(PqKeyOrigin(seedFp, account1, 1)), 1);
    EXPECT_TRUE(wallet.mapPqPendingWatch.empty());
    ASSERT_TRUE(wallet.nPqRescanHeight.has_value());
    EXPECT_EQ(wallet.nPqRescanHeight.value(), 0);

    // 5. RescanForPqWatchKeys on an empty chain must return without asserting and keep nPqRescanHeight.
    CBlockIndex* savedTip = chainActive.Tip();
    chainActive.SetTip(nullptr);
    wallet.RescanForPqWatchKeys();
    EXPECT_EQ(wallet.nPqRescanHeight, 0);
    chainActive.SetTip(savedTip);

    // 6. RescanForPqWatchKeys when blocks lack BLOCK_HAVE_DATA (pruned) must warn and return
    //    without throwing, preserving nPqRescanHeight.
    EXPECT_NO_THROW(wallet.RescanForPqWatchKeys());
    EXPECT_EQ(wallet.nPqRescanHeight, 0);
}

// Lane im-wallet-5: the wallet RPCs show PQ funds under "pq" (wd-8), and every existing
// field keeps its meaning (D-7).

UniValue getbalance(const UniValue& params, bool fHelp);
UniValue gettransaction(const UniValue& params, bool fHelp);
UniValue listunspent(const UniValue& params, bool fHelp);
UniValue z_getbalanceforaccount(const UniValue& params, bool fHelp);
UniValue z_gettotalbalance(const UniValue& params, bool fHelp);
UniValue z_listunspent(const UniValue& params, bool fHelp);
UniValue z_viewtransaction(const UniValue& params, bool fHelp);
UniValue z_exportviewingkey(const UniValue& params, bool fHelp);
UniValue z_importviewingkey(const UniValue& params, bool fHelp);
UniValue z_validateaddress(const UniValue& params, bool fHelp);

namespace {

/** Makes `wallet` the wallet that the RPC methods use, for the scope of the object. */
class ScopedRpcWallet {
    CWallet* previous;
public:
    explicit ScopedRpcWallet(CWallet& wallet) : previous(pwalletMain) { pwalletMain = &wallet; }
    ~ScopedRpcWallet() { pwalletMain = previous; }
    ScopedRpcWallet(const ScopedRpcWallet&) = delete;
    ScopedRpcWallet& operator=(const ScopedRpcWallet&) = delete;
};

UniValue RpcParams(std::initializer_list<UniValue> values)
{
    UniValue params(UniValue::VARR);
    for (const auto& value : values) params.push_back(value);
    return params;
}

std::string RpcError(std::function<UniValue()> call)
{
    try {
        call();
    } catch (const UniValue& error) {
        return find_value(error, "message").get_str();
    }
    return "";
}

/** The entries of `entries` whose "pool" is "pq". */
std::vector<UniValue> PqEntries(const UniValue& entries)
{
    std::vector<UniValue> out;
    for (const auto& entry : entries.getValues()) {
        if (entry["pool"].isStr() && entry["pool"].get_str() == "pq") out.push_back(entry);
    }
    return out;
}

} // namespace

TEST(WalletPqRpc, HistoricalSpendMarksOnlyItsOwnAccountChange)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;
    ScopedRpcWallet rpcWallet(wallet);

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    auto other = wallet.GenerateNewUnifiedSpendingKey().second;
    auto zero = IssuePq(wallet, account).first.GetPqReceiver().value().commitment;
    auto recipient = IssuePq(wallet, other).first.GetPqReceiver().value().commitment;
    auto seed = wallet.GetMnemonicSeed().value();
    PqKeyOrigin old(wallet.GetMnemonicHDChain().value().GetSeedFingerprint(), account, 1);
    auto key = PqDeriveKey(Params().NetworkIDString(), seed, old, PqKeyMode::Regular);
    ASSERT_TRUE(std::holds_alternative<PqDerivedKey>(key));
    auto added = wallet.AddPqKey(std::get<PqDerivedKey>(key));
    ASSERT_TRUE(std::holds_alternative<PqKeyRecord>(added));
    auto funding = BuildV7({}, {{70000, std::get<PqKeyRecord>(added).commitment}});
    const auto& paid = chain.Mine({funding});
    ASSERT_TRUE(Sync(wallet, funding, &paid));
    auto spend = BuildV7({{COutPoint(funding.GetHash(), 0), 70000}}, {{40000, recipient}, {20000, zero}});
    const auto& spent = chain.Mine({spend});
    ASSERT_TRUE(Sync(wallet, spend, &spent));

    auto coins = PqEntries(z_listunspent(RpcParams({}), false));
    ASSERT_EQ(coins.size(), 2);
    for (const auto& coin : coins) {
        EXPECT_EQ(coin["change"].get_bool(), coin["account"].get_int() == static_cast<int>(account));
    }
}

// case-210 (nu8-367): the balance RPCs put PQ coins under "pq" only. "transparent",
// "private", "total" and getbalance keep counting legacy coins, and a wallet without PQ
// keys keeps today's output.
TEST(WalletPqRpc, BalancesSplitPq)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;
    ScopedRpcWallet rpcWallet(wallet);

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    auto legacyKey = wallet.GenerateNewKey(true).GetID();
    CScript legacyScript = GetScriptForDestination(legacyKey);

    // A wallet without PQ keys: no "pq" field and no "pq" pool.
    auto legacyOnly = BuildV7({}, {}, {{20000, legacyScript}});
    const auto& legacyBlock = chain.Mine({legacyOnly});
    ASSERT_TRUE(Sync(wallet, legacyOnly, &legacyBlock));
    auto total = z_gettotalbalance(RpcParams({}), false);
    EXPECT_EQ(total.getKeys(), std::vector<std::string>({"transparent", "private", "total"}));
    EXPECT_EQ(total["transparent"].get_str(), FormatMoney(20000));
    EXPECT_TRUE(z_getbalanceforaccount(RpcParams({(int)account}), false)["pools"].getKeys().empty());

    // A PQ payment and a legacy payment in one transaction.
    auto ua = IssuePq(wallet, account).first;
    uint256 commitment = ua.GetPqReceiver().value().commitment;
    auto payment = BuildV7({}, {{70000, commitment}, {9000, Commitment(5)}}, {{30000, legacyScript}});
    const auto& paid = chain.Mine({payment});
    ASSERT_TRUE(Sync(wallet, payment, &paid));

    auto pools = z_getbalanceforaccount(RpcParams({(int)account}), false)["pools"];
    EXPECT_EQ(pools.getKeys(), std::vector<std::string>({"pq"}));
    EXPECT_EQ(pools["pq"]["valueZat"].get_int64(), 70000);
    // minconf 3 leaves the coin out, and a zero balance hides the pool.
    EXPECT_FALSE(z_getbalanceforaccount(RpcParams({(int)account, 3}), false)["pools"].exists("pq"));

    total = z_gettotalbalance(RpcParams({}), false);
    EXPECT_EQ(total.getKeys(), std::vector<std::string>({"transparent", "private", "total", "pq"}));
    EXPECT_EQ(total["transparent"].get_str(), FormatMoney(50000));
    EXPECT_EQ(total["private"].get_str(), FormatMoney(0));
    EXPECT_EQ(total["total"].get_str(), FormatMoney(50000));
    EXPECT_EQ(total["pq"].get_str(), FormatMoney(70000));
    EXPECT_EQ(z_gettotalbalance(RpcParams({3}), false)["pq"].get_str(), FormatMoney(0));
    // Both RPCs leave a locked PQ coin out.
    COutPoint locked(payment.GetHash(), payment.vout.size());
    wallet.LockCoin(locked);
    EXPECT_EQ(z_gettotalbalance(RpcParams({}), false)["pq"].get_str(), FormatMoney(0));
    EXPECT_FALSE(z_getbalanceforaccount(RpcParams({(int)account}), false)["pools"].exists("pq"));
    wallet.UnlockCoin(locked);

    // getbalance stays legacy-only (wd-8).
    EXPECT_EQ(getbalance(RpcParams({"*", 0, false, true}), false).get_int64(), 50000);

    // The spend of the PQ coin leaves the legacy totals unchanged.
    auto spend = BuildV7({{COutPoint(payment.GetHash(), payment.vout.size()), 70000}}, {{60000, Commitment(6)}});
    const auto& spent = chain.Mine({spend});
    ASSERT_TRUE(Sync(wallet, spend, &spent));
    EXPECT_FALSE(z_getbalanceforaccount(RpcParams({(int)account}), false)["pools"].exists("pq"));
    total = z_gettotalbalance(RpcParams({}), false);
    EXPECT_EQ(total["pq"].get_str(), FormatMoney(0));
    EXPECT_EQ(total["transparent"].get_str(), FormatMoney(50000));
}

// case-210 (nu8-367): z_listunspent lists PQ coins with pool "pq", the PQ address and the
// outpoint index n + j; z_viewtransaction lists PQ spends and outputs; gettransaction adds
// "pqdetails". listunspent and "details" stay legacy-only.
TEST(WalletPqRpc, ViewTransactionListsPq)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;
    ScopedRpcWallet rpcWallet(wallet);
    KeyIO keyIO(Params());

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    auto ua = IssuePq(wallet, account).first;
    const std::string address = keyIO.EncodePaymentAddress(ua);
    uint256 commitment = ua.GetPqReceiver().value().commitment;
    CScript legacyScript = GetScriptForDestination(wallet.GenerateNewKey(true).GetID());

    // The payment: one legacy output to the wallet, then a foreign PQ output and the
    // wallet's PQ output at outpoint index 1 + 1.
    auto payment = BuildV7({}, {{9000, Commitment(7)}, {70000, commitment}}, {{30000, legacyScript}});
    const auto& paid = chain.Mine({payment});
    ASSERT_TRUE(Sync(wallet, payment, &paid));
    const COutPoint coin(payment.GetHash(), 2);

    auto unspent = PqEntries(z_listunspent(RpcParams({}), false));
    ASSERT_EQ(unspent.size(), 1);
    EXPECT_EQ(unspent[0]["txid"].get_str(), coin.hash.GetHex());
    EXPECT_EQ(unspent[0]["outindex"].get_int(), 2);
    EXPECT_EQ(unspent[0]["confirmations"].get_int(), 1);
    EXPECT_TRUE(unspent[0]["spendable"].get_bool());
    EXPECT_EQ(unspent[0]["account"].get_int(), (int)account);
    EXPECT_EQ(unspent[0]["address"].get_str(), address);
    EXPECT_EQ(unspent[0]["amount"].getValStr(), ValueFromAmount(70000).getValStr());
    EXPECT_FALSE(unspent[0]["change"].get_bool());
    EXPECT_FALSE(unspent[0].exists("memo"));
    // An address filter selects the coin by its PQ receiver.
    EXPECT_EQ(PqEntries(z_listunspent(RpcParams({1, 9999999, false, RpcParams({address})}), false)).size(), 1);
    auto other = IssuePq(wallet, wallet.GenerateNewUnifiedSpendingKey().second).first;
    EXPECT_TRUE(PqEntries(z_listunspent(
        RpcParams({1, 9999999, false, RpcParams({keyIO.EncodePaymentAddress(other)})}), false)).empty());
    EXPECT_TRUE(PqEntries(z_listunspent(RpcParams({2}), false)).empty());
    // listunspent lists only the legacy coin.
    auto legacy = listunspent(RpcParams({}), false);
    ASSERT_EQ(legacy.size(), 1);
    EXPECT_EQ(legacy[0]["vout"].get_int(), 0);

    // The payment's views: no PQ spend, one PQ output of the wallet.
    auto view = z_viewtransaction(RpcParams({payment.GetHash().GetHex()}), false);
    EXPECT_TRUE(PqEntries(view["spends"]).empty());
    auto outputs = PqEntries(view["outputs"]);
    ASSERT_EQ(outputs.size(), 1);
    EXPECT_EQ(outputs[0]["output"].get_int(), 2);
    EXPECT_FALSE(outputs[0]["outgoing"].get_bool());
    EXPECT_EQ(outputs[0]["address"].get_str(), address);
    EXPECT_EQ(outputs[0]["valueZat"].get_int64(), 70000);
    auto received = gettransaction(RpcParams({payment.GetHash().GetHex()}), false);
    ASSERT_EQ(received["details"].size(), 1);
    EXPECT_EQ(received["details"][0]["vout"].get_int(), 0);
    ASSERT_EQ(received["pqdetails"].size(), 1);
    EXPECT_EQ(received["pqdetails"][0]["category"].get_str(), "receive");
    EXPECT_EQ(received["pqdetails"][0]["amountZat"].get_int64(), 70000);
    EXPECT_EQ(received["pqdetails"][0]["vout"].get_int(), 2);
    EXPECT_EQ(received["pqdetails"][0]["address"].get_str(), address);
    EXPECT_EQ(received.getKeys().back(), "pqdetails");

    // The spend pays a foreign key and returns change to the same key.
    auto spend = BuildV7({{coin, 70000}}, {{40000, Commitment(8)}, {20000, commitment}});
    const auto& spent = chain.Mine({spend});
    ASSERT_TRUE(Sync(wallet, spend, &spent));

    view = z_viewtransaction(RpcParams({spend.GetHash().GetHex()}), false);
    auto spends = PqEntries(view["spends"]);
    ASSERT_EQ(spends.size(), 1);
    EXPECT_EQ(spends[0]["spend"].get_int(), 0);
    EXPECT_EQ(spends[0]["txidPrev"].get_str(), coin.hash.GetHex());
    EXPECT_EQ(spends[0]["outputPrev"].get_int(), 2);
    EXPECT_EQ(spends[0]["address"].get_str(), address);
    EXPECT_EQ(spends[0]["valueZat"].get_int64(), 70000);
    outputs = PqEntries(view["outputs"]);
    ASSERT_EQ(outputs.size(), 2);
    EXPECT_EQ(outputs[0]["output"].get_int(), 0);
    EXPECT_TRUE(outputs[0]["outgoing"].get_bool());
    EXPECT_EQ(outputs[0]["valueZat"].get_int64(), 40000);
    EXPECT_EQ(outputs[1]["output"].get_int(), 1);
    EXPECT_FALSE(outputs[1]["outgoing"].get_bool());
    EXPECT_EQ(outputs[1]["address"].get_str(), address);

    auto sent = gettransaction(RpcParams({spend.GetHash().GetHex()}), false);
    EXPECT_TRUE(sent["details"].empty());
    ASSERT_EQ(sent["pqdetails"].size(), 2);
    EXPECT_EQ(sent["pqdetails"][0]["category"].get_str(), "send");
    EXPECT_EQ(sent["pqdetails"][0]["amountZat"].get_int64(), -40000);
    EXPECT_EQ(sent["pqdetails"][0]["vout"].get_int(), 0);
    EXPECT_EQ(sent["pqdetails"][1]["category"].get_str(), "receive");
    EXPECT_EQ(sent["pqdetails"][1]["amountZat"].get_int64(), 20000);

    unspent = PqEntries(z_listunspent(RpcParams({}), false));
    ASSERT_EQ(unspent.size(), 1);
    EXPECT_EQ(unspent[0]["txid"].get_str(), spend.GetHash().GetHex());
    EXPECT_EQ(unspent[0]["outindex"].get_int(), 1);
    EXPECT_TRUE(unspent[0]["change"].get_bool());

    // A transaction without PQ inputs or outputs keeps today's fields.
    auto legacyOnly = BuildV7({}, {}, {{10000, legacyScript}});
    const auto& legacyBlock = chain.Mine({legacyOnly});
    ASSERT_TRUE(Sync(wallet, legacyOnly, &legacyBlock));
    EXPECT_FALSE(gettransaction(RpcParams({legacyOnly.GetHash().GetHex()}), false).exists("pqdetails"));
    EXPECT_TRUE(PqEntries(z_viewtransaction(RpcParams({legacyOnly.GetHash().GetHex()}), false)["outputs"]).empty());
}

// case-215 (nu8-243, nu8-245 to nu8-247, wd-15): z_exportviewingkey returns the account's
// Revision 0 UFVK for a PQ address, and it holds no PQ item. z_importviewingkey refuses
// it and names its revision.
TEST(WalletPqRpc, ExportedUfvkHasNoPq)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;
    ScopedRpcWallet rpcWallet(wallet);
    KeyIO keyIO(Params());

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    auto orchard = std::get<AddressAndIndex>(wallet.GenerateUnifiedAddress(account, {ReceiverType::Orchard})).first;
    auto pq = IssuePq(wallet, account, {ReceiverType::PQ, ReceiverType::Orchard}).first;
    ASSERT_TRUE(pq.GetPqReceiver().has_value());

    auto exported = z_exportviewingkey(RpcParams({keyIO.EncodePaymentAddress(pq)}), false).get_str();
    EXPECT_EQ(exported, z_exportviewingkey(RpcParams({keyIO.EncodePaymentAddress(orchard)}), false).get_str());
    auto info = libzcash::InspectUnifiedViewingKey(exported, Params());
    ASSERT_TRUE(info.has_value());
    EXPECT_TRUE(info.value().isFull);
    EXPECT_EQ(info.value().revision, 0);
    EXPECT_FALSE(info.value().hasPqItem);
    ASSERT_TRUE(UnifiedFullViewingKey::Decode(exported, Params()).has_value());

    EXPECT_EQ(
        RpcError([&]() { return z_importviewingkey(RpcParams({exported, "no"}), false); }),
        "Unified full viewing key import is not yet supported (ZIP 316 Revision 0 key).");
    EXPECT_EQ(
        RpcError([&]() { return z_importviewingkey(RpcParams({"not a key", "no"}), false); }),
        "Invalid viewing key");
}

// A PQ coinbase matures at 100 confirmations across every balance/listing RPC and
// gettransaction (top-level amount and pqdetails), while legacy coinbase outputs stay
// gated on 101 confirmations (GetBlocksToMaturity == 0).
TEST(WalletPqRpc, CoinbaseMaturity)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;
    ScopedRpcWallet rpcWallet(wallet);
    KeyIO keyIO(Params());

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    auto ua = IssuePq(wallet, account).first;
    const std::string pqAddr = keyIO.EncodePaymentAddress(ua);
    uint256 commitment = ua.GetPqReceiver().value().commitment;
    CScript legacyScript = GetScriptForDestination(wallet.GenerateNewKey(true).GetID());

    // Mine an empty block so height 1 exists before the coinbases (for asOfHeight queries).
    chain.Extend(1);
    constexpr CAmount PQ_REWARD = 312500000;
    constexpr CAmount LEGACY_REWARD = 50000000;
    const int cbHeight = chainActive.Height() + 1;
    auto pqCoinbase = BuildV7Coinbase(cbHeight, PQ_REWARD, commitment);
    const auto& cbBlock = chain.Mine({pqCoinbase});
    ASSERT_TRUE(Sync(wallet, pqCoinbase, &cbBlock));

    // Depth 99: immature everywhere.
    chain.Extend(98);
    ASSERT_EQ(wallet.mapWallet.at(pqCoinbase.GetHash()).GetDepthInMainChain(std::nullopt), 99);
    EXPECT_EQ(z_gettotalbalance(RpcParams({}), false)["pq"].get_str(), FormatMoney(0));
    EXPECT_FALSE(z_getbalanceforaccount(RpcParams({(int)account}), false)["pools"].exists("pq"));
    EXPECT_TRUE(PqEntries(z_listunspent(RpcParams({}), false)).empty());
    auto tx99 = gettransaction(RpcParams({pqCoinbase.GetHash().GetHex()}), false);
    EXPECT_EQ(tx99["amountZat"].get_int64(), 0);
    EXPECT_EQ(tx99["amount"].getValStr(), ValueFromAmount(0).getValStr());
    ASSERT_EQ(tx99["pqdetails"].size(), 1);
    EXPECT_EQ(tx99["pqdetails"][0]["category"].get_str(), "immature");
    EXPECT_EQ(tx99["pqdetails"][0]["amountZat"].get_int64(), PQ_REWARD);

    // Depth 100: mature in all RPCs including gettransaction's top-level amount.
    chain.Extend(1);
    ASSERT_EQ(wallet.mapWallet.at(pqCoinbase.GetHash()).GetDepthInMainChain(std::nullopt), 100);
    EXPECT_EQ(wallet.mapWallet.at(pqCoinbase.GetHash()).GetCredit(std::nullopt, ISMINE_WATCH_ONLY), 0);
    EXPECT_EQ(z_gettotalbalance(RpcParams({}), false)["pq"].get_str(), FormatMoney(PQ_REWARD));
    EXPECT_EQ(z_getbalanceforaccount(RpcParams({(int)account}), false)["pools"]["pq"]["valueZat"].get_int64(), PQ_REWARD);
    auto unspent100 = PqEntries(z_listunspent(RpcParams({}), false));
    ASSERT_EQ(unspent100.size(), 1);
    EXPECT_EQ(unspent100[0]["confirmations"].get_int(), 100);
    EXPECT_EQ(unspent100[0]["outindex"].get_int(), (int)pqCoinbase.vout.size());
    auto tx100 = gettransaction(RpcParams({pqCoinbase.GetHash().GetHex()}), false);
    EXPECT_EQ(tx100["amountZat"].get_int64(), PQ_REWARD);
    EXPECT_EQ(tx100["amount"].getValStr(), ValueFromAmount(PQ_REWARD).getValStr());
    ASSERT_EQ(tx100["pqdetails"].size(), 1);
    EXPECT_EQ(tx100["pqdetails"][0]["category"].get_str(), "generate");
    EXPECT_EQ(tx100["pqdetails"][0]["amountZat"].get_int64(), PQ_REWARD);

    // Depth 101: remains consistent.
    chain.Extend(1);
    ASSERT_EQ(wallet.mapWallet.at(pqCoinbase.GetHash()).GetDepthInMainChain(std::nullopt), 101);
    EXPECT_EQ(z_gettotalbalance(RpcParams({}), false)["pq"].get_str(), FormatMoney(PQ_REWARD));
    EXPECT_EQ(z_getbalanceforaccount(RpcParams({(int)account}), false)["pools"]["pq"]["valueZat"].get_int64(), PQ_REWARD);
    auto unspent101 = PqEntries(z_listunspent(RpcParams({}), false));
    ASSERT_EQ(unspent101.size(), 1);
    EXPECT_EQ(unspent101[0]["confirmations"].get_int(), 101);
    auto tx101 = gettransaction(RpcParams({pqCoinbase.GetHash().GetHex()}), false);
    EXPECT_EQ(tx101["amountZat"].get_int64(), PQ_REWARD);
    ASSERT_EQ(tx101["pqdetails"].size(), 1);
    EXPECT_EQ(tx101["pqdetails"][0]["category"].get_str(), "generate");

    // Historical asOfHeight queries reproduce depth 99, depth 100, and pre-coinbase orphan views.
    EXPECT_FALSE(z_getbalanceforaccount(RpcParams({(int)account, 1, cbHeight + 98}), false)["pools"].exists("pq"));
    EXPECT_EQ(z_getbalanceforaccount(RpcParams({(int)account, 1, cbHeight + 99}), false)["pools"]["pq"]["valueZat"].get_int64(), PQ_REWARD);
    EXPECT_TRUE(PqEntries(z_listunspent(RpcParams({1, 9999999, false, RpcParams({pqAddr}), cbHeight + 98}), false)).empty());
    auto unspentAsOf100 = PqEntries(z_listunspent(RpcParams({1, 9999999, false, RpcParams({pqAddr}), cbHeight + 99}), false));
    ASSERT_EQ(unspentAsOf100.size(), 1);
    EXPECT_EQ(unspentAsOf100[0]["confirmations"].get_int(), 100);
    auto txAsOf99 = gettransaction(RpcParams({pqCoinbase.GetHash().GetHex(), false, false, cbHeight + 98}), false);
    EXPECT_EQ(txAsOf99["amountZat"].get_int64(), 0);
    EXPECT_EQ(txAsOf99["pqdetails"][0]["category"].get_str(), "immature");
    auto txAsOf100 = gettransaction(RpcParams({pqCoinbase.GetHash().GetHex(), false, false, cbHeight + 99}), false);
    EXPECT_EQ(txAsOf100["amountZat"].get_int64(), PQ_REWARD);
    EXPECT_EQ(txAsOf100["pqdetails"][0]["category"].get_str(), "generate");
    auto txBefore = gettransaction(RpcParams({pqCoinbase.GetHash().GetHex(), false, false, cbHeight - 1}), false);
    EXPECT_EQ(txBefore["amountZat"].get_int64(), 0);
    ASSERT_EQ(txBefore["pqdetails"].size(), 1);
    EXPECT_EQ(txBefore["pqdetails"][0]["category"].get_str(), "orphan");

    // A mixed coinbase keeps the legacy output gated at 101 confirmations while its PQ
    // output matures at 100 confirmations.
    auto mixedCb = BuildV7Coinbase(chainActive.Height() + 1, PQ_REWARD, commitment, {{LEGACY_REWARD, legacyScript}});
    const auto& mixedBlock = chain.Mine({mixedCb});
    ASSERT_TRUE(Sync(wallet, mixedCb, &mixedBlock));
    chain.Extend(99);
    auto mixed100 = gettransaction(RpcParams({mixedCb.GetHash().GetHex()}), false);
    EXPECT_EQ(mixed100["amountZat"].get_int64(), PQ_REWARD);
    ASSERT_EQ(mixed100["details"].size(), 1);
    EXPECT_EQ(mixed100["details"][0]["category"].get_str(), "immature");
    ASSERT_EQ(mixed100["pqdetails"].size(), 1);
    EXPECT_EQ(mixed100["pqdetails"][0]["category"].get_str(), "generate");
    chain.Extend(1);
    auto mixed101 = gettransaction(RpcParams({mixedCb.GetHash().GetHex()}), false);
    EXPECT_EQ(mixed101["amountZat"].get_int64(), PQ_REWARD + LEGACY_REWARD);
    ASSERT_EQ(mixed101["details"].size(), 1);
    EXPECT_EQ(mixed101["details"][0]["category"].get_str(), "generate");
    ASSERT_EQ(mixed101["pqdetails"].size(), 1);
    EXPECT_EQ(mixed101["pqdetails"][0]["category"].get_str(), "generate");
}

// gettransaction's pqdetails honors includeWatchonly (filter) for outgoing sends and omits
// non-coinbase receives with depth < 0 (matching ListTransactions).
TEST(WalletPqRpc, GetTransactionFilterAndDepth)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;
    ScopedRpcWallet rpcWallet(wallet);

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    uint256 commitment = IssuePq(wallet, account).first.GetPqReceiver().value().commitment;

    // A watch-only legacy input spent to a foreign PQ output: visible in pqdetails only
    // when includeWatchonly=true.
    CKey watchKey = CKey::TestOnlyRandomKey(true);
    CScript watchScript = GetScriptForDestination(watchKey.GetPubKey().GetID());
    ASSERT_TRUE(wallet.AddWatchOnly(watchScript));
    auto watchFunding = BuildV7({}, {}, {{50000, watchScript}});
    const auto& watchFunded = chain.Mine({watchFunding});
    ASSERT_TRUE(Sync(wallet, watchFunding, &watchFunded));

    auto builder = v7_test::new_builder();
    builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
    auto sig = OpTrueScriptSig();
    builder->add_legacy_input(
        RawBytes(watchFunding.GetHash()), 0, {sig.data(), sig.size()}, SEQUENCE_FINAL, 50000);
    builder->add_pq_output(40000, RawBytes(Commitment(9)));
    builder->set_fee(10000);
    auto watchSpend = Parse(builder->build());
    const auto& watchSpent = chain.Mine({watchSpend});
    ASSERT_TRUE(Sync(wallet, watchSpend, &watchSpent));

    auto withoutWatch = gettransaction(RpcParams({watchSpend.GetHash().GetHex(), false}), false);
    EXPECT_FALSE(withoutWatch.exists("fee"));
    EXPECT_TRUE(withoutWatch["details"].empty());
    EXPECT_TRUE(withoutWatch["pqdetails"].empty());

    auto withWatch = gettransaction(RpcParams({watchSpend.GetHash().GetHex(), true}), false);
    EXPECT_TRUE(withWatch.exists("fee"));
    ASSERT_EQ(withWatch["pqdetails"].size(), 1);
    EXPECT_EQ(withWatch["pqdetails"][0]["category"].get_str(), "send");
    EXPECT_EQ(withWatch["pqdetails"][0]["amountZat"].get_int64(), -40000);

    // Non-coinbase PQ receive mined at height H: omitted from pqdetails at asOfHeight < H
    // (depth < 0) and when reorged out.
    auto receive = BuildV7({}, {{70000, commitment}});
    const auto& recBlock = chain.Mine({receive});
    const int recHeight = chainActive.Height();
    ASSERT_TRUE(Sync(wallet, receive, &recBlock));

    auto recBefore = gettransaction(RpcParams({receive.GetHash().GetHex(), false, false, recHeight - 1}), false);
    EXPECT_TRUE(recBefore["pqdetails"].empty());
    auto recAt = gettransaction(RpcParams({receive.GetHash().GetHex(), false, false, recHeight}), false);
    ASSERT_EQ(recAt["pqdetails"].size(), 1);
    EXPECT_EQ(recAt["pqdetails"][0]["category"].get_str(), "receive");

    // Non-coinbase spend paying a foreign PQ address and change to self: at asOfHeight
    // before the spend block (depth < 0), the outgoing "send" stays while the "receive"
    // change output is omitted, matching ListTransactions.
    const COutPoint coin(receive.GetHash(), receive.vout.size());
    auto spend = BuildV7({{coin, 70000}}, {{40000, Commitment(10)}, {20000, commitment}});
    const auto& spendBlock = chain.Mine({spend});
    const int spendHeight = chainActive.Height();
    ASSERT_TRUE(Sync(wallet, spend, &spendBlock));

    auto spendBefore = gettransaction(RpcParams({spend.GetHash().GetHex(), false, false, spendHeight - 1}), false);
    ASSERT_EQ(spendBefore["pqdetails"].size(), 1);
    EXPECT_EQ(spendBefore["pqdetails"][0]["category"].get_str(), "send");
    EXPECT_EQ(spendBefore["pqdetails"][0]["amountZat"].get_int64(), -40000);

    auto spendAt = gettransaction(RpcParams({spend.GetHash().GetHex(), false, false, spendHeight}), false);
    ASSERT_EQ(spendAt["pqdetails"].size(), 2);
    EXPECT_EQ(spendAt["pqdetails"][0]["category"].get_str(), "send");
    EXPECT_EQ(spendAt["pqdetails"][1]["category"].get_str(), "receive");

    // Reorg out the receive block: depth < 0 omits the non-coinbase receive.
    chain.Rewind(recHeight - 1);
    EXPECT_TRUE(gettransaction(RpcParams({receive.GetHash().GetHex()}), false)["pqdetails"].empty());
}

// z_listunspent rejects a foreign PQ address in its address filter when includeWatchonly
// is false, and allows it when includeWatchonly is true.
TEST(WalletPqRpc, ListUnspentForeignPqFilter)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;
    ScopedRpcWallet rpcWallet(wallet);
    KeyIO keyIO(Params());

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    auto ownPqUa = IssuePq(wallet, account).first;
    const std::string ownPqAddr = keyIO.EncodePaymentAddress(ownPqUa);

    auto payment = BuildV7({}, {{50000, ownPqUa.GetPqReceiver().value().commitment}});
    const auto& paid = chain.Mine({payment});
    ASSERT_TRUE(Sync(wallet, payment, &paid));

    // A foreign PQ-only Unified Address.
    UnifiedAddress foreignPqUa;
    foreignPqUa.SetRevision(UnifiedAddressRevision::R2);
    ASSERT_TRUE(foreignPqUa.AddReceiver(PqTransparentReceiver(PQ_SCHEME_BONSAI, Commitment(11))));
    const std::string foreignPqAddr = keyIO.EncodePaymentAddress(foreignPqUa);

    // A Unified Address combining the wallet's own Orchard receiver with a foreign PQ receiver.
    auto ownOrchardUa = std::get<AddressAndIndex>(
        wallet.GenerateUnifiedAddress(account, {ReceiverType::Orchard})).first;
    UnifiedAddress mixedUa;
    mixedUa.SetRevision(UnifiedAddressRevision::R2);
    ASSERT_TRUE(mixedUa.AddReceiver(ownOrchardUa.GetOrchardReceiver().value()));
    ASSERT_TRUE(mixedUa.AddReceiver(PqTransparentReceiver(PQ_SCHEME_BONSAI, Commitment(12))));
    const std::string mixedAddr = keyIO.EncodePaymentAddress(mixedUa);

    const std::string expectedErr = "Invalid parameter, spending key for an address does not belong to the wallet.";
    EXPECT_EQ(
        RpcError([&]() { return z_listunspent(RpcParams({1, 9999999, false, RpcParams({foreignPqAddr})}), false); }),
        expectedErr);
    EXPECT_EQ(
        RpcError([&]() { return z_listunspent(RpcParams({1, 9999999, false, RpcParams({mixedAddr})}), false); }),
        expectedErr);

    // includeWatchonly=true accepts the foreign PQ filter and returns no coins.
    EXPECT_TRUE(PqEntries(
        z_listunspent(RpcParams({1, 9999999, true, RpcParams({foreignPqAddr})}), false)).empty());

    // The wallet's own PQ address is accepted with includeWatchonly=false.
    EXPECT_EQ(PqEntries(
        z_listunspent(RpcParams({1, 9999999, false, RpcParams({ownPqAddr})}), false)).size(), 1);
}

// z_getbalanceforaccount isolates PQ balances per account via GetUnspentPqCoins; locked
// PQ coins stay listed in z_listunspent while omitted from balance RPCs; asOfHeight
// queries reflect historical PQ receives and spends.
TEST(WalletPqRpc, MultiAccountLockedAndAsOfHeight)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    FakeChain chain;
    ScopedRpcWallet rpcWallet(wallet);
    KeyIO keyIO(Params());

    auto accountA = wallet.GenerateNewUnifiedSpendingKey().second;
    auto accountB = wallet.GenerateNewUnifiedSpendingKey().second;
    auto uaA = IssuePq(wallet, accountA).first;
    auto uaB = IssuePq(wallet, accountB).first;
    const std::string addrA = keyIO.EncodePaymentAddress(uaA);
    const std::string addrB = keyIO.EncodePaymentAddress(uaB);

    auto txA = BuildV7({}, {{30000, uaA.GetPqReceiver().value().commitment}});
    const auto& blockA = chain.Mine({txA});
    const int heightA = chainActive.Height();
    ASSERT_TRUE(Sync(wallet, txA, &blockA));
    const COutPoint coinA(txA.GetHash(), txA.vout.size());

    auto txB = BuildV7({}, {{45000, uaB.GetPqReceiver().value().commitment}});
    const auto& blockB = chain.Mine({txB});
    const int heightB = chainActive.Height();
    ASSERT_TRUE(Sync(wallet, txB, &blockB));

    // Each account sees only its own PQ coins; z_gettotalbalance sums both.
    EXPECT_EQ(z_getbalanceforaccount(RpcParams({(int)accountA}), false)["pools"]["pq"]["valueZat"].get_int64(), 30000);
    EXPECT_EQ(z_getbalanceforaccount(RpcParams({(int)accountB}), false)["pools"]["pq"]["valueZat"].get_int64(), 45000);
    EXPECT_EQ(z_gettotalbalance(RpcParams({}), false)["pq"].get_str(), FormatMoney(75000));

    // Locking account A's coin hides it from z_getbalanceforaccount(A) and z_gettotalbalance,
    // leaves account B unaffected, and keeps the coin listed in z_listunspent.
    COutPoint locked = coinA;
    wallet.LockCoin(locked);
    EXPECT_FALSE(z_getbalanceforaccount(RpcParams({(int)accountA}), false)["pools"].exists("pq"));
    EXPECT_EQ(z_getbalanceforaccount(RpcParams({(int)accountB}), false)["pools"]["pq"]["valueZat"].get_int64(), 45000);
    EXPECT_EQ(z_gettotalbalance(RpcParams({}), false)["pq"].get_str(), FormatMoney(45000));
    EXPECT_EQ(PqEntries(z_listunspent(RpcParams({}), false)).size(), 2);
    EXPECT_EQ(PqEntries(z_listunspent(RpcParams({1, 9999999, false, RpcParams({addrA})}), false)).size(), 1);
    wallet.UnlockCoin(locked);

    // Spend account A's coin in a later block, then query asOfHeight across heights.
    auto spendA = BuildV7({{coinA, 30000}}, {{20000, Commitment(13)}});
    const auto& blockSpend = chain.Mine({spendA});
    const int heightSpend = chainActive.Height();
    ASSERT_TRUE(Sync(wallet, spendA, &blockSpend));

    EXPECT_FALSE(z_getbalanceforaccount(RpcParams({(int)accountA}), false)["pools"].exists("pq"));
    EXPECT_EQ(z_getbalanceforaccount(RpcParams({(int)accountB}), false)["pools"]["pq"]["valueZat"].get_int64(), 45000);

    // As of heightA: only account A's coin exists.
    EXPECT_EQ(z_getbalanceforaccount(RpcParams({(int)accountA, 1, heightA}), false)["pools"]["pq"]["valueZat"].get_int64(), 30000);
    EXPECT_FALSE(z_getbalanceforaccount(RpcParams({(int)accountB, 1, heightA}), false)["pools"].exists("pq"));
    auto listAtA = PqEntries(z_listunspent(RpcParams({1, 9999999, false, RpcParams({addrA, addrB}), heightA}), false));
    ASSERT_EQ(listAtA.size(), 1);
    EXPECT_EQ(listAtA[0]["txid"].get_str(), txA.GetHash().GetHex());
    EXPECT_EQ(listAtA[0]["confirmations"].get_int(), 1);

    // As of heightB: both coins are unspent (before spendA).
    EXPECT_EQ(z_getbalanceforaccount(RpcParams({(int)accountA, 1, heightB}), false)["pools"]["pq"]["valueZat"].get_int64(), 30000);
    EXPECT_EQ(z_getbalanceforaccount(RpcParams({(int)accountB, 1, heightB}), false)["pools"]["pq"]["valueZat"].get_int64(), 45000);
    EXPECT_EQ(PqEntries(z_listunspent(RpcParams({1, 9999999, false, RpcParams({addrA, addrB}), heightB}), false)).size(), 2);

    // As of heightSpend: only account B's coin remains unspent.
    EXPECT_FALSE(z_getbalanceforaccount(RpcParams({(int)accountA, 1, heightSpend}), false)["pools"].exists("pq"));
    auto listAtSpend = PqEntries(z_listunspent(RpcParams({1, 9999999, false, RpcParams({addrA, addrB}), heightSpend}), false));
    ASSERT_EQ(listAtSpend.size(), 1);
    EXPECT_EQ(listAtSpend[0]["txid"].get_str(), txB.GetHash().GetHex());
}

// z_validateaddress keeps Revision 0 Unified Addresses with an UnknownReceiver valid
// (D-7), while rejecting Revision 2 Unified Addresses with an UnknownReceiver.
TEST(WalletPqRpc, ValidateAddressUnknownReceiver)
{
    RegtestNU8 regtest;
    ScopedFileWallet fileWallet;
    CWallet& wallet = *fileWallet.wallet;
    LOCK2(cs_main, wallet.cs_wallet);
    ScopedRpcWallet rpcWallet(wallet);
    KeyIO keyIO(Params());

    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    auto orchardUa = std::get<AddressAndIndex>(
        wallet.GenerateUnifiedAddress(account, {ReceiverType::Orchard})).first;
    auto pqUa = IssuePq(wallet, account).first;

    UnknownReceiver unknown(0x50, std::vector<uint8_t>(10, 0x22));

    // Revision 0 UA with an UnknownReceiver stays valid.
    UnifiedAddress r0Unknown = orchardUa;
    r0Unknown.SetRevision(UnifiedAddressRevision::R0);
    ASSERT_TRUE(r0Unknown.AddReceiver(unknown));
    const std::string r0Str = keyIO.EncodePaymentAddress(r0Unknown);
    auto r0Res = z_validateaddress(RpcParams({r0Str}), false);
    EXPECT_TRUE(r0Res["isvalid"].get_bool());
    EXPECT_EQ(r0Res["address_type"].get_str(), "unified");
    EXPECT_TRUE(r0Res["ismine"].get_bool());

    // Revision 2 UA with PQ + UnknownReceiver is rejected.
    UnifiedAddress r2PqUnknown = pqUa;
    r2PqUnknown.SetRevision(UnifiedAddressRevision::R2);
    ASSERT_TRUE(r2PqUnknown.AddReceiver(unknown));
    auto r2PqRes = z_validateaddress(RpcParams({keyIO.EncodePaymentAddress(r2PqUnknown)}), false);
    EXPECT_FALSE(r2PqRes["isvalid"].get_bool());

    // Revision 2 UA with Orchard + UnknownReceiver is also rejected.
    UnifiedAddress r2OrchardUnknown = orchardUa;
    r2OrchardUnknown.SetRevision(UnifiedAddressRevision::R2);
    ASSERT_TRUE(r2OrchardUnknown.AddReceiver(unknown));
    auto r2OrchardRes = z_validateaddress(RpcParams({keyIO.EncodePaymentAddress(r2OrchardUnknown)}), false);
    EXPECT_FALSE(r2OrchardRes["isvalid"].get_bool());

    // Valid Revision 2 PQ UA without UnknownReceiver stays valid.
    auto r2ValidRes = z_validateaddress(RpcParams({keyIO.EncodePaymentAddress(pqUa)}), false);
    EXPECT_TRUE(r2ValidRes["isvalid"].get_bool());
    EXPECT_EQ(r2ValidRes["address_type"].get_str(), "unified");
    EXPECT_TRUE(r2ValidRes["ismine"].get_bool());
}
