// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include <gtest/gtest.h>

#include "chainparams.h"
#include "key_io.h"
#include "main.h"
#include "random.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "streams.h"
#include "util/test.h"
#include "version.h"
#include "wallet/pq_wallet.h"
#include "wallet/wallet_build_entry.h"
#include "zcash/address/mnemonic.h"
#include "zcash/address/zip32.h"
#include "zip317.h"

// Lane im-wallet-4 (wd-20, case-218): the wallet builder entry point that `fz-cabi`
// exports as `nu8diff_wallet_build`. It builds what the wallet builds, and returns a stage
// for every input without throwing or aborting.

namespace {

/** Selects Regtest for the scope of the object, as the fuzz library's init does. */
class ScopedRegtest {
public:
    ScopedRegtest() { SelectParams(CBaseChainParams::REGTEST); }
    ~ScopedRegtest() { SelectParams(CBaseChainParams::MAIN); }
};

std::vector<unsigned char> Serialize(const WalletBuildRequest& req)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << req;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

struct Built {
    int stage;
    std::vector<unsigned char> tx;
    std::vector<uint256> anchors;
    std::string error;
};

Built RunEntry(const std::vector<unsigned char>& bytes)
{
    Built b;
    b.stage = BuildWalletTransactionForFuzz(bytes.data(), bytes.size(), b.tx, b.anchors, b.error);
    return b;
}

/** The commitment of the key at (`account`, `index`) of the wallet that `entropy` seeds. */
uint256 Commitment(const std::array<uint8_t, 32>& entropy, uint32_t account, uint32_t index)
{
    auto seed = MnemonicSeed::FromEntropy(
        RawHDSeed(entropy.begin(), entropy.end()), Params().BIP44CoinType()).value();
    PqKeyOrigin origin(seed.Fingerprint(), account, index);
    auto derived = std::get<PqDerivedKey>(PqDeriveKey("regtest", seed, origin, PqKeyMode::Regular));
    return std::get<PqKeyRecord>(PqCommitKey(derived)).commitment;
}

/** case-187's shape: one PQ coin of key 0 pays a P2PKH address. */
WalletBuildRequest Case187()
{
    WalletBuildRequest req;
    req.nextHeight = 20;
    req.nu8Height = 10;
    req.seedEntropy.fill(0x42);
    req.accounts.resize(1);
    req.accounts[0].pqKeys = 1;
    WalletBuildPqCoin coin;
    coin.txid = uint256S("0101010101010101010101010101010101010101010101010101010101010101");
    coin.n = 1;
    coin.value = 1000000;
    coin.commitment = Commitment(req.seedEntropy, 0, 0);
    coin.height = 15;
    req.pqCoins.push_back(coin);
    WalletBuildRecipient to;
    to.address = KeyIO(Params()).EncodeDestination(
        CKeyID(uint160(ParseHex("0102030405060708090a0b0c0d0e0f1011121314"))));
    to.amount = 200000;
    req.recipients.push_back(to);
    req.fromAccount = 0;
    req.rngSeed.fill(7);
    return req;
}

} // namespace

// The request round-trips, and case-187's shape builds a v7 transaction whose PQ input
// verifies. One request gives one transaction. A send the wallet refuses returns 1.
TEST(WalletBuildEntry, RoundTrip)
{
    ScopedRegtest regtest;
    auto req = Case187();
    auto bytes = Serialize(req);
    {
        CDataStream ss(reinterpret_cast<const char*>(bytes.data()),
                       reinterpret_cast<const char*>(bytes.data() + bytes.size()),
                       SER_NETWORK, PROTOCOL_VERSION);
        WalletBuildRequest read;
        ss >> read;
        EXPECT_EQ(Serialize(read), bytes);
    }

    auto built = RunEntry(bytes);
    ASSERT_EQ(built.stage, WALLET_BUILD_BUILT) << built.error;
    EXPECT_TRUE(built.anchors.empty());
    CDataStream ss(reinterpret_cast<const char*>(built.tx.data()),
                   reinterpret_cast<const char*>(built.tx.data() + built.tx.size()),
                   SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    ss >> tx;
    ASSERT_TRUE(tx.IsV7());
    ASSERT_EQ(tx.GetPqPrevouts().size(), 1);
    EXPECT_EQ(tx.GetPqPrevouts()[0], COutPoint(req.pqCoins[0].txid, 1));
    EXPECT_EQ(tx.GetV7().GetShape().consensus_branch_id, NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId);

    std::vector<uint8_t> script{0, PQ_SCHEME_BONSAI};
    script.insert(script.end(), req.pqCoins[0].commitment.begin(), req.pqCoins[0].commitment.end());
    std::vector<CTxOut> pqSpent{CTxOut(req.pqCoins[0].value, CScript(script.begin(), script.end()))};
    {
        // The node's v7 checks read the upgrade heights, so verify at the request's.
        (void) RegtestActivateNU8(false, req.nu8Height);
        PrecomputedTransactionData txdata(tx, {}, pqSpent);
        auto check = CScriptCheck::Pq(tx, 0, &txdata);
        EXPECT_TRUE(check()) << ScriptErrorString(check.GetScriptError());
        RegtestDeactivateNU8();
        SelectParams(CBaseChainParams::REGTEST);
    }

    EXPECT_EQ(RunEntry(bytes).tx, built.tx);

    // A coin that commits to another key fails in Common's builder.
    auto wrongKey = req;
    wrongKey.pqCoins[0].commitment = Commitment(req.seedEntropy, 0, 1);
    EXPECT_EQ(RunEntry(Serialize(wrongKey)).stage, WALLET_BUILD_REFUSED);

    // Before NU8 the wallet refuses the PQ input.
    auto early = req;
    early.nextHeight = 9;
    early.pqCoins[0].height = 5;
    auto refused = RunEntry(Serialize(early));
    EXPECT_EQ(refused.stage, WALLET_BUILD_REFUSED);
    EXPECT_NE(refused.error.find("NU8"), std::string::npos) << refused.error;
}

// The entry point never aborts: the empty request, every truncation of a valid one, an
// unknown version and random bytes each return a stage.
TEST(WalletBuildEntry, NoAbort)
{
    ScopedRegtest regtest;
    EXPECT_EQ(RunEntry({}).stage, WALLET_BUILD_MALFORMED);

    auto bytes = Serialize(Case187());
    for (size_t len = 0; len < bytes.size(); len++) {
        std::vector<unsigned char> truncated(bytes.begin(), bytes.begin() + len);
        EXPECT_EQ(RunEntry(truncated).stage, WALLET_BUILD_MALFORMED) << len;
    }

    auto unknown = bytes;
    unknown[0] = WalletBuildRequest::VERSION + 1;
    EXPECT_EQ(RunEntry(unknown).stage, WALLET_BUILD_MALFORMED);

    auto trailing = bytes;
    trailing.push_back(0);
    EXPECT_EQ(RunEntry(trailing).stage, WALLET_BUILD_MALFORMED);

    FastRandomContext rng(uint256S("0218"));
    for (int i = 0; i < 200; i++) {
        auto random = rng.randbytes(rng.randrange(400));
        int stage = RunEntry(random).stage;
        EXPECT_TRUE(stage >= 0 && stage <= 2);
    }
    // Random flips of a valid request reach the wallet, not only the reader.
    for (int i = 0; i < 50; i++) {
        auto flipped = bytes;
        flipped[rng.randrange(flipped.size())] ^= 1 << rng.randrange(8);
        int stage = RunEntry(flipped).stage;
        EXPECT_TRUE(stage >= 0 && stage <= 2);
    }

    // Null pointer with zero or non-zero length must return MALFORMED without UB.
    {
        std::vector<unsigned char> txOut;
        std::vector<uint256> anchorsOut;
        std::string errorOut;
        EXPECT_EQ(
            BuildWalletTransactionForFuzz(nullptr, 0, txOut, anchorsOut, errorOut),
            WALLET_BUILD_MALFORMED);
        EXPECT_EQ(
            BuildWalletTransactionForFuzz(nullptr, 4, txOut, anchorsOut, errorOut),
            WALLET_BUILD_MALFORMED);
    }

    // nu8Height values that would narrow to negative int must be rejected as MALFORMED
    // to avoid C++/Rust split-brain on upgrade activation.
    for (uint32_t badNu8 : {0x80000000u, 0xFFFFFFFEu, 0xFFFFFFFFu}) {
        auto bad = Case187();
        bad.nu8Height = badNu8;
        EXPECT_EQ(RunEntry(Serialize(bad)).stage, WALLET_BUILD_MALFORMED) << badNu8;
    }

    // Cross-account PQ coins must not be spent by ANY_TADDR or another account.
    {
        auto anyTaddr = Case187();
        anyTaddr.fromAccount = -1;
        EXPECT_EQ(RunEntry(Serialize(anyTaddr)).stage, WALLET_BUILD_REFUSED);

        auto otherAccount = Case187();
        otherAccount.accounts.resize(2);
        otherAccount.accounts[1].pqKeys = 1;
        otherAccount.pqCoins[0].account = 1;
        otherAccount.pqCoins[0].commitment = Commitment(otherAccount.seedEntropy, 1, 0);
        otherAccount.fromAccount = 0;
        EXPECT_EQ(RunEntry(Serialize(otherAccount)).stage, WALLET_BUILD_REFUSED);

        // When account 0 also has its own coin, only account 0's coin is spendable.
        WalletBuildPqCoin ownCoin = otherAccount.pqCoins[0];
        ownCoin.txid = uint256S("0202020202020202020202020202020202020202020202020202020202020202");
        ownCoin.account = 0;
        ownCoin.commitment = Commitment(otherAccount.seedEntropy, 0, 0);
        otherAccount.pqCoins.push_back(ownCoin);
        auto built = RunEntry(Serialize(otherAccount));
        ASSERT_EQ(built.stage, WALLET_BUILD_BUILT) << built.error;
        CDataStream ss(reinterpret_cast<const char*>(built.tx.data()),
                       reinterpret_cast<const char*>(built.tx.data() + built.tx.size()),
                       SER_NETWORK, PROTOCOL_VERSION);
        CTransaction tx;
        ss >> tx;
        ASSERT_EQ(tx.GetPqPrevouts().size(), 1);
        EXPECT_EQ(tx.GetPqPrevouts()[0], COutPoint(ownCoin.txid, ownCoin.n));
    }

    // Pre-NU8 Sapling recipient and pre-NU8 account Sapling change must never panic/abort
    // across FFI even when Sapling proving parameters are not loaded.
    {
        WalletBuildRequest req;
        req.nextHeight = 5;
        req.nu8Height = 10;
        req.seedEntropy.fill(0x21);
        req.accounts.resize(1);
        WalletBuildLegacyCoin legacy;
        legacy.secretKey.fill(0x11);
        legacy.value = 500000;
        legacy.depth = 3;
        req.legacyCoins.push_back(legacy);

        RawHDSeed saplingSeed(32, 0x33);
        auto saplingAddr = libzcash::SaplingExtendedSpendingKey::Master(
            HDSeed(saplingSeed)).ToXFVK().DefaultAddress();
        WalletBuildRecipient saplingRecipient;
        saplingRecipient.address = KeyIO(Params()).EncodePaymentAddress(saplingAddr);
        saplingRecipient.amount = 100000;
        req.recipients.push_back(saplingRecipient);
        req.fromAccount = -1;
        auto saplingRes = RunEntry(Serialize(req));
        EXPECT_TRUE(saplingRes.stage == WALLET_BUILD_REFUSED || saplingRes.stage == WALLET_BUILD_BUILT)
            << saplingRes.error;

        // Pre-NU8 send from account 0 to a P2PKH recipient generates Sapling change.
        WalletBuildRequest changeReq = req;
        changeReq.fromAccount = 0;
        changeReq.recipients[0].address = KeyIO(Params()).EncodeDestination(
            CKeyID(uint160(ParseHex("0102030405060708090a0b0c0d0e0f1011121314"))));
        auto changeRes = RunEntry(Serialize(changeReq));
        EXPECT_TRUE(changeRes.stage == WALLET_BUILD_REFUSED || changeRes.stage == WALLET_BUILD_BUILT)
            << changeRes.error;
    }
}
