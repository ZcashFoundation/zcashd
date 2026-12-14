// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include <gtest/gtest.h>

#include "chainparams.h"
#include "fs.h"
#include "key_io.h"
#include "main.h"
#include "miner.h"
#include "util/strencodings.h"
#include "util/system.h"
#include "util/test.h"
#include "wallet/pq_wallet.h"
#include "wallet/wallet.h"
#include "wallet/wallet_tx_builder.h"
#include "wallet/walletdb.h"

#include <limits>

using namespace libzcash;

namespace {

typedef std::pair<UnifiedAddress, diversifier_index_t> AddressAndIndex;

/** Selects Regtest with NU5 active, and restores the default when it goes away. */
class RegtestNU5 {
public:
    RegtestNU5() { (void) RegtestActivateNU5(); }
    ~RegtestNU5() { RegtestDeactivateNU5(); }
};

/** Points `-datadir` at a fresh directory, and returns the wallet file name. */
std::string FreshWalletFile(const std::string& name)
{
    fs::path pathTemp = fs::temp_directory_path() / fs::unique_path();
    fs::create_directories(pathTemp);
    mapArgs["-datadir"] = pathTemp.string();
    return name;
}

AddressAndIndex ExpectAddress(const WalletUAGenerationResult& result)
{
    auto ua = std::get_if<AddressAndIndex>(&result);
    if (ua == nullptr) {
        ADD_FAILURE() << "Expected AddressAndIndex result";
        return {UnifiedAddress(), diversifier_index_t(0)};
    }
    return *ua;
}

std::optional<WalletUAGenerationError> ErrorOf(const WalletUAGenerationResult& result)
{
    auto err = std::get_if<WalletUAGenerationError>(&result);
    if (err == nullptr) return std::nullopt;
    return *err;
}

/** Opens the wallet file read-only and exposes its cursor. */
class WalletFileReader : public CWalletDB {
public:
    WalletFileReader(const std::string& walletFile) : CWalletDB(walletFile, "r") {}
    using CDB::GetCursor;
    using CDB::ReadAtCursor;
};

/** The number of `pqkey` and `pqissued` records in the wallet file. */
std::pair<int, int> CountPqRecords(const std::string& walletFile)
{
    int keys = 0, issued = 0;
    WalletFileReader db(walletFile);
    Dbc* cursor = db.GetCursor();
    EXPECT_NE(cursor, nullptr);
    while (true) {
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        if (db.ReadAtCursor(cursor, ssKey, ssValue) != 0) break;
        std::string type;
        ssKey >> type;
        if (type == "pqkey") keys++;
        if (type == "pqissued") issued++;
    }
    cursor->close();
    return {keys, issued};
}

int ReadMinVersion(const std::string& walletFile)
{
    WalletFileReader db(walletFile);
    int version = 0;
    // `minversion` has no reader, so read it from the cursor.
    Dbc* cursor = db.GetCursor();
    while (true) {
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        if (db.ReadAtCursor(cursor, ssKey, ssValue) != 0) break;
        std::string type;
        ssKey >> type;
        if (type == "minversion") ssValue >> version;
    }
    cursor->close();
    return version;
}

} // namespace

TEST(WalletPqKeys, CommitsOnlySingleKeyBodies)
{
    RegtestNU5 regtest;
    std::string walletFile = FreshWalletFile("wallet_pq_commit.dat");
    bool firstRun;
    CWallet wallet(Params(), walletFile);
    LOCK(wallet.cs_wallet);
    ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(firstRun));
    wallet.GenerateNewSeed();
    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    int versionBefore = wallet.GetVersion();

    auto derived = PqDeriveKey(
        Params().NetworkIDString(),
        wallet.GetMnemonicSeed().value(),
        PqKeyOrigin(wallet.GetMnemonicHDChain().value().GetSeedFingerprint(), account, 0),
        PqKeyMode::Regular);
    ASSERT_TRUE(std::holds_alternative<PqDerivedKey>(derived));
    auto key = std::get<PqDerivedKey>(derived);
    ASSERT_EQ(key.body.size(), 42);
    EXPECT_EQ(key.body.front(), 0x28);
    EXPECT_EQ(key.body.back(), 0xba);

    std::vector<uint8_t> pk(key.publicKey.begin(), key.publicKey.end());

    // A raw public key, an OP_CHECKPQSIGVERIFY body, a truncated body and a two-key
    // threshold body are all refused.
    std::vector<std::vector<uint8_t>> refused;
    refused.push_back(pk);
    auto verify = key.body;
    verify.back() = 0xbb;
    refused.push_back(verify);
    refused.push_back(std::vector<uint8_t>(key.body.begin(), key.body.end() - 1));
    std::vector<uint8_t> twoKey;
    twoKey.push_back(0x52); // OP_2
    for (int i = 0; i < 2; i++) {
        twoKey.push_back(0x28);
        twoKey.insert(twoKey.end(), pk.begin(), pk.end());
    }
    twoKey.push_back(0x52); // OP_2
    twoKey.push_back(0xba);
    refused.push_back(twoKey);

    for (const auto& body : refused) {
        PqDerivedKey bad = key;
        bad.body = body;
        auto added = wallet.AddPqKey(bad);
        EXPECT_TRUE(std::holds_alternative<PqKeyError>(added)) << HexStr(body);
        auto commitment = PqCommitSingleKey(key.publicKey, body);
        EXPECT_TRUE(std::holds_alternative<PqKeyError>(commitment)) << HexStr(body);
    }

    // The wallet wrote nothing and raised no version.
    EXPECT_TRUE(wallet.mapPqKeys.empty());
    EXPECT_TRUE(wallet.mapPqCommitments.empty());
    EXPECT_EQ(wallet.GetVersion(), versionBefore);
    EXPECT_EQ(CountPqRecords(walletFile), std::make_pair(0, 0));

    // The single-key body is accepted.
    auto added = wallet.AddPqKey(key);
    ASSERT_TRUE(std::holds_alternative<PqKeyRecord>(added));
    EXPECT_EQ(CountPqRecords(walletFile), std::make_pair(1, 0));

    // No recipient string decodes a raw body to a PQ receiver.
    KeyIO keyIO(Params());
    EXPECT_FALSE(keyIO.DecodePaymentAddress(HexStr(key.body)).has_value());
    EXPECT_FALSE(keyIO.DecodePqLookup(HexStr(key.body)).has_value());
}

TEST(WalletPqKeys, RecordsModeOnce)
{
    RegtestNU5 regtest;
    CWallet wallet(Params());
    LOCK(wallet.cs_wallet);
    wallet.GenerateNewSeed();
    auto account = wallet.GenerateNewUnifiedSpendingKey().second;

    EXPECT_FALSE(wallet.GetPqAccount(account).has_value());
    auto first = ExpectAddress(wallet.GenerateUnifiedAddress(
        account, {ReceiverType::PQ}, std::nullopt, PqKeyMode::HighVolume));
    ASSERT_TRUE(wallet.GetPqAccount(account).has_value());
    EXPECT_EQ(wallet.GetPqAccount(account).value().mode, PqKeyMode::HighVolume);

    // A conflicting mode is refused; the recorded mode is unchanged.
    auto again = wallet.GenerateUnifiedAddress(
        account, {ReceiverType::PQ}, diversifier_index_t(0), PqKeyMode::Regular);
    EXPECT_EQ(ErrorOf(again), WalletUAGenerationError::PqModeMismatch);
    EXPECT_EQ(wallet.GetPqAccount(account).value().mode, PqKeyMode::HighVolume);

    // No mode, or the same mode, shows the same address.
    auto shown = ExpectAddress(wallet.GenerateUnifiedAddress(
        account, {ReceiverType::PQ}, diversifier_index_t(0)));
    EXPECT_EQ(shown.first, first.first);
    shown = ExpectAddress(wallet.GenerateUnifiedAddress(
        account, {ReceiverType::PQ}, diversifier_index_t(0), PqKeyMode::HighVolume));
    EXPECT_EQ(shown.first, first.first);

    // The mode changes the key: a regular account gets a different receiver at index 0.
    auto other = wallet.GenerateNewUnifiedSpendingKey().second;
    auto regular = ExpectAddress(wallet.GenerateUnifiedAddress(other, {ReceiverType::PQ}));
    EXPECT_EQ(wallet.GetPqAccount(other).value().mode, PqKeyMode::Regular);
    EXPECT_NE(regular.first.GetPqReceiver(), first.first.GetPqReceiver());

    EXPECT_EQ(PqKeyModeFromString("regular"), PqKeyMode::Regular);
    EXPECT_EQ(PqKeyModeFromString("high-volume"), PqKeyMode::HighVolume);
    EXPECT_FALSE(PqKeyModeFromString("custody").has_value());
}

TEST(WalletPqAddress, OrchardOnlyIfUnshown)
{
    RegtestNU5 regtest;
    CWallet wallet(Params());
    LOCK(wallet.cs_wallet);
    wallet.GenerateNewSeed();
    KeyIO keyIO(Params());

    // Account A: index 0 has no address yet, so the PQ address holds Orchard 0.
    auto [ufvkA, accountA] = wallet.GenerateNewUnifiedSpendingKey();
    auto withOrchard = ExpectAddress(wallet.GenerateUnifiedAddress(
        accountA, {ReceiverType::PQ, ReceiverType::Orchard}));
    EXPECT_EQ(withOrchard.second, diversifier_index_t(0));
    EXPECT_EQ(withOrchard.first.GetRevision(), UnifiedAddressRevision::R2);
    ASSERT_TRUE(withOrchard.first.GetOrchardReceiver().has_value());
    EXPECT_EQ(withOrchard.first.GetOrchardReceiver().value(),
              ufvkA.GetOrchardKey().value().ToIncomingViewingKey().Address(diversifier_index_t(0)));
    EXPECT_TRUE(withOrchard.first.GetPqReceiver().has_value());
    EXPECT_FALSE(withOrchard.first.GetSaplingReceiver().has_value());
    EXPECT_FALSE(withOrchard.first.GetP2PKHReceiver().has_value());
    auto encoded = keyIO.EncodePaymentAddress(withOrchard.first);
    EXPECT_EQ(encoded[0], 't') << encoded;

    // The default path skips index 0, which the PQ address used.
    auto regular = ExpectAddress(wallet.GenerateUnifiedAddress(accountA, {ReceiverType::Orchard}));
    EXPECT_NE(regular.second, diversifier_index_t(0));
    auto explicitZero = wallet.GenerateUnifiedAddress(accountA, {ReceiverType::Orchard}, diversifier_index_t(0));
    EXPECT_EQ(ErrorOf(explicitZero), WalletUAGenerationError::ExistingAddressMismatch);

    // Both receivers of the PQ address lead back to it.
    auto byPq = wallet.FindUnifiedAddressByReceiver(withOrchard.first.GetPqReceiver().value());
    ASSERT_TRUE(byPq.has_value());
    EXPECT_EQ(byPq.value(), withOrchard.first);
    auto byOrchard = wallet.FindUnifiedAddressByReceiver(withOrchard.first.GetOrchardReceiver().value());
    ASSERT_TRUE(byOrchard.has_value());
    EXPECT_EQ(byOrchard.value(), withOrchard.first);

    // Account B: index 0 already showed Orchard 0, so the PQ address leaves it out.
    auto accountB = wallet.GenerateNewUnifiedSpendingKey().second;
    auto shown = ExpectAddress(wallet.GenerateUnifiedAddress(accountB, {ReceiverType::Orchard}));
    EXPECT_EQ(shown.second, diversifier_index_t(0));
    auto pqOnly = ExpectAddress(wallet.GenerateUnifiedAddress(
        accountB, {ReceiverType::PQ, ReceiverType::Orchard}));
    EXPECT_EQ(pqOnly.second, diversifier_index_t(0));
    EXPECT_FALSE(pqOnly.first.GetOrchardReceiver().has_value());
    EXPECT_TRUE(pqOnly.first.GetPqReceiver().has_value());

    // Account D: index 0 showed only Sapling, so the PQ address holds Orchard 0, and
    // Orchard 0 leads to the PQ address, not to the Sapling-only address.
    // Sapling index 0 is valid for about half of all keys, so find an account where it is.
    std::optional<libzcash::AccountId> found;
    for (int i = 0; i < 32 && !found.has_value(); i++) {
        auto candidate = wallet.GenerateNewUnifiedSpendingKey().second;
        auto saplingOnly = wallet.GenerateUnifiedAddress(candidate, {ReceiverType::Sapling}, diversifier_index_t(0));
        if (std::holds_alternative<AddressAndIndex>(saplingOnly)) found = candidate;
    }
    ASSERT_TRUE(found.has_value());
    auto accountD = found.value();
    auto pqD = ExpectAddress(wallet.GenerateUnifiedAddress(accountD, {ReceiverType::PQ, ReceiverType::Orchard}));
    EXPECT_EQ(pqD.second, diversifier_index_t(0));
    ASSERT_TRUE(pqD.first.GetOrchardReceiver().has_value());
    auto byOrchardD = wallet.FindUnifiedAddressByReceiver(pqD.first.GetOrchardReceiver().value());
    ASSERT_TRUE(byOrchardD.has_value());
    EXPECT_EQ(byOrchardD.value(), pqD.first);

    // Account E: requesting only ReceiverType::PQ on a fresh account still pairs with
    // Orchard at index 0 (per ZIP 333), whereas requesting ReceiverType::PQ when index 0
    // has already shown Orchard leaves Orchard out.
    auto [ufvkE, accountE] = wallet.GenerateNewUnifiedSpendingKey();
    auto pqRequestOnly = ExpectAddress(wallet.GenerateUnifiedAddress(accountE, {ReceiverType::PQ}));
    EXPECT_EQ(pqRequestOnly.second, diversifier_index_t(0));
    EXPECT_EQ(pqRequestOnly.first.GetRevision(), UnifiedAddressRevision::R2);
    ASSERT_TRUE(pqRequestOnly.first.GetOrchardReceiver().has_value());
    EXPECT_EQ(pqRequestOnly.first.GetOrchardReceiver().value(),
              ufvkE.GetOrchardKey().value().ToIncomingViewingKey().Address(diversifier_index_t(0)));
    EXPECT_TRUE(pqRequestOnly.first.GetPqReceiver().has_value());

    auto accountF = wallet.GenerateNewUnifiedSpendingKey().second;
    ExpectAddress(wallet.GenerateUnifiedAddress(accountF, {ReceiverType::Orchard}));
    auto pqRequestAfterOrchard = ExpectAddress(wallet.GenerateUnifiedAddress(accountF, {ReceiverType::PQ}));
    EXPECT_EQ(pqRequestAfterOrchard.second, diversifier_index_t(0));
    EXPECT_FALSE(pqRequestAfterOrchard.first.GetOrchardReceiver().has_value());
    EXPECT_TRUE(pqRequestAfterOrchard.first.GetPqReceiver().has_value());

    // A PQ address never holds Sapling or a legacy transparent receiver.
    auto accountC = wallet.GenerateNewUnifiedSpendingKey().second;
    EXPECT_EQ(ErrorOf(wallet.GenerateUnifiedAddress(accountC, {ReceiverType::PQ, ReceiverType::Sapling})),
              WalletUAGenerationError::PqReceiverTypes);
    EXPECT_EQ(ErrorOf(wallet.GenerateUnifiedAddress(accountC, {ReceiverType::PQ, ReceiverType::P2PKH})),
              WalletUAGenerationError::PqReceiverTypes);
}

TEST(WalletPqAddress, NoNewReceiverBeforeSettlement)
{
    RegtestNU5 regtest;
    CWallet wallet(Params());
    LOCK(wallet.cs_wallet);
    wallet.GenerateNewSeed();
    auto account = wallet.GenerateNewUnifiedSpendingKey().second;

    auto first = ExpectAddress(wallet.GenerateUnifiedAddress(account, {ReceiverType::PQ}));
    EXPECT_EQ(first.second, diversifier_index_t(0));

    // With W_external = 1 and no settled payment, the window is [0, 1).
    EXPECT_EQ(ErrorOf(wallet.GenerateUnifiedAddress(account, {ReceiverType::PQ})),
              WalletUAGenerationError::PqNoNewReceiver);
    EXPECT_EQ(ErrorOf(wallet.GenerateUnifiedAddress(account, {ReceiverType::PQ}, diversifier_index_t(1))),
              WalletUAGenerationError::PqIndexNotIssuable);

    // An explicit index shows the issued address again.
    auto again = ExpectAddress(wallet.GenerateUnifiedAddress(account, {ReceiverType::PQ}, diversifier_index_t(0)));
    EXPECT_EQ(again.first, first.first);

    // ZIP 333 "Window": the end moves past each settled payment.
    EXPECT_EQ(PqWindowEnd({}, PQ_ISSUE_SETTLEMENT_DEPTH), 1);
    EXPECT_EQ(PqWindowEnd({{0, 999}}, PQ_ISSUE_SETTLEMENT_DEPTH), 1);
    EXPECT_EQ(PqWindowEnd({{0, 1000}}, PQ_ISSUE_SETTLEMENT_DEPTH), 2);
    EXPECT_EQ(PqWindowEnd({{0, 1000}, {1, 1000}}, PQ_ISSUE_SETTLEMENT_DEPTH), 3);
    EXPECT_EQ(PqWindowEnd({{0, 1000}, {2, 1000}}, PQ_ISSUE_SETTLEMENT_DEPTH), 2);
    EXPECT_EQ(PqWindowEnd({{0, 100}}, PQ_WATCH_SETTLEMENT_DEPTH), 2);
    EXPECT_EQ(PqWindowEnd({{0, 100}, {3, 100}}, PQ_WATCH_SETTLEMENT_DEPTH, 4), 8);
    // Boundary indices at 2^31 - 1 and UINT32_MAX must terminate and clamp to 2^31.
    constexpr uint32_t kMaxU32 = std::numeric_limits<uint32_t>::max();
    EXPECT_EQ(PqWindowEnd({{(1u << 31) - 1, PQ_ISSUE_SETTLEMENT_DEPTH}}, PQ_ISSUE_SETTLEMENT_DEPTH, 1u << 31), 1u << 31);
    EXPECT_EQ(PqWindowEnd({{kMaxU32 - 1, PQ_ISSUE_SETTLEMENT_DEPTH}, {kMaxU32, PQ_ISSUE_SETTLEMENT_DEPTH}},
                          PQ_ISSUE_SETTLEMENT_DEPTH, kMaxU32), 1u << 31);
}

TEST(WalletPqAddress, PersistsBeforeShow)
{
    RegtestNU5 regtest;
    std::string walletFile = FreshWalletFile("wallet_pq_persist.dat");
    AddressAndIndex shown;
    libzcash::AccountId account;
    {
        bool firstRun;
        CWallet wallet(Params(), walletFile);
        LOCK(wallet.cs_wallet);
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(firstRun));
        wallet.GenerateNewSeed();
        account = wallet.GenerateNewUnifiedSpendingKey().second;
        shown = ExpectAddress(wallet.GenerateUnifiedAddress(
            account, {ReceiverType::PQ, ReceiverType::Orchard}, std::nullopt, PqKeyMode::HighVolume));
        // The records are on disk when the address returns.
        EXPECT_EQ(CountPqRecords(walletFile), std::make_pair(1, 1));
    }

    bool firstRun;
    CWallet reloaded(Params(), walletFile);
    LOCK(reloaded.cs_wallet);
    ASSERT_EQ(DB_LOAD_OK, reloaded.LoadWallet(firstRun));
    EXPECT_EQ(reloaded.GetPqAccount(account).value().mode, PqKeyMode::HighVolume);
    auto issued = reloaded.GetIssuedPqAddresses(account);
    ASSERT_EQ(issued.size(), 1);
    EXPECT_EQ(issued.at(0), shown.first);
    auto found = reloaded.FindUnifiedAddressByReceiver(shown.first.GetPqReceiver().value());
    ASSERT_TRUE(found.has_value());
    EXPECT_EQ(found.value(), shown.first);
    found = reloaded.FindUnifiedAddressByReceiver(shown.first.GetOrchardReceiver().value());
    ASSERT_TRUE(found.has_value());
    EXPECT_EQ(found.value(), shown.first);

    // The reloaded wallet issues no second receiver and shows the first again.
    EXPECT_EQ(ErrorOf(reloaded.GenerateUnifiedAddress(account, {ReceiverType::PQ})),
              WalletUAGenerationError::PqNoNewReceiver);
    auto again = ExpectAddress(reloaded.GenerateUnifiedAddress(account, {ReceiverType::PQ}, diversifier_index_t(0)));
    EXPECT_EQ(again.first, shown.first);
}

TEST(WalletDb, OldWalletOpensUnchanged)
{
    RegtestNU5 regtest;
    std::string walletFile = FreshWalletFile("wallet_pq_old.dat");
    int version;
    {
        bool firstRun;
        CWallet wallet(Params(), walletFile);
        LOCK(wallet.cs_wallet);
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(firstRun));
        wallet.SetMinVersion(FEATURE_LATEST);
        wallet.GenerateNewSeed();
        auto account = wallet.GenerateNewUnifiedSpendingKey().second;
        ExpectAddress(wallet.GenerateUnifiedAddress(account, {ReceiverType::Orchard, ReceiverType::P2PKH}));
        version = wallet.GetVersion();
    }
    EXPECT_LT(version, FEATURE_PQ);

    // Without a PQ derivation the wallet keeps its version and holds no PQ record, so an
    // older binary still opens it.
    bool firstRun;
    CWallet reloaded(Params(), walletFile);
    LOCK(reloaded.cs_wallet);
    ASSERT_EQ(DB_LOAD_OK, reloaded.LoadWallet(firstRun));
    EXPECT_EQ(reloaded.GetVersion(), version);
    EXPECT_EQ(ReadMinVersion(walletFile), version);
    EXPECT_EQ(CountPqRecords(walletFile), std::make_pair(0, 0));
    EXPECT_TRUE(reloaded.mapPqKeys.empty());
}

TEST(WalletDb, PqRaisesMinVersion)
{
    RegtestNU5 regtest;
    std::string walletFile = FreshWalletFile("wallet_pq_minversion.dat");
    {
        bool firstRun;
        CWallet wallet(Params(), walletFile);
        LOCK(wallet.cs_wallet);
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(firstRun));
        wallet.SetMinVersion(FEATURE_LATEST);
        wallet.GenerateNewSeed();
        auto account = wallet.GenerateNewUnifiedSpendingKey().second;
        EXPECT_LT(wallet.GetVersion(), FEATURE_PQ);
        ExpectAddress(wallet.GenerateUnifiedAddress(account, {ReceiverType::PQ}));
        EXPECT_EQ(wallet.GetVersion(), FEATURE_PQ);
    }
    EXPECT_EQ(ReadMinVersion(walletFile), FEATURE_PQ);

    bool firstRun;
    CWallet reloaded(Params(), walletFile);
    LOCK(reloaded.cs_wallet);
    ASSERT_EQ(DB_LOAD_OK, reloaded.LoadWallet(firstRun));
    EXPECT_EQ(reloaded.GetVersion(), FEATURE_PQ);
}

TEST(WalletPqAddress, RevisionTwoRoundTrips)
{
    // Common decides validity; zcashd carries the revision, the PQ receiver and every
    // metadata item through decode and encode unchanged.
    RegtestNU5 regtest;
    KeyIO keyIO(Params());

    PqTransparentReceiver pq(PQ_SCHEME_BONSAI, uint256S("11"));
    UnifiedAddress pqOnly(UnifiedAddressRevision::R2);
    pqOnly.AddReceiver(pq);
    auto encoded = keyIO.EncodePaymentAddress(pqOnly);
    // Common picks the `tu` prefix for an address with a PQ receiver.
    EXPECT_EQ(encoded[0], 't') << encoded;
    auto decoded = keyIO.DecodePaymentAddress(encoded);
    ASSERT_TRUE(decoded.has_value());
    auto decodedUa = std::get<UnifiedAddress>(decoded.value());
    EXPECT_EQ(decodedUa, pqOnly);
    EXPECT_EQ(decodedUa.GetRevision(), UnifiedAddressRevision::R2);

    // A PQ lookup string is the canonical Revision 2 address of one PQ receiver.
    auto lookup = keyIO.EncodePqLookup(pq);
    EXPECT_EQ(lookup, encoded);
    EXPECT_EQ(keyIO.DecodePqLookup(lookup), pq);

    // Expiry metadata survives the round trip and reads back.
    UnifiedAddress expiring(UnifiedAddressRevision::R2);
    expiring.AddReceiver(pq);
    std::vector<uint8_t> height = {0x40, 0x42, 0x0f, 0x00};
    ASSERT_TRUE(expiring.AddMetadataItem(UnifiedMetadataItem(ZCASH_UA_TYPECODE_EXPIRY_HEIGHT, height)));
    auto expiringEncoded = keyIO.EncodePaymentAddress(expiring);
    auto expiringDecoded = keyIO.DecodePaymentAddress(expiringEncoded);
    ASSERT_TRUE(expiringDecoded.has_value());
    auto expiringUa = std::get<UnifiedAddress>(expiringDecoded.value());
    EXPECT_EQ(expiringUa, expiring);
    EXPECT_EQ(expiringUa.GetExpiryHeight(), 1000000);
    EXPECT_FALSE(expiringUa.GetExpiryTime().has_value());
    // A lookup string ignores Address Expiry items.
    EXPECT_EQ(keyIO.DecodePqLookup(expiringEncoded), pq);

    // A zero-length SHOULD-understand metadata item round-trips without UB.
    UnifiedAddress zeroMeta(UnifiedAddressRevision::R2);
    zeroMeta.AddReceiver(pq);
    ASSERT_TRUE(zeroMeta.AddMetadataItem(UnifiedMetadataItem(0xC0, {})));
    auto zeroMetaEncoded = keyIO.EncodePaymentAddress(zeroMeta);
    auto zeroMetaDecoded = keyIO.DecodePaymentAddress(zeroMetaEncoded);
    ASSERT_TRUE(zeroMetaDecoded.has_value());
    EXPECT_EQ(std::get<UnifiedAddress>(zeroMetaDecoded.value()), zeroMeta);
}

TEST(WalletPqKeys, LoadToleratesPartialRecords)
{
    RegtestNU5 regtest;
    CWallet wallet(Params());
    LOCK(wallet.cs_wallet);
    wallet.GenerateNewSeed();
    auto seedFp = wallet.GetMnemonicHDChain().value().GetSeedFingerprint();
    auto account = wallet.GenerateNewUnifiedSpendingKey().second;

    // A key without its pqaccount record, as a crash or a salvage can leave it.
    auto derived = PqDeriveKey(
        Params().NetworkIDString(), wallet.GetMnemonicSeed().value(),
        PqKeyOrigin(seedFp, account, 0), PqKeyMode::HighVolume);
    auto record = std::get<PqKeyRecord>(PqCommitKey(std::get<PqDerivedKey>(derived)));
    ASSERT_TRUE(wallet.LoadPqKey(record));
    ASSERT_TRUE(wallet.LoadPqIssued(record.origin, PqIssuance(false)));
    // An issued key of an account that salvage dropped, and an issuance without its key.
    auto orphan = record;
    orphan.origin = PqKeyOrigin(seedFp, account + 7, 0);
    orphan.commitment = uint256S("22");
    ASSERT_TRUE(wallet.LoadPqKey(orphan));
    ASSERT_TRUE(wallet.LoadPqIssued(orphan.origin, PqIssuance(false)));
    ASSERT_TRUE(wallet.LoadPqIssued(PqKeyOrigin(seedFp, account, 1), PqIssuance(false)));

    EXPECT_TRUE(wallet.LoadCaches());

    // The account's mode comes back from the key, so the next request keeps it.
    ASSERT_TRUE(wallet.GetPqAccount(account).has_value());
    EXPECT_EQ(wallet.GetPqAccount(account).value().mode, PqKeyMode::HighVolume);
    auto shown = ExpectAddress(wallet.GenerateUnifiedAddress(account, {ReceiverType::PQ}, diversifier_index_t(0)));
    EXPECT_EQ(shown.first.GetPqReceiver(), record.Receiver());

    // `LoadPqKey` and `PqKeyRecord::Unserialize` refuse null commitments.
    PqKeyRecord nullRecord = record;
    nullRecord.origin = PqKeyOrigin(seedFp, account, 2);
    nullRecord.commitment.SetNull();
    EXPECT_FALSE(wallet.LoadPqKey(nullRecord));
    EXPECT_EQ(wallet.mapPqCommitments.count(uint256()), 0);
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << nullRecord;
    PqKeyRecord deserialized;
    EXPECT_THROW(ss >> deserialized, std::ios_base::failure);

    // `AddPqKey` preserves an orphaned `pqissued` entry's issuance flags.
    auto orphanOrigin = PqKeyOrigin(seedFp, account, 1);
    ASSERT_TRUE(wallet.mapPqKeys.at(orphanOrigin).issued);
    ASSERT_TRUE(wallet.mapPqKeys.at(orphanOrigin).commitment.IsNull());
    auto derivedOrphan = PqDeriveKey(
        Params().NetworkIDString(), wallet.GetMnemonicSeed().value(),
        orphanOrigin, PqKeyMode::HighVolume);
    ASSERT_TRUE(std::holds_alternative<PqDerivedKey>(derivedOrphan));
    auto addedOrphan = wallet.AddPqKey(std::get<PqDerivedKey>(derivedOrphan));
    ASSERT_TRUE(std::holds_alternative<PqKeyRecord>(addedOrphan));
    EXPECT_TRUE(std::get<PqKeyRecord>(addedOrphan).issued);
    EXPECT_FALSE(std::get<PqKeyRecord>(addedOrphan).issuedWithOrchard);
    EXPECT_TRUE(wallet.mapPqKeys.at(orphanOrigin).issued);
}

TEST(WalletPqAddress, SelectorRespectsSpendingPolicyForRevisionTwo)
{
    RegtestNU5 regtest;
    CWallet wallet(Params());
    LOCK(wallet.cs_wallet);
    wallet.GenerateNewSeed();

    // Account A: index 0 has a regular P2PKH+Orchard address, and a PQ-only address.
    auto accountA = wallet.GenerateNewUnifiedSpendingKey().second;
    auto regular = ExpectAddress(wallet.GenerateUnifiedAddress(
        accountA, {ReceiverType::P2PKH, ReceiverType::Orchard}));
    ASSERT_TRUE(regular.first.GetP2PKHReceiver().has_value());

    UnifiedAddress p2pkhOnly(UnifiedAddressRevision::R2);
    ASSERT_TRUE(p2pkhOnly.AddReceiver(regular.first.GetP2PKHReceiver().value()));

    auto pqOnly = ExpectAddress(wallet.GenerateUnifiedAddress(accountA, {ReceiverType::PQ}));
    ASSERT_FALSE(pqOnly.first.GetOrchardReceiver().has_value());
    ASSERT_TRUE(pqOnly.first.GetPqReceiver().has_value());

    // Account B: fresh account whose PQ address pairs with Orchard.
    auto accountB = wallet.GenerateNewUnifiedSpendingKey().second;
    auto pqWithOrchard = ExpectAddress(wallet.GenerateUnifiedAddress(accountB, {ReceiverType::PQ}));
    ASSERT_TRUE(pqWithOrchard.first.GetOrchardReceiver().has_value());
    ASSERT_TRUE(pqWithOrchard.first.GetPqReceiver().has_value());

    // Revision 2 P2PKH-only UA:
    // - ShieldedOnly must return std::nullopt (never a wildcard all-pools selector).
    auto p2pkhShielded = wallet.ZTXOSelectorForAddress(
        p2pkhOnly, true, TransparentCoinbasePolicy::Disallow,
        UnifiedAccountSpendingPolicy::ShieldedOnly);
    EXPECT_FALSE(p2pkhShielded.has_value());

    // - ShieldedWithSingleTransparentAddress selects only that single transparent UA.
    auto p2pkhSingle = wallet.ZTXOSelectorForAddress(
        p2pkhOnly, true, TransparentCoinbasePolicy::Disallow,
        UnifiedAccountSpendingPolicy::ShieldedWithSingleTransparentAddress);
    ASSERT_TRUE(p2pkhSingle.has_value());
    EXPECT_TRUE(std::holds_alternative<UnifiedAddress>(p2pkhSingle->GetPattern()));
    EXPECT_TRUE(p2pkhSingle->SelectsTransparent());
    EXPECT_FALSE(p2pkhSingle->SelectsSprout());
    EXPECT_FALSE(p2pkhSingle->SelectsSapling());
    EXPECT_FALSE(p2pkhSingle->SelectsOrchard());

    // - AnyAddresses selects only the account's P2PKH pool.
    auto p2pkhAny = wallet.ZTXOSelectorForAddress(
        p2pkhOnly, true, TransparentCoinbasePolicy::Disallow,
        UnifiedAccountSpendingPolicy::AnyAddresses);
    ASSERT_TRUE(p2pkhAny.has_value());
    ASSERT_TRUE(std::holds_alternative<AccountZTXOPattern>(p2pkhAny->GetPattern()));
    EXPECT_EQ(std::get<AccountZTXOPattern>(p2pkhAny->GetPattern()).GetReceiverTypes(),
              std::set<ReceiverType>({ReceiverType::P2PKH}));
    EXPECT_TRUE(p2pkhAny->SelectsTransparent());
    EXPECT_FALSE(p2pkhAny->SelectsSprout());
    EXPECT_FALSE(p2pkhAny->SelectsSapling());
    EXPECT_FALSE(p2pkhAny->SelectsOrchard());

    // Revision 2 PQ-only UA:
    // - ShieldedOnly must return std::nullopt.
    auto pqOnlyShielded = wallet.ZTXOSelectorForAddress(
        pqOnly.first, true, TransparentCoinbasePolicy::Disallow,
        UnifiedAccountSpendingPolicy::ShieldedOnly);
    EXPECT_FALSE(pqOnlyShielded.has_value());

    // - ShieldedWithSingleTransparentAddress keeps the UA directly (matching only this UA's
    //   PQ receiver without linking other PQ addresses of the account) and never selects
    //   legacy transparent or shielded pools.
    auto pqOnlySingle = wallet.ZTXOSelectorForAddress(
        pqOnly.first, true, TransparentCoinbasePolicy::Disallow,
        UnifiedAccountSpendingPolicy::ShieldedWithSingleTransparentAddress);
    ASSERT_TRUE(pqOnlySingle.has_value());
    ASSERT_TRUE(std::holds_alternative<UnifiedAddress>(pqOnlySingle->GetPattern()));
    EXPECT_EQ(std::get<UnifiedAddress>(pqOnlySingle->GetPattern()), pqOnly.first);
    EXPECT_TRUE(pqOnlySingle->SelectsPq());
    EXPECT_FALSE(pqOnlySingle->SelectsTransparent());
    EXPECT_FALSE(pqOnlySingle->SelectsSprout());
    EXPECT_FALSE(pqOnlySingle->SelectsSapling());
    EXPECT_FALSE(pqOnlySingle->SelectsOrchard());

    // - AnyAddresses selects the account's PQ pool only.
    auto pqOnlyAny = wallet.ZTXOSelectorForAddress(
        pqOnly.first, true, TransparentCoinbasePolicy::Disallow,
        UnifiedAccountSpendingPolicy::AnyAddresses);
    ASSERT_TRUE(pqOnlyAny.has_value());
    ASSERT_TRUE(std::holds_alternative<AccountZTXOPattern>(pqOnlyAny->GetPattern()));
    EXPECT_EQ(std::get<AccountZTXOPattern>(pqOnlyAny->GetPattern()).GetReceiverTypes(),
              std::set<ReceiverType>({ReceiverType::PQ}));
    EXPECT_TRUE(pqOnlyAny->SelectsPq());
    EXPECT_FALSE(pqOnlyAny->SelectsTransparent());
    EXPECT_FALSE(pqOnlyAny->SelectsSprout());
    EXPECT_FALSE(pqOnlyAny->SelectsSapling());
    EXPECT_FALSE(pqOnlyAny->SelectsOrchard());

    // Revision 2 PQ+Orchard UA under ShieldedOnly selects Orchard only.
    auto pqOrchardShielded = wallet.ZTXOSelectorForAddress(
        pqWithOrchard.first, true, TransparentCoinbasePolicy::Disallow,
        UnifiedAccountSpendingPolicy::ShieldedOnly);
    ASSERT_TRUE(pqOrchardShielded.has_value());
    ASSERT_TRUE(std::holds_alternative<AccountZTXOPattern>(pqOrchardShielded->GetPattern()));
    EXPECT_EQ(std::get<AccountZTXOPattern>(pqOrchardShielded->GetPattern()).GetReceiverTypes(),
              std::set<ReceiverType>({ReceiverType::Orchard}));
    EXPECT_FALSE(pqOrchardShielded->SelectsPq());
    EXPECT_FALSE(pqOrchardShielded->SelectsTransparent());
    EXPECT_FALSE(pqOrchardShielded->SelectsSprout());
    EXPECT_FALSE(pqOrchardShielded->SelectsSapling());
    EXPECT_TRUE(pqOrchardShielded->SelectsOrchard());
}

TEST(WalletDb, MinVersionSurvivesSalvageAndReload)
{
    RegtestNU5 regtest;
    std::string walletFile = FreshWalletFile("wallet_pq_salvage.dat");
    libzcash::AccountId account;
    {
        bool firstRun;
        CWallet wallet(Params(), walletFile);
        LOCK(wallet.cs_wallet);
        ASSERT_EQ(DB_LOAD_OK, wallet.LoadWallet(firstRun));
        wallet.SetMinVersion(FEATURE_LATEST);
        wallet.GenerateNewSeed();
        account = wallet.GenerateNewUnifiedSpendingKey().second;
        ExpectAddress(wallet.GenerateUnifiedAddress(account, {ReceiverType::PQ}));
        EXPECT_EQ(wallet.GetVersion(), FEATURE_PQ);
    }
    EXPECT_EQ(ReadMinVersion(walletFile), FEATURE_PQ);

    // Flush and close the DB handle before invoking `-salvagewallet` (`Recover(..., true)`).
    bitdb.CloseDb(walletFile);
    bitdb.CheckpointLSN(walletFile);
    bitdb.mapFileUseCount.erase(walletFile);
    ASSERT_TRUE(CWalletDB::Recover(bitdb, walletFile, true));

    // `minversion` must be preserved directly by `Recover`.
    EXPECT_EQ(ReadMinVersion(walletFile), FEATURE_PQ);
    {
        bool firstRun;
        CWallet salvaged(Params(), walletFile);
        LOCK(salvaged.cs_wallet);
        ASSERT_EQ(DB_LOAD_OK, salvaged.LoadWallet(firstRun));
        EXPECT_EQ(salvaged.GetVersion(), FEATURE_PQ);
        EXPECT_TRUE(salvaged.GetPqAccount(account).has_value());
        EXPECT_EQ(salvaged.mapPqKeys.size(), 1);
    }

    // Defense-in-depth: even if `minversion` was somehow downgraded below FEATURE_PQ on a
    // wallet containing PQ records, reloading restores it in memory and on disk.
    ASSERT_TRUE(CWalletDB(walletFile).WriteMinVersion(FEATURE_LATEST));
    EXPECT_EQ(ReadMinVersion(walletFile), FEATURE_LATEST);
    {
        bool firstRun;
        CWallet restored(Params(), walletFile);
        LOCK(restored.cs_wallet);
        ASSERT_EQ(DB_LOAD_OK, restored.LoadWallet(firstRun));
        EXPECT_EQ(restored.GetVersion(), FEATURE_PQ);
    }
    EXPECT_EQ(ReadMinVersion(walletFile), FEATURE_PQ);
}

TEST(WalletPqAddress, RefusesExpiringRevisionTwoAddresses)
{
    RegtestNU5 regtest;
    CWallet wallet(Params());
    LOCK2(cs_main, wallet.cs_wallet);
    wallet.GenerateNewSeed();
    auto account = wallet.GenerateNewUnifiedSpendingKey().second;
    auto regular = ExpectAddress(wallet.GenerateUnifiedAddress(
        account, {ReceiverType::P2PKH, ReceiverType::Sapling}));

    // Build a Revision 2 UA with a payable receiver plus a PQ receiver.
    PqTransparentReceiver pq(PQ_SCHEME_BONSAI, uint256S("33"));
    UnifiedAddress baseUa(UnifiedAddressRevision::R2);
    ASSERT_TRUE(baseUa.AddReceiver(regular.first.GetP2PKHReceiver().value()));
    ASSERT_TRUE(baseUa.AddReceiver(pq));

    UnifiedAddress expiringHeight = baseUa;
    ASSERT_TRUE(expiringHeight.AddMetadataItem(
        UnifiedMetadataItem(ZCASH_UA_TYPECODE_EXPIRY_HEIGHT, {0x40, 0x42, 0x0f, 0x00})));

    UnifiedAddress expiringTime = baseUa;
    ASSERT_TRUE(expiringTime.AddMetadataItem(
        UnifiedMetadataItem(ZCASH_UA_TYPECODE_EXPIRY_TIME, {0x00, 0x94, 0x35, 0x77, 0x00, 0x00, 0x00, 0x00})));

    // Preferred recipient and miner address extraction accept the non-expiring UA and
    // refuse both expiring variants.
    const auto& consensus = Params().GetConsensus();
    EXPECT_TRUE(baseUa.GetPreferredRecipientAddress(consensus, 1).has_value());
    EXPECT_TRUE(ExtractMinerAddress(consensus, 1)(baseUa).has_value());
    for (const auto& expiring : {expiringHeight, expiringTime}) {
        EXPECT_FALSE(expiring.GetPreferredRecipientAddress(consensus, 1).has_value());
        EXPECT_FALSE(ExtractMinerAddress(consensus, 1)(expiring).has_value());
    }

    // `ResolvePayment` (via `WalletTxBuilder::PrepareTransaction`) refuses expiring
    // Revision 2 UAs with `AddressResolutionError::ExpiringAddressNotSupported`.
    auto selector = wallet.ZTXOSelectorForAccount(
        account, true, TransparentCoinbasePolicy::Disallow).value();
    WalletTxBuilder builder(Params(), minRelayTxFee);
    for (const auto& expiring : {expiringHeight, expiringTime}) {
        std::vector<Payment> payments{Payment(expiring, COIN, std::nullopt)};
        auto res = builder.PrepareTransaction(
            wallet,
            selector,
            SpendableInputs(),
            payments,
            chainActive,
            TransactionStrategy(PrivacyPolicy::AllowRevealedRecipients),
            std::nullopt,
            1);
        ASSERT_FALSE(res.has_value());
        auto* err = std::get_if<AddressResolutionError>(&res.error());
        ASSERT_NE(err, nullptr);
        EXPECT_EQ(*err, AddressResolutionError::ExpiringAddressNotSupported);
    }
}
