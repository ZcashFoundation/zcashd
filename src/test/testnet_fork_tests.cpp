// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "chainparams.h"
#include "consensus/upgrades.h"
#include "test/test_bitcoin.h"
#include "util/system.h"

#include <rust/bridge.h>

#include <boost/test/unit_test.hpp>

// -testnetmagic, Testnet -nuparams and -allowunshieldedcoinbase configure a private fork
// of Testnet, as Zakura's configured Testnet does (zakura-chain
// parameters/network/testnet.rs). The nu8pow2 network is one such fork.

namespace {

const std::string NU8_BRANCH_ID = "42e13092";
constexpr int NU8_HEIGHT = 4720144;

/** Selects Testnet with the given arguments, and restores the defaults afterwards. */
class TestnetForkSetup : public BasicTestingSetup
{
public:
    TestnetForkSetup() : BasicTestingSetup(CBaseChainParams::TESTNET) {}

    ~TestnetForkSetup()
    {
        ParseParameters(0, nullptr);
        SelectParams(CBaseChainParams::TESTNET);
        BOOST_CHECK(!ConfigureTestnetFromArgs().has_value());
        SelectParams(CBaseChainParams::MAIN);
    }

    std::optional<std::string> Configure(std::vector<std::string> args)
    {
        std::vector<const char*> argv{"zcashd", "-testnet"};
        for (const auto& arg : args) {
            argv.push_back(arg.c_str());
        }
        ParseParameters(argv.size(), argv.data());
        return ConfigureTestnetFromArgs();
    }
};

void CheckError(const std::optional<std::string>& error, const std::string& expected)
{
    BOOST_REQUIRE_MESSAGE(error.has_value(), "expected error: " + expected);
    BOOST_CHECK_MESSAGE(error->find(expected) != std::string::npos, *error);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(testnet_fork_tests, TestnetForkSetup)

BOOST_AUTO_TEST_CASE(options_refused_without_testnetmagic)
{
    CheckError(Configure({"-nuparams=" + NU8_BRANCH_ID + ":4720144"}), "-nuparams on Testnet requires -testnetmagic");
    CheckError(Configure({"-allowunshieldedcoinbase"}), "-allowunshieldedcoinbase requires -testnetmagic");
    CheckError(Configure({"-allowunshieldedcoinbase=0"}), "-allowunshieldedcoinbase requires -testnetmagic");

    // The public Testnet keeps its rules and public DNS seeds.
    BOOST_CHECK(!Configure({}).has_value());
    const auto& params = Params();
    const unsigned char publicMagic[4] = {0xfa, 0x1a, 0xf9, 0xbf};
    BOOST_CHECK(memcmp(params.MessageStart(), publicMagic, 4) == 0);
    BOOST_CHECK(params.GetConsensus().fCoinbaseMustBeShielded);
    BOOST_CHECK_EQUAL(params.GetConsensus().GetActivationHeight(Consensus::UPGRADE_NU8).value(), 4726000);
    BOOST_CHECK(!params.DNSSeeds().empty());
}

BOOST_AUTO_TEST_CASE(testnetmagic_applied)
{
    BOOST_REQUIRE(!Configure({"-testnetmagic=6e500003"}).has_value());
    const auto& params = Params();
    BOOST_CHECK_EQUAL(params.NetworkIDString(), "test");
    // Zakura's network_magic = [110, 80, 0, 3] for Nu8PowTestnet3.
    const unsigned char forkMagic[4] = {110, 80, 0, 3};
    BOOST_CHECK(memcmp(params.MessageStart(), forkMagic, 4) == 0);
    BOOST_CHECK_EQUAL(params.GetDefaultPort(), 18233);
    BOOST_CHECK_EQUAL(BaseParams().DataDir(), "testnet3");
    // A configured Testnet fork clears the public Testnet seeds.
    BOOST_CHECK(params.DNSSeeds().empty());
    BOOST_CHECK(params.FixedSeeds().empty());
    // The magic alone changes no consensus rule.
    BOOST_CHECK(params.GetConsensus().fCoinbaseMustBeShielded);
    BOOST_CHECK_EQUAL(params.GetConsensus().GetActivationHeight(Consensus::UPGRADE_NU8).value(), 4726000);

    // Uppercase hex is accepted and produces the same magic bytes.
    BOOST_REQUIRE(!Configure({"-testnetmagic=6E500003"}).has_value());
    BOOST_CHECK(memcmp(params.MessageStart(), forkMagic, 4) == 0);
    BOOST_CHECK(params.DNSSeeds().empty());
    BOOST_CHECK(params.FixedSeeds().empty());

    // Resetting to default public Testnet restores public magic and DNS seeds.
    BOOST_REQUIRE(!Configure({}).has_value());
    const unsigned char publicMagic[4] = {0xfa, 0x1a, 0xf9, 0xbf};
    BOOST_CHECK(memcmp(params.MessageStart(), publicMagic, 4) == 0);
    BOOST_CHECK(!params.DNSSeeds().empty());

    // Zakura reserves the Mainnet and Regtest magics (case-insensitively), and the magic must be 4 bytes.
    CheckError(Configure({"-testnetmagic=24e92764"}), "may not be the main network magic");
    CheckError(Configure({"-testnetmagic=24E92764"}), "may not be the main network magic");
    CheckError(Configure({"-testnetmagic=aae83f5f"}), "may not be the regtest network magic");
    CheckError(Configure({"-testnetmagic=AAE83F5F"}), "may not be the regtest network magic");
    // zcashd also reserves the public Testnet magic, so the guard cannot be bypassed.
    CheckError(Configure({"-testnetmagic=fa1af9bf", "-allowunshieldedcoinbase"}), "may not be the test network magic");
    CheckError(Configure({"-testnetmagic=FA1AF9BF", "-allowunshieldedcoinbase"}), "may not be the test network magic");
    CheckError(Configure({"-testnetmagic"}), "must be 8 hex digits");
    CheckError(Configure({"-testnetmagic="}), "must be 8 hex digits");
    CheckError(Configure({"-testnetmagic=6e5000"}), "must be 8 hex digits");
    CheckError(Configure({"-testnetmagic=6e50000300"}), "must be 8 hex digits");
    CheckError(Configure({"-testnetmagic=0x6e5000"}), "must be 8 hex digits");
    CheckError(Configure({"-testnetmagic=0x6e500003"}), "must be 8 hex digits");
    CheckError(Configure({"-testnetmagic=6e50000z"}), "must be 8 hex digits");
}

BOOST_AUTO_TEST_CASE(nu8_at_custom_testnet_height)
{
    BOOST_REQUIRE(!Configure({"-testnetmagic=6e500003", "-nuparams=" + NU8_BRANCH_ID + ":4720144"}).has_value());
    const auto& params = Params();
    const auto& consensus = params.GetConsensus();

    BOOST_CHECK_EQUAL(consensus.GetActivationHeight(Consensus::UPGRADE_NU8).value(), NU8_HEIGHT);
    BOOST_CHECK(!consensus.NetworkUpgradeActive(NU8_HEIGHT - 1, Consensus::UPGRADE_NU8));
    BOOST_CHECK(consensus.NetworkUpgradeActive(NU8_HEIGHT, Consensus::UPGRADE_NU8));
    BOOST_CHECK_EQUAL(CurrentEpochBranchId(NU8_HEIGHT - 1, consensus), NetworkUpgradeInfo[Consensus::UPGRADE_NU7].nBranchId);
    BOOST_CHECK_EQUAL(CurrentEpochBranchId(NU8_HEIGHT, consensus), 0x42e13092);

    // The other upgrades keep the public Testnet heights (Zakura's inherit_activation_heights)
    // and Overwinter..NU5 retain their public Testnet activation block hashes.
    const auto publicTestnetParams = CreateChainParamsWithNU7ForTesting(CBaseChainParams::TESTNET, 4465026);
    const CChainParams& publicTestnet = *publicTestnetParams;
    for (int i = Consensus::UPGRADE_OVERWINTER; i < Consensus::UPGRADE_NU8; i++) {
        BOOST_CHECK_EQUAL(
            consensus.vUpgrades[i].nActivationHeight,
            publicTestnet.GetConsensus().vUpgrades[i].nActivationHeight);
        BOOST_CHECK(consensus.vUpgrades[i].hashActivationBlock == publicTestnet.GetConsensus().vUpgrades[i].hashActivationBlock);
        if (i <= Consensus::UPGRADE_NU5) {
            BOOST_CHECK(consensus.vUpgrades[i].hashActivationBlock.has_value());
        }
    }

    // The Rust side derives the same branch ids from the configured heights.
    auto rustNetwork = params.RustNetwork();
    for (int height : {NU8_HEIGHT - 1, NU8_HEIGHT}) {
        BOOST_CHECK_EQUAL(consensus::branch_id(*rustNetwork, height), CurrentEpochBranchId(height, consensus));
    }
}

BOOST_AUTO_TEST_CASE(early_upgrade_override_clears_later_activation_hashes)
{
    const auto publicTestnetParams = CreateChainParamsWithNU7ForTesting(CBaseChainParams::TESTNET, 4465026);
    const CChainParams& publicTestnet = *publicTestnetParams;
    const std::string blossomBranchId = HexInt(NetworkUpgradeInfo[Consensus::UPGRADE_BLOSSOM].nBranchId);

    // Moving Blossom to a different height clears hashActivationBlock on Blossom and every
    // subsequent upgrade, while preserving earlier upgrades (Overwinter and Sapling).
    BOOST_REQUIRE(!Configure({"-testnetmagic=6e500003", "-nuparams=" + blossomBranchId + ":583000"}).has_value());
    const auto& consensus = Params().GetConsensus();
    BOOST_CHECK_EQUAL(consensus.GetActivationHeight(Consensus::UPGRADE_BLOSSOM).value(), 583000);
    BOOST_CHECK_EQUAL(consensus.nFutureTimestampSoftForkHeight, 583006);
    for (int i = Consensus::UPGRADE_OVERWINTER; i < Consensus::UPGRADE_BLOSSOM; ++i) {
        BOOST_CHECK(consensus.vUpgrades[i].hashActivationBlock.has_value());
        BOOST_CHECK(consensus.vUpgrades[i].hashActivationBlock == publicTestnet.GetConsensus().vUpgrades[i].hashActivationBlock);
    }
    for (int i = Consensus::UPGRADE_BLOSSOM; i < Consensus::MAX_NETWORK_UPGRADES; ++i) {
        BOOST_CHECK(!consensus.vUpgrades[i].hashActivationBlock.has_value());
    }

    // Passing Blossom's existing public Testnet height leaves Overwinter..NU5 hashes intact.
    BOOST_REQUIRE(!Configure({"-testnetmagic=6e500003", "-nuparams=" + blossomBranchId + ":584000"}).has_value());
    for (int i = Consensus::UPGRADE_OVERWINTER; i <= Consensus::UPGRADE_NU5; ++i) {
        BOOST_CHECK(consensus.vUpgrades[i].hashActivationBlock.has_value());
        BOOST_CHECK(consensus.vUpgrades[i].hashActivationBlock == publicTestnet.GetConsensus().vUpgrades[i].hashActivationBlock);
    }
}

BOOST_AUTO_TEST_CASE(testnet_nuparams_checks)
{
    const std::string magic = "-testnetmagic=6e500003";
    const std::string canopyBranchId = HexInt(NetworkUpgradeInfo[Consensus::UPGRADE_CANOPY].nBranchId);
    const std::string nu5BranchId = HexInt(NetworkUpgradeInfo[Consensus::UPGRADE_NU5].nBranchId);
    const std::string nu6BranchId = HexInt(NetworkUpgradeInfo[Consensus::UPGRADE_NU6].nBranchId);
    const std::string nu6_1BranchId = HexInt(NetworkUpgradeInfo[Consensus::UPGRADE_NU6_1].nBranchId);
    const std::string nu6_2BranchId = HexInt(NetworkUpgradeInfo[Consensus::UPGRADE_NU6_2].nBranchId);
    const std::string nu6_3BranchId = HexInt(NetworkUpgradeInfo[Consensus::UPGRADE_NU6_3].nBranchId);
    const std::string nu7BranchId = HexInt(NetworkUpgradeInfo[Consensus::UPGRADE_NU7].nBranchId);
    const std::string testDummyBranchId = HexInt(NetworkUpgradeInfo[Consensus::UPGRADE_TESTDUMMY].nBranchId);
    const std::string zfutureBranchId = HexInt(NetworkUpgradeInfo[Consensus::UPGRADE_ZFUTURE].nBranchId);

    // The Regtest checks.
    CheckError(Configure({magic, "-nuparams=42e13092"}), "malformed");
    CheckError(Configure({magic, "-nuparams=42e13092:x"}), "Invalid nActivationHeight");
    CheckError(Configure({magic, "-nuparams=42e13092:2147483648"}), "Invalid nActivationHeight");
    CheckError(Configure({magic, "-nuparams=42e13092:-2147483649"}), "Invalid nActivationHeight");
    CheckError(Configure({magic, "-nuparams=deadbeef:4720144"}), "Invalid network upgrade");
    CheckError(Configure({magic, "-nuparams=00000000:100"}), "Invalid network upgrade");
    // Zakura's checks: a positive height, upgrades in order, and no shared heights.
    CheckError(Configure({magic, "-nuparams=42e13092:0"}), "must be positive");
    CheckError(Configure({magic, "-nuparams=42e13092:-1"}), "must be positive");
    CheckError(Configure({magic, "-nuparams=42e13092:4465026"}), "must activate after");
    CheckError(Configure({magic, "-nuparams=42e13092:4000000"}), "must activate after");
    CheckError(Configure({magic, "-nuparams=" + testDummyBranchId + ":5000000"}),
        "cannot be scheduled on Testnet");
    CheckError(Configure({magic, "-nuparams=" + zfutureBranchId + ":5000000"}),
        "cannot be scheduled on Testnet");

    // Duplicate -nuparams entries for the same upgrade are rejected.
    CheckError(Configure({magic, "-nuparams=" + NU8_BRANCH_ID + ":4720144",
        "-nuparams=" + NU8_BRANCH_ID + ":4720145"}),
        "Duplicate -nuparams entry for NU8");
    CheckError(Configure({magic, "-nuparams=" + NU8_BRANCH_ID + ":4720144",
        "-nuparams=" + NU8_BRANCH_ID + ":4720144"}),
        "Duplicate -nuparams entry for NU8");

    // Moving an upgrade onto or past the end of a fixed funding stream is an error, not an abort.
    CheckError(Configure({magic, "-nuparams=" + nu6BranchId + ":3400000"}),
        "unsupported upgrade schedule");
    auto exactNu6Err = Configure({magic, "-nuparams=" + nu6BranchId + ":3396000"});
    CheckError(exactNu6Err, "unsupported upgrade schedule");
    CheckError(exactNu6Err, "Illegal start/end height combination");
    auto exactCanopyErr = Configure({magic, "-nuparams=" + canopyBranchId + ":2796000",
        "-nuparams=" + nu5BranchId + ":2800000"});
    CheckError(exactCanopyErr, "unsupported upgrade schedule");
    CheckError(exactCanopyErr, "Illegal start/end height combination");
    auto exactNu6_1Err = Configure({magic,
        "-nuparams=" + nu6_1BranchId + ":4476000",
        "-nuparams=" + nu6_2BranchId + ":4476001",
        "-nuparams=" + nu6_3BranchId + ":4476002",
        "-nuparams=" + nu7BranchId + ":4476003"});
    CheckError(exactNu6_1Err, "unsupported upgrade schedule");
    CheckError(exactNu6_1Err, "Illegal start/end height combination");

    // Direct funding stream and lockbox stream checks reject startHeight >= endHeight cleanly.
    {
        Consensus::Params consensusCopy = Params().GetConsensus();
        auto validateResult = Consensus::FundingStream::ValidateFundingStream(
            consensusCopy, 3396000, 3396000, {Consensus::Lockbox()});
        BOOST_REQUIRE(std::holds_alternative<Consensus::FundingStreamError>(validateResult));
        BOOST_CHECK(std::get<Consensus::FundingStreamError>(validateResult) == Consensus::FundingStreamError::ILLEGAL_RANGE);

        BOOST_CHECK_THROW(
            consensusCopy.AddZIP207LockboxStream(Params(), Consensus::FS_DEFERRED, 3396000, 3396000),
            std::runtime_error);
        BOOST_CHECK_THROW(
            consensusCopy.AddZIP207LockboxStream(Params(), Consensus::FS_DEFERRED, 3396001, 3396000),
            std::runtime_error);
    }

    // Moving NU7 earlier recomputes the derived ZIP 214 Revision 3 funding stream end heights.
    // With NU7 at 4,400,000, the pre-NU7 end height 4,476,000 shifts to 4,400,000 + 3 * 76,000 = 4,628,000.
    BOOST_REQUIRE(!Configure({magic, "-nuparams=" + nu7BranchId + ":4400000",
        "-nuparams=" + NU8_BRANCH_ID + ":4720144"}).has_value());
    {
        const auto& consensus = Params().GetConsensus();
        BOOST_CHECK_EQUAL(consensus.GetActivationHeight(Consensus::UPGRADE_NU7).value(), 4400000);
        BOOST_CHECK_EQUAL(consensus.GetActivationHeight(Consensus::UPGRADE_NU8).value(), 4720144);
        BOOST_CHECK_EQUAL(consensus.HeightForHalving(3).value(), 4628000);
        BOOST_CHECK_EQUAL(consensus.vFundingStreams[Consensus::FS_FPF_ZCG_H3]->GetEndHeight(), 4628000);
        BOOST_CHECK_EQUAL(consensus.vFundingStreams[Consensus::FS_CCF_H3]->GetEndHeight(), 4628000);
    }

    // Moving NU7 past the pre-NU7 third halving leaves the Revision 2 end heights at 4,476,000.
    BOOST_REQUIRE(!Configure({magic, "-nuparams=" + nu7BranchId + ":4500001",
        "-nuparams=42e13092:4500002"}).has_value());
    BOOST_CHECK_EQUAL(Params().GetConsensus().GetActivationHeight(Consensus::UPGRADE_NU7).value(), 4500001);
    BOOST_CHECK_EQUAL(Params().GetConsensus().GetActivationHeight(Consensus::UPGRADE_NU8).value(), 4500002);
    BOOST_CHECK_EQUAL(Params().GetConsensus().vFundingStreams[Consensus::FS_FPF_ZCG_H3]->GetEndHeight(), 4476000);
    BOOST_CHECK_EQUAL(Params().GetConsensus().vFundingStreams[Consensus::FS_CCF_H3]->GetEndHeight(), 4476000);
}

BOOST_AUTO_TEST_CASE(configure_atomicity_on_error)
{
    const std::string nu6BranchId = HexInt(NetworkUpgradeInfo[Consensus::UPGRADE_NU6].nBranchId);
    BOOST_REQUIRE(!Configure({
        "-testnetmagic=6e500003",
        "-nuparams=" + NU8_BRANCH_ID + ":4720144",
        "-allowunshieldedcoinbase",
    }).has_value());

    const unsigned char forkMagic[4] = {110, 80, 0, 3};
    auto checkPreviousConfigIntact = [&]() {
        const auto& params = Params();
        BOOST_CHECK(memcmp(params.MessageStart(), forkMagic, 4) == 0);
        BOOST_CHECK_EQUAL(params.GetConsensus().GetActivationHeight(Consensus::UPGRADE_NU8).value(), NU8_HEIGHT);
        BOOST_CHECK(!params.GetConsensus().fCoinbaseMustBeShielded);
        BOOST_CHECK(params.DNSSeeds().empty());
        BOOST_CHECK(params.FixedSeeds().empty());
    };

    CheckError(Configure({"-testnetmagic=6e5000"}), "must be 8 hex digits");
    checkPreviousConfigIntact();

    CheckError(Configure({"-nuparams=" + NU8_BRANCH_ID + ":4720145"}), "-nuparams on Testnet requires -testnetmagic");
    checkPreviousConfigIntact();

    CheckError(Configure({"-testnetmagic=11223344",
        "-nuparams=" + NU8_BRANCH_ID + ":4720145",
        "-nuparams=" + NU8_BRANCH_ID + ":4720146"}),
        "Duplicate -nuparams entry for NU8");
    checkPreviousConfigIntact();

    CheckError(Configure({"-testnetmagic=11223344", "-nuparams=" + nu6BranchId + ":3396000"}),
        "unsupported upgrade schedule");
    checkPreviousConfigIntact();
}

BOOST_AUTO_TEST_CASE(coinbase_shielding_off)
{
    BOOST_REQUIRE(!Configure({"-testnetmagic=6e500003", "-allowunshieldedcoinbase"}).has_value());
    BOOST_CHECK(!Params().GetConsensus().fCoinbaseMustBeShielded);

    BOOST_REQUIRE(!Configure({"-testnetmagic=6e500003", "-allowunshieldedcoinbase=0"}).has_value());
    BOOST_CHECK(Params().GetConsensus().fCoinbaseMustBeShielded);
}

BOOST_AUTO_TEST_SUITE_END()
