// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include <gtest/gtest.h>

#include "amount.h"
#include "chainparams.h"
#include "consensus/funding.h"
#include "consensus/params.h"
#include "key_io.h"
#include "main.h"
#include "script/script.h"
#include "script/standard.h"

#include <map>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

extern bool ComputeLockboxDeltas(
    const CChainParams& chainparams,
    int nHeight,
    CAmount blockSubsidy,
    const char* corruptionHint,
    CAmount& lockboxValue,
    CAmount& fdldfValue);

// Lane pools-1: the ZIP 237 numerator and bonus per network, the funding streams over the
// reissuance bonus, and the ZIP 1018 FDLDF stream. Expected values come from Zakura's
// tests in zakura-chain/src/parameters/network/subsidy/tests.rs,
// tests/zip218_rounding.rs and tests/zip218_funding_streams.rs.

namespace {

/** Regtest consensus parameters with every upgrade through NU6.3 at height 1 and NU7 at nu7Height. */
Consensus::Params Nu7Regtest(int nu7Height)
{
    Consensus::Params params = Params(CBaseChainParams::REGTEST).GetConsensus();
    for (int i = Consensus::UPGRADE_OVERWINTER; i <= Consensus::UPGRADE_NU6_3; i++) {
        params.vUpgrades[i].nActivationHeight = 1;
    }
    params.vUpgrades[Consensus::UPGRADE_NU7].nActivationHeight = nu7Height;
    return params;
}

/**
 * Regtest with the pre-Blossom halving interval `interval`, as Zakura's `custom_network`
 * configures it: Blossom doubles the interval, and NU7 triples it again. zcashd stores the
 * intervals as `int`, so `interval` must be at most INT_MAX / 6.
 */
Consensus::Params CustomInterval(int interval)
{
    Consensus::Params params = Nu7Regtest(1);
    params.nPreBlossomSubsidyHalvingInterval = interval;
    params.nPostBlossomSubsidyHalvingInterval = POST_BLOSSOM_HALVING_INTERVAL(interval);
    params.nPostNU7SubsidyHalvingInterval = POST_NU7_HALVING_INTERVAL(interval);
    return params;
}

/** ceil(balance * numerator / 10^10) in 128 bits, the reference bonus. */
CAmount ReferenceBonus(CAmount balance, int64_t numerator)
{
    const __int128 product = __int128(balance) * numerator;
    return CAmount((product + 9999999999) / 10000000000);
}

/** The funding stream elements at `height`, keyed by recipient kind, for a subsidy. */
std::map<std::string, CAmount> Streams(const Consensus::Params& params, int height, CAmount subsidy)
{
    std::map<std::string, CAmount> out;
    for (const auto& [recipient, value] : params.GetActiveFundingStreamElements(height, subsidy)) {
        std::string key;
        if (const auto* lockbox = std::get_if<Consensus::Lockbox>(&recipient)) {
            key = lockbox->Id() == Consensus::Lockbox::FDLDF_POOL ? "Fdldf" : "Deferred";
        } else if (std::holds_alternative<CScript>(recipient)) {
            key = "Address";
        } else {
            key = "Sapling";
        }
        out[key] += value;
    }
    return out;
}

} // namespace

// case-100 (nu8-342): the ZIP 237 numerator is floor(LN2_SCALED / PostNU7HalvingInterval)
// on each network. Zakura: `reissuance_fraction_matches_zebra_nu7_intervals`.
TEST(NU8NSM, ReissuanceNumeratorPerNetwork) {
    for (const auto& [name, params, numerator] :
         std::vector<std::tuple<std::string, Consensus::Params, int64_t>>{
             {"mainnet", Params(CBaseChainParams::MAIN).GetConsensus(), 1375},
             {"testnet", Params(CBaseChainParams::TESTNET).GetConsensus(), 1375},
             {"regtest", Params(CBaseChainParams::REGTEST).GetConsensus(), 8022777},
             {"interval 144", CustomInterval(144), 8022777},
             {"interval 840000", CustomInterval(840000), 1375},
             // Zakura's numerator-1 network (interval 1,155,280,000) needs a post-NU7
             // interval above INT_MAX, which zcashd cannot configure; this is the largest.
             {"interval 357913941", CustomInterval(357913941), 3}}) {
        EXPECT_EQ(params.NSMBlockSubsidyFractionNumerator(), numerator) << name;
        // The bonus is ungated: it does not depend on a reissuance height.
        EXPECT_EQ(params.NSMReissuanceBonus(1), 1) << name;
        EXPECT_EQ(params.NSMReissuanceBonus(10000000000), numerator) << name;
    }
}

// case-101 (nu8-41, nu8-342): below the crossing the subsidy is the halving subsidy, and from
// it the bonus is added. (a) Testnet's NU7 height gives the crossing 7,305,222; (b) Mainnet
// with NU7 at 3,543,000 gives 8,940,474; (c) default Regtest has none.
TEST(NU8NSM, ReissuanceAcrossTheBoundary) {
    const auto testnet = CreateChainParamsWithNU7ForTesting(CBaseChainParams::TESTNET, 4465026);
    const auto mainnet = CreateChainParamsWithNU7ForTesting(CBaseChainParams::MAIN, 3543000);
    for (const auto& [params, crossing] : std::vector<std::pair<const Consensus::Params*, int>>{
             {&testnet->GetConsensus(), 7305222}, {&mainnet->GetConsensus(), 8940474}}) {
        ASSERT_EQ(params->NSMReissuanceHeight(), crossing);
        const CAmount balance = 10000000000;
        EXPECT_FALSE(params->IsNSMReissuanceActive(crossing - 1));
        EXPECT_EQ(params->AdditionalBlockSubsidy(crossing - 1, balance), 0);
        for (int height : {crossing, crossing + 1}) {
            EXPECT_TRUE(params->IsNSMReissuanceActive(height));
            EXPECT_EQ(params->AdditionalBlockSubsidy(height, balance), 1375);
        }
    }

    // Default Testnet's NU7 height is the one above.
    EXPECT_EQ(Params(CBaseChainParams::TESTNET).GetConsensus().NSMReissuanceHeight(), 7305222);

    // (c) The Regtest reserve never falls below the reference: no crossing, so no bonus,
    // though the ungated bonus still applies Regtest's numerator.
    for (int nu7 : {1, 300}) {
        const auto regtest = Nu7Regtest(nu7);
        EXPECT_EQ(regtest.NSMReissuanceHeight(), std::nullopt);
        EXPECT_EQ(regtest.AdditionalBlockSubsidy(1000000, 10000000000), 0);
        EXPECT_EQ(regtest.NSMReissuanceBonus(10000000000), 8022777);
    }
}

// case-102 (nu8-342): the bonus is ceil(balance * numerator / 10^10) and never exceeds the
// balance. MAX_MONEY times the Regtest numerator overflows an int64_t. Zakura:
// `custom_reissuance_rounds_up_and_preserves_the_halving_interval`.
TEST(NU8NSM, ReissuanceBonusRounding) {
    for (const auto& params : {Params(CBaseChainParams::MAIN).GetConsensus(), Params(CBaseChainParams::REGTEST).GetConsensus()}) {
        const int64_t numerator = params.NSMBlockSubsidyFractionNumerator();
        for (CAmount balance : {CAmount(0), CAmount(1), CAmount(9999999999), CAmount(10000000000),
                                CAmount(10000000001), MAX_MONEY}) {
            const CAmount bonus = params.NSMReissuanceBonus(balance);
            EXPECT_EQ(bonus, ReferenceBonus(balance, numerator)) << numerator << " " << balance;
            EXPECT_LE(bonus, balance) << numerator << " " << balance;
        }
    }
    const auto regtest = Params(CBaseChainParams::REGTEST).GetConsensus();
    EXPECT_EQ(regtest.NSMReissuanceBonus(9999999999), 8022777);
    EXPECT_EQ(regtest.NSMReissuanceBonus(10000000001), 8022778);
    EXPECT_EQ(regtest.NSMReissuanceBonus(MAX_MONEY), 1684783170000);
    const auto mainnet = Params(CBaseChainParams::MAIN).GetConsensus();
    EXPECT_EQ(mainnet.NSMReissuanceBonus(MAX_MONEY), 288750000);

    // Zakura's mixed-network run: a 1,000,001,818,000 zatoshi parent balance on a
    // 144-block network pays 802,279,159.
    EXPECT_EQ(CustomInterval(144).NSMReissuanceBonus(1000001818000), 802279159);
}

// case-103 (nu8-43, nu8-132): once reissuance starts, each funding stream takes
// floor((halving subsidy + bonus) * numerator / denominator), and the v7 coinbase deposits
// that into the lockbox. Zakura: `funding_streams_round_once_over_the_reissuance_bonus`.
TEST(NU8Lockbox, StreamsUseSubsidyPlusBonus) {
    const int reissuance = 3;
    auto params = Nu7Regtest(2);
    params.nTestNSMReissuanceHeight = reissuance;
    const auto& keys = Params(CBaseChainParams::REGTEST);
    params.vFundingStreams[Consensus::FS_DEFERRED] = Consensus::FundingStream::ParseFundingStream(
        params, keys, 1, 100, std::vector<std::string>(64, "DEFERRED_POOL"), true);
    // The grants share in the FDLDF lockbox, as from NU8 (ZIP 1018).
    params.vFundingStreams[Consensus::FS_FDLDF_H3] = Consensus::FundingStream::ParseFundingStream(
        params, keys, 1, 100, std::vector<std::string>(64, "FDLDF_POOL"), true);
    ASSERT_TRUE(params.IsNSMReissuanceActive(reissuance));
    ASSERT_FALSE(params.IsNSMReissuanceActive(reissuance - 1));

    const CAmount halving = params.GetBlockSubsidy(reissuance);
    bool separateFloorsDiffer = false;
    for (CAmount balance : {CAmount(0), CAmount(1), CAmount(10000000000), MAX_MONEY}) {
        const CAmount bonus = params.AdditionalBlockSubsidy(reissuance, balance);
        const CAmount subsidy = halving + bonus;
        const CAmount deferred = subsidy * 12 / 100;
        const CAmount fdldf = subsidy * 8 / 100;
        EXPECT_EQ(Streams(params, reissuance, subsidy),
                  (std::map<std::string, CAmount>{{"Deferred", deferred}, {"Fdldf", fdldf}}))
            << balance;

        const auto issuance = GetV7CoinbaseIssuance(params, reissuance, subsidy, 0);
        EXPECT_EQ(issuance.lockboxDeposits,
                  (std::vector<std::pair<uint32_t, CAmount>>{{0, deferred}, {1, fdldf}}))
            << balance;
        EXPECT_EQ(issuance.CoinbaseDelta(), subsidy - deferred - fdldf) << balance;

        separateFloorsDiffer |= halving * 12 / 100 + bonus * 12 / 100 != deferred;
    }
    EXPECT_TRUE(separateFloorsDiffer) << "some balance must tell one floor over the sum from two floors";

    // Before reissuance the streams take the halving subsidy alone.
    EXPECT_EQ(Streams(params, reissuance - 1, params.GetBlockSubsidy(reissuance - 1)).at("Deferred"),
              params.GetBlockSubsidy(reissuance - 1) * 12 / 100);
}

// case-108 (nu8-129 to nu8-133, nu8-319): from NU8 activation A, the Major Grants share goes
// to the FDLDF lockbox until E, the end of ZIP 214 Revision 2; with A >= E nothing changes.
// Zakura: `fdldf_takes_the_major_grants_share_from_nu8`, with Testnet NU7 at 4,386,000 and
// NU8 at 4,400,001.
TEST(NU8Lockbox, FdldfRedirectAtEveryChangeHeight) {
    const int nu7 = 4386000;
    const int nu8 = 4400001;
    const auto chainparams = CreateTestnetParamsWithNU8ForTesting(nu8, nu7);
    const auto& params = chainparams->GetConsensus();
    const int end = params.HeightForHalving(3).value();
    // E = N + 3 * (H3 - N), with Testnet's unadjusted third halving H3 = 4,476,000.
    ASSERT_EQ(end, nu7 + 3 * (4476000 - nu7));
    ASSERT_LT(nu8, end);

    const auto& grants = params.vFundingStreams[Consensus::FS_FPF_ZCG_H3];
    const auto& fdldf = params.vFundingStreams[Consensus::FS_FDLDF_H3];
    ASSERT_TRUE(grants.has_value());
    ASSERT_TRUE(fdldf.has_value());
    EXPECT_EQ(grants->GetEndHeight(), nu8);
    EXPECT_EQ(fdldf->GetStartHeight(), nu8);
    EXPECT_EQ(fdldf->GetEndHeight(), end);
    for (const auto& recipient : fdldf->GetRecipients()) {
        EXPECT_TRUE(recipient == Consensus::FundingStreamRecipient(Consensus::Lockbox(Consensus::Lockbox::FDLDF_POOL)));
    }

    const CAmount subsidy = 100000000;
    using M = std::map<std::string, CAmount>;
    EXPECT_EQ(Streams(params, nu8 - 1, subsidy), (M{{"Address", 8000000}, {"Deferred", 12000000}}));
    for (int height : {nu8, nu8 + 1, end - 1}) {
        EXPECT_EQ(Streams(params, height, subsidy), (M{{"Fdldf", 8000000}, {"Deferred", 12000000}})) << height;
    }
    EXPECT_EQ(Streams(params, end, subsidy), M{});

    // At the real subsidy: a third of 156,250,000 after NU7, and the deposits by lockbox.
    for (int height : {nu8, end - 1}) {
        const CAmount real = params.GetBlockSubsidy(height);
        EXPECT_EQ(real, 52083333) << height;
        EXPECT_EQ(GetV7CoinbaseIssuance(params, height, real, 0).lockboxDeposits,
                  (std::vector<std::pair<uint32_t, CAmount>>{{0, real * 12 / 100}, {1, real * 8 / 100}}))
            << height;
    }
    EXPECT_EQ(GetV7CoinbaseIssuance(params, nu8 - 1, subsidy, 0).lockboxDeposits,
              (std::vector<std::pair<uint32_t, CAmount>>{{0, 12000000}}));

    // Testnet activates NU8 after the grants stream ends, so the lockbox never pays.
    const auto late = CreateTestnetParamsWithNU8ForTesting(4726000);
    EXPECT_EQ(late->GetConsensus().HeightForHalving(3).value(), 4497948);
    for (const auto* p : {&late->GetConsensus(), &Params(CBaseChainParams::TESTNET).GetConsensus()}) {
        EXPECT_FALSE(p->vFundingStreams[Consensus::FS_FDLDF_H3].has_value());
        ASSERT_TRUE(p->vFundingStreams[Consensus::FS_FPF_ZCG_H3].has_value());
        EXPECT_EQ(p->vFundingStreams[Consensus::FS_FPF_ZCG_H3]->GetEndHeight(), p->HeightForHalving(3).value());
    }

    // The stream reports Zakura's receiver name.
    EXPECT_EQ(std::string(Consensus::FundingStreamInfo[Consensus::FS_FDLDF_H3].recipient),
              "Future Dev and Legal Defense Fund Lockbox");
    EXPECT_EQ(Consensus::FundingStreamInfo[Consensus::FS_FDLDF_H3].valueNumerator, 8u);
}

TEST(NU8Lockbox, MainnetGrantsRedirectAtActivation) {
    const auto& params = Params(CBaseChainParams::MAIN).GetConsensus();
    constexpr int nu8 = 3685000;
    constexpr int end = 6132390;
    const auto& fdldf = params.vFundingStreams[Consensus::FS_FDLDF_H3];
    ASSERT_TRUE(fdldf.has_value());
    EXPECT_EQ(fdldf->GetStartHeight(), nu8);
    EXPECT_EQ(fdldf->GetEndHeight(), end);

    using M = std::map<std::string, CAmount>;
    EXPECT_EQ(Streams(params, nu8 - 1, params.GetBlockSubsidy(nu8 - 1)),
              (M{{"Address", 4166666}, {"Deferred", 6249999}}));
    for (int height : {nu8, nu8 + 1, end - 1}) {
        const auto subsidy = params.GetBlockSubsidy(height);
        EXPECT_EQ(Streams(params, height, subsidy), (M{{"Fdldf", 4166666}, {"Deferred", 6249999}})) << height;
        EXPECT_EQ(GetV7CoinbaseIssuance(params, height, subsidy, 0).lockboxDeposits,
                  (std::vector<std::pair<uint32_t, CAmount>>{{0, 6249999}, {1, 4166666}})) << height;
    }
    EXPECT_EQ(Streams(params, end, params.GetBlockSubsidy(end)), M{});
}

// A Regtest -fundingstream recipient may name either lockbox.
TEST(NU8Lockbox, ParseNamesEitherLockbox) {
    const auto params = Nu7Regtest(2);
    const auto& keys = Params(CBaseChainParams::REGTEST);
    for (const auto& [name, id] : std::vector<std::pair<std::string, uint32_t>>{
             {"DEFERRED_POOL", Consensus::Lockbox::DEFERRED_POOL}, {"FDLDF_POOL", Consensus::Lockbox::FDLDF_POOL}}) {
        const auto fs = Consensus::FundingStream::ParseFundingStream(
            params, keys, 1, 100, std::vector<std::string>(64, name), true);
        const auto recipient = fs.Recipient(params, 50);
        const auto* lockbox = std::get_if<Consensus::Lockbox>(&recipient);
        ASSERT_NE(lockbox, nullptr) << name;
        EXPECT_EQ(lockbox->Id(), id) << name;
    }
    EXPECT_FALSE(Consensus::Lockbox(0) == Consensus::Lockbox(1));
    EXPECT_TRUE(Consensus::Lockbox(0) < Consensus::Lockbox(1));
    EXPECT_TRUE(Consensus::Lockbox() == Consensus::Lockbox(Consensus::Lockbox::DEFERRED_POOL));
}

// AddZIP1018GrantsStreams boundary cases: A <= startHeight sends the entire range to
// FS_FDLDF_H3 (omitting FS_FPF_ZCG_H3), and A == endHeight leaves FS_FPF_ZCG_H3 intact
// (omitting FS_FDLDF_H3).
TEST(NU8Lockbox, AddZIP1018GrantsStreamsBoundaryCases) {
    const auto& keys = Params(CBaseChainParams::REGTEST);
    const std::string addr = KeyIO(keys).EncodeDestination(CScriptID(CScript() << OP_TRUE));
    const std::vector<std::string> addresses(64, addr);
    const int startHeight = 10;
    const int endHeight = 50;

    for (int nu8Height : {startHeight - 5, startHeight}) {
        Consensus::Params params = Nu7Regtest(1);
        params.vUpgrades[Consensus::UPGRADE_NU8].nActivationHeight = nu8Height;
        params.AddZIP1018GrantsStreams(keys, startHeight, endHeight, addresses);

        EXPECT_FALSE(params.vFundingStreams[Consensus::FS_FPF_ZCG_H3].has_value()) << nu8Height;
        const auto& fdldf = params.vFundingStreams[Consensus::FS_FDLDF_H3];
        ASSERT_TRUE(fdldf.has_value()) << nu8Height;
        EXPECT_EQ(fdldf->GetStartHeight(), startHeight) << nu8Height;
        EXPECT_EQ(fdldf->GetEndHeight(), endHeight) << nu8Height;
        for (const auto& recipient : fdldf->GetRecipients()) {
            EXPECT_TRUE(
                recipient == Consensus::FundingStreamRecipient(Consensus::Lockbox(Consensus::Lockbox::FDLDF_POOL)))
                << nu8Height;
        }
    }

    {
        Consensus::Params params = Nu7Regtest(1);
        params.vUpgrades[Consensus::UPGRADE_NU8].nActivationHeight = endHeight;
        params.AddZIP1018GrantsStreams(keys, startHeight, endHeight, addresses);

        EXPECT_FALSE(params.vFundingStreams[Consensus::FS_FDLDF_H3].has_value());
        const auto& grants = params.vFundingStreams[Consensus::FS_FPF_ZCG_H3];
        ASSERT_TRUE(grants.has_value());
        EXPECT_EQ(grants->GetStartHeight(), startHeight);
        EXPECT_EQ(grants->GetEndHeight(), endHeight);
    }

    // On Testnet with A == E (4,497,948), FDLDF is omitted and grants run to E.
    const auto atEnd = CreateTestnetParamsWithNU8ForTesting(4497948);
    EXPECT_EQ(atEnd->GetConsensus().HeightForHalving(3).value(), 4497948);
    EXPECT_FALSE(atEnd->GetConsensus().vFundingStreams[Consensus::FS_FDLDF_H3].has_value());
    ASSERT_TRUE(atEnd->GetConsensus().vFundingStreams[Consensus::FS_FPF_ZCG_H3].has_value());
    EXPECT_EQ(atEnd->GetConsensus().vFundingStreams[Consensus::FS_FPF_ZCG_H3]->GetEndHeight(), 4497948);
}

// Two active regtest funding streams targeting the same lockbox ID with identical amounts
// must sum rather than deduplicate in both GetV7CoinbaseIssuance and ComputeLockboxDeltas,
// and an unknown lockbox ID must fail ComputeLockboxDeltas cleanly.
TEST(NU8Lockbox, SameLockboxStreamsSumWithoutDeduplication) {
    struct ScopedRegtestStreams {
        std::vector<int> savedUpgrades;
        std::vector<std::pair<Consensus::FundingStreamIndex, std::optional<Consensus::FundingStream>>> savedStreams;

        ScopedRegtestStreams() {
            SelectParams(CBaseChainParams::REGTEST);
            const auto& consensus = Params().GetConsensus();
            for (int i = Consensus::BASE_SPROUT; i < Consensus::MAX_NETWORK_UPGRADES; i++) {
                savedUpgrades.push_back(consensus.vUpgrades[i].nActivationHeight);
            }
            for (int i = Consensus::UPGRADE_OVERWINTER; i <= Consensus::UPGRADE_NU8; i++) {
                UpdateNetworkUpgradeParameters(Consensus::UpgradeIndex(i), 1);
            }
            for (auto idx : {Consensus::FS_DEFERRED, Consensus::FS_CCF_H3,
                             Consensus::FS_FPF_ZCG_H3, Consensus::FS_FDLDF_H3}) {
                savedStreams.emplace_back(idx, consensus.vFundingStreams[idx]);
            }
        }
        ~ScopedRegtestStreams() {
            for (const auto& [idx, fs] : savedStreams) {
                UpdateFundingStreamParameters(idx, fs);
            }
            for (int i = Consensus::BASE_SPROUT + 1; i < Consensus::MAX_NETWORK_UPGRADES; i++) {
                UpdateNetworkUpgradeParameters(Consensus::UpgradeIndex(i), savedUpgrades[i]);
            }
        }
    } guard;

    const auto& consensus = Params().GetConsensus();
    auto makeStream = [&](const std::string& name) {
        return Consensus::FundingStream::ParseFundingStream(
            consensus, Params(), 1, 100, std::vector<std::string>(64, name), true);
    };

    // Both FS_DEFERRED and FS_CCF_H3 take 12%; both FS_FPF_ZCG_H3 and FS_FDLDF_H3 take 8%.
    UpdateFundingStreamParameters(Consensus::FS_DEFERRED, makeStream("DEFERRED_POOL"));
    UpdateFundingStreamParameters(Consensus::FS_CCF_H3, makeStream("DEFERRED_POOL"));
    UpdateFundingStreamParameters(Consensus::FS_FPF_ZCG_H3, makeStream("FDLDF_POOL"));
    UpdateFundingStreamParameters(Consensus::FS_FDLDF_H3, makeStream("FDLDF_POOL"));

    const int height = 10;
    const CAmount subsidy = 100000000;
    const CAmount expectedDeferred = 2 * (subsidy * 12 / 100);
    const CAmount expectedFdldf = 2 * (subsidy * 8 / 100);

    const auto issuance = GetV7CoinbaseIssuance(consensus, height, subsidy, 0);
    EXPECT_EQ(issuance.lockboxDeposits,
              (std::vector<std::pair<uint32_t, CAmount>>{{0, expectedDeferred}, {1, expectedFdldf}}));
    EXPECT_EQ(issuance.CoinbaseDelta(), subsidy - expectedDeferred - expectedFdldf);

    CAmount lockboxValue = -1;
    CAmount fdldfValue = -1;
    ASSERT_TRUE(ComputeLockboxDeltas(Params(), height, subsidy, "", lockboxValue, fdldfValue));
    EXPECT_EQ(lockboxValue, expectedDeferred);
    EXPECT_EQ(fdldfValue, expectedFdldf);

    // An unknown lockbox ID must fail cleanly rather than falling through to DEFERRED_POOL.
    const auto unknownStream = Consensus::FundingStream::ValidateFundingStream(
        consensus, 1, 100, std::vector<Consensus::FundingStreamRecipient>(64, Consensus::Lockbox(2)));
    ASSERT_TRUE(std::holds_alternative<Consensus::FundingStream>(unknownStream));
    UpdateFundingStreamParameters(Consensus::FS_DEFERRED, std::get<Consensus::FundingStream>(unknownStream));
    EXPECT_FALSE(ComputeLockboxDeltas(Params(), height, subsidy, "", lockboxValue, fdldfValue));
}
