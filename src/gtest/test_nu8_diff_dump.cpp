#include <gtest/gtest.h>

#include "arith_uint256.h"
#include "chain.h"
#include "chainparams.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "key_io.h"
#include "main.h"
#include "miner.h"
#include "pow.h"
#include "primitives/transaction.h"
#include "rust/bridge.h"
#include "script/standard.h"
#include "streams.h"
#include "tinyformat.h"
#include "util/match.h"
#include "version.h"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <vector>

// The NU8 differential dump (qa/zcash/nu8-diff/SPEC.md): zcashd-compat's value of every
// quantity, from its production functions, for compare.py to check against Zakura's
// (`nu8x_dump` in valargroup/pq-fuzz). Run with
//
//   NU8_DIFF_OUT=zcashd.jsonl ./src/zcash-gtest --gtest_also_run_disabled_tests \
//       --gtest_filter=NU8Diff.DISABLED_Dump
//
// NU8_DIFF_WINDOW=1 limits section A to A ± 10 and skips section D. NU8_DIFF_ONLY=<scenario>
// runs one scenario.

namespace {

// ---- NU8 lane interfaces wired into the dump.

/** NU8's upgrade index. */
std::optional<Consensus::UpgradeIndex> Nu8Upgrade()
{
    return Consensus::UPGRADE_NU8;
}

/** Testnet with NU7 at 4,465,026 and NU8 at `nu8`. */
std::unique_ptr<CChainParams> TestnetWithNU8(int nu8)
{
    return CreateTestnetParamsWithNU8ForTesting(nu8);
}

/** The ZIP 248 `lockboxId` of a lockbox recipient: 0 for the deferred pool, 1 for FDLDF. */
uint32_t LockboxIdOf(const Consensus::Lockbox& lockbox)
{
    return lockbox.Id();
}

/**
 * The value pool delta that a v7 coinbase at `height` must state with aggregate fees
 * `fees` and a zero parent NSM balance.
 */
std::optional<CAmount> V7CoinbaseDelta(const Consensus::Params& p, int height, CAmount fees)
{
    // A zero parent NSM balance gives no ZIP 237 reissuance bonus.
    const CAmount bonus = p.AdditionalBlockSubsidy(height, 0);
    return GetV7CoinbaseIssuance(p, height, p.GetBlockSubsidy(height) + bonus, fees).CoinbaseDelta();
}

// ---- The dump.

const std::vector<CAmount> NSM_BALANCES{
    0, 1, 100000000, 1000000000000, 21000000000000, 500000000000000, 1050000000000000};
const std::vector<CAmount> BONUS_BALANCES{0, 1, 9999999999, 10000000000, 10000000001, MAX_MONEY};
const std::vector<CAmount> FEES{
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 99, 100, 101, 999, 12345, 100000001, 1099511627783};
const std::vector<std::string> RECEIVERS{"Ecc", "ZcashFoundation", "MajorGrants", "Deferred", "Fdldf"};
const std::vector<uint32_t> LOCKBOXES{0, 1};
const int WINDOW = 10;

/** Zakura's receiver name for a zcashd funding stream recipient. */
std::string ReceiverName(const std::string& recipient)
{
    static const std::map<std::string, std::string> names{
        {"Electric Coin Company", "Ecc"},
        {"Zcash Foundation", "ZcashFoundation"},
        {"Major Grants", "MajorGrants"},
        {"Zcash Community Grants NU6", "MajorGrants"},
        {"Zcash Community Grants to third halving", "MajorGrants"},
        {"Lockbox NU6", "Deferred"},
        {"Coinholder-Controlled Fund to third halving", "Deferred"},
        {"Future Dev and Legal Defense Fund Lockbox", "Fdldf"},
    };
    auto it = names.find(recipient);
    return it == names.end() ? "Unknown:" + recipient : it->second;
}

/** Zakura's name for an upgrade epoch. */
std::string UpgradeName(int epoch)
{
    static const std::map<int, std::string> names{
        {Consensus::BASE_SPROUT, "BeforeOverwinter"}, {Consensus::UPGRADE_OVERWINTER, "Overwinter"},
        {Consensus::UPGRADE_SAPLING, "Sapling"}, {Consensus::UPGRADE_BLOSSOM, "Blossom"},
        {Consensus::UPGRADE_HEARTWOOD, "Heartwood"}, {Consensus::UPGRADE_CANOPY, "Canopy"},
        {Consensus::UPGRADE_NU5, "Nu5"}, {Consensus::UPGRADE_NU6, "Nu6"}, {Consensus::UPGRADE_NU6_1, "Nu6_1"},
        {Consensus::UPGRADE_NU6_2, "Nu6_2"}, {Consensus::UPGRADE_NU6_3, "Nu6_3"}, {Consensus::UPGRADE_NU7, "Nu7"},
    };
    if (auto nu8 = Nu8Upgrade(); nu8 && static_cast<int>(*nu8) == epoch) {
        return "Nu8";
    }
    auto it = names.find(epoch);
    return it == names.end() ? strprintf("Unknown:%d", epoch) : it->second;
}

/** One scenario of the dump: a network and its NU8 activation height `a`. */
struct Scenario {
    std::string name;
    const CChainParams* chainparams; // nullptr if zcashd-compat cannot build the network
    std::string error;               // why the scenario cannot be built
    int a;
    int lo;
    int hi;
    bool isTestnet;
    bool difficulty;
};

/** Writes JSONL records for one scenario. */
class Dump {
    std::ofstream& out;
    const Scenario& s;
    const CChainParams& chainparams;
    const Consensus::Params& p;

public:
    Dump(std::ofstream& out, const Scenario& s) :
        out(out), s(s), chainparams(*s.chainparams), p(chainparams.GetConsensus()) {}

    /** Writes one record; `height` is null when unset. */
    void Emit(const std::string& quantity, const std::string& key, std::optional<int> height, const std::string& value)
    {
        out << "{\"scenario\": \"" << s.name << "\", \"quantity\": \"" << quantity << "\", \"key\": \"" << key
            << "\", \"height\": " << (height.has_value() ? std::to_string(height.value()) : "null")
            << ", \"value\": \"" << value << "\"}\n";
    }

    using ActiveFundingStreams = std::vector<std::pair<Consensus::FSInfo, Consensus::FundingStream>>;

    /**
     * The funding stream values at `height` by receiver, as the coinbase checks derive them:
     * each stream's share of GetBlockSubsidy plus the ZIP 237 reissuance bonus for a parent
     * NSM balance of `nsmBalance` (cases.md G1; pools-1).
     */
    std::map<std::string, CAmount> StreamValues(CAmount subsidy, const ActiveFundingStreams& active) const
    {
        std::map<std::string, CAmount> values;
        for (const auto& [info, fs] : active) {
            values[ReceiverName(info.recipient)] += info.Value(subsidy);
        }
        return values;
    }

    /** The deposit into each lockbox at `height`, by `lockboxId`. */
    std::map<uint32_t, CAmount> LockboxDeposits(
        int height, CAmount subsidy, const ActiveFundingStreams& active) const
    {
        std::map<uint32_t, CAmount> deposits;
        for (const auto& [info, fs] : active) {
            const auto recipient = fs.Recipient(p, height);
            if (auto lockbox = std::get_if<Consensus::Lockbox>(&recipient)) {
                deposits[LockboxIdOf(*lockbox)] += info.Value(subsidy);
            }
        }
        return deposits;
    }

    /** Section A's cheap values at `height`, in a fixed order of (quantity, key, value). */
    std::vector<std::tuple<std::string, std::string, std::string>> Cheap(int height) const
    {
        std::vector<std::tuple<std::string, std::string, std::string>> out;
        out.emplace_back("nu", "", UpgradeName(CurrentEpoch(height, p)));
        out.emplace_back("branch_id", "", strprintf("0x%08x", CurrentEpochBranchId(height, p)));
        out.emplace_back("target_spacing", "", std::to_string(p.PoWTargetSpacing(height)));
        out.emplace_back("averaging_window", "", std::to_string(p.PoWAveragingWindow(height)));
        out.emplace_back("halving_index", "", std::to_string(p.Halving(height)));
        const CAmount subsidy = p.GetBlockSubsidy(height);
        const auto active = p.GetActiveFundingStreams(height);
        out.emplace_back("block_subsidy", "", std::to_string(subsidy));
        const auto values = StreamValues(subsidy, active);
        for (const auto& r : RECEIVERS) {
            auto it = values.find(r);
            out.emplace_back("funding_stream_value", r, std::to_string(it == values.end() ? 0 : it->second));
        }
        const auto deposits = LockboxDeposits(height, subsidy, active);
        for (uint32_t id : LOCKBOXES) {
            auto it = deposits.find(id);
            out.emplace_back("lockbox_value", std::to_string(id), std::to_string(it == deposits.end() ? 0 : it->second));
        }
        out.emplace_back("miner_subsidy", "", std::to_string(MinerSubsidy(chainparams, height)));
        if (s.isTestnet) {
            out.emplace_back("testnet_min_difficulty_gap_secs", "", std::to_string(p.MinDifficultyGap(height)));
        }
        return out;
    }

    /**
     * The miner's output in the coinbase the miner builds at `height` for a transparent miner,
     * with no fees and no NSM reissuance.
     */
    CAmount CoinbaseMinerOutput(int height) const
    {
        boost::shared_ptr<CReserveScript> script(new CReserveScript());
        script->reserveScript = CScript() << OP_TRUE;
        return CreateCoinbaseTransaction(chainparams, 0, 0, script, height).vout[0].nValue;
    }

    /** The address the coinbase at `height` must pay `receiver`, or "none". */
    std::string StreamAddress(int height, const std::string& receiver) const
    {
        KeyIO keyIO(chainparams);
        for (const auto& [info, fs] : p.GetActiveFundingStreams(height)) {
            if (ReceiverName(info.recipient) != receiver) {
                continue;
            }
            return examine(fs.Recipient(p, height), match {
                [&](const CScript& script) {
                    CTxDestination dest;
                    return ExtractDestination(script, dest) ? keyIO.EncodeDestination(dest) : std::string("ERR:script");
                },
                [&](const libzcash::SaplingPaymentAddress& addr) { return keyIO.EncodePaymentAddress(addr); },
                [](const Consensus::Lockbox&) { return std::string("none"); },
            });
        }
        return "none";
    }

    /** Heights in [from, to] where the address period changes, inside funding stream ranges. */
    std::set<int> PeriodBoundaries(int from, int to) const
    {
        std::set<int> out;
        for (const auto& fs : p.vFundingStreams) {
            if (!fs) {
                continue;
            }
            int cur = std::max(fs->GetStartHeight(), from);
            const int end = std::min(fs->GetEndHeight() - 1, to);
            while (cur < end && p.FundingStreamAddressPeriod(end) != p.FundingStreamAddressPeriod(cur)) {
                // The period never decreases, so binary search for the next change.
                const int64_t period = p.FundingStreamAddressPeriod(cur);
                int a = cur + 1, b = end;
                while (a < b) {
                    const int m = a + (b - a) / 2;
                    if (p.FundingStreamAddressPeriod(m) > period) {
                        b = m;
                    } else {
                        a = m + 1;
                    }
                }
                out.insert(a);
                cur = a;
            }
        }
        return out;
    }

    /** Whether some active funding stream pays `receiver` at `height`. */
    bool IsRecipient(int height, const std::string& receiver) const
    {
        for (const auto& [info, fs] : p.GetActiveFundingStreams(height)) {
            if (ReceiverName(info.recipient) == receiver) {
                return true;
            }
        }
        return false;
    }

    void SectionA()
    {
        // Cheap quantities: records at the first height and at every change.
        std::set<int> changes;
        std::vector<std::tuple<std::string, std::string, std::string>> prev;
        for (int h = s.lo; h <= s.hi; h++) {
            auto cur = Cheap(h);
            bool any = false;
            for (size_t i = 0; i < cur.size(); i++) {
                if (prev.empty() || std::get<2>(prev[i]) != std::get<2>(cur[i])) {
                    Emit(std::get<0>(cur[i]), std::get<1>(cur[i]), h, std::get<2>(cur[i]));
                    any = true;
                }
            }
            if (any && h != s.lo) {
                changes.insert(h);
            }
            prev = std::move(cur);
        }

        // The coinbase the miner builds must pay it MinerSubsidy. A whole coinbase is too slow to
        // build at every height, but the change points are where its outputs change.
        EXPECT_EQ(CoinbaseMinerOutput(s.lo), MinerSubsidy(chainparams, s.lo)) << s.name << " " << s.lo;
        for (int h : changes) {
            EXPECT_EQ(CoinbaseMinerOutput(h), MinerSubsidy(chainparams, h)) << s.name << " " << h;
        }

        // Expensive quantities, at the heights the Zakura harness uses.
        std::set<int> heights{s.lo};
        for (int h : changes) {
            heights.insert(h);
            heights.insert(h - 1);
        }
        for (int h = ((s.lo + 999) / 1000) * 1000; h <= s.hi; h += 1000) {
            heights.insert(h);
        }
        for (int h = s.a - WINDOW; h <= s.a + WINDOW; h++) {
            heights.insert(h);
        }
        for (int b : PeriodBoundaries(s.lo, s.hi)) {
            heights.insert(b);
            heights.insert(b - 1);
        }
        if (auto start = p.NSMReissuanceHeight()) {
            for (int h : {start.value() - 1, start.value(), start.value() + 1}) {
                heights.insert(h);
            }
        }
        for (int h : heights) {
            if (h < s.lo || h > s.hi) {
                continue;
            }
            for (const auto& r : RECEIVERS) {
                Emit("funding_stream_address", r, h, StreamAddress(h, r));
            }
            const auto active = p.GetActiveFundingStreams(h);
            for (CAmount balance : NSM_BALANCES) {
                const CAmount bonus = p.AdditionalBlockSubsidy(h, balance);
                Emit("nsm_reissuance", std::to_string(balance), h, std::to_string(bonus));
                const auto values = StreamValues(p.GetBlockSubsidy(h) + bonus, active);
                for (const auto& r : RECEIVERS) {
                    auto it = values.find(r);
                    Emit("funding_stream_value_nsm", r + ":" + std::to_string(balance), h,
                         std::to_string(it == values.end() ? 0 : it->second));
                }
            }
        }
    }

    void SectionB()
    {
        std::vector<std::string> halvings;
        for (int i = 1; i <= 6; i++) {
            auto h = p.HeightForHalving(i);
            halvings.push_back(h.has_value() ? std::to_string(h.value()) : "none");
        }
        Emit("halving_heights", "", std::nullopt, Join(halvings));

        for (const auto& r : RECEIVERS) {
            std::vector<std::pair<int, int>> ranges;
            for (uint32_t idx = Consensus::FIRST_FUNDING_STREAM; idx < Consensus::MAX_FUNDING_STREAMS; idx++) {
                const auto& fs = p.vFundingStreams[idx];
                if (fs && ReceiverName(Consensus::FundingStreamInfo[idx].recipient) == r) {
                    ranges.emplace_back(fs->GetStartHeight(), fs->GetEndHeight());
                }
            }
            std::sort(ranges.begin(), ranges.end());
            std::vector<std::string> parts;
            for (const auto& [start, end] : ranges) {
                parts.push_back(strprintf("%d..%d", start, end));
            }
            Emit("funding_stream_ranges", r, std::nullopt, parts.empty() ? "none" : Join(parts));
        }

        auto start = p.NSMReissuanceHeight();
        Emit("nsm_reissuance_start_height", "", std::nullopt, start.has_value() ? std::to_string(start.value()) : "none");
        Emit("nsm_reissuance_numerator", "", std::nullopt, std::to_string(p.NSMBlockSubsidyFractionNumerator()));
        for (CAmount balance : BONUS_BALANCES) {
            Emit("nsm_reissuance_bonus", std::to_string(balance), std::nullopt,
                 std::to_string(p.NSMReissuanceBonus(balance)));
        }

        const auto boundaries = PeriodBoundaries(s.a, std::numeric_limits<int>::max());
        for (const auto& r : RECEIVERS) {
            std::vector<std::string> found;
            if (r != "Deferred" && r != "Fdldf") {
                for (int b : boundaries) {
                    if (found.size() < 10 && IsRecipient(b, r) && IsRecipient(b - 1, r)) {
                        found.push_back(std::to_string(b));
                    }
                }
            }
            Emit("address_period_boundaries", r, std::nullopt, found.empty() ? "none" : Join(found));
        }
    }

    void SectionC()
    {
        for (int h : {s.a - 1, s.a, s.a + 1}) {
            for (CAmount fees : FEES) {
                const CAmount share = p.MinerFeeShare(h, fees);
                Emit("fee_burn", std::to_string(fees), h, std::to_string(fees - share));
                Emit("miner_fee_share", std::to_string(fees), h, std::to_string(share));
                const auto delta = V7CoinbaseDelta(p, h, fees);
                Emit("v7_coinbase_delta", std::to_string(fees), h,
                     delta.has_value() ? std::to_string(delta.value()) : "MISSING:zcashd-compat has no v7 coinbase (lane coinbase-1)");
            }
        }
    }

    /**
     * Section D (and D2): a synthetic chain from `start` to `end` whose first 29 blocks
     * have `startBits`, and whose later bits are GetNextWorkRequired's own results.
     *
     * TODO(nu8-diff): Post-NU7 heights have PoWAveragingWindow(h) = 102 (113 predecessors),
     * so `testnet-real` full-scan parity requires updating this prefix (to >= 113 blocks)
     * and `start` (so `start + 113 <= A - 150`, e.g., `s.a - 300`) in lockstep with
     * `valargroup/pq-fuzz`'s `tools/nu8x-dump` and repinning `PQ_FUZZ_REV`.
     */
    void Difficulty(
        const std::string& suffix, int start, int end, uint32_t startBits, std::function<int64_t(int)> interval)
    {
        std::vector<CBlockIndex> blocks(end - start + 1);
        for (int h = start; h <= end; h++) {
            CBlockIndex& index = blocks[h - start];
            index.nHeight = h;
            index.pprev = h == start ? nullptr : &blocks[h - start - 1];
            index.nTime = h == start ? 1760000000 : blocks[h - start - 1].nTime + interval(h);
            if (h <= start + 28) {
                index.nBits = startBits;
                continue;
            }
            CBlockHeader header;
            header.nTime = index.nTime;
            index.nBits = GetNextWorkRequired(index.pprev, &header, p);
            if (h + 150 < s.a) {
                continue;
            }
            Emit("expected_bits" + suffix, "", h, strprintf("0x%08x", index.nBits));
            Emit("median_time_past" + suffix, "", h, std::to_string(index.pprev->GetMedianTimePast()));
            if (s.isTestnet && suffix.empty()) {
                Emit("is_min_difficulty_block", "", h, IsMinDifficultyBlock(index.pprev, &header, p) ? "true" : "false");
            }
        }
    }

    void SectionD()
    {
        static const int64_t PRE[12] = {37, 75, 90, 60, 150, 20, 25, 25, 10, 500, 75, 30};
        static const int64_t POST[12] = {12, 25, 30, 20, 50, 25, 8, 40, 25, 480, 25, 460};
        const int start = s.isTestnet ? s.a - 200 : 1;
        const int end = s.isTestnet ? s.a + 300 : 600;
        const uint32_t startBits = s.isTestnet ? 0x1f07ffff : UintToArith256(p.powLimit).GetCompact();
        Difficulty("", start, end, startBits, [&](int h) { return h < s.a ? PRE[h % 12] : POST[h % 12]; });

        // D2: a chain near the target spacing, away from the PoW limit, with a slow and
        // then a fast stretch on each side of NU8 to reach the adjustment bounds.
        if (s.isTestnet) {
            static const int64_t PRE2[12] = {60, 90, 75, 70, 80, 75, 65, 85, 75, 72, 78, 75};
            static const int64_t POST2[12] = {20, 30, 25, 23, 27, 25, 22, 28, 25, 24, 26, 25};
            Difficulty("_d2", start, end, 0x1d00ffff, [&](int h) -> int64_t {
                if (h < s.a) {
                    return (h >= s.a - 100 && h < s.a - 60) ? 225 : (h >= s.a - 60 && h < s.a - 30) ? 25 : PRE2[h % 12];
                }
                return (h >= s.a + 100 && h < s.a + 150) ? 75 : (h >= s.a + 150 && h < s.a + 200) ? 8 : POST2[h % 12];
            });
        }
    }

    void SectionE()
    {
        for (int h : {s.a - 1, s.a}) {
            for (const auto& [key, group, version] : std::vector<std::tuple<std::string, uint32_t, int32_t>>{
                     {"v4", SAPLING_VERSION_GROUP_ID, SAPLING_TX_VERSION},
                     {"v5", ZIP225_VERSION_GROUP_ID, ZIP225_TX_VERSION},
                     {"v6", V6_VERSION_GROUP_ID, V6_TX_VERSION}}) {
                CMutableTransaction mtx;
                mtx.fOverwintered = true;
                mtx.nVersionGroupId = group;
                mtx.nVersion = version;
                if (version >= ZIP225_TX_VERSION) {
                    mtx.nConsensusBranchId = CurrentEpochBranchId(h, p);
                }
                CValidationState state;
                const bool ok = ContextualCheckTransaction(CTransaction(mtx), state, chainparams, h, true);
                Emit("tx_version_allowed", key, h, ok ? "true" : "false");
                Emit("tx_version_allowed", key + "-coinbase", h,
                     "MISSING:zcashd checks coinbase versions in ContextualCheckTransaction together with funding stream outputs");
            }
            {
                auto builder = v7_test::new_builder();
                builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
                std::array<uint8_t, 32> prevHash{};
                prevHash[0] = 1;
                const std::array<uint8_t, 1> opTrue{0x51};
                builder->add_legacy_input(prevHash, 0, {opTrue.data(), opTrue.size()}, 0xffffffffU, 1000);
                builder->add_legacy_output(1000, {opTrue.data(), opTrue.size()});
                const auto bytes = builder->build();
                CDataStream ss(
                    reinterpret_cast<const char*>(bytes.data()),
                    reinterpret_cast<const char*>(bytes.data() + bytes.size()),
                    SER_NETWORK, PROTOCOL_VERSION);
                CMutableTransaction v7mtx;
                ss >> v7mtx;
                CValidationState state;
                const bool ok = ContextualCheckTransaction(CTransaction(v7mtx), state, chainparams, h, true);
                Emit("tx_version_allowed", "v7", h, ok ? "true" : "false");
                Emit("tx_version_allowed", "v7-coinbase", h,
                     "MISSING:zcashd checks coinbase versions in ContextualCheckTransaction together with funding stream outputs");
            }
        }
    }

    static std::string Join(const std::vector<std::string>& parts)
    {
        std::string out;
        for (size_t i = 0; i < parts.size(); i++) {
            out += (i ? "," : "") + parts[i];
        }
        return out;
    }
};

/**
 * RAII guard that snapshots and restores global Regtest upgrade heights, funding streams,
 * and NSM reissuance override on scope exit.
 */
struct RegtestGuard {
    std::vector<int> heights;
    std::vector<std::optional<Consensus::FundingStream>> streams;
    std::optional<int> nsmHeight;

    RegtestGuard()
    {
        const auto& c = Params(CBaseChainParams::REGTEST).GetConsensus();
        for (uint32_t i = Consensus::BASE_SPROUT; i < Consensus::MAX_NETWORK_UPGRADES; i++) {
            heights.push_back(c.vUpgrades[i].nActivationHeight);
        }
        for (uint32_t i = Consensus::FIRST_FUNDING_STREAM; i < Consensus::MAX_FUNDING_STREAMS; i++) {
            streams.push_back(c.vFundingStreams[i]);
        }
        nsmHeight = c.nTestNSMReissuanceHeight;
    }

    RegtestGuard(const RegtestGuard&) = delete;
    RegtestGuard& operator=(const RegtestGuard&) = delete;

    void ClearStreams() const
    {
        for (uint32_t i = Consensus::FIRST_FUNDING_STREAM; i < Consensus::MAX_FUNDING_STREAMS; i++) {
            UpdateFundingStreamParameters(Consensus::FundingStreamIndex(i), std::nullopt);
        }
        UpdateRegtestNSMReissuanceHeightForTesting(std::nullopt);
    }

    ~RegtestGuard()
    {
        for (uint32_t i = Consensus::BASE_SPROUT + 1; i < Consensus::MAX_NETWORK_UPGRADES; i++) {
            UpdateNetworkUpgradeParameters(Consensus::UpgradeIndex(i), heights[i - Consensus::BASE_SPROUT]);
        }
        for (uint32_t i = Consensus::FIRST_FUNDING_STREAM; i < Consensus::MAX_FUNDING_STREAMS; i++) {
            UpdateFundingStreamParameters(
                Consensus::FundingStreamIndex(i), streams[i - Consensus::FIRST_FUNDING_STREAM]);
        }
        UpdateRegtestNSMReissuanceHeightForTesting(nsmHeight);
    }
};

/**
 * Sets Regtest's upgrades: every upgrade through NU6.3 at 1, NU7 at `nu7`, and NU8 at `nu8`
 * once zcashd-compat has NU8.
 */
void SetRegtestHeights(int nu7, int nu8)
{
    for (int idx = Consensus::UPGRADE_OVERWINTER; idx <= Consensus::UPGRADE_NU6_3; idx++) {
        UpdateNetworkUpgradeParameters(Consensus::UpgradeIndex(idx), 1);
    }
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU7, nu7);
    if (auto nu8Upgrade = Nu8Upgrade()) {
        UpdateNetworkUpgradeParameters(nu8Upgrade.value(), nu8);
    }
}

/** Writes scenario `s` to `out`, or its SCENARIO error. */
void DumpScenario(std::ofstream& out, const Scenario& s, bool window)
{
    if (s.chainparams == nullptr || !s.error.empty()) {
        out << "{\"scenario\": \"" << s.name
            << "\", \"quantity\": \"SCENARIO\", \"key\": \"\", \"height\": null, \"value\": \"ERR:" << s.error
            << "\"}\n";
        return;
    }
    Scenario scenario = s;
    if (window) {
        scenario.lo = std::max(1, s.a - WINDOW);
        scenario.hi = s.a + WINDOW;
        scenario.difficulty = false;
    }
    Dump dump(out, scenario);
    dump.SectionA();
    dump.SectionB();
    dump.SectionC();
    if (scenario.difficulty) {
        dump.SectionD();
    }
    dump.SectionE();
}

} // namespace

TEST(NU8Diff, DISABLED_Dump) {
    const char* path = std::getenv("NU8_DIFF_OUT");
    if (path == nullptr) {
        GTEST_SKIP() << "set NU8_DIFF_OUT to the output file";
    }
    std::ofstream out(path);
    ASSERT_TRUE(out.good());
    const char* windowEnv = std::getenv("NU8_DIFF_WINDOW");
    const bool window = windowEnv != nullptr && std::string(windowEnv) == "1";
    const char* only = std::getenv("NU8_DIFF_ONLY");
    auto selected = [&](const std::string& name) { return only == nullptr || name == only; };

    const auto testnetB1 = TestnetWithNU8(4480000);
    const auto testnetB2 = TestnetWithNU8(4465026);
    const std::string noTestnet = "zcashd-compat cannot configure a Testnet NU8 height (lane declare-1)";
    // Testnet scenarios, then the Regtest scenarios, which change the global Regtest parameters.
    for (const auto& s : std::vector<Scenario>{
             {"testnet-real", &Params(CBaseChainParams::TESTNET), "", 4726000, 4724000, 16726000, true, true},
             {"testnet-B1", testnetB1.get(), testnetB1 ? "" : noTestnet, 4480000, 4478000, 16480000, true, false},
             {"testnet-B2", testnetB2.get(), testnetB2 ? "" : noTestnet, 4465026, 4463026, 16465026, true, false},
         }) {
        if (selected(s.name)) {
            DumpScenario(out, s, window);
        }
    }

    if (selected("regtest-R")) {
        RegtestGuard guard;
        guard.ClearStreams();
        SetRegtestHeights(1, 300);
        DumpScenario(out, {"regtest-R", &Params(CBaseChainParams::REGTEST), "", 300, 1, 2000000, false, true}, window);
    }

    if (selected("regtest-S")) {
        RegtestGuard guard;
        guard.ClearStreams();
        // One Deferred stream (numerator 12, lockbox 0) over heights 1..100, and reissuance from 3.
        SetRegtestHeights(2, 50);
        std::string error;
        // A lockbox stream needs one (lockbox) recipient per address period, as ZIP 207 requires.
        const auto& regtest = Params(CBaseChainParams::REGTEST).GetConsensus();
        const std::vector<Consensus::FundingStreamRecipient> lockboxes(
            regtest.FundingPeriodIndex(1, 99) + 1, Consensus::Lockbox());
        auto deferred = Consensus::FundingStream::ValidateFundingStream(regtest, 1, 100, lockboxes);
        if (auto fs = std::get_if<Consensus::FundingStream>(&deferred)) {
            UpdateFundingStreamParameters(Consensus::FS_DEFERRED, *fs);
        } else {
            error = strprintf("ValidateFundingStream error %d", int(std::get<Consensus::FundingStreamError>(deferred)));
        }
        UpdateRegtestNSMReissuanceHeightForTesting(3);
        DumpScenario(out, {"regtest-S", &Params(CBaseChainParams::REGTEST), error, 50, 1, 2000000, false, false}, window);
    }

    out.flush();
    EXPECT_TRUE(out.good());
}
