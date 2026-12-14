// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// Tests for libzcashd_nu8diff.so, the test-only C ABI for the NU8 differential fuzz
// harness (src/fuzzing/nu8diff/nu8diff.h). zcash-gtest links the library's exports in
// process, so these tests can arm the Rust panic guard's test hooks.

#include <gtest/gtest.h>

#include "chainparams.h"
#include "consensus/consensus.h"
#include "consensus/merkle.h"
#include "consensus/upgrades.h"
#include "fs.h"
#include "fuzzing/nu8diff/nu8diff.h"
#include "fuzzing/nu8diff/nu8diff_testing.h"
#include "gtest/json_test_vectors.h"
#include "policy/policy.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "script/standard.h"
#include "streams.h"
#include "test/data/zip0244.json.h"
#include "test/nu8_pq_spend.h"
#include "uint256.h"
#include "util/strencodings.h"
#include "util/system.h"
#include "util/time.h"
#include "version.h"
#include "zip317.h"

#include <rust/bridge.h>
#include <rust/init.h>
#include <rust/types.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;
using Heights = std::array<int32_t, NU8DIFF_UPGRADE_COUNT>;

/** The ZIP 248 `LEGACY` v7 vector (zcash-test-vectors 14c33fc, zip_0248_pq.json), whose
 *  txid is f971fb5b7245d6bdbd70bc0422c005467144b888e9762a6137cea126936782ae. */
const char* V7_LEGACY_HEX =
    "0700008020a387879230e14264000000020000f40100000000000005000cfeffffffffffff010000440101"
    "0101010101010101010101010101010101010101010101010101010101010100000000ffffffff022c0100"
    "00000000000152c80000000000000001530000b6c62d000100000401000151";

/** The FF-COMMON-08 reproducer (case-131), a v7 coinbase whose height exceeds i32::MAX
 *  (pq-fuzz reproducers/zakura/v7_coinbase_height_gt_i32max_boundary_100b.bin). */
const char* FF_COMMON_08_HEX =
    "07000080f7ffffff9230e142640200000201000a000000000000000500f6ffffffffffffff0101003a00"
    "f4fea5ff80000300010000002b0202000a000000e50000f6ffffffffffff010101a4a4a4a41c00002d00"
    "00ff010179ba2dec8f4200cd00040000";

Bytes Hex(const char* hex)
{
    return ParseHex(hex);
}

/** The ZIP 244 v5 vector that the spike checked (out/fuzz-plan.md A.3), and its txid. */
std::pair<Bytes, std::string> V5Vector()
{
    const std::string txid = "d0854b7070bb168392e7cf3d3a558711b49c2c0ad8eca3a8a14b8333bd962c55";
    UniValue vectors = read_json(std::string(
        reinterpret_cast<const char*>(json_tests::zip0244), sizeof(json_tests::zip0244)));
    for (size_t i = 0; i < vectors.size(); i++) {
        const UniValue& v = vectors[i];
        if (v.size() > 1 && v[1].isStr() && v[1].get_str() == txid) {
            return {ParseHex(v[0].get_str()), txid};
        }
    }
    ADD_FAILURE() << "zip0244.json lacks " << txid;
    return {};
}

std::string TxidHex(const uint8_t* txid)
{
    uint256 h;
    std::memcpy(h.begin(), txid, 32);
    return h.GetHex();
}

Heights DefaultHeights()
{
    Heights h;
    h.fill(NU8DIFF_HEIGHT_DEFAULT);
    return h;
}

/** Regtest with Overwinter and Sapling at height 1, and later upgrades never. */
Heights SaplingHeights()
{
    Heights h = DefaultHeights();
    h[NU8DIFF_UPGRADE_OVERWINTER] = 1;
    h[NU8DIFF_UPGRADE_SAPLING] = 1;
    return h;
}

/** Regtest with every upgrade through Canopy at height 1. */
Heights CanopyHeights()
{
    Heights h = SaplingHeights();
    h[NU8DIFF_UPGRADE_BLOSSOM] = 1;
    h[NU8DIFF_UPGRADE_HEARTWOOD] = 1;
    h[NU8DIFF_UPGRADE_CANOPY] = 1;
    return h;
}

Heights Nu8Heights()
{
    Heights h;
    h.fill(1);
    return h;
}

template <typename T>
Bytes Serialize(const T& obj)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << obj;
    return Bytes(ss.begin(), ss.end());
}

/** A coin of a coin list (nu8diff.h). */
struct TestCoin {
    uint256 txid;
    uint32_t index;
    uint8_t kind;
    bool coinbase;
    uint32_t height;
    int64_t value;
    CScript script;

    auto Key() const { return std::make_tuple(txid, index, kind, coinbase, height, value, HexStr(script)); }
    bool operator<(const TestCoin& o) const { return Key() < o.Key(); }
    bool operator==(const TestCoin& o) const { return Key() == o.Key(); }
};

void PutLE32(Bytes& out, uint32_t v)
{
    for (int i = 0; i < 4; i++) out.push_back(v >> (8 * i));
}

Bytes EncodeCoins(const std::vector<TestCoin>& coins)
{
    Bytes out;
    PutLE32(out, coins.size());
    for (const TestCoin& c : coins) {
        out.insert(out.end(), c.txid.begin(), c.txid.end());
        PutLE32(out, c.index);
        out.push_back(c.kind);
        out.push_back(c.coinbase ? 1 : 0);
        PutLE32(out, c.height);
        for (int i = 0; i < 8; i++) out.push_back(uint64_t(c.value) >> (8 * i));
        PutLE32(out, c.script.size());
        out.insert(out.end(), c.script.begin(), c.script.end());
    }
    return out;
}

std::set<TestCoin> DecodeCoins(const uint8_t* p, size_t len)
{
    std::set<TestCoin> coins;
    auto u32 = [&](size_t at) { return uint32_t(p[at]) | uint32_t(p[at + 1]) << 8 | uint32_t(p[at + 2]) << 16 | uint32_t(p[at + 3]) << 24; };
    EXPECT_GE(len, 4u);
    uint32_t count = u32(0);
    size_t at = 4;
    for (uint32_t i = 0; i < count; i++) {
        TestCoin c;
        std::memcpy(c.txid.begin(), p + at, 32);
        at += 32;
        c.index = u32(at);
        c.kind = p[at + 4];
        c.coinbase = p[at + 5] != 0;
        c.height = u32(at + 6);
        c.value = int64_t(uint64_t(u32(at + 10)) | uint64_t(u32(at + 14)) << 32);
        uint32_t scriptLen = u32(at + 18);
        at += 22;
        c.script = CScript(p + at, p + at + scriptLen);
        at += scriptLen;
        coins.insert(c);
    }
    EXPECT_EQ(at, len);
    return coins;
}

TestCoin LegacyCoin(const uint256& txid, uint32_t index, int64_t value, const CScript& script, uint32_t height = 1, bool coinbase = false)
{
    return {txid, index, NU8DIFF_COIN_LEGACY, coinbase, height, value, script};
}

const CScript OP_TRUE_SCRIPT = CScript() << OP_TRUE;

nu8_pq::Spend MixedV7Spend()
{
    const uint256 funding = uint256S("ee");
    const auto commitment = nu8_pq::CommitmentTo(OP_TRUE_SCRIPT);
    const CScript pqSig = nu8_pq::InputScript({}, OP_TRUE_SCRIPT);
    nu8_pq::Spend spend;
    spend.legacy.push_back({COutPoint(funding, 0), CTxOut(5000, OP_TRUE_SCRIPT), CScript()});
    spend.pq.push_back({COutPoint(funding, 1), nu8_pq::PqCoin(4000, commitment), pqSig});
    spend.pq.push_back({COutPoint(funding, 3), nu8_pq::PqCoin(3000, commitment), pqSig});
    spend.outputs = {nu8_pq::LegacyOutput(6000, OP_TRUE_SCRIPT), nu8_pq::PqOutput(5000, commitment)};
    spend.fee = 1000;
    spend.Build();
    return spend;
}

TestCoin SpentCoin(const nu8_pq::Input& input, uint8_t kind)
{
    return {input.prevout.hash, input.prevout.n, kind, false, 1, input.coin.nValue, input.coin.scriptPubKey};
}

/** A v4 transaction that spends `prevouts` with empty scripts and pays `values` to
 *  OP_TRUE. */
CMutableTransaction V4Spend(const std::vector<COutPoint>& prevouts, const std::vector<CAmount>& values)
{
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    for (const COutPoint& prevout : prevouts) {
        mtx.vin.emplace_back(prevout);
    }
    for (CAmount value : values) {
        mtx.vout.emplace_back(value, OP_TRUE_SCRIPT);
    }
    return mtx;
}

class NU8DiffAbi : public ::testing::Test
{
protected:
    static fs::path s_tempDataDir;
    static std::optional<std::string> s_prevDataDir;

    static void SetUpTestSuite()
    {
        // Load verifying keys once while keeping the real Sprout params path so later
        // gtests in the same binary that call LoadProofParameters() still work.
        fs::path sprout_groth16 = ZC_GetParamsDir() / "sprout-groth16.params";
        static_assert(
            sizeof(fs::path::value_type) == sizeof(codeunit),
            "librustzcash not configured correctly");
        auto sprout_groth16_str = sprout_groth16.native();
        init::zksnark_params(
            rust::String(
                reinterpret_cast<const codeunit*>(sprout_groth16_str.data()),
                sprout_groth16_str.size()),
            false);

        // Keep CoinsDB out of ~/.zcash when StartProcess() is skipped in zcash-gtest.
        if (auto it = mapArgs.find("-datadir"); it != mapArgs.end()) {
            s_prevDataDir = it->second;
        }
        s_tempDataDir = fs::temp_directory_path() / fs::unique_path("zcashd-nu8diff-test-%%%%%%%%");
        fs::create_directories(s_tempDataDir);
        mapArgs["-datadir"] = s_tempDataDir.string();
        ClearDatadirCache();
    }

    static void TearDownTestSuite()
    {
        if (s_prevDataDir.has_value()) {
            mapArgs["-datadir"] = *s_prevDataDir;
        } else {
            mapArgs.erase("-datadir");
        }
        ClearDatadirCache();
        s_prevDataDir.reset();
        if (!s_tempDataDir.empty()) {
            boost::system::error_code ec;
            fs::remove_all(s_tempDataDir, ec);
            s_tempDataDir.clear();
        }
    }

    void SetUp() override
    {
        nu8diff::SkipProcessStartForTesting();
        ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, nullptr), NU8DIFF_STAGE_OK);
    }

    void TearDown() override
    {
        // Restore the Regtest and Testnet defaults for the tests that follow.
        Init(NU8DIFF_NETWORK_TESTNET, nullptr);
        Init(NU8DIFF_NETWORK_REGTEST, nullptr);
        SelectParams(CBaseChainParams::MAIN);
    }

    static int32_t Init(uint32_t network, const Heights* heights)
    {
        return nu8diff_init(network, heights ? heights->data() : nullptr);
    }
};

fs::path NU8DiffAbi::s_tempDataDir;
std::optional<std::string> NU8DiffAbi::s_prevDataDir;

/** Arms a panic at a Rust entry point for the lifetime of the object. */
class ArmedPanic
{
public:
    explicit ArmedPanic(const char* entry) { ffi_guard::test_only_arm_panic(entry); }
    ~ArmedPanic() { ffi_guard::test_only_disarm_panic(); }
};

} // namespace

TEST_F(NU8DiffAbi, AbiVersion) {
    EXPECT_EQ(nu8diff_abi_version(), uint32_t{NU8DIFF_ABI_VERSION});
}

TEST_F(NU8DiffAbi, Init) {
    const Consensus::Params& regtest = Params(CBaseChainParams::REGTEST).GetConsensus();
    int defaultNu8 = regtest.vUpgrades[Consensus::UPGRADE_NU8].nActivationHeight;

    Heights h;
    h.fill(1);
    h[NU8DIFF_UPGRADE_NU8] = 5;
    ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &h), NU8DIFF_STAGE_OK);
    EXPECT_EQ(Params().NetworkIDString(), "regtest");
    EXPECT_EQ(regtest.vUpgrades[Consensus::UPGRADE_NU8].nActivationHeight, 5);

    // Each call fully determines the heights: a null list restores the defaults.
    ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, nullptr), NU8DIFF_STAGE_OK);
    EXPECT_EQ(regtest.vUpgrades[Consensus::UPGRADE_NU8].nActivationHeight, defaultNu8);

    // The test-only Testnet override accepts NU8 only; earlier Testnet upgrades have
    // constructor-derived state (funding streams, soft-fork heights) and must be refused.
    const Consensus::Params& testnet = Params(CBaseChainParams::TESTNET).GetConsensus();
    int defaultTestnetBlossom = testnet.vUpgrades[Consensus::UPGRADE_BLOSSOM].nActivationHeight;
    int defaultTestnetNu7 = testnet.vUpgrades[Consensus::UPGRADE_NU7].nActivationHeight;
    int defaultTestnetNu8 = testnet.vUpgrades[Consensus::UPGRADE_NU8].nActivationHeight;
    h[NU8DIFF_UPGRADE_NU8] = 4480000;
    EXPECT_EQ(Init(NU8DIFF_NETWORK_TESTNET, &h), NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_EQ(testnet.vUpgrades[Consensus::UPGRADE_BLOSSOM].nActivationHeight, defaultTestnetBlossom);
    EXPECT_EQ(testnet.vUpgrades[Consensus::UPGRADE_NU7].nActivationHeight, defaultTestnetNu7);
    EXPECT_EQ(testnet.vUpgrades[Consensus::UPGRADE_NU8].nActivationHeight, defaultTestnetNu8);

    Heights testnetBadBlossom = DefaultHeights();
    testnetBadBlossom[NU8DIFF_UPGRADE_BLOSSOM] = 1;
    EXPECT_EQ(Init(NU8DIFF_NETWORK_TESTNET, &testnetBadBlossom), NU8DIFF_STAGE_BAD_ARGUMENT);
    Heights testnetBadNu7 = DefaultHeights();
    testnetBadNu7[NU8DIFF_UPGRADE_NU7] = NU8DIFF_HEIGHT_NEVER;
    EXPECT_EQ(Init(NU8DIFF_NETWORK_TESTNET, &testnetBadNu7), NU8DIFF_STAGE_BAD_ARGUMENT);

    // Testnet NU8-only override succeeds and works through check_tx and check_block.
    Heights testnetNu8 = DefaultHeights();
    testnetNu8[NU8DIFF_UPGRADE_NU8] = defaultTestnetNu7 - 1;
    EXPECT_EQ(Init(NU8DIFF_NETWORK_TESTNET, &testnetNu8), NU8DIFF_STAGE_BAD_ARGUMENT);
    testnetNu8[NU8DIFF_UPGRADE_NU8] = 4480000;
    ASSERT_EQ(Init(NU8DIFF_NETWORK_TESTNET, &testnetNu8), NU8DIFF_STAGE_OK);
    EXPECT_EQ(Params().NetworkIDString(), "test");
    EXPECT_EQ(testnet.vUpgrades[Consensus::UPGRADE_NU8].nActivationHeight, 4480000);
    {
        auto [v5, txid] = V5Vector();
        nu8diff_verdict v;
        int32_t txStage = nu8diff_check_tx(v5.data(), v5.size(), 4497000, 1, &v);
        EXPECT_NE(txStage, NU8DIFF_STAGE_EXCEPTION) << v.reason;
        EXPECT_NE(txStage, NU8DIFF_STAGE_FATAL) << v.reason;

        CMutableTransaction cb;
        cb.fOverwintered = true;
        cb.nVersion = ZIP225_TX_VERSION;
        cb.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
        cb.nConsensusBranchId = NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId;
        cb.vin.emplace_back(COutPoint());
        cb.vin[0].scriptSig = CScript() << 4497000 << OP_0;
        cb.vout.emplace_back(1000, OP_TRUE_SCRIPT);
        CBlock block;
        block.nVersion = CBlockHeader::CURRENT_VERSION;
        block.nTime = GetTime();
        block.vtx.emplace_back(cb);
        block.hashMerkleRoot = BlockMerkleRoot(block);
        nu8diff_block_context ctx{};
        ctx.height = 4497000;
        ctx.prev_time_count = 1;
        ctx.prev_times[0] = block.nTime - 75;
        Bytes blk = Serialize(block);
        int32_t blkStage = nu8diff_check_block(blk.data(), blk.size(), &ctx, &v);
        EXPECT_NE(blkStage, NU8DIFF_STAGE_EXCEPTION) << v.reason;
        EXPECT_NE(blkStage, NU8DIFF_STAGE_FATAL) << v.reason;
    }
    ASSERT_EQ(Init(NU8DIFF_NETWORK_TESTNET, nullptr), NU8DIFF_STAGE_OK);
    EXPECT_EQ(testnet.vUpgrades[Consensus::UPGRADE_NU8].nActivationHeight, defaultTestnetNu8);

    // Height 0 is rejected for UPGRADE_OVERWINTER..UPGRADE_NU8 on Regtest and Testnet.
    Heights zeroOverwinter = DefaultHeights();
    zeroOverwinter[NU8DIFF_UPGRADE_OVERWINTER] = 0;
    EXPECT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &zeroOverwinter), NU8DIFF_STAGE_BAD_ARGUMENT);
    Heights zeroBlossom = SaplingHeights();
    zeroBlossom[NU8DIFF_UPGRADE_BLOSSOM] = 0;
    EXPECT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &zeroBlossom), NU8DIFF_STAGE_BAD_ARGUMENT);
    Heights zeroTestnetNu8 = DefaultHeights();
    zeroTestnetNu8[NU8DIFF_UPGRADE_NU8] = 0;
    EXPECT_EQ(Init(NU8DIFF_NETWORK_TESTNET, &zeroTestnetNu8), NU8DIFF_STAGE_BAD_ARGUMENT);

    // Bad arguments, and Mainnet heights never change.
    EXPECT_EQ(Init(7, nullptr), NU8DIFF_STAGE_BAD_ARGUMENT);
    h[NU8DIFF_UPGRADE_NU8] = -2;
    EXPECT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &h), NU8DIFF_STAGE_BAD_ARGUMENT);
    h[NU8DIFF_UPGRADE_NU8] = 5;
    EXPECT_EQ(Init(NU8DIFF_NETWORK_MAINNET, &h), NU8DIFF_STAGE_BAD_ARGUMENT);

    // An upgrade never activates before, or without, the one before it. A refused call
    // changes no height.
    ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, nullptr), NU8DIFF_STAGE_OK);
    h[NU8DIFF_UPGRADE_NU7] = 6;
    EXPECT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &h), NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_EQ(regtest.vUpgrades[Consensus::UPGRADE_NU7].nActivationHeight, NU8DIFF_HEIGHT_NEVER);
    h[NU8DIFF_UPGRADE_NU7] = NU8DIFF_HEIGHT_NEVER;
    EXPECT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &h), NU8DIFF_STAGE_BAD_ARGUMENT);
    Heights nu8Only = DefaultHeights();
    nu8Only[NU8DIFF_UPGRADE_NU8] = 5;
    EXPECT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &nu8Only), NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_EQ(regtest.vUpgrades[Consensus::UPGRADE_NU8].nActivationHeight, defaultNu8);

    // A failed init leaves the library uninitialized.
    nu8diff_verdict v;
    EXPECT_EQ(nu8diff_parse_tx(nullptr, 0, &v), NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_STREQ(v.reason, "nu8diff_init has not been called");
    EXPECT_EQ(nu8diff_parse_tx(nullptr, 0, nullptr), NU8DIFF_STAGE_BAD_ARGUMENT);
}

TEST_F(NU8DiffAbi, ParseTx) {
    auto [tx, txid] = V5Vector();
    nu8diff_verdict v;
    ASSERT_EQ(nu8diff_parse_tx(tx.data(), tx.size(), &v), NU8DIFF_STAGE_OK) << v.reason;
    EXPECT_EQ(v.stage, NU8DIFF_STAGE_OK);
    EXPECT_EQ(TxidHex(v.txid), txid);
    EXPECT_EQ(std::memcmp(v.wtxid, v.txid, 32), 0);
    EXPECT_EQ(std::memcmp(v.wtxid + 32, v.auth_digest, 32), 0);
    EXPECT_EQ(v.version, 5);
    EXPECT_EQ(v.size, tx.size());
    EXPECT_EQ(v.pq_inputs, 0u);
    EXPECT_EQ(v.pq_outputs, 0u);
    EXPECT_EQ(Bytes(v.bytes, v.bytes + v.bytes_len), tx);

    // Trailing bytes are a parse failure.
    Bytes longer = tx;
    longer.push_back(0);
    EXPECT_EQ(nu8diff_parse_tx(longer.data(), longer.size(), &v), NU8DIFF_STAGE_PARSE);
    EXPECT_STREQ(v.reason, "parse: 1 trailing bytes");

    // Empty (nullptr, 0) input parses cleanly as a parse error without UB.
    EXPECT_EQ(nu8diff_parse_tx(nullptr, 0, &v), NU8DIFF_STAGE_PARSE);

    // codec-1 parses v7 through Common: the ZIP 248 LEGACY vector gives its txid and
    // re-encodes to the same bytes.
    Bytes v7 = Hex(V7_LEGACY_HEX);
    ASSERT_EQ(nu8diff_parse_tx(v7.data(), v7.size(), &v), NU8DIFF_STAGE_OK) << v.reason;
    EXPECT_EQ(v.version, 7);
    EXPECT_EQ(TxidHex(v.txid), "f971fb5b7245d6bdbd70bc0422c005467144b888e9762a6137cea126936782ae");
    EXPECT_EQ(Bytes(v.bytes, v.bytes + v.bytes_len), v7);

    const Bytes mixed = Serialize(MixedV7Spend().tx);
    ASSERT_EQ(nu8diff_parse_tx(mixed.data(), mixed.size(), &v), NU8DIFF_STAGE_OK) << v.reason;
    EXPECT_EQ(v.legacy_inputs, 1u);
    EXPECT_EQ(v.legacy_outputs, 1u);
    EXPECT_EQ(v.pq_inputs, 2u);
    EXPECT_EQ(v.pq_outputs, 1u);
}

TEST_F(NU8DiffAbi, CheckTx) {
    // The spike result (out/fuzz-plan.md A.3): on default Regtest, the v5 vector parses
    // with the vector's txid and fails the contextual check.
    auto [tx, txid] = V5Vector();
    nu8diff_verdict v;
    EXPECT_EQ(nu8diff_check_tx(tx.data(), tx.size(), 10, 1, &v), NU8DIFF_STAGE_CONTEXTUAL);
    EXPECT_STREQ(v.reason, "tx-overwinter-not-active");
    EXPECT_EQ(v.dos, 100);
    EXPECT_EQ(TxidHex(v.txid), txid);

    Heights h = SaplingHeights();
    ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &h), NU8DIFF_STAGE_OK);
    Bytes ok = Serialize(CTransaction(V4Spend({COutPoint(uint256S("01"), 0)}, {1000})));
    EXPECT_EQ(nu8diff_check_tx(ok.data(), ok.size(), 10, 1, &v), NU8DIFF_STAGE_OK) << v.reason;
    EXPECT_EQ(v.version, 4);
    EXPECT_EQ(Bytes(v.auth_digest, v.auth_digest + 32), Bytes(32, 0xFF));
    EXPECT_EQ(v.legacy_inputs, 1u);
    EXPECT_EQ(v.legacy_outputs, 1u);

    Bytes empty = Serialize(CTransaction(V4Spend({}, {1000})));
    EXPECT_EQ(nu8diff_check_tx(empty.data(), empty.size(), 10, 0, &v), NU8DIFF_STAGE_CONTEXT_FREE);
    EXPECT_STREQ(v.reason, "bad-txns-no-source-of-funds");

    EXPECT_EQ(nu8diff_check_tx(ok.data(), ok.size(), -1, 1, &v), NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_STREQ(v.reason, "negative height");
}

TEST_F(NU8DiffAbi, CheckInputs) {
    Heights h = SaplingHeights();
    ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &h), NU8DIFF_STAGE_OK);
    uint256 funding = uint256S("aa");
    Bytes coins = EncodeCoins({LegacyCoin(funding, 0, 5000, OP_TRUE_SCRIPT)});
    Bytes tx = Serialize(CTransaction(V4Spend({COutPoint(funding, 0)}, {4000})));

    nu8diff_verdict v;
    for (uint32_t mode : {NU8DIFF_MODE_BLOCK, NU8DIFF_MODE_MEMPOOL}) {
        EXPECT_EQ(nu8diff_check_inputs(tx.data(), tx.size(), 10, 0, coins.data(), coins.size(), mode, &v),
                  NU8DIFF_STAGE_OK) << v.reason;
        EXPECT_EQ(v.fee, 1000);
    }

    // A scriptSig with an extra item: the standard CLEANSTACK flag refused it, and the
    // mempool now checks the consensus flags, as Zakura does (mp-5).
    CMutableTransaction extra = V4Spend({COutPoint(funding, 0)}, {4000});
    extra.vin[0].scriptSig = CScript() << OP_1;
    Bytes extraTx = Serialize(CTransaction(extra));
    EXPECT_EQ(nu8diff_check_inputs(extraTx.data(), extraTx.size(), 10, 0, coins.data(), coins.size(), NU8DIFF_MODE_MEMPOOL, &v),
              NU8DIFF_STAGE_OK) << v.reason;

    // A missing input.
    EXPECT_EQ(nu8diff_check_inputs(tx.data(), tx.size(), 10, 0, nullptr, 0, NU8DIFF_MODE_BLOCK, &v),
              NU8DIFF_STAGE_INPUTS);
    EXPECT_STREQ(v.reason, "bad-txns-inputs-missingorspent");

    // An immature coinbase.
    Bytes coinbase = EncodeCoins({LegacyCoin(funding, 0, 5000, OP_TRUE_SCRIPT, 5, true)});
    EXPECT_EQ(nu8diff_check_inputs(tx.data(), tx.size(), 10, 0, coinbase.data(), coinbase.size(), NU8DIFF_MODE_BLOCK, &v),
              NU8DIFF_STAGE_INPUTS);
    EXPECT_STREQ(v.reason, "bad-txns-premature-spend-of-coinbase");
    EXPECT_EQ(nu8diff_check_inputs(tx.data(), tx.size(), 5 + COINBASE_MATURITY, 0, coinbase.data(), coinbase.size(), NU8DIFF_MODE_BLOCK, &v),
              NU8DIFF_STAGE_OK) << v.reason;

    // A failing script.
    Bytes falseCoin = EncodeCoins({LegacyCoin(funding, 0, 5000, CScript() << OP_FALSE)});
    EXPECT_EQ(nu8diff_check_inputs(tx.data(), tx.size(), 10, 0, falseCoin.data(), falseCoin.size(), NU8DIFF_MODE_MEMPOOL, &v),
              NU8DIFF_STAGE_SCRIPTS);
    EXPECT_EQ(v.dos, 100);

    // A lock time that the height has not reached.
    CMutableTransaction locked = V4Spend({COutPoint(funding, 0)}, {4000});
    locked.nLockTime = 100;
    locked.vin[0].nSequence = 0;
    Bytes lockedTx = Serialize(CTransaction(locked));
    EXPECT_EQ(nu8diff_check_inputs(lockedTx.data(), lockedTx.size(), 10, 0, coins.data(), coins.size(), NU8DIFF_MODE_BLOCK, &v),
              NU8DIFF_STAGE_LOCK_TIME);

    // Bad arguments (including height < 1 validated before parsing).
    EXPECT_EQ(nu8diff_check_inputs(nullptr, 0, 0, 0, nullptr, 0, NU8DIFF_MODE_BLOCK, &v),
              NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_EQ(nu8diff_check_inputs(tx.data(), tx.size(), 10, 0, coins.data(), coins.size(), 9, &v),
              NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_EQ(nu8diff_check_inputs(tx.data(), tx.size(), 10, 0, coins.data(), coins.size() - 1, NU8DIFF_MODE_BLOCK, &v),
              NU8DIFF_STAGE_BAD_ARGUMENT);
}

TEST_F(NU8DiffAbi, CheckV7Inputs) {
    const Heights h = Nu8Heights();
    ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &h), NU8DIFF_STAGE_OK);
    const auto spend = MixedV7Spend();
    const Bytes tx = Serialize(spend.tx);
    std::vector<TestCoin> spent = {
        SpentCoin(spend.pq[1], NU8DIFF_COIN_PQ),
        SpentCoin(spend.legacy[0], NU8DIFF_COIN_LEGACY),
        SpentCoin(spend.pq[0], NU8DIFF_COIN_PQ),
    };
    const Bytes coins = EncodeCoins(spent);
    nu8diff_verdict v;
    for (uint32_t mode : {NU8DIFF_MODE_BLOCK, NU8DIFF_MODE_MEMPOOL}) {
        ASSERT_EQ(nu8diff_check_inputs(tx.data(), tx.size(), 10, 0, coins.data(), coins.size(), mode, &v),
                  NU8DIFF_STAGE_OK) << v.reason;
        EXPECT_EQ(v.fee, spend.fee);
        EXPECT_EQ(v.pq_inputs, 2u);
    }

    spent.back().kind = NU8DIFF_COIN_LEGACY;
    const Bytes wrongKind = EncodeCoins(spent);
    EXPECT_EQ(nu8diff_check_inputs(tx.data(), tx.size(), 10, 0, wrongKind.data(), wrongKind.size(),
                                  NU8DIFF_MODE_BLOCK, &v), NU8DIFF_STAGE_INPUTS);
    EXPECT_STREQ(v.reason, "bad-txns-pq-input-spends-legacy-coin");
}

TEST_F(NU8DiffAbi, V7PrecomputeErrors) {
    const Heights h = Nu8Heights();
    ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &h), NU8DIFF_STAGE_OK);
    const auto spend = MixedV7Spend();
    const Bytes tx = Serialize(spend.tx);
    std::vector<TestCoin> spent = {
        SpentCoin(spend.legacy[0], NU8DIFF_COIN_LEGACY),
        SpentCoin(spend.pq[0], NU8DIFF_COIN_PQ),
        SpentCoin(spend.pq[1], NU8DIFF_COIN_PQ),
    };
    nu8diff_verdict v;
    {
        ArmedPanic panic("v7::precompute");
        const Bytes coins = EncodeCoins(spent);
        EXPECT_EQ(nu8diff_check_inputs(tx.data(), tx.size(), 10, 0, coins.data(), coins.size(),
                                      NU8DIFF_MODE_BLOCK, &v), NU8DIFF_STAGE_FATAL);
    }

    // The coin list accepts a 32-bit script length. Common limits CompactSize to 32 MiB.
    spent[0].script.resize((32u << 20) + 1);
    const Bytes coins = EncodeCoins(spent);
    EXPECT_EQ(nu8diff_check_inputs(tx.data(), tx.size(), 10, 0, coins.data(), coins.size(),
                                  NU8DIFF_MODE_BLOCK, &v), NU8DIFF_STAGE_BRIDGE);
    EXPECT_EQ(std::string(v.reason).find("Invalid legacy_spent:"), 0u) << v.reason;
}

TEST_F(NU8DiffAbi, Sigops) {
    Heights h = SaplingHeights();
    ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &h), NU8DIFF_STAGE_OK);
    CScript redeem = CScript() << OP_CHECKSIG;
    uint256 funding = uint256S("bb");
    CMutableTransaction mtx = V4Spend({COutPoint(funding, 0)}, {1000});
    mtx.vin[0].scriptSig = CScript() << ToByteVector(redeem);
    mtx.vout[0].scriptPubKey = CScript() << OP_CHECKSIG;
    Bytes tx = Serialize(CTransaction(mtx));
    Bytes coins = EncodeCoins({LegacyCoin(funding, 0, 5000, GetScriptForDestination(CScriptID(redeem)))});

    nu8diff_verdict v;
    ASSERT_EQ(nu8diff_sigops(tx.data(), tx.size(), coins.data(), coins.size(), &v), NU8DIFF_STAGE_OK) << v.reason;
    EXPECT_EQ(v.legacy_sigops, 1u);
    EXPECT_EQ(v.p2sh_sigops, 1u);
    EXPECT_EQ(v.pq_sigops, 0u);

    EXPECT_EQ(nu8diff_sigops(tx.data(), tx.size(), nullptr, 0, &v), NU8DIFF_STAGE_INPUTS);
    EXPECT_EQ(v.legacy_sigops, 1u);

    // A non-overwintered Sprout transaction with nVersion >= 7 is NOT a v7 transaction.
    CMutableTransaction sproutV7;
    sproutV7.fOverwintered = false;
    sproutV7.nVersion = 7;
    sproutV7.vin.emplace_back(COutPoint(funding, 0));
    sproutV7.vin[0].scriptSig = CScript() << ToByteVector(redeem);
    sproutV7.vout.emplace_back(1000, CScript() << OP_CHECKSIG);
    Bytes sproutV7Bytes = Serialize(CTransaction(sproutV7));
    ASSERT_EQ(nu8diff_sigops(sproutV7Bytes.data(), sproutV7Bytes.size(), coins.data(), coins.size(), &v),
              NU8DIFF_STAGE_OK) << v.reason;
    EXPECT_EQ(v.legacy_sigops, 1u);
    EXPECT_EQ(v.p2sh_sigops, 1u);
    EXPECT_EQ(v.pq_sigops, 0u);

    // A coin no node can hold.
    Bytes tooMuch = EncodeCoins({LegacyCoin(funding, 0, MAX_MONEY + 1, OP_TRUE_SCRIPT)});
    EXPECT_EQ(nu8diff_sigops(tx.data(), tx.size(), tooMuch.data(), tooMuch.size(), &v), NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_STREQ(v.reason, "coin value out of range");
    Bytes negative = EncodeCoins({LegacyCoin(funding, 0, -1, OP_TRUE_SCRIPT)});
    EXPECT_EQ(nu8diff_sigops(tx.data(), tx.size(), negative.data(), negative.size(), &v), NU8DIFF_STAGE_BAD_ARGUMENT);
    Bytes tooHigh = EncodeCoins({LegacyCoin(funding, 0, 5000, OP_TRUE_SCRIPT, 0x80000000u)});
    EXPECT_EQ(nu8diff_sigops(tx.data(), tx.size(), tooHigh.data(), tooHigh.size(), &v), NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_STREQ(v.reason, "coin height out of range");
}

TEST_F(NU8DiffAbi, Coins) {
    nu8diff_coins_result r;
    EXPECT_EQ(nu8diff_coins_undo(&r), NU8DIFF_STAGE_BAD_ARGUMENT);

    uint256 funding = uint256S("cc");
    std::vector<TestCoin> start = {
        LegacyCoin(funding, 0, 5000, OP_TRUE_SCRIPT),
        LegacyCoin(funding, 2, 6000, OP_TRUE_SCRIPT),
    };
    Bytes coins = EncodeCoins(start);
    ASSERT_EQ(nu8diff_coins_reset(coins.data(), coins.size(), &r), NU8DIFF_STAGE_OK) << r.reason;
    EXPECT_EQ(DecodeCoins(r.coins, r.coins_len), std::set<TestCoin>(start.begin(), start.end()));

    CTransaction spend(V4Spend({COutPoint(funding, 0)}, {1000, 2000}));
    Bytes tx = Serialize(spend);
    ASSERT_EQ(nu8diff_coins_apply(tx.data(), tx.size(), 7, &r), NU8DIFF_STAGE_OK) << r.reason;
    EXPECT_EQ(r.undo_depth, 1u);
    std::set<TestCoin> applied = {
        start[1],
        LegacyCoin(spend.GetHash(), 0, 1000, OP_TRUE_SCRIPT, 7),
        LegacyCoin(spend.GetHash(), 1, 2000, OP_TRUE_SCRIPT, 7),
    };
    EXPECT_EQ(DecodeCoins(r.coins, r.coins_len), applied);

    // The same transaction again (BIP 30), and a second spend of the same coin.
    EXPECT_EQ(nu8diff_coins_apply(tx.data(), tx.size(), 8, &r), NU8DIFF_STAGE_INPUTS);
    EXPECT_STREQ(r.reason, "bad-txns-BIP30");
    Bytes respend = Serialize(CTransaction(V4Spend({COutPoint(funding, 0)}, {500})));
    EXPECT_EQ(nu8diff_coins_apply(respend.data(), respend.size(), 8, &r), NU8DIFF_STAGE_INPUTS);
    EXPECT_STREQ(r.reason, "bad-txns-inputs-missingorspent");
    CTransaction twice(V4Spend({COutPoint(funding, 2), COutPoint(funding, 2)}, {1000}));
    Bytes twiceTx = Serialize(twice);
    EXPECT_EQ(nu8diff_coins_apply(twiceTx.data(), twiceTx.size(), 8, &r), NU8DIFF_STAGE_CONTEXT_FREE);
    EXPECT_STREQ(r.reason, "bad-txns-inputs-duplicate");

    // Undo data cannot restore a coin at height 0, and ConnectBlock never applies a
    // transaction that fails the context-free checks.
    Bytes spend2 = Serialize(CTransaction(V4Spend({COutPoint(funding, 2)}, {1000})));
    EXPECT_EQ(nu8diff_coins_apply(spend2.data(), spend2.size(), 0, &r), NU8DIFF_STAGE_BAD_ARGUMENT);
    Bytes noFunds = Serialize(CTransaction(V4Spend({}, {1000})));
    EXPECT_EQ(nu8diff_coins_apply(noFunds.data(), noFunds.size(), 8, &r), NU8DIFF_STAGE_CONTEXT_FREE);
    EXPECT_STREQ(r.reason, "bad-txns-no-source-of-funds");

    // A failed nu8diff_coins_reset (oversized script or sparse-index total slot cap)
    // is rejected without clobbering the current coins database or undo stack.
    std::vector<unsigned char> oversizedBytes(MAX_SCRIPT_SIZE + 1, OP_NOP);
    CScript oversizedScript(oversizedBytes.begin(), oversizedBytes.end());
    Bytes oversizedCoins = EncodeCoins({LegacyCoin(funding, 0, 5000, oversizedScript)});
    EXPECT_EQ(nu8diff_coins_reset(oversizedCoins.data(), oversizedCoins.size(), &r), NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_STREQ(r.reason, "coin script exceeds MAX_SCRIPT_SIZE");

    const uint32_t maxValidIndex = MAX_TX_SIZE_AFTER_SAPLING / 9 - 1;
    Bytes sparseCoins = EncodeCoins({
        LegacyCoin(uint256S("01"), maxValidIndex, 1000, OP_TRUE_SCRIPT),
        LegacyCoin(uint256S("02"), maxValidIndex, 1000, OP_TRUE_SCRIPT),
    });
    EXPECT_EQ(nu8diff_coins_reset(sparseCoins.data(), sparseCoins.size(), &r), NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_STREQ(r.reason, "total coin slots out of range");

    // Undo still sees the applied transaction from before the failed resets.
    ASSERT_EQ(nu8diff_coins_undo(&r), NU8DIFF_STAGE_OK) << r.reason;
    EXPECT_EQ(r.undo_depth, 0u);
    EXPECT_EQ(DecodeCoins(r.coins, r.coins_len), std::set<TestCoin>(start.begin(), start.end()));

    // Multi-tx chained spend, coinbase, and all-OP_RETURN tx apply + LIFO undo.
    CMutableTransaction cb;
    cb.fOverwintered = true;
    cb.nVersion = SAPLING_TX_VERSION;
    cb.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    cb.vin.emplace_back(COutPoint());
    cb.vin[0].scriptSig = CScript() << 10 << OP_0;
    cb.vout.emplace_back(2500, OP_TRUE_SCRIPT);
    CTransaction cbTx(cb);
    Bytes cbBytes = Serialize(cbTx);
    ASSERT_EQ(nu8diff_coins_apply(cbBytes.data(), cbBytes.size(), 10, &r), NU8DIFF_STAGE_OK) << r.reason;
    EXPECT_EQ(r.undo_depth, 1u);

    CTransaction chained(V4Spend({COutPoint(cbTx.GetHash(), 0)}, {2000}));
    Bytes chainedBytes = Serialize(chained);
    ASSERT_EQ(nu8diff_coins_apply(chainedBytes.data(), chainedBytes.size(), 11, &r), NU8DIFF_STAGE_OK) << r.reason;
    EXPECT_EQ(r.undo_depth, 2u);

    CMutableTransaction opRet = V4Spend({COutPoint(chained.GetHash(), 0)}, {});
    opRet.vout.emplace_back(0, CScript() << OP_RETURN);
    Bytes opRetBytes = Serialize(CTransaction(opRet));
    ASSERT_EQ(nu8diff_coins_apply(opRetBytes.data(), opRetBytes.size(), 12, &r), NU8DIFF_STAGE_OK) << r.reason;
    EXPECT_EQ(r.undo_depth, 3u);
    EXPECT_EQ(DecodeCoins(r.coins, r.coins_len), std::set<TestCoin>(start.begin(), start.end()));

    ASSERT_EQ(nu8diff_coins_undo(&r), NU8DIFF_STAGE_OK) << r.reason;
    EXPECT_EQ(r.undo_depth, 2u);
    ASSERT_EQ(nu8diff_coins_undo(&r), NU8DIFF_STAGE_OK) << r.reason;
    EXPECT_EQ(r.undo_depth, 1u);
    ASSERT_EQ(nu8diff_coins_undo(&r), NU8DIFF_STAGE_OK) << r.reason;
    EXPECT_EQ(r.undo_depth, 0u);
    EXPECT_EQ(DecodeCoins(r.coins, r.coins_len), std::set<TestCoin>(start.begin(), start.end()));

    Bytes genesisCoin = EncodeCoins({LegacyCoin(funding, 0, 5000, OP_TRUE_SCRIPT, 0)});
    EXPECT_EQ(nu8diff_coins_reset(genesisCoin.data(), genesisCoin.size(), &r), NU8DIFF_STAGE_BAD_ARGUMENT);
}

TEST_F(NU8DiffAbi, CoinsV7) {
    const auto spend = MixedV7Spend();
    const Bytes tx = Serialize(spend.tx);
    const TestCoin pqOnly = {uint256S("ef"), 0, NU8DIFF_COIN_PQ, false, 1, 2000, spend.pq[0].coin.scriptPubKey};
    const std::vector<TestCoin> funding = {
        SpentCoin(spend.pq[1], NU8DIFF_COIN_PQ),
        SpentCoin(spend.legacy[0], NU8DIFF_COIN_LEGACY),
        SpentCoin(spend.pq[0], NU8DIFF_COIN_PQ),
        pqOnly,
    };
    const std::set<TestCoin> original(funding.begin(), funding.end());
    const Bytes coins = EncodeCoins(funding);
    nu8diff_coins_result r;
    ASSERT_EQ(nu8diff_coins_reset(coins.data(), coins.size(), &r), NU8DIFF_STAGE_OK) << r.reason;
    EXPECT_EQ(DecodeCoins(r.coins, r.coins_len), original);

    ASSERT_EQ(nu8diff_coins_apply(tx.data(), tx.size(), 7, &r), NU8DIFF_STAGE_OK) << r.reason;
    EXPECT_EQ(r.undo_depth, 1u);
    const auto txid = spend.tx.GetHash();
    const auto pqOutput = nu8_pq::PqCoin(spend.outputs[1].value, spend.outputs[1].commitment);
    const std::set<TestCoin> applied = {
        pqOnly,
        LegacyCoin(txid, 0, spend.outputs[0].value, OP_TRUE_SCRIPT, 7),
        {txid, 1, NU8DIFF_COIN_PQ, false, 7, pqOutput.nValue, pqOutput.scriptPubKey},
    };
    EXPECT_EQ(DecodeCoins(r.coins, r.coins_len), applied);

    auto outOfOrder = funding;
    outOfOrder[1].index = 2;
    const Bytes badCoins = EncodeCoins(outOfOrder);
    EXPECT_EQ(nu8diff_coins_reset(badCoins.data(), badCoins.size(), &r), NU8DIFF_STAGE_BAD_ARGUMENT);

    Bytes undo{0}; // A serialized undo with zero spent outputs.
    ASSERT_TRUE(nu8diff::SwapUndoForTesting(undo));
    EXPECT_EQ(nu8diff_coins_undo(&r), NU8DIFF_STAGE_EXCEPTION);
    EXPECT_STREQ(r.reason, "transaction and undo data inconsistent");
    ASSERT_TRUE(nu8diff::SwapUndoForTesting(undo));
    EXPECT_EQ(nu8diff_coins_apply(tx.data(), tx.size(), 7, &r), NU8DIFF_STAGE_INPUTS);
    EXPECT_STREQ(r.reason, "bad-txns-BIP30");

    ASSERT_EQ(nu8diff_coins_undo(&r), NU8DIFF_STAGE_OK) << r.reason;
    EXPECT_EQ(r.undo_depth, 0u);
    EXPECT_EQ(DecodeCoins(r.coins, r.coins_len), original);
}

TEST_F(NU8DiffAbi, CheckCoinbase) {
    // pools-1 replaces this assertion when it fills the export (impl-plan.md ip-26).
    auto [tx, txid] = V5Vector();
    nu8diff_verdict v;
    EXPECT_EQ(nu8diff_check_coinbase(tx.data(), tx.size(), 10, 0, 0, 0, &v), NU8DIFF_STAGE_UNAVAILABLE);
    EXPECT_EQ(TxidHex(v.txid), txid);
    EXPECT_EQ(nu8diff_check_coinbase(tx.data(), tx.size(), -1, 0, 0, 0, &v), NU8DIFF_STAGE_BAD_ARGUMENT);
}

TEST_F(NU8DiffAbi, CheckBlock) {
    Heights h = CanopyHeights();
    ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &h), NU8DIFF_STAGE_OK);

    CMutableTransaction coinbase;
    coinbase.fOverwintered = true;
    coinbase.nVersion = SAPLING_TX_VERSION;
    coinbase.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    coinbase.vin.emplace_back(COutPoint());
    coinbase.vin[0].scriptSig = CScript() << 1 << OP_0;
    coinbase.vout.emplace_back(1000, OP_TRUE_SCRIPT);

    auto blockWith = [](const CMutableTransaction& cb) {
        CBlock block;
        block.nVersion = CBlockHeader::CURRENT_VERSION;
        block.nTime = GetTime();
        block.vtx.emplace_back(cb);
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return block;
    };
    nu8diff_block_context ctx{};
    ctx.height = 1;
    ctx.prev_time_count = 1;
    ctx.prev_times[0] = GetTime() - 150;

    nu8diff_verdict v;
    Bytes ok = Serialize(blockWith(coinbase));
    EXPECT_EQ(nu8diff_check_block(ok.data(), ok.size(), &ctx, &v), NU8DIFF_STAGE_OK) << v.reason;

    CBlock badRoot = blockWith(coinbase);
    badRoot.hashMerkleRoot = uint256S("01");
    Bytes bad = Serialize(badRoot);
    EXPECT_EQ(nu8diff_check_block(bad.data(), bad.size(), &ctx, &v), NU8DIFF_STAGE_CONTEXT_FREE);
    EXPECT_STREQ(v.reason, "bad-txnmrklroot");

    CMutableTransaction wrongHeight = coinbase;
    wrongHeight.vin[0].scriptSig = CScript() << 2 << OP_0;
    Bytes wrong = Serialize(blockWith(wrongHeight));
    EXPECT_EQ(nu8diff_check_block(wrong.data(), wrong.size(), &ctx, &v), NU8DIFF_STAGE_CONTEXTUAL);
    EXPECT_STREQ(v.reason, "bad-cb-height");

    EXPECT_EQ(nu8diff_check_block(ok.data(), ok.size(), nullptr, &v), NU8DIFF_STAGE_BAD_ARGUMENT);
}

TEST_F(NU8DiffAbi, Policy) {
    Heights h = SaplingHeights();
    ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &h), NU8DIFF_STAGE_OK);
    CScript p2pkh = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x11))));
    CMutableTransaction mtx = V4Spend({COutPoint(uint256S("dd"), 0)}, {10000});
    mtx.vout[0].scriptPubKey = p2pkh;
    Bytes tx = Serialize(CTransaction(mtx));

    nu8diff_verdict v;
    ASSERT_EQ(nu8diff_policy(tx.data(), tx.size(), 10, 0, &v), NU8DIFF_STAGE_OK) << v.reason;
    EXPECT_EQ(v.logical_actions, 1u);
    EXPECT_EQ(v.conventional_fee, CAmount(MEMPOOL_MARGINAL_FEE * GRACE_ACTIONS));
    EXPECT_EQ(v.unpaid_actions, GRACE_ACTIONS);
    EXPECT_EQ(v.dust_outputs, 0u);
    // The mempool counts unpaid actions at MEMPOOL_MARGINAL_FEE, Zakura's 400 (mp-3).
    ASSERT_EQ(nu8diff_policy(tx.data(), tx.size(), 10, CAmount(MEMPOOL_MARGINAL_FEE), &v), NU8DIFF_STAGE_OK);
    EXPECT_EQ(v.unpaid_actions, GRACE_ACTIONS - 1);
    ASSERT_EQ(nu8diff_policy(tx.data(), tx.size(), 10, CAmount(MEMPOOL_MARGINAL_FEE * GRACE_ACTIONS), &v), NU8DIFF_STAGE_OK);
    EXPECT_EQ(v.unpaid_actions, 0u);

    mtx.vout[0].nValue = 1;
    Bytes dust = Serialize(CTransaction(mtx));
    EXPECT_EQ(nu8diff_policy(dust.data(), dust.size(), 10, 0, &v), NU8DIFF_STAGE_POLICY);
    EXPECT_STREQ(v.reason, "dust");
    EXPECT_EQ(v.dust_outputs, 1u);

    Bytes nonstandard = Serialize(CTransaction(V4Spend({COutPoint(uint256S("dd"), 0)}, {10000})));
    EXPECT_EQ(nu8diff_policy(nonstandard.data(), nonstandard.size(), 10, 0, &v), NU8DIFF_STAGE_POLICY);
    EXPECT_STREQ(v.reason, "scriptpubkey");
    EXPECT_EQ(nu8diff_policy(tx.data(), tx.size(), -1, 0, &v), NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_EQ(nu8diff_policy(tx.data(), tx.size(), 10, -1, &v), NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_EQ(nu8diff_policy(tx.data(), tx.size(), 10, std::numeric_limits<int64_t>::min(), &v),
              NU8DIFF_STAGE_BAD_ARGUMENT);
    EXPECT_EQ(nu8diff_policy(tx.data(), tx.size(), 10, MAX_MONEY + 1, &v),
              NU8DIFF_STAGE_BAD_ARGUMENT);

    // A standard transaction above Zakura's 320,000-byte mempool cap (mp-1).
    CMutableTransaction big = V4Spend({COutPoint(uint256S("dd"), 0)}, {});
    big.vout.assign(MAX_MEMPOOL_TX_SIZE / 34 + 1, CTxOut(10000, p2pkh));
    Bytes bigTx = Serialize(CTransaction(big));
    ASSERT_GT(bigTx.size(), MAX_MEMPOOL_TX_SIZE);
    EXPECT_EQ(nu8diff_policy(bigTx.data(), bigTx.size(), 10, 0, &v), NU8DIFF_STAGE_POLICY);
    EXPECT_STREQ(v.reason, "tx-size");
}

TEST_F(NU8DiffAbi, PolicyV7Dust) {
    const Heights h = Nu8Heights();
    ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &h), NU8DIFF_STAGE_OK);
    auto spend = MixedV7Spend();
    const CScript p2pkh = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x11))));
    const CAmount threshold = CTxOut::GetPqDustThreshold();
    spend.outputs[0].scriptPubKey = p2pkh;
    spend.outputs[1].value = threshold;
    spend.Build();
    Bytes tx = Serialize(spend.tx);
    nu8diff_verdict v;
    ASSERT_EQ(nu8diff_policy(tx.data(), tx.size(), 10, spend.fee, &v), NU8DIFF_STAGE_OK) << v.reason;
    EXPECT_EQ(v.dust_outputs, 0u);

    spend.outputs[1].value = threshold - 1;
    spend.Build();
    tx = Serialize(spend.tx);
    EXPECT_EQ(nu8diff_policy(tx.data(), tx.size(), 10, spend.fee, &v), NU8DIFF_STAGE_POLICY);
    EXPECT_STREQ(v.reason, "dust");
    EXPECT_EQ(v.dust_outputs, 1u);

    spend.outputs[0].value = 1;
    spend.Build();
    tx = Serialize(spend.tx);
    EXPECT_EQ(nu8diff_policy(tx.data(), tx.size(), 10, spend.fee, &v), NU8DIFF_STAGE_POLICY);
    EXPECT_STREQ(v.reason, "dust");
    EXPECT_EQ(v.dust_outputs, 2u);
}

TEST_F(NU8DiffAbi, WalletBuild) {
    // im-wallet-4 replaces this assertion when it fills the export (impl-plan.md ip-26).
    nu8diff_wallet_result r;
    EXPECT_EQ(nu8diff_wallet_build(nullptr, 0, &r), NU8DIFF_STAGE_UNAVAILABLE);
    EXPECT_EQ(r.tx, nullptr);
}

TEST_F(NU8DiffAbi, BridgeCall) {
    auto [tx, txid] = V5Vector();
    nu8diff_verdict v;
    EXPECT_EQ(nu8diff_bridge_call(NU8DIFF_BRIDGE_TRANSACTION_DIGESTS, tx.data(), tx.size(), &v), NU8DIFF_STAGE_OK) << v.reason;
    uint8_t garbage = 1;
    EXPECT_EQ(nu8diff_bridge_call(NU8DIFF_BRIDGE_TRANSACTION_DIGESTS, &garbage, 1, &v), NU8DIFF_STAGE_BRIDGE);
    // (nullptr, 0) must not trigger memcpy/slice UB.
    EXPECT_EQ(nu8diff_bridge_call(NU8DIFF_BRIDGE_TRANSACTION_DIGESTS, nullptr, 0, &v), NU8DIFF_STAGE_BRIDGE);
    EXPECT_NE(nu8diff_bridge_call(NU8DIFF_BRIDGE_MMR_HASH_NODE, nullptr, 0, &v), NU8DIFF_STAGE_FATAL);
    EXPECT_EQ(nu8diff_bridge_call(NU8DIFF_BRIDGE_SAPLING_PARSE_V5_BUNDLE, nullptr, 0, &v), NU8DIFF_STAGE_BRIDGE);

    // Parseable empty Sapling/Orchard v5 bundles must validate without panicking on VKs.
    Bytes emptySaplingCheck(34, 0);
    EXPECT_EQ(nu8diff_bridge_call(NU8DIFF_BRIDGE_SAPLING_CHECK_BUNDLE, emptySaplingCheck.data(), emptySaplingCheck.size(), &v),
              NU8DIFF_STAGE_OK) << v.reason;
    uint32_t nu5Branch = NetworkUpgradeInfo[Consensus::UPGRADE_NU5].nBranchId;
    Bytes emptyOrchardAdd = {
        uint8_t(nu5Branch), uint8_t(nu5Branch >> 8), uint8_t(nu5Branch >> 16), uint8_t(nu5Branch >> 24),
    };
    emptyOrchardAdd.resize(4 + 32 + 1, 0);
    EXPECT_EQ(nu8diff_bridge_call(NU8DIFF_BRIDGE_ORCHARD_ADD_BUNDLE, emptyOrchardAdd.data(), emptyOrchardAdd.size(), &v),
              NU8DIFF_STAGE_OK) << v.reason;

    // codec-1 fills v7::parse: the LEGACY vector parses, a truncated one does not.
    Bytes v7 = Hex(V7_LEGACY_HEX);
    EXPECT_EQ(nu8diff_bridge_call(NU8DIFF_BRIDGE_V7_PARSE, v7.data(), v7.size(), &v), NU8DIFF_STAGE_OK) << v.reason;
    EXPECT_EQ(nu8diff_bridge_call(NU8DIFF_BRIDGE_V7_PARSE, v7.data(), v7.size() - 1, &v), NU8DIFF_STAGE_BRIDGE);

    EXPECT_EQ(nu8diff_bridge_call(NU8DIFF_BRIDGE_COUNT, nullptr, 0, &v), NU8DIFF_STAGE_BAD_ARGUMENT);

    // The history tree knows every branch ID through NU8 (case-181 (a)).
    for (int idx = Consensus::BASE_SPROUT; idx <= Consensus::UPGRADE_NU8; idx++) {
        if (idx == Consensus::UPGRADE_TESTDUMMY) {
            continue;
        }
        uint32_t branch = NetworkUpgradeInfo[idx].nBranchId;
        uint8_t node[4] = {uint8_t(branch), uint8_t(branch >> 8), uint8_t(branch >> 16), uint8_t(branch >> 24)};
        EXPECT_NE(nu8diff_bridge_call(NU8DIFF_BRIDGE_MMR_HASH_NODE, node, sizeof(node), &v), NU8DIFF_STAGE_FATAL)
            << NetworkUpgradeInfo[idx].strName << ": " << v.reason;
    }

    // A caught panic is a distinct FATAL stage (D-16 option 1), at a bridge entry point
    // and in a check that reaches one.
    {
        ArmedPanic armed("v7::parse");
        EXPECT_EQ(nu8diff_bridge_call(NU8DIFF_BRIDGE_V7_PARSE, v7.data(), v7.size(), &v), NU8DIFF_STAGE_FATAL);
        EXPECT_NE(std::string(v.reason).find("Rust panic in v7::parse"), std::string::npos) << v.reason;
    }
    {
        ArmedPanic armed("mmr::hash_node");
        EXPECT_EQ(nu8diff_bridge_call(NU8DIFF_BRIDGE_MMR_HASH_NODE, nullptr, 0, &v), NU8DIFF_STAGE_FATAL);
    }
    {
        ArmedPanic armed("zcash_transaction_digests");
        EXPECT_EQ(nu8diff_check_tx(tx.data(), tx.size(), 10, 1, &v), NU8DIFF_STAGE_FATAL);
        EXPECT_EQ(nu8diff_bridge_call(NU8DIFF_BRIDGE_TRANSACTION_DIGESTS, tx.data(), tx.size(), &v), NU8DIFF_STAGE_FATAL);
    }
    {
        ArmedPanic armed("sapling::parse_v5_bundle");
        EXPECT_EQ(nu8diff_parse_tx(tx.data(), tx.size(), &v), NU8DIFF_STAGE_FATAL);
    }
}

// case-181: every export and every bridge entry point returns a stage for empty,
// truncated, oversized and reproducer inputs, and never aborts.
TEST_F(NU8DiffAbi, NoAbort) {
    auto [v5, txid] = V5Vector();
    Bytes v7 = Hex(V7_LEGACY_HEX);
    Bytes repro = Hex(FF_COMMON_08_HEX);
    ASSERT_EQ(repro.size(), 100u);

    std::vector<Bytes> inputs = {{}, {0x00}, {0xff, 0xff, 0xff, 0xff}, Bytes(34, 0), repro, v7};
    for (const Bytes* full : {&v5, &v7, &repro}) {
        for (size_t len : {size_t{1}, size_t{4}, size_t{5}, full->size() / 2, full->size() - 1}) {
            inputs.emplace_back(full->begin(), full->begin() + len);
        }
    }
    Bytes oversized = v5;
    oversized.resize(MAX_TX_SIZE_AFTER_SAPLING + 1, 0xa5);
    inputs.push_back(oversized);
    Bytes oversizedV7 = v7;
    oversizedV7.resize(MAX_TX_SIZE_AFTER_SAPLING + 1, 0xff);
    inputs.push_back(oversizedV7);

    // Every branch ID, NU8 included, in front of the inputs (case-181 (a)).
    std::vector<uint32_t> branches = {0, 0xdeadbeef};
    for (int idx = Consensus::BASE_SPROUT; idx < Consensus::MAX_NETWORK_UPGRADES; idx++) {
        branches.push_back(NetworkUpgradeInfo[idx].nBranchId);
    }

    Heights canopy = CanopyHeights();
    ASSERT_EQ(Init(NU8DIFF_NETWORK_REGTEST, &canopy), NU8DIFF_STAGE_OK);
    nu8diff_block_context ctx{};
    ctx.height = 1;
    ctx.prev_time_count = 1;

    auto expectError = [](int32_t stage, const char* what, size_t len) {
        EXPECT_NE(stage, NU8DIFF_STAGE_OK) << what << " accepted " << len << " bytes";
        EXPECT_NE(stage, NU8DIFF_STAGE_EXCEPTION) << what << " on " << len << " bytes";
        EXPECT_NE(stage, NU8DIFF_STAGE_FATAL) << what << " on " << len << " bytes";
    };
    auto expectBridgeNoAbort = [](uint32_t entry, int32_t stage, const char* context, const char* reason) {
        EXPECT_NE(stage, NU8DIFF_STAGE_EXCEPTION) << "bridge entry " << entry << " " << context << ": " << reason;
        // zcash_history::Tree::new_from_peaks asserts !peaks.is_empty() when count == 0,
        // which the D-16 panic guard catches as FATAL rather than aborting. Every other
        // bridge entry point must handle arbitrary bytes without panicking.
        if (entry != NU8DIFF_BRIDGE_MMR_APPEND && entry != NU8DIFF_BRIDGE_MMR_REMOVE) {
            EXPECT_NE(stage, NU8DIFF_STAGE_FATAL) << "bridge entry " << entry << " " << context << ": " << reason;
        }
    };
    nu8diff_verdict v;
    nu8diff_coins_result r;
    nu8diff_wallet_result w;
    for (uint32_t entry = 0; entry < NU8DIFF_BRIDGE_COUNT; entry++) {
        int32_t stage = nu8diff_bridge_call(entry, nullptr, 0, &v);
        expectBridgeNoAbort(entry, stage, "on nullptr", v.reason);
        EXPECT_NE(stage, NU8DIFF_STAGE_BAD_ARGUMENT) << "bridge entry " << entry << " on nullptr: " << v.reason;
    }
    for (const Bytes& in : inputs) {
        const uint8_t* p = in.data();
        size_t n = in.size();
        // v7 coinbase heights past i32::MAX reach the coinbase export as heights too.
        for (int32_t height : {0, 1, 10, std::numeric_limits<int32_t>::max()}) {
            expectError(nu8diff_check_tx(p, n, height, 1, &v), "check_tx", n);
            expectError(nu8diff_check_tx(p, n, height, 0, &v), "check_tx", n);
            expectError(nu8diff_check_inputs(p, n, height, 0, nullptr, 0, NU8DIFF_MODE_BLOCK, &v), "check_inputs", n);
            expectError(nu8diff_check_inputs(p, n, height, 0, nullptr, 0, NU8DIFF_MODE_MEMPOOL, &v), "check_inputs", n);
            expectError(nu8diff_check_coinbase(p, n, height, 0, 0, 0, &v), "check_coinbase", n);
            expectError(nu8diff_policy(p, n, height, 0, &v), "policy", n);
            expectError(nu8diff_coins_apply(p, n, height, &r), "coins_apply", n);
        }
        // The whole LEGACY vector is a valid v7 transaction (codec-1).
        if (in != v7) {
            expectError(nu8diff_parse_tx(p, n, &v), "parse_tx", n);
        }
        expectError(nu8diff_sigops(p, n, nullptr, 0, &v), "sigops", n);
        expectError(nu8diff_check_inputs(v5.data(), v5.size(), 10, 0, p, n, NU8DIFF_MODE_BLOCK, &v), "check_inputs coins", n);
        expectError(nu8diff_check_block(p, n, &ctx, &v), "check_block", n);
        expectError(nu8diff_wallet_build(p, n, &w), "wallet_build", n);
        if (n != 0) {
            expectError(nu8diff_coins_reset(p, n, &r), "coins_reset", n);
        }
        for (uint32_t entry = 0; entry < NU8DIFF_BRIDGE_COUNT; entry++) {
            int32_t stage = nu8diff_bridge_call(entry, p, n, &v);
            expectBridgeNoAbort(entry, stage, ("on " + std::to_string(n) + " bytes").c_str(), v.reason);
            EXPECT_NE(stage, NU8DIFF_STAGE_BAD_ARGUMENT) << "bridge entry " << entry << " on " << n << " bytes: " << v.reason;
            for (uint32_t branch : branches) {
                Bytes withBranch = {uint8_t(branch), uint8_t(branch >> 8), uint8_t(branch >> 16), uint8_t(branch >> 24)};
                withBranch.insert(withBranch.end(), in.begin(), in.end());
                stage = nu8diff_bridge_call(entry, withBranch.data(), withBranch.size(), &v);
                expectBridgeNoAbort(entry, stage, ("branch " + std::to_string(branch)).c_str(), v.reason);
            }
        }
    }
    EXPECT_EQ(nu8diff_coins_undo(&r), NU8DIFF_STAGE_BAD_ARGUMENT);
}
