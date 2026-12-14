#include <gtest/gtest.h>

#include "amount.h"
#include "chainparams.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "gtest/utils.h"
#include "main.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "proof_verifier.h"
#include "script/script.h"
#include "script/standard.h"
#include "streams.h"
#include "txmempool.h"
#include "uint256.h"
#include "util/test.h"
#include "version.h"
#include "zcash/Address.hpp"
#include "zcash/Note.hpp"

#include <rust/bridge.h>

#include <array>
#include <optional>
#include <set>
#include <string>
#include <vector>

// Lane rules-1: Common's v7 transaction rules run in CheckTransaction for every v7
// transaction (Tx::check_rules), and ZIP 219 applies to every transaction version from
// NU8. The verdicts are Zakura's at b613f680f9 (zakura-consensus/src/transaction.rs
// quick checks; transaction/zip248.rs rule_error; transaction/check.rs ZIP 219 checks).
// The v7 transactions come from Common's from-parts constructor (v7_test::new_builder),
// which does not apply these rules, so it also builds transactions that break them.

namespace {

constexpr uint32_t SEQUENCE_FINAL = 0xffffffff;
constexpr int H = 20;
/** ZIP 273 MaxInputScriptBytes. */
constexpr size_t MAX_INPUT_SCRIPT_BYTES = 174080;

using Bytes = std::vector<uint8_t>;

uint32_t BranchId(Consensus::UpgradeIndex idx)
{
    return NetworkUpgradeInfo[idx].nBranchId;
}

uint32_t Nu8BranchId()
{
    return BranchId(Consensus::UPGRADE_NU8);
}

rust::Slice<const uint8_t> Slice(const Bytes& bytes)
{
    return {bytes.data(), bytes.size()};
}

Bytes ToBytes(const CScript& script)
{
    return Bytes(script.begin(), script.end());
}

std::array<uint8_t, 32> Filled(uint8_t byte)
{
    std::array<uint8_t, 32> out;
    out.fill(byte);
    return out;
}

const Bytes& P2shOpTrue()
{
    static const Bytes script =
        ToBytes(GetScriptForDestination(CScriptID(CScript() << OP_TRUE)));
    return script;
}

/** A scriptSig that pushes the P2SH(OP_TRUE) redeem script. */
const Bytes& OpTrueSig()
{
    static const Bytes script = ToBytes(CScript() << ToByteVector(CScript() << OP_TRUE));
    return script;
}

/** The null outpoint's hash. */
const std::array<uint8_t, 32> NULL_HASH{};
constexpr uint32_t NULL_INDEX = 0xffffffff;

rust::Box<v7_test::V7TestBuilder> NewBuilder()
{
    auto builder = v7_test::new_builder();
    builder->set_header(Nu8BranchId(), 0);
    return builder;
}

/** Adds a legacy input that spends a P2SH(OP_TRUE) coin worth `value`. */
void AddLegacyInput(
    rust::Box<v7_test::V7TestBuilder>& builder, uint8_t hash, uint32_t n, CAmount value)
{
    builder->add_legacy_input(Filled(hash), n, Slice(OpTrueSig()), SEQUENCE_FINAL, value);
}

/** Adds a PQ input whose scriptSig is OP_TRUE, spending a PQ coin worth `value`. */
void AddPqInput(
    rust::Box<v7_test::V7TestBuilder>& builder, uint8_t hash, uint32_t n, CAmount value)
{
    builder->add_pq_input(Filled(hash), n, Slice(Bytes{OP_TRUE}), SEQUENCE_FINAL, value);
}

void AddLegacyOutput(rust::Box<v7_test::V7TestBuilder>& builder, CAmount value)
{
    builder->add_legacy_output(value, Slice(P2shOpTrue()));
}

/** A v7 transaction with one legacy input worth `coin` and one legacy output, paying `fee`. */
rust::Box<v7_test::V7TestBuilder> LegacyBuilder(CAmount coin = 10000, CAmount fee = 1000)
{
    auto builder = NewBuilder();
    AddLegacyInput(builder, 1, 0, coin);
    AddLegacyOutput(builder, coin - fee);
    builder->set_fee(fee);
    return builder;
}

CTransaction Parse(const rust::Vec<uint8_t>& bytes)
{
    CDataStream ss(
        reinterpret_cast<const char*>(bytes.data()),
        reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    ss >> tx;
    EXPECT_TRUE(ss.empty());
    EXPECT_TRUE(tx.IsV7());
    return tx;
}

CTransaction Build(const rust::Box<v7_test::V7TestBuilder>& builder)
{
    return Parse(builder->build());
}

v7::RuleCode Rule(const CTransaction& tx)
{
    return static_cast<v7::RuleCode>(tx.GetV7().GetTx().check_rules());
}

/** The reject reason of CheckTransactionWithoutProofVerification, or nullopt if it accepts. */
std::optional<std::string> CheckReject(const CTransaction& tx)
{
    CValidationState state;
    if (CheckTransactionWithoutProofVerification(tx, state)) {
        return std::nullopt;
    }
    int dos = 0;
    EXPECT_TRUE(state.IsInvalid(dos));
    EXPECT_EQ(dos, 100) << state.GetRejectReason();
    return state.GetRejectReason();
}

/** Expects `tx` to break `code`, and CheckTransaction to reject it with that rule's reason. */
void ExpectRuleReject(const CTransaction& tx, v7::RuleCode code)
{
    EXPECT_EQ(static_cast<uint32_t>(Rule(tx)), static_cast<uint32_t>(code));
    EXPECT_EQ(CheckReject(tx), std::string(V7RuleRejectReason(code)));
}

/** Expects `tx` to meet every v7 rule and to pass CheckTransaction. */
void ExpectRulesHold(const CTransaction& tx)
{
    EXPECT_EQ(static_cast<uint32_t>(Rule(tx)), static_cast<uint32_t>(v7::RuleCode::Valid));
    EXPECT_EQ(CheckReject(tx), std::nullopt);
}

bool NotInIBD(const Consensus::Params&) { return false; }

/** The reject reason of ContextualCheckTransaction, or nullopt if it accepts. */
std::optional<std::string> ContextualReject(
    const CTransaction& tx, int height, bool isMined, int* dos = nullptr)
{
    CValidationState state;
    if (ContextualCheckTransaction(tx, state, Params(), height, isMined, NotInIBD)) {
        return std::nullopt;
    }
    int nDoS = 0;
    EXPECT_TRUE(state.IsInvalid(nDoS));
    if (dos) *dos = nDoS;
    return state.GetRejectReason();
}

/** Arms a panic at a Rust entry point for the lifetime of the object. */
class ArmedPanic
{
public:
    explicit ArmedPanic(const char* entry) { ffi_guard::test_only_arm_panic(entry); }
    ~ArmedPanic() { ffi_guard::test_only_disarm_panic(); }
};

/** Activates every upgrade through NU7 from genesis and NU8 at `nu8Height` for a test. */
class ActivateNu8
{
public:
    explicit ActivateNu8(int nu8Height = Consensus::NetworkUpgrade::ALWAYS_ACTIVE)
    {
        RegtestActivateNU8(false, nu8Height);
    }
    ~ActivateNu8() { RegtestDeactivateNU8(); }
};

/** A v5 or v6 transaction for `height` with no inputs or outputs. */
CMutableTransaction EmptyTransaction(bool v6, int height)
{
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersion = v6 ? V6_TX_VERSION : ZIP225_TX_VERSION;
    mtx.nVersionGroupId = v6 ? V6_VERSION_GROUP_ID : ZIP225_VERSION_GROUP_ID;
    mtx.nConsensusBranchId = CurrentEpochBranchId(height, Params().GetConsensus());
    mtx.nExpiryHeight = 0;
    return mtx;
}

/** A v5 or v6 coinbase transaction for the block at `height`. */
CMutableTransaction Coinbase(bool v6, int height)
{
    CMutableTransaction mtx = EmptyTransaction(v6, height);
    mtx.vin.resize(1);
    mtx.vin[0].prevout.SetNull();
    mtx.vin[0].scriptSig = CScript() << height << OP_0;
    mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
    mtx.nExpiryHeight = height;
    return mtx;
}

/**
 * A v7 coinbase transaction for the block at `height` with subsidy `subsidy`, no lockbox
 * deposits, and `fees` collected, paying `transparent` to a legacy output.
 */
rust::Box<v7_test::V7TestBuilder> V7Coinbase(
    int height, CAmount subsidy, CAmount fees, CAmount transparent)
{
    auto builder = NewBuilder();
    builder->set_coinbase(height, subsidy, {}, {}, fees, Slice(Bytes(8, 0x01)));
    AddLegacyOutput(builder, transparent);
    return builder;
}

} // namespace

// Each rule of Common's check_v7_transaction_rules has its own reject reason, and a rule
// that a later Common adds has a reason too.
TEST(NU8Rules, EveryRuleHasItsOwnRejectReason) {
    EXPECT_EQ(std::string(V7RuleRejectReason(v7::RuleCode::Valid)), "");
    std::set<std::string> reasons;
    const uint32_t last = static_cast<uint32_t>(v7::RuleCode::Other);
    for (uint32_t code = 1; code <= last; code++) {
        const std::string reason = V7RuleRejectReason(static_cast<v7::RuleCode>(code));
        EXPECT_EQ(reason.rfind("bad-", 0), 0u) << code;
        EXPECT_TRUE(reasons.insert(reason).second) << reason;
    }
    EXPECT_EQ(reasons.size(), last);
    EXPECT_EQ(std::string(V7RuleRejectReason(v7::RuleCode::Other)), "bad-tx-v7-rule");
}

// case-11: every subset of the transparent, Sapling, Orchard and Ironwood effect bundles,
// each moving 1,000 zatoshis into the transaction, with the fee delta taking it. Every
// nonempty subset has an input and an output; the empty one has no input (NoInputs).
// Each transaction has its own txid.
TEST(NU8Rules, PresenceMatrix) {
    ActivateNu8 nu8;
    std::set<uint256> txids;
    for (int mask = 0; mask < 16; mask++) {
        SCOPED_TRACE(mask);
        auto builder = NewBuilder();
        int bundles = 0;
        if (mask & 1) {
            AddLegacyInput(builder, 1, 0, 10000);
            AddLegacyOutput(builder, 9000);
            bundles++;
        }
        if (mask & 2) {
            builder->set_sapling(1, 1, 1000);
            bundles++;
        }
        if (mask & 4) {
            builder->set_orchard(1, 1000);
            bundles++;
        }
        if (mask & 8) {
            builder->set_ironwood(1, 1000);
            bundles++;
        }
        builder->set_fee(1000 * bundles);
        const CTransaction tx = Build(builder);
        EXPECT_TRUE(txids.insert(tx.GetHash()).second);
        EXPECT_EQ(tx.GetV7().GetShape().fee_delta, -1000 * bundles);
        if (mask == 0) {
            ExpectRuleReject(tx, v7::RuleCode::NoInputs);
        } else {
            ExpectRulesHold(tx);
            EXPECT_EQ(ContextualReject(tx, 1, true), std::nullopt);
        }
    }

    // The Orchard pool takes no deposits (NU6.3), in v7 as before.
    auto deposit = LegacyBuilder(10000, 1000);
    deposit->set_orchard(1, -500);
    deposit->set_delta(0, 1500);
    ExpectRuleReject(Build(deposit), v7::RuleCode::OrchardBalanceNegative);
}

// case-35 (nu8-267): a previous output repeated across or within the legacy and PQ input
// lists is rejected in CheckTransaction, before any coin lookup (Common DuplicatePrevout,
// common#827; Zakura check::spend_conflicts).
TEST(NU8Rules, DuplicatePrevoutAcrossLists) {
    struct Row {
        const char* name;
        bool firstPq;
        bool secondPq;
    };
    for (const auto& row : {Row{"legacy and PQ", false, true}, Row{"PQ twice", true, true},
                            Row{"legacy twice", false, false}}) {
        SCOPED_TRACE(row.name);
        for (bool repeat : {false, true}) {
            auto builder = NewBuilder();
            const auto add = [&](bool pq, uint32_t n) {
                pq ? AddPqInput(builder, 1, n, 5000) : AddLegacyInput(builder, 1, n, 5000);
            };
            add(row.firstPq, 0);
            add(row.secondPq, repeat ? 0 : 1);
            AddLegacyOutput(builder, 9000);
            builder->set_fee(1000);
            const CTransaction tx = Build(builder);
            if (repeat) {
                ExpectRuleReject(tx, v7::RuleCode::DuplicatePrevout);
            } else {
                ExpectRulesHold(tx);
            }
        }
    }
}

// case-37 (nu8-266): legacy and PQ outputs together are worth at most MAX_MONEY
// (TransparentOutputTotalTooLarge, common#825). (a) Two PQ outputs of MAX_MONEY, (b) a
// legacy and a PQ output summing to MAX_MONEY + 1, (c) a sum of exactly MAX_MONEY.
TEST(NU8Rules, TransparentOutputTotalAtMostMaxMoney) {
    auto twoPq = NewBuilder();
    AddPqInput(twoPq, 1, 0, MAX_MONEY);
    twoPq->add_pq_output(MAX_MONEY, v7_test::pq_commitment(0));
    twoPq->add_pq_output(MAX_MONEY, v7_test::pq_commitment(1));
    ExpectRuleReject(Build(twoPq), v7::RuleCode::TransparentOutputTotalTooLarge);

    for (CAmount total : {MAX_MONEY + 1, MAX_MONEY}) {
        SCOPED_TRACE(total);
        auto mixed = NewBuilder();
        AddLegacyInput(mixed, 1, 0, total);
        AddLegacyOutput(mixed, total - 1);
        mixed->add_pq_output(1, v7_test::pq_commitment(0));
        const CTransaction tx = Build(mixed);
        if (total > MAX_MONEY) {
            ExpectRuleReject(tx, v7::RuleCode::TransparentOutputTotalTooLarge);
        } else {
            ExpectRulesHold(tx);
        }
    }
}

// case-38 (nu8-60, nu8-267): no v7 input, legacy or PQ, has the null previous output
// (NullPrevout; Zakura NonCoinbaseHasNullPrevout).
TEST(NU8Rules, NullPrevoutRejects) {
    auto pq = LegacyBuilder();
    pq->add_pq_input(NULL_HASH, NULL_INDEX, Slice(Bytes{OP_TRUE}), SEQUENCE_FINAL, 0);
    ExpectRuleReject(Build(pq), v7::RuleCode::NullPrevout);

    auto legacy = NewBuilder();
    legacy->add_legacy_input(NULL_HASH, NULL_INDEX, Slice(OpTrueSig()), SEQUENCE_FINAL, 5000);
    AddLegacyOutput(legacy, 4000);
    legacy->set_fee(1000);
    const CTransaction tx = Build(legacy);
    EXPECT_FALSE(tx.IsCoinBase());
    ExpectRuleReject(tx, v7::RuleCode::NullPrevout);
}

// case-39 (nu8-268, nu8-47, nu8-48): PQ inputs and outputs meet ZIP 248's input and output
// conditions, so a transaction without legacy entries is valid. Before this lane, the C++
// source and sink checks rejected it.
TEST(NU8Rules, PqEntriesMeetInputAndOutputConditions) {
    auto pqOnly = NewBuilder();
    AddPqInput(pqOnly, 3, 0, 70000);
    pqOnly->add_pq_output(60000, v7_test::pq_commitment(1));
    pqOnly->set_fee(10000);
    const CTransaction tx = Build(pqOnly);
    EXPECT_TRUE(tx.vin.empty());
    EXPECT_TRUE(tx.vout.empty());
    ExpectRulesHold(tx);

    auto pqIn = NewBuilder();
    AddPqInput(pqIn, 3, 0, 70000);
    AddLegacyOutput(pqIn, 60000);
    pqIn->set_fee(10000);
    ExpectRulesHold(Build(pqIn));

    auto pqOut = NewBuilder();
    AddLegacyInput(pqOut, 3, 0, 70000);
    pqOut->add_pq_output(60000, v7_test::pq_commitment(1));
    pqOut->set_fee(10000);
    ExpectRulesHold(Build(pqOut));
}

// case-87 (a) (nu8-37, nu8-102, nu8-104): a fee of zero has no fee delta and is valid; a
// positive fee delta is not (FeePositive; Zakura V7FeeAddsValue).
TEST(NU8Rules, ZeroFee) {
    ActivateNu8 nu8;
    const CTransaction zero = Build(LegacyBuilder(10000, 0));
    EXPECT_EQ(zero.GetV7().GetShape().fee_delta, 0);
    ExpectRulesHold(zero);
    EXPECT_EQ(ContextualReject(zero, 1, true), std::nullopt);

    auto positive = LegacyBuilder(10000, 0);
    positive->set_delta(5, 1);
    ExpectRuleReject(Build(positive), v7::RuleCode::FeePositive);
}

// case-90 (nu8-37, nu8-46, nu8-102, nu8-261): the explicit fee delta must balance the other
// deltas. (c) A fee delta one zatoshi short of balancing (Unbalanced; Zakura
// V7UnbalancedValuePoolDeltas), (d) a fee delta of +1,000 (FeePositive). (a) and (b) move
// one zatoshi between the transparent and fee deltas; they stay balanced, so the local
// rules hold, and coins-1's CheckTxInputs rejects them against the spent coins (nu8-58).
TEST(NU8Rules, ExplicitFeeMustBalanceTheDeltas) {
    auto unbalanced = LegacyBuilder(10000, 1000);
    unbalanced->set_delta(5, -999);
    ExpectRuleReject(Build(unbalanced), v7::RuleCode::Unbalanced);

    auto positive = LegacyBuilder(10000, 1000);
    positive->set_delta(5, 1000);
    positive->set_delta(0, -1000);
    ExpectRuleReject(Build(positive), v7::RuleCode::FeePositive);

    for (int shift : {1, -1}) {
        SCOPED_TRACE(shift);
        auto moved = LegacyBuilder(10000, 1000);
        moved->set_delta(0, 1000 + shift);
        moved->set_delta(5, -1000 - shift);
        ExpectRulesHold(Build(moved));
    }
}

// case-96 (nu8-263, nu8-268): (a) a ZIP 233 removal counts as an output, (b) a transaction
// with no input of any kind and (c) one with no output and no removal are invalid.
TEST(NU8Rules, NsmRemovalCountsAsOutput) {
    auto removalOnly = NewBuilder();
    AddLegacyInput(removalOnly, 1, 0, 5000);
    removalOnly->set_zip233_amount(4000);
    removalOnly->set_fee(1000);
    const CTransaction removal = Build(removalOnly);
    EXPECT_TRUE(removal.vout.empty());
    EXPECT_EQ(removal.GetV7().GetShape().nsm_delta, -4000);
    ExpectRulesHold(removal);

    auto noInputs = NewBuilder();
    AddLegacyOutput(noInputs, 1000);
    ExpectRuleReject(Build(noInputs), v7::RuleCode::NoInputs);

    auto noOutputs = NewBuilder();
    AddLegacyInput(noOutputs, 1, 0, 5000);
    noOutputs->set_fee(5000);
    ExpectRuleReject(Build(noOutputs), v7::RuleCode::NoOutputs);

    // The removal itself must take value out: a positive NSM delta is invalid (nu8-114,
    // nu8-322; Zakura V7NsmAddsValue).
    auto adds = LegacyBuilder(10000, 1000);
    adds->set_delta(6, 1);
    adds->set_delta(0, 999);
    ExpectRuleReject(Build(adds), v7::RuleCode::NsmDeltaPositive);
}

// case-105 (nu8-111; the local halves of nu8-45 and nu8-260): a coinbase delta may be
// negative when the ZIP 235 contribution, 60% of the fees, exceeds the subsidy less the
// deposits. A delta that differs from that amount by one zatoshi is invalid
// (CoinbaseDeltaMismatch). Until coinbase-1 lands, v7 coinbases are checked here and
// in ContextualCheckTransaction, not in blocks.
TEST(NU8Rules, NegativeCoinbaseDelta) {
    ActivateNu8 nu8;
    const CAmount subsidy = 1000;
    const CAmount fees = 10000;
    // 1,000 - 6,000 = -5,000, and the fee delta adds 10,000.
    const CTransaction coinbase = Build(V7Coinbase(H, subsidy, fees, 5000));
    ASSERT_TRUE(coinbase.IsCoinBase());
    EXPECT_EQ(coinbase.GetV7().GetShape().coinbase_delta, -5000);
    EXPECT_EQ(coinbase.GetV7().GetShape().fee_delta, fees);
    EXPECT_EQ(static_cast<uint32_t>(Rule(coinbase)), static_cast<uint32_t>(v7::RuleCode::Valid));
    EXPECT_EQ(ContextualReject(coinbase, H, true), std::nullopt);

    for (CAmount delta : {CAmount(-4999), CAmount(-5001)}) {
        SCOPED_TRACE(delta);
        auto off = V7Coinbase(H, subsidy, fees, 5000);
        off->set_delta(1, delta);
        ExpectRuleReject(Build(off), v7::RuleCode::CoinbaseDeltaMismatch);
    }

    auto negativeFees = V7Coinbase(H, subsidy, 0, 1000);
    negativeFees->set_delta(5, -1);
    ExpectRuleReject(Build(negativeFees), v7::RuleCode::CoinbaseFeeNegative);
}

// case-114 (nu8-53, nu8-121, nu8-262, nu8-321): from NU8 a transaction of any version may
// not move value into the Sapling pool. Withdrawals and a zero balance stay valid, and
// before NU8 a deposit is valid. Blocks and the mempool apply the rule (DoS 100 and 10).
// Zakura: DisabledAddToSaplingPool; Common SaplingBalanceNegative for v7.
TEST(NU8Rules, SaplingBalanceNonNegativeFromNU8) {
    ActivateNu8 nu8(H);
    for (bool v6 : {false, true}) {
        for (CAmount balance : {CAmount(1000), CAmount(0), CAmount(-1)}) {
            for (int height : {H - 1, H, H + 1}) {
                SCOPED_TRACE(strprintf("v%d balance %d height %d", v6 ? 6 : 5, balance, height));
                CMutableTransaction mtx = EmptyTransaction(v6, height);
                mtx.saplingBundle = sapling::test_only_invalid_bundle(1, 1, balance);
                const CTransaction tx(mtx);
                for (bool isMined : {true, false}) {
                    int dos = 0;
                    const auto reason = ContextualReject(tx, height, isMined, &dos);
                    if (balance < 0 && height >= H) {
                        EXPECT_EQ(reason, std::string("bad-tx-sapling-negative-valuebalance"));
                        EXPECT_EQ(dos, isMined ? 100 : 10);
                    } else {
                        EXPECT_EQ(reason, std::nullopt);
                    }
                }
            }
        }
    }

    for (CAmount balance : {CAmount(1000), CAmount(0), CAmount(-1)}) {
        SCOPED_TRACE(balance);
        auto builder = LegacyBuilder(10000, 1000);
        builder->set_sapling(1, 1, balance);
        builder->set_fee(1000 + balance);
        const CTransaction tx = Build(builder);
        if (balance < 0) {
            ExpectRuleReject(tx, v7::RuleCode::SaplingBalanceNegative);
            // ContextualCheckTransaction checks every version, so a v7 deposit fails there
            // too.
            EXPECT_EQ(ContextualReject(tx, H, true),
                      std::string("bad-tx-sapling-negative-valuebalance"));
        } else {
            ExpectRulesHold(tx);
            EXPECT_EQ(ContextualReject(tx, H, true), std::nullopt);
        }
    }
}

// case-115 (nu8-122, nu8-262, nu8-321): from NU8 a coinbase transaction has no Sapling
// outputs, even of value 0. Before NU8 a v5 or v6 coinbase may pay a Sapling output that
// the all-zero outgoing viewing key recovers (ZIP 213). Zakura: CoinbaseHasSaplingOutputs;
// Common CoinbaseSaplingOutputs for v7.
TEST(NU8Rules, CoinbaseSaplingOutputsRejectFromNU8) {
    LoadProofParameters();
    ActivateNu8 nu8(H);
    const auto& chainparams = Params();

    for (CAmount value : {CAmount(0), CAmount(123456)}) {
        auto saplingAnchor = SaplingMerkleTree::empty_root().GetRawBytes();
        auto builder = sapling::new_builder(*chainparams.RustNetwork(), H - 1, saplingAnchor, true);
        builder->add_recipient(
            uint256().GetRawBytes(),
            libzcash::SaplingSpendingKey::random().default_address().GetRawBytes(),
            value,
            libzcash::Memo::ToBytes(std::nullopt));
        const SaplingBundle bundle(
            sapling::apply_bundle_signatures(sapling::build_bundle(std::move(builder)), {}));

        for (bool v6 : {false, true}) {
            for (int height : {H - 1, H, H + 1}) {
                SCOPED_TRACE(strprintf("value %d v%d height %d", value, v6 ? 6 : 5, height));
                CMutableTransaction mtx = Coinbase(v6, height);
                mtx.saplingBundle = bundle;
                const CTransaction tx(mtx);
                ASSERT_TRUE(tx.IsCoinBase());
                for (bool isMined : {true, false}) {
                    int dos = 0;
                    const auto reason = ContextualReject(tx, height, isMined, &dos);
                    if (height >= H) {
                        EXPECT_EQ(reason, std::string("bad-cb-has-output-description"));
                        EXPECT_EQ(dos, 100);
                    } else {
                        EXPECT_EQ(reason, std::nullopt);
                    }
                }
            }
        }
    }

    for (CAmount balance : {CAmount(-500), CAmount(0)}) {
        SCOPED_TRACE(balance);
        auto v7 = V7Coinbase(H, 1000, 0, 1000 + balance);
        v7->set_sapling(0, 1, balance);
        const CTransaction tx = Build(v7);
        ExpectRuleReject(tx, v7::RuleCode::CoinbaseSaplingOutputs);
        for (bool isMined : {true, false}) {
            int dos = 0;
            EXPECT_EQ(ContextualReject(tx, H, isMined, &dos),
                      std::string("bad-cb-has-output-description"));
            EXPECT_EQ(dos, 100);
        }
    }
}

// case-116 (nu8-123): a v7 and a v6 coinbase at H may pay the miner through Ironwood, and
// ZIP 213 applies to the Ironwood outputs of a v7 coinbase: the all-zero outgoing viewing
// key must recover each one (ZIP 219 "Changes to ZIP 213").
TEST(NU8Rules, CoinbaseIronwoodOutputsAccept) {
    ActivateNu8 nu8(H);
    const CAmount subsidy = 1000;
    const std::vector<uint64_t> values{300, 200};

    for (bool recoverable : {true, false}) {
        SCOPED_TRACE(recoverable);
        auto builder = V7Coinbase(H, subsidy, 0, 500);
        builder->set_ironwood_outputs({values.data(), values.size()}, recoverable);
        const CTransaction v7 = Build(builder);
        ASSERT_TRUE(v7.IsCoinBase());
        EXPECT_EQ(v7.GetIronwoodBundle().GetValueBalance(), -500);
        EXPECT_EQ(static_cast<uint32_t>(Rule(v7)), static_cast<uint32_t>(v7::RuleCode::Valid));

        CMutableTransaction mtx = Coinbase(true, H);
        mtx.ironwoodBundle = v7.GetIronwoodBundle();
        const CTransaction v6(mtx);
        ASSERT_TRUE(v6.IsCoinBase());

        for (const CTransaction* tx : {&v7, &v6}) {
            if (recoverable) {
                EXPECT_EQ(ContextualReject(*tx, H, true), std::nullopt);
            } else {
                EXPECT_EQ(ContextualReject(*tx, H, true),
                          std::string("bad-cb-action-invalid-ciphertext"));
            }
        }
    }
}

// case-216 (nu8-382, Common #870): a PQ input script of 174,081 bytes is rejected in
// CheckTransaction, so AcceptToMemoryPool refuses the transaction before it looks up the
// missing coin and never keeps it as an orphan. Zakura rejects it in its quick checks
// (InputSize). A 174,080-byte script passes CheckTransaction.
TEST(NU8Rules, OversizePqScriptRejectsBeforeCoinLookup) {
    ActivateNu8 nu8;
    for (size_t size : {MAX_INPUT_SCRIPT_BYTES + 1, MAX_INPUT_SCRIPT_BYTES}) {
        SCOPED_TRACE(size);
        auto builder = LegacyBuilder();
        builder->add_pq_input(Filled(9), 0, Slice(Bytes(size, OP_TRUE)), SEQUENCE_FINAL, 1000);
        builder->set_fee(2000);
        const CTransaction tx = Build(builder);

        auto verifier = ProofVerifier::Strict();
        CValidationState checkState;
        const bool checked = CheckTransaction(tx, checkState, verifier);
        if (size > MAX_INPUT_SCRIPT_BYTES) {
            EXPECT_FALSE(checked);
            EXPECT_EQ(checkState.GetRejectReason(), "bad-tx-v7-pq-script-too-large");

            CTxMemPool pool(::minRelayTxFee);
            CValidationState state;
            bool missingInputs = true;
            LOCK(cs_main);
            EXPECT_FALSE(AcceptToMemoryPool(Params(), pool, state, tx, false, &missingInputs));
            EXPECT_FALSE(missingInputs);
            EXPECT_EQ(state.GetRejectReason(), "bad-tx-v7-pq-script-too-large");
            int dos = 0;
            EXPECT_TRUE(state.IsInvalid(dos));
            EXPECT_EQ(dos, 100);
        } else {
            EXPECT_TRUE(checked) << checkState.GetRejectReason();
        }
    }
}

// nd-26: -ibdskiptxverification skips CheckTransaction below the last checkpoint, and with
// it the v7 rules. Parsing still runs.
TEST(NU8Rules, SkippedTransactionChecksSkipTheV7Rules) {
    ActivateNu8 nu8;
    auto positive = LegacyBuilder(10000, 0);
    positive->set_delta(5, 1);

    CBlock block;
    block.vtx.push_back(CTransaction(Coinbase(false, 1)));
    block.vtx.push_back(Build(positive));

    auto verifier = ProofVerifier::Disabled();
    CValidationState skipped;
    EXPECT_TRUE(CheckBlock(block, skipped, Params(), verifier, false, false, false));

    CValidationState checked;
    EXPECT_FALSE(CheckBlock(block, checked, Params(), verifier, false, false, true));
    EXPECT_EQ(checked.GetRejectReason(), V7RuleRejectReason(v7::RuleCode::FeePositive));
}

// End-to-end coverage through CheckTransactionWithoutProofVerification for the remaining
// reachable Common TransactionRuleError variants: UnassignedLockbox,
// CoinbaseExpiryMismatch, CoinbaseOrchardActions, NoSpendsOrOutputs, and
// TransparentDeltaMismatch.
TEST(NU8Rules, RemainingV7LocalRuleVariantsReject) {
    // UnassignedLockbox: lockbox IDs 0 and 1 are assigned; ID 2 is unassigned.
    {
        const std::vector<uint32_t> assignedIds{0, 1};
        const std::vector<uint64_t> assignedDeposits{100, 200};
        auto assigned = NewBuilder();
        assigned->set_coinbase(
            H, 1000, {assignedIds.data(), assignedIds.size()},
            {assignedDeposits.data(), assignedDeposits.size()}, 0, Slice(Bytes(8, 0x01)));
        AddLegacyOutput(assigned, 700);
        EXPECT_EQ(static_cast<uint32_t>(Rule(Build(assigned))),
                  static_cast<uint32_t>(v7::RuleCode::Valid));

        const std::vector<uint32_t> unassignedIds{2};
        const std::vector<uint64_t> unassignedDeposits{100};
        auto unassigned = NewBuilder();
        unassigned->set_coinbase(
            H, 1000, {unassignedIds.data(), unassignedIds.size()},
            {unassignedDeposits.data(), unassignedDeposits.size()}, 0, Slice(Bytes(8, 0x01)));
        AddLegacyOutput(unassigned, 900);
        ExpectRuleReject(Build(unassigned), v7::RuleCode::UnassignedLockbox);
    }

    // CoinbaseExpiryMismatch: a v7 coinbase must expire at its block height.
    {
        auto badExpiry = V7Coinbase(H, 1000, 0, 1000);
        badExpiry->set_header(Nu8BranchId(), H + 1);
        ExpectRuleReject(Build(badExpiry), v7::RuleCode::CoinbaseExpiryMismatch);
    }

    // CoinbaseOrchardActions: a v7 coinbase must not have Orchard actions (even with
    // spends disabled and zero value balance).
    {
        auto orchardCb = V7Coinbase(H, 1000, 0, 1000);
        orchardCb->set_orchard(1, 0);
        orchardCb->set_bundle_flags(3, 0b010);
        ExpectRuleReject(Build(orchardCb), v7::RuleCode::CoinbaseOrchardActions);
    }

    // NoSpendsOrOutputs: an Orchard or Ironwood bundle with neither spends nor outputs
    // enabled is invalid.
    {
        auto noOrchard = LegacyBuilder();
        noOrchard->set_orchard(1, 0);
        noOrchard->set_bundle_flags(3, 0);
        ExpectRuleReject(Build(noOrchard), v7::RuleCode::NoSpendsOrOutputs);

        auto noIronwood = LegacyBuilder();
        noIronwood->set_ironwood(1, 0);
        noIronwood->set_bundle_flags(4, 0);
        ExpectRuleReject(Build(noIronwood), v7::RuleCode::NoSpendsOrOutputs);
    }

    // TransparentDeltaMismatch: with inputs, the delta cannot be below the negated output
    // total; without inputs, it must equal the negated output total.
    {
        auto belowOutputs = LegacyBuilder(10000, 1000);
        belowOutputs->set_delta(0, -9001);
        ExpectRuleReject(Build(belowOutputs), v7::RuleCode::TransparentDeltaMismatch);

        auto noInputsMismatch = V7Coinbase(H, 1000, 0, 1000);
        noInputsMismatch->set_delta(0, -999);
        ExpectRuleReject(Build(noInputsMismatch), v7::RuleCode::TransparentDeltaMismatch);
    }
}

// D-16: a Rust panic inside v7::Tx::check_rules becomes CValidationState::Error (not
// invalid, zero DoS), keeping the block retryable and never aborting the node.
TEST(NU8Rules, CheckRulesPanicBecomesStateError) {
    const CTransaction tx = Build(LegacyBuilder());
    auto verifier = ProofVerifier::Disabled();
    CValidationState state;
    {
        ArmedPanic armed("v7::Tx::check_rules");
        EXPECT_FALSE(CheckTransaction(tx, state, verifier));
    }
    EXPECT_TRUE(state.IsError());
    int dos = 0;
    EXPECT_FALSE(state.IsInvalid(dos));
    EXPECT_EQ(dos, 0);
    EXPECT_NE(state.GetRejectReason().find("Rust panic in v7::Tx::check_rules"), std::string::npos);
}
