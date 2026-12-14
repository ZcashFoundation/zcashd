#include "test/nu8_chain_setup.h"

#include "coins.h"
#include "hash.h"
#include "key_io.h"
#include "net.h"
#include "primitives/block.h"
#include "script/standard.h"
#include "streams.h"
#include "txdb.h"
#include "txmempool.h"

#include <rust/bridge.h>

#include <algorithm>
#include <initializer_list>

// Lane coinbase-1: v7 coinbase transactions (ZIP 248) on a regtest chain mined across the
// NU8 height H. Each block's coinbase must state the block height, the block subsidy with
// the ZIP 237 reissuance bonus, the lockbox deposits of the funding streams, and the
// block's fees, as Zakura's `v7_coinbase_is_valid` checks them
// (zakura-consensus/src/block/check.rs). Expected verdicts and state follow Zakura's
// tests in zakura-consensus/src/block/tests/v7_coinbase.rs.
//
// Lane rules-1 runs Common's local v7 rules in CheckTransaction, before these block
// checks, so where both reject a block, a test accepts either lane's reason.

#ifdef ENABLE_MINING

namespace {

constexpr uint32_t SEQUENCE_FINAL = 0xffffffff;
// A function, because NetworkUpgradeInfo is initialized dynamically in another unit.
uint32_t Nu8BranchId()
{
    return NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId;
}

const CScript& OpTrue()
{
    static const CScript script = CScript() << OP_TRUE;
    return script;
}

const CScript& P2shOpTrue()
{
    static const CScript script = GetScriptForDestination(CScriptID(OpTrue()));
    return script;
}

std::vector<uint8_t> ToBytes(const CScript& script)
{
    return std::vector<uint8_t>(script.begin(), script.end());
}

std::vector<uint8_t> ToVec(const rust::Vec<uint8_t>& bytes)
{
    return std::vector<uint8_t>(bytes.begin(), bytes.end());
}

std::array<uint8_t, 32> HashBytes(const uint256& hash)
{
    std::array<uint8_t, 32> out;
    std::copy(hash.begin(), hash.end(), out.begin());
    return out;
}

CMutableTransaction ParseTx(const std::vector<uint8_t>& bytes)
{
    CDataStream ss(
        reinterpret_cast<const char*>(bytes.data()),
        reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction mtx;
    ss >> mtx;
    return mtx;
}

std::vector<uint8_t> TxBytes(const CMutableTransaction& mtx)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << mtx;
    return std::vector<uint8_t>(ss.begin(), ss.end());
}

/**
 * A v7 transaction that spends the P2SH(OP_TRUE) coin `prevout` worth `value` back to
 * P2SH(OP_TRUE), paying `fee` as its negated fee delta.
 */
CMutableTransaction V7Spend(const COutPoint& prevout, CAmount value, CAmount fee)
{
    const auto scriptSig = ToBytes(CScript() << ToByteVector(OpTrue()));
    const auto p2sh = ToBytes(P2shOpTrue());
    auto builder = v7_test::new_builder();
    builder->set_header(Nu8BranchId(), 0);
    builder->add_legacy_input(
        HashBytes(prevout.hash), prevout.n, {scriptSig.data(), scriptSig.size()}, SEQUENCE_FINAL, value);
    builder->add_legacy_output(value - fee, {p2sh.data(), p2sh.size()});
    builder->set_fee(fee);
    const auto mtx = ParseTx(ToVec(builder->build()));
    BOOST_REQUIRE(mtx.v7Data.has_value());
    return mtx;
}

/**
 * Builds a v7 coinbase with explicit outputs (no auto-balancing miner output) and
 * optional delta overrides via `editBuilder`, so tests can construct unbalanced,
 * bogus-transparent-delta, or positive-NSM-delta coinbases.
 */
CMutableTransaction RawV7Coinbase(
    const Nu8ChainSetup::V7CoinbaseSpec& spec,
    const std::vector<CTxOut>& legacyOutputs,
    const std::vector<CAmount>& pqOutputs,
    std::function<void(v7_test::V7TestBuilder&)> editBuilder = {})
{
    std::vector<uint32_t> ids;
    std::vector<uint64_t> values;
    for (const auto& [id, value] : spec.deposits) {
        ids.push_back(id);
        values.push_back(value);
    }
    auto builder = v7_test::new_builder();
    builder->set_header(Nu8BranchId(), 0);
    builder->set_coinbase(
        spec.blockHeight, spec.blockSubsidy, {ids.data(), ids.size()}, {values.data(), values.size()},
        spec.fees, {spec.coinbaseData.data(), spec.coinbaseData.size()});
    if (spec.coinbaseDelta) builder->set_delta(1, spec.coinbaseDelta.value());
    if (spec.feeDelta) builder->set_delta(5, spec.feeDelta.value());
    builder->set_zip233_amount(spec.zip233Amount);
    for (const auto& out : legacyOutputs) {
        const auto spk = ToBytes(out.scriptPubKey);
        builder->add_legacy_output(out.nValue, {spk.data(), spk.size()});
    }
    for (size_t j = 0; j < pqOutputs.size(); j++) {
        builder->add_pq_output(pqOutputs[j], v7_test::pq_commitment(j));
    }
    if (editBuilder) {
        editBuilder(*builder);
    }
    const auto mtx = ParseTx(ToVec(builder->build()));
    BOOST_REQUIRE(mtx.v7Data.has_value());
    return mtx;
}

/** Makes a pre-v7 transaction a v6 transaction (ZIP 230); it must be unsigned yet. */
void MakeV6(CMutableTransaction& mtx)
{
    mtx.nVersion = V6_TX_VERSION;
    mtx.nVersionGroupId = V6_VERSION_GROUP_ID;
}

bool OneOf(const std::optional<std::string>& reason, std::initializer_list<const char*> expected)
{
    return reason.has_value() &&
           std::any_of(expected.begin(), expected.end(), [&](const char* r) { return *reason == r; });
}

#define CHECK_REJECT(reason, ...)                                                          \
    do {                                                                                   \
        const auto _reason = (reason);                                                     \
        BOOST_CHECK_MESSAGE(OneOf(_reason, {__VA_ARGS__}),                                 \
                            "got " << _reason.value_or("valid") << ", expected " #__VA_ARGS__); \
    } while (0)

/** Sets a regtest funding stream for the scope, and restores the default after. */
class ScopedFundingStream
{
    Consensus::FundingStreamIndex idx;
    std::optional<Consensus::FundingStream> saved;

public:
    ScopedFundingStream(Consensus::FundingStreamIndex idx, int start, int end, const std::string& recipient) :
        idx(idx), saved(Params().GetConsensus().vFundingStreams[idx])
    {
        // Enough recipients for every funding period of a short regtest stream.
        const std::vector<std::string> recipients(64, recipient);
        UpdateFundingStreamParameters(
            idx, Consensus::FundingStream::ParseFundingStream(Params().GetConsensus(), Params(), start, end, recipients, true));
    }
    ~ScopedFundingStream() { UpdateFundingStreamParameters(idx, saved); }
};

/** Sets a regtest one-time lockbox disbursement for the scope, and restores the default after. */
class ScopedLockboxDisbursement
{
    Consensus::OnetimeLockboxDisbursementIndex idx;
    std::optional<Consensus::OnetimeLockboxDisbursement> saved;

public:
    ScopedLockboxDisbursement(
        Consensus::OnetimeLockboxDisbursementIndex idx,
        Consensus::UpgradeIndex upgrade,
        CAmount amount,
        const std::string& address) :
        idx(idx), saved(Params().GetConsensus().vOnetimeLockboxDisbursements[idx])
    {
        UpdateOnetimeLockboxDisbursementParameters(
            idx, Consensus::OnetimeLockboxDisbursement::Parse(
                     Params().GetConsensus(), Params(), upgrade, amount, address));
    }
    ~ScopedLockboxDisbursement() { UpdateOnetimeLockboxDisbursementParameters(idx, saved); }
};

/** Sets the regtest NSM reissuance parameters for the scope, and restores the defaults after. */
struct ScopedReissuance {
    ScopedReissuance(CAmount initialBalance, int reissuanceHeight)
    {
        UpdateRegtestInitialNSMValueBalance(initialBalance);
        UpdateRegtestNSMReissuanceHeightForTesting(reissuanceHeight);
    }
    ~ScopedReissuance()
    {
        UpdateRegtestNSMReissuanceHeightForTesting(std::nullopt);
        UpdateRegtestInitialNSMValueBalance(std::nullopt);
    }
};

CAmount NSMValueBalance(const CBlockIndex* pindex)
{
    BOOST_REQUIRE(pindex->nChainNSMValueBalance.has_value());
    return pindex->nChainNSMValueBalance.value();
}

CAmount TipSupplyDelta()
{
    LOCK(cs_main);
    return chainActive.Tip()->nChainTotalSupply.value() - chainActive.Tip()->pprev->nChainTotalSupply.value();
}

/** The kind and value of the unspent coin at `outpoint` in pcoinsTip, if any. */
std::optional<std::pair<bool, CAmount>> TipCoin(const COutPoint& outpoint)
{
    LOCK(cs_main);
    CCoins coins;
    if (!pcoinsTip->GetCoins(outpoint.hash, coins) || !coins.IsAvailable(outpoint.n)) {
        return std::nullopt;
    }
    return std::make_pair(coins.IsPqCoin(outpoint.n), coins.vout[outpoint.n].nValue);
}

/** Fixture with helpers for blocks whose coinbase transactions the tests build. */
struct Nu8CoinbaseSetup : public Nu8ChainSetup {
    uint256 funding;
    CAmount fundValue = 0;

    /** A valid v7 coinbase for the next block, after `edit` changes its fields. */
    CMutableTransaction V7CoinbaseWith(CAmount fees, std::function<void(V7CoinbaseSpec&)> edit)
    {
        auto spec = NextV7CoinbaseSpec(fees);
        edit(spec);
        return V7Coinbase(spec, coinbaseScript);
    }

    /** The reject reason of the next block with `coinbase` and `txns`, or nullopt. */
    std::optional<std::string> Reject(const CMutableTransaction& coinbase, const std::vector<CMutableTransaction>& txns = {})
    {
        return RejectAtTip(NextBlockWith(coinbase, txns));
    }

    /** The coinbase of the next block template, whose script is BIP 34's height push. */
    CMutableTransaction TemplateCoinbase()
    {
        CMutableTransaction coinbase(Template()->block.vtx[0]);
        BOOST_REQUIRE(!coinbase.v7Data.has_value());
        return coinbase;
    }

    /**
     * Splits the coinbase of height 1 into four P2SH(OP_TRUE) coins at height 101, for v7
     * spends, and mines to `to`.
     */
    void Fund(int to)
    {
        MineTo(100);
        const auto& consensus = Params().GetConsensus();
        const CTransaction& prev = coinbaseTxns.at(0);
        const uint32_t branch = CurrentEpochBranchId(chainActive.Height() + 1, consensus);
        CMutableTransaction mtx = CreateNewContextualCMutableTransaction(consensus, chainActive.Height() + 1, false);
        mtx.vin.emplace_back(COutPoint(prev.GetHash(), 0));
        fundValue = prev.vout[0].nValue / 4;
        for (int i = 0; i < 4; i++) {
            mtx.vout.emplace_back(i == 3 ? prev.vout[0].nValue - 3 * fundValue : fundValue, P2shOpTrue());
        }
        const PrecomputedTransactionData txdata(mtx, {prev.vout[0]});
        BOOST_REQUIRE(SignSignature(
            keystore, prev.vout[0].scriptPubKey, mtx, txdata, 0, prev.vout[0].nValue, SIGHASH_ALL, branch));
        CreateAndProcessBlock({mtx}, TemplateCoinbase());
        funding = CTransaction(mtx).GetHash();
        MineTo(to);
    }

    COutPoint FundCoin(uint32_t n) const { return COutPoint(funding, n); }

    /** A v6 transaction for the next block that spends the coinbase of `height`, paying `fee`. */
    CMutableTransaction V6FeeTransaction(int height, CAmount fee)
    {
        const auto& consensus = Params().GetConsensus();
        const CTransaction& prev = coinbaseTxns.at(height - 1);
        const int nextHeight = chainActive.Height() + 1;
        CMutableTransaction mtx = CreateNewContextualCMutableTransaction(consensus, nextHeight, false);
        MakeV6(mtx);
        mtx.vin.emplace_back(COutPoint(prev.GetHash(), 0));
        mtx.vout.emplace_back(prev.vout[0].nValue - fee, coinbaseScript);
        const PrecomputedTransactionData txdata(mtx, {prev.vout[0]});
        BOOST_REQUIRE(SignSignature(
            keystore, prev.vout[0].scriptPubKey, mtx, txdata, 0, prev.vout[0].nValue, SIGHASH_ALL,
            CurrentEpochBranchId(nextHeight, consensus)));
        return mtx;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(nu8_coinbase_tests, Nu8CoinbaseSetup)

// case-106 (nu8-36, nu8-39 to nu8-45, nu8-87, nu8-259, nu8-316) and the consensus rows of
// case-107 (nu8-42, nu8-90, nu8-91): a v7 coinbase at H + 1 with one field that does not match the block
// is invalid; the unchanged one, with 94 bytes of coinbaseData, connects and deposits
// into the lockbox. Zakura: `v7_coinbase_fields_must_match_the_block`.
BOOST_AUTO_TEST_CASE(coinbase_fields_must_match_the_block)
{
    // A lockbox funding stream makes a nonzero DEFERRED_POOL deposit at H + 1.
    ScopedFundingStream stream(Consensus::FS_DEFERRED, nu8Height, nu8Height + 20, "DEFERRED_POOL");
    MineTo(nu8Height);
    const auto valid = NextV7CoinbaseSpec(0);
    BOOST_REQUIRE_EQUAL(valid.deposits.size(), 1u);
    BOOST_REQUIRE_EQUAL(valid.deposits[0].first, 0u);
    const CAmount deposit = valid.deposits[0].second;
    BOOST_REQUIRE(deposit > 0);
    auto with = [&](std::function<void(V7CoinbaseSpec&)> edit) { return V7CoinbaseWith(0, edit); };

    // (a) blockHeight is H, the parent's height.
    CHECK_REJECT(Reject(with([](auto& s) { s.blockHeight -= 1; })), "bad-cb-v7-height-mismatch");
    // (b) blockSubsidy one zatoshi off. The builder derives the coinbase delta from it.
    CHECK_REJECT(Reject(with([](auto& s) { s.blockSubsidy += 1; })), "bad-cb-v7-subsidy-mismatch");
    CHECK_REJECT(Reject(with([](auto& s) { s.blockSubsidy -= 1; })), "bad-cb-v7-subsidy-mismatch");
    // (c) The deposit missing, or one zatoshi off.
    CHECK_REJECT(Reject(with([](auto& s) { s.deposits.clear(); })), "bad-cb-v7-lockbox-mismatch");
    CHECK_REJECT(Reject(with([](auto& s) { s.deposits[0].second += 1; })), "bad-cb-v7-lockbox-mismatch");
    CHECK_REJECT(Reject(with([](auto& s) { s.deposits[0].second -= 1; })), "bad-cb-v7-lockbox-mismatch");
    // case-107, nu8-91: an ID 1 (FDLDF_POOL) entry while no funding stream pays it.
    CHECK_REJECT(Reject(with([](auto& s) { s.deposits.emplace_back(1, 1); })), "bad-cb-v7-lockbox-mismatch");
    // case-107, nu8-42: ID 2, which the registry does not assign. rules-1 rejects it first
    // with Common's UnassignedLockbox.
    CHECK_REJECT(Reject(with([](auto& s) { s.deposits.emplace_back(2, 1); })),
                 "bad-cb-v7-lockbox-mismatch", "bad-cb-v7-unassigned-lockbox");
    // (d) The coinbase delta one zatoshi off, with the outputs that balance it.
    const CAmount delta = valid.blockSubsidy - deposit;
    CHECK_REJECT(Reject(with([&](auto& s) { s.coinbaseDelta = delta + 1; })), "bad-cb-v7-delta-mismatch");
    CHECK_REJECT(Reject(with([&](auto& s) { s.coinbaseDelta = delta - 1; })), "bad-cb-v7-delta-mismatch");
    // (e) nExpiryHeight, which follows the branch ID in the v7 header, is not the block
    // height. rules-1 rejects it first with Common's CoinbaseExpiryMismatch.
    {
        const auto bytes = TxBytes(V7Coinbase(valid, coinbaseScript));
        CDataStream from(SER_NETWORK, PROTOCOL_VERSION);
        from << Nu8BranchId() << valid.blockHeight;
        CDataStream to(SER_NETWORK, PROTOCOL_VERSION);
        to << Nu8BranchId() << (valid.blockHeight + 1);
        const auto mutated = v7_test::mutate(
            {bytes.data(), bytes.size()},
            {reinterpret_cast<const uint8_t*>(&from[0]), from.size()},
            {reinterpret_cast<const uint8_t*>(&to[0]), to.size()});
        const auto coinbase = ParseTx(ToVec(mutated));
        BOOST_REQUIRE_EQUAL(coinbase.nExpiryHeight, valid.blockHeight + 1);
        CHECK_REJECT(Reject(coinbase), "bad-cb-height", "bad-cb-v7-expiry-mismatch");
    }
    // (f) The v7 coinbase second: after a pre-v7 coinbase, after another v7 coinbase, and
    // after a transaction that is not a coinbase.
    const auto coinbase = V7Coinbase(valid, coinbaseScript);
    auto other = valid;
    other.coinbaseData = std::vector<uint8_t>(94, 0x02);
    CHECK_REJECT(Reject(TemplateCoinbase(), {coinbase}), "bad-cb-multiple");
    CHECK_REJECT(Reject(V7Coinbase(other, coinbaseScript), {coinbase}), "bad-cb-multiple");
    CHECK_REJECT(Reject(FeeTransaction(1, 0), {coinbase}), "bad-cb-missing");

    // (g) The unchanged coinbase, with 94 bytes of coinbaseData, connects.
    BOOST_CHECK(!Reject(coinbase).has_value());
    const CAmount lockboxBefore = chainActive.Tip()->nChainLockboxValue.value();
    const CBlock block = CreateAndProcessBlock({}, coinbase);
    BOOST_CHECK(block.vtx[0].IsCoinBase());
    BOOST_CHECK_EQUAL(chainActive.Tip()->nLockboxValue, deposit);
    BOOST_CHECK_EQUAL(chainActive.Tip()->nChainLockboxValue.value(), lockboxBefore + deposit);
    BOOST_CHECK_EQUAL(TipSupplyDelta(), valid.blockSubsidy);
    const auto paid = TipCoin(COutPoint(block.vtx[0].GetHash(), 0));
    BOOST_REQUIRE(paid.has_value());
    BOOST_CHECK(!paid->first);
    BOOST_CHECK_EQUAL(paid->second, valid.blockSubsidy - deposit);
}

// case-131 (nu8-83, nu8-259, FF-COMMON-08): blockHeight 2^31 and 2^32 - 1 decode, and the
// block rejects them. The comparison is unsigned, so neither wraps to the block height.
BOOST_AUTO_TEST_CASE(block_height_compares_unsigned)
{
    MineTo(nu8Height);
    // The last value is the block height in its low 31 bits.
    for (uint32_t height : {0x80000000u, 0xffffffffu, uint32_t(nu8Height + 1) + 0x80000000u}) {
        const auto coinbase = V7CoinbaseWith(0, [&](auto& s) { s.blockHeight = height; });
        BOOST_CHECK_EQUAL(coinbase.v7Data->GetShape().block_height, height);
        CHECK_REJECT(Reject(coinbase), "bad-cb-v7-height-mismatch");
    }
    CreateAndProcessBlock({}, NextV7Coinbase());
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height + 1);
}

// case-99 (nu8-41, nu8-45, nu8-260): once ZIP 237 reissuance is active, a v7 coinbase's
// blockSubsidy is the halving subsidy plus the reissuance bonus (cases.md G1; Zakura
// `zip234_block_verification_checks_the_reissuance_bonus`). A v6 coinbase that claims
// only the halving subsidy underpays the exact total.
BOOST_AUTO_TEST_CASE(block_subsidy_includes_the_reissuance_bonus)
{
    // NU7 with NU8 at H, so the configured balance applies after H - 1; reissuance at R.
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU7, nu8Height);
    const int R = nu8Height + 1;
    ScopedReissuance reissuance(1000000000000, R);
    const auto& consensus = Params().GetConsensus();
    MineTo(R - 1);

    for (int height : {R, R + 1}) {
        const CAmount halving = consensus.GetBlockSubsidy(height);
        const CAmount balance = NSMValueBalance(chainActive.Tip());
        const CAmount bonus = consensus.AdditionalBlockSubsidy(height, balance);
        BOOST_REQUIRE(bonus > 0);
        const auto valid = NextV7CoinbaseSpec(0);
        BOOST_CHECK_EQUAL(valid.blockSubsidy, halving + bonus);

        // (b) the halving subsidy only, and (c) one zatoshi above (a).
        CHECK_REJECT(Reject(V7CoinbaseWith(0, [&](auto& s) { s.blockSubsidy = halving; })), "bad-cb-v7-subsidy-mismatch");
        CHECK_REJECT(Reject(V7CoinbaseWith(0, [&](auto& s) { s.blockSubsidy += 1; })), "bad-cb-v7-subsidy-mismatch");
        if (height == R) {
            // A v6 coinbase paying (a) is valid; paying (b) is not.
            auto v6 = TemplateCoinbase();
            MakeV6(v6);
            BOOST_CHECK(!Reject(v6).has_value());
            v6.vout[0].nValue -= bonus;
            CHECK_REJECT(Reject(v6), "bad-cb-not-exact");
        }

        // (a) connects, and the bonus leaves the NSM value balance.
        CreateAndProcessBlock({}, V7Coinbase(valid, coinbaseScript));
        BOOST_CHECK_EQUAL(NSMValueBalance(chainActive.Tip()), balance - bonus);
        BOOST_CHECK_EQUAL(TipSupplyDelta(), halving + bonus);
    }
}

// case-104 (nu8-36, nu8-38, nu8-103, nu8-107 to nu8-112, nu8-261): a v7 coinbase's fee delta is
// the gross fee f, and its coinbase delta is the subsidy less floor(6f / 10) (ZIP 235).
// A fee delta of f - 1 or f + 1 fails the fee check, and -1 is never valid. The NSM value
// balance gains floor(6f / 10), as for a pre-v7 coinbase that claims f - floor(6f / 10).
BOOST_AUTO_TEST_CASE(zip235_share_leaves_the_fee_delta_gross)
{
    const auto& consensus = Params().GetConsensus();
    MineTo(nu8Height);
    int spend = 1;
    for (CAmount f : {0, 1, 9, 10, 11, 19}) {
        const auto feeTx = FeeTransaction(spend++, f);
        const int height = chainActive.Height() + 1;
        const CAmount contribution = f * 6 / 10;
        BOOST_REQUIRE_EQUAL(consensus.MinerFeeShare(height, f), f - contribution);

        if (f > 0) {
            CHECK_REJECT(Reject(V7CoinbaseWith(f - 1, [](auto&) {}), {feeTx}), "bad-cb-v7-fees-mismatch");
            // Shifting coinbase_delta += 1 and fee_delta -= 1 keeps the total output exact
            // and the value pool deltas balanced, yet must still fail as a fee mismatch.
            const auto validSpec = NextV7CoinbaseSpec(f);
            const CAmount validCoinbaseDelta = validSpec.blockSubsidy - contribution;
            const auto shifted = V7CoinbaseWith(f, [&](auto& s) {
                s.coinbaseDelta = validCoinbaseDelta + 1;
                s.feeDelta = f - 1;
            });
            BOOST_CHECK_EQUAL(CTransaction(shifted).GetValueOut(), validSpec.blockSubsidy + f - contribution);
            // With rules-1 present, Common's local CoinbaseDeltaMismatch rejects first whenever
            // floor(6 * (f - 1) / 10) == floor(6 * f / 10); otherwise CheckCoinbaseClaim rejects.
            CHECK_REJECT(Reject(shifted, {feeTx}),
                         ((f - 1) * 6 / 10) == contribution ? "bad-cb-v7-delta-mismatch" : "bad-cb-v7-fees-mismatch");
            const auto revShifted = V7CoinbaseWith(f, [&](auto& s) {
                s.coinbaseDelta = validCoinbaseDelta - 1;
                s.feeDelta = f + 1;
            });
            BOOST_CHECK_EQUAL(CTransaction(revShifted).GetValueOut(), validSpec.blockSubsidy + f - contribution);
            CHECK_REJECT(Reject(revShifted, {feeTx}),
                         ((f + 1) * 6 / 10) == contribution ? "bad-cb-v7-delta-mismatch" : "bad-cb-v7-fees-mismatch");
        }
        CHECK_REJECT(Reject(V7CoinbaseWith(f + 1, [](auto&) {}), {feeTx}), "bad-cb-v7-fees-mismatch");
        // rules-1 rejects a negative fee delta first with Common's CoinbaseFeeNegative.
        CHECK_REJECT(Reject(V7CoinbaseWith(f, [](auto& s) { s.feeDelta = -1; }), {feeTx}),
                     "bad-cb-v7-fees-mismatch", "bad-cb-v7-fee-negative");
        // A pre-v7 coinbase claims the miner's share instead.
        auto v5 = TemplateCoinbase();
        v5.vout[0].nValue += f - contribution;
        BOOST_CHECK(!Reject(v5, {feeTx}).has_value());

        const auto spec = NextV7CoinbaseSpec(f);
        const CAmount balance = NSMValueBalance(chainActive.Tip());
        const CBlock block = CreateAndProcessBlock({feeTx}, V7Coinbase(spec, coinbaseScript));
        const auto& shape = block.vtx[0].GetV7().GetShape();
        BOOST_CHECK_EQUAL(shape.fee_delta, f);
        BOOST_CHECK_EQUAL(shape.coinbase_delta, spec.blockSubsidy - contribution);
        BOOST_CHECK_EQUAL(NSMValueBalance(chainActive.Tip()), balance + contribution);
        BOOST_CHECK_EQUAL(TipSupplyDelta(), spec.blockSubsidy - contribution);
    }
}

// case-92 (nu8-103, nu8-104, nu8-107, nu8-266): a v7 coinbase fee delta of MAX_MONEY is valid when the
// block's fees are MAX_MONEY, and its coinbase delta is the subsidy less
// floor(6 * MAX_MONEY / 10), which is negative. A fee total of MAX_MONEY + 1 cannot be a
// fee delta. A regtest chain has no coins for such fees, so this calls the block's
// coinbase check directly; ConnectBlock rejects a fee total above MAX_MONEY before it
// (bad-txns-total-fees-out-of-range), as Zakura does
// (`max_money_aggregate_fees_enforce_bound_before_recycling`).
BOOST_AUTO_TEST_CASE(block_fee_total_at_max_money)
{
    MineTo(nu8Height);
    const auto& consensus = Params().GetConsensus();
    const int height = nu8Height + 1;
    const CAmount subsidy = consensus.GetBlockSubsidy(height);
    const auto check = [&](const CMutableTransaction& coinbase) -> std::optional<std::string> {
        CValidationState state;
        if (CheckCoinbaseClaim(CTransaction(coinbase), height, subsidy, MAX_MONEY, 0, consensus, state)) {
            return std::nullopt;
        }
        return state.GetRejectReason();
    };

    const auto spec = NextV7CoinbaseSpec(MAX_MONEY);
    BOOST_REQUIRE_EQUAL(spec.blockSubsidy, subsidy);
    const auto coinbase = V7Coinbase(spec, coinbaseScript);
    const auto& shape = coinbase.v7Data->GetShape();
    BOOST_CHECK_EQUAL(shape.fee_delta, MAX_MONEY);
    BOOST_CHECK_EQUAL(shape.coinbase_delta, subsidy - MAX_MONEY * 6 / 10);
    BOOST_CHECK(shape.coinbase_delta < 0);
    BOOST_CHECK_EQUAL(GetV7CoinbaseIssuance(consensus, height, subsidy, MAX_MONEY).CoinbaseDelta(), shape.coinbase_delta);
    BOOST_CHECK(!check(coinbase).has_value());
    BOOST_CHECK_EQUAL(CTransaction(coinbase).GetValueOut(), subsidy + MAX_MONEY - MAX_MONEY * 6 / 10);

    auto under = spec;
    under.fees = MAX_MONEY - 1;
    CHECK_REJECT(check(V7Coinbase(under, coinbaseScript)), "bad-cb-v7-fees-mismatch");

    auto over = spec;
    over.fees = MAX_MONEY + 1;
    BOOST_CHECK_THROW(V7Coinbase(over, coinbaseScript), rust::Error);
}

// case-111 (nu8-56, nu8-307; cases.md G3): with NU6.1 and NU8 both at H and a ZIP 271
// disbursement there, a v6 coinbase pays it. A v7 coinbase cannot: without the
// disbursement output it misses it, and with the output inside what its deltas release
// the total output falls short (ZIP 248's coinbase delta has no disbursement term).
// Zakura: `lockbox_disbursements_need_a_coinbase_before_v7`.
BOOST_AUTO_TEST_CASE(zip271_disbursement_at_nu8)
{
    for (auto idx : {Consensus::UPGRADE_NU6_1, Consensus::UPGRADE_NU6_2, Consensus::UPGRADE_NU6_3, Consensus::UPGRADE_NU7}) {
        UpdateNetworkUpgradeParameters(idx, nu8Height);
    }
    ScopedFundingStream stream(Consensus::FS_DEFERRED, 2, nu8Height + 20, "DEFERRED_POOL");
    const CAmount disbursement = COIN / 100;
    const std::string address = KeyIO(Params()).EncodeDestination(CScriptID(OpTrue()));
    ScopedLockboxDisbursement ld(
        Consensus::LD_ZIP271_NU6_1_CHUNK_1, Consensus::UPGRADE_NU6_1, disbursement, address);

    MineTo(nu8Height - 1);
    BOOST_REQUIRE(chainActive.Tip()->nChainLockboxValue.value() >= disbursement);

    // (b) A v7 coinbase at H, without and with the disbursement output.
    const auto spec = NextV7CoinbaseSpec(0);
    BOOST_REQUIRE_EQUAL(spec.deposits.size(), 1u);
    CHECK_REJECT(Reject(V7Coinbase(spec, coinbaseScript)), "cb-lockbox-disbursement-missing");
    auto paying = spec;
    paying.outputs.emplace_back(disbursement, P2shOpTrue());
    CHECK_REJECT(Reject(V7Coinbase(paying, coinbaseScript)), "bad-cb-not-exact");
    // Including the disbursement output in vout while faking transparent_delta to match
    // coinbase_delta would satisfy GetValueOut() + lockboxValue == blockSubsidy if
    // transparent_delta were unchecked; CheckV7CoinbaseBundle rejects it.
    const CAmount released = spec.blockSubsidy - spec.deposits[0].second;
    const auto forged = RawV7Coinbase(
        spec,
        {CTxOut(released, coinbaseScript), CTxOut(disbursement, P2shOpTrue())},
        {},
        [&](auto& b) { b.set_delta(0, -released); });
    CHECK_REJECT(Reject(forged), "bad-tx-v7-transparent-delta-mismatch");

    // (a) The template's v5 coinbase, and the same as v6, pay it and connect.
    auto v6 = TemplateCoinbase();
    MakeV6(v6);
    BOOST_CHECK(!Reject(v6).has_value());
    const CAmount lockboxBefore = chainActive.Tip()->nChainLockboxValue.value();
    CreateAndProcessBlock({}, v6);
    BOOST_CHECK_EQUAL(chainActive.Tip()->nLockboxValue, spec.deposits[0].second - disbursement);
    BOOST_CHECK_EQUAL(chainActive.Tip()->nChainLockboxValue.value(), lockboxBefore + spec.deposits[0].second - disbursement);

    // After the disbursement height, a v7 coinbase deposits into the lockbox again.
    CreateAndProcessBlock({}, NextV7Coinbase());
    BOOST_CHECK(chainActive.Tip()->nLockboxValue > 0);
}

// case-112 (nu8-49, nu8-56, nu8-276, nu8-318): a v7 coinbase at H pays one PQ output of 1 zatoshi
// and the rest to a legacy output, and at H + 1 everything to PQ outputs. The total
// output counts legacy then PQ outputs, once each, and the PQ outputs become PQ coins.
// Zakura: `miner_fees_count_a_coinbase_pq_output_once`,
// `v7_coinbase_can_pay_a_pq_output_from_the_first_nu8_block`.
BOOST_AUTO_TEST_CASE(coinbase_pq_outputs_count_in_the_total_output)
{
    MineTo(nu8Height - 1);
    auto spec = NextV7CoinbaseSpec(0);
    // Adding a 1-zatoshi PQ output on top of a full legacy payout overpays by 1 zatoshi
    // (unbalanced deltas, or transparent_delta mismatch if the PQ output is omitted from
    // transparent_delta); underpaying by 1 zatoshi also fails.
    {
        const auto overpaying = RawV7Coinbase(spec, {CTxOut(spec.blockSubsidy, coinbaseScript)}, {1});
        BOOST_CHECK_EQUAL(CTransaction(overpaying).GetValueOut(), spec.blockSubsidy + 1);
        CHECK_REJECT(Reject(overpaying), "bad-tx-v7-unbalanced");

        const auto omittedFromDelta = RawV7Coinbase(
            spec, {CTxOut(spec.blockSubsidy, coinbaseScript)}, {1},
            [&](auto& b) { b.set_delta(0, -spec.blockSubsidy); });
        CHECK_REJECT(Reject(omittedFromDelta), "bad-tx-v7-transparent-delta-mismatch");

        const auto underpaying = RawV7Coinbase(spec, {CTxOut(spec.blockSubsidy - 2, coinbaseScript)}, {1});
        BOOST_CHECK_EQUAL(CTransaction(underpaying).GetValueOut(), spec.blockSubsidy - 1);
        CHECK_REJECT(Reject(underpaying), "bad-tx-v7-unbalanced");
    }
    spec.pqOutputs = {1};
    const CBlock first = CreateAndProcessBlock({}, V7Coinbase(spec, coinbaseScript));
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height);
    const uint256 firstId = first.vtx[0].GetHash();
    BOOST_CHECK_EQUAL(first.vtx[0].vout.size(), 1u);
    BOOST_CHECK_EQUAL(first.vtx[0].vout[0].nValue, spec.blockSubsidy - 1);
    BOOST_CHECK(TipCoin(COutPoint(firstId, 1)) == std::make_optional(std::make_pair(true, CAmount(1))));
    BOOST_CHECK(TipCoin(COutPoint(firstId, 0)) == std::make_optional(std::make_pair(false, spec.blockSubsidy - 1)));

    auto all = NextV7CoinbaseSpec(0);
    all.pqOutputs = {all.blockSubsidy / 2, all.blockSubsidy - all.blockSubsidy / 2};
    const CBlock second = CreateAndProcessBlock({}, V7Coinbase(all, coinbaseScript));
    BOOST_CHECK(second.vtx[0].vout.empty());
    BOOST_CHECK_EQUAL(second.vtx[0].GetValueOut(), all.blockSubsidy);
    for (uint32_t j = 0; j < 2; j++) {
        BOOST_CHECK(TipCoin(COutPoint(second.vtx[0].GetHash(), j)) == std::make_optional(std::make_pair(true, all.pqOutputs[j])));
    }
    BOOST_CHECK_EQUAL(TipSupplyDelta(), all.blockSubsidy);

    // ZIP 233 §7.1.2 (nu8-318): the coinbase's ZIP 233 amount also counts in its total
    // output. This calls the block's coinbase check directly; nu8_pools_tests mines it.
    const auto& consensus = Params().GetConsensus();
    const int height = chainActive.Height() + 1;
    auto burning = NextV7CoinbaseSpec(0);
    burning.pqOutputs = {1};
    burning.zip233Amount = 1000;
    const CTransaction coinbase(V7Coinbase(burning, coinbaseScript));
    BOOST_REQUIRE_EQUAL(coinbase.GetV7().GetShape().nsm_delta, -1000);
    BOOST_CHECK_EQUAL(coinbase.GetValueOut(), burning.blockSubsidy - 1000);
    // Without the ZIP 233 amount, the outputs would fall 1000 zatoshis short of the
    // exact total (bad-cb-not-exact).
    {
        CValidationState state;
        BOOST_CHECK_MESSAGE(CheckCoinbaseClaim(coinbase, height, burning.blockSubsidy, 0, 0, consensus, state),
                            state.GetRejectReason());
    }
    // Varying lockboxValue by ±1 verifies cbTotalOutputValue counts both PQ outputs and
    // -nsm_delta before checking bad-cb-amount / bad-cb-not-exact.
    {
        CValidationState state;
        BOOST_CHECK(!CheckCoinbaseClaim(coinbase, height, burning.blockSubsidy, 0, 1, consensus, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-cb-amount");
    }
    {
        CValidationState state;
        BOOST_CHECK(!CheckCoinbaseClaim(coinbase, height, burning.blockSubsidy, 0, -1, consensus, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-cb-not-exact");
    }
    // ZIP 233 coinbase off by +1 or -1 zatoshi fails CheckCoinbaseClaim.
    for (CAmount diff : {CAmount(1), CAmount(-1)}) {
        const CTransaction off(RawV7Coinbase(
            burning, {CTxOut(burning.blockSubsidy - 1001 + diff, coinbaseScript)}, {1}));
        CValidationState state;
        int nDoS = 0;
        BOOST_CHECK(!CheckCoinbaseClaim(off, height, burning.blockSubsidy, 0, 0, consensus, state));
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, 100);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-tx-v7-unbalanced");
    }
    // A positive nsm_delta balanced by excess outputs passes CheckV7CoinbaseBundle's
    // zero-sum check, and must still be rejected by CheckCoinbaseClaim.
    for (CAmount posDelta : {CAmount(1), CAmount(1000)}) {
        auto posSpec = NextV7CoinbaseSpec(0);
        const CTransaction posNsm(RawV7Coinbase(
            posSpec,
            {CTxOut(posSpec.blockSubsidy + posDelta, coinbaseScript)},
            {},
            [&](auto& b) { b.set_delta(6, posDelta); }));
        const auto& shape = posNsm.GetV7().GetShape();
        BOOST_REQUIRE_EQUAL(shape.nsm_delta, posDelta);
        BOOST_REQUIRE_EQUAL(shape.transparent_delta + shape.coinbase_delta + shape.nsm_delta, 0);
        CValidationState state;
        int nDoS = 0;
        BOOST_CHECK(!CheckCoinbaseClaim(posNsm, height, posSpec.blockSubsidy, 0, 0, consensus, state));
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, 100);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-tx-v7-nsm-delta-positive");
    }
}

// case-113 (nu8-52, nu8-109, nu8-307): v5 and v6 coinbases stay valid at NU8 heights,
// beside v7 ones. Their coinbase script must be 2 to 100 bytes.
BOOST_AUTO_TEST_CASE(pre_v7_coinbase_at_nu8)
{
    MineTo(nu8Height - 1);
    for (int height : {nu8Height, nu8Height + 1}) {
        // A coinbase whose script, BIP 34's height push padded with OP_0, is `size` bytes.
        auto withScript = [&](int version, size_t size) {
            auto coinbase = TemplateCoinbase();
            if (version == 6) MakeV6(coinbase);
            CScript script = CScript() << height;
            BOOST_REQUIRE_EQUAL(script.size(), 2u);
            if (size < script.size()) script = CScript() << OP_1;
            while (script.size() < size) script << OP_0;
            BOOST_REQUIRE_EQUAL(script.size(), size);
            coinbase.vin[0].scriptSig = script;
            return coinbase;
        };
        for (int version : {5, 6}) {
            CHECK_REJECT(Reject(withScript(version, 1)), "bad-cb-length");
            CHECK_REJECT(Reject(withScript(version, 101)), "bad-cb-length");
            BOOST_CHECK(!Reject(withScript(version, 2)).has_value());
            BOOST_CHECK(!Reject(withScript(version, 100)).has_value());
        }
        CreateAndProcessBlock({}, withScript(height == nu8Height ? 6 : 5, 100));
    }
    // A v7 coinbase follows them, and a pre-v7 one follows that.
    CreateAndProcessBlock({}, NextV7Coinbase());
    CreateAndProcessBlock({}, TemplateCoinbase());
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height + 3);
}

// case-130 (nu8-9, nu8-38, nu8-253): one block at H + 1 holds a v5, a v6 and a v7
// transaction and a v7 coinbase. The coinbase fee delta is the v7 transaction's negated
// fee delta plus the implicit fees of the others. Zakura:
// `v7_coinbase_collects_the_fees_of_every_transaction_version`.
BOOST_AUTO_TEST_CASE(fee_delta_sums_v7_and_pre_v7_fees)
{
    Fund(nu8Height);
    const auto v5 = FeeTransaction(2, 1000);
    const auto v6 = V6FeeTransaction(3, 2000);
    const auto v7 = V7Spend(FundCoin(0), fundValue, 3000);
    BOOST_REQUIRE_EQUAL(v5.nVersion, 5);
    BOOST_REQUIRE_EQUAL(v7.v7Data->GetShape().fee_delta, -3000);
    const std::vector<CMutableTransaction> txns{v5, v6, v7};
    const CAmount fees = 6000;

    CHECK_REJECT(Reject(V7CoinbaseWith(fees - 1, [](auto&) {}), txns), "bad-cb-v7-fees-mismatch");
    CHECK_REJECT(Reject(V7CoinbaseWith(fees + 1, [](auto&) {}), txns), "bad-cb-v7-fees-mismatch");
    CHECK_REJECT(Reject(V7CoinbaseWith(3000, [](auto&) {}), txns), "bad-cb-v7-fees-mismatch");

    const auto spec = NextV7CoinbaseSpec(fees);
    const CAmount balance = NSMValueBalance(chainActive.Tip());
    const CBlock block = CreateAndProcessBlock(txns, V7Coinbase(spec, coinbaseScript));
    BOOST_CHECK_EQUAL(block.vtx.size(), 4u);
    BOOST_CHECK_EQUAL(block.vtx[0].GetValueOut(), spec.blockSubsidy + fees - fees * 6 / 10);
    BOOST_CHECK_EQUAL(NSMValueBalance(chainActive.Tip()), balance + fees * 6 / 10);
}

// case-140 (nu8-307, nu8-310): blocks H - 1, H and H + 1, with a pre-v7 coinbase, a v7
// coinbase, and a v7 coinbase with a v7 transaction, arrive from the whitelisted sidecar
// peer (D-22). An `inv` of the first is answered with `getheaders`, as zcashd syncs
// headers first. Each `block` message becomes the tip, a `getdata` serves it back byte
// for byte, and the sidecar's `getheaders` gets all three headers.
BOOST_AUTO_TEST_CASE(nu8_blocks_arrive_over_the_wire)
{
    Fund(nu8Height - 2);
    struct in_addr addr;
    addr.s_addr = htonl(INADDR_LOOPBACK);
    CNode peer(INVALID_SOCKET, CAddress(CService(CNetAddr(addr), Params().GetDefaultPort())), "", false);
    peer.nVersion = PROTOCOL_VERSION;
    peer.fWhitelisted = true;
    {
        LOCK(peer.cs_vSend);
        peer.ssSend.SetVersion(PROTOCOL_VERSION);
    }
    {
        LOCK(peer.cs_vRecvMsg);
        peer.SetRecvVersion(PROTOCOL_VERSION);
    }
    auto receive = [&](const char* command, const CDataStream& payload) {
        CDataStream msg(SER_NETWORK, PROTOCOL_VERSION);
        CMessageHeader hdr(Params().MessageStart(), command, payload.size());
        uint256 hash = Hash(payload.begin(), payload.end());
        memcpy(hdr.pchChecksum, hash.begin(), CMessageHeader::CHECKSUM_SIZE);
        msg << hdr;
        msg.insert(msg.end(), payload.begin(), payload.end());
        {
            LOCK(peer.cs_vRecvMsg);
            BOOST_REQUIRE(peer.ReceiveMsgBytes((const char*)&msg[0], msg.size()));
        }
        BOOST_REQUIRE(ProcessMessages(Params(), &peer));
    };
    // The messages queued for the peer, as (command, payload), and clears them.
    auto sent = [&]() {
        std::vector<std::pair<std::string, std::vector<char>>> out;
        LOCK(peer.cs_vSend);
        for (const CSerializeData& data : peer.vSendMsg) {
            CDataStream ss(data, SER_NETWORK, PROTOCOL_VERSION);
            CMessageHeader hdr(Params().MessageStart());
            ss >> hdr;
            out.emplace_back(hdr.GetCommand(), std::vector<char>(ss.begin(), ss.end()));
        }
        peer.vSendMsg.clear();
        peer.nSendSize = 0;
        return out;
    };

    const CBlockLocator before = chainActive.GetLocator();
    std::vector<uint256> hashes;
    for (int step = 0; step < 3; step++) {
        CBlock block;
        if (step == 0) {
            block = NextBlock();
        } else if (step == 1) {
            block = NextBlockWith(NextV7Coinbase(), {});
        } else {
            block = NextBlockWith(NextV7Coinbase(1000), {V7Spend(FundCoin(0), fundValue, 1000)});
        }
        BOOST_REQUIRE_EQUAL(chainActive.Height() + 1, nu8Height - 1 + step);
        BOOST_CHECK_EQUAL(block.vtx[0].IsV7(), step > 0);
        CDataStream bytes(SER_NETWORK, PROTOCOL_VERSION);
        bytes << block;

        if (step == 0) {
            CDataStream inv(SER_NETWORK, PROTOCOL_VERSION);
            inv << std::vector<CInv>{CInv(MSG_BLOCK, block.GetHash())};
            receive("inv", inv);
            const auto requests = sent();
            BOOST_CHECK(std::any_of(requests.begin(), requests.end(), [](const auto& m) { return m.first == "getheaders"; }));
        }
        receive("block", bytes);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
        coinbaseTxns.push_back(block.vtx[0]);
        sent();

        CDataStream getdata(SER_NETWORK, PROTOCOL_VERSION);
        getdata << std::vector<CInv>{CInv(MSG_BLOCK, block.GetHash())};
        receive("getdata", getdata);
        const auto replies = sent();
        const auto served = std::find_if(replies.begin(), replies.end(), [](const auto& m) { return m.first == "block"; });
        BOOST_REQUIRE(served != replies.end());
        BOOST_CHECK(served->second == std::vector<char>(bytes.begin(), bytes.end()));
        hashes.push_back(block.GetHash());
    }

    CDataStream getheaders(SER_NETWORK, PROTOCOL_VERSION);
    getheaders << before << uint256();
    receive("getheaders", getheaders);
    const auto replies = sent();
    BOOST_REQUIRE_EQUAL(replies.size(), 1u);
    BOOST_REQUIRE_EQUAL(replies[0].first, "headers");
    CDataStream payload(replies[0].second, SER_NETWORK, PROTOCOL_VERSION);
    std::vector<CBlock> headers;
    payload >> headers;
    BOOST_REQUIRE_EQUAL(headers.size(), 3u);
    for (size_t i = 0; i < 3; i++) {
        BOOST_CHECK(headers[i].GetHash() == hashes[i]);
        BOOST_CHECK(headers[i].vtx.empty());
    }
}

// Lane test: blocks with v7 coinbases are read back from disk after a restart of the
// block index and the coin cache, and the tip reconnects from its stored block.
BOOST_AUTO_TEST_CASE(v7_coinbase_block_reloads_and_reconnects)
{
    MineTo(nu8Height - 1);
    auto spec = NextV7CoinbaseSpec(0);
    spec.pqOutputs = {1000};
    CreateAndProcessBlock({}, V7Coinbase(spec, coinbaseScript));
    auto tipSpec = NextV7CoinbaseSpec(0);
    tipSpec.pqOutputs = {2000};
    const CBlock tipBlock = CreateAndProcessBlock({}, V7Coinbase(tipSpec, coinbaseScript));
    const uint256 tipHash = tipBlock.GetHash();
    const COutPoint pqCoin(coinbaseTxns.at(nu8Height - 1).GetHash(), 1);
    const COutPoint tipPqCoin(tipBlock.vtx[0].GetHash(), 1);
    const CAmount supply = chainActive.Tip()->nChainTotalSupply.value();

    FlushStateToDisk();
    UnloadBlockIndex();
    {
        LOCK(cs_main);
        delete pcoinsTip;
        pcoinsTip = new CCoinsViewCache(pcoinsdbview);
    }
    BOOST_REQUIRE(LoadBlockIndex());
    BOOST_REQUIRE(chainActive.Tip() != nullptr);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == tipHash);
    BOOST_CHECK(TipCoin(pqCoin) == std::make_optional(std::make_pair(true, CAmount(1000))));
    BOOST_CHECK(TipCoin(tipPqCoin) == std::make_optional(std::make_pair(true, CAmount(2000))));

    CBlock stored;
    BOOST_REQUIRE(ReadBlockFromDisk(stored, chainActive.Tip(), Params().GetConsensus()));
    BOOST_CHECK(stored.GetHash() == tipHash);
    BOOST_REQUIRE(stored.vtx[0].IsV7());
    BOOST_CHECK(stored.vtx[0].GetHash() == tipBlock.vtx[0].GetHash());

    // Disconnect the tip (which has a PQ coinbase output) and reconnect it from disk.
    CBlockIndex* tip = chainActive.Tip();
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), tip));
        BOOST_REQUIRE(chainActive.Tip() == tip->pprev);
        BOOST_CHECK(!TipCoin(tipPqCoin).has_value());
        BOOST_REQUIRE(ReconsiderBlock(state, tip));
    }
    CValidationState state;
    BOOST_REQUIRE(ActivateBestChain(state, Params()));
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == tipHash);
    BOOST_CHECK_EQUAL(chainActive.Tip()->nChainTotalSupply.value(), supply);
    BOOST_CHECK(TipCoin(COutPoint(tipBlock.vtx[0].GetHash(), 0)).has_value());
    BOOST_CHECK(TipCoin(tipPqCoin) == std::make_optional(std::make_pair(true, CAmount(2000))));
}

// A v7 coinbase is rejected before NU8 (H - 1) in both blocks and the mempool, and a
// loose v7 coinbase at H is rejected from the mempool with "coinbase" without touching
// vin[0].
BOOST_AUTO_TEST_CASE(v7_coinbase_rejected_before_nu8_and_in_mempool)
{
    MineTo(nu8Height - 2);
    const auto preNu8Cb = NextV7Coinbase();
    BOOST_REQUIRE(preNu8Cb.vin.empty());
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(!AcceptToMemoryPool(Params(), mempool, state, CTransaction(preNu8Cb), false, nullptr));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-tx-v7-before-nu8");
    }
    CHECK_REJECT(Reject(preNu8Cb), "bad-tx-v7-before-nu8");

    MineBlock();
    BOOST_REQUIRE_EQUAL(chainActive.Height(), nu8Height - 1);
    const auto nu8Cb = NextV7Coinbase();
    BOOST_REQUIRE(nu8Cb.vin.empty());
    {
        LOCK(cs_main);
        CValidationState state;
        int nDoS = 0;
        BOOST_CHECK(!AcceptToMemoryPool(Params(), mempool, state, CTransaction(nu8Cb), false, nullptr));
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, 100);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "coinbase");
    }
    CreateAndProcessBlock({}, nu8Cb);
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height);
}

// GetV7CoinbaseIssuance derives lockboxDeposits from its blockSubsidy argument, not from
// GetBlockSubsidy(nHeight).
BOOST_AUTO_TEST_CASE(get_v7_coinbase_issuance_uses_block_subsidy)
{
    ScopedFundingStream stream(Consensus::FS_DEFERRED, nu8Height, nu8Height + 20, "DEFERRED_POOL");
    const auto& consensus = Params().GetConsensus();
    const int height = nu8Height + 1;
    const CAmount baseSubsidy = consensus.GetBlockSubsidy(height);
    BOOST_REQUIRE(baseSubsidy > 0);

    // Zero blockSubsidy yields zero lockbox deposit (elided) and zero coinbase delta.
    const auto zeroIssuance = GetV7CoinbaseIssuance(consensus, height, 0, 0);
    BOOST_CHECK(zeroIssuance.lockboxDeposits.empty());
    BOOST_CHECK_EQUAL(zeroIssuance.CoinbaseDelta(), 0);

    // A non-default blockSubsidy scales the lockbox deposit accordingly.
    const CAmount doubledSubsidy = baseSubsidy * 2;
    const auto doubledIssuance = GetV7CoinbaseIssuance(consensus, height, doubledSubsidy, 0);
    const auto baseIssuance = GetV7CoinbaseIssuance(consensus, height, baseSubsidy, 0);
    BOOST_REQUIRE_EQUAL(baseIssuance.lockboxDeposits.size(), 1u);
    BOOST_REQUIRE_EQUAL(doubledIssuance.lockboxDeposits.size(), 1u);
    CAmount expectedDeposit = 0;
    for (const auto& [recipient, value] : consensus.GetActiveFundingStreamElements(height, doubledSubsidy)) {
        if (std::holds_alternative<Consensus::Lockbox>(recipient)) {
            expectedDeposit += value;
        }
    }
    BOOST_REQUIRE(expectedDeposit > baseIssuance.lockboxDeposits[0].second);
    BOOST_CHECK_EQUAL(doubledIssuance.lockboxDeposits[0].first, 0u);
    BOOST_CHECK_EQUAL(doubledIssuance.lockboxDeposits[0].second, expectedDeposit);
    BOOST_CHECK_EQUAL(doubledIssuance.CoinbaseDelta(), doubledSubsidy - expectedDeposit);
}

// CheckV7CoinbaseBundle rejects bogus transparent_delta and unbalanced mValuePoolDeltas
// in both full-block validation and direct CheckCoinbaseClaim calls.
BOOST_AUTO_TEST_CASE(v7_coinbase_transparent_delta_and_balance_defense_in_depth)
{
    MineTo(nu8Height);
    const auto& consensus = Params().GetConsensus();
    const int height = nu8Height + 1;
    const auto spec = NextV7CoinbaseSpec(0);

    auto directReject = [&](const CMutableTransaction& cb) -> std::string {
        CValidationState state;
        int nDoS = 0;
        BOOST_CHECK(!CheckCoinbaseClaim(CTransaction(cb), height, spec.blockSubsidy, 0, 0, consensus, state));
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, 100);
        return state.GetRejectReason();
    };

    const auto bogusTransparent = RawV7Coinbase(
        spec, {CTxOut(spec.blockSubsidy, coinbaseScript)}, {},
        [](auto& b) { b.set_delta(0, 1); });
    CHECK_REJECT(Reject(bogusTransparent), "bad-tx-v7-transparent-delta-mismatch");
    BOOST_CHECK_EQUAL(directReject(bogusTransparent), "bad-tx-v7-transparent-delta-mismatch");

    for (CAmount diff : {CAmount(1), CAmount(-1)}) {
        const auto unbalanced = RawV7Coinbase(spec, {CTxOut(spec.blockSubsidy + diff, coinbaseScript)}, {});
        CHECK_REJECT(Reject(unbalanced), "bad-tx-v7-unbalanced");
        BOOST_CHECK_EQUAL(directReject(unbalanced), "bad-tx-v7-unbalanced");
    }
}

// CheckCoinbaseClaim validates its public inputs cleanly without asserting or overflowing,
// and accumulates -nsm_delta before lockboxValue so a negative lockboxValue does not
// falsely trigger bad-cb-output-value-out-of-range.
BOOST_AUTO_TEST_CASE(check_coinbase_claim_input_bounds_and_nsm_order)
{
    MineTo(nu8Height);
    const auto& consensus = Params().GetConsensus();
    const int height = nu8Height + 1;
    const auto spec = NextV7CoinbaseSpec(0);
    const CTransaction valid(V7Coinbase(spec, coinbaseScript));

    auto expectDirectReject = [&](const CTransaction& cb, CAmount subsidy, CAmount fees, CAmount lockboxValue,
                                  const std::string& expectedReason) {
        CValidationState state;
        int nDoS = 0;
        BOOST_CHECK(!CheckCoinbaseClaim(cb, height, subsidy, fees, lockboxValue, consensus, state));
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, 100);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), expectedReason);
    };

    expectDirectReject(valid, -1, 0, 0, "bad-cb-input-value-out-of-range");
    expectDirectReject(valid, MAX_MONEY + 1, 0, 0, "bad-cb-input-value-out-of-range");
    expectDirectReject(valid, spec.blockSubsidy, -1, 0, "bad-cb-input-value-out-of-range");
    expectDirectReject(valid, spec.blockSubsidy, MAX_MONEY + 1, 0, "bad-cb-input-value-out-of-range");
    expectDirectReject(valid, spec.blockSubsidy, 0, -MAX_MONEY - 1, "bad-cb-output-value-out-of-range");
    expectDirectReject(valid, spec.blockSubsidy, 0, MAX_MONEY + 1, "bad-cb-output-value-out-of-range");

    // GetValueOut() == 500, nsm_delta == -(blockSubsidy - 500), lockboxValue == -1000:
    // GetValueOut() + lockboxValue == -500 < 0, but GetValueOut() - nsm_delta + lockboxValue
    // == blockSubsidy - 1000 >= 0, so this reaches bad-cb-not-exact instead of falsely
    // failing bad-cb-output-value-out-of-range.
    auto burningSpec = spec;
    burningSpec.zip233Amount = spec.blockSubsidy - 500;
    const CTransaction burning(V7Coinbase(burningSpec, coinbaseScript));
    BOOST_REQUIRE_EQUAL(burning.GetValueOut(), 500);
    BOOST_REQUIRE_EQUAL(burning.GetV7().GetShape().nsm_delta, -(spec.blockSubsidy - 500));
    expectDirectReject(burning, spec.blockSubsidy, 0, -1000, "bad-cb-not-exact");
}

// Full-block negative coinbase_delta: when 60% of the block's fees exceed blockSubsidy,
// the v7 coinbase delta and chain supply delta are negative, and the block connects.
BOOST_AUTO_TEST_CASE(full_block_negative_coinbase_delta)
{
    MineTo(nu8Height);
    const CAmount feePerTx = 2 * COIN;
    const auto tx1 = FeeTransaction(1, feePerTx);
    const auto tx2 = FeeTransaction(2, feePerTx);
    const CAmount fees = 2 * feePerTx;
    const CAmount nsmContribution = fees * 6 / 10;
    const auto spec = NextV7CoinbaseSpec(fees);
    const CAmount expectedDelta = spec.blockSubsidy - nsmContribution;
    BOOST_REQUIRE(expectedDelta < 0);

    const CAmount balanceBefore = NSMValueBalance(chainActive.Tip());
    const CBlock block = CreateAndProcessBlock({tx1, tx2}, V7Coinbase(spec, coinbaseScript));
    const auto& shape = block.vtx[0].GetV7().GetShape();
    BOOST_CHECK_EQUAL(shape.fee_delta, fees);
    BOOST_CHECK_EQUAL(shape.coinbase_delta, expectedDelta);
    BOOST_CHECK(shape.coinbase_delta < 0);
    BOOST_CHECK_EQUAL(TipSupplyDelta(), expectedDelta);
    BOOST_CHECK_EQUAL(NSMValueBalance(chainActive.Tip()), balanceBefore + nsmContribution);
}

// A PQ coinbase output cannot satisfy a legacy transparent funding stream (Zakura:
// `v7_pq_null_prevout_coinbase_pq_input_and_funding_stream_isolation`).
BOOST_AUTO_TEST_CASE(pq_coinbase_output_cannot_satisfy_transparent_funding_stream)
{
    const std::string addr = KeyIO(Params()).EncodeDestination(CScriptID(OpTrue()));
    ScopedFundingStream stream(Consensus::FS_FPF_ZCG, nu8Height, nu8Height + 20, addr);
    MineTo(nu8Height);
    const auto valid = NextV7CoinbaseSpec(0);
    BOOST_REQUIRE_EQUAL(valid.outputs.size(), 1u);
    BOOST_REQUIRE(valid.outputs[0].scriptPubKey == P2shOpTrue());
    const CAmount fsValue = valid.outputs[0].nValue;
    BOOST_REQUIRE(fsValue > 0);

    auto movedToPq = valid;
    movedToPq.outputs.clear();
    movedToPq.pqOutputs = {fsValue};
    CHECK_REJECT(Reject(V7Coinbase(movedToPq, coinbaseScript)), "cb-funding-stream-missing");

    CreateAndProcessBlock({}, V7Coinbase(valid, coinbaseScript));
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height + 1);
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_MINING
