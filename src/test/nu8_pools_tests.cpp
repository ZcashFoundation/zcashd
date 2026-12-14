// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "test/nu8_chain_setup.h"

#include "chain.h"
#include "coins.h"
#include "key_io.h"
#include "primitives/block.h"
#include "rpc/server.h"
#include "script/standard.h"
#include "streams.h"
#include "test/test_util.h"
#include "txdb.h"
#include "txmempool.h"
#include "zcash/History.hpp"

#include <rust/bridge.h>

#include <algorithm>
#include <initializer_list>

// Lane pools-1: the NU8 chain value pools on a regtest chain mined across the NU8 height H.
// ZIP 233 removals leave the chain supply and raise the NSM value balance; ZIP 1018 moves
// the grants share into the FDLDF lockbox, which joins the ZIP 209 pools; and every
// reorg undoes both. Expected verdicts and state follow Zakura's tests in
// zakura-state (nsm_value_balance.rs, issuance_accounting.rs) and zakura-consensus
// (block/tests.rs, v7_coinbase.rs). Legacy inputs spend P2SH(OP_TRUE) coins and PQ inputs
// carry an OP_TRUE scriptSig, which nothing verifies before lane scripts-1.

extern bool SetChainPoolValues(const CChainParams& chainparams, const CBlock& block, CBlockIndex* pindex);
extern bool CheckRecomputedPoolDeltas(const CBlockIndex* pindex, const CChainParams& chainparams, bool fHavePruned);

#ifdef ENABLE_MINING

namespace {

constexpr uint32_t SEQUENCE_FINAL = 0xffffffff;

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

std::array<uint8_t, 32> HashBytes(const uint256& hash)
{
    std::array<uint8_t, 32> out;
    std::copy(hash.begin(), hash.end(), out.begin());
    return out;
}

/** A coin that a test transaction spends, with its value. */
struct Spent {
    COutPoint prevout;
    CAmount value;
};

/**
 * A builder for a v7 transaction with the NU8 branch ID and no fee. Legacy outputs pay
 * P2SH(OP_TRUE); PQ output j commits to v7_test::pq_commitment(j).
 */
rust::Box<v7_test::V7TestBuilder> V7Builder(
    const std::vector<Spent>& legacyInputs,
    const std::vector<Spent>& pqInputs,
    const std::vector<CAmount>& legacyOutputs,
    const std::vector<CAmount>& pqOutputs)
{
    const auto legacySig = ToBytes(CScript() << ToByteVector(OpTrue()));
    const auto pqSig = ToBytes(OpTrue());
    const auto p2sh = ToBytes(P2shOpTrue());

    auto builder = v7_test::new_builder();
    builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
    for (const auto& in : legacyInputs) {
        builder->add_legacy_input(
            HashBytes(in.prevout.hash), in.prevout.n, {legacySig.data(), legacySig.size()}, SEQUENCE_FINAL, in.value);
    }
    for (const auto& in : pqInputs) {
        builder->add_pq_input(
            HashBytes(in.prevout.hash), in.prevout.n, {pqSig.data(), pqSig.size()}, SEQUENCE_FINAL, in.value);
    }
    for (CAmount value : legacyOutputs) {
        builder->add_legacy_output(value, {p2sh.data(), p2sh.size()});
    }
    for (size_t j = 0; j < pqOutputs.size(); j++) {
        builder->add_pq_output(pqOutputs[j], v7_test::pq_commitment(j));
    }
    return builder;
}

CMutableTransaction Build(const rust::Box<v7_test::V7TestBuilder>& builder)
{
    const auto bytes = builder->build();
    CDataStream ss(
        reinterpret_cast<const char*>(bytes.data()),
        reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction mtx;
    ss >> mtx;
    BOOST_REQUIRE(mtx.v7Data.has_value());
    return mtx;
}

/**
 * A v7 transaction that spends `in` to `outputs` legacy outputs, pays `fee` (its negated
 * fee delta), and removes `zip233` from circulation (ZIP 233).
 */
CMutableTransaction V7Spend(const Spent& in, const std::vector<CAmount>& outputs, CAmount fee, CAmount zip233 = 0)
{
    auto builder = V7Builder({in}, {}, outputs, {});
    builder->set_fee(fee);
    builder->set_zip233_amount(zip233);
    return Build(builder);
}

uint256 Txid(const CMutableTransaction& mtx)
{
    return CTransaction(mtx).GetHash();
}

bool HaveCoin(const COutPoint& outpoint)
{
    LOCK(cs_main);
    CCoins coins;
    return pcoinsTip->GetCoins(outpoint.hash, coins) && coins.IsAvailable(outpoint.n);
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

/** The chain value pools and the NSM value balance after a block. */
struct Pools {
    CAmount sprout, sapling, orchard, ironwood, lockbox, fdldf, transparent, total, nsm;

    static Pools At(const CBlockIndex* pindex)
    {
        BOOST_REQUIRE(pindex->nChainSproutValue && pindex->nChainSaplingValue && pindex->nChainOrchardValue &&
                      pindex->nChainIronwoodValue && pindex->nChainLockboxValue && pindex->nChainFdldfValue &&
                      pindex->nChainTransparentValue && pindex->nChainTotalSupply && pindex->nChainNSMValueBalance);
        return {*pindex->nChainSproutValue, *pindex->nChainSaplingValue, *pindex->nChainOrchardValue,
                *pindex->nChainIronwoodValue, *pindex->nChainLockboxValue, *pindex->nChainFdldfValue,
                *pindex->nChainTransparentValue, *pindex->nChainTotalSupply, *pindex->nChainNSMValueBalance};
    }

    static Pools Tip()
    {
        LOCK(cs_main);
        return At(chainActive.Tip());
    }

    bool operator==(const Pools& o) const
    {
        return sprout == o.sprout && sapling == o.sapling && orchard == o.orchard && ironwood == o.ironwood &&
               lockbox == o.lockbox && fdldf == o.fdldf && transparent == o.transparent && total == o.total &&
               nsm == o.nsm;
    }
};

std::ostream& operator<<(std::ostream& os, const Pools& p)
{
    return os << "{sprout=" << p.sprout << " sapling=" << p.sapling << " orchard=" << p.orchard
              << " ironwood=" << p.ironwood << " lockbox=" << p.lockbox << " fdldf=" << p.fdldf
              << " transparent=" << p.transparent << " total=" << p.total << " nsm=" << p.nsm << "}";
}

/** Fixture with helpers for blocks whose transactions and coinbase the tests build. */
struct Nu8PoolsSetup : public Nu8ChainSetup {
    uint256 funding;
    CAmount fundValue = 0;
    CAmount fundLast = 0;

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
        fundLast = prev.vout[0].nValue - 3 * fundValue;
        for (int i = 0; i < 4; i++) {
            mtx.vout.emplace_back(i == 3 ? fundLast : fundValue, P2shOpTrue());
        }
        const PrecomputedTransactionData txdata(mtx, {prev.vout[0]});
        BOOST_REQUIRE(SignSignature(
            keystore, prev.vout[0].scriptPubKey, mtx, txdata, 0, prev.vout[0].nValue, SIGHASH_ALL, branch));
        CreateAndProcessBlock({mtx}, TemplateCoinbase());
        funding = Txid(mtx);
        MineTo(to);
    }

    /** Funding coin n; coin 3 also holds the remainder of the split. */
    Spent FundCoin(uint32_t n) const { return {COutPoint(funding, n), n == 3 ? fundLast : fundValue}; }

    /** The reject reason of the next block with a v7 coinbase collecting `fees`, and `txns`. */
    std::optional<std::string> Reject(const std::vector<CMutableTransaction>& txns, CAmount fees)
    {
        return RejectAtTip(NextBlockWith(NextV7Coinbase(fees), txns));
    }

    /** Disconnects every block from `pindex` up, as InvalidateBlock does. */
    static void Invalidate(CBlockIndex* pindex)
    {
        {
            LOCK(cs_main);
            CValidationState state;
            BOOST_REQUIRE(InvalidateBlock(state, Params(), pindex));
        }
        CValidationState state;
        BOOST_REQUIRE(ActivateBestChain(state, Params()));
    }

    /** Clears the invalid status of `pindex` and its descendants, and reorganizes. */
    static void Reconsider(CBlockIndex* pindex)
    {
        {
            LOCK(cs_main);
            CValidationState state;
            BOOST_REQUIRE(ReconsiderBlock(state, pindex));
        }
        CValidationState state;
        BOOST_REQUIRE(ActivateBestChain(state, Params()));
    }

    /** Writes the block index and coins to disk, and loads them again, as a restart does. */
    void Reload()
    {
        FlushStateToDisk();
        UnloadBlockIndex();
        {
            LOCK(cs_main);
            delete pcoinsTip;
            pcoinsTip = new CCoinsViewCache(pcoinsdbview);
        }
        BOOST_REQUIRE(LoadBlockIndex());
        BOOST_REQUIRE(chainActive.Tip() != nullptr);
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(nu8_pools_tests, Nu8PoolsSetup)

// case-85 (nu8-28, nu8-54, nu8-62): PQ value moves into the Ironwood pool, and a Sapling spend
// funds PQ outputs. The chain pools take the v7 shielded deltas from the bundle wrappers. (a)
// PQ inputs that fund Orchard outputs break the NU6.3 Orchard rule, as on Zakura at
// b613f680f9. (c) is fz-party's.
//
// The v7 test builder fills these Sapling, Orchard and Ironwood bundles with random proofs
// and signatures; it signs only Sapling outputs (decision sc-6). So this checks each
// block's contextual checks and pool deltas, not its connection.
BOOST_AUTO_TEST_CASE(pq_value_moves_through_shielded_pools)
{
    Fund(nu8Height);
    const auto a = Build(V7Builder({FundCoin(0)}, {}, {fundValue - 3000}, {1000, 1000, 1000}));
    CreateAndProcessBlock({a}, NextV7Coinbase());
    const auto pq = [&](uint32_t n) { return Spent{COutPoint(Txid(a), n), 1000}; };

    // (a) PQ inputs fund Ironwood outputs only; (a') Orchard outputs; (b) a Sapling spend
    // funds a PQ output.
    auto ironwoodBuilder = V7Builder({}, {pq(1), pq(2)}, {}, {});
    ironwoodBuilder->set_ironwood_outputs({std::vector<uint64_t>{1500, 500}.data(), 2}, true);
    const auto ironwood = Build(ironwoodBuilder);
    auto orchardBuilder = V7Builder({}, {pq(3)}, {}, {});
    orchardBuilder->set_orchard(1, -1000);
    const auto orchard = Build(orchardBuilder);
    auto saplingBuilder = V7Builder({}, {}, {}, {1000});
    saplingBuilder->set_sapling(1, 0, 1000);
    const auto sapling = Build(saplingBuilder);

    LOCK(cs_main);
    const auto contextual = [&](const CMutableTransaction& tx) -> std::optional<std::string> {
        CValidationState state;
        const CBlock block = NextBlockWith(NextV7Coinbase(), {tx});
        if (ContextualCheckBlock(block, state, Params(), chainActive.Tip(), true)) return std::nullopt;
        return state.GetRejectReason();
    };
    BOOST_CHECK(!contextual(ironwood).has_value());
    BOOST_CHECK(!contextual(sapling).has_value());
    CHECK_REJECT(contextual(orchard), "bad-tx-orchard-negative-valuebalance", "bad-tx-v7-orchard-negative-valuebalance");

    for (const auto& [tx, sproutDelta, saplingDelta, orchardDelta, ironwoodDelta] :
         std::vector<std::tuple<CMutableTransaction, CAmount, CAmount, CAmount, CAmount>>{
             {ironwood, 0, 0, 0, 2000}, {sapling, 0, -1000, 0, 0}}) {
        const CBlock block = NextBlockWith(NextV7Coinbase(), {tx});
        CBlockIndex index(block);
        index.pprev = chainActive.Tip();
        index.nHeight = chainActive.Height() + 1;
        BOOST_REQUIRE(SetChainPoolValues(Params(), block, &index));
        BOOST_CHECK_EQUAL(index.nSproutValue.value_or(0), sproutDelta);
        BOOST_CHECK_EQUAL(index.nSaplingValue, saplingDelta);
        BOOST_CHECK_EQUAL(index.nOrchardValue, orchardDelta);
        BOOST_CHECK_EQUAL(index.nIronwoodValue, ironwoodDelta);
        BOOST_CHECK_EQUAL(index.nChainIronwoodValue.value(), chainActive.Tip()->nChainIronwoodValue.value() + ironwoodDelta);
    }
}

// case-95 (nu8-114 to nu8-116, nu8-119, nu8-120, nu8-137, nu8-138): a v7 transaction's ZIP 233
// amount leaves every chain value pool and raises the NSM value balance. (d) A positive NSM
// delta and (e) deltas that cannot balance are invalid. (f) A payment to an address is an
// ordinary output with no NSM credit. Zakura: `[Zv7t]:263`, `[Zv7cb]:692`.
BOOST_AUTO_TEST_CASE(nsm_removal_by_a_transaction)
{
    Fund(nu8Height);
    const CAmount v = fundValue;
    const CAmount fee = 1000;

    // (d) An NSM delta of +1, with the other deltas balanced around it.
    auto plusOne = V7Builder({FundCoin(0)}, {}, {v - fee + 1}, {});
    plusOne->set_fee(fee);
    plusOne->set_delta(6, 1);
    CHECK_REJECT(Reject({Build(plusOne)}, fee), "bad-tx-v7-nsm-delta-positive");
    // (e) A removal of the inputs plus one zatoshi.
    CHECK_REJECT(Reject({V7Spend(FundCoin(0), {}, 0, v + 1)}, 0), "bad-tx-v7-unbalanced");

    // (a) no removal; (b) a removal of 1; (c) a removal of everything left after the fee,
    // with no outputs; (f) an ordinary output to a P2PKH address.
    const auto none = V7Spend(FundCoin(0), {v - fee}, fee);
    const auto one = V7Spend(FundCoin(1), {v - fee - 1}, fee, 1);
    const auto all = V7Spend(FundCoin(2), {}, fee, v - fee);
    auto toAddress = V7Builder({FundCoin(3)}, {}, {}, {});
    const CScript p2pkh = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x5a))));
    const auto p2pkhBytes = ToBytes(p2pkh);
    toAddress->add_legacy_output(FundCoin(3).value - fee, {p2pkhBytes.data(), p2pkhBytes.size()});
    toAddress->set_fee(fee);
    const auto f = Build(toAddress);
    BOOST_REQUIRE_EQUAL(CTransaction(all).GetV7().GetShape().nsm_delta, -(v - fee));

    const Pools before = Pools::Tip();
    const CAmount fees = 4 * fee;
    const CAmount removed = 1 + (v - fee);
    const CBlock block = CreateAndProcessBlock({none, one, all, f}, NextV7Coinbase(fees));
    const Pools after = Pools::Tip();
    const CAmount subsidy = Params().GetConsensus().GetBlockSubsidy(nu8Height + 1);
    const CAmount burned = fees * 6 / 10;

    BOOST_CHECK_EQUAL(after.nsm - before.nsm, burned + removed);
    BOOST_CHECK_EQUAL(after.total - before.total, subsidy - burned - removed);
    // Only the transparent pool changes on this chain, so it carries the whole change.
    BOOST_CHECK_EQUAL(after.transparent - before.transparent, after.total - before.total);
    BOOST_CHECK(!HaveCoin(FundCoin(2).prevout));
    BOOST_CHECK(HaveCoin(COutPoint(Txid(f), 0)));
    BOOST_CHECK(HaveCoin(COutPoint(Txid(one), 0)));
    BOOST_CHECK_EQUAL(block.vtx[0].GetValueOut(), subsidy + fees - burned);

    // Through the mempool: the entry's fee leaves out the removal, so the miner claims
    // only the fee.
    const CAmount mempoolFee = 10000;
    const Spent change{COutPoint(Txid(none), 0), v - fee};
    const auto viaMempool = V7Spend(change, {change.value - mempoolFee - 500}, mempoolFee, 500);
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(
            AcceptToMemoryPool(Params(), mempool, state, CTransaction(viaMempool), false, nullptr),
            state.GetRejectReason());
        CTxMemPool::txiter it = mempool.mapTx.find(Txid(viaMempool));
        BOOST_REQUIRE(it != mempool.mapTx.end());
        BOOST_CHECK_EQUAL(it->GetFee(), mempoolFee);
    }
    const Pools beforeMempool = Pools::Tip();
    const CBlock mined = MineBlock();
    BOOST_REQUIRE_EQUAL(mined.vtx.size(), 2u);
    BOOST_CHECK_EQUAL(Pools::Tip().nsm - beforeMempool.nsm, mempoolFee * 6 / 10 + 500);
}

// case-97 (nu8-117, nu8-118, nu8-318): a v7 coinbase removes k from circulation, with its
// outputs lowered to balance: k = 1, and k = the miner's whole share. The NSM value balance
// rises by k. Zakura: `v7_coinbase_may_remove_value_from_circulation`.
BOOST_AUTO_TEST_CASE(nsm_removal_by_a_v7_coinbase)
{
    MineTo(nu8Height);
    for (bool whole : {false, true}) {
        auto spec = NextV7CoinbaseSpec(0);
        spec.zip233Amount = whole ? spec.blockSubsidy : 1;
        const Pools before = Pools::Tip();
        const CBlock block = CreateAndProcessBlock({}, V7Coinbase(spec, coinbaseScript));
        const Pools after = Pools::Tip();
        BOOST_CHECK_EQUAL(block.vtx[0].GetValueOut(), spec.blockSubsidy - spec.zip233Amount);
        BOOST_CHECK_EQUAL(after.nsm - before.nsm, spec.zip233Amount);
        BOOST_CHECK_EQUAL(after.total - before.total, spec.blockSubsidy - spec.zip233Amount);
        BOOST_CHECK_EQUAL(after.transparent - before.transparent, spec.blockSubsidy - spec.zip233Amount);
    }
}

// case-98 (nu8-110, nu8-116, nu8-117, nu8-322): across NU8, each block's NSM change is the
// halving subsidy less the change in the seven chain value pools, with fees (ZIP 235),
// transaction and coinbase removals (ZIP 233), and FDLDF deposits (ZIP 1018) in play.
// FDLDF deposits stay in the chain supply. Zakura: `nsm_value_balance.rs:34, 117`.
BOOST_AUTO_TEST_CASE(nsm_balance_across_a_block)
{
    ScopedFundingStream fdldf(Consensus::FS_FDLDF_H3, nu8Height, nu8Height + 20, "FDLDF_POOL");
    Fund(nu8Height - 2);
    const auto& consensus = Params().GetConsensus();
    const CAmount fee = 10001;

    auto check = [&](const Pools& before, CAmount expectedIncrease) {
        const Pools after = Pools::Tip();
        const int height = chainActive.Height();
        const CAmount halving = consensus.GetBlockSubsidy(height);
        BOOST_CHECK_EQUAL(after.nsm - before.nsm, expectedIncrease);
        BOOST_CHECK_EQUAL(after.nsm - before.nsm, halving - (after.total - before.total));
        BOOST_CHECK(after.nsm >= 0);
        const CAmount deposit = height >= nu8Height ? halving * 8 / 100 : 0;
        BOOST_CHECK_EQUAL(after.fdldf - before.fdldf, deposit);
    };

    // H - 1: a pre-v7 fee, which a pre-v7 coinbase collects.
    Pools before = Pools::Tip();
    auto coinbase = TemplateCoinbase();
    coinbase.vout[0].nValue += consensus.MinerFeeShare(nu8Height - 1, fee);
    CreateAndProcessBlock({FeeTransaction(2, fee)}, coinbase);
    check(before, fee * 6 / 10);

    // H: a pre-v7 fee, a v7 removal, and a v7 coinbase removal, with the first FDLDF deposit.
    before = Pools::Tip();
    const auto pre = FeeTransaction(3, fee);
    const auto removal = V7Spend(FundCoin(0), {fundValue - fee - 777}, fee, 777);
    auto spec = NextV7CoinbaseSpec(2 * fee);
    spec.zip233Amount = 33;
    BOOST_REQUIRE_EQUAL(spec.deposits.size(), 1u);
    BOOST_CHECK_EQUAL(spec.deposits[0].first, Consensus::Lockbox::FDLDF_POOL);
    CreateAndProcessBlock({pre, removal}, V7Coinbase(spec, coinbaseScript));
    check(before, 2 * fee * 6 / 10 + 777 + 33);

    // H + 1: only the FDLDF deposit.
    before = Pools::Tip();
    CreateAndProcessBlock({}, NextV7Coinbase());
    check(before, 0);
}

// case-109 (nu8-56, nu8-134, nu8-318): with the grants stream redirected to the FDLDF lockbox
// from A = H, a v6 coinbase at A + 1 that (a) omits the grants output is valid, since the
// FDLDF deposit counts in its total output; (b) one that still pays it exceeds the exact
// total. Before A the grants output is required. Zakura: `[Zbt]:2377, 2422`.
BOOST_AUTO_TEST_CASE(pre_v7_coinbase_counts_the_fdldf_deposit)
{
    const int A = nu8Height;
    const std::string address = KeyIO(Params()).EncodeDestination(CScriptID(OpTrue()));
    ScopedFundingStream grants(Consensus::FS_FPF_ZCG_H3, 2, A, address);
    ScopedFundingStream fdldf(Consensus::FS_FDLDF_H3, A, A + 20, "FDLDF_POOL");
    const auto& consensus = Params().GetConsensus();
    MineTo(A - 2);

    // At A - 1 the grants output is required.
    {
        auto coinbase = TemplateCoinbase();
        const CAmount grantsValue = consensus.GetBlockSubsidy(A - 1) * 8 / 100;
        BOOST_REQUIRE_EQUAL(coinbase.vout.size(), 2u);
        BOOST_REQUIRE(coinbase.vout[1].scriptPubKey == P2shOpTrue());
        BOOST_REQUIRE_EQUAL(coinbase.vout[1].nValue, grantsValue);
        coinbase.vout.pop_back();
        coinbase.vout[0].nValue += grantsValue;
        CHECK_REJECT(RejectAtTip(NextBlockWith(coinbase, {})), "cb-funding-stream-missing");
    }
    MineTo(A);
    BOOST_CHECK_EQUAL(chainActive.Tip()->nFdldfValue, consensus.GetBlockSubsidy(A) * 8 / 100);

    // At A + 1, the template coinbase pays no grants output.
    auto coinbase = TemplateCoinbase();
    MakeV6(coinbase);
    BOOST_REQUIRE_EQUAL(coinbase.vout.size(), 1u);
    const CAmount deposit = consensus.GetBlockSubsidy(A + 1) * 8 / 100;
    BOOST_CHECK_EQUAL(coinbase.vout[0].nValue, consensus.GetBlockSubsidy(A + 1) - deposit);
    // (b) It also pays the grants share to the old address.
    auto both = coinbase;
    both.vout.emplace_back(deposit, P2shOpTrue());
    CHECK_REJECT(RejectAtTip(NextBlockWith(both, {})), "bad-cb-amount");
    // (a)
    CreateAndProcessBlock({}, coinbase);
    BOOST_CHECK_EQUAL(chainActive.Tip()->nFdldfValue, deposit);
    BOOST_CHECK_EQUAL(chainActive.Tip()->nLockboxValue, 0);
}

// case-110 (nu8-54, nu8-135, nu8-136, nu8-320): the FDLDF chain value pool grows by each
// deposit and never shrinks. It counts in the chain supply, not in the NSM value balance.
// No transaction format can draw from it. Zakura: `value_balance/tests.rs:170`.
BOOST_AUTO_TEST_CASE(fdldf_pool_tracks_deposits)
{
    const int A = nu8Height;
    ScopedFundingStream fdldf(Consensus::FS_FDLDF_H3, A, A + 15, "FDLDF_POOL");
    const auto& consensus = Params().GetConsensus();
    MineTo(A - 1);
    BOOST_CHECK_EQUAL(Pools::Tip().fdldf, 0);

    CAmount expected = 0;
    for (int height = A; height <= A + 20; height++) {
        const Pools before = Pools::Tip();
        // Alternate v7 and pre-v7 coinbases.
        if (height % 2 == 0) {
            CreateAndProcessBlock({}, NextV7Coinbase());
        } else {
            MineBlock();
        }
        const CAmount deposit = height < A + 15 ? consensus.GetBlockSubsidy(height) * 8 / 100 : 0;
        expected += deposit;
        const Pools after = Pools::Tip();
        BOOST_CHECK_EQUAL(chainActive.Tip()->nFdldfValue, deposit);
        BOOST_CHECK_EQUAL(after.fdldf, expected);
        BOOST_CHECK(after.fdldf >= before.fdldf);
        BOOST_CHECK_EQUAL(after.lockbox, before.lockbox);
        BOOST_CHECK_EQUAL(after.nsm, before.nsm);
        BOOST_CHECK_EQUAL(after.total - before.total, consensus.GetBlockSubsidy(height));
        BOOST_CHECK_EQUAL(after.transparent - before.transparent, consensus.GetBlockSubsidy(height) - deposit);
    }
    BOOST_CHECK(expected > 0);

    // getblock and getblockchaininfo report the pool under the id "fdldf", as Zakura does.
    auto fdldfPool = [](const UniValue& result) {
        const UniValue& pools = find_value(result, "valuePools");
        for (size_t i = 0; i < pools.size(); i++) {
            if (find_value(pools[i], "id").get_str() == "fdldf") return pools[i];
        }
        BOOST_FAIL("no fdldf value pool");
        return UniValue();
    };
    const CBlockIndex* last = chainActive[A + 14];
    const UniValue block = fdldfPool(CallRPC("getblock " + last->GetBlockHash().GetHex() + " 1"));
    BOOST_CHECK_EQUAL(find_value(block, "chainValueZat").get_int64(), last->nChainFdldfValue.value());
    BOOST_CHECK_EQUAL(find_value(block, "valueDeltaZat").get_int64(), consensus.GetBlockSubsidy(A + 14) * 8 / 100);
    const UniValue tip = fdldfPool(CallRPC("getblockchaininfo"));
    BOOST_CHECK_EQUAL(find_value(tip, "chainValueZat").get_int64(), expected);
}

// case-133 (nu8-8, nu8-143, nu8-177): chain A holds H - 1, H and H + 1, with a PQ coin, an
// NSM removal and FDLDF deposits. Disconnecting back to H - 1 undoes the NU8 state; back
// to H - 2, A's v7 transaction is no longer valid at the next height and leaves the
// mempool. Chain B, forked at H - 2 and longer, keeps only its own NU8 state.
// Zakura: `[Zt]:389, 2418`.
BOOST_AUTO_TEST_CASE(reorg_across_nu8_undoes_nu8_state)
{
    ScopedFundingStream fdldf(Consensus::FS_FDLDF_H3, nu8Height, nu8Height + 40, "FDLDF_POOL");
    const auto& consensus = Params().GetConsensus();
    Fund(nu8Height - 2);
    const Pools fork = Pools::Tip();

    // Chain A.
    MineBlock();
    CBlockIndex* aHMinus1 = chainActive.Tip();
    const Pools atHMinus1 = Pools::Tip();
    const CAmount fee = 1000;
    auto aBuilder = V7Builder({FundCoin(0)}, {}, {}, {fundValue - fee - 100});
    aBuilder->set_fee(fee);
    aBuilder->set_zip233_amount(100);
    const auto a = Build(aBuilder);
    const COutPoint pqCoin(Txid(a), 0);
    CreateAndProcessBlock({a}, NextV7Coinbase(fee));
    CBlockIndex* aH = chainActive.Tip();
    CreateAndProcessBlock({}, NextV7Coinbase());
    CBlockIndex* aTip = chainActive.Tip();
    BOOST_REQUIRE(HaveCoin(pqCoin));
    BOOST_CHECK(Pools::Tip().fdldf > 0);

    // Back to H - 1 only: no NU8 block is left.
    Invalidate(aH);
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height - 1);
    BOOST_CHECK_EQUAL(Pools::Tip(), atHMinus1);
    BOOST_CHECK_EQUAL(Pools::Tip().fdldf, 0);
    BOOST_CHECK(!HaveCoin(pqCoin));
    BOOST_CHECK(HaveCoin(FundCoin(0).prevout));
    Reconsider(aH);
    BOOST_REQUIRE(chainActive.Tip() == aTip);

    // Back to H - 2: A's v7 transaction is invalid at H - 1 and leaves the mempool.
    Invalidate(aHMinus1);
    BOOST_CHECK_EQUAL(Pools::Tip(), fork);
    BOOST_CHECK(!HaveCoin(pqCoin));
    BOOST_CHECK(!mempool.exists(Txid(a)));
    CHECK_REJECT(RejectAtTip(NextBlockWith(TemplateCoinbase(), {a})), "bad-tx-v7-before-nu8");

    // Chain B: H - 1 to H + 2, with its own removal at H. Its H - 1 block has another
    // coinbase script, so that it differs from A's.
    auto bCoinbase = TemplateCoinbase();
    bCoinbase.vin[0].scriptSig << OP_1;
    CreateAndProcessBlock({}, bCoinbase);
    BOOST_REQUIRE(chainActive.Tip() != aHMinus1);
    const auto b = V7Spend(FundCoin(1), {fundValue - fee - 5}, fee, 5);
    CreateAndProcessBlock({b}, NextV7Coinbase(fee));
    CreateAndProcessBlock({}, NextV7Coinbase());
    CreateAndProcessBlock({}, NextV7Coinbase());
    CBlockIndex* bTip = chainActive.Tip();
    // A is valid again, but shorter than B.
    Reconsider(aHMinus1);
    BOOST_REQUIRE(chainActive.Tip() == bTip);

    CAmount deposits = 0;
    for (int height = nu8Height; height <= nu8Height + 2; height++) {
        deposits += consensus.GetBlockSubsidy(height) * 8 / 100;
    }
    const Pools bPools = Pools::Tip();
    BOOST_CHECK_EQUAL(bPools.fdldf, deposits);
    BOOST_CHECK_EQUAL(bPools.nsm - fork.nsm, fee * 6 / 10 + 5);
    BOOST_CHECK(!HaveCoin(pqCoin));
    BOOST_CHECK(HaveCoin(FundCoin(0).prevout));
    BOOST_CHECK(!HaveCoin(FundCoin(1).prevout));
}

// case-135 (nu8-54, nu8-116, nu8-135): a two-block reorg at H + 5 whose dropped blocks hold
// v7 removals, a coinbase removal and FDLDF deposits returns every pool, the NSM value
// balance and the FDLDF pool to the fork point, and reconnecting restores them. A Sapling
// withdrawal needs a signed Sapling spend, which the v7 test builder cannot make (see
// case-85). Zakura: `[Zt]:389`.
BOOST_AUTO_TEST_CASE(undo_restores_nsm_fdldf_and_pools)
{
    ScopedFundingStream fdldf(Consensus::FS_FDLDF_H3, nu8Height, nu8Height + 40, "FDLDF_POOL");
    Fund(nu8Height + 3);
    const Pools fork = Pools::Tip();
    const CAmount fee = 1000;

    CreateAndProcessBlock({V7Spend(FundCoin(0), {fundValue - fee - 300}, fee, 300)}, NextV7Coinbase(fee));
    CBlockIndex* dropped = chainActive.Tip();
    auto spec = NextV7CoinbaseSpec(fee);
    spec.zip233Amount = 7;
    CreateAndProcessBlock({V7Spend(FundCoin(1), {}, fee, fundValue - fee)}, V7Coinbase(spec, coinbaseScript));
    BOOST_REQUIRE_EQUAL(chainActive.Height(), nu8Height + 5);
    const Pools after = Pools::Tip();
    BOOST_CHECK(after.fdldf > fork.fdldf);
    BOOST_CHECK_EQUAL(after.nsm - fork.nsm, 2 * (fee * 6 / 10) + 300 + (fundValue - fee) + 7);

    Invalidate(dropped);
    BOOST_CHECK_EQUAL(Pools::Tip(), fork);
    BOOST_CHECK(HaveCoin(FundCoin(0).prevout));
    BOOST_CHECK(HaveCoin(FundCoin(1).prevout));

    Reconsider(dropped);
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height + 5);
    BOOST_CHECK_EQUAL(Pools::Tip(), after);
}

// case-103 (nu8-43, nu8-132): once reissuance starts, the funding streams take their shares of
// the block subsidy with the reissuance bonus. The miner pays them, ConnectBlock checks the
// stream outputs and replaces the lockbox deposits, and a restart keeps them.
// Zakura: `funding_streams_round_once_over_the_reissuance_bonus`.
BOOST_AUTO_TEST_CASE(streams_over_the_bonus_connect_and_reload)
{
    // NU7 with NU8 at H, so the configured balance applies after H - 1; reissuance at R.
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU7, nu8Height);
    const int R = nu8Height + 1;
    ScopedReissuance reissuance(1000000000000, R);
    const std::string address = KeyIO(Params()).EncodeDestination(CScriptID(OpTrue()));
    ScopedFundingStream deferred(Consensus::FS_DEFERRED, 2, R + 10, "DEFERRED_POOL");
    ScopedFundingStream grants(Consensus::FS_FPF_ZCG_H3, 2, R + 10, address);
    ScopedFundingStream fdldf(Consensus::FS_FDLDF_H3, nu8Height, R + 10, "FDLDF_POOL");
    const auto& consensus = Params().GetConsensus();
    MineTo(R - 1);

    auto subsidyAt = [&](int height) {
        return consensus.GetBlockSubsidy(height) +
               consensus.AdditionalBlockSubsidy(height, chainActive.Tip()->nChainNSMValueBalance.value());
    };

    const CAmount subsidyR = subsidyAt(R);
    BOOST_REQUIRE(subsidyR > consensus.GetBlockSubsidy(R));

    // getblocksubsidy values each stream over the subsidy plus the bonus, as ConnectBlock does.
    {
        const UniValue rpc = CallRPC(strprintf("getblocksubsidy %d", R));
        const UniValue& grantsStream = find_value(rpc, "fundingstreams")[0];
        const UniValue& lockboxStreams = find_value(rpc, "lockboxstreams");
        BOOST_REQUIRE_EQUAL(lockboxStreams.size(), 2u);
        BOOST_CHECK_EQUAL(find_value(grantsStream, "valueZat").get_int64(), subsidyR * 8 / 100);
        BOOST_CHECK_EQUAL(find_value(lockboxStreams[0], "valueZat").get_int64(), subsidyR * 12 / 100);
        BOOST_CHECK_EQUAL(find_value(lockboxStreams[1], "valueZat").get_int64(), subsidyR * 8 / 100);
        BOOST_CHECK_EQUAL(AmountFromValue(find_value(rpc, "totalblocksubsidy")), subsidyR);
        BOOST_CHECK_EQUAL(AmountFromValue(find_value(rpc, "miner")),
                          subsidyR - 2 * (subsidyR * 8 / 100) - subsidyR * 12 / 100);
    }

    // R: the miner's pre-v7 coinbase. A coinbase that pays the grants share of the halving
    // subsidy alone misses the stream output.
    {
        auto halvingOnly = TemplateCoinbase();
        BOOST_REQUIRE_EQUAL(halvingOnly.vout.size(), 2u);
        BOOST_CHECK_EQUAL(halvingOnly.vout[1].nValue, subsidyR * 8 / 100);
        const CAmount shortfall = halvingOnly.vout[1].nValue - consensus.GetBlockSubsidy(R) * 8 / 100;
        BOOST_REQUIRE(shortfall > 0);
        halvingOnly.vout[1].nValue -= shortfall;
        halvingOnly.vout[0].nValue += shortfall;
        CHECK_REJECT(RejectAtTip(NextBlockWith(halvingOnly, {})), "cb-funding-stream-missing");
    }
    MineBlock();
    BOOST_CHECK_EQUAL(chainActive.Tip()->nLockboxValue, subsidyR * 12 / 100);
    BOOST_CHECK_EQUAL(chainActive.Tip()->nFdldfValue, subsidyR * 8 / 100);

    // R + 1: a v7 coinbase. Deposits from the halving subsidy alone do not match.
    const CAmount subsidyR1 = subsidyAt(R + 1);
    auto halvingDeposits = NextV7CoinbaseSpec(0);
    BOOST_REQUIRE_EQUAL(halvingDeposits.blockSubsidy, subsidyR1);
    halvingDeposits.deposits = {{0, consensus.GetBlockSubsidy(R + 1) * 12 / 100},
                                {1, consensus.GetBlockSubsidy(R + 1) * 8 / 100}};
    CHECK_REJECT(RejectAtTip(NextBlockWith(V7Coinbase(halvingDeposits, coinbaseScript), {})),
                 "bad-cb-v7-lockbox-mismatch");
    CreateAndProcessBlock({}, NextV7Coinbase());
    BOOST_CHECK_EQUAL(chainActive.Tip()->nLockboxValue, subsidyR1 * 12 / 100);
    BOOST_CHECK_EQUAL(chainActive.Tip()->nFdldfValue, subsidyR1 * 8 / 100);

    // A restart keeps the deposits and the pools, and reconnecting the tip recomputes them.
    std::vector<std::pair<uint256, Pools>> pools;
    for (int height = R - 2; height <= R + 1; height++) {
        pools.emplace_back(chainActive[height]->GetBlockHash(), Pools::At(chainActive[height]));
    }
    Reload();
    for (const auto& [hash, expected] : pools) {
        BOOST_CHECK_EQUAL(Pools::At(mapBlockIndex.at(hash)), expected);
    }
    BOOST_CHECK_EQUAL(chainActive.Tip()->nFdldfValue, subsidyR1 * 8 / 100);
    CBlockIndex* tip = chainActive.Tip();
    Invalidate(tip);
    Reconsider(tip);
    BOOST_CHECK(chainActive.Tip() == tip);
    BOOST_CHECK_EQUAL(Pools::Tip(), pools.back().second);
}

// Lane test: a restart reloads nFdldfValue from the block index and accumulates the FDLDF
// chain value again.
BOOST_AUTO_TEST_CASE(fdldf_pool_reloads)
{
    ScopedFundingStream fdldf(Consensus::FS_FDLDF_H3, nu8Height, nu8Height + 40, "FDLDF_POOL");
    MineTo(nu8Height + 2);
    const uint256 tipHash = chainActive.Tip()->GetBlockHash();
    const Pools before = Pools::Tip();
    BOOST_REQUIRE(before.fdldf > 0);
    Reload();
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == tipHash);
    BOOST_CHECK_EQUAL(Pools::Tip(), before);
}

// Lane test: a block index entry written before FDLDF_DATA_VERSION, which has no FDLDF
// field, loads with nFdldfValue = 0; one written now keeps it.
BOOST_AUTO_TEST_CASE(pre_fdldf_block_index_loads)
{
    MineTo(2);
    CBlock block;
    BOOST_REQUIRE(ReadBlockFromDisk(block, chainActive.Tip(), Params().GetConsensus()));
    CBlockIndex index = *chainActive.Tip();
    index.nLockboxValue = 1234;
    index.nIronwoodValue = 5678;
    index.nFdldfValue = 910;

    CDataStream current(SER_DISK, CLIENT_VERSION);
    current << CDiskBlockIndex(&index, [&]() { return block.nSolution; });
    CDiskBlockIndex reread;
    {
        CDataStream copy(current);
        copy >> reread;
    }
    BOOST_CHECK_EQUAL(reread.nFdldfValue, 910);
    BOOST_CHECK_EQUAL(reread.nIronwoodValue, 5678);

    // The old entry: the previous data version, without the trailing FDLDF field. An entry
    // records the client version that wrote it, and at least FDLDF_DATA_VERSION.
    CDataStream version(SER_DISK, CLIENT_VERSION);
    int written = std::max(CLIENT_VERSION, FDLDF_DATA_VERSION);
    version << VARINT(written);
    const std::string bytes = current.str();
    BOOST_REQUIRE(bytes.compare(0, version.size(), version.str()) == 0);
    CDataStream old(SER_DISK, CLIENT_VERSION);
    int previous = IRONWOOD_DATA_VERSION;
    old << VARINT(previous);
    const std::string rest = bytes.substr(version.size(), bytes.size() - version.size() - sizeof(int64_t));
    old.write(rest.data(), rest.size());

    CDiskBlockIndex loaded;
    old >> loaded;
    BOOST_CHECK(old.empty());
    BOOST_CHECK_EQUAL(loaded.nFdldfValue, 0);
    BOOST_CHECK_EQUAL(loaded.nLockboxValue, 1234);
    BOOST_CHECK_EQUAL(loaded.nIronwoodValue, 5678);
    BOOST_CHECK(loaded.GetBlockHash() == block.GetHash());
}

// getblocksubsidy sorts lockboxstreams by ZIP 248 lockboxId even when a custom regtest
// configuration assigns FDLDF_POOL (ID 1) to a lower stream index than DEFERRED_POOL (ID 0).
BOOST_AUTO_TEST_CASE(getblocksubsidy_sorts_lockboxstreams_by_lockbox_id)
{
    ScopedFundingStream lowerIndexFdldf(Consensus::FS_DEFERRED, nu8Height, nu8Height + 20, "FDLDF_POOL");
    ScopedFundingStream higherIndexDeferred(Consensus::FS_CCF_H3, nu8Height, nu8Height + 20, "DEFERRED_POOL");
    MineTo(nu8Height);

    const UniValue rpc = CallRPC(strprintf("getblocksubsidy %d", nu8Height));
    const UniValue& lockboxStreams = find_value(rpc, "lockboxstreams");
    BOOST_REQUIRE_EQUAL(lockboxStreams.size(), 2u);
    BOOST_CHECK_EQUAL(
        find_value(lockboxStreams[0], "recipient").get_str(),
        Consensus::FundingStreamInfo[Consensus::FS_CCF_H3].recipient);
    BOOST_CHECK_EQUAL(
        find_value(lockboxStreams[1], "recipient").get_str(),
        Consensus::FundingStreamInfo[Consensus::FS_DEFERRED].recipient);
}

// CheckRecomputedPoolDeltas verifies persisted lockbox and FDLDF deltas over the
// reissuance-inclusive subsidy for consensus-valid blocks at reissuance heights, while
// skipping unconnected or failed blocks whose persisted deltas may still be halving-only.
BOOST_AUTO_TEST_CASE(check_recomputed_pool_deltas_at_reissuance_height)
{
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU7, nu8Height);
    const int R = nu8Height + 1;
    ScopedReissuance reissuance(1000000000000, R);
    ScopedFundingStream deferred(Consensus::FS_DEFERRED, 2, R + 10, "DEFERRED_POOL");
    ScopedFundingStream fdldf(Consensus::FS_FDLDF_H3, nu8Height, R + 10, "FDLDF_POOL");
    const auto& consensus = Params().GetConsensus();
    MineTo(R - 1);

    CreateAndProcessBlock({}, NextV7Coinbase());
    CreateAndProcessBlock({}, NextV7Coinbase());

    LOCK(cs_main);
    const CBlockIndex* tip = chainActive.Tip();
    BOOST_REQUIRE_EQUAL(tip->nHeight, R + 1);
    BOOST_REQUIRE(tip->IsValid(BLOCK_VALID_CONSENSUS));
    BOOST_REQUIRE(tip->pprev && tip->pprev->nChainNSMValueBalance.has_value());

    const CAmount halvingLockbox = consensus.GetBlockSubsidy(R + 1) * 12 / 100;
    const CAmount halvingFdldf = consensus.GetBlockSubsidy(R + 1) * 8 / 100;
    BOOST_REQUIRE(tip->nLockboxValue > halvingLockbox);
    BOOST_REQUIRE(tip->nFdldfValue > halvingFdldf);

    // Valid connected block passes.
    BOOST_CHECK(CheckRecomputedPoolDeltas(tip, Params(), false));

    // Corrupted nLockboxValue (halving-only or off-by-one) fails.
    {
        CBlockIndex corrupted = *tip;
        corrupted.nLockboxValue = halvingLockbox;
        BOOST_CHECK(!CheckRecomputedPoolDeltas(&corrupted, Params(), false));
        corrupted.nLockboxValue = tip->nLockboxValue + 1;
        BOOST_CHECK(!CheckRecomputedPoolDeltas(&corrupted, Params(), false));
    }

    // Corrupted nFdldfValue (halving-only, off-by-one, or negative) fails.
    {
        CBlockIndex corrupted = *tip;
        corrupted.nFdldfValue = halvingFdldf;
        BOOST_CHECK(!CheckRecomputedPoolDeltas(&corrupted, Params(), false));
        corrupted.nFdldfValue = tip->nFdldfValue + 1;
        BOOST_CHECK(!CheckRecomputedPoolDeltas(&corrupted, Params(), false));
        corrupted.nFdldfValue = -1;
        BOOST_CHECK(!CheckRecomputedPoolDeltas(&corrupted, Params(), false));
    }

    // Unconnected block with halving-only lockbox deltas is skipped and passes.
    {
        CBlockIndex unconnected = *tip;
        unconnected.nStatus = (unconnected.nStatus & ~BLOCK_VALID_MASK) | BLOCK_PARTIALLY_VALID_TRANSACTIONS;
        unconnected.nLockboxValue = halvingLockbox;
        unconnected.nFdldfValue = halvingFdldf;
        BOOST_CHECK(CheckRecomputedPoolDeltas(&unconnected, Params(), false));
    }

    // Failed block is skipped and passes.
    {
        CBlockIndex failed = *tip;
        failed.nStatus |= BLOCK_FAILED_VALID;
        failed.nLockboxValue = 0;
        failed.nFdldfValue = 0;
        BOOST_CHECK(CheckRecomputedPoolDeltas(&failed, Params(), false));
    }
}

// A multi-block sidechain at reissuance heights R, R + 1 accepted while another chain is
// active initially stores halving-only lockbox deltas; reorganizing onto it updates every
// block's per-block deltas and propagates re-accumulated chain pool totals cleanly.
BOOST_AUTO_TEST_CASE(reissuance_multi_block_sidechain_reorg)
{
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU7, nu8Height);
    const int R = nu8Height + 1;
    ScopedReissuance reissuance(1000000000000, R);
    ScopedFundingStream deferred(Consensus::FS_DEFERRED, 2, R + 10, "DEFERRED_POOL");
    ScopedFundingStream fdldf(Consensus::FS_FDLDF_H3, nu8Height, R + 10, "FDLDF_POOL");
    const auto& consensus = Params().GetConsensus();
    MineTo(R - 1);

    CBlockIndex* forkTip = chainActive.Tip();
    const Pools forkPools = Pools::Tip();
    const uint32_t branchId = CurrentEpochBranchId(R, consensus);

    // Pre-build sidechain B (heights R, R + 1, R + 2) off forkTip without processing it yet.
    // Give bR a ZIP 233 coinbase removal so Chain B's NSM balance (and therefore bR1/bR2's
    // reissuance bonus and lockbox deposits) diverges from Chain A's.
    std::vector<CBlock> sideBlocks;
    std::vector<CAmount> sideSubsidies;
    CAmount nsmB = forkPools.nsm;
    {
        LOCK(cs_main);
        CCoinsViewCache scratchView(pcoinsTip);
        const std::array<CAmount, 3> removals = {100000000, 0, 0};

        for (int i = 0; i < 3; i++) {
            const int height = R + i;
            const CAmount halving = consensus.GetBlockSubsidy(height);
            const CAmount bonus = consensus.AdditionalBlockSubsidy(height, nsmB);
            const CAmount subsidy = halving + bonus;
            BOOST_REQUIRE(bonus > 0);
            sideSubsidies.push_back(subsidy);

            V7CoinbaseSpec spec;
            spec.blockHeight = height;
            spec.blockSubsidy = subsidy;
            spec.deposits = GetV7CoinbaseIssuance(consensus, height, subsidy, 0).lockboxDeposits;
            spec.zip233Amount = removals[i];
            const CMutableTransaction cb = V7Coinbase(spec, coinbaseScript);

            CBlock blk;
            if (i == 0) {
                blk = NextBlockWith(cb, {});
            } else {
                const CBlock& prev = sideBlocks.back();
                blk.nVersion = prev.nVersion;
                blk.hashPrevBlock = prev.GetHash();
                blk.nTime = prev.nTime + 1;
                blk.nBits = prev.nBits;
                blk.vtx.push_back(cb);
                blk.hashMerkleRoot = BlockMerkleRoot(blk);
                blk.hashBlockCommitments = DeriveBlockCommitmentsHash(
                    scratchView.GetHistoryRoot(branchId), blk.BuildAuthDataMerkleTree());
                Solve(blk);
            }

            CBlockIndex tmpIdx(blk);
            scratchView.PushHistoryNode(branchId, libzcash::NewV3Leaf(
                blk.GetHash(),
                blk.nTime,
                blk.nBits,
                forkTip->hashFinalSaplingRoot,
                forkTip->hashFinalOrchardRoot,
                forkTip->hashFinalIronwoodRoot,
                ArithToUint256(GetBlockProof(tmpIdx)),
                height,
                0, 0, 0));

            sideBlocks.push_back(blk);
            nsmB = nsmB - bonus + removals[i];
        }
    }

    // Mine Chain A (heights R, R + 1) onto the active chain.
    CreateAndProcessBlock({}, NextV7Coinbase());
    CreateAndProcessBlock({}, NextV7Coinbase());
    CBlockIndex* aTip = chainActive.Tip();
    BOOST_REQUIRE_EQUAL(aTip->nHeight, R + 1);

    // Feed Chain B's first two blocks (R, R + 1): equal work to Chain A, so they are
    // accepted as an unconnected sidechain with halving-only lockbox deltas.
    for (int i = 0; i < 2; i++) {
        CValidationState state;
        ProcessNewBlock(state, Params(), NULL, &sideBlocks[i], true, NULL);
    }
    BOOST_REQUIRE(chainActive.Tip() == aTip);

    {
        LOCK(cs_main);
        CAmount halvingLockboxSum = forkPools.lockbox;
        CAmount halvingFdldfSum = forkPools.fdldf;
        for (int i = 0; i < 2; i++) {
            CBlockIndex* pindex = mapBlockIndex.at(sideBlocks[i].GetHash());
            const CAmount halving = consensus.GetBlockSubsidy(R + i);
            const CAmount hLockbox = halving * 12 / 100;
            const CAmount hFdldf = halving * 8 / 100;
            halvingLockboxSum += hLockbox;
            halvingFdldfSum += hFdldf;

            BOOST_CHECK(!pindex->IsValid(BLOCK_VALID_CONSENSUS));
            BOOST_CHECK_EQUAL(pindex->nLockboxValue, hLockbox);
            BOOST_CHECK_EQUAL(pindex->nFdldfValue, hFdldf);
            BOOST_CHECK_EQUAL(pindex->nChainLockboxValue.value(), halvingLockboxSum);
            BOOST_CHECK_EQUAL(pindex->nChainFdldfValue.value(), halvingFdldfSum);
            BOOST_CHECK(CheckRecomputedPoolDeltas(pindex, Params(), false));
        }
    }

    // Feed Chain B's third block (R + 2) to trigger a reorg onto Chain B.
    {
        CValidationState state;
        ProcessNewBlock(state, Params(), NULL, &sideBlocks[2], true, NULL);
    }
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == sideBlocks[2].GetHash());
    BOOST_REQUIRE_EQUAL(chainActive.Height(), R + 2);

    std::vector<std::pair<uint256, Pools>> expectedPools;
    {
        LOCK(cs_main);
        CAmount expectedLockbox = forkPools.lockbox;
        CAmount expectedFdldf = forkPools.fdldf;
        for (int i = 0; i < 3; i++) {
            CBlockIndex* pindex = mapBlockIndex.at(sideBlocks[i].GetHash());
            const CAmount lockboxDelta = sideSubsidies[i] * 12 / 100;
            const CAmount fdldfDelta = sideSubsidies[i] * 8 / 100;
            expectedLockbox += lockboxDelta;
            expectedFdldf += fdldfDelta;

            BOOST_CHECK(pindex->IsValid(BLOCK_VALID_CONSENSUS));
            BOOST_CHECK_EQUAL(pindex->nLockboxValue, lockboxDelta);
            BOOST_CHECK_EQUAL(pindex->nFdldfValue, fdldfDelta);
            BOOST_CHECK_EQUAL(pindex->nChainLockboxValue.value(), expectedLockbox);
            BOOST_CHECK_EQUAL(pindex->nChainFdldfValue.value(), expectedFdldf);
            BOOST_CHECK(CheckRecomputedPoolDeltas(pindex, Params(), false));
            expectedPools.emplace_back(pindex->GetBlockHash(), Pools::At(pindex));
        }
    }
    BOOST_CHECK_EQUAL(Pools::Tip().nsm, nsmB);

    // Reloading from disk keeps all reorged blocks' pool balances intact.
    Reload();
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == sideBlocks[2].GetHash());
    for (const auto& [hash, expected] : expectedPools) {
        BOOST_CHECK_EQUAL(Pools::At(mapBlockIndex.at(hash)), expected);
    }
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_MINING
