#include "test/nu8_chain_setup.h"

#include "coins.h"
#include "core_io.h"
#include "primitives/block.h"
#include "proof_verifier.h"
#include "script/standard.h"
#include "streams.h"
#include "test/test_util.h"
#include "txmempool.h"
#include "univalue.h"

#include <rust/bridge.h>

// Lane codec-1: the NU8 version gate on a regtest chain mined across the NU8 height H.
// v5 and v6 stay valid at NU8 (case-2), and v7 is valid from H (case-5) and not before
// (case-6). The v7 transactions spend P2SH(OP_TRUE) coins, which need no v7 sighash.

#ifdef ENABLE_MINING

namespace {

constexpr uint32_t SEQUENCE_FINAL = 0xffffffff;

uint32_t BranchId(Consensus::UpgradeIndex idx)
{
    return NetworkUpgradeInfo[idx].nBranchId;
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

/** Fixture that funds P2SH(OP_TRUE) coins from the coinbase of height 1. */
struct Nu8GateSetup : public Nu8ChainSetup {
    /**
     * The transaction that pays the P2SH(OP_TRUE) coins. Its outputs 0 to 2 have value
     * `fundValue`, and output 3 holds the remainder.
     */
    std::optional<CTransaction> funding;
    CAmount fundValue = 0;

    /**
     * Mines `txs` in the next block after a coinbase from the block template, and returns
     * the block and whether it became the tip.
     */
    std::pair<CBlock, bool> MineWith(const std::vector<CMutableTransaction>& txs, CValidationState& state)
    {
        auto tmpl = Template();
        tmpl->block.vtx.resize(1);
        for (const auto& tx : txs) {
            tmpl->block.vtx.push_back(tx);
        }
        unsigned int extraNonce = 0;
        IncrementExtraNonce(tmpl.get(), chainActive.Tip(), extraNonce, Params().GetConsensus());
        CBlock block = tmpl->block;
        Solve(block);
        ProcessNewBlock(state, Params(), NULL, &block, true, NULL);
        const bool connected = chainActive.Tip()->GetBlockHash() == block.GetHash();
        if (connected) {
            coinbaseTxns.push_back(block.vtx[0]);
        }
        return {block, connected};
    }

    /** MineWith, requiring the block to become the tip. */
    CBlock MineRequired(const std::vector<CMutableTransaction>& txs)
    {
        CValidationState state;
        auto [block, connected] = MineWith(txs, state);
        BOOST_REQUIRE_MESSAGE(connected, "block rejected: " + FormatStateMessage(state));
        return block;
    }

    /**
     * A v5 or v6 transaction for the next block that spends the coinbase output of the
     * block at `height` to `outputs` outputs of P2SH(OP_TRUE), paying no fee.
     */
    CMutableTransaction SpendCoinbase(int height, bool v6, int outputs = 1)
    {
        const auto& consensus = Params().GetConsensus();
        const CTransaction& prev = coinbaseTxns.at(height - 1);
        const int nextHeight = chainActive.Height() + 1;
        const uint32_t branch = CurrentEpochBranchId(nextHeight, consensus);

        CMutableTransaction mtx;
        mtx.fOverwintered = true;
        mtx.nVersion = v6 ? V6_TX_VERSION : ZIP225_TX_VERSION;
        mtx.nVersionGroupId = v6 ? V6_VERSION_GROUP_ID : ZIP225_VERSION_GROUP_ID;
        mtx.nConsensusBranchId = branch;
        mtx.nExpiryHeight = 0;
        mtx.vin.emplace_back(COutPoint(prev.GetHash(), 0));
        const CAmount value = prev.vout[0].nValue / outputs;
        for (int i = 0; i < outputs; i++) {
            mtx.vout.emplace_back(i + 1 == outputs ? prev.vout[0].nValue - value * i : value, P2shOpTrue());
        }
        const PrecomputedTransactionData txdata(mtx, {prev.vout[0]});
        BOOST_REQUIRE(SignSignature(
            keystore, prev.vout[0].scriptPubKey, mtx, txdata, 0, prev.vout[0].nValue, SIGHASH_ALL,
            branch));
        return mtx;
    }

    /** Mines the coinbase of height 1 into four P2SH(OP_TRUE) coins at height 101. */
    void Fund()
    {
        MineTo(100);
        CMutableTransaction mtx = SpendCoinbase(1, false, 4);
        MineRequired({mtx});
        funding = CTransaction(mtx);
        fundValue = funding->vout[0].nValue;
        BOOST_REQUIRE_EQUAL(funding->vout[2].nValue, fundValue);
    }

    /**
     * A v7 builder with the NU8 branch ID that spends the P2SH(OP_TRUE) coin `prevout` of
     * value `value`, paying `legacyValue` to one P2SH(OP_TRUE) output.
     */
    static rust::Box<v7_test::V7TestBuilder> V7Builder(
        const COutPoint& prevout, CAmount value, CAmount legacyValue)
    {
        const CScript scriptSig = CScript() << ToByteVector(OpTrue());
        std::array<uint8_t, 32> hash;
        std::copy(prevout.hash.begin(), prevout.hash.end(), hash.begin());

        auto builder = v7_test::new_builder();
        builder->set_header(BranchId(Consensus::UPGRADE_NU8), 0);
        const auto sig = ToBytes(scriptSig);
        builder->add_legacy_input(hash, prevout.n, {sig.data(), sig.size()}, SEQUENCE_FINAL, value);
        const auto spk = ToBytes(P2shOpTrue());
        builder->add_legacy_output(legacyValue, {spk.data(), spk.size()});
        return builder;
    }

    /** Builds `builder`'s transaction into a CMutableTransaction. */
    static CMutableTransaction Build(const rust::Box<v7_test::V7TestBuilder>& builder)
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
     * A v7 transaction with the NU8 branch ID that spends the P2SH(OP_TRUE) coin `prevout`
     * of value `value` to one P2SH(OP_TRUE) output, paying no fee.
     */
    static CMutableTransaction V7Spend(const COutPoint& prevout, CAmount value)
    {
        return Build(V7Builder(prevout, value, value));
    }

    CMutableTransaction V7SpendFunding(uint32_t n)
    {
        return V7Spend(COutPoint(funding->GetHash(), n), fundValue);
    }
};

bool HaveCoin(const COutPoint& outpoint)
{
    LOCK(cs_main);
    CCoins coins;
    return pcoinsTip->GetCoins(outpoint.hash, coins) && coins.IsAvailable(outpoint.n);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(nu8_gate_tests, Nu8GateSetup)

// case-2 (nu8-9, nu8-10, nu8-253): v5 and v6 transactions signed with the NU8 branch ID
// connect in the NU8 activation block H and in H + 1, and create ordinary legacy coins.
BOOST_AUTO_TEST_CASE(v5_and_v6_connect_at_h_and_h_plus_1)
{
    MineTo(nu8Height - 1);
    for (int height : {nu8Height, nu8Height + 1}) {
        BOOST_TEST_MESSAGE("block " << height);
        BOOST_REQUIRE_EQUAL(chainActive.Height() + 1, height);
        const int spent = height - nu8Height + 1;
        CMutableTransaction v5 = SpendCoinbase(2 * spent, false);
        CMutableTransaction v6 = SpendCoinbase(2 * spent + 1, true);
        BOOST_CHECK_EQUAL(*v5.nConsensusBranchId, BranchId(Consensus::UPGRADE_NU8));
        BOOST_CHECK_EQUAL(*v6.nConsensusBranchId, BranchId(Consensus::UPGRADE_NU8));
        MineRequired({v5, v6});
        BOOST_CHECK(HaveCoin(COutPoint(CTransaction(v5).GetHash(), 0)));
        BOOST_CHECK(HaveCoin(COutPoint(CTransaction(v6).GetHash(), 0)));
    }
}

// case-5 (nu8-9, nu8-315): v7 transactions connect in the NU8 activation block H and in
// H + 1. They spend legacy coins, and a later v7 transaction spends the coin that an
// earlier one created.
BOOST_AUTO_TEST_CASE(v7_connects_from_h)
{
    Fund();
    MineTo(nu8Height - 1);

    CMutableTransaction a = V7SpendFunding(0);
    CMutableTransaction b = V7SpendFunding(1);
    const CTransaction aTx(a);
    MineRequired({a, b});
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height);
    BOOST_CHECK(!HaveCoin(COutPoint(funding->GetHash(), 0)));
    BOOST_CHECK(!HaveCoin(COutPoint(funding->GetHash(), 1)));
    BOOST_CHECK(HaveCoin(COutPoint(aTx.GetHash(), 0)));
    BOOST_CHECK(HaveCoin(COutPoint(CTransaction(b).GetHash(), 0)));

    CMutableTransaction c = V7Spend(COutPoint(aTx.GetHash(), 0), fundValue);
    CMutableTransaction d = V7SpendFunding(2);
    MineRequired({c, d});
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height + 1);
    BOOST_CHECK(!HaveCoin(COutPoint(aTx.GetHash(), 0)));
    BOOST_CHECK(HaveCoin(COutPoint(CTransaction(c).GetHash(), 0)));
}

// case-6 (nu8-177, nu8-315): a v7 transaction with the NU8 branch ID is invalid in the
// block at H - 1, and the mempool refuses it at tip H - 2. The same transaction connects
// at H.
BOOST_AUTO_TEST_CASE(v7_rejects_at_h_minus_1)
{
    Fund();
    MineTo(nu8Height - 2);
    CMutableTransaction v7 = V7SpendFunding(0);

    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(!AcceptToMemoryPool(Params(), mempool, state, CTransaction(v7), false, nullptr));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-tx-v7-before-nu8");
    }

    CValidationState state;
    BOOST_CHECK(!MineWith({v7}, state).second);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-tx-v7-before-nu8");
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height - 2);
    BOOST_CHECK(HaveCoin(COutPoint(funding->GetHash(), 0)));

    MineBlock();
    MineRequired({v7});
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height);
    BOOST_CHECK(!HaveCoin(COutPoint(funding->GetHash(), 0)));
}

// coinbase-1 lifted the temporary bad-cb-v7-unsupported guard, so a valid v7 coinbase
// passes CheckTransaction and ContextualCheckBlock at NU8, while a wrong blockHeight is
// rejected with bad-cb-v7-height-mismatch (DoS 100).
BOOST_AUTO_TEST_CASE(v7_coinbase_accepted_from_h)
{
    MineTo(nu8Height - 1);

    const uint64_t subsidy = Params().GetConsensus().GetBlockSubsidy(nu8Height);
    const std::vector<uint32_t> ids{};
    const std::vector<uint64_t> deposits{};
    const std::vector<uint8_t> cbData{0x01};
    const auto spk = ToBytes(P2shOpTrue());

    auto makeCoinbase = [&](uint32_t height) {
        auto builder = v7_test::new_builder();
        builder->set_header(BranchId(Consensus::UPGRADE_NU8), height);
        builder->set_coinbase(
            height, subsidy, {ids.data(), ids.size()}, {deposits.data(), deposits.size()}, 0,
            {cbData.data(), cbData.size()});
        builder->add_legacy_output(subsidy, {spk.data(), spk.size()});
        const CTransaction coinbaseTx(Build(builder));
        BOOST_REQUIRE(coinbaseTx.IsV7());
        BOOST_REQUIRE(coinbaseTx.IsCoinBase());
        return coinbaseTx;
    };

    const CTransaction coinbaseTx = makeCoinbase(nu8Height);
    {
        CValidationState state;
        auto verifier = ProofVerifier::Disabled();
        BOOST_CHECK(CheckTransaction(coinbaseTx, state, verifier));
    }
    {
        CBlock block;
        block.nVersion = MIN_BLOCK_VERSION;
        block.vtx.push_back(coinbaseTx);
        CValidationState state;
        BOOST_CHECK(ContextualCheckBlock(block, state, Params(), chainActive.Tip(), /*fCheckTransactions=*/false));
        BOOST_CHECK(ContextualCheckBlock(block, state, Params(), chainActive.Tip(), /*fCheckTransactions=*/true));
    }
    {
        CBlock block;
        block.nVersion = MIN_BLOCK_VERSION;
        block.vtx.push_back(makeCoinbase(nu8Height + 1));
        CValidationState state;
        BOOST_CHECK(!ContextualCheckBlock(block, state, Params(), chainActive.Tip(), /*fCheckTransactions=*/false));
        int nDoS = 0;
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, 100);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-cb-v7-height-mismatch");
    }
}
// signrawtransaction cannot write signatures into a v7 transaction, so it refuses one
// instead of returning it unchanged.
BOOST_AUTO_TEST_CASE(signrawtransaction_refuses_v7)
{
    const CMutableTransaction v7 = V7Spend(COutPoint(uint256(), 0), 1000);
    try {
        CallRPC("signrawtransaction " + EncodeHexTx(CTransaction(v7)));
        BOOST_ERROR("signrawtransaction accepted a v7 transaction");
    } catch (const std::runtime_error& e) {
        BOOST_CHECK_EQUAL(e.what(), std::string("signrawtransaction does not support v7 transactions"));
    }
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_MINING
