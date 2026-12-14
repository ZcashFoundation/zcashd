#include "test/nu8_chain_setup.h"
#include "test/nu8_pq_spend.h"

#include "coins.h"
#include "fs.h"
#include "primitives/block.h"
#include "script/standard.h"
#include "streams.h"
#include "txdb.h"
#include "txmempool.h"
#include "util/system.h"

#include <rust/bridge.h>
#include <rust/ffi_guard.h>
#include <rust/init.h>

#include <array>
#include <limits>
#include <vector>

// Lane coins-1: PQ coins on a regtest chain mined across the NU8 height H. Blocks spend
// PQ coins in chains, twice, and across reorgs, and DisconnectBlock restores each coin with
// its kind (decision D-10, representation A). Legacy inputs spend P2SH(OP_TRUE) coins. PQ
// coins commit to the body OP_1, which a PQ input spends by revealing it with no signature
// (decision sc-3), so these tests stay about coins.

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

/** The PQ body that any PQ input spends by revealing it. */
const CScript& OpOneBody()
{
    static const CScript script = CScript() << OP_1;
    return script;
}

/**
 * A v7 transaction with the NU8 branch ID and `fee`. Legacy outputs pay P2SH(OP_TRUE);
 * PQ outputs commit to OpOneBody().
 */
CMutableTransaction V7(
    const std::vector<Spent>& legacyInputs,
    const std::vector<Spent>& pqInputs,
    const std::vector<CAmount>& legacyOutputs,
    const std::vector<CAmount>& pqOutputs,
    CAmount fee = 0)
{
    const auto legacySig = ToBytes(CScript() << ToByteVector(OpTrue()));
    const auto pqSig = ToBytes(nu8_pq::InputScript({}, OpOneBody()));
    const auto pqCommitment = nu8_pq::CommitmentTo(OpOneBody());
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
    for (CAmount value : pqOutputs) {
        builder->add_pq_output(value, pqCommitment);
    }
    builder->set_fee(fee);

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

uint256 Txid(const CMutableTransaction& mtx)
{
    return CTransaction(mtx).GetHash();
}

enum class Kind { None, Legacy, Pq };

std::ostream& operator<<(std::ostream& os, Kind kind)
{
    return os << (kind == Kind::None ? "none" : kind == Kind::Legacy ? "legacy" : "pq");
}

/** The kind of the unspent coin at `outpoint` in pcoinsTip, and its value through `value`. */
Kind TipCoin(const COutPoint& outpoint, CAmount* value = nullptr)
{
    LOCK(cs_main);
    CCoins coins;
    if (!pcoinsTip->GetCoins(outpoint.hash, coins) || !coins.IsAvailable(outpoint.n)) {
        return Kind::None;
    }
    if (value) *value = coins.vout[outpoint.n].nValue;
    return coins.IsPqCoin(outpoint.n) ? Kind::Pq : Kind::Legacy;
}

/** Fixture that funds four P2SH(OP_TRUE) coins at height 101 and mines to H. */
struct Nu8CoinsSetup : public Nu8ChainSetup {
    uint256 funding;
    CAmount fundValue = 0;

    /**
     * Mines `txs` in the next block after a coinbase claiming `totalFees`, and returns
     * the reject reason, or nullopt if the block became the tip.
     */
    std::optional<std::string> MineWith(const std::vector<CMutableTransaction>& txs, CAmount totalFees = 0)
    {
        auto tmpl = Template();
        boost::shared_ptr<CReserveScript> script(new CReserveScript());
        script->reserveScript = coinbaseScript;
        tmpl->block.vtx.clear();
        tmpl->block.vtx.push_back(
            CreateCoinbaseTransaction(Params(), totalFees, 0, script, chainActive.Height() + 1));
        for (const auto& tx : txs) {
            tmpl->block.vtx.push_back(tx);
        }
        unsigned int extraNonce = 0;
        IncrementExtraNonce(tmpl.get(), chainActive.Tip(), extraNonce, Params().GetConsensus());
        CBlock block = tmpl->block;
        Solve(block);
        // ActivateBestChain drops the reason that ConnectBlock gives, so read it here first.
        std::string connectReason;
        {
            LOCK(cs_main);
            CValidationState check;
            if (!TestNewBlockAtTipValidity(check, Params(), block, false)) {
                connectReason = check.GetRejectReason();
            }
        }
        CValidationState state;
        ProcessNewBlock(state, Params(), NULL, &block, true, NULL);
        if (chainActive.Tip()->GetBlockHash() != block.GetHash()) {
            return state.GetRejectReason().empty() ? connectReason : state.GetRejectReason();
        }
        BOOST_REQUIRE_MESSAGE(connectReason.empty(), "connected a block that failed its check: " + connectReason);
        coinbaseTxns.push_back(block.vtx[0]);
        return std::nullopt;
    }

    void MineRequired(const std::vector<CMutableTransaction>& txs, CAmount totalFees = 0)
    {
        const auto reject = MineWith(txs, totalFees);
        BOOST_REQUIRE_MESSAGE(!reject.has_value(), "block rejected: " + reject.value_or(""));
    }

    void Fund()
    {
        MineTo(100);
        const auto& consensus = Params().GetConsensus();
        const CTransaction& prev = coinbaseTxns.at(0);
        const uint32_t branch = CurrentEpochBranchId(chainActive.Height() + 1, consensus);
        CMutableTransaction mtx;
        mtx.fOverwintered = true;
        mtx.nVersion = ZIP225_TX_VERSION;
        mtx.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
        mtx.nConsensusBranchId = branch;
        mtx.vin.emplace_back(COutPoint(prev.GetHash(), 0));
        fundValue = prev.vout[0].nValue / 4;
        for (int i = 0; i < 4; i++) {
            mtx.vout.emplace_back(i == 3 ? prev.vout[0].nValue - 3 * fundValue : fundValue, P2shOpTrue());
        }
        const PrecomputedTransactionData txdata(mtx, {prev.vout[0]});
        BOOST_REQUIRE(SignSignature(
            keystore, prev.vout[0].scriptPubKey, mtx, txdata, 0, prev.vout[0].nValue, SIGHASH_ALL, branch));
        MineRequired({mtx});
        funding = Txid(mtx);
        MineTo(nu8Height);
    }

    Spent FundCoin(uint32_t n) const
    {
        return {COutPoint(funding, n), fundValue};
    }

    /** Disconnects the tip and empties the mempool of the transactions it returns there. */
    void InvalidateTip()
    {
        {
            LOCK(cs_main);
            CValidationState state;
            BOOST_REQUIRE(InvalidateBlock(state, Params(), chainActive.Tip()));
        }
        mempool.clear();
    }

    /** Writes the coins cache to the database and reads it again, as a restart does. */
    void Restart()
    {
        FlushStateToDisk();
        LOCK(cs_main);
        delete pcoinsTip;
        pcoinsTip = new CCoinsViewCache(pcoinsdbview);
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(nu8_coins_tests, Nu8CoinsSetup)

// case-125 (nu8-61, nu8-153): in one block, A pays a PQ coin, B spends it to a PQ coin,
// and C spends B's. The intermediate coins never reach the coin set. With C before B, C
// spends a coin that does not exist yet.
BOOST_AUTO_TEST_CASE(pq_spend_chain_in_one_block)
{
    Fund();
    const CAmount v = fundValue;
    const auto a = V7({FundCoin(0)}, {}, {v - 1000}, {1000});
    const auto b = V7({}, {{COutPoint(Txid(a), 1), 1000}}, {}, {1000});
    const auto c = V7({}, {{COutPoint(Txid(b), 0), 1000}}, {}, {1000});

    const auto a2 = V7({FundCoin(1)}, {}, {v - 1000}, {1000});
    const auto b2 = V7({}, {{COutPoint(Txid(a2), 1), 1000}}, {}, {1000});
    const auto c2 = V7({}, {{COutPoint(Txid(b2), 0), 1000}}, {}, {1000});
    BOOST_CHECK_EQUAL(MineWith({a2, c2, b2}).value_or("connected"), "bad-txns-inputs-missingorspent");
    BOOST_CHECK_EQUAL(TipCoin(FundCoin(1).prevout), Kind::Legacy);

    MineRequired({a, b, c});
    BOOST_CHECK_EQUAL(TipCoin(COutPoint(Txid(a), 0)), Kind::Legacy);
    BOOST_CHECK_EQUAL(TipCoin(COutPoint(Txid(a), 1)), Kind::None);
    BOOST_CHECK_EQUAL(TipCoin(COutPoint(Txid(b), 0)), Kind::None);
    BOOST_CHECK_EQUAL(TipCoin(COutPoint(Txid(c), 0)), Kind::Pq);
    {
        LOCK(cs_main);
        BOOST_CHECK(!pcoinsTip->HaveCoins(Txid(b)));
    }
}

// case-126 (nu8-153, nu8-324): two transactions in one block that spend one PQ coin make
// the block invalid; in two blocks the second spend finds no coin. A legacy input that
// names the PQ coin fails on its kind, and one transaction may not name a coin twice.
BOOST_AUTO_TEST_CASE(two_spends_of_one_pq_coin)
{
    Fund();
    const CAmount v = fundValue;
    const auto a = V7({FundCoin(0)}, {}, {v - 2000}, {1000, 1000});
    MineRequired({a});
    const COutPoint pq(Txid(a), 1);

    const auto spend1 = V7({}, {{pq, 1000}}, {1000}, {});
    const auto spend2 = V7({}, {{pq, 1000}}, {}, {1000});
    const auto legacySpend = V7({{pq, 1000}}, {}, {1000}, {});
    const auto twice = V7({}, {{pq, 1000}, {pq, 1000}}, {2000}, {});
    const auto bothKinds = V7({{pq, 1000}}, {{pq, 1000}}, {2000}, {});

    BOOST_CHECK_EQUAL(MineWith({spend1, spend2}).value_or("connected"), "bad-txns-inputs-missingorspent");
    BOOST_CHECK_EQUAL(MineWith({legacySpend, spend1}).value_or("connected"), "bad-txns-legacy-input-spends-pq-coin");
    // Lane rules-1 reports the repeat through Common's DuplicatePrevout, with its own reason.
    for (const auto& tx : {twice, bothKinds}) {
        const std::string reason = MineWith({tx}).value_or("connected");
        BOOST_CHECK_MESSAGE(reason == "bad-txns-inputs-duplicate" || reason == "bad-tx-v7-inputs-duplicate", reason);
    }
    BOOST_CHECK_EQUAL(TipCoin(pq), Kind::Pq);

    MineRequired({spend1});
    BOOST_CHECK_EQUAL(TipCoin(pq), Kind::None);
    BOOST_CHECK_EQUAL(TipCoin(COutPoint(Txid(a), 2)), Kind::Pq);
    BOOST_CHECK_EQUAL(MineWith({spend2}).value_or("connected"), "bad-txns-inputs-missingorspent");
}

// case-134 (nu8-153, nu8-324, nu8-338): a block spends a zero-value PQ coin and its sibling,
// emptying the transaction. Disconnecting the block restores both PQ coins from the undo
// data, and the zero-value coin is spent again after.
BOOST_AUTO_TEST_CASE(undo_restores_a_zero_value_pq_coin)
{
    Fund();
    const CAmount v = fundValue;
    const auto a = V7({FundCoin(0)}, {}, {}, {v, 0});
    MineRequired({a});
    const COutPoint zero(Txid(a), 1);
    const COutPoint full(Txid(a), 0);
    BOOST_CHECK_EQUAL(TipCoin(zero), Kind::Pq);

    const auto spendBoth = V7({}, {{full, v}, {zero, 0}}, {v}, {});
    MineRequired({spendBoth});
    {
        LOCK(cs_main);
        BOOST_CHECK(!pcoinsTip->HaveCoins(Txid(a)));
    }

    InvalidateTip();
    CAmount value = -1;
    BOOST_CHECK_EQUAL(TipCoin(zero, &value), Kind::Pq);
    BOOST_CHECK_EQUAL(value, 0);
    BOOST_CHECK_EQUAL(TipCoin(full, &value), Kind::Pq);
    BOOST_CHECK_EQUAL(value, v);

    BOOST_CHECK_EQUAL(MineWith({V7({{zero, 0}}, {}, {0}, {})}).value_or("connected"),
                      "bad-txns-legacy-input-spends-pq-coin");
    MineRequired({V7({}, {{zero, 0}}, {}, {0})});
    BOOST_CHECK_EQUAL(TipCoin(zero), Kind::None);
    BOOST_CHECK_EQUAL(TipCoin(full), Kind::Pq);
}

// case-173 (nu8-61, nu8-153, nu8-324): T pays two legacy and two PQ outputs. Block B
// spends (i) all four with a PQ input last, (ii) all four with a legacy input last, or
// (iii) only the legacy outputs. Disconnecting B restores every coin with its kind, a
// sibling B' spends legacy coin 0 and PQ coin n + 1, and after a restart the rest is spent.
BOOST_AUTO_TEST_CASE(undo_restores_mixed_outputs_with_their_kinds)
{
    Fund();
    const CAmount v = fundValue;
    const CAmount pqValue = 1000;
    const CAmount legacyValue = (v - 2 * pqValue) / 2;
    const CAmount change = v - 2 * pqValue - 2 * legacyValue;

    std::vector<uint256> ts;
    for (uint32_t row = 0; row < 3; row++) {
        BOOST_TEST_MESSAGE("row " << row);
        const auto t = V7({FundCoin(row)}, {}, {legacyValue, legacyValue + change}, {pqValue, pqValue});
        const uint256 tid = Txid(t);
        ts.push_back(tid);
        MineRequired({t});
        const Spent l0{COutPoint(tid, 0), legacyValue};
        const Spent l1{COutPoint(tid, 1), legacyValue + change};
        const Spent p0{COutPoint(tid, 2), pqValue};
        const Spent p1{COutPoint(tid, 3), pqValue};

        std::vector<CMutableTransaction> b;
        if (row == 0) {
            b = {V7({l0, l1}, {p0, p1}, {v}, {})};
        } else if (row == 1) {
            b = {V7({}, {p0, p1}, {2 * pqValue}, {}), V7({l0, l1}, {}, {v - 2 * pqValue}, {})};
        } else {
            b = {V7({l0, l1}, {}, {v - 2 * pqValue}, {})};
        }
        MineRequired(b);
        BOOST_CHECK_EQUAL(TipCoin(l0.prevout), Kind::None);
        BOOST_CHECK_EQUAL(TipCoin(p0.prevout), row == 2 ? Kind::Pq : Kind::None);

        InvalidateTip();
        for (const Spent& legacy : {l0, l1}) {
            CAmount value = -1;
            BOOST_CHECK_EQUAL(TipCoin(legacy.prevout, &value), Kind::Legacy);
            BOOST_CHECK_EQUAL(value, legacy.value);
        }
        for (const Spent& pq : {p0, p1}) {
            CAmount value = -1;
            BOOST_CHECK_EQUAL(TipCoin(pq.prevout, &value), Kind::Pq);
            BOOST_CHECK_EQUAL(value, pq.value);
        }

        BOOST_CHECK_EQUAL(MineWith({V7({p0}, {}, {pqValue}, {})}).value_or("connected"),
                          "bad-txns-legacy-input-spends-pq-coin");
        BOOST_CHECK_EQUAL(MineWith({V7({}, {l1}, {l1.value}, {})}).value_or("connected"),
                          "bad-txns-pq-input-spends-legacy-coin");
        MineRequired({V7({l0}, {p1}, {legacyValue + pqValue}, {})});
        BOOST_CHECK_EQUAL(TipCoin(l0.prevout), Kind::None);
        BOOST_CHECK_EQUAL(TipCoin(p1.prevout), Kind::None);
    }

    Restart();
    std::vector<CMutableTransaction> rest;
    for (const uint256& tid : ts) {
        BOOST_CHECK_EQUAL(TipCoin(COutPoint(tid, 1)), Kind::Legacy);
        BOOST_CHECK_EQUAL(TipCoin(COutPoint(tid, 2)), Kind::Pq);
        rest.push_back(V7({{COutPoint(tid, 1), legacyValue + change}}, {{COutPoint(tid, 2), pqValue}}, {legacyValue + change + pqValue}, {}));
    }
    BOOST_CHECK_EQUAL(MineWith({V7({}, {{COutPoint(ts[0], 1), legacyValue + change}}, {legacyValue + change}, {})}).value_or("connected"),
                      "bad-txns-pq-input-spends-legacy-coin");
    MineRequired(rest);
    LOCK(cs_main);
    for (const uint256& tid : ts) {
        BOOST_CHECK(!pcoinsTip->HaveCoins(tid));
    }
}

// End-to-end PQ mempool, conflict, block assembly, non-zero v7 fee_delta, and ZIP 209
// supply accounting: AcceptToMemoryPool indexes PQ prevouts, mempool.check verifies them,
// conflicting PQ spends reject with txn-mempool-conflict, mining from the mempool pays
// MinerFeeShare and clears the mempool, and mining a conflicting PQ spend recursively
// evicts the mempool conflict and its PQ descendant via removeConflicts.
BOOST_AUTO_TEST_CASE(pq_mempool_chain_conflicts_and_fees)
{
    struct Zip209Guard {
        bool previous;
        explicit Zip209Guard(bool enabled) : previous(Params().ZIP209Enabled())
        {
            UpdateRegtestZIP209EnabledForTesting(enabled);
        }
        ~Zip209Guard() { UpdateRegtestZIP209EnabledForTesting(previous); }
    } zip209(true);

    struct MempoolSanityGuard {
        uint32_t previous;
        MempoolSanityGuard() : previous(mempool.GetCheckFrequency())
        {
            mempool.setSanityCheck(1.0);
        }
        ~MempoolSanityGuard()
        {
            mempool.setSanityCheck(static_cast<double>(previous) / 4294967295.0);
        }
    } sanityGuard;
    BOOST_REQUIRE_EQUAL(mempool.GetCheckFrequency(), std::numeric_limits<uint32_t>::max());

    auto submit = [](const CMutableTransaction& mtx, CValidationState& state, bool* missingInputs = nullptr) {
        LOCK(cs_main);
        return AcceptToMemoryPool(Params(), mempool, state, CTransaction(mtx), false, missingInputs);
    };

    Fund();
    const CAmount v = fundValue;
    const CAmount pqValue = 50000;
    const CAmount parentFee = 10000;
    const CAmount childFee = 15000;
    const CAmount conflictFee = 10000;

    const auto parent = V7({FundCoin(0)}, {}, {v - pqValue - parentFee}, {pqValue}, parentFee);
    const COutPoint parentPq(Txid(parent), 1);
    const auto child = V7({}, {{parentPq, pqValue}}, {}, {pqValue - childFee}, childFee);
    const auto conflict = V7({}, {{parentPq, pqValue}}, {pqValue - conflictFee}, {}, conflictFee);

    // Submitting child before parent reports missing inputs via PQ prevouts.
    {
        CValidationState state;
        bool missingInputs = false;
        BOOST_CHECK(!submit(child, state, &missingInputs));
        BOOST_CHECK(!state.IsInvalid());
        BOOST_CHECK(missingInputs);
    }

    // Accept parent then child into the mempool and verify all invariants.
    {
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(submit(parent, state), state.GetRejectReason());
        BOOST_CHECK(mempool.exists(Txid(parent)));
        LOCK(cs_main);
        mempool.check(pcoinsTip);
    }
    {
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(submit(child, state), state.GetRejectReason());
        BOOST_CHECK(mempool.exists(Txid(child)));
        BOOST_CHECK(!mempool.HasNoInputsOf(CTransaction(child)));
        LOCK(cs_main);
        {
            LOCK(mempool.cs);
            BOOST_CHECK_EQUAL(mempool.mapNextTx.count(parentPq), size_t(1));
        }
        mempool.check(pcoinsTip);
    }

    // A conflicting PQ spend of parent's PQ coin rejects with txn-mempool-conflict.
    {
        CValidationState state;
        BOOST_CHECK(!submit(conflict, state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "txn-mempool-conflict");
        BOOST_CHECK(!mempool.exists(Txid(conflict)));
        BOOST_CHECK(mempool.exists(Txid(child)));
        LOCK(cs_main);
        mempool.check(pcoinsTip);
    }

    // Mine directly from the mempool and verify fee_delta / ZIP 209 supply accounting.
    CAmount supplyBefore = 0;
    CAmount transparentBefore = 0;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainActive.Tip()->nChainTotalSupply.has_value());
        BOOST_REQUIRE(chainActive.Tip()->nChainTransparentValue.has_value());
        supplyBefore = chainActive.Tip()->nChainTotalSupply.value();
        transparentBefore = chainActive.Tip()->nChainTransparentValue.value();
    }

    const CBlock block = MineBlock();
    BOOST_REQUIRE_EQUAL(block.vtx.size(), size_t(3));
    BOOST_CHECK(block.vtx[1].GetHash() == Txid(parent));
    BOOST_CHECK(block.vtx[2].GetHash() == Txid(child));
    BOOST_CHECK(!mempool.exists(Txid(parent)));
    BOOST_CHECK(!mempool.exists(Txid(child)));
    BOOST_CHECK_EQUAL(mempool.size(), size_t(0));
    {
        LOCK(cs_main);
        mempool.check(pcoinsTip);
        const CBlockIndex* tip = chainActive.Tip();
        const auto& consensus = Params().GetConsensus();
        const CAmount totalFees = parentFee + childFee;
        BOOST_CHECK(Params().ZIP209Enabled());
        BOOST_CHECK_EQUAL(
            block.vtx[0].GetValueOut() + tip->nLockboxValue,
            consensus.GetBlockSubsidy(tip->nHeight) + consensus.MinerFeeShare(tip->nHeight, totalFees));
        BOOST_REQUIRE(tip->nTransparentValue.has_value());
        BOOST_REQUIRE(tip->nChainSupplyDelta.has_value());
        BOOST_REQUIRE(tip->nChainTotalSupply.has_value());
        BOOST_REQUIRE(tip->nChainTransparentValue.has_value());
        BOOST_CHECK_EQUAL(tip->nTransparentValue.value(), block.vtx[0].GetValueOut() - totalFees);
        BOOST_CHECK_EQUAL(
            tip->nChainTransparentValue.value(),
            transparentBefore + block.vtx[0].GetValueOut() - totalFees);
        BOOST_CHECK_EQUAL(
            tip->nChainSupplyDelta.value(),
            block.vtx[0].GetValueOut() + tip->nLockboxValue - totalFees);
        BOOST_CHECK_EQUAL(
            tip->nChainTotalSupply.value(),
            supplyBefore + tip->nChainSupplyDelta.value());
        const CAmount poolSum =
            tip->nChainTransparentValue.value() +
            tip->nChainSproutValue.value() +
            tip->nChainSaplingValue.value() +
            tip->nChainOrchardValue.value() +
            tip->nChainIronwoodValue.value() +
            tip->nChainLockboxValue.value();
        BOOST_CHECK_EQUAL(tip->nChainTotalSupply.value(), poolSum);
    }

    const COutPoint confirmedPq(Txid(child), 0);
    CAmount confirmedPqValue = -1;
    BOOST_CHECK_EQUAL(TipCoin(confirmedPq, &confirmedPqValue), Kind::Pq);
    BOOST_CHECK_EQUAL(confirmedPqValue, pqValue - childFee);

    // Submit a 2-tx PQ mempool chain spending confirmedPq, then mine a conflicting PQ spend
    // with a non-zero v7 fee to verify mempool.removeForBlock / removeConflicts evicts both.
    const auto memChild1 = V7({}, {{confirmedPq, confirmedPqValue}}, {}, {confirmedPqValue - 10000}, 10000);
    const auto memChild2 = V7({}, {{COutPoint(Txid(memChild1), 0), confirmedPqValue - 10000}}, {}, {confirmedPqValue - 20000}, 10000);
    {
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(submit(memChild1, state), state.GetRejectReason());
        BOOST_REQUIRE_MESSAGE(submit(memChild2, state), state.GetRejectReason());
        BOOST_CHECK_EQUAL(mempool.size(), size_t(2));
        LOCK(cs_main);
        mempool.check(pcoinsTip);
    }

    const CAmount blockConflictFee = 7000;
    const auto blockConflict = V7(
        {}, {{confirmedPq, confirmedPqValue}}, {}, {confirmedPqValue - blockConflictFee}, blockConflictFee);
    MineRequired({blockConflict}, blockConflictFee);
    BOOST_CHECK(!mempool.exists(Txid(memChild1)));
    BOOST_CHECK(!mempool.exists(Txid(memChild2)));
    BOOST_CHECK_EQUAL(mempool.size(), size_t(0));
    BOOST_CHECK_EQUAL(TipCoin(confirmedPq), Kind::None);
    CAmount conflictOutValue = -1;
    BOOST_CHECK_EQUAL(TipCoin(COutPoint(Txid(blockConflict), 0), &conflictOutValue), Kind::Pq);
    BOOST_CHECK_EQUAL(conflictOutValue, confirmedPqValue - blockConflictFee);
    {
        LOCK(cs_main);
        mempool.check(pcoinsTip);
        const CBlockIndex* tip = chainActive.Tip();
        BOOST_REQUIRE(tip->nChainTotalSupply.has_value());
        BOOST_REQUIRE(tip->nChainTransparentValue.has_value());
        const CAmount poolSum =
            tip->nChainTransparentValue.value() +
            tip->nChainSproutValue.value() +
            tip->nChainSaplingValue.value() +
            tip->nChainOrchardValue.value() +
            tip->nChainIronwoodValue.value() +
            tip->nChainLockboxValue.value();
        BOOST_CHECK_EQUAL(tip->nChainTotalSupply.value(), poolSum);
    }
}

// End-to-end v7 shielded digests in AcceptToMemoryPool and ConnectBlock: a SignedSapling
// v7 transaction spending a PQ coin is accepted on its real PQ coin, rejected on a
// tampered binding signature or misdescribed PQ coin, and maps a `v7::precompute` panic
// to a local `state.Error` with 0 DoS in both mempool and block validation.
BOOST_AUTO_TEST_CASE(v7_signed_sapling_pq_mempool_and_block)
{
    // TestingSetup initializes verifying keys only; load Sapling proving keys once here.
    {
        const fs::path sprout_groth16 = ZC_GetParamsDir() / "sprout-groth16.params";
        const auto sprout_groth16_str = sprout_groth16.native();
        init::zksnark_params(
            rust::String(
                reinterpret_cast<const codeunit*>(sprout_groth16_str.data()),
                sprout_groth16_str.size()),
            true);
    }

    auto encodeOutputs = [](const std::vector<CTxOut>& outputs) {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << outputs;
        return std::vector<uint8_t>(ss.begin(), ss.end());
    };

    struct ArmedPanicGuard {
        explicit ArmedPanicGuard(const char* entry) { ffi_guard::test_only_arm_panic(entry); }
        ~ArmedPanicGuard() { ffi_guard::test_only_disarm_panic(); }
    };

    auto submit = [](const CMutableTransaction& mtx, CValidationState& state) {
        LOCK(cs_main);
        return AcceptToMemoryPool(Params(), mempool, state, CTransaction(mtx), false, nullptr);
    };

    Fund();
    const CAmount pqValue = 50000;
    const CAmount pqOutputValue = 30000;
    const CAmount fee = 20000;
    // ZIP 219 forbids negative Sapling valueBalance in v7 (SaplingBalanceNegative), so use
    // zero-value Sapling outputs while still exercising real proofs and binding signatures
    // over the spent PQ coin.
    const CAmount saplingOutputValue = 0;
    const auto fundPq = V7({FundCoin(0)}, {}, {fundValue - pqValue}, {pqValue});
    MineRequired({fundPq});
    const COutPoint pqOut(Txid(fundPq), 1);
    BOOST_REQUIRE_EQUAL(TipCoin(pqOut), Kind::Pq);

    CTxOut realPqCoin;
    {
        LOCK(cs_main);
        CCoins coins;
        BOOST_REQUIRE(pcoinsTip->GetCoins(pqOut.hash, coins));
        BOOST_REQUIRE(coins.IsAvailable(pqOut.n));
        realPqCoin = coins.vout[pqOut.n];
    }
    BOOST_REQUIRE_EQUAL(realPqCoin.nValue, pqValue);

    auto buildSignedSapling = [&](const CTxOut& signedPqCoin) {
        const auto pqSig = ToBytes(nu8_pq::InputScript({}, OpOneBody()));
        const auto legacyBytes = encodeOutputs({});
        const auto pqBytes = encodeOutputs({signedPqCoin});
        auto builder = v7_test::new_builder();
        builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
        builder->add_pq_input(
            HashBytes(pqOut.hash), pqOut.n, {pqSig.data(), pqSig.size()}, SEQUENCE_FINAL, pqValue);
        builder->add_pq_output(pqOutputValue, nu8_pq::CommitmentTo(OpOneBody()));
        builder->set_fee(fee);
        builder->set_signed_sapling_outputs(
            2, saplingOutputValue, {legacyBytes.data(), legacyBytes.size()}, {pqBytes.data(), pqBytes.size()});
        const auto bytes = builder->build();
        CDataStream ss(
            reinterpret_cast<const char*>(bytes.data()),
            reinterpret_cast<const char*>(bytes.data() + bytes.size()),
            SER_NETWORK, PROTOCOL_VERSION);
        CMutableTransaction mtx;
        ss >> mtx;
        BOOST_REQUIRE(mtx.v7Data.has_value());
        return mtx;
    };

    const CMutableTransaction validTx = buildSignedSapling(realPqCoin);
    const CMutableTransaction wrongCoinTx = buildSignedSapling(CTxOut(pqValue + 1, realPqCoin.scriptPubKey));

    // Mutate only the binding signature of validTx, preserving proofs and structure.
    CMutableTransaction tamperedSigTx;
    {
        const CTransaction validImmutable(validTx);
        const auto sig = validImmutable.GetSaplingBundle().GetDetails().binding_sig();
        std::vector<uint8_t> origSig(sig.begin(), sig.end());
        std::vector<uint8_t> badSig = origSig;
        badSig[0] ^= 0x01;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << validImmutable;
        const std::vector<uint8_t> raw(ss.begin(), ss.end());
        const auto mutated = v7_test::mutate(
            {raw.data(), raw.size()}, {origSig.data(), origSig.size()}, {badSig.data(), badSig.size()});
        CDataStream out(
            reinterpret_cast<const char*>(mutated.data()),
            reinterpret_cast<const char*>(mutated.data() + mutated.size()),
            SER_NETWORK, PROTOCOL_VERSION);
        out >> tamperedSigTx;
        BOOST_REQUIRE(tamperedSigTx.v7Data.has_value());
    }

    // Both tampered binding sig and misdescribed PQ coin reject in mempool and ConnectBlock.
    for (const auto& invalidTx : {tamperedSigTx, wrongCoinTx}) {
        CValidationState state;
        int nDoS = 0;
        BOOST_CHECK(!submit(invalidTx, state));
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, 100);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-sapling-bundle-authorization");
        BOOST_CHECK(!mempool.exists(Txid(invalidTx)));

        BOOST_CHECK_EQUAL(
            MineWith({invalidTx}, fee).value_or("connected"),
            "bad-sapling-bundle-authorization");
        BOOST_CHECK_EQUAL(TipCoin(pqOut), Kind::Pq);
    }

    // Armed panic in v7::precompute maps to a local state.Error (0 DoS) in AcceptToMemoryPool.
    {
        ArmedPanicGuard armed("v7::precompute");
        CValidationState state;
        int nDoS = 0;
        BOOST_CHECK(!submit(validTx, state));
        BOOST_CHECK(state.IsError());
        BOOST_CHECK(!state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, 0);
        BOOST_CHECK(!mempool.exists(Txid(validTx)));
    }

    // Armed panic in v7::precompute maps to a local state.Error (0 DoS) in ConnectBlock.
    {
        auto tmpl = Template();
        boost::shared_ptr<CReserveScript> script(new CReserveScript());
        script->reserveScript = coinbaseScript;
        tmpl->block.vtx.clear();
        tmpl->block.vtx.push_back(
            CreateCoinbaseTransaction(Params(), fee, 0, script, chainActive.Height() + 1));
        tmpl->block.vtx.push_back(validTx);
        unsigned int extraNonce = 0;
        IncrementExtraNonce(tmpl.get(), chainActive.Tip(), extraNonce, Params().GetConsensus());
        CBlock block = tmpl->block;
        Solve(block);

        ArmedPanicGuard armed("v7::precompute");
        LOCK(cs_main);
        CValidationState state;
        int nDoS = 0;
        BOOST_CHECK(!TestNewBlockAtTipValidity(state, Params(), block, false));
        BOOST_CHECK(state.IsError());
        BOOST_CHECK(!state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, 0);
    }

    // Valid SignedSapling v7 tx spending the PQ coin is accepted into mempool and mined.
    CAmount saplingBefore = 0;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainActive.Tip()->nChainSaplingValue.has_value());
        saplingBefore = chainActive.Tip()->nChainSaplingValue.value();
    }
    {
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(submit(validTx, state), state.GetRejectReason());
        BOOST_CHECK(mempool.exists(Txid(validTx)));
    }
    const CBlock block = MineBlock();
    BOOST_REQUIRE_EQUAL(block.vtx.size(), size_t(2));
    BOOST_CHECK(block.vtx[1].GetHash() == Txid(validTx));
    BOOST_CHECK(!mempool.exists(Txid(validTx)));
    BOOST_CHECK_EQUAL(mempool.size(), size_t(0));
    BOOST_CHECK_EQUAL(TipCoin(pqOut), Kind::None);
    BOOST_CHECK_EQUAL(TipCoin(COutPoint(Txid(validTx), 0)), Kind::Pq);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainActive.Tip()->nChainSaplingValue.has_value());
        BOOST_CHECK_EQUAL(
            chainActive.Tip()->nChainSaplingValue.value(),
            saplingBefore + 2 * saplingOutputValue);
    }
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_MINING
