#include "test/nu8_chain_setup.h"
#include "test/nu8_pq_spend.h"

#include "coins.h"
#include "fs.h"
#include "script/standard.h"
#include "streams.h"
#include "txdb.h"

#include <rust/bridge.h>

#include <array>
#include <map>

// Lane testnet-1: a node that upgrades to an NU8 binary after NU8 activates. An older
// binary has no NU8 height, so it rejects the NU8 activation block H. After the upgrade,
// a restart runs RewindBlockIndex, which forgets the rejected block, and the node connects
// H when its peer sends it again, without `reconsiderblock` (case-180; N5). A reindex
// does the same, and also revalidates every block it replays (case-178).

#ifdef ENABLE_MINING

namespace {

constexpr int H = Nu8ChainSetup::DEFAULT_NU8_HEIGHT;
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
 * A v7 transaction with the NU8 branch ID that spends the P2SH(OP_TRUE) coin `in` to one
 * P2SH(OP_TRUE) output, pays `fee`, and removes `zip233` from circulation (ZIP 233).
 */
CMutableTransaction V7Removal(const Spent& in, CAmount fee, CAmount zip233)
{
    const auto legacySig = ToBytes(CScript() << ToByteVector(OpTrue()));
    const auto p2sh = ToBytes(P2shOpTrue());

    auto builder = v7_test::new_builder();
    builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
    builder->add_legacy_input(
        HashBytes(in.prevout.hash), in.prevout.n, {legacySig.data(), legacySig.size()}, SEQUENCE_FINAL, in.value);
    builder->add_legacy_output(in.value - fee - zip233, {p2sh.data(), p2sh.size()});
    builder->set_fee(fee);
    builder->set_zip233_amount(zip233);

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

uint256 Txid(const nu8_pq::Spend& spend)
{
    return spend.tx.GetHash();
}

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

/** What a node holds after a chain: its tip, its value pools, and its coins. */
struct NodeState {
    uint256 tip;
    int height;
    std::map<std::string, std::optional<CAmount>> pools;
    uint64_t transactions, outputs;
    uint256 coinsHash;
    CAmount coinsTotal;

    static NodeState Read(CCoinsViewDB& coinsdb)
    {
        FlushStateToDisk();
        LOCK(cs_main);
        const CBlockIndex* tip = chainActive.Tip();
        NodeState state;
        state.tip = tip->GetBlockHash();
        state.height = tip->nHeight;
        state.pools = {
            {"sprout", tip->nChainSproutValue}, {"sapling", tip->nChainSaplingValue},
            {"orchard", tip->nChainOrchardValue}, {"ironwood", tip->nChainIronwoodValue},
            {"lockbox", tip->nChainLockboxValue}, {"fdldf", tip->nChainFdldfValue},
            {"transparent", tip->nChainTransparentValue}, {"total", tip->nChainTotalSupply},
            {"nsm", tip->nChainNSMValueBalance}};
        CCoinsStats stats;
        BOOST_REQUIRE(coinsdb.GetStats(stats));
        BOOST_CHECK(stats.hashBlock == state.tip);
        state.transactions = stats.nTransactions;
        state.outputs = stats.nTransactionOutputs;
        state.coinsHash = stats.hashSerialized;
        state.coinsTotal = stats.nTotalAmount;
        return state;
    }
};

struct Nu8UpgradeSetup : public Nu8ChainSetup {
    /** A failed check inside Reindex() leaves fReindex set; later suites must not see it. */
    ~Nu8UpgradeSetup() { fReindex = false; }

    /** The parameters of a binary without NU8: NU8 is not scheduled. */
    void OldBinary()
    {
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU8, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    }

    /** The parameters of the NU8 binary: NU8 activates at H. */
    void NewBinary()
    {
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU8, nu8Height);
    }

    /**
     * Restarts as init.cpp does without -reindex: reload the block index from disk, then
     * RewindBlockIndex (src/init.cpp, "Rewinding blocks if needed").
     */
    void Restart()
    {
        FlushStateToDisk();
        UnloadBlockIndex();
        BOOST_REQUIRE(LoadBlockIndex());
        BOOST_REQUIRE(InitBlockIndex(Params()));
        bool clearWitnessCaches = true;
        BOOST_REQUIRE(RewindBlockIndex(Params(), clearWitnessCaches));
        BOOST_CHECK(!clearWitnessCaches);
    }

    /**
     * Restarts as init.cpp does with -reindex: wipe the block index and the coins
     * database, replay every block file through LoadExternalBlockFile, and connect the
     * best chain (ThreadImport in src/init.cpp). Every replayed block is validated again.
     */
    void Reindex()
    {
        FlushStateToDisk();
        UnloadBlockIndex();
        delete pcoinsTip;
        delete pcoinsdbview;
        delete pblocktree;
        pblocktree = new CBlockTreeDB(1 << 20, true, true);
        pcoinsdbview = new CCoinsViewDB(1 << 23, true, true);
        pcoinsTip = new CCoinsViewCache(pcoinsdbview);

        fReindex = true;
        pblocktree->WriteReindexing(true);
        BOOST_REQUIRE(InitBlockIndex(Params()));
        int files = 0;
        for (int nFile = 0;; nFile++) {
            CDiskBlockPos pos(nFile, 0);
            if (!fs::exists(GetBlockPosFilename(pos, "blk"))) break;
            FILE* file = OpenBlockFile(pos, true);
            BOOST_REQUIRE(file != nullptr);
            BOOST_REQUIRE(LoadExternalBlockFile(Params(), file, &pos));
            files++;
        }
        BOOST_REQUIRE(files > 0);
        pblocktree->WriteReindexing(false);
        fReindex = false;
        BOOST_REQUIRE(InitBlockIndex(Params()));
        // ThreadImport then connects the best chain, which runs ConnectBlock on every
        // replayed block.
        CValidationState state;
        BOOST_REQUIRE(ActivateBestChain(state, Params()));
    }

    uint256 funding;
    CAmount fundValue = 0;

    /** The coinbase of the next block template, a pre-v7 coinbase. */
    CMutableTransaction TemplateCoinbase()
    {
        CMutableTransaction coinbase(Template()->block.vtx[0]);
        BOOST_REQUIRE(!coinbase.v7Data.has_value());
        return coinbase;
    }

    /** Splits the coinbase of height 1 into four P2SH(OP_TRUE) coins at height 101, and mines to `to`. */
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
        funding = Txid(mtx);
        MineTo(to);
    }

    /** Funding coin n (0 to 2). */
    Spent FundCoin(uint32_t n) const { return {COutPoint(funding, n), fundValue}; }

    /** The kind ("none", "legacy" or "pq") and value of the coin at `outpoint` in pcoinsTip. */
    static std::pair<std::string, CAmount> Coin(const COutPoint& outpoint)
    {
        LOCK(cs_main);
        CCoins coins;
        if (!pcoinsTip->GetCoins(outpoint.hash, coins) || !coins.IsAvailable(outpoint.n)) {
            return {"none", 0};
        }
        return {coins.IsPqCoin(outpoint.n) ? "pq" : "legacy", coins.vout[outpoint.n].nValue};
    }

    /** Whether the block index holds `hash`. */
    static bool Known(const uint256& hash)
    {
        LOCK(cs_main);
        return mapBlockIndex.count(hash) > 0;
    }

    /**
     * case-180: the old binary follows the chain to H - 1 and rejects block H, a v7 or a
     * v5 coinbase at the NU8 height. The node then restarts on the NU8 binary, with or
     * without -reindex, and connects H when it arrives again, and then H + 1.
     */
    void RejectThenReconnect(bool v7Coinbase, bool reindex)
    {
        OldBinary();
        MineTo(H - 1);
        const uint256 oldTip = chainActive.Tip()->GetBlockHash();

        // Zakura mines H under NU8.
        NewBinary();
        const CBlock block = v7Coinbase ? NextBlockWith(NextV7Coinbase(), {}) : NextBlock();
        BOOST_REQUIRE(RejectAtTip(block) == std::nullopt);

        // The old binary rejects H, marks it failed, and keeps its tip. AcceptBlockHeader
        // has already added H to the block index, and it stays there until the restart.
        OldBinary();
        BOOST_CHECK_EQUAL(
            RejectAtTip(block).value_or("accepted"),
            v7Coinbase ? "bad-tx-v7-before-nu8" : "bad-tx-consensus-branch-id-mismatch");
        CValidationState state;
        ProcessNewBlock(state, Params(), NULL, &block, true, NULL);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == oldTip);
        BOOST_REQUIRE(Known(block.GetHash()));
        BOOST_CHECK(mapBlockIndex.at(block.GetHash())->nStatus & BLOCK_FAILED_VALID);
        BOOST_CHECK(!(mapBlockIndex.at(block.GetHash())->nStatus & BLOCK_HAVE_DATA));
        // Sent again, the old binary still refuses it.
        ProcessNewBlock(state, Params(), NULL, &block, true, NULL);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == oldTip);

        // The NU8 binary starts. Either path forgets H, so the node accepts it again.
        NewBinary();
        if (reindex) {
            Reindex();
        } else {
            Restart();
        }
        BOOST_CHECK(chainActive.Tip()->GetBlockHash() == oldTip);
        BOOST_CHECK_EQUAL(chainActive.Height(), H - 1);
        BOOST_CHECK(!Known(block.GetHash()));

        // The peer sends H again, and it connects without reconsiderblock.
        BOOST_REQUIRE(Process(block) == std::nullopt);
        BOOST_CHECK_EQUAL(chainActive.Height(), H);
        BOOST_REQUIRE(chainActive.Tip()->nCachedBranchId.has_value());
        BOOST_CHECK_EQUAL(chainActive.Tip()->nCachedBranchId.value(), NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId);
        BOOST_CHECK(chainActive.Tip()->nStatus & BLOCK_ACTIVATES_UPGRADE);
        MineBlock();
        BOOST_CHECK_EQUAL(chainActive.Height(), H + 1);

        // A later restart keeps the NU8 blocks.
        const uint256 tip = chainActive.Tip()->GetBlockHash();
        Restart();
        BOOST_CHECK(chainActive.Tip()->GetBlockHash() == tip);
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(nu8_upgrade_tests, Nu8UpgradeSetup)

// case-180 (a), restart: block H has a v7 coinbase.
BOOST_AUTO_TEST_CASE(old_binary_rejection_is_forgotten)
{
    RejectThenReconnect(true, false);
}

// case-180 (b), restart: block H has a v5 coinbase (case-113).
BOOST_AUTO_TEST_CASE(old_binary_rejection_of_a_v5_coinbase_is_forgotten)
{
    RejectThenReconnect(false, false);
}

// case-180 (c): restart with -reindex, for both coinbase versions.
BOOST_AUTO_TEST_CASE(old_binary_rejection_is_forgotten_on_reindex)
{
    RejectThenReconnect(true, true);
}

BOOST_AUTO_TEST_CASE(old_binary_rejection_of_a_v5_coinbase_is_forgotten_on_reindex)
{
    RejectThenReconnect(false, true);
}

// case-178 (nu8-290, nu8-313; D-15): a Regtest chain across NU8 with PQ outputs and PQ
// spends, NSM removals by transactions and by a v7 coinbase (ZIP 233), and FDLDF lockbox
// deposits (ZIP 1018). A -reindex replays every block through full validation and reaches
// the same tip, value pools, NSM balance and coins. The Testnet replay after a Common move
// runs on the campaign node (fz-peer, ip-18), never here.
BOOST_AUTO_TEST_CASE(reindex_revalidates_every_nu8_block)
{
    ScopedFundingStream fdldf(Consensus::FS_FDLDF_H3, H, H + 20, "FDLDF_POOL");
    Fund(H - 1);
    const CAmount fee = 10000;

    // Every PQ output locks to the single-key Bonsai body of one test key, and every PQ
    // input carries a Bonsai signature over its own digest (ZIP 273, ZIP 274).
    const auto seed = nu8_pq::KeySeed(0);
    const CScript body = nu8_pq::SingleKeyBody(nu8_pq::KeyOf(seed));
    const auto commitment = nu8_pq::CommitmentTo(body);
    auto pqInput = [&](const COutPoint& prevout, CAmount value) {
        return nu8_pq::Input{prevout, nu8_pq::PqCoin(value, body), nu8_pq::InputScript({}, body)};
    };

    // H: a v7 coinbase that removes 33 zatoshis and deposits into FDLDF, and a v7
    // transaction that creates two PQ outputs from a legacy coin.
    const CAmount pq0Value = 200000;
    const CAmount pq1Value = fundValue - fee - 1000 - pq0Value;
    nu8_pq::Spend create;
    create.legacy.push_back({FundCoin(0).prevout, CTxOut(fundValue, P2shOpTrue()), CScript() << ToByteVector(OpTrue())});
    create.outputs = {nu8_pq::LegacyOutput(1000, P2shOpTrue()), nu8_pq::PqOutput(pq0Value, commitment),
                      nu8_pq::PqOutput(pq1Value, commitment)};
    create.fee = fee;
    create.Build();
    auto spec = NextV7CoinbaseSpec(fee);
    spec.zip233Amount = 33;
    BOOST_REQUIRE_EQUAL(spec.deposits.size(), 1u);
    BOOST_CHECK_EQUAL(spec.deposits[0].first, Consensus::Lockbox::FDLDF_POOL);
    CreateAndProcessBlock({CMutableTransaction(create.tx)}, V7Coinbase(spec, coinbaseScript));
    // A v7 transaction's PQ output j is output n + j after its n legacy outputs.
    const COutPoint pq0(Txid(create), 1), pq1(Txid(create), 2);
    BOOST_REQUIRE(Coin(pq0) == std::make_pair(std::string("pq"), pq0Value));

    // H + 1: a signed PQ spend into a legacy and a PQ output, beside a removal of 5,000
    // zatoshis by a transaction that spends a legacy coin.
    const CAmount pq2Value = 50000 - fee;
    nu8_pq::Spend spend;
    spend.pq.push_back(pqInput(pq0, pq0Value));
    spend.outputs = {nu8_pq::LegacyOutput(150000, P2shOpTrue()), nu8_pq::PqOutput(pq2Value, commitment)};
    spend.fee = fee;
    spend.Build().SignSingleKey(0, seed);
    BOOST_REQUIRE_EQUAL(spend.VerifyPq(0), 0u);
    const auto removal = V7Removal(FundCoin(1), fee, 5000);
    CreateAndProcessBlock({CMutableTransaction(spend.tx), removal}, NextV7Coinbase(2 * fee));

    // H + 2: a spend of two PQ coins, one from the previous block, with no fee, so the
    // template's pre-v7 coinbase stays exact.
    const COutPoint pq2(Txid(spend), 1);
    nu8_pq::Spend chained;
    chained.pq = {pqInput(pq2, pq2Value), pqInput(pq1, pq1Value)};
    chained.outputs = {nu8_pq::LegacyOutput(pq2Value + pq1Value, P2shOpTrue())};
    chained.Build().SignSingleKey(0, seed).SignSingleKey(1, seed);
    CreateAndProcessBlock({CMutableTransaction(chained.tx)}, TemplateCoinbase());
    MineTo(H + 5);

    const std::vector<COutPoint> outpoints{
        COutPoint(Txid(create), 0), pq0, pq1, COutPoint(Txid(spend), 0), pq2,
        COutPoint(Txid(removal), 0), COutPoint(Txid(chained), 0), COutPoint(funding, 2)};
    std::vector<std::pair<std::string, CAmount>> coins;
    for (const auto& outpoint : outpoints) {
        coins.push_back(Coin(outpoint));
    }
    BOOST_CHECK(coins[1].first == "none" && coins[2].first == "none" && coins[4].first == "none");
    BOOST_CHECK(coins[3] == std::make_pair(std::string("legacy"), CAmount(150000)));
    const NodeState before = NodeState::Read(*pcoinsdbview);
    BOOST_REQUIRE(before.pools.at("fdldf").has_value() && before.pools.at("fdldf").value() > 0);
    BOOST_REQUIRE(before.pools.at("nsm").has_value());

    Reindex();

    const NodeState after = NodeState::Read(*pcoinsdbview);
    BOOST_CHECK(after.tip == before.tip);
    BOOST_CHECK_EQUAL(after.height, H + 5);
    for (const auto& [pool, value] : before.pools) {
        BOOST_CHECK_MESSAGE(after.pools.at(pool) == value, "pool " << pool);
    }
    BOOST_CHECK_EQUAL(after.transactions, before.transactions);
    BOOST_CHECK_EQUAL(after.outputs, before.outputs);
    BOOST_CHECK(after.coinsHash == before.coinsHash);
    BOOST_CHECK_EQUAL(after.coinsTotal, before.coinsTotal);
    for (size_t i = 0; i < outpoints.size(); i++) {
        BOOST_CHECK_MESSAGE(Coin(outpoints[i]) == coins[i], "outpoint " << i);
    }
    // Every replayed block connected under full validation.
    {
        LOCK(cs_main);
        for (int h = 1; h <= chainActive.Height(); h++) {
            BOOST_CHECK(chainActive[h]->IsValid(BLOCK_VALID_CONSENSUS));
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_MINING
