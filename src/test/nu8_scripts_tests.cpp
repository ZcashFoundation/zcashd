#include "test/nu8_chain_setup.h"
#include "test/nu8_pq_spend.h"

#include "chainparams.h"
#include "coins.h"
#include "consensus/consensus.h"
#include "key.h"
#include "main.h"
#include "script/standard.h"
#include "txdb.h"

#include <rust/bridge.h>
#include <rust/init.h>
#include <rust/types.h>

// Lane scripts-1: blocks at the NU8 height H and above whose v7 transactions spend PQ coins
// with real Bonsai signatures. ConnectBlock queues one check job per legacy and PQ input on
// the script-check threads, adds each PQ input's signature operations to the block total,
// and skips both kinds of check below the last checkpoint.

#ifdef ENABLE_MINING

using namespace nu8_pq;

namespace {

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

/** Arms a panic at a Rust entry point for the lifetime of the object. */
class ArmedPanic
{
public:
    explicit ArmedPanic(const char* entry) { ffi_guard::test_only_arm_panic(entry); }
    ~ArmedPanic() { ffi_guard::test_only_disarm_panic(); }
    ArmedPanic(const ArmedPanic&) = delete;
    ArmedPanic& operator=(const ArmedPanic&) = delete;
};

/** Restores regtest checkpoints on scope exit. */
class RegtestCheckpointsGuard
{
    MapCheckpoints previous;

public:
    explicit RegtestCheckpointsGuard(MapCheckpoints checkpoints)
        : previous(UpdateRegtestCheckpointsForTesting(std::move(checkpoints)))
    {
    }
    ~RegtestCheckpointsGuard() { UpdateRegtestCheckpointsForTesting(previous); }
    RegtestCheckpointsGuard(const RegtestCheckpointsGuard&) = delete;
    RegtestCheckpointsGuard& operator=(const RegtestCheckpointsGuard&) = delete;
};

/** Whether the coin at `outpoint` is unspent in pcoinsTip, and whether it is a PQ coin. */
std::pair<bool, bool> TipCoin(const COutPoint& outpoint)
{
    LOCK(cs_main);
    CCoins coins;
    if (!pcoinsTip->GetCoins(outpoint.hash, coins) || !coins.IsAvailable(outpoint.n)) {
        return {false, false};
    }
    return {true, coins.IsPqCoin(outpoint.n)};
}

/** Fixture that funds P2SH(OP_TRUE) coins at height 101 and mines to H. */
struct Nu8ScriptsSetup : public Nu8ChainSetup {
    uint256 funding;
    std::vector<CAmount> fundValues;

    /**
     * The next block with `txs` after a coinbase from the block template, unsolved. The
     * coinbase also collects the miner's share of `fees` (ZIP 235). The solution has the
     * length that Solve writes, so the block's size is final.
     */
    CBlock Assemble(const std::vector<CTransaction>& txs, CAmount fees = 0)
    {
        auto tmpl = Template();
        tmpl->block.vtx.resize(1);
        if (fees != 0) {
            CMutableTransaction coinbase(tmpl->block.vtx[0]);
            auto miner = std::find_if(coinbase.vout.begin(), coinbase.vout.end(), [&](const CTxOut& out) {
                return out.scriptPubKey == coinbaseScript;
            });
            BOOST_REQUIRE(miner != coinbase.vout.end());
            miner->nValue += Params().GetConsensus().MinerFeeShare(chainActive.Height() + 1, fees);
            tmpl->block.vtx[0] = coinbase;
        }
        for (const auto& tx : txs) {
            tmpl->block.vtx.push_back(tx);
        }
        unsigned int extraNonce = 0;
        const auto& consensus = Params().GetConsensus();
        IncrementExtraNonce(tmpl.get(), chainActive.Tip(), extraNonce, consensus);
        CBlock block = tmpl->block;
        const size_t n = consensus.nEquihashN;
        const size_t k = consensus.nEquihashK;
        block.nSolution.assign((size_t(1) << k) * (n / (k + 1) + 1) / 8, 0);
        return block;
    }

    /**
     * Processes the solved `block` and returns the reject reason, or nullopt if it became
     * the tip. With `precheck`, TestBlockValidity checks it first, because
     * ActivateBestChain drops the reason that ConnectBlock gives.
     */
    std::optional<std::string> Process(CBlock block, bool precheck = true)
    {
        std::string connectReason;
        if (precheck) {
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

    std::optional<std::string> MineWith(const std::vector<CTransaction>& txs, CAmount fees = 0)
    {
        CBlock block = Assemble(txs, fees);
        Solve(block);
        return Process(block);
    }

    void MineRequired(const std::vector<CTransaction>& txs, CAmount fees = 0)
    {
        const auto reject = MineWith(txs, fees);
        BOOST_REQUIRE_MESSAGE(!reject.has_value(), "block rejected: " + reject.value_or(""));
    }

    /** Splits the coinbase of height 1 into `count` P2SH(OP_TRUE) coins and mines to H. */
    void Fund(int count = 4)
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
        const CAmount value = prev.vout[0].nValue / count;
        for (int i = 0; i < count; i++) {
            fundValues.push_back(i + 1 == count ? prev.vout[0].nValue - (count - 1) * value : value);
            mtx.vout.emplace_back(fundValues.back(), P2shOpTrue());
        }
        const PrecomputedTransactionData txdata(mtx, {prev.vout[0]});
        BOOST_REQUIRE(SignSignature(
            keystore, prev.vout[0].scriptPubKey, mtx, txdata, 0, prev.vout[0].nValue, SIGHASH_ALL, branch));
        MineRequired({CTransaction(mtx)});
        funding = mtx.GetHash();
        MineTo(nu8Height);
    }

    /** A v7 legacy input that spends the funding coin `n`. */
    Input FundInput(uint32_t n) const
    {
        return {COutPoint(funding, n), CTxOut(fundValues.at(n), P2shOpTrue()), CScript() << ToBytes(OpTrue())};
    }

    /**
     * Mines a transaction that spends `from` to one PQ coin of `value` for each body of
     * `bodies`, after `legacyOutputs`, with the rest paid to P2SH(OP_TRUE). Returns the PQ
     * coins as unsigned PQ inputs.
     */
    std::vector<Input> PayToPq(
        const Input& from,
        const std::vector<CScript>& bodies,
        CAmount value,
        const std::vector<Output>& legacyOutputs = {})
    {
        Spend pay;
        pay.legacy.push_back(from);
        pay.outputs = legacyOutputs;
        CAmount rest = from.coin.nValue - value * CAmount(bodies.size());
        for (const Output& out : legacyOutputs) rest -= out.value;
        pay.outputs.push_back(LegacyOutput(rest, P2shOpTrue()));
        for (const CScript& body : bodies) {
            pay.outputs.push_back(PqOutput(value, CommitmentTo(body)));
        }
        pay.Build();
        MineRequired({pay.tx});
        const uint32_t firstPq = legacyOutputs.size() + 1;
        std::vector<Input> out;
        for (uint32_t j = 0; j < bodies.size(); j++) {
            out.push_back({COutPoint(pay.tx.GetHash(), firstPq + j), PqCoin(value, bodies[j]), InputScript({}, bodies[j])});
        }
        return out;
    }
};

/** A spend of `inputs` that pays their value to P2SH(OP_TRUE), unsigned. */
Spend SpendAll(const std::vector<Input>& inputs)
{
    Spend spend;
    CAmount value = 0;
    for (const Input& in : inputs) {
        spend.pq.push_back(in);
        value += in.coin.nValue;
    }
    spend.outputs.push_back(LegacyOutput(value, P2shOpTrue()));
    spend.Build();
    return spend;
}

/** The P2SH(OP_TRUE) scriptSig that pushes `size` bytes of padding before the redeem script. */
CScript PaddedP2shScriptSig(size_t size)
{
    BOOST_REQUIRE(size >= 259);
    // Pushes of 256 to 520 bytes cost 3 bytes each, so any size from 259 splits into them.
    const size_t pushes = (size + 522) / 523;
    CScript script;
    size_t left = size;
    for (size_t i = pushes; i > 0; i--) {
        const size_t part = left / i;
        script << Bytes(part - 3, 0xee);
        left -= part;
    }
    BOOST_REQUIRE_EQUAL(script.size(), size);
    return script << ToBytes(OpTrue());
}

/** The threshold body `<pk1> CHECKPQSIG <pk2> CHECKPQSIGADD ... <k> NUMEQUAL`. */
CScript ThresholdBody(const std::vector<Bytes>& keys, int64_t k)
{
    CScript body;
    for (size_t i = 0; i < keys.size(); i++) {
        body << keys[i] << (i == 0 ? OP_CHECKPQSIG : OP_CHECKPQSIGADD);
    }
    return body << k << OP_NUMEQUAL;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(nu8_scripts_tests, Nu8ScriptsSetup)

// case-42 (nu8-147, nu8-150, nu8-159, nu8-161, nu8-277, nu8-278, nu8-327): a block at
// H + 1 spends a single-key PQ coin with a 7,858-byte input script. A block whose input
// reveals the body without a signature, or with another key's signature, is invalid.
BOOST_AUTO_TEST_CASE(single_key_pq_spend_connects)
{
    Fund();
    const Seed seed = KeySeed(1);
    const CScript body = SingleKeyBody(KeyOf(seed));
    BOOST_REQUIRE_EQUAL(body.size(), 42);
    const auto coins = PayToPq(FundInput(0), {body}, 1000);

    Spend spend = SpendAll(coins);
    BOOST_CHECK(MineWith({spend.tx}).has_value());
    Spend wrongKey = spend;
    wrongKey.SetPqScriptSig(0, InputScript({Sign(KeySeed(2), spend.PqDigest(0))}, body));
    BOOST_CHECK(MineWith({wrongKey.tx}).has_value());
    BOOST_CHECK(TipCoin(coins[0].prevout).first);

    spend.SignSingleKey(0, seed);
    BOOST_CHECK_EQUAL(spend.pq[0].scriptSig.size(), 3 + 7812 + 1 + 42);
    MineRequired({spend.tx});
    BOOST_CHECK(!TipCoin(coins[0].prevout).first);
    BOOST_CHECK(TipCoin(COutPoint(spend.tx.GetHash(), 0)) == std::make_pair(true, false));
}

// case-62 (nu8-178, nu8-179, nu8-281, nu8-325): a PQ input counts the checking opcodes of
// its body, skipped ones included, or the checks that its size pays for (one per 7,812
// bytes), whichever is fewer. An input that does not reveal the committed body counts 0,
// and PQ outputs count nothing, even where their commitment holds CHECKSIG bytes.
BOOST_AUTO_TEST_CASE(pq_sigops_count_min_of_checks_and_budget)
{
    const Bytes signature(SIGNATURE_BYTES, 0x5a);
    auto threshold = [&](size_t n) {
        std::vector<Bytes> keys;
        for (size_t i = 0; i < n; i++) keys.push_back(Bytes(40, uint8_t(i)));
        const CScript body = ThresholdBody(keys, 2);
        Spend spend = SpendAll({{TestPrevout(0), PqCoin(1000, body), CScript()}});
        std::vector<Bytes> arguments(n - 2);
        arguments.push_back(signature);
        arguments.push_back(signature);
        spend.SetPqScriptSig(0, InputScript(arguments, body));
        return std::make_pair(spend.PqSigops(), spend.pq[0].scriptSig.size());
    };
    // 2-of-150: a 22,083-byte input pays for 2 checks of 150.
    const auto [sigops150, size150] = threshold(150);
    BOOST_CHECK_EQUAL(size150 / SIGNATURE_BYTES, 2);
    BOOST_CHECK_EQUAL(sigops150, 2);
    // 2-of-200: a 24,233-byte input pays for 3.
    const auto [sigops200, size200] = threshold(200);
    BOOST_CHECK_EQUAL(size200 / SIGNATURE_BYTES, 3);
    BOOST_CHECK_EQUAL(sigops200, 3);

    // A check in a skipped branch counts, given the budget for it.
    const Bytes key(40, 0x11);
    const CScript skipped = CScript() << OP_0 << OP_IF << key << OP_CHECKPQSIG << OP_ENDIF << key << OP_CHECKPQSIG << OP_NIP;
    Spend skip = SpendAll({{TestPrevout(0), PqCoin(1000, skipped), CScript()}});
    skip.SetPqScriptSig(0, InputScript({Bytes(SIGNATURE_BYTES, 0xee), signature}, skipped));
    BOOST_CHECK_EQUAL(skip.PqSigops(), 2);

    // Two inputs add up; an input that reveals another body counts 0.
    const CScript single = CScript() << key << OP_CHECKPQSIG;
    Spend two = SpendAll({{TestPrevout(0), PqCoin(1000, single), CScript()}, {TestPrevout(1), PqCoin(1000, single), CScript()}});
    two.SetPqScriptSig(0, InputScript({signature}, single));
    two.SetPqScriptSig(1, InputScript({signature}, single));
    BOOST_CHECK_EQUAL(two.PqSigops(), 2);
    two.SetPqScriptSig(1, InputScript({signature}, CScript() << key << OP_CHECKPQSIGVERIFY << OP_1));
    BOOST_CHECK_EQUAL(two.PqSigops(), 1);
    two.SetPqScriptSig(1, CScript() << OP_NOP);
    BOOST_CHECK_EQUAL(two.PqSigops(), 1);

    // A commitment whose second byte is CHECKMULTISIG, which the legacy counter would read
    // as an opcode of the coin script `OP_0 push1 ...`.
    CScript body;
    for (int64_t i = 0;; i++) {
        body = CScript() << i << OP_DROP << OP_1;
        const Commitment commitment = CommitmentTo(body);
        if (commitment[1] == OP_CHECKMULTISIG) break;
    }
    Spend pay;
    pay.legacy.push_back({TestPrevout(2), CTxOut(2000, P2shOpTrue()), CScript() << ToBytes(OpTrue())});
    pay.outputs = {LegacyOutput(1000, P2shOpTrue()), PqOutput(1000, CommitmentTo(body))};
    pay.Build();
    BOOST_CHECK_EQUAL(pay.PqSigops(), 0);
    BOOST_CHECK_EQUAL(GetLegacySigOpCount(pay.tx), 0);
}

// GetPqSigOpCount follows `CCoins::IsPqCoin` rather than script bytes, and short-circuits
// coinbase transactions and v7 transactions without PQ inputs before crossing into Rust.
BOOST_AUTO_TEST_CASE(pq_sigops_ignores_legacy_coins_and_short_circuits)
{
    const Bytes key(40, 0x22);
    const CScript body = CScript() << key << OP_CHECKPQSIG;
    const Bytes signature(SIGNATURE_BYTES, 0x5a);
    const CScript inputScript = InputScript({signature}, body);

    // Output 0 is a legacy output whose scriptPubKey is identical to a PQ coin's 34-byte
    // encoding `[0x00, 0x01, commitment]`; output 1 is an actual PQ output for `body`.
    Spend funding;
    funding.legacy.push_back({TestPrevout(0), CTxOut(2000, OpTrue()), CScript()});
    funding.outputs = {
        LegacyOutput(1000, PqCoin(1000, body).scriptPubKey),
        PqOutput(1000, CommitmentTo(body)),
    };
    funding.Build();
    const uint256 fundingTxid = funding.tx.GetHash();

    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    view.ModifyNewCoins(fundingTxid)->FromTx(funding.tx, 1);
    const CCoins* coins = view.AccessCoins(fundingTxid);
    BOOST_REQUIRE(coins != nullptr);
    BOOST_REQUIRE(!coins->IsPqCoin(0));
    BOOST_REQUIRE(coins->IsPqCoin(1));

    // A PQ input spending the legacy coin with PQ-like script bytes must count 0 sigops.
    Spend legacyOnly;
    legacyOnly.pq.push_back({COutPoint(fundingTxid, 0), PqCoin(1000, body), inputScript});
    legacyOnly.outputs = {LegacyOutput(1000, OpTrue())};
    legacyOnly.Build();
    BOOST_CHECK_EQUAL(GetPqSigOpCount(legacyOnly.tx, view), 0U);

    // With legacy-spoof coin at PQ input 0 and a real PQ coin at PQ input 1, input 0
    // counts 0 while input 1 stays index-aligned and counts 1.
    Spend mixed;
    mixed.pq.push_back({COutPoint(fundingTxid, 0), PqCoin(1000, body), inputScript});
    mixed.pq.push_back({COutPoint(fundingTxid, 1), PqCoin(1000, body), inputScript});
    mixed.outputs = {LegacyOutput(2000, OpTrue())};
    mixed.Build();
    BOOST_CHECK_EQUAL(GetPqSigOpCount(mixed.tx, view), 1U);

    // Non-PQ v7 transactions and coinbases short-circuit without calling `v7::pq_sigops`.
    {
        ArmedPanic armed("v7::pq_sigops");
        BOOST_CHECK_EQUAL(GetPqSigOpCount(funding.tx, view), 0U);
        CMutableTransaction cb;
        cb.vin.emplace_back(COutPoint(), CScript() << OP_0);
        cb.vout.emplace_back(1000, OpTrue());
        BOOST_CHECK_EQUAL(GetPqSigOpCount(CTransaction(cb), view), 0U);
    }
}

// The mempool entry of a v7 transaction counts its PQ signature operations, as
// ConnectBlock does, so that the miner's sigop budget holds them.
BOOST_AUTO_TEST_CASE(mempool_entry_counts_pq_sigops)
{
    Fund();
    const Seed seed = KeySeed(8);
    const CScript body = SingleKeyBody(KeyOf(seed));
    const auto pq = PayToPq(FundInput(0), {body}, 1000000);
    Spend spend = SpendAll(pq);
    spend.fee = 100000;
    spend.outputs[0].value -= spend.fee;
    spend.Build();
    spend.SignSingleKey(0, seed);

    LOCK(cs_main);
    CValidationState state;
    BOOST_REQUIRE_MESSAGE(
        AcceptToMemoryPool(Params(), mempool, state, spend.tx, false, nullptr), state.GetRejectReason());
    LOCK(mempool.cs);
    const auto entry = mempool.mapTx.find(spend.tx.GetHash());
    BOOST_REQUIRE(entry != mempool.mapTx.end());
    BOOST_CHECK_EQUAL(entry->GetSigOpCount(), 1);
}

// case-83 (nu8-57, nu8-58, nu8-268): one transaction spends a P2PKH coin and two PQ coins
// to a legacy and a PQ output. Each signature signs its own input's digest, so the same
// signatures fail with the PQ inputs swapped.
BOOST_AUTO_TEST_CASE(legacy_and_pq_inputs_in_one_transaction)
{
    Fund();
    const CKey key = CKey::TestOnlyRandomKey(true);
    const CScript p2pkh = GetScriptForDestination(key.GetPubKey().GetID());
    const Seed seedA = KeySeed(3);
    const Seed seedB = KeySeed(4);
    const CScript bodyA = SingleKeyBody(KeyOf(seedA));
    const CScript bodyB = SingleKeyBody(KeyOf(seedB));
    const auto pq = PayToPq(FundInput(0), {bodyA, bodyB}, 1000, {LegacyOutput(5000, p2pkh)});
    // PayToPq puts `legacyOutputs` first.
    const Input legacy{COutPoint(pq[0].prevout.hash, 0), CTxOut(5000, p2pkh), CScript()};

    auto build = [&](const std::vector<Input>& pqInputs) {
        Spend spend;
        spend.legacy = {legacy};
        spend.pq = pqInputs;
        spend.outputs = {LegacyOutput(6000, P2shOpTrue()), PqOutput(1000, CommitmentTo(bodyA))};
        return spend.Build();
    };
    Spend spend = build(pq);
    std::vector<unsigned char> ecdsa;
    BOOST_REQUIRE(key.Sign(spend.LegacyDigest(0), ecdsa));
    ecdsa.push_back(SIGHASH_ALL);
    spend.SetLegacyScriptSig(0, CScript() << ecdsa << ToByteVector(key.GetPubKey()));
    spend.SignSingleKey(0, seedA);
    spend.SignSingleKey(1, seedB);

    Spend swapped = build({spend.pq[1], spend.pq[0]});
    swapped.SetLegacyScriptSig(0, spend.legacy[0].scriptSig);
    BOOST_CHECK(MineWith({swapped.tx}).has_value());

    MineRequired({spend.tx});
    BOOST_CHECK(!TipCoin(legacy.prevout).first);
    BOOST_CHECK(!TipCoin(pq[0].prevout).first);
    BOOST_CHECK(!TipCoin(pq[1].prevout).first);
    BOOST_CHECK(TipCoin(COutPoint(spend.tx.GetHash(), 0)) == std::make_pair(true, false));
    BOOST_CHECK(TipCoin(COutPoint(spend.tx.GetHash(), 1)) == std::make_pair(true, true));
}

// case-84 (nu8-31, nu8-65, nu8-270), reduced to the pools the test builder can sign: a
// legacy input and output, a PQ input and output, two Sapling outputs with proofs and a
// binding signature, and a fee. Sapling spends and Orchard and Ironwood actions need a
// signing builder that zcashd-compat lacks (decision sc-6). From NU8 the Sapling pool takes
// no deposits (ZIP 219), so the Sapling outputs carry no value; outputs of 1,000 each are
// rejected.
BOOST_AUTO_TEST_CASE(every_pool_in_one_transaction)
{
    // TestingSetup loads only the verifying keys; the Sapling outputs need a proving key.
    const auto sproutPath = (ZC_GetParamsDir() / "sprout-groth16.params").native();
    static_assert(sizeof(fs::path::value_type) == sizeof(codeunit), "librustzcash not configured correctly");
    init::zksnark_params(
        rust::String(reinterpret_cast<const codeunit*>(sproutPath.data()), sproutPath.size()),
        true);

    Fund();
    const Seed seed = KeySeed(5);
    const CScript body = SingleKeyBody(KeyOf(seed));
    const auto pq = PayToPq(FundInput(0), {body}, 10000);

    const CAmount in = fundValues[1] + 10000;
    auto build = [&](CAmount saplingValue) {
        Spend spend;
        spend.legacy = {FundInput(1)};
        spend.pq = pq;
        spend.saplingOutputs = 2;
        spend.saplingValue = saplingValue;
        spend.fee = 10000;
        spend.outputs = {
            LegacyOutput(in - 20000 - 2 * saplingValue, P2shOpTrue()), PqOutput(10000, CommitmentTo(body))};
        spend.Build();
        spend.SignSingleKey(0, seed);
        return spend;
    };

    const Spend deposit = build(1000);
    BOOST_CHECK_EQUAL(MineWith({deposit.tx}, deposit.fee).value_or(""), "bad-tx-v7-sapling-negative-valuebalance");

    const Spend spend = build(0);

    CAmount saplingBefore;
    {
        LOCK(cs_main);
        saplingBefore = chainActive.Tip()->nChainSaplingValue.value_or(0);
    }
    MineRequired({spend.tx}, spend.fee);
    BOOST_CHECK(!TipCoin(pq[0].prevout).first);
    BOOST_CHECK(TipCoin(COutPoint(spend.tx.GetHash(), 0)) == std::make_pair(true, false));
    BOOST_CHECK(TipCoin(COutPoint(spend.tx.GetHash(), 1)) == std::make_pair(true, true));
    LOCK(cs_main);
    BOOST_CHECK_EQUAL(chainActive.Tip()->nChainSaplingValue.value_or(0), saplingBefore);
}

// case-123 (nu8-178, nu8-325): the block total of legacy, P2SH and PQ signature
// operations may reach 20,000, not 20,001. A 20-of-20 PQ input adds 20.
BOOST_AUTO_TEST_CASE(block_sigops_at_20000_and_20001)
{
    Fund();
    std::vector<Seed> seeds;
    std::vector<Bytes> keys;
    for (uint32_t i = 0; i < 20; i++) {
        seeds.push_back(KeySeed(200 + i));
        keys.push_back(ToBytes(KeyOf(seeds.back())));
    }
    const CScript body = ThresholdBody(keys, 20);
    const auto pq = PayToPq(FundInput(0), {body}, 1000);
    Spend spend = SpendAll(pq);
    std::vector<Bytes> slots;
    for (const Seed& seed : seeds) slots.push_back(Sign(seed, spend.PqDigest(0)));
    std::reverse(slots.begin(), slots.end());
    spend.SetPqScriptSig(0, InputScript(slots, body));
    BOOST_REQUIRE_EQUAL(spend.PqSigops(), 20);
    BOOST_REQUIRE_EQUAL(GetLegacySigOpCount(spend.tx), 0);

    // The legacy sigops of a filler transaction make up the rest: each CHECKMULTISIG byte
    // of an output script counts 20 and each CHECKSIG byte 1.
    const unsigned int coinbase = GetLegacySigOpCount(Assemble({}).vtx[0]);
    auto filler = [&](unsigned int sigops) {
        Bytes script(sigops / 20, OP_CHECKMULTISIG);
        script.insert(script.end(), sigops % 20, OP_CHECKSIG);
        Spend fill;
        fill.legacy = {FundInput(1)};
        fill.outputs = {LegacyOutput(fundValues[1], CScript(script.begin(), script.end()))};
        fill.Build();
        BOOST_REQUIRE_EQUAL(GetLegacySigOpCount(fill.tx), sigops);
        return fill.tx;
    };
    BOOST_CHECK_EQUAL(
        MineWith({filler(MAX_BLOCK_SIGOPS + 1 - 20 - coinbase), spend.tx}).value_or("connected"), "bad-blk-sigops");
    MineRequired({filler(MAX_BLOCK_SIGOPS - 20 - coinbase), spend.tx});
}

// case-124 (nu8-178, nu8-181, nu8-325): a block of 2,000,000 bytes filled with single-key
// PQ spends connects, and the same block one byte longer does not. Its first transaction
// is over 320,000 bytes, the relay limit, which blocks do not apply.
BOOST_AUTO_TEST_CASE(full_block_of_pq_inputs)
{
    Fund();
    const Seed seed = KeySeed(6);
    const CScript body = SingleKeyBody(KeyOf(seed));
    const size_t inputs = 252;
    const auto pq = PayToPq(FundInput(0), std::vector<CScript>(inputs, body), 1000);

    std::vector<CTransaction> txs;
    for (size_t first = 0; first < inputs;) {
        const size_t count = first == 0 ? 42 : 21;
        Spend spend = SpendAll(std::vector<Input>(pq.begin() + first, pq.begin() + first + count));
        for (size_t j = 0; j < count; j++) spend.SignSingleKey(j, seed);
        txs.push_back(spend.tx);
        first += count;
    }
    BOOST_CHECK_GT(::GetSerializeSize(txs[0], SER_NETWORK, PROTOCOL_VERSION), 320000);

    // The last transaction spends a P2SH(OP_TRUE) coin whose scriptSig pads the block. No
    // txid or digest commits to a scriptSig, so padding changes no signature.
    Spend pad;
    pad.legacy = {FundInput(1)};
    pad.outputs = {LegacyOutput(fundValues[1], P2shOpTrue())};
    pad.Build();
    auto padded = [&](size_t padding) {
        std::vector<CTransaction> all = txs;
        all.push_back(Spend(pad).SetLegacyScriptSig(0, PaddedP2shScriptSig(padding)).tx);
        return Assemble(all);
    };
    const size_t base = ::GetSerializeSize(padded(300), SER_NETWORK, PROTOCOL_VERSION);
    BOOST_REQUIRE_LT(base, MAX_BLOCK_SIZE);
    const size_t padding = 300 + MAX_BLOCK_SIZE - base;
    BOOST_REQUIRE_LE(padding, 9000);

    CBlock over = padded(padding + 1);
    BOOST_REQUIRE_EQUAL(::GetSerializeSize(over, SER_NETWORK, PROTOCOL_VERSION), MAX_BLOCK_SIZE + 1);
    Solve(over);
    BOOST_CHECK_EQUAL(Process(over).value_or("connected"), "bad-blk-length");

    CBlock full = padded(padding);
    BOOST_REQUIRE_EQUAL(::GetSerializeSize(full, SER_NETWORK, PROTOCOL_VERSION), MAX_BLOCK_SIZE);
    Solve(full);
    BOOST_CHECK(!Process(full).has_value());
    BOOST_CHECK(!TipCoin(pq[inputs - 1].prevout).first);
}

// Lane scripts-1 (nd-25): below the last checkpoint ConnectBlock skips the checks of v7
// legacy and PQ input scripts, as it skips every script check there. It still runs
// CheckTxInputs, so a PQ input that spends a legacy coin fails.
BOOST_AUTO_TEST_CASE(v7_script_checks_skipped_below_a_checkpoint)
{
    Fund();
    const Seed seed = KeySeed(7);
    const CScript body = SingleKeyBody(KeyOf(seed));
    const auto pq = PayToPq(FundInput(0), {body}, 1000);

    // A legacy input that reveals the wrong redeem script and a PQ input with 7,812
    // wrong signature bytes.
    Spend bad;
    bad.legacy = {FundInput(1)};
    bad.legacy[0].scriptSig = CScript() << ToBytes(CScript() << OP_2);
    bad.pq = pq;
    bad.outputs = {LegacyOutput(fundValues[1] + 1000, P2shOpTrue())};
    bad.Build();
    bad.SetPqScriptSig(0, InputScript({Bytes(SIGNATURE_BYTES, 0x5a)}, body));
    {
        // Above every checkpoint the block is invalid. TestBlockValidity does not mark it
        // invalid, so the same block can connect below the checkpoint later.
        CBlock block = Assemble({bad.tx});
        Solve(block);
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(!TestNewBlockAtTipValidity(state, Params(), block, false));
    }

    Spend kinds;
    kinds.pq = {{FundInput(2).prevout, FundInput(2).coin, InputScript({}, body)}};
    kinds.outputs = {LegacyOutput(fundValues[2], P2shOpTrue())};
    kinds.Build();

    const int height = chainActive.Height() + 1;
    const uint256 genesis = Params().GenesisBlock().GetHash();
    auto belowCheckpoint = [&](const std::vector<CTransaction>& txs) {
        CBlock block = Assemble(txs);
        Solve(block);
        RegtestCheckpointsGuard guard({{0, genesis}, {height, block.GetHash()}});
        return Process(block, false);
    };
    // ActivateBestChain drops the reason, bad-txns-pq-input-spends-legacy-coin.
    BOOST_CHECK(belowCheckpoint({kinds.tx}).has_value());
    BOOST_CHECK(!belowCheckpoint({bad.tx}).has_value());
    BOOST_CHECK(!TipCoin(pq[0].prevout).first);
}

// Decision D-16: a Rust panic in `v7::pq_sigops` or on a `CCheckQueue` worker thread in
// `v7::Precomputed::verify_legacy_input` / `verify_pq_input` during ConnectBlock is a
// local error (`state.IsError()`, `!state.IsInvalid()`, 0 DoS), does not poison the block
// with `BLOCK_FAILED_VALID`, and lets the exact same block connect once disarmed.
BOOST_AUTO_TEST_CASE(v7_bridge_panic_keeps_block_retryable)
{
    BOOST_REQUIRE_GT(nScriptCheckThreads, 0);
    Fund();
    const Seed seed = KeySeed(10);
    const CScript body = SingleKeyBody(KeyOf(seed));
    const auto pq = PayToPq(FundInput(0), {body, body}, 1000);

    Spend spend;
    spend.legacy = {FundInput(1), FundInput(2)};
    spend.pq = pq;
    spend.outputs = {LegacyOutput(fundValues[1] + fundValues[2] + 2000, P2shOpTrue())};
    spend.Build();
    spend.SignSingleKey(0, seed);
    spend.SignSingleKey(1, seed);

    CBlock block = Assemble({spend.tx});
    Solve(block);
    const int heightBefore = chainActive.Height();

    for (const char* entry : {
             "v7::pq_sigops",
             "v7::Precomputed::verify_legacy_input",
             "v7::Precomputed::verify_pq_input",
         }) {
        {
            ArmedPanic armed(entry);
            CValidationState state;
            BOOST_CHECK_MESSAGE(
                !ProcessNewBlock(state, Params(), NULL, &block, true, NULL), entry);
            BOOST_CHECK_MESSAGE(state.IsError(), entry);
            int dos = 0;
            BOOST_CHECK_MESSAGE(!state.IsInvalid(dos), entry);
            BOOST_CHECK_EQUAL(dos, 0);
        }
        BOOST_CHECK_EQUAL(chainActive.Height(), heightBefore);
        {
            LOCK(cs_main);
            const auto it = mapBlockIndex.find(block.GetHash());
            BOOST_REQUIRE(it != mapBlockIndex.end());
            BOOST_CHECK_EQUAL(it->second->nStatus & BLOCK_FAILED_MASK, 0U);
        }
    }

    CValidationState state;
    BOOST_CHECK(ActivateBestChain(state, Params()));
    BOOST_CHECK(state.IsValid());
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block.GetHash());
    BOOST_CHECK(!TipCoin(FundInput(1).prevout).first);
    BOOST_CHECK(!TipCoin(FundInput(2).prevout).first);
    BOOST_CHECK(!TipCoin(pq[0].prevout).first);
    BOOST_CHECK(!TipCoin(pq[1].prevout).first);
}

// Decision D-16: a Rust panic in `v7::pq_sigops`, `verify_legacy_input`, or
// `verify_pq_input` during AcceptToMemoryPool is a local error with no DoS score, and the
// same transaction is accepted once the panic is disarmed.
BOOST_AUTO_TEST_CASE(v7_bridge_panic_adds_no_mempool_dos_score)
{
    Fund();
    const CKey key = CKey::TestOnlyRandomKey(true);
    const CScript p2pkh = GetScriptForDestination(key.GetPubKey().GetID());
    const Seed seed = KeySeed(11);
    const CScript body = SingleKeyBody(KeyOf(seed));
    const auto pq = PayToPq(FundInput(0), {body}, 1000000, {LegacyOutput(1000000, p2pkh)});
    const Input legacy{COutPoint(pq[0].prevout.hash, 0), CTxOut(1000000, p2pkh), CScript()};

    Spend spend;
    spend.legacy = {legacy};
    spend.pq = pq;
    spend.fee = 200000;
    spend.outputs = {LegacyOutput(2000000 - spend.fee, p2pkh)};
    spend.Build();
    std::vector<unsigned char> ecdsa;
    BOOST_REQUIRE(key.Sign(spend.LegacyDigest(0), ecdsa));
    ecdsa.push_back(SIGHASH_ALL);
    spend.SetLegacyScriptSig(0, CScript() << ecdsa << ToByteVector(key.GetPubKey()));
    spend.SignSingleKey(0, seed);

    for (const char* entry : {
             "v7::pq_sigops",
             "v7::Precomputed::verify_legacy_input",
             "v7::Precomputed::verify_pq_input",
         }) {
        {
            ArmedPanic armed(entry);
            LOCK(cs_main);
            CValidationState state;
            BOOST_CHECK_MESSAGE(
                !AcceptToMemoryPool(Params(), mempool, state, spend.tx, false, nullptr), entry);
            BOOST_CHECK_MESSAGE(state.IsError(), entry);
            int dos = 0;
            BOOST_CHECK_MESSAGE(!state.IsInvalid(dos), entry);
            BOOST_CHECK_EQUAL(dos, 0);
        }
        BOOST_CHECK(!mempool.exists(spend.tx.GetHash()));
    }

    LOCK(cs_main);
    CValidationState state;
    BOOST_REQUIRE_MESSAGE(
        AcceptToMemoryPool(Params(), mempool, state, spend.tx, false, nullptr),
        state.GetRejectReason());
    BOOST_CHECK(state.IsValid());
    BOOST_CHECK(mempool.exists(spend.tx.GetHash()));
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_MINING
