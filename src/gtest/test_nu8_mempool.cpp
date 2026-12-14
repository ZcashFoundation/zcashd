#include <gtest/gtest.h>

#include "policy/policy.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "serialize.h"
#include "test/nu8_pq_spend.h"
#include "txmempool.h"
#include "zip317.h"

#include <rust/bridge.h>

#include <string>
#include <tuple>
#include <utility>
#include <vector>

// Lane mempool-1: the mempool policy that Zakura applies to v7 transactions (ZIP 273
// "Relay policy" and "Fees"; decisions D-13 and D-14). The Boost suite
// `nu8_mempool_tests` checks admission on a chain; these tests check the counts that it
// relies on.

using namespace nu8_pq;

namespace {

/** A PQ input script of exactly `size` bytes: one push of `size - 3` bytes (PUSHDATA2). */
CScript ScriptOfSize(size_t size)
{
    EXPECT_GE(size, 259u);
    EXPECT_LE(size, 65535u + 3);
    const CScript script = CScript() << Bytes(size - 3, 0x5a);
    EXPECT_EQ(script.size(), size);
    return script;
}

/** The bytes that ZIP 317 counts for a PQ input whose script is `size` bytes long. */
size_t PqInputBytes(size_t size)
{
    return PQ_INPUT_FIXED_SIZE + GetSizeOfCompactSize(size) + size;
}

/** A v7 transaction with one PQ input whose script is `size` bytes and `pqOutputs` PQ outputs. */
CTransaction PqTransaction(size_t size, size_t pqOutputs)
{
    Spend spend;
    const CScript body = CScript() << OP_TRUE;
    spend.pq.push_back({TestPrevout(0), PqCoin(1000 * CAmount(pqOutputs), body), CScript()});
    for (size_t j = 0; j < pqOutputs; j++) {
        spend.outputs.push_back(PqOutput(1000, CommitmentTo(body)));
    }
    spend.Build();
    spend.SetPqScriptSig(0, ScriptOfSize(size));
    return spend.tx;
}

} // namespace

// The constants that the wallet (im-wallet-4) reads.
TEST(NU8Mempool, ExportedPolicyConstants)
{
    EXPECT_EQ(MEMPOOL_MARGINAL_FEE, 400);
    EXPECT_EQ(MEMPOOL_MINIMUM_FEE, 800);
    EXPECT_EQ(MARGINAL_FEE, 1000);
    EXPECT_EQ(MAX_MEMPOOL_TX_SIZE, 320000u);
    EXPECT_EQ(MAX_STANDARD_PQ_SCRIPTSIG_SIZE, 166912u);
    EXPECT_EQ(MAX_MEMPOOL_PACKAGE_TRANSACTIONS, 3u);
    EXPECT_EQ(CTxOut::GetPqDustThreshold(), 57);
    EXPECT_EQ(PQ_INPUT_BYTES_PER_ACTION, 800u);
    EXPECT_EQ(PQ_INPUT_FIXED_SIZE, 42u);
    EXPECT_EQ(PQ_OUTPUT_SIZE, 42u);
}

// A PQ spend paying 400 zatoshis per action covers relay. One zatoshi less
// leaves one action unpaid.
TEST(NU8Mempool, Zip317CountsPqEntries)
{
    const std::vector<CTxIn> noInputs;
    const std::vector<CTxOut> noOutputs;
    auto count = [&](const std::vector<size_t>& sizes, size_t pqOutputs) {
        return CalculateLogicalActionCount(
            noInputs, noOutputs, 0, 0, 0, 0, sizes, pqOutputs, 0, TRANSPARENT_INPUT_BYTES_PER_ACTION);
    };

    // One byte below, at and above ten actions, including the CompactSize prefix.
    for (const auto& [size, actions] : std::vector<std::pair<size_t, size_t>>{
             {7954, 10}, {7955, 10}, {7956, 11}}) {
        EXPECT_EQ(PqInputBytes(size), 45 + size);
        EXPECT_EQ(count({size}, 0), actions) << size;
    }
    // A 252-byte script uses a one-byte length. A 253-byte script needs three.
    EXPECT_EQ(count({252, 460}, 0), 1u); // 295 + 505
    EXPECT_EQ(count({253, 459}, 0), 2u); // 298 + 504
    EXPECT_EQ(count({251, 461}, 0), 1u); // 294 + 506, scale only after adding
    EXPECT_EQ(count({7858}, 0), 10u);
    EXPECT_EQ(count({7858, 7858}, 0), 20u);
    EXPECT_EQ(count(std::vector<size_t>(10, 7858), 0), 99u);
    EXPECT_EQ(count(std::vector<size_t>(32, 7858), 0), 317u);

    // With the v7 sighash record, 179 legacy bytes leave room for exactly
    // 1,505 PQ bytes in three actions. Neither input type rounds up separately.
    const Bytes ops(136, OP_1);
    const std::vector<CTxIn> legacy{CTxIn(TestPrevout(0), CScript(ops.begin(), ops.end()))};
    auto mixed = [&](size_t scriptSize) {
        return CalculateLogicalActionCount(
            legacy, noOutputs, 0, 0, 0, 0, {scriptSize}, 0,
            V7_SIGHASH_INFO_SIZE, TRANSPARENT_INPUT_BYTES_PER_ACTION);
    };
    EXPECT_EQ(mixed(1460), 3u);
    EXPECT_EQ(mixed(1461), 4u);
    // PQ outputs count 42 bytes each against 34-byte steps.
    for (const auto& [outputs, actions] : std::vector<std::pair<size_t, size_t>>{
             {1, 2}, {2, 3}, {3, 4}, {4, 5}, {5, 7}}) {
        EXPECT_EQ(count({}, outputs), actions) << outputs;
    }
    // Legacy and PQ outputs share tx_out_total_size: 34 + 42 bytes is 3 actions, not 1 + 2.
    const std::vector<CTxOut> p2pkh{CTxOut(1000, CScript() << OP_DUP << OP_HASH160 << Bytes(20, 1) << OP_EQUALVERIFY << OP_CHECKSIG)};
    EXPECT_EQ(CalculateLogicalActionCount(noInputs, p2pkh, 0, 0, 0, 0, {}, 1, 0, TRANSPARENT_INPUT_BYTES_PER_ACTION), 3u);
    // Without PQ entries, the count is ZIP 317's.
    EXPECT_EQ(CalculateLogicalActionCount(noInputs, p2pkh, 0, 0, 0, 0, {}, 0, 0, TRANSPARENT_INPUT_BYTES_PER_ACTION), 1u);

    // A v7 transaction counts the scripts and outputs that it carries.
    for (const auto& [size, outputs, actions] : std::vector<std::tuple<size_t, size_t, size_t>>{
             {7955, 1, 10}, {7956, 1, 11}, {7858, 1, 10}, {300, 5, 7}}) {
        const CTransaction tx = PqTransaction(size, outputs);
        ASSERT_EQ(tx.GetV7().GetShape().pq_inputs.size(), 1u);
        EXPECT_EQ(tx.GetV7().GetShape().pq_inputs[0].script_size, size);
        EXPECT_EQ(tx.GetLogicalActionCount(), actions) << size << " " << outputs;
        EXPECT_EQ(tx.GetMempoolConventionalFee(), 400 * CAmount(actions));
        EXPECT_EQ(tx.GetConventionalFee(), 1000 * CAmount(actions));
        EXPECT_EQ(CalculateMempoolUnpaidActionCount(actions, 400 * actions), 0u);
        EXPECT_EQ(CalculateMempoolUnpaidActionCount(actions, 400 * actions - 1), 1u);
    }
    // Below the two grace actions the mempool still asks for 800.
    EXPECT_EQ(CalculateMempoolConventionalFee(1), 800);
    EXPECT_EQ(CalculateMempoolUnpaidActionCount(1, 799), 1u);
    EXPECT_EQ(CalculateMempoolUnpaidActionCount(1, 800), 0u);
}

// The mempool counts 160 aggregate legacy transparent input bytes per action at every height, in
// every version, and a v7 transaction adds each legacy input's 2-byte sighash record (Zakura
// `zip317::conventional_actions`). Two 160-byte legacy inputs fill two actions in v4,
// and their sighash records push a v7 spend of them into a third.
TEST(NU8Mempool, Zip317CountsLegacyInputsIn160ByteActions)
{
    // 119 OP_1s make a 36 + 1 + 119 + 4 = 160-byte input.
    const Bytes ops(119, OP_1);
    const CScript scriptSig(ops.begin(), ops.end());

    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    for (uint32_t i = 0; i < 2; i++) {
        mtx.vin.emplace_back(TestPrevout(i), scriptSig);
    }
    const CTransaction v4(mtx);
    ASSERT_EQ(::GetSerializeSize(v4.vin[0], SER_NETWORK, PROTOCOL_VERSION), 160u);
    EXPECT_EQ(v4.GetLogicalActionCount(), 2u);

    Spend v7;
    for (uint32_t i = 0; i < 2; i++) {
        v7.legacy.push_back({TestPrevout(i), CTxOut(1000, CScript() << OP_TRUE), scriptSig});
    }
    v7.outputs.push_back(LegacyOutput(2000, CScript() << OP_TRUE));
    v7.Build();
    ASSERT_EQ(v7.tx.vin.size(), 2u);
    ASSERT_EQ(::GetSerializeSize(v7.tx.vin[0], SER_NETWORK, PROTOCOL_VERSION), 160u);
    EXPECT_EQ(v7.tx.GetLogicalActionCount(), 3u);
}

// case-93 (nu8-185, nu8-333): a PQ output below 57 zatoshis is dust; the legacy P2PKH
// threshold stays 54.
TEST(NU8Mempool, PqDustThreshold)
{
    const CScript body = CScript() << OP_TRUE;
    EXPECT_TRUE(PqCoin(56, body).IsPqDust());
    EXPECT_FALSE(PqCoin(57, body).IsPqDust());
    const CScript p2pkh = CScript() << OP_DUP << OP_HASH160 << Bytes(20, 1) << OP_EQUALVERIFY << OP_CHECKSIG;
    EXPECT_TRUE(CTxOut(53, p2pkh).IsDust());
    EXPECT_FALSE(CTxOut(54, p2pkh).IsDust());
}
