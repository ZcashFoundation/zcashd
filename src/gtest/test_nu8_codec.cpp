#include <gtest/gtest.h>

#include "amount.h"
#include "core_memusage.h"
#include "main.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/standard.h"
#include "streams.h"
#include "version.h"

#include <rust/bridge.h>
#include <rust/ffi_guard.h>

#include <array>
#include <functional>
#include <ios>
#include <memory>
#include <string>
#include <vector>

// Lane codec-1: v7 transactions (ZIP 248) parse and write through Common, and
// CTransaction holds their legacy view (N1). The transactions come from Common's
// from-parts constructor (v7_test::new_builder); v7_test::mutate makes the encodings that
// Common never writes.

namespace {

constexpr uint32_t NU8_BRANCH_ID = 0x42e13092;
constexpr uint32_t SEQUENCE_FINAL = 0xffffffff;

using Bytes = std::vector<uint8_t>;

rust::Slice<const uint8_t> Slice(const Bytes& bytes)
{
    return {bytes.data(), bytes.size()};
}

Bytes ToBytes(const rust::Vec<uint8_t>& vec)
{
    return Bytes(vec.begin(), vec.end());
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

/** The little-endian encoding of `value`, as v7 encodes amounts. */
Bytes LittleEndian(uint64_t value)
{
    Bytes out(8);
    for (size_t i = 0; i < 8; i++) {
        out[i] = (value >> (8 * i)) & 0xff;
    }
    return out;
}

const CScript& P2shOpTrue()
{
    static const CScript script = GetScriptForDestination(CScriptID(CScript() << OP_TRUE));
    return script;
}

/** A scriptSig of one push of twenty `byte`s, so that its encoding is unique in a test. */
Bytes PushOf20(uint8_t byte)
{
    Bytes out(21, byte);
    out[0] = 20;
    return out;
}

/**
 * A v7 builder with one legacy input worth `coin` and one P2SH(OP_TRUE) output, paying
 * `fee`. The input's scriptSig is PushOf20(0x5a).
 */
rust::Box<v7_test::V7TestBuilder> LegacyBuilder(CAmount coin = 100000, CAmount fee = 1000)
{
    auto builder = v7_test::new_builder();
    builder->set_header(NU8_BRANCH_ID, 0);
    builder->add_legacy_input(Filled(1), 0, Slice(PushOf20(0x5a)), SEQUENCE_FINAL, coin);
    builder->add_legacy_output(coin - fee, Slice(ToBytes(P2shOpTrue())));
    builder->set_fee(fee);
    return builder;
}

/** LegacyBuilder plus a PQ input worth `pqCoin` whose scriptSig is `pqScriptSig`. */
rust::Box<v7_test::V7TestBuilder> PqBuilder(const Bytes& pqScriptSig, CAmount pqCoin = 50000)
{
    auto builder = LegacyBuilder();
    builder->add_pq_input(Filled(2), 1, Slice(pqScriptSig), SEQUENCE_FINAL, pqCoin);
    builder->add_pq_output(pqCoin, v7_test::pq_commitment(0));
    return builder;
}

/** A v7 coinbase transaction for height 200 with 94 bytes of `coinbaseData`. */
rust::Box<v7_test::V7TestBuilder> CoinbaseBuilder(const Bytes& coinbaseData)
{
    const uint64_t subsidy = 312500000;
    const std::vector<uint32_t> ids{0};
    const std::vector<uint64_t> deposits{subsidy / 10};
    auto builder = v7_test::new_builder();
    builder->set_header(NU8_BRANCH_ID, 0);
    builder->set_coinbase(
        200, subsidy, {ids.data(), ids.size()}, {deposits.data(), deposits.size()}, 0,
        Slice(coinbaseData));
    builder->add_legacy_output(subsidy - subsidy / 10, Slice(ToBytes(P2shOpTrue())));
    return builder;
}

Bytes Build(const rust::Box<v7_test::V7TestBuilder>& builder)
{
    return ToBytes(builder->build());
}

template <typename T>
T Parse(const Bytes& bytes)
{
    CDataStream ss(
        reinterpret_cast<const char*>(bytes.data()),
        reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    T out;
    ss >> out;
    EXPECT_TRUE(ss.empty()) << ss.size() << " bytes left unread";
    return out;
}

template <typename T>
Bytes Serialize(const T& value)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << value;
    return Bytes(ss.begin(), ss.end());
}

/** Expects `bytes` not to parse as a transaction. */
void ExpectParseError(const Bytes& bytes)
{
    EXPECT_THROW(Parse<CTransaction>(bytes), std::ios_base::failure);
}

/** One transaction of every kind the builder makes. */
std::vector<std::pair<std::string, Bytes>> Transactions()
{
    std::vector<std::pair<std::string, Bytes>> out;
    out.emplace_back("legacy", Build(LegacyBuilder()));
    out.emplace_back("pq", Build(PqBuilder(PushOf20(0x6b))));

    auto pqOnly = v7_test::new_builder();
    pqOnly->set_header(NU8_BRANCH_ID, 1000);
    pqOnly->add_pq_input(Filled(3), 0, Slice(PushOf20(0x6b)), SEQUENCE_FINAL, 70000);
    pqOnly->add_pq_output(60000, v7_test::pq_commitment(1));
    pqOnly->set_fee(10000);
    out.emplace_back("pq-only", Build(pqOnly));

    auto shielded = LegacyBuilder(100000, 0);
    shielded->set_lock_time(77);
    shielded->set_sapling(2, 1, 700);
    shielded->set_orchard(2, 300);
    shielded->set_ironwood(1, -1000);
    shielded->set_zip233_amount(0);
    out.emplace_back("shielded", Build(shielded));

    auto nsm = LegacyBuilder(100000, 2000);
    nsm->set_zip233_amount(5000);
    nsm->set_delta(0, 7000);
    out.emplace_back("nsm", Build(nsm));

    out.emplace_back("coinbase", Build(CoinbaseBuilder(Bytes(94, 0x01))));
    return out;
}

/** Arms a panic at a Rust entry point for the lifetime of the object. */
class ArmedPanic
{
public:
    explicit ArmedPanic(const char* entry) { ffi_guard::test_only_arm_panic(entry); }
    ~ArmedPanic() { ffi_guard::test_only_disarm_panic(); }
};

/** Runs `call` with a panic armed at `entry`, and expects a RustPanicError. */
void ExpectRustPanicError(const char* entry, const std::function<void()>& call)
{
    ArmedPanic armed(entry);
    try {
        call();
        ADD_FAILURE() << entry << " returned without an error";
    } catch (const RustPanicError& e) {
        const std::string what = e.what();
        EXPECT_EQ(what.rfind(std::string(entry) + ": " + RUST_PANIC_PREFIX + entry, 0), 0u) << what;
    } catch (const std::exception& e) {
        ADD_FAILURE() << entry << " threw unexpected exception type: " << e.what();
    }
}

/** Runs `call` with a panic armed at `entry`, and expects a rust::Error panic. */
void ExpectRawRustPanic(const char* entry, const std::function<void()>& call)
{
    ArmedPanic armed(entry);
    try {
        call();
        ADD_FAILURE() << entry << " returned without an error";
    } catch (const rust::Error& e) {
        EXPECT_TRUE(IsRustPanic(e)) << e.what();
        const std::string what = e.what();
        EXPECT_NE(what.find(std::string(RUST_PANIC_PREFIX) + entry), std::string::npos) << what;
    } catch (const std::exception& e) {
        ADD_FAILURE() << entry << " threw unexpected exception type: " << e.what();
    }
}

} // namespace

// case-183 (ndc-12), nd-5, nd-6: a transaction that Common wrote parses into CTransaction
// and CMutableTransaction and writes back to the same bytes, so a v7 transaction that
// Zakura re-encodes through Common (zakura-chain/src/transaction.rs:2197-2210) keeps its
// txid, auth digest and size. Blocks of v7 transactions keep their size too.
TEST(NU8Codec, CommonRoundTripIsByteIdentical) {
    CBlock block;
    for (const auto& [name, bytes] : Transactions()) {
        SCOPED_TRACE(name);
        const CTransaction tx = Parse<CTransaction>(bytes);
        ASSERT_TRUE(tx.IsV7());
        EXPECT_FALSE(tx.IsNull());
        EXPECT_TRUE(tx.fOverwintered);
        EXPECT_EQ(tx.nVersion, V7_TX_VERSION);
        EXPECT_EQ(tx.nVersionGroupId, V7_VERSION_GROUP_ID);
        EXPECT_EQ(tx.GetConsensusBranchId().value_or(0), NU8_BRANCH_ID);
        EXPECT_EQ(Serialize(tx), bytes);
        EXPECT_EQ(::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION), bytes.size());
        EXPECT_FALSE(tx.GetAuthDigest().IsNull());

        const CMutableTransaction mtx = Parse<CMutableTransaction>(bytes);
        EXPECT_EQ(Serialize(mtx), bytes);
        const CTransaction fromMutable(mtx);
        EXPECT_EQ(fromMutable.GetHash(), tx.GetHash());
        EXPECT_EQ(fromMutable.GetAuthDigest(), tx.GetAuthDigest());
        EXPECT_EQ(Serialize(CMutableTransaction(tx)), bytes);

        // Each transaction has its own txid.
        for (const auto& other : block.vtx) {
            EXPECT_NE(other.GetHash(), tx.GetHash());
        }
        block.vtx.push_back(tx);
    }

    const Bytes blockBytes = Serialize(block);
    EXPECT_EQ(::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION), blockBytes.size());
    const CBlock parsed = Parse<CBlock>(blockBytes);
    ASSERT_EQ(parsed.vtx.size(), block.vtx.size());
    for (size_t i = 0; i < block.vtx.size(); i++) {
        EXPECT_EQ(parsed.vtx[i].GetHash(), block.vtx[i].GetHash());
    }
    EXPECT_EQ(Serialize(parsed), blockBytes);
}

// N1, nu8-258: vin and vout hold only the legacy inputs and outputs. nLockTime comes from
// the transparent bundle, and nExpiryHeight and the branch ID come from the header. A v7
// coinbase is a coinbase without a vin[0] (nu8-51).
TEST(NU8Codec, LegacyViewHoldsOnlyLegacyEntries) {
    auto builder = PqBuilder(PushOf20(0x6b));
    builder->set_header(NU8_BRANCH_ID, 1234);
    builder->set_lock_time(99);
    const CTransaction tx = Parse<CTransaction>(Build(builder));
    ASSERT_EQ(tx.vin.size(), 1u);
    EXPECT_EQ(tx.vin[0].prevout, COutPoint(uint256(std::vector<unsigned char>(32, 1)), 0));
    EXPECT_EQ(ToBytes(tx.vin[0].scriptSig), PushOf20(0x5a));
    EXPECT_EQ(tx.vin[0].nSequence, SEQUENCE_FINAL);
    ASSERT_EQ(tx.vout.size(), 1u);
    EXPECT_EQ(tx.vout[0].nValue, 99000);
    EXPECT_EQ(tx.vout[0].scriptPubKey, P2shOpTrue());
    EXPECT_EQ(tx.nLockTime, 99u);
    EXPECT_EQ(tx.nExpiryHeight, 1234u);
    EXPECT_FALSE(tx.IsCoinBase());

    const auto& shape = tx.GetV7().GetShape();
    ASSERT_EQ(shape.pq_inputs.size(), 1u);
    EXPECT_EQ(shape.pq_inputs[0].prevout_n, 1u);
    ASSERT_EQ(shape.pq_outputs.size(), 1u);
    EXPECT_EQ(shape.pq_outputs[0].value, 50000);
    EXPECT_EQ(shape.pq_outputs[0].script[0], 0);  // format 0
    EXPECT_EQ(shape.pq_outputs[0].script[1], 1);  // Bonsai
    const auto commitment = v7_test::pq_commitment(0);
    EXPECT_TRUE(std::equal(commitment.begin(), commitment.end(), shape.pq_outputs[0].script.begin() + 2));
    EXPECT_EQ(shape.transparent_delta, 1000);
    EXPECT_EQ(shape.fee_delta, -1000);

    // A PQ input alone carries the lock time. Without legacy or PQ inputs the field is
    // absent, and the lock time is 0 (nu8-258).
    auto pqInputOnly = v7_test::new_builder();
    pqInputOnly->set_header(NU8_BRANCH_ID, 0);
    pqInputOnly->set_lock_time(99);
    pqInputOnly->add_pq_input(Filled(3), 0, Slice(PushOf20(0x6b)), SEQUENCE_FINAL, 1000);
    pqInputOnly->add_legacy_output(1000, Slice(ToBytes(P2shOpTrue())));
    const CTransaction pqOnly = Parse<CTransaction>(Build(pqInputOnly));
    EXPECT_TRUE(pqOnly.vin.empty());
    EXPECT_EQ(pqOnly.nLockTime, 99u);

    auto outputsOnly = v7_test::new_builder();
    outputsOnly->set_header(NU8_BRANCH_ID, 0);
    outputsOnly->set_lock_time(99);
    outputsOnly->set_sapling(1, 0, 1000);
    outputsOnly->add_legacy_output(1000, Slice(ToBytes(P2shOpTrue())));
    const CTransaction noInputs = Parse<CTransaction>(Build(outputsOnly));
    EXPECT_TRUE(noInputs.vin.empty());
    EXPECT_EQ(noInputs.nLockTime, 0u);

    const CTransaction coinbase = Parse<CTransaction>(Build(CoinbaseBuilder(Bytes(94, 0x01))));
    EXPECT_TRUE(coinbase.IsCoinBase());
    EXPECT_TRUE(coinbase.vin.empty());
    EXPECT_EQ(coinbase.nExpiryHeight, 200u);
    const auto& cbShape = coinbase.GetV7().GetShape();
    EXPECT_TRUE(cbShape.is_coinbase);
    EXPECT_EQ(cbShape.block_height, 200u);
    EXPECT_EQ(cbShape.block_subsidy, 312500000);
    ASSERT_EQ(cbShape.lockbox_deposits.size(), 1u);
    EXPECT_EQ(cbShape.lockbox_deposits[0].lockbox_id, 0u);
    EXPECT_EQ(cbShape.lockbox_deposits[0].value, 31250000);
    EXPECT_EQ(cbShape.coinbase_delta, 312500000 - 31250000);
}

// case-30 (nu8-140, nu8-146): a PQ output value from 0 to MAX_MONEY decodes; MAX_MONEY + 1
// and a negative value are parse errors, as in Zakura's codec and Common.
TEST(NU8Codec, PqOutputValueRange) {
    for (CAmount value : {CAmount(0), CAmount(56), CAmount(57), MAX_MONEY}) {
        auto builder = LegacyBuilder();
        builder->add_pq_input(Filled(2), 0, Slice(PushOf20(0x6b)), SEQUENCE_FINAL, value);
        builder->add_pq_output(value, v7_test::pq_commitment(0));
        const CTransaction tx = Parse<CTransaction>(Build(builder));
        ASSERT_EQ(tx.GetV7().GetShape().pq_outputs.size(), 1u);
        EXPECT_EQ(tx.GetV7().GetShape().pq_outputs[0].value, value);
    }

    // A value whose encoding occurs once, to edit in place.
    const uint64_t marker = 0x000123456789abcd;
    ASSERT_LE(marker, uint64_t(MAX_MONEY));
    auto builder = LegacyBuilder();
    builder->add_pq_input(Filled(2), 0, Slice(PushOf20(0x6b)), SEQUENCE_FINAL, marker);
    builder->add_pq_output(marker, v7_test::pq_commitment(0));
    const Bytes valid = Build(builder);
    Parse<CTransaction>(valid);
    for (uint64_t value : {uint64_t(MAX_MONEY) + 1, ~uint64_t(0)}) {
        SCOPED_TRACE(value);
        ExpectParseError(ToBytes(v7_test::mutate(
            Slice(valid), Slice(LittleEndian(marker)), Slice(LittleEndian(value)))));
    }
}

// case-26, nu8-379 to nu8-381 (D-8), for the legacy and PQ input slots: only sighashInfo
// `01 00` (variant 0, no associated data) decodes. A zero-length sighashInfo, an undefined
// variant, and variant 0 with associated data are parse errors. fz-vectors'
// tab:sighashinfo covers the Sapling, Orchard and Ironwood slots.
TEST(NU8Codec, SighashInfoMustBeVariantZeroWithoutData) {
    const Bytes valid = Build(PqBuilder(PushOf20(0x6b)));
    Parse<CTransaction>(valid);
    for (uint8_t fill : {uint8_t(0x5a), uint8_t(0x6b)}) {
        SCOPED_TRACE(int(fill));
        // sighashInfo, then the scriptSig with its length.
        Bytes slot{0x01, 0x00, 21};
        const Bytes scriptSig = PushOf20(fill);
        slot.insert(slot.end(), scriptSig.begin(), scriptSig.end());
        for (const Bytes& sighashInfo : std::vector<Bytes>{
                 {0x00}, {0x01, 0x01}, {0x01, 0x02}, {0x01, 0xff}, {0x02, 0x00, 0x00}}) {
            Bytes edited = sighashInfo;
            edited.insert(edited.end(), slot.begin() + 2, slot.end());
            ExpectParseError(ToBytes(v7_test::mutate(Slice(valid), Slice(slot), Slice(edited))));
        }
    }
}

// case-172 (ndc-1), nu8-51: PQ output commitments, PQ input scripts and coinbaseData stay
// out of vin and vout, so they add no legacy sigops. 0xac to 0xaf are the CHECKSIG and
// CHECKMULTISIG opcodes.
TEST(NU8Codec, LegacySigOpsSkipPqEntriesAndCoinbaseData) {
    // (a) A v7 coinbase whose coinbaseData is 94 bytes of OP_CHECKMULTISIG.
    const CTransaction coinbase = Parse<CTransaction>(Build(CoinbaseBuilder(Bytes(94, 0xae))));
    EXPECT_EQ(GetLegacySigOpCount(coinbase), 0u);

    // (b) PQ commitments full of sigop bytes, and (c) PQ inputs whose scripts are sigop
    // opcodes outside any push.
    std::array<uint8_t, 32> commitment;
    for (size_t i = 0; i < commitment.size(); i++) {
        commitment[i] = 0xac + (i % 4);
    }
    auto builder = LegacyBuilder();
    builder->add_pq_input(Filled(2), 0, Slice(Bytes{0xac, 0xad, 0xae, 0xaf}), SEQUENCE_FINAL, 5000);
    builder->add_pq_output(5000, commitment);
    const CTransaction pq = Parse<CTransaction>(Build(builder));
    EXPECT_EQ(GetLegacySigOpCount(pq), 0u);

    // (d) One P2PKH output adds one legacy sigop.
    const CScript p2pkh = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 7))));
    builder->add_legacy_output(0, Slice(ToBytes(p2pkh)));
    EXPECT_EQ(GetLegacySigOpCount(Parse<CTransaction>(Build(builder))), 1u);

    // (e) Control: a v5 coinbase whose scriptSig holds the same bytes counts them.
    CMutableTransaction v5;
    v5.fOverwintered = true;
    v5.nVersion = ZIP225_TX_VERSION;
    v5.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
    v5.nConsensusBranchId = NU8_BRANCH_ID;
    v5.vin.emplace_back();
    for (int i = 0; i < 94; i++) {
        v5.vin[0].scriptSig << OP_CHECKMULTISIG;
    }
    v5.vout.emplace_back(0, P2shOpTrue());
    // An inaccurate count charges 20 sigops for each CHECKMULTISIG (CScript::GetSigOpCount).
    EXPECT_EQ(GetLegacySigOpCount(CTransaction(v5)), 94u * 20);
}

// nu8-386: the Sapling, Orchard and Ironwood accessors return mValuePoolDeltas[2..4], and 0
// for an absent entry (Envelope::value_pool_delta).
TEST(NU8Codec, BalancingValuesComeFromDeltasOrZero) {
    auto withDeltas = LegacyBuilder(100000, 0);
    withDeltas->set_sapling(1, 1, 700);
    withDeltas->set_orchard(1, 300);
    withDeltas->set_ironwood(2, -200);
    const CTransaction tx = Parse<CTransaction>(Build(withDeltas));
    EXPECT_EQ(tx.GetValueBalanceSapling(), 700);
    EXPECT_EQ(tx.GetOrchardBundle().GetValueBalance(), 300);
    EXPECT_EQ(tx.GetIronwoodBundle().GetValueBalance(), -200);
    EXPECT_EQ(tx.GetSaplingSpendsCount(), 1u);
    EXPECT_EQ(tx.GetSaplingOutputsCount(), 1u);
    EXPECT_EQ(tx.GetOrchardBundle().GetNumActions(), 1u);
    EXPECT_EQ(tx.GetIronwoodBundle().GetNumActions(), 2u);
    const auto& shape = tx.GetV7().GetShape();
    EXPECT_EQ(shape.sapling_delta, 700);
    EXPECT_EQ(shape.orchard_delta, 300);
    EXPECT_EQ(shape.ironwood_delta, -200);

    // Bundles whose balance is 0 have no entry.
    auto zero = LegacyBuilder(100000, 0);
    zero->set_sapling(1, 1, 0);
    zero->set_orchard(1, 0);
    zero->set_ironwood(1, 0);
    const CTransaction zeroTx = Parse<CTransaction>(Build(zero));
    EXPECT_TRUE(zeroTx.GetSaplingBundle().IsPresent());
    EXPECT_TRUE(zeroTx.GetOrchardBundle().IsPresent());
    EXPECT_TRUE(zeroTx.GetIronwoodBundle().IsPresent());
    EXPECT_EQ(zeroTx.GetValueBalanceSapling(), 0);
    EXPECT_EQ(zeroTx.GetOrchardBundle().GetValueBalance(), 0);
    EXPECT_EQ(zeroTx.GetIronwoodBundle().GetValueBalance(), 0);

    // Without bundles, the accessors return empty bundles.
    const CTransaction none = Parse<CTransaction>(Build(LegacyBuilder()));
    EXPECT_FALSE(none.GetSaplingBundle().IsPresent());
    EXPECT_FALSE(none.GetOrchardBundle().IsPresent());
    EXPECT_FALSE(none.GetIronwoodBundle().IsPresent());
    EXPECT_EQ(none.GetValueBalanceSapling(), 0);
    EXPECT_EQ(none.GetOrchardBundle().GetValueBalance(), 0);
    EXPECT_EQ(none.GetIronwoodBundle().GetValueBalance(), 0);
}

// V7Data copies with box_clone, and each copy outlives the transaction it came from.
TEST(NU8Codec, V7DataCopiesAssignsAndDestroys) {
    const Bytes bytes = Build(PqBuilder(PushOf20(0x6b)));
    auto original = std::make_unique<CTransaction>(Parse<CTransaction>(bytes));
    const uint256 txid = original->GetHash();

    CTransaction copy(*original);
    CMutableTransaction mutableCopy(*original);
    V7Data data = original->GetV7();
    CTransaction assigned;
    assigned = *original;
    original.reset();

    EXPECT_EQ(Serialize(copy), bytes);
    EXPECT_EQ(Serialize(mutableCopy), bytes);
    EXPECT_EQ(Serialize(assigned), bytes);
    EXPECT_EQ(copy.GetHash(), txid);
    EXPECT_EQ(assigned.GetHash(), txid);

    V7Data dataCopy(data);
    V7Data moved(std::move(data));
    dataCopy = moved;
    const V7Data& alias = dataCopy;
    dataCopy = alias;
    EXPECT_EQ(dataCopy.GetShape().pq_outputs.size(), 1u);

    CTransaction movedTx(std::move(mutableCopy));
    EXPECT_EQ(movedTx.GetHash(), txid);
    EXPECT_EQ(Serialize(movedTx), bytes);

    // Reading a v5 transaction into a CTransaction that held a v7 one clears its v7 form.
    CMutableTransaction v5;
    v5.fOverwintered = true;
    v5.nVersion = ZIP225_TX_VERSION;
    v5.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
    v5.nConsensusBranchId = NU8_BRANCH_ID;
    v5.vout.emplace_back(0, P2shOpTrue());
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << v5;
    CMutableTransaction reused(copy);
    ss >> reused;
    EXPECT_FALSE(CTransaction(reused).IsV7());

    // Mutating a v7 CMutableTransaction's header to v5 without calling v7Data.reset()
    // must not leave stale v7Data on the constructed CTransaction (copy or move).
    const CTransaction coinbase = Parse<CTransaction>(Build(CoinbaseBuilder(Bytes(94, 0x01))));
    ASSERT_TRUE(coinbase.IsV7());
    ASSERT_TRUE(coinbase.IsCoinBase());
    CMutableTransaction mutatedToV5(coinbase);
    mutatedToV5.nVersion = ZIP225_TX_VERSION;
    mutatedToV5.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
    ASSERT_TRUE(mutatedToV5.v7Data.has_value());

    const CTransaction copiedV5(mutatedToV5);
    EXPECT_FALSE(copiedV5.IsV7());
    EXPECT_FALSE(copiedV5.IsCoinBase());
    EXPECT_EQ(copiedV5.nVersion, ZIP225_TX_VERSION);
    EXPECT_EQ(copiedV5.nVersionGroupId, ZIP225_VERSION_GROUP_ID);

    CMutableTransaction mutatedMove(mutatedToV5);
    const CTransaction movedV5(std::move(mutatedMove));
    EXPECT_FALSE(movedV5.IsV7());
    EXPECT_FALSE(movedV5.IsCoinBase());
    EXPECT_EQ(movedV5.GetHash(), copiedV5.GetHash());

    // Conversely, a v7 header without v7Data cannot construct a CTransaction.
    CMutableTransaction missingV7;
    missingV7.fOverwintered = true;
    missingV7.nVersion = V7_TX_VERSION;
    missingV7.nVersionGroupId = V7_VERSION_GROUP_ID;
    EXPECT_THROW(CTransaction{missingV7}, std::ios_base::failure);
}

// RecursiveDynamicUsage accounts for V7Data's Rust transaction and V7Shape vectors so
// PQ-only and other v7 transactions report their true memory footprint in the mempool.
TEST(NU8Codec, RecursiveDynamicUsageAccountsForV7Data) {
    for (const auto& [name, bytes] : Transactions()) {
        SCOPED_TRACE(name);
        const CTransaction tx = Parse<CTransaction>(bytes);
        const CMutableTransaction mtx = Parse<CMutableTransaction>(bytes);
        EXPECT_GE(RecursiveDynamicUsage(tx), bytes.size());
        EXPECT_GE(RecursiveDynamicUsage(mtx), bytes.size());
    }

    auto makePqOnly = [](size_t scriptSigLen) {
        auto builder = v7_test::new_builder();
        builder->set_header(NU8_BRANCH_ID, 0);
        const Bytes sig(scriptSigLen, 0x51);
        builder->add_pq_input(Filled(4), 0, Slice(sig), SEQUENCE_FINAL, 70000);
        builder->add_pq_output(60000, v7_test::pq_commitment(1));
        builder->set_fee(10000);
        return Build(builder);
    };

    const Bytes smallBytes = makePqOnly(32);
    const Bytes largeBytes = makePqOnly(16384);
    const CTransaction smallTx = Parse<CTransaction>(smallBytes);
    const CTransaction largeTx = Parse<CTransaction>(largeBytes);
    ASSERT_TRUE(smallTx.vin.empty() && smallTx.vout.empty());
    ASSERT_TRUE(largeTx.vin.empty() && largeTx.vout.empty());

    const size_t smallUsage = RecursiveDynamicUsage(smallTx);
    const size_t largeUsage = RecursiveDynamicUsage(largeTx);
    EXPECT_GE(smallUsage, smallBytes.size());
    EXPECT_GE(largeUsage, largeBytes.size());
    EXPECT_GE(largeUsage - smallUsage, 16384u - 32u);

    const CMutableTransaction smallMtx = Parse<CMutableTransaction>(smallBytes);
    const CMutableTransaction largeMtx = Parse<CMutableTransaction>(largeBytes);
    EXPECT_GE(RecursiveDynamicUsage(largeMtx) - RecursiveDynamicUsage(smallMtx), 16384u - 32u);
}

// SignatureHash refuses v7 transactions, and every caller treats that as a failed
// signature. It never returns a digest of another transaction version. Each v7 signature
// signs its own ZIP 248 digest instead (test_nu8_digests.cpp).
TEST(NU8Codec, SignatureHashRefusesV7) {
    const CTransaction tx = Parse<CTransaction>(Build(LegacyBuilder()));
    const PrecomputedTransactionData txdata(tx, {CTxOut(100000, P2shOpTrue())});
    EXPECT_THROW(
        SignatureHash(P2shOpTrue(), tx, 0, SIGHASH_ALL, 100000, NU8_BRANCH_ID, txdata),
        std::logic_error);
    EXPECT_THROW(
        SignatureHash(CScript(), tx, NOT_AN_INPUT, SIGHASH_ALL, 0, NU8_BRANCH_ID, txdata),
        std::logic_error);
}

// D-16: each v7 bridge entry that this lane fills returns a panic as an error, and
// V7Data codec helpers throw specifically RustPanicError (not std::ios_base::failure).
TEST(NU8Codec, V7EntriesRunUnderTheGuard) {
    const Bytes bytes = Build(PqBuilder(PushOf20(0x6b)));
    const CTransaction tx = Parse<CTransaction>(bytes);
    for (const char* entry : {"v7::parse", "v7::Tx::shape", "v7::Tx::legacy_transparent",
                              "v7::Tx::sapling_bundle", "v7::Tx::orchard_bundle",
                              "v7::Tx::ironwood_bundle"}) {
        ExpectRustPanicError(entry, [&] { Parse<CTransaction>(bytes); });
    }
    ExpectRustPanicError("v7::Tx::write", [&] { Serialize(tx); });
    ExpectRawRustPanic("v7::Tx::box_clone", [&] { CTransaction copy(tx); });
    ExpectRawRustPanic("v7_test::build", [&] { Build(LegacyBuilder()); });
    ExpectRawRustPanic("v7_test::mutate", [&] {
        v7_test::mutate(Slice(bytes), Slice(Bytes{0x5a}), Slice(Bytes{0x5b}));
    });

    // MapRustPanicToError must map v7 codec and clone panics to state.IsError() (never
    // state.IsInvalid()), keeping blocks retryable with zero DoS penalty.
    for (const char* entry : {"v7::parse", "v7::Tx::shape", "v7::Tx::legacy_transparent"}) {
        ArmedPanic armed(entry);
        CValidationState state;
        EXPECT_FALSE(MapRustPanicToError("test", state, [&] {
            Parse<CTransaction>(bytes);
            return true;
        }));
        EXPECT_TRUE(state.IsError());
        EXPECT_FALSE(state.IsInvalid());
    }
    {
        ArmedPanic armed("v7::Tx::write");
        CValidationState state;
        EXPECT_FALSE(MapRustPanicToError("test", state, [&] {
            Serialize(tx);
            return true;
        }));
        EXPECT_TRUE(state.IsError());
        EXPECT_FALSE(state.IsInvalid());
    }
    {
        ArmedPanic armed("v7::Tx::box_clone");
        CValidationState state;
        EXPECT_FALSE(MapRustPanicToError("test", state, [&] {
            CTransaction copy(tx);
            return true;
        }));
        EXPECT_TRUE(state.IsError());
        EXPECT_FALSE(state.IsInvalid());
    }
}
