#include <gtest/gtest.h>

#include "amount.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/validation.h"
#include "gtest/utils.h"
#include "main.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/standard.h"
#include "streams.h"
#include "uint256.h"
#include "util/strencodings.h"
#include "version.h"

#include <rust/bridge.h>
#include <rust/ffi_guard.h>

#include <array>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

// Lane digests-1: each signature of a v7 transaction signs its own ZIP 248 digest (sighash
// variant 0). `PrecomputedTransactionData` computes the digests once from the coins that
// the transaction spends, through Common's `V7SignatureHashes` (`v7::precompute`). Every
// digest commits to every spent coin, legacy and PQ (S.3, S.4 and S.4b). The batch
// validators check each shielded signature against its own digest, and the bundle
// validity cache keys a v7 bundle on all of them.

namespace {

constexpr uint32_t NU8_BRANCH_ID = 0x42e13092;
constexpr uint32_t SEQUENCE_FINAL = 0xffffffff;

using Bytes = std::vector<uint8_t>;
/**
 * Signature digests as `uint256::GetHex` prints them, as the test vectors give them, by
 * the labels of `v7_test::signature_digests`.
 */
using Digests = std::map<std::string, std::string>;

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

const CScript& OpTrue()
{
    static const CScript script = CScript() << OP_TRUE;
    return script;
}

/** Encodes outputs as `v7::precompute` and the test builder read them. */
Bytes Encode(const std::vector<CTxOut>& outputs)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << outputs;
    return Bytes(ss.begin(), ss.end());
}

/** A PQ coin as the coin set stores it (decision D-10): format ‖ scheme ‖ commitment. */
CTxOut PqCoin(CAmount value, uint8_t commitment, uint8_t scheme = 1)
{
    std::vector<unsigned char> script{0, scheme};
    script.insert(script.end(), 32, commitment);
    return CTxOut(value, CScript(script.begin(), script.end()));
}

CTransaction Parse(const std::string& hex)
{
    CDataStream ss(ParseHex(hex), SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    ss >> tx;
    EXPECT_TRUE(tx.IsV7());
    return tx;
}

CTransaction Build(const rust::Box<v7_test::V7TestBuilder>& builder)
{
    const auto bytes = builder->build();
    CDataStream ss(
        reinterpret_cast<const char*>(bytes.data()),
        reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    CTransaction tx;
    ss >> tx;
    EXPECT_TRUE(tx.IsV7());
    return tx;
}

/** The digests of `txdata`. Throws `rust::Error` if they are unavailable. */
Digests DigestsOf(const PrecomputedTransactionData& txdata)
{
    EXPECT_TRUE(txdata.v7Precomputed.has_value());
    Digests out;
    for (const auto& digest : v7_test::signature_digests(*txdata.v7Precomputed.value())) {
        out[std::string(digest.label)] = uint256::FromRawBytes(digest.digest).GetHex();
    }
    return out;
}

Digests DigestsOf(
    const CTransaction& tx, const std::vector<CTxOut>& legacy, const std::vector<CTxOut>& pq)
{
    return DigestsOf(PrecomputedTransactionData(tx, legacy, pq));
}

/** Expects every digest in `before` to differ in `after`. */
void ExpectEveryDigestChanged(const Digests& before, const Digests& after, const std::string& why)
{
    EXPECT_EQ(before.size(), after.size()) << why;
    for (const auto& [label, digest] : before) {
        ASSERT_EQ(after.count(label), 1) << why << ": " << label;
        EXPECT_NE(after.at(label), digest) << why << ": " << label;
    }
}

// One legacy coin and two PQ coins, which the transactions below spend in that order.
const std::vector<CTxOut> LEGACY_COINS{CTxOut(1000, OpTrue())};
const std::vector<CTxOut> PQ_COINS{PqCoin(700, 0x33), PqCoin(800, 0x44)};

/** A builder for a v7 transaction that spends LEGACY_COINS and PQ_COINS with a fee of 500. */
rust::Box<v7_test::V7TestBuilder> Spender(CAmount legacyOutput)
{
    const Bytes sig = ToBytes(OpTrue());
    auto builder = v7_test::new_builder();
    builder->set_header(NU8_BRANCH_ID, 0);
    builder->add_legacy_input(Filled(1), 0, Slice(sig), SEQUENCE_FINAL, 1000);
    builder->add_pq_input(Filled(2), 0, Slice(sig), SEQUENCE_FINAL, 700);
    builder->add_pq_input(Filled(3), 1, Slice(sig), SEQUENCE_FINAL, 800);
    if (legacyOutput > 0) {
        builder->add_legacy_output(legacyOutput, Slice(ToBytes(OpTrue())));
    }
    builder->set_fee(500);
    return builder;
}

/**
 * A transaction that spends LEGACY_COINS and PQ_COINS into a Sapling bundle of two
 * outputs. Its binding signature signs the digest that `legacy` and `pq` give.
 */
CTransaction SignedSapling(const std::vector<CTxOut>& legacy, const std::vector<CTxOut>& pq)
{
    auto builder = Spender(0);
    builder->set_signed_sapling_outputs(2, 1000, Slice(Encode(legacy)), Slice(Encode(pq)));
    return Build(builder);
}

/**
 * A transaction that spends LEGACY_COINS and PQ_COINS with a Sapling bundle of real
 * spends and outputs whose proofs, spend-auth signatures, and binding signature sign the
 * digests that `legacy` and `pq` give.
 */
CTransaction SignedSaplingWithSpends(
    size_t spends,
    CAmount spendValue,
    size_t outputs,
    CAmount outputValue,
    const std::vector<CTxOut>& legacy,
    const std::vector<CTxOut>& pq)
{
    auto builder = Spender(0);
    builder->set_signed_sapling(
        spends, spendValue, outputs, outputValue, Slice(Encode(legacy)), Slice(Encode(pq)));
    return Build(builder);
}

/**
 * A transaction that spends LEGACY_COINS and PQ_COINS into a real signed v7 Orchard
 * bundle (`orchard_v3`).
 */
CTransaction SignedOrchard(const std::vector<CTxOut>& legacy, const std::vector<CTxOut>& pq)
{
    auto builder = Spender(0);
    builder->set_signed_orchard(1, 2000, Slice(Encode(legacy)), Slice(Encode(pq)));
    return Build(builder);
}

/**
 * A transaction that spends LEGACY_COINS and PQ_COINS into a real signed v7 Ironwood
 * bundle (`ironwood_v3`).
 */
CTransaction SignedIronwood(const std::vector<CTxOut>& legacy, const std::vector<CTxOut>& pq)
{
    auto builder = Spender(0);
    builder->set_signed_ironwood(1, 2000, Slice(Encode(legacy)), Slice(Encode(pq)));
    return Build(builder);
}

/**
 * A transaction that spends LEGACY_COINS and PQ_COINS into both a real signed v7 Orchard
 * bundle and a real signed v7 Ironwood bundle.
 */
CTransaction SignedOrchardAndIronwood(
    const std::vector<CTxOut>& legacy, const std::vector<CTxOut>& pq)
{
    auto builder = Spender(0);
    builder->set_signed_orchard(1, 1000, Slice(Encode(legacy)), Slice(Encode(pq)));
    builder->set_signed_ironwood(1, 1000, Slice(Encode(legacy)), Slice(Encode(pq)));
    return Build(builder);
}

/** Whether the Sapling bundle of `tx` validates when it spends `legacy` and `pq`. */
bool SaplingValid(
    const CTransaction& tx,
    const std::vector<CTxOut>& legacy,
    const std::vector<CTxOut>& pq,
    bool cacheStore = false)
{
    const PrecomputedTransactionData txdata(tx, legacy, pq);
    auto batch = sapling::init_batch_validator(cacheStore);
    return tx.GetSaplingBundle().QueueAuthValidationV7(*batch, *txdata.v7Precomputed.value()) &&
        batch->validate();
}

/** Whether the Orchard or Ironwood bundle of `tx` validates when it spends `legacy` and `pq`. */
bool OrchardValid(
    const CTransaction& tx,
    const std::vector<CTxOut>& legacy,
    const std::vector<CTxOut>& pq,
    orchard::OrchardValuePool pool,
    bool cacheStore = false)
{
    const PrecomputedTransactionData txdata(tx, legacy, pq);
    auto batch = orchard::init_batch_validator(cacheStore, orchard::OrchardCircuitVersion::PostNu6_3);
    const auto& bundle =
        pool == orchard::OrchardValuePool::Orchard ? tx.GetOrchardBundle() : tx.GetIronwoodBundle();
    bundle.QueueAuthValidationV7(*batch, *txdata.v7Precomputed.value(), pool);
    return batch->validate();
}

/** Serializes `tx`, replaces the single occurrence of `from` with `to`, and parses it back. */
CTransaction MutateTx(const CTransaction& tx, const Bytes& from, const Bytes& to)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << tx;
    const Bytes raw(ss.begin(), ss.end());
    const auto mutated = v7_test::mutate(Slice(raw), Slice(from), Slice(to));
    CDataStream out(
        reinterpret_cast<const char*>(mutated.data()),
        reinterpret_cast<const char*>(mutated.data() + mutated.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    CTransaction parsed;
    out >> parsed;
    EXPECT_TRUE(parsed.IsV7());
    return parsed;
}

/** Arms a panic at a Rust entry point for the lifetime of the object. */
class ArmedPanic
{
public:
    explicit ArmedPanic(const char* entry) { ffi_guard::test_only_arm_panic(entry); }
    ~ArmedPanic() { ffi_guard::test_only_disarm_panic(); }
};

/** Runs `call` with a panic armed at `entry`, and expects a Rust panic error. */
void ExpectPanicError(const char* entry, const std::function<void()>& call)
{
    ArmedPanic armed(entry);
    try {
        call();
        ADD_FAILURE() << entry << " returned without an error";
    } catch (const std::exception& e) {
        const std::string what = e.what();
        EXPECT_NE(what.find(std::string(RUST_PANIC_PREFIX) + entry), std::string::npos) << what;
    }
}

// The ZIP 248 PQ test vectors (zcash-test-vectors `zip_0248_pq.py`). Each row gives the
// digests that its spent coins give.
const std::string TV_LEGACY =
    "0700008020a387879230e14264000000020000f40100000000000005000cfeffffffffffff0100004401"
    "010101010101010101010101010101010101010101010101010101010101010100000000ffffffff022c"
    "010000000000000152c80000000000000001530000b6c62d000100000401000151";
const std::string TV_MIXED =
    "0700008020a387879230e14264000000020000e803000000000000050018fcffffffffffff010000e801"
    "010101010101010101010101010101010101010101010101010101010101010100000000ffffffff022c"
    "010000000000000152c80000000000000001530202020202020202020202020202020202020202020202"
    "0202020202020202020205000000feffffff030303030303030303030303030303030303030303030303"
    "030303030303030301000000000000000290010000000000000001111111111111111111111111111111"
    "111111111111111111111111111111111158020000000000000001222222222222222222222222222222"
    "2222222222222222222222222222222222b6c62d00010000110100015101000502aabb01510100020151";
const std::string TV_PQ_ONLY =
    "0700008020a387879230e14264000000020000f40100000000000005000cfeffffffffffff010000ac00"
    "0002020202020202020202020202020202020202020202020202020202020202020205000000feffffff"
    "030303030303030303030303030303030303030303030303030303030303030301000000000000000290"
    "0100000000000000011111111111111111111111111111111111111111111111111111111111111111580200"
    "000000000000012222222222222222222222222222222222222222222222222222222222222222b6c62d"
    "000100000d01000502aabb01510100020151";
const std::string TV_PQ_OUTPUTS =
    "0700008020a387879230e14264000000020000640000000000000005009cffffffffffffff0100008401"
    "010101010101010101010101010101010101010101010101010101010101010100000000ffffffff0000"
    "02900100000000000000015555555555555555555555555555555555555555555555555555555555555555"
    "f40100000000000000016666666666666666666666666666666666666666666666666666666666666666"
    "b6c62d000100000401000151";
const std::string TV_COINBASE =
    "0700008020a387879230e142c1c62d00020000a0eacdf7ffffffff0100601532080000000002000"
    "02e00000001601532080000000000017777777777777777777777777777777777777777777777777777"
    "777777777777010018c1c62d00902f5009000000000100301a1e0100000000000000";

} // namespace

// case-81 [TV]: the bridge computes the digest of each legacy and PQ input of the ZIP 248
// test vectors from the coins that zcashd passes. Without the PQ coins, a transaction with
// PQ inputs has no digests: Common's `v7_signature_hash` is not used (nu8-272).
TEST(NU8Digests, MatchTheZip248Vectors)
{
    const std::vector<CTxOut> vectorPqCoins{PqCoin(700, 0x33), PqCoin(800, 0x44)};
    const std::vector<CTxOut> opTrueCoin{CTxOut(1000, OpTrue())};

    EXPECT_EQ(DigestsOf(Parse(TV_LEGACY), opTrueCoin, {}), (Digests{
        {"t 0", "e702ebe3ca58d5a20a2b2bcc9b320959f8a38aac602369ce10f1d90ed6db0d59"},
    }));
    EXPECT_EQ(DigestsOf(Parse(TV_MIXED), opTrueCoin, vectorPqCoins), (Digests{
        {"t 0", "4294430edfd8f63ee90f900f8b4aa54b25d1d0d291026e5bb72ca909031be357"},
        {"pq 0", "f599810fc6f6e87b5fb310e2bf23fa03564eb8d6836d387409a25bbb6e51dddf"},
        {"pq 1", "b15b8fce9d2f95bcc5e9c5d02a6e157568f1e6fa53c44c7f016742492c9864ab"},
    }));
    EXPECT_EQ(DigestsOf(Parse(TV_PQ_ONLY), {}, vectorPqCoins), (Digests{
        {"pq 0", "1e116f83d75e022226ce104dd06492348630b2b6acd83ee1205506afdb9d6fd5"},
        {"pq 1", "834e22224b6480beadc80735b385dcc95e84c32719a9fca7c666558a29a3adb5"},
    }));
    EXPECT_EQ(DigestsOf(Parse(TV_PQ_OUTPUTS), opTrueCoin, {}), (Digests{
        {"t 0", "9c3ea6bcec9d129d8ce9fba70073f754b290d6c2ff8f698a41adefccd7b2d431"},
    }));
    EXPECT_EQ(DigestsOf(Parse(TV_COINBASE), {}, {}), Digests{});

    // The PQ coins are part of every digest, the legacy input's included.
    EXPECT_THROW(DigestsOf(Parse(TV_MIXED), opTrueCoin, {}), rust::Error);
    EXPECT_NE(
        DigestsOf(Parse(TV_MIXED), opTrueCoin, {PqCoin(700, 0x33), PqCoin(801, 0x44)}).at("t 0"),
        "4294430edfd8f63ee90f900f8b4aa54b25d1d0d291026e5bb72ca909031be357");
}

// case-81, nu8-272: SignatureHash gives no v7 digest, so no v7 signature verifies against
// the txid or a digest of another version. That holds for a v7 coinbase transaction, and
// with the digests precomputed.
TEST(NU8Digests, SignatureHashRefusesV7)
{
    const CTransaction mixed = Parse(TV_MIXED);
    const PrecomputedTransactionData txdata(
        mixed, {CTxOut(1000, OpTrue())}, {PqCoin(700, 0x33), PqCoin(800, 0x44)});
    ASSERT_TRUE(txdata.v7Precomputed.has_value());
    EXPECT_THROW(
        SignatureHash(OpTrue(), mixed, 0, SIGHASH_ALL, 1000, NU8_BRANCH_ID, txdata),
        std::logic_error);
    EXPECT_THROW(
        SignatureHash(CScript(), mixed, NOT_AN_INPUT, SIGHASH_ALL, 0, NU8_BRANCH_ID, txdata),
        std::logic_error);

    const CTransaction coinbase = Parse(TV_COINBASE);
    ASSERT_TRUE(coinbase.IsCoinBase());
    const PrecomputedTransactionData coinbaseData(
        coinbase, std::vector<CTxOut>{}, std::vector<CTxOut>{});
    ASSERT_TRUE(coinbaseData.v7Precomputed.has_value());
    EXPECT_THROW(
        SignatureHash(CScript(), coinbase, NOT_AN_INPUT, SIGHASH_ALL, 0, NU8_BRANCH_ID, coinbaseData),
        std::logic_error);
}

// case-81: a legacy input's digest commits to the spent output's amount and script, which
// change every digest (S.3 and S.4), and to the input's position.
TEST(NU8Digests, LegacyDigestCommitsToTheSpentOutput)
{
    const Bytes sig = ToBytes(OpTrue());
    auto builder = v7_test::new_builder();
    builder->set_header(NU8_BRANCH_ID, 0);
    builder->add_legacy_input(Filled(1), 0, Slice(sig), SEQUENCE_FINAL, 1000);
    builder->add_legacy_input(Filled(1), 1, Slice(sig), SEQUENCE_FINAL, 1000);
    builder->add_legacy_output(1500, Slice(sig));
    builder->set_fee(500);
    const CTransaction tx = Build(builder);

    const std::vector<CTxOut> coins{CTxOut(1000, OpTrue()), CTxOut(1000, OpTrue())};
    const Digests digests = DigestsOf(tx, coins, {});
    ASSERT_EQ(digests.size(), 2);
    EXPECT_NE(digests.at("t 0"), digests.at("t 1"));

    ExpectEveryDigestChanged(
        digests, DigestsOf(tx, {CTxOut(1001, OpTrue()), coins[1]}, {}), "amount");
    ExpectEveryDigestChanged(
        digests, DigestsOf(tx, {CTxOut(1000, CScript() << OP_2), coins[1]}, {}), "script");
    EXPECT_THROW(DigestsOf(tx, {coins[0]}, {}), rust::Error);
}

// case-78: every digest commits to each field of the transaction (through the txid) and to
// each spent PQ coin (S.4b). A format or scheme that no parameter set defines is not a PQ
// coin, so it leaves no digest to verify.
TEST(NU8Digests, EveryDigestCommitsToEachField)
{
    const Digests digests = DigestsOf(Build(Spender(2000)), LEGACY_COINS, PQ_COINS);
    ASSERT_EQ(digests.size(), 3);

    const Bytes sig = ToBytes(OpTrue());
    const auto variant = [&](auto&& edit) {
        auto builder = Spender(2000);
        edit(*builder);
        return DigestsOf(Build(builder), LEGACY_COINS, PQ_COINS);
    };
    ExpectEveryDigestChanged(digests, variant([](v7_test::V7TestBuilder& b) {
        b.set_lock_time(1);
    }), "lock time");
    ExpectEveryDigestChanged(digests, variant([](v7_test::V7TestBuilder& b) {
        b.set_header(NU8_BRANCH_ID, 1);
    }), "expiry height");
    ExpectEveryDigestChanged(digests, variant([](v7_test::V7TestBuilder& b) {
        b.set_fee(499);
    }), "fee delta");

    // The PQ inputs of Spender, with another prevout or sequence for the first, or in the
    // other order.
    const auto spender = [&](uint8_t prevoutByte, uint32_t sequence, bool swap) {
        auto builder = v7_test::new_builder();
        builder->set_header(NU8_BRANCH_ID, 0);
        builder->add_legacy_input(Filled(1), 0, Slice(sig), SEQUENCE_FINAL, 1000);
        const auto first = std::make_pair(Filled(prevoutByte), uint32_t{0});
        const auto second = std::make_pair(Filled(3), uint32_t{1});
        const auto& a = swap ? second : first;
        const auto& b = swap ? first : second;
        builder->add_pq_input(a.first, a.second, Slice(sig), sequence, 700);
        builder->add_pq_input(b.first, b.second, Slice(sig), SEQUENCE_FINAL, 800);
        builder->add_legacy_output(2000, Slice(sig));
        builder->set_fee(500);
        return DigestsOf(Build(builder), LEGACY_COINS, PQ_COINS);
    };
    ASSERT_EQ(spender(2, SEQUENCE_FINAL, false), digests);
    ExpectEveryDigestChanged(digests, spender(4, SEQUENCE_FINAL, false), "PQ prevout");
    ExpectEveryDigestChanged(digests, spender(2, SEQUENCE_FINAL - 1, false), "PQ sequence");
    ExpectEveryDigestChanged(digests, spender(2, SEQUENCE_FINAL, true), "PQ index");

    const CTransaction tx = Build(Spender(2000));
    ExpectEveryDigestChanged(
        digests, DigestsOf(tx, LEGACY_COINS, {PqCoin(701, 0x33), PQ_COINS[1]}), "PQ coin value");
    ExpectEveryDigestChanged(
        digests, DigestsOf(tx, LEGACY_COINS, {PqCoin(700, 0x34), PQ_COINS[1]}), "PQ commitment");
    ExpectEveryDigestChanged(
        digests, DigestsOf(tx, LEGACY_COINS, {PQ_COINS[0], PqCoin(800, 0x45)}), "other PQ coin");
    EXPECT_THROW(DigestsOf(tx, LEGACY_COINS, {PqCoin(700, 0x33, 2), PQ_COINS[1]}), rust::Error);
    EXPECT_THROW(DigestsOf(tx, LEGACY_COINS, {CTxOut(700, OpTrue()), PQ_COINS[1]}), rust::Error);
}

// case-80: each shielded signature signs its own digest, made of its bundle's ID and its
// position: (a) an Orchard and an Ironwood signature differ, (c) two spends of one bundle
// differ, (d) a binding signature differs from every spend authorization. (b) None is the
// transaction-wide digest of v5 and v6, the txid when there are no transparent inputs.
TEST(NU8Digests, EachShieldedSignatureSignsItsOwnDigest)
{
    auto builder = Spender(2000);
    builder->set_sapling(2, 2, 0);
    builder->set_orchard(2, 0);
    builder->set_ironwood(2, 0);
    const CTransaction tx = Build(builder);

    const Digests digests = DigestsOf(tx, LEGACY_COINS, PQ_COINS);
    for (const char* label : {"s 2 0", "s 2 1", "s 2 b", "s 3 0", "s 3 1", "s 3 b", "s 4 0", "s 4 1", "s 4 b"}) {
        EXPECT_EQ(digests.count(label), 1) << label;
    }
    std::set<std::string> distinct;
    for (const auto& [label, digest] : digests) {
        distinct.insert(digest);
    }
    EXPECT_EQ(distinct.size(), digests.size());
    EXPECT_EQ(distinct.count(tx.GetHash().GetHex()), 0);
}

// case-80 (b): a Sapling bundle whose binding signature signs its v7 digest validates with
// that digest, and fails when checked against one digest for the whole transaction.
TEST(NU8Digests, SaplingBindingSignatureVerifiesAgainstItsOwnDigest)
{
    LoadProofParameters();
    const CTransaction tx = SignedSapling(LEGACY_COINS, PQ_COINS);
    EXPECT_TRUE(SaplingValid(tx, LEGACY_COINS, PQ_COINS));

    auto batch = sapling::init_batch_validator(false);
    EXPECT_TRUE(tx.GetSaplingBundle().QueueAuthValidation(*batch, tx.GetHash()));
    EXPECT_FALSE(batch->validate());
}

// case-86: every signer commits to every spent PQ coin. Each way of misdescribing the PQ
// coins changes every digest: legacy, PQ and shielded. A shielded signer shown another
// value for a PQ coin makes a binding signature that the real coins reject.
TEST(NU8Digests, EverySignerCommitsToTheSpentPqCoins)
{
    LoadProofParameters();
    auto builder = Spender(2000);
    builder->set_sapling(1, 1, 0);
    builder->set_orchard(2, 0);
    const CTransaction tx = Build(builder);

    const Digests digests = DigestsOf(tx, LEGACY_COINS, PQ_COINS);
    ASSERT_EQ(digests.size(), 3 + 2 + 3);
    const std::map<std::string, std::vector<CTxOut>> stories{
        {"values swapped", {PqCoin(800, 0x33), PqCoin(700, 0x44)}},
        {"coin 0 relocked", {PqCoin(700, 0x99), PQ_COINS[1]}},
        {"coins swapped", {PQ_COINS[1], PQ_COINS[0]}},
        {"one value + 1", {PQ_COINS[0], PqCoin(801, 0x44)}},
    };
    for (const auto& [story, coins] : stories) {
        ExpectEveryDigestChanged(digests, DigestsOf(tx, LEGACY_COINS, coins), story);
    }

    const std::vector<CTxOut> misdescribed{PQ_COINS[0], PqCoin(801, 0x44)};
    const CTransaction signedTx = SignedSapling(LEGACY_COINS, misdescribed);
    EXPECT_TRUE(SaplingValid(signedTx, LEGACY_COINS, misdescribed));
    EXPECT_FALSE(SaplingValid(signedTx, LEGACY_COINS, PQ_COINS));
}

// nd-19, nd-20, nd-23: the bundle validity cache keys a v7 bundle on every signature
// digest. A cached bundle does not validate a transaction whose coins give another digest.
TEST(NU8Digests, BundleCacheEntryCoversEverySignatureDigest)
{
    LoadProofParameters();
    const CTransaction tx = SignedSapling(LEGACY_COINS, PQ_COINS);
    const std::vector<CTxOut> otherPqCoins{PQ_COINS[0], PqCoin(801, 0x44)};

    // Validating with the coins that the binding signature signs caches the bundle.
    EXPECT_TRUE(SaplingValid(tx, LEGACY_COINS, PQ_COINS, true));
    // Other coins give another binding digest, which misses the entry and fails.
    EXPECT_FALSE(SaplingValid(tx, LEGACY_COINS, otherPqCoins, true));
    EXPECT_TRUE(SaplingValid(tx, LEGACY_COINS, PQ_COINS, false));
}

// case-80, nd-19, nd-20, nd-23: a real signed v7 Sapling bundle with multiple spends
// verifies each spend's authorization signature against its own per-position digest, and
// keys the Sapling bundle validity cache on all spend-auth digests plus the binding digest.
TEST(NU8Digests, SaplingSpendAuthAndMultiDigestCache)
{
    LoadProofParameters();
    // 2 spends * 500 - 2 outputs * 1500 = -2000, balancing Spender(0)'s +2500 - 500 fee.
    const CTransaction tx = SignedSaplingWithSpends(2, 500, 2, 1500, LEGACY_COINS, PQ_COINS);
    ASSERT_EQ(tx.GetSaplingSpends().size(), size_t(2));
    ASSERT_EQ(tx.GetSaplingOutputs().size(), size_t(2));

    const Digests digests = DigestsOf(tx, LEGACY_COINS, PQ_COINS);
    for (const char* label : {"s 2 0", "s 2 1", "s 2 b"}) {
        ASSERT_EQ(digests.count(label), size_t(1)) << label;
    }
    EXPECT_NE(digests.at("s 2 0"), digests.at("s 2 1"));
    EXPECT_NE(digests.at("s 2 0"), digests.at("s 2 b"));
    EXPECT_NE(digests.at("s 2 1"), digests.at("s 2 b"));
    EXPECT_NE(digests.at("s 2 0"), tx.GetHash().GetHex());

    // Validating with the real coins caches the bundle under [s 2 0, s 2 1, s 2 b].
    const std::vector<CTxOut> otherPqCoins{PQ_COINS[0], PqCoin(801, 0x44)};
    EXPECT_TRUE(SaplingValid(tx, LEGACY_COINS, PQ_COINS, true));
    // Misdescribed PQ coins change every digest, missing the multi-digest cache entry.
    EXPECT_FALSE(SaplingValid(tx, LEGACY_COINS, otherPqCoins, true));
    // Real coins hit the cached entry and evict it cleanly.
    EXPECT_TRUE(SaplingValid(tx, LEGACY_COINS, PQ_COINS, false));

    // A single v5/v6 transaction-wide digest does not verify a v7 Sapling bundle.
    {
        auto batch = sapling::init_batch_validator(false);
        EXPECT_TRUE(tx.GetSaplingBundle().QueueAuthValidation(*batch, tx.GetHash()));
        EXPECT_FALSE(batch->validate());
    }

    // Tampering with only spend 0's spend_auth_sig (leaving proofs and binding_sig intact)
    // fails per-signature spend-auth verification.
    const auto sig0 = tx.GetSaplingSpends()[0].spend_auth_sig();
    Bytes origSig(sig0.begin(), sig0.end());
    Bytes badSig = origSig;
    badSig[0] ^= 0x01;
    const CTransaction tampered = MutateTx(tx, origSig, badSig);
    EXPECT_FALSE(SaplingValid(tampered, LEGACY_COINS, PQ_COINS, false));
}

// The pool names the digests of an Orchard-protocol bundle:
// - Asking for an absent peer pool's digests throws `rust::Error` (local error).
// - Real signed v7 Orchard and Ironwood bundles validate under their own per-signature
//   digests, fail on misdescribed PQ coins or a v5/v6 single sighash, and key the Orchard
//   bundle validity cache on all per-action + binding digests.
// - On a tx containing BOTH Orchard and Ironwood bundles, passing the peer pool's digests
//   does not throw (those digests exist) and instead poisons the batch via
//   `BatchError::SignatureDigestPool`, so `validate()` returns `false`.
TEST(NU8Digests, OrchardBundlesTakeTheDigestsOfTheirPool)
{
    LoadProofParameters();
    const std::vector<CTxOut> otherPqCoins{PQ_COINS[0], PqCoin(801, 0x44)};

    // Single-pool Orchard bundle: validates with real coins, fails on misdescribed coins,
    // rejects v5/v6 single sighash, respects cache hit/miss, and throws on absent Ironwood.
    const CTransaction orchardTx = SignedOrchard(LEGACY_COINS, PQ_COINS);
    EXPECT_TRUE(OrchardValid(orchardTx, LEGACY_COINS, PQ_COINS, orchard::OrchardValuePool::Orchard, true));
    EXPECT_FALSE(OrchardValid(orchardTx, LEGACY_COINS, otherPqCoins, orchard::OrchardValuePool::Orchard, true));
    EXPECT_TRUE(OrchardValid(orchardTx, LEGACY_COINS, PQ_COINS, orchard::OrchardValuePool::Orchard, false));
    {
        auto batch = orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
        orchardTx.GetOrchardBundle().QueueAuthValidation(*batch, orchardTx.GetHash());
        EXPECT_FALSE(batch->validate());
    }
    {
        const PrecomputedTransactionData txdata(orchardTx, LEGACY_COINS, PQ_COINS);
        auto batch = orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
        EXPECT_THROW(orchardTx.GetOrchardBundle().QueueAuthValidationV7(
            *batch, *txdata.v7Precomputed.value(), orchard::OrchardValuePool::Ironwood), rust::Error);
    }

    // Single-pool Ironwood bundle: validates with real coins, fails on misdescribed coins,
    // rejects v5/v6 single sighash, respects cache hit/miss, and throws on absent Orchard.
    const CTransaction ironwoodTx = SignedIronwood(LEGACY_COINS, PQ_COINS);
    EXPECT_TRUE(OrchardValid(ironwoodTx, LEGACY_COINS, PQ_COINS, orchard::OrchardValuePool::Ironwood, true));
    EXPECT_FALSE(OrchardValid(ironwoodTx, LEGACY_COINS, otherPqCoins, orchard::OrchardValuePool::Ironwood, true));
    EXPECT_TRUE(OrchardValid(ironwoodTx, LEGACY_COINS, PQ_COINS, orchard::OrchardValuePool::Ironwood, false));
    {
        auto batch = orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
        ironwoodTx.GetIronwoodBundle().QueueAuthValidation(*batch, ironwoodTx.GetHash());
        EXPECT_FALSE(batch->validate());
    }
    {
        const PrecomputedTransactionData txdata(ironwoodTx, LEGACY_COINS, PQ_COINS);
        auto batch = orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
        EXPECT_THROW(ironwoodTx.GetIronwoodBundle().QueueAuthValidationV7(
            *batch, *txdata.v7Precomputed.value(), orchard::OrchardValuePool::Orchard), rust::Error);
    }

    // Dual-pool transaction (both Orchard and Ironwood): both bundles validate together in
    // one batch with their own pools, fail on misdescribed PQ coins, and pool-swapped
    // queuing poisons the batch (`validate() == false`) rather than throwing.
    const CTransaction bothTx = SignedOrchardAndIronwood(LEGACY_COINS, PQ_COINS);
    const PrecomputedTransactionData bothData(bothTx, LEGACY_COINS, PQ_COINS);
    const v7::Precomputed& bothPrecomputed = *bothData.v7Precomputed.value();
    {
        auto batch = orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
        EXPECT_NO_THROW(bothTx.GetOrchardBundle().QueueAuthValidationV7(
            *batch, bothPrecomputed, orchard::OrchardValuePool::Orchard));
        EXPECT_NO_THROW(bothTx.GetIronwoodBundle().QueueAuthValidationV7(
            *batch, bothPrecomputed, orchard::OrchardValuePool::Ironwood));
        EXPECT_TRUE(batch->validate());
    }
    {
        const PrecomputedTransactionData badData(bothTx, LEGACY_COINS, otherPqCoins);
        auto batch = orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
        bothTx.GetOrchardBundle().QueueAuthValidationV7(
            *batch, *badData.v7Precomputed.value(), orchard::OrchardValuePool::Orchard);
        bothTx.GetIronwoodBundle().QueueAuthValidationV7(
            *batch, *badData.v7Precomputed.value(), orchard::OrchardValuePool::Ironwood);
        EXPECT_FALSE(batch->validate());
    }
    {
        auto batch = orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
        EXPECT_NO_THROW(bothTx.GetOrchardBundle().QueueAuthValidationV7(
            *batch, bothPrecomputed, orchard::OrchardValuePool::Ironwood));
        EXPECT_FALSE(batch->validate());
    }
    {
        auto batch = orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
        EXPECT_NO_THROW(bothTx.GetIronwoodBundle().QueueAuthValidationV7(
            *batch, bothPrecomputed, orchard::OrchardValuePool::Orchard));
        EXPECT_FALSE(batch->validate());
    }
}

// ContextualCheckShieldedInputs checks the shielded signatures of a v7 transaction
// (Sapling, Orchard, and Ironwood) against its per-signature digests. Missing digests are
// a local error. Without batch validators, as below the last checkpoint, it checks nothing.
TEST(NU8Digests, ContextualCheckShieldedInputsUsesTheV7Digests)
{
    LoadProofParameters();
    SelectParams(CBaseChainParams::REGTEST);
    const auto& consensus = Params().GetConsensus();
    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    view.PushAnchor(OrchardMerkleFrontier());
    view.PushAnchor(IronwoodMerkleFrontier());

    const auto check = [&](const CTransaction& tx, const PrecomputedTransactionData& txdata, bool validators) {
        std::optional<rust::Box<sapling::BatchValidator>> saplingAuth;
        std::optional<rust::Box<orchard::BatchValidator>> orchardAuth;
        if (validators) {
            saplingAuth = sapling::init_batch_validator(false);
            orchardAuth = orchard::init_batch_validator(
                false, orchard::OrchardCircuitVersion::PostNu6_3);
        }
        CValidationState state;
        const bool queued = ContextualCheckShieldedInputs(
            tx, txdata, state, view, saplingAuth, orchardAuth, consensus,
            NU8_BRANCH_ID, true, true);
        const bool valid = queued && (!validators ||
            (saplingAuth.value()->validate() && orchardAuth.value()->validate()));
        return std::make_pair(valid, state.IsError());
    };

    const std::vector<CTxOut> otherPqCoins{PQ_COINS[0], PqCoin(801, 0x44)};

    // Sapling through ContextualCheckShieldedInputs.
    const CTransaction saplingTx = SignedSapling(LEGACY_COINS, PQ_COINS);
    EXPECT_EQ(check(saplingTx, PrecomputedTransactionData(saplingTx, LEGACY_COINS, PQ_COINS), true),
        std::make_pair(true, false));
    EXPECT_EQ(check(saplingTx, PrecomputedTransactionData(saplingTx, LEGACY_COINS, otherPqCoins), true),
        std::make_pair(false, false));
    EXPECT_EQ(check(saplingTx, PrecomputedTransactionData(saplingTx, LEGACY_COINS), true),
        std::make_pair(false, true));
    EXPECT_EQ(check(saplingTx, PrecomputedTransactionData(saplingTx, LEGACY_COINS, {}), true),
        std::make_pair(false, true));
    EXPECT_EQ(check(saplingTx, PrecomputedTransactionData(saplingTx, LEGACY_COINS), false),
        std::make_pair(true, false));

    // Orchard and Ironwood through ContextualCheckShieldedInputs.
    const CTransaction bothTx = SignedOrchardAndIronwood(LEGACY_COINS, PQ_COINS);
    EXPECT_EQ(check(bothTx, PrecomputedTransactionData(bothTx, LEGACY_COINS, PQ_COINS), true),
        std::make_pair(true, false));
    EXPECT_EQ(check(bothTx, PrecomputedTransactionData(bothTx, LEGACY_COINS, otherPqCoins), true),
        std::make_pair(false, false));
    EXPECT_EQ(check(bothTx, PrecomputedTransactionData(bothTx, LEGACY_COINS), true),
        std::make_pair(false, true));
    EXPECT_EQ(check(bothTx, PrecomputedTransactionData(bothTx, LEGACY_COINS, {}), true),
        std::make_pair(false, true));
    EXPECT_EQ(check(bothTx, PrecomputedTransactionData(bothTx, LEGACY_COINS), false),
        std::make_pair(true, false));
}

// A v7 coinbase transaction with shielded outputs (Sapling and Ironwood) has per-signature
// digests with empty legacy/PQ prevouts, validates through the batch validators and
// ContextualCheckShieldedInputs, and rejects non-empty spent coins.
TEST(NU8Digests, ShieldedCoinbaseDigestsAndValidation)
{
    LoadProofParameters();
    SelectParams(CBaseChainParams::REGTEST);
    const Bytes emptyCoins = Encode({});

    auto builder = v7_test::new_builder();
    builder->set_header(NU8_BRANCH_ID, 0);
    builder->set_coinbase(106, 10000, {}, {}, 0, {});
    builder->set_signed_sapling_outputs(1, 4000, Slice(emptyCoins), Slice(emptyCoins));
    builder->set_signed_ironwood(1, 6000, Slice(emptyCoins), Slice(emptyCoins));
    const CTransaction coinbase = Build(builder);
    ASSERT_TRUE(coinbase.IsCoinBase());
    ASSERT_TRUE(coinbase.GetSaplingBundle().IsPresent());
    ASSERT_TRUE(coinbase.GetIronwoodBundle().IsPresent());
    EXPECT_TRUE(coinbase.GetIronwoodBundle().CoinbaseOutputsAreValid());

    const Digests digests = DigestsOf(coinbase, {}, {});
    for (const char* label : {"s 2 b", "s 4 0", "s 4 b"}) {
        ASSERT_EQ(digests.count(label), size_t(1)) << label;
    }
    EXPECT_NE(digests.at("s 2 b"), digests.at("s 4 b"));
    EXPECT_NE(digests.at("s 4 0"), digests.at("s 4 b"));
    EXPECT_NE(digests.at("s 2 b"), coinbase.GetHash().GetHex());
    EXPECT_NE(digests.at("s 4 b"), coinbase.GetHash().GetHex());

    // Passing non-empty legacy or PQ coins to a v7 coinbase leaves digests unavailable.
    EXPECT_THROW(DigestsOf(coinbase, LEGACY_COINS, {}), rust::Error);
    EXPECT_THROW(DigestsOf(coinbase, {}, PQ_COINS), rust::Error);

    EXPECT_TRUE(SaplingValid(coinbase, {}, {}));
    EXPECT_TRUE(OrchardValid(coinbase, {}, {}, orchard::OrchardValuePool::Ironwood));

    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    view.PushAnchor(IronwoodMerkleFrontier());
    const PrecomputedTransactionData txdata(
        coinbase, std::vector<CTxOut>{}, std::vector<CTxOut>{});
    ASSERT_TRUE(txdata.v7Precomputed.has_value());
    std::optional<rust::Box<sapling::BatchValidator>> saplingAuth = sapling::init_batch_validator(false);
    std::optional<rust::Box<orchard::BatchValidator>> orchardAuth =
        orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
    CValidationState state;
    EXPECT_TRUE(ContextualCheckShieldedInputs(
        coinbase, txdata, state, view, saplingAuth, orchardAuth, Params().GetConsensus(),
        NU8_BRANCH_ID, true, true));
    EXPECT_FALSE(state.IsError());
    EXPECT_TRUE(saplingAuth.value()->validate());
    EXPECT_TRUE(orchardAuth.value()->validate());
}

// D-16: each bridge entry that this lane adds returns a panic as an error, and
// ContextualCheckShieldedInputs reports it as a local error.
TEST(NU8Digests, EntriesRunUnderTheGuard)
{
    SelectParams(CBaseChainParams::REGTEST);
    auto builder = Spender(2000);
    builder->set_sapling(1, 1, 0);
    builder->set_orchard(2, 0);
    const CTransaction tx = Build(builder);
    const PrecomputedTransactionData txdata(tx, LEGACY_COINS, PQ_COINS);
    const v7::Precomputed& precomputed = *txdata.v7Precomputed.value();

    ExpectPanicError("v7::precompute", [&] {
        PrecomputedTransactionData(tx, LEGACY_COINS, PQ_COINS);
    });
    ExpectPanicError("v7_test::signature_digests", [&] {
        v7_test::signature_digests(precomputed);
    });
    ExpectPanicError("sapling::BatchValidator::check_bundle_digests", [&] {
        auto batch = sapling::init_batch_validator(false);
        tx.GetSaplingBundle().QueueAuthValidationV7(*batch, precomputed);
    });
    ExpectPanicError("orchard::BatchValidator::add_bundle_digests", [&] {
        auto batch = orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
        tx.GetOrchardBundle().QueueAuthValidationV7(
            *batch, precomputed, orchard::OrchardValuePool::Orchard);
    });

    // Sapling outputs only, which need no anchor or nullifier in the view.
    auto outputsBuilder = Spender(2000);
    outputsBuilder->set_sapling(0, 2, 0);
    const CTransaction outputs = Build(outputsBuilder);
    const PrecomputedTransactionData outputsData(outputs, LEGACY_COINS, PQ_COINS);
    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    std::optional<rust::Box<sapling::BatchValidator>> saplingAuth = sapling::init_batch_validator(false);
    std::optional<rust::Box<orchard::BatchValidator>> orchardAuth =
        orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
    CValidationState state;
    ArmedPanic armed("sapling::BatchValidator::check_bundle_digests");
    EXPECT_FALSE(ContextualCheckShieldedInputs(
        outputs, outputsData, state, view, saplingAuth, orchardAuth, Params().GetConsensus(),
        NU8_BRANCH_ID, true, true));
    EXPECT_TRUE(state.IsError());
}

TEST(NU8Digests, OrchardGuardPanicBecomesLocalError)
{
    LoadProofParameters();
    SelectParams(CBaseChainParams::REGTEST);
    const CTransaction ironwoodTx = SignedIronwood(LEGACY_COINS, PQ_COINS);
    const PrecomputedTransactionData txdata(ironwoodTx, LEGACY_COINS, PQ_COINS);
    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    view.PushAnchor(IronwoodMerkleFrontier());
    std::optional<rust::Box<sapling::BatchValidator>> saplingAuth = sapling::init_batch_validator(false);
    std::optional<rust::Box<orchard::BatchValidator>> orchardAuth =
        orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
    CValidationState state;
    ArmedPanic armed("orchard::BatchValidator::add_bundle_digests");
    EXPECT_FALSE(ContextualCheckShieldedInputs(
        ironwoodTx, txdata, state, view, saplingAuth, orchardAuth, Params().GetConsensus(),
        NU8_BRANCH_ID, true, true));
    EXPECT_TRUE(state.IsError());
}
