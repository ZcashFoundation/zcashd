#include <gtest/gtest.h>

#include "chainparams.h"
#include "chainparamsbase.h"
#include "coins.h"
#include "consensus/validation.h"
#include "crypto/sha256.h"
#include "key.h"
#include "main.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "random.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/script_error.h"
#include "script/standard.h"
#include "test/nu8_pq_spend.h"
#include "util/strencodings.h"

#include <rust/bridge.h>

#include <boost/thread.hpp>

#include <atomic>
#include <chrono>
#include <exception>
#include <optional>
#include <string>
#include <vector>

// Lane scripts-1: Common verifies every input of a v7 transaction. A legacy input runs in
// Common's interpreter with the fixed flags P2SH | CHECKLOCKTIMEVERIFY | SigHashAllOnly
// (ZIP 248; decision D-9), and a PQ input runs through `PreparedPqInputs::verify`
// (ZIP 273), which reads no flags and no network. The tests below sign real Bonsai
// signatures over each input's ZIP 248 digest and check the `ScriptError` code that each
// input gets, as Zakura's verdict gives it (`zakura-script/src/lib.rs`).

using namespace nu8_pq;

namespace {

std::string Name(uint32_t code)
{
    return code < SCRIPT_ERR_ERROR_COUNT ? ScriptErrorString(ScriptError(code))
                                         : "code " + std::to_string(code);
}

::testing::AssertionResult VerdictEquals(
    const char* codeExpr, const char* expectedExpr, uint32_t code, uint32_t expected)
{
    if (code == expected) {
        return ::testing::AssertionSuccess();
    }
    return ::testing::AssertionFailure()
           << codeExpr << " (" << code << ": " << Name(code) << ") vs "
           << expectedExpr << " (" << expected << ": " << Name(expected) << ")";
}

// Compares script error codes numerically, naming both on failure.
#define EXPECT_VERDICT(code, expected) EXPECT_PRED_FORMAT2(VerdictEquals, code, expected)

/** Restores the previously selected chain parameters on scope exit, if any were set. */
class ParamsRestoreGuard
{
    std::optional<std::string> previous;

public:
    ParamsRestoreGuard()
    {
        if (AreBaseParamsConfigured()) {
            previous = Params().NetworkIDString();
        }
    }
    ~ParamsRestoreGuard()
    {
        if (previous.has_value()) {
            SelectParams(*previous);
        }
    }
    ParamsRestoreGuard(const ParamsRestoreGuard&) = delete;
    ParamsRestoreGuard& operator=(const ParamsRestoreGuard&) = delete;
};

/** Erases a temporary `mapBlockIndex` entry on scope exit. */
class BlockIndexEraseGuard
{
    uint256 hash;

public:
    explicit BlockIndexEraseGuard(const uint256& hashIn) : hash(hashIn) {}
    ~BlockIndexEraseGuard() { mapBlockIndex.erase(hash); }
    BlockIndexEraseGuard(const BlockIndexEraseGuard&) = delete;
    BlockIndexEraseGuard& operator=(const BlockIndexEraseGuard&) = delete;
};

/** Verifies legacy input 0 of `spend` through `CScriptCheck::V7Legacy`. */
ScriptError VerifyLegacyViaCheck(const Spend& spend)
{
    auto txdata = spend.Precompute();
    CCoins coins;
    coins.vout.resize(spend.tx.vin.at(0).prevout.n + 1);
    coins.vout[spend.tx.vin[0].prevout.n] = spend.legacy.at(0).coin;
    CScriptCheck check = CScriptCheck::V7Legacy(coins, spend.tx, 0, &txdata);
    const bool ok = check();
    EXPECT_FALSE(check.IsLocalFailure());
    EXPECT_EQ(ok, check.GetScriptError() == SCRIPT_ERR_OK);
    return check.GetScriptError();
}

constexpr CAmount COIN_VALUE = 10000;

Bytes Filled(size_t size, uint8_t byte)
{
    return Bytes(size, byte);
}

/** The encoded size of a push of `size` bytes, other than a small number. */
size_t PushSize(size_t size)
{
    if (size == 0 || size < OP_PUSHDATA1) return size + 1;
    if (size <= 0xff) return size + 2;
    if (size <= 0xffff) return size + 3;
    return size + 5;
}

/**
 * A transaction that spends one PQ coin committing to `body` with sequence `sequence`, and
 * pays it to an OP_TRUE output. Its input script pushes `arguments`, then the body.
 */
Spend BodySpend(
    const CScript& body,
    const std::vector<Bytes>& arguments = {},
    uint32_t lockTime = 0,
    uint32_t sequence = SEQUENCE_FINAL)
{
    Spend spend;
    spend.lockTime = lockTime;
    spend.pq.push_back({TestPrevout(0), PqCoin(COIN_VALUE, body), InputScript(arguments, body), sequence});
    spend.outputs.push_back(LegacyOutput(COIN_VALUE, CScript() << OP_TRUE));
    spend.Build();
    return spend;
}

/** Signs the digest of the PQ input `j` of `spend` with the key of `seed`. */
Bytes SignInput(const Spend& spend, size_t j, const Seed& seed, bool custody = false)
{
    return Sign(seed, spend.PqDigest(j), custody);
}

/** Writes the input script that pushes `arguments` and `body` into the PQ input `j`. */
uint32_t VerifyWith(Spend spend, size_t j, const std::vector<Bytes>& arguments, const CScript& body)
{
    return spend.SetPqScriptSig(j, InputScript(arguments, body)).VerifyPq(j);
}

/** A signed spend of the coin of `body` = `prefix` followed by the single-key check of `seed`. */
uint32_t VerifySignedPrefix(const CScript& prefix, const Seed& seed)
{
    CScript body = prefix;
    body << ToBytes(KeyOf(seed)) << OP_CHECKPQSIG;
    Spend spend = BodySpend(body);
    return VerifyWith(spend, 0, {SignInput(spend, 0, seed)}, body);
}

CScript Repeat(const CScript& part, size_t count)
{
    CScript out;
    for (size_t i = 0; i < count; i++) {
        out += part;
    }
    return out;
}

/**
 * A signed single-key spend of `seed` whose input script is exactly `size` bytes. Pad items
 * of 0xee bytes lie under the signature, and the body drops each with OP_NIP after its check.
 */
Spend PaddedSpend(const Seed& seed, size_t size)
{
    const PublicKey key = KeyOf(seed);
    for (size_t pads = 1; pads < 40; pads++) {
        const CScript body = SingleKeyBody(key) + Repeat(CScript() << OP_NIP, pads);
        const size_t fixed = pads * PushSize(SIGNATURE_BYTES) + PushSize(body.size());
        if (size <= fixed) break;
        const size_t rest = size - fixed;
        for (size_t last = 2; last <= SIGNATURE_BYTES; last++) {
            if (PushSize(last) != rest) continue;
            std::vector<Bytes> arguments(pads - 1, Filled(SIGNATURE_BYTES, 0xee));
            arguments.push_back(Filled(last, 0xee));
            Spend spend = BodySpend(body);
            arguments.push_back(SignInput(spend, 0, seed));
            spend.SetPqScriptSig(0, InputScript(arguments, body));
            EXPECT_EQ(spend.pq[0].scriptSig.size(), size);
            return spend;
        }
    }
    throw std::invalid_argument("no padding makes this size");
}

/**
 * The threshold body `<pk1> CHECKPQSIG <pk2> CHECKPQSIGADD ... <pkn> CHECKPQSIGADD <k>
 * NUMEQUAL` of ZIP 273.
 */
CScript ThresholdBody(const std::vector<Bytes>& keys, int64_t k)
{
    CScript body;
    for (size_t i = 0; i < keys.size(); i++) {
        body << keys[i] << (i == 0 ? OP_CHECKPQSIG : OP_CHECKPQSIGADD);
    }
    return body << k << OP_NUMEQUAL;
}

/**
 * The arguments of a threshold body whose slot i holds `signatures[i]`: the first slot's
 * signature is on top of the stack, so the arguments push the last slot's first.
 */
std::vector<Bytes> SlotArguments(std::vector<Bytes> signatures)
{
    std::reverse(signatures.begin(), signatures.end());
    return signatures;
}

/** A 40-byte key for a threshold slot that never signs. */
Bytes IdleKey(uint32_t i)
{
    Bytes key = Filled(40, 0x3c);
    std::copy_n(reinterpret_cast<const uint8_t*>(&i), 4, key.begin());
    return key;
}

/** Runs `f` on a thread with a stack of `stackBytes`, and rethrows what it throws. */
template <typename F>
void OnThread(size_t stackBytes, F f)
{
    std::exception_ptr error;
    boost::thread::attributes attributes;
    attributes.set_stack_size(stackBytes);
    boost::thread thread(attributes, [&] {
        try {
            f();
        } catch (...) {
            error = std::current_exception();
        }
    });
    thread.join();
    if (error) std::rethrow_exception(error);
}

} // namespace

// case-45 (nu8-147, nu8-277, nu8-327): the input reveals a body that does not hash to the
// coin's commitment: one bit of the body flipped, another key's body, or a coin that
// commits with SHA-256 instead of BLAKE2b ("ZcashIP273Script").
TEST(NU8Scripts, CommitmentMismatchRejects)
{
    const Seed seed = KeySeed(1);
    const CScript body = SingleKeyBody(KeyOf(seed));
    Spend spend = BodySpend(body);
    const Bytes signature = SignInput(spend, 0, seed);
    EXPECT_VERDICT(VerifyWith(spend, 0, {signature}, body), SCRIPT_ERR_OK);

    CScript flipped = body;
    flipped[5] ^= 0x01;
    EXPECT_VERDICT(VerifyWith(spend, 0, {signature}, flipped), SCRIPT_ERR_PQ_COMMITMENT);

    const Seed other = KeySeed(2);
    const CScript otherBody = SingleKeyBody(KeyOf(other));
    EXPECT_VERDICT(
        VerifyWith(spend, 0, {SignInput(spend, 0, other)}, otherBody), SCRIPT_ERR_PQ_COMMITMENT);

    Commitment sha256;
    const Bytes bodyBytes = ToBytes(body);
    CSHA256().Write(bodyBytes.data(), bodyBytes.size()).Finalize(sha256.data());
    Spend shaSpend = spend;
    shaSpend.pq[0].coin = PqCoin(COIN_VALUE, sha256);
    shaSpend.Build();
    EXPECT_VERDICT(
        VerifyWith(shaSpend, 0, {SignInput(shaSpend, 0, seed)}, body), SCRIPT_ERR_PQ_COMMITMENT);
}

// case-46 (nu8-142, nu8-151, nu8-283, nu8-326): consensus takes a PQ input script of up
// to 174,080 bytes, so 166,912 and 166,913 bytes (the relay bound) verify too. A body
// takes up to 10,000 bytes. A legacy scriptSig keeps the 10,000-byte script limit.
TEST(NU8Scripts, InputScriptAndBodySizeLimits)
{
    const Seed seed = KeySeed(3);
    for (size_t size : {166912, 166913, 174080}) {
        EXPECT_VERDICT(PaddedSpend(seed, size).VerifyPq(0), SCRIPT_ERR_OK) << size;
    }
    // One byte more than 174,080 fails before the commitment is hashed.
    Spend over = PaddedSpend(seed, 174080);
    CScript longer = over.pq[0].scriptSig;
    longer.insert(longer.begin(), OP_0);
    EXPECT_VERDICT(over.SetPqScriptSig(0, longer).VerifyPq(0), SCRIPT_ERR_SCRIPT_SIZE);

    // 19 rounds of a 520-byte push and OP_DROP, two OP_NOPs and the check: 10,000 bytes.
    const CScript rounds = Repeat(CScript() << Filled(520, 0xee) << OP_DROP, 19) << OP_NOP << OP_NOP;
    const CScript fullBody = rounds + SingleKeyBody(KeyOf(seed));
    ASSERT_EQ(fullBody.size(), 10000);
    Spend full = BodySpend(fullBody);
    EXPECT_VERDICT(VerifyWith(full, 0, {SignInput(full, 0, seed)}, fullBody), SCRIPT_ERR_OK);
    const CScript longBody = (CScript(rounds) << OP_NOP) + SingleKeyBody(KeyOf(seed));
    ASSERT_EQ(longBody.size(), 10001);
    Spend tooLong = BodySpend(longBody);
    EXPECT_VERDICT(
        VerifyWith(tooLong, 0, {SignInput(tooLong, 0, seed)}, longBody), SCRIPT_ERR_SCRIPT_SIZE);

    // A legacy input of a v7 transaction: a 10,000-byte scriptSig runs, 10,001 bytes fail.
    for (size_t last : {62, 63}) {
        CScript scriptSig = Repeat(CScript() << Filled(520, 0xee), 19) << Filled(last, 0xee);
        Spend legacy;
        legacy.legacy.push_back({TestPrevout(1), CTxOut(COIN_VALUE, CScript() << OP_TRUE), scriptSig});
        legacy.outputs.push_back(LegacyOutput(COIN_VALUE, CScript() << OP_TRUE));
        legacy.Build();
        EXPECT_VERDICT(
            legacy.VerifyLegacy(0), last == 62 ? SCRIPT_ERR_OK : SCRIPT_ERR_SCRIPT_SIZE) << scriptSig.size();
    }
}

// case-48 (nu8-148, nu8-171, nu8-283): an input of 1,000 pushes passes the scan, and one
// of 1,001 fails it. A body may drive the main and alternate stacks to 1,000 items in all,
// not 1,001. Each 1,000-item case then fails on its final stack, which must hold one item:
// 201 operations cannot drop 999 items. The 1 MiB stack byte limit (row (c)) cannot be
// reached: the input, the body and 201 copies of at most 520 bytes stay under 300 KB.
TEST(NU8Scripts, PushCountAndStackDepth)
{
    EXPECT_STREQ(
        ScriptErrorString(SCRIPT_ERR_CLEANSTACK),
        "Stack size must be exactly one after execution");
    const CScript one = CScript() << OP_1;
    for (size_t arguments : {999, 1000}) {
        const std::vector<Bytes> empties(arguments, Bytes());
        EXPECT_VERDICT(
            BodySpend(one, empties).VerifyPq(0),
            arguments == 999 ? SCRIPT_ERR_CLEANSTACK : SCRIPT_ERR_STACK_SIZE) << arguments;
    }
    for (size_t items : {1000, 1001}) {
        const CScript body = Repeat(one, items - 100) + Repeat(CScript() << OP_1 << OP_TOALTSTACK, 100);
        EXPECT_VERDICT(
            BodySpend(body).VerifyPq(0),
            items == 1000 ? SCRIPT_ERR_CLEANSTACK : SCRIPT_ERR_STACK_SIZE) << items;
    }
}

// case-49 (nu8-162): a body may count 201 operations, not 202. PQ checks and unknown
// opcodes count in a skipped branch too; OP_RESERVED does not count.
TEST(NU8Scripts, OperationCountIncludesPqChecks)
{
    const Seed seed = KeySeed(4);
    const CScript nop = CScript() << OP_NOP;
    const CScript skippedCheck = CScript() << OP_0 << OP_IF << Filled(40, 0x11) << OP_CHECKPQSIG << OP_ENDIF;
    const CScript skippedUnknown = CScript() << OP_0 << OP_IF << opcodetype(0xc0) << OP_ENDIF;
    const CScript skippedReserved = CScript() << OP_0 << OP_IF << OP_RESERVED << OP_ENDIF;

    // Each body ends with the counted check.
    EXPECT_VERDICT(VerifySignedPrefix(Repeat(nop, 200), seed), SCRIPT_ERR_OK);
    EXPECT_VERDICT(VerifySignedPrefix(Repeat(nop, 201), seed), SCRIPT_ERR_OP_COUNT);
    EXPECT_VERDICT(VerifySignedPrefix(skippedCheck + Repeat(nop, 197), seed), SCRIPT_ERR_OK);
    EXPECT_VERDICT(VerifySignedPrefix(skippedCheck + Repeat(nop, 198), seed), SCRIPT_ERR_OP_COUNT);
    EXPECT_VERDICT(VerifySignedPrefix(skippedUnknown + Repeat(nop, 197), seed), SCRIPT_ERR_OK);
    EXPECT_VERDICT(VerifySignedPrefix(skippedUnknown + Repeat(nop, 198), seed), SCRIPT_ERR_OP_COUNT);
    EXPECT_VERDICT(VerifySignedPrefix(skippedReserved + Repeat(nop, 198), seed), SCRIPT_ERR_OK);
}

// case-56 (nu8-172, nu8-282): 0xba to 0xbc stay undefined in legacy scripts, in the C++
// interpreter for v5 and in Common's interpreter for the legacy inputs of v7. Executed,
// they fail as bad opcodes; in a skipped branch they pass.
TEST(NU8Scripts, PqCheckBytesStayUndefinedInLegacyScripts)
{
    const CScript executed = CScript() << OP_1 << OP_CHECKPQSIG;
    const CScript skipped = CScript() << OP_0 << OP_IF << OP_CHECKPQSIG << OP_ENDIF << OP_1;
    const CScript bare = CScript() << OP_1 << OP_CHECKPQSIGVERIFY << OP_1;
    struct Row {
        CScript scriptSig;
        CScript scriptPubKey;
        ScriptError expected;
    };
    const std::vector<Row> rows{
        {CScript() << ToBytes(executed), GetScriptForDestination(CScriptID(executed)), SCRIPT_ERR_BAD_OPCODE},
        {CScript() << ToBytes(skipped), GetScriptForDestination(CScriptID(skipped)), SCRIPT_ERR_OK},
        {CScript(), bare, SCRIPT_ERR_BAD_OPCODE},
    };
    for (const auto& row : rows) {
        ScriptError v5 = SCRIPT_ERR_UNKNOWN_ERROR;
        VerifyScript(
            row.scriptSig, row.scriptPubKey, SCRIPT_VERIFY_P2SH, BaseSignatureChecker(),
            NetworkUpgradeInfo[Consensus::UPGRADE_NU5].nBranchId, &v5);
        EXPECT_VERDICT(v5, row.expected) << "v5 " << HexStr(row.scriptPubKey);

        Spend v7;
        v7.legacy.push_back({TestPrevout(1), CTxOut(COIN_VALUE, row.scriptPubKey), row.scriptSig});
        v7.outputs.push_back(LegacyOutput(COIN_VALUE, CScript() << OP_TRUE));
        v7.Build();
        EXPECT_VERDICT(v7.VerifyLegacy(0), row.expected) << "v7 " << HexStr(row.scriptPubKey);
    }
}

// case-57 (nu8-167, nu8-168, nu8-286): the copying, hashing, comparing and reordering
// opcodes take operands of 520 bytes, not 521. IFDUP rejects a false 521-byte item too.
// `0 ROLL` moves nothing, and SIZE, DROP, NIP, 2DROP and the alternate stack take items
// of any size.
TEST(NU8Scripts, Operand520ByteRule)
{
    struct Row {
        std::string name;
        size_t operands;
        CScript body;
    };
    const std::vector<Row> rows{
        {"DUP", 1, CScript() << OP_DUP << OP_2DROP << OP_1},
        {"IFDUP", 1, CScript() << OP_IFDUP << OP_2DROP << OP_1},
        {"SHA256", 1, CScript() << OP_SHA256 << OP_DROP << OP_1},
        {"HASH256", 1, CScript() << OP_HASH256 << OP_DROP << OP_1},
        {"EQUAL", 2, CScript() << OP_EQUAL},
        {"EQUALVERIFY", 2, CScript() << OP_EQUALVERIFY << OP_1},
        {"VERIFY", 1, CScript() << OP_VERIFY << OP_1},
        {"SWAP", 2, CScript() << OP_SWAP << OP_2DROP << OP_1},
        {"ROT", 3, CScript() << OP_ROT << OP_2DROP << OP_DROP << OP_1},
        {"2SWAP", 4, CScript() << OP_2SWAP << OP_2DROP << OP_2DROP << OP_1},
        {"2ROT", 6, CScript() << OP_2ROT << OP_2DROP << OP_2DROP << OP_2DROP << OP_1},
        {"ROLL", 2, CScript() << OP_1 << OP_ROLL << OP_2DROP << OP_1},
    };
    for (const auto& row : rows) {
        for (size_t size : {520, 521}) {
            const std::vector<Bytes> arguments(row.operands, Filled(size, 0xee));
            EXPECT_VERDICT(
                BodySpend(row.body, arguments).VerifyPq(0),
                size == 520 ? SCRIPT_ERR_OK : SCRIPT_ERR_PQ_OPERAND_SIZE) << row.name << " " << size;
        }
    }

    EXPECT_VERDICT(
        BodySpend(CScript() << OP_IFDUP << OP_DROP << OP_1, {Filled(521, 0)}).VerifyPq(0),
        SCRIPT_ERR_PQ_OPERAND_SIZE);
    EXPECT_VERDICT(
        BodySpend(CScript() << OP_0 << OP_ROLL << OP_DROP << OP_1, {Filled(521, 0xee)}).VerifyPq(0),
        SCRIPT_ERR_OK);
    const Bytes large = Filled(SIGNATURE_BYTES, 0xee);
    EXPECT_VERDICT(
        BodySpend(
            CScript() << OP_SIZE << OP_DROP << OP_NIP << OP_TOALTSTACK << OP_FROMALTSTACK << OP_DROP << OP_1,
            {large, large})
            .VerifyPq(0),
        SCRIPT_ERR_OK);
    EXPECT_VERDICT(BodySpend(CScript() << OP_2DROP << OP_1, {large, large}).VerifyPq(0), SCRIPT_ERR_OK);
}

// case-58 (nu8-55, nu8-155, nu8-164): CHECKLOCKTIMEVERIFY in a body reads the v7 lock
// time, and passes only for a lock time of the same kind at least its argument, with a
// non-final PQ input. The PQ input's own sequence decides, whatever the legacy inputs'.
TEST(NU8Scripts, BodyCltvReadsTheV7LockTime)
{
    const Seed seed = KeySeed(5);
    constexpr uint32_t NONFINAL = SEQUENCE_FINAL - 1;
    struct Row {
        int64_t argument;
        uint32_t lockTime;
        uint32_t pqSequence;
        uint32_t legacySequence;
        ScriptError expected;
    };
    const std::vector<Row> rows{
        {100, 100, NONFINAL, NONFINAL, SCRIPT_ERR_OK},
        {100, 101, NONFINAL, NONFINAL, SCRIPT_ERR_OK},
        {100, 99, NONFINAL, NONFINAL, SCRIPT_ERR_UNSATISFIED_LOCKTIME},
        {100, 500000000, NONFINAL, NONFINAL, SCRIPT_ERR_UNSATISFIED_LOCKTIME},
        {100, 100, SEQUENCE_FINAL, NONFINAL, SCRIPT_ERR_UNSATISFIED_LOCKTIME},
        {100, 100, NONFINAL, SEQUENCE_FINAL, SCRIPT_ERR_OK},
        {500000001, 500000001, NONFINAL, NONFINAL, SCRIPT_ERR_OK},
        {500000001, 500000000, NONFINAL, NONFINAL, SCRIPT_ERR_UNSATISFIED_LOCKTIME},
        {500000001, 100, NONFINAL, NONFINAL, SCRIPT_ERR_UNSATISFIED_LOCKTIME},
    };
    for (const auto& row : rows) {
        const CScript body =
            CScript() << row.argument << OP_CHECKLOCKTIMEVERIFY << OP_DROP << ToBytes(KeyOf(seed)) << OP_CHECKPQSIG;
        Spend spend;
        spend.lockTime = row.lockTime;
        spend.legacy.push_back({TestPrevout(1), CTxOut(COIN_VALUE, CScript() << OP_TRUE), CScript(), row.legacySequence});
        spend.pq.push_back({TestPrevout(0), PqCoin(COIN_VALUE, body), InputScript({}, body), row.pqSequence});
        spend.outputs.push_back(LegacyOutput(2 * COIN_VALUE, CScript() << OP_TRUE));
        spend.Build();
        EXPECT_VERDICT(VerifyWith(spend, 0, {SignInput(spend, 0, seed)}, body), row.expected)
            << row.argument << " " << row.lockTime << " " << row.pqSequence << " " << row.legacySequence;
        EXPECT_VERDICT(spend.VerifyLegacy(0), SCRIPT_ERR_OK);
    }
}

// case-59 (nu8-170, nu8-163): a body is never evaluated as P2SH: a final item that is a
// script with a matching hash is only a value. The parser, not a byte scan, finds
// refused and disabled opcodes, so a key or a push that holds their bytes verifies.
TEST(NU8Scripts, BodyRunsWithoutP2sh)
{
    // The final item serializes OP_RETURN, which would fail if it ran.
    const Bytes script{OP_RETURN};
    uint256 hash;
    CSHA256().Write(script.data(), script.size()).Finalize(hash.begin());
    const CScript p2shLike = CScript() << OP_DUP << OP_SHA256 << ToByteVector(hash) << OP_EQUALVERIFY;
    EXPECT_VERDICT(BodySpend(p2shLike, {script}).VerifyPq(0), SCRIPT_ERR_OK);

    const Bytes opcodeBytes{0xab, 0xac, 0xad, 0xae, 0xaf, 0xa6, 0xa7, 0xa9, 0xba, 0xbb, 0xbc, 0x50};
    // The public key begins with the last 20 bytes of the seed.
    Seed seed = KeySeed(6);
    std::copy(opcodeBytes.begin(), opcodeBytes.end(), seed.begin() + 40);
    const PublicKey key = KeyOf(seed);
    ASSERT_TRUE(std::equal(opcodeBytes.begin(), opcodeBytes.end(), key.begin()));
    const CScript body = SingleKeyBody(key);
    Spend spend = BodySpend(body);
    EXPECT_VERDICT(VerifyWith(spend, 0, {SignInput(spend, 0, seed)}, body), SCRIPT_ERR_OK);

    EXPECT_VERDICT(VerifySignedPrefix(CScript() << opcodeBytes << OP_DROP, KeySeed(7)), SCRIPT_ERR_OK);
}

// case-60 (nu8-161, nu8-174, nu8-175, nu8-284): a threshold body counts the signatures
// that verify. A non-empty signature that fails aborts the spend, an input runs at most
// 20 checks, and a body has at most 201 operations.
TEST(NU8Scripts, CheckPqSigAddThreshold)
{
    std::vector<Seed> seeds;
    std::vector<Bytes> keys;
    for (uint32_t i = 0; i < 21; i++) {
        seeds.push_back(KeySeed(100 + i));
        keys.push_back(ToBytes(KeyOf(seeds.back())));
    }
    const Seed outsider = KeySeed(99);

    {
        const std::vector<Bytes> three(keys.begin(), keys.begin() + 3);
        const CScript body = ThresholdBody(three, 2);
        Spend spend = BodySpend(body);
        std::vector<Bytes> sig;
        for (size_t i = 0; i < 3; i++) sig.push_back(SignInput(spend, 0, seeds[i]));
        const Bytes outsiderSig = SignInput(spend, 0, outsider);
        auto verify = [&](std::vector<Bytes> slots) {
            return VerifyWith(spend, 0, SlotArguments(slots), body);
        };
        EXPECT_VERDICT(verify({sig[0], sig[1], {}}), SCRIPT_ERR_OK);
        EXPECT_VERDICT(verify({sig[0], {}, sig[2]}), SCRIPT_ERR_OK);
        EXPECT_VERDICT(verify({sig[0], {}, {}}), SCRIPT_ERR_EVAL_FALSE);
        EXPECT_VERDICT(verify({sig[0], sig[1], sig[2]}), SCRIPT_ERR_EVAL_FALSE);
        EXPECT_VERDICT(verify({sig[0], sig[1], outsiderSig}), SCRIPT_ERR_PQ_NULLFAIL);
        EXPECT_VERDICT(verify({sig[1], sig[0], {}}), SCRIPT_ERR_PQ_NULLFAIL);
    }

    // n-of-n for n = 15, 16, 20 and 21, where 21 checks exceed the input's 20.
    for (size_t n : {15, 16, 20, 21}) {
        const std::vector<Bytes> nKeys(keys.begin(), keys.begin() + n);
        const CScript body = ThresholdBody(nKeys, n);
        Spend spend = BodySpend(body);
        std::vector<Bytes> slots;
        for (size_t i = 0; i < n; i++) slots.push_back(SignInput(spend, 0, seeds[i]));
        EXPECT_VERDICT(
            VerifyWith(spend, 0, SlotArguments(slots), body),
            n <= 20 ? SCRIPT_ERR_OK : SCRIPT_ERR_PQ_CHECK_BUDGET) << n;
    }

    // Two 20-of-20 inputs in one transaction: the 20-check limit is per input.
    {
        const std::vector<Bytes> twenty(keys.begin(), keys.begin() + 20);
        const CScript body = ThresholdBody(twenty, 20);
        Spend spend;
        for (uint32_t j = 0; j < 2; j++) {
            spend.pq.push_back({TestPrevout(j), PqCoin(COIN_VALUE, body), InputScript({}, body)});
        }
        spend.outputs.push_back(LegacyOutput(2 * COIN_VALUE, CScript() << OP_TRUE));
        spend.Build();
        for (size_t j = 0; j < 2; j++) {
            std::vector<Bytes> slots;
            for (size_t i = 0; i < 20; i++) slots.push_back(SignInput(spend, j, seeds[i]));
            spend.SetPqScriptSig(j, InputScript(SlotArguments(slots), body));
        }
        EXPECT_VERDICT(spend.VerifyPq(0), SCRIPT_ERR_OK);
        EXPECT_VERDICT(spend.VerifyPq(1), SCRIPT_ERR_OK);
    }

    // 2-of-n for n = 21, 200 and 201: n + 1 operations, so 201 keys exceed the limit.
    for (size_t n : {21, 200, 201}) {
        std::vector<Bytes> nKeys{keys[0], keys[1]};
        for (size_t i = 2; i < n; i++) nKeys.push_back(IdleKey(i));
        const CScript body = ThresholdBody(nKeys, 2);
        Spend spend = BodySpend(body);
        std::vector<Bytes> slots{SignInput(spend, 0, seeds[0]), SignInput(spend, 0, seeds[1])};
        slots.resize(n);
        EXPECT_VERDICT(
            VerifyWith(spend, 0, SlotArguments(slots), body),
            n <= 200 ? SCRIPT_ERR_OK : SCRIPT_ERR_OP_COUNT) << n;
    }
}

// case-63 (nu8-167, nu8-285): the most hashing a body can do is 67 rounds of DUP SHA256
// DROP over a 520-byte item, the 201-operation limit. A transaction of 20 such inputs
// verifies quickly. RIPEMD160, SHA1 and HASH160 are refused.
TEST(NU8Scripts, HashOpcodeCostBound)
{
    const CScript body = Repeat(CScript() << OP_DUP << OP_SHA256 << OP_DROP, 67);
    const Bytes item = Filled(520, 0xee);
    Spend spend;
    for (uint32_t j = 0; j < 20; j++) {
        spend.pq.push_back({TestPrevout(j), PqCoin(COIN_VALUE, body), InputScript({item}, body)});
    }
    spend.outputs.push_back(LegacyOutput(20 * COIN_VALUE, CScript() << OP_TRUE));
    spend.Build();
    const auto txdata = spend.Precompute();
    const auto start = std::chrono::steady_clock::now();
    for (uint32_t j = 0; j < 20; j++) {
        EXPECT_VERDICT(txdata.v7Precomputed.value()->verify_pq_input(j), SCRIPT_ERR_OK) << j;
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start);
    std::cout << "20 inputs of 67 SHA-256 rounds over 520 bytes: " << elapsed.count() << " us" << std::endl;

    for (opcodetype refused : {OP_RIPEMD160, OP_SHA1, OP_HASH160}) {
        EXPECT_VERDICT(
            BodySpend(CScript() << OP_DUP << refused << OP_DROP, {item}).VerifyPq(0),
            SCRIPT_ERR_PQ_REFUSED_OPCODE) << GetOpName(refused);
    }
}

// case-64 (nu8-156 to nu8-158, nu8-279, nu8-290): Common's Bonsai signing, from the
// published seed in regular mode, gives the pinned signature over the PQ vector's digest
// under the context "ZcashT" (Common #871), the one context of every network. The
// per-network contexts that #871 replaced reject it, as does the context moved into the
// message.
TEST(NU8Scripts, BonsaiKnownAnswer)
{
    const Bytes seedBytes = ParseHex(
        "c5d8ff92b1546b0e2dc0e7fa99bc53761528cfe2c6dbfc91b257680d2ec3e4f9"
        "9abf5075162bcce1c7dafd90b356690c2fc2e5f89bbe5174172acde0");
    const Bytes publicKey = ParseHex("c7dafd90b356690c2fc2e5f89bbe5174172acde07a43fca7707acc43382bdc05806b20424cc28f12");
    const Bytes digest = ParseHex("d56f9ddbaf065520e13ed8acb6b23086349264d04d10ce2622025ed7836f111e");
    Seed seed;
    ASSERT_EQ(seedBytes.size(), seed.size());
    std::copy(seedBytes.begin(), seedBytes.end(), seed.begin());
    EXPECT_EQ(ToBytes(KeyOf(seed)), publicKey);

    const auto context = v7_test::pq_signing_context();
    EXPECT_EQ(std::string(context.begin(), context.end()), "ZcashT");
    const auto signature = v7_test::pq_sign(Slice(seed), false, Slice(digest), {context.data(), context.size()});
    ASSERT_EQ(signature.size(), SIGNATURE_BYTES);
    uint256 hash;
    CSHA256().Write(signature.data(), signature.size()).Finalize(hash.begin());
    EXPECT_EQ(HexStr(hash.begin(), hash.end()), "e9fa9596526019b46f4ce631433e0929b805ef011eddc64b6ccb8660e63cfbac");

    const rust::Slice<const uint8_t> sig{signature.data(), signature.size()};
    EXPECT_TRUE(v7_test::pq_verify(Slice(publicKey), Slice(digest), {context.data(), context.size()}, sig));
    for (const std::string network : {"main", "test", "regtest"}) {
        std::string old = "ZCASH/PQ/OUT/" + network;
        old.push_back('\x00');
        old.push_back('\x01');
        const Bytes oldContext(old.begin(), old.end());
        EXPECT_FALSE(v7_test::pq_verify(Slice(publicKey), Slice(digest), Slice(oldContext), sig)) << network;
    }
    Bytes inMessage(context.begin(), context.end());
    inMessage.insert(inMessage.end(), digest.begin(), digest.end());
    EXPECT_FALSE(v7_test::pq_verify(Slice(publicKey), Slice(inMessage), Slice(Bytes()), sig));
    EXPECT_FALSE(v7_test::pq_verify(Slice(publicKey), Slice(digest), Slice(Bytes()), sig));
}

// case-65 (nu8-141, nu8-280, nu8-328): a PQ signature is exactly 7,812 bytes, with no
// hash-type byte. An empty signature is false, a short one aborts, a longer push exceeds
// the argument limit, and 7,812 wrong bytes fail.
TEST(NU8Scripts, SignatureMustBe7812Bytes)
{
    const Seed seed = KeySeed(8);
    const CScript body = SingleKeyBody(KeyOf(seed));
    Spend spend = BodySpend(body);
    const Bytes signature = SignInput(spend, 0, seed);
    ASSERT_EQ(signature.size(), SIGNATURE_BYTES);

    Bytes withAll = signature;
    withAll.push_back(0x01);
    Bytes withNone = signature;
    withNone.push_back(0x02);
    Bytes random(SIGNATURE_BYTES);
    GetRandBytes(random.data(), random.size());

    EXPECT_VERDICT(VerifyWith(spend, 0, {signature}, body), SCRIPT_ERR_OK);
    EXPECT_VERDICT(VerifyWith(spend, 0, {Bytes()}, body), SCRIPT_ERR_EVAL_FALSE);
    EXPECT_VERDICT(
        VerifyWith(spend, 0, {Bytes(signature.begin(), signature.end() - 1)}, body), SCRIPT_ERR_PQ_SIG_SIZE);
    EXPECT_VERDICT(VerifyWith(spend, 0, {withAll}, body), SCRIPT_ERR_PUSH_SIZE);
    EXPECT_VERDICT(VerifyWith(spend, 0, {withNone}, body), SCRIPT_ERR_PUSH_SIZE);
    EXPECT_VERDICT(VerifyWith(spend, 0, {random}, body), SCRIPT_ERR_PQ_NULLFAIL);
}

// case-66 (nu8-207, nu8-210, nu8-211): flipping one bit of the signature or of the key
// fails the spend. The test flips the bytes the case names and one bit in every 16th
// byte, which reaches every part of the signature (randomizer, FORS trees and auth paths,
// WOTS+C chains and counter, each hypertree layer). The full 62,496-bit sweep runs in
// pq-fuzz (board 2026-12-10T02:33:27Z), not here.
TEST(NU8Scripts, OneBitFlipsReject)
{
    const Seed seed = KeySeed(9);
    const PublicKey key = KeyOf(seed);
    const CScript body = SingleKeyBody(key);
    Spend spend = BodySpend(body);
    const Bytes signature = SignInput(spend, 0, seed);
    ASSERT_EQ(VerifyWith(spend, 0, {signature}, body), SCRIPT_ERR_OK);

    std::vector<size_t> bits{0, 20 * 8 + 3, 100 * 8 + 7, 7811 * 8 + 7};
    for (size_t byte = 0; byte < SIGNATURE_BYTES; byte += 16) {
        bits.push_back(byte * 8 + byte % 8);
    }
    for (size_t bit : bits) {
        Bytes flipped = signature;
        flipped[bit / 8] ^= uint8_t(1 << (bit % 8));
        EXPECT_VERDICT(VerifyWith(spend, 0, {flipped}, body), SCRIPT_ERR_PQ_NULLFAIL) << "bit " << bit;
    }

    // The coin commits to the key with one bit flipped; the signature is the real key's.
    for (size_t bit : {0, 319}) {
        PublicKey flipped = key;
        flipped[bit / 8] ^= uint8_t(1 << (bit % 8));
        const CScript flippedBody = SingleKeyBody(flipped);
        Spend other = BodySpend(flippedBody);
        EXPECT_VERDICT(
            VerifyWith(other, 0, {SignInput(other, 0, seed)}, flippedBody), SCRIPT_ERR_PQ_NULLFAIL) << "key bit " << bit;
    }
}

// case-69 (nu8-156, nu8-158, nu8-270, nu8-279): a signature over any other message fails:
// another input's digest, another transaction's, a digest of another coin value, a ZIP 244
// digest, the digest with its last bit flipped, or the right digest under an old
// per-network context.
TEST(NU8Scripts, WrongMessageRejects)
{
    const Seed seed = KeySeed(10);
    const CScript body = SingleKeyBody(KeyOf(seed));
    Spend spend;
    for (uint32_t j = 0; j < 2; j++) {
        spend.pq.push_back({TestPrevout(j), PqCoin(COIN_VALUE, body), InputScript({}, body)});
    }
    spend.outputs.push_back(LegacyOutput(2 * COIN_VALUE, CScript() << OP_TRUE));
    spend.Build();
    auto verify = [&](const uint256& message) {
        return VerifyWith(spend, 0, {Sign(seed, message)}, body);
    };
    EXPECT_VERDICT(verify(spend.PqDigest(0)), SCRIPT_ERR_OK);
    EXPECT_VERDICT(verify(spend.PqDigest(1)), SCRIPT_ERR_PQ_NULLFAIL);

    Spend otherTx = spend;
    otherTx.outputs[0].value -= 1;
    otherTx.Build();
    EXPECT_VERDICT(verify(otherTx.PqDigest(0)), SCRIPT_ERR_PQ_NULLFAIL);

    Spend otherValue = spend;
    otherValue.pq[0].coin.nValue += 1;
    otherValue.outputs[0].value += 1;
    otherValue.Build();
    EXPECT_VERDICT(verify(otherValue.PqDigest(0)), SCRIPT_ERR_PQ_NULLFAIL);

    // A v5 transaction spending the same outpoint, signed as ZIP 244 signs it.
    CMutableTransaction v5;
    v5.fOverwintered = true;
    v5.nVersion = ZIP225_TX_VERSION;
    v5.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
    v5.nConsensusBranchId = NetworkUpgradeInfo[Consensus::UPGRADE_NU5].nBranchId;
    v5.vin.emplace_back(spend.pq[0].prevout);
    v5.vout.emplace_back(COIN_VALUE, CScript() << OP_TRUE);
    const CTransaction v5tx(v5);
    const CTxOut v5Coin(COIN_VALUE, CScript() << OP_TRUE);
    const PrecomputedTransactionData v5data(v5tx, {v5Coin});
    EXPECT_VERDICT(
        verify(SignatureHash(v5Coin.scriptPubKey, v5tx, 0, SIGHASH_ALL, COIN_VALUE, v5.nConsensusBranchId.value(), v5data)),
        SCRIPT_ERR_PQ_NULLFAIL);

    uint256 lastBit = spend.PqDigest(0);
    *(lastBit.end() - 1) ^= 0x01;
    EXPECT_VERDICT(verify(lastBit), SCRIPT_ERR_PQ_NULLFAIL);

    const uint256 digest = spend.PqDigest(0);
    for (const std::string network : {"main", "test", "regtest"}) {
        std::string old = "ZCASH/PQ/OUT/" + network;
        old.push_back('\x00');
        old.push_back('\x01');
        const auto signature = v7_test::pq_sign(
            Slice(seed), false, {digest.begin(), digest.size()},
            {reinterpret_cast<const uint8_t*>(old.data()), old.size()});
        EXPECT_VERDICT(
            VerifyWith(spend, 0, {Bytes(signature.begin(), signature.end())}, body), SCRIPT_ERR_PQ_NULLFAIL)
            << network;
    }
}

// case-70 (nu8-75): a signature binds its input. Reusing one for a second coin of the
// same key fails, in the same transaction and in a later one.
TEST(NU8Scripts, SignatureReuseAcrossInputsRejects)
{
    const Seed seed = KeySeed(11);
    const CScript body = SingleKeyBody(KeyOf(seed));
    Spend spend;
    for (uint32_t j = 0; j < 2; j++) {
        spend.pq.push_back({TestPrevout(j), PqCoin(COIN_VALUE, body), InputScript({}, body)});
    }
    spend.outputs.push_back(LegacyOutput(2 * COIN_VALUE, CScript() << OP_TRUE));
    spend.Build();
    const Bytes first = SignInput(spend, 0, seed);
    spend.SetPqScriptSig(0, InputScript({first}, body));
    spend.SetPqScriptSig(1, InputScript({first}, body));
    EXPECT_VERDICT(spend.VerifyPq(0), SCRIPT_ERR_OK);
    EXPECT_VERDICT(spend.VerifyPq(1), SCRIPT_ERR_PQ_NULLFAIL);

    // A confirmed spend of coin 0, replayed in a transaction that spends coin 2.
    Spend later = BodySpend(body);
    later.pq[0].prevout = TestPrevout(2);
    later.Build();
    EXPECT_VERDICT(VerifyWith(later, 0, {first}, body), SCRIPT_ERR_PQ_NULLFAIL);
    EXPECT_VERDICT(VerifyWith(later, 0, {SignInput(later, 0, seed)}, body), SCRIPT_ERR_OK);
}

// case-71 (nu8-206): only the committed key's signature verifies. An outsider's fails, and
// so does the key of the same seed in the other mode. Verification does not depend on the
// mode: a custody-mode key spends its own coin.
TEST(NU8Scripts, WrongKeyRejects)
{
    const Seed seed = KeySeed(12);
    const CScript body = SingleKeyBody(KeyOf(seed));
    Spend spend = BodySpend(body);
    EXPECT_VERDICT(VerifyWith(spend, 0, {SignInput(spend, 0, KeySeed(13))}, body), SCRIPT_ERR_PQ_NULLFAIL);

    ASSERT_NE(KeyOf(seed, true), KeyOf(seed));
    EXPECT_VERDICT(VerifyWith(spend, 0, {SignInput(spend, 0, seed, true)}, body), SCRIPT_ERR_PQ_NULLFAIL);

    const CScript custodyBody = SingleKeyBody(KeyOf(seed, true));
    Spend custody = BodySpend(custodyBody);
    EXPECT_VERDICT(VerifyWith(custody, 0, {SignInput(custody, 0, seed, true)}, custodyBody), SCRIPT_ERR_OK);
}

// case-179 (nu8-290): the v7 check jobs run on a 256 KiB stack, an eighth of the 2 MiB
// that Zakura's threads get: Bonsai verification of a valid and of a wrong signature, PQ
// bodies at the stack depth and operation limits, and a v7 legacy CHECKMULTISIG over 20
// keys.
TEST(NU8Scripts, ChecksRunOnSmallThreadStacks)
{
    const Seed seed = KeySeed(14);
    const CScript body = SingleKeyBody(KeyOf(seed));
    Spend valid = BodySpend(body);
    const Bytes signature = SignInput(valid, 0, seed);
    valid.SetPqScriptSig(0, InputScript({signature}, body));
    Bytes wrong = signature;
    wrong[100] ^= 0x01;
    Spend invalid = valid;
    invalid.SetPqScriptSig(0, InputScript({wrong}, body));
    const Spend deep = BodySpend(Repeat(CScript() << OP_1, 900) + Repeat(CScript() << OP_1 << OP_TOALTSTACK, 100));
    const Spend counted = BodySpend(Repeat(CScript() << OP_DUP << OP_SHA256 << OP_DROP, 67), {Filled(520, 0xee)});

    // 1-of-20 bare multisig, signed by the last key, so all 20 keys are tried.
    std::vector<CKey> keys;
    CScript multisig = CScript() << OP_1;
    for (int i = 0; i < 20; i++) {
        keys.push_back(CKey::TestOnlyRandomKey(true));
        multisig << ToByteVector(keys.back().GetPubKey());
    }
    multisig << 20 << OP_CHECKMULTISIG;
    Spend legacy;
    legacy.legacy.push_back({TestPrevout(1), CTxOut(COIN_VALUE, multisig), CScript()});
    legacy.outputs.push_back(LegacyOutput(COIN_VALUE, CScript() << OP_TRUE));
    legacy.Build();
    std::vector<unsigned char> ecdsa;
    ASSERT_TRUE(keys.back().Sign(legacy.LegacyDigest(0), ecdsa));
    ecdsa.push_back(SIGHASH_ALL);
    legacy.SetLegacyScriptSig(0, CScript() << OP_0 << ecdsa);

    struct Row {
        const Spend* spend;
        bool pq;
        bool expected;
    };
    const std::vector<Row> rows{
        {&valid, true, true}, {&invalid, true, false}, {&deep, true, false}, {&counted, true, true}, {&legacy, false, true},
    };
    for (const auto& row : rows) {
        auto txdata = row.spend->Precompute();
        CCoins coins;
        coins.vout = row.spend->LegacyCoins();
        // CScriptCheck reads a legacy coin at the input's prevout index.
        if (!row.pq) {
            coins.vout.insert(coins.vout.begin(), row.spend->tx.vin[0].prevout.n, CTxOut());
        }
        CScriptCheck check = row.pq ? CScriptCheck::Pq(row.spend->tx, 0, &txdata)
                                    : CScriptCheck::V7Legacy(coins, row.spend->tx, 0, &txdata);
        bool result = !row.expected;
        OnThread(256 * 1024, [&] { result = check(); });
        EXPECT_EQ(result, row.expected) << Name(check.GetScriptError());
        EXPECT_FALSE(check.IsLocalFailure());
    }
}

// case-217 (nu8-156 to nu8-158, nu8-279): a PQ spend signed once verifies under the
// parameters of every network, through the check job and through Common directly.
TEST(NU8Scripts, PqSpendVerifiesUnderEveryNetworkKind)
{
    ParamsRestoreGuard paramsGuard;
    const Seed seed = KeySeed(15);
    Spend spend = SingleKeySpend(seed);
    spend.SignSingleKey(0, seed);
    for (const auto& network : {CBaseChainParams::MAIN, CBaseChainParams::TESTNET, CBaseChainParams::REGTEST}) {
        SelectParams(network);
        auto txdata = spend.Precompute();
        CScriptCheck check = CScriptCheck::Pq(spend.tx, 0, &txdata);
        EXPECT_TRUE(check()) << network << ": " << Name(check.GetScriptError());
        EXPECT_VERDICT(spend.VerifyPq(0), SCRIPT_ERR_OK) << network;
    }
}

// Lane scripts-1 (nd-31): a v7 input that fails is invalid at once. Its check takes no
// flags, so neither the retry without the standard flags nor the retry with the previous
// epoch's branch ID runs, and the serial path stops at the first failed input, the legacy
// inputs before the PQ inputs. A check that cannot run is a local error, not a verdict.
TEST(NU8Scripts, V7InputFailureSkipsTheRetries)
{
    ParamsRestoreGuard paramsGuard;
    SelectParams(CBaseChainParams::REGTEST);
    const auto& consensus = Params().GetConsensus();

    CBlock block;
    CBlockIndex fakeIndex{block};
    const uint256 blockHash = block.GetHash();
    mapBlockIndex.insert(std::make_pair(blockHash, &fakeIndex));
    BlockIndexEraseGuard indexGuard(blockHash);

    // Outputs 0 and 1 are legacy coins that pass only without the standard flags and that
    // always fail; output 2 is a PQ coin committing to OP_1.
    const CScript upgradableNop = CScript() << OP_NOP4 << OP_TRUE;
    const CScript fails = CScript() << OP_FALSE;
    const CScript opOne = CScript() << OP_1;
    Spend funding;
    funding.legacy.push_back({TestPrevout(9), CTxOut(3 * COIN_VALUE, CScript() << OP_TRUE), CScript()});
    funding.outputs = {
        LegacyOutput(COIN_VALUE, upgradableNop), LegacyOutput(COIN_VALUE, fails),
        PqOutput(COIN_VALUE, CommitmentTo(opOne))};
    funding.Build();
    const uint256 fundingTxid = funding.tx.GetHash();

    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    view.ModifyNewCoins(fundingTxid)->FromTx(funding.tx, 1);
    view.SetBestBlock(blockHash);

    // Spends legacy coin `legacyN` and the PQ coin, whose input reveals `revealed`.
    auto spending = [&](uint32_t legacyN, const CScript& revealed) {
        Spend spend;
        spend.legacy.push_back({COutPoint(fundingTxid, legacyN), funding.tx.vout[legacyN], CScript()});
        spend.pq.push_back({COutPoint(fundingTxid, 2), PqCoin(COIN_VALUE, opOne), InputScript({}, revealed)});
        spend.outputs.push_back(LegacyOutput(2 * COIN_VALUE, CScript() << OP_TRUE));
        return spend.Build();
    };
    const CScript wrongBody = CScript() << OP_2;
    const uint32_t nu8 = NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId;
    const uint32_t nu7 = NetworkUpgradeInfo[Consensus::UPGRADE_NU7].nBranchId;
    const std::string legacyFailure = "mandatory-script-verify-flag-failed (" + std::string(ScriptErrorString(SCRIPT_ERR_EVAL_FALSE)) + ")";
    const std::string pqFailure = "mandatory-script-verify-flag-failed (" + std::string(ScriptErrorString(SCRIPT_ERR_PQ_COMMITMENT)) + ")";

    struct Row {
        uint32_t legacyN;
        CScript revealed;
        std::string reason;
    };
    const std::vector<Row> rows{{0, opOne, ""}, {1, wrongBody, legacyFailure}, {0, wrongBody, pqFailure}};
    for (const auto& row : rows) {
        const Spend spend = spending(row.legacyN, row.revealed);
        for (uint32_t branchId : {nu8, nu7}) {
            auto txdata = spend.Precompute();
            CValidationState state;
            const bool valid = ContextualCheckInputs(
                spend.tx, state, view, true, STANDARD_SCRIPT_VERIFY_FLAGS, false, txdata, consensus, branchId);
            EXPECT_EQ(valid, row.reason.empty()) << row.legacyN << " " << branchId;
            int dos = 0;
            EXPECT_EQ(state.IsInvalid(dos), !row.reason.empty());
            if (!row.reason.empty()) {
                EXPECT_EQ(dos, 100);
                EXPECT_EQ(state.GetRejectCode(), REJECT_INVALID);
                EXPECT_EQ(state.GetRejectReason(), row.reason) << branchId;
            }

            // The block path queues one job per input, legacy first.
            std::vector<CScriptCheck> checks;
            CValidationState queued;
            EXPECT_TRUE(ContextualCheckInputs(
                spend.tx, queued, view, true, STANDARD_SCRIPT_VERIFY_FLAGS, false, txdata, consensus, branchId, &checks));
            ASSERT_EQ(checks.size(), 2);
            EXPECT_EQ(checks[0].GetKind(), CScriptCheck::Kind::V7Legacy);
            EXPECT_EQ(checks[1].GetKind(), CScriptCheck::Kind::Pq);
            EXPECT_EQ(checks[0](), row.legacyN == 0);
            EXPECT_EQ(checks[1](), row.revealed == opOne);
        }
    }

    // Without the digests, a check cannot run: a local error, flagged for ConnectBlock.
    const Spend spend = spending(0, opOne);
    PrecomputedTransactionData noDigests(spend.tx, spend.LegacyCoins());
    ASSERT_FALSE(noDigests.v7Precomputed.has_value());
    CValidationState state;
    EXPECT_FALSE(ContextualCheckInputs(
        spend.tx, state, view, true, STANDARD_SCRIPT_VERIFY_FLAGS, false, noDigests, consensus, nu8));
    EXPECT_TRUE(state.IsError());
    std::atomic<bool> flag{false};
    CScriptCheck check = CScriptCheck::Pq(spend.tx, 0, &noDigests);
    check.SetLocalFailureFlag(&flag);
    EXPECT_FALSE(check());
    EXPECT_TRUE(check.IsLocalFailure());
    EXPECT_TRUE(flag);

    std::atomic<bool> nullDataFlag{false};
    CScriptCheck nullDataCheck = CScriptCheck::Pq(spend.tx, 0, nullptr);
    nullDataCheck.SetLocalFailureFlag(&nullDataFlag);
    EXPECT_FALSE(nullDataCheck());
    EXPECT_TRUE(nullDataCheck.IsLocalFailure());
    EXPECT_TRUE(nullDataFlag);
}

// ZIP 248 ("Bundle-local rules"): v7 legacy inputs run with `SigHashAllOnly`, so any
// non-empty signature whose hash type is not `SIGHASH_ALL` aborts with
// `SCRIPT_ERR_SIG_HASHTYPE`—even under `OP_NOT`—while an empty signature evaluates to false.
TEST(NU8Scripts, V7LegacySigHashAllOnly)
{
    const CKey key = CKey::TestOnlyRandomKey(true);
    const CScript p2pk = CScript() << ToByteVector(key.GetPubKey()) << OP_CHECKSIG;
    const CScript p2pkNot = CScript() << ToByteVector(key.GetPubKey()) << OP_CHECKSIG << OP_NOT;

    auto buildFor = [](const CScript& scriptPubKey) {
        Spend spend;
        spend.legacy.push_back({TestPrevout(1), CTxOut(COIN_VALUE, scriptPubKey), CScript()});
        spend.outputs.push_back(LegacyOutput(COIN_VALUE, CScript() << OP_TRUE));
        return spend.Build();
    };
    auto checkBoth = [](const Spend& spend, ScriptError expected, const std::string& label) {
        EXPECT_VERDICT(spend.VerifyLegacy(0), expected) << "VerifyLegacy: " << label;
        EXPECT_VERDICT(VerifyLegacyViaCheck(spend), expected) << "V7Legacy: " << label;
    };

    Spend spend = buildFor(p2pk);
    std::vector<unsigned char> baseSig;
    ASSERT_TRUE(key.Sign(spend.LegacyDigest(0), baseSig));

    {
        std::vector<unsigned char> sigAll = baseSig;
        sigAll.push_back(SIGHASH_ALL);
        spend.SetLegacyScriptSig(0, CScript() << sigAll);
        checkBoth(spend, SCRIPT_ERR_OK, "SIGHASH_ALL");
    }

    const std::vector<std::pair<unsigned char, std::string>> forbiddenHashTypes{
        {SIGHASH_NONE, "SIGHASH_NONE"},
        {SIGHASH_SINGLE, "SIGHASH_SINGLE"},
        {SIGHASH_ALL | SIGHASH_ANYONECANPAY, "SIGHASH_ALL|ANYONECANPAY"},
        {SIGHASH_NONE | SIGHASH_ANYONECANPAY, "SIGHASH_NONE|ANYONECANPAY"},
        {SIGHASH_SINGLE | SIGHASH_ANYONECANPAY, "SIGHASH_SINGLE|ANYONECANPAY"},
    };
    for (const auto& [hashType, label] : forbiddenHashTypes) {
        std::vector<unsigned char> sig = baseSig;
        sig.push_back(hashType);
        spend.SetLegacyScriptSig(0, CScript() << sig);
        checkBoth(spend, SCRIPT_ERR_SIG_HASHTYPE, label);
    }

    // An empty signature evaluates to false rather than failing the hash-type check.
    spend.SetLegacyScriptSig(0, CScript() << OP_0);
    checkBoth(spend, SCRIPT_ERR_EVAL_FALSE, "empty sig");

    // Inside `OP_CHECKSIG OP_NOT`: an empty signature evaluates to false (so OP_NOT yields
    // true), while non-SIGHASH_ALL signatures must still abort with SCRIPT_ERR_SIG_HASHTYPE.
    Spend notSpend = buildFor(p2pkNot);
    std::vector<unsigned char> notBaseSig;
    ASSERT_TRUE(key.Sign(notSpend.LegacyDigest(0), notBaseSig));

    notSpend.SetLegacyScriptSig(0, CScript() << OP_0);
    checkBoth(notSpend, SCRIPT_ERR_OK, "empty sig under OP_NOT");

    for (const auto& [hashType, label] : forbiddenHashTypes) {
        std::vector<unsigned char> sig = notBaseSig;
        sig.push_back(hashType);
        notSpend.SetLegacyScriptSig(0, CScript() << sig);
        checkBoth(notSpend, SCRIPT_ERR_SIG_HASHTYPE, label + " under OP_NOT");
    }
}

// v7 legacy inputs run with `CHECKLOCKTIMEVERIFY` wired to `tx.nLockTime` and the legacy
// input's own `IsFinal()` in `CScriptCheck::operator()()`.
TEST(NU8Scripts, V7LegacyCltvReadsTheV7LockTime)
{
    constexpr uint32_t NONFINAL = SEQUENCE_FINAL - 1;
    const CScript opOne = CScript() << OP_1;
    struct Row {
        int64_t argument;
        uint32_t lockTime;
        uint32_t legacySequence;
        uint32_t pqSequence;
        ScriptError expected;
    };
    const std::vector<Row> rows{
        {100, 100, NONFINAL, NONFINAL, SCRIPT_ERR_OK},
        {100, 101, NONFINAL, NONFINAL, SCRIPT_ERR_OK},
        {100, 99, NONFINAL, NONFINAL, SCRIPT_ERR_UNSATISFIED_LOCKTIME},
        {100, 500000000, NONFINAL, NONFINAL, SCRIPT_ERR_UNSATISFIED_LOCKTIME},
        {100, 100, SEQUENCE_FINAL, NONFINAL, SCRIPT_ERR_UNSATISFIED_LOCKTIME},
        {100, 100, NONFINAL, SEQUENCE_FINAL, SCRIPT_ERR_OK},
        {500000001, 500000001, NONFINAL, NONFINAL, SCRIPT_ERR_OK},
        {500000001, 500000000, NONFINAL, NONFINAL, SCRIPT_ERR_UNSATISFIED_LOCKTIME},
        {500000001, 100, NONFINAL, NONFINAL, SCRIPT_ERR_UNSATISFIED_LOCKTIME},
        {-1, 100, NONFINAL, NONFINAL, SCRIPT_ERR_NEGATIVE_LOCKTIME},
    };
    for (const auto& row : rows) {
        const CScript scriptPubKey = CScript() << row.argument << OP_CHECKLOCKTIMEVERIFY << OP_DROP << OP_TRUE;
        Spend spend;
        spend.lockTime = row.lockTime;
        spend.legacy.push_back({TestPrevout(1), CTxOut(COIN_VALUE, scriptPubKey), CScript(), row.legacySequence});
        spend.pq.push_back({TestPrevout(0), PqCoin(COIN_VALUE, opOne), InputScript({}, opOne), row.pqSequence});
        spend.outputs.push_back(LegacyOutput(2 * COIN_VALUE, CScript() << OP_TRUE));
        spend.Build();
        EXPECT_VERDICT(spend.VerifyLegacy(0), row.expected)
            << "VerifyLegacy: " << row.argument << " " << row.lockTime << " " << row.legacySequence << " " << row.pqSequence;
        EXPECT_VERDICT(VerifyLegacyViaCheck(spend), row.expected)
            << "V7Legacy: " << row.argument << " " << row.lockTime << " " << row.legacySequence << " " << row.pqSequence;
    }
}
