#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "amount.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/validation.h"
#include "core_memusage.h"
#include "main.h"
#include "mempool_limit.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "script/standard.h"
#include "streams.h"
#include "txdb.h"
#include "txmempool.h"
#include "undo.h"
#include "util/strencodings.h"
#include "version.h"

#include <rust/bridge.h>

#include <array>
#include <limits>
#include <optional>
#include <string>
#include <vector>

// Lane coins-1: PQ coins live in the one transparent coin set (ZIP 273 "Outpoints and coin
// kinds"). A v7 transaction with n legacy outputs stores PQ output j at index n + j, and
// CCoins::nLegacyOutputs records n (decision D-10, representation A). The transactions
// come from Common's from-parts constructor (v7_test::new_builder). The tests spend
// P2SH(OP_TRUE) legacy coins and give PQ inputs an OP_TRUE scriptSig. CheckTxInputs reads
// no input script; ContextualCheckInputs verifies them (lane scripts-1).

namespace {

constexpr uint32_t NU8_BRANCH_ID = 0x42e13092;
constexpr uint32_t SEQUENCE_FINAL = 0xffffffff;
constexpr uint32_t SEQUENCE_NONFINAL = 0xfffffffe;

using Bytes = std::vector<uint8_t>;

rust::Slice<const uint8_t> Slice(const Bytes& bytes)
{
    return {bytes.data(), bytes.size()};
}

Bytes ToBytes(const CScript& script)
{
    return Bytes(script.begin(), script.end());
}

std::array<uint8_t, 32> HashBytes(const uint256& hash)
{
    std::array<uint8_t, 32> out;
    std::copy(hash.begin(), hash.end(), out.begin());
    return out;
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

const CScript& P2pkh()
{
    static const CScript script = GetScriptForDestination(CKeyID(uint160(ParseHex("0102030405060708090a0b0c0d0e0f1011121314"))));
    return script;
}

/** A coin that a test transaction spends, with the value the transaction claims for it. */
struct Spent {
    COutPoint prevout;
    CAmount value;
    uint32_t sequence = SEQUENCE_FINAL;
};

/**
 * A v7 builder with the NU8 branch ID. Legacy inputs carry the P2SH(OP_TRUE) scriptSig,
 * PQ inputs an OP_TRUE scriptSig. Legacy outputs pay P2SH(OP_TRUE); PQ output j commits
 * to v7_test::pq_commitment(j).
 */
rust::Box<v7_test::V7TestBuilder> V7Builder(
    const std::vector<Spent>& legacyInputs,
    const std::vector<Spent>& pqInputs,
    const std::vector<CAmount>& legacyOutputs,
    const std::vector<CAmount>& pqOutputs,
    CAmount fee = 0)
{
    const Bytes legacySig = ToBytes(CScript() << ToByteVector(OpTrue()));
    const Bytes pqSig = ToBytes(OpTrue());
    const Bytes p2sh = ToBytes(P2shOpTrue());

    auto builder = v7_test::new_builder();
    builder->set_header(NU8_BRANCH_ID, 0);
    for (const auto& in : legacyInputs) {
        builder->add_legacy_input(HashBytes(in.prevout.hash), in.prevout.n, Slice(legacySig), in.sequence, in.value);
    }
    for (const auto& in : pqInputs) {
        builder->add_pq_input(HashBytes(in.prevout.hash), in.prevout.n, Slice(pqSig), in.sequence, in.value);
    }
    for (CAmount value : legacyOutputs) {
        builder->add_legacy_output(value, Slice(p2sh));
    }
    for (size_t j = 0; j < pqOutputs.size(); j++) {
        builder->add_pq_output(pqOutputs[j], v7_test::pq_commitment(j));
    }
    builder->set_fee(fee);
    return builder;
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

CTransaction V7(
    const std::vector<Spent>& legacyInputs,
    const std::vector<Spent>& pqInputs,
    const std::vector<CAmount>& legacyOutputs,
    const std::vector<CAmount>& pqOutputs,
    CAmount fee = 0)
{
    return Build(V7Builder(legacyInputs, pqInputs, legacyOutputs, pqOutputs, fee));
}

/** A v7 transaction that pays `legacyOutputs` and `pqOutputs` from one made-up legacy coin. */
CTransaction Funding(const std::vector<CAmount>& legacyOutputs, const std::vector<CAmount>& pqOutputs, uint8_t tag = 1)
{
    CAmount total = 0;
    for (CAmount v : legacyOutputs) total += v;
    for (CAmount v : pqOutputs) total += v;
    return V7({{COutPoint(uint256S(std::string(1, '0' + tag % 10)), 0), total}}, {}, legacyOutputs, pqOutputs);
}

/** A v5 transaction with the NU8 branch ID that spends `prevout` to one P2SH(OP_TRUE) output. */
CTransaction V5Spend(const COutPoint& prevout, CAmount value)
{
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersion = ZIP225_TX_VERSION;
    mtx.nVersionGroupId = ZIP225_VERSION_GROUP_ID;
    mtx.nConsensusBranchId = NU8_BRANCH_ID;
    mtx.vin.emplace_back(prevout);
    mtx.vout.emplace_back(value, P2shOpTrue());
    return CTransaction(mtx);
}

void AddCoins(CCoinsViewCache& view, const CTransaction& tx, int height)
{
    view.ModifyNewCoins(tx.GetHash())->FromTx(tx, height);
}

const Consensus::Params& Regtest()
{
    return Params(CBaseChainParams::REGTEST).GetConsensus();
}

/** The reject reason of CheckTxInputs, or nullopt if it accepts `tx`. */
std::optional<std::string> InputsReject(
    const CTransaction& tx, const CCoinsViewCache& view, int spendHeight,
    const Consensus::Params& params = Regtest(), CAmount* fee = nullptr)
{
    CValidationState state;
    if (Consensus::CheckTxInputs(tx, state, view, spendHeight, params, fee)) {
        return std::nullopt;
    }
    return state.GetRejectReason();
}

template <typename T>
Bytes Serialize(const T& value)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << value;
    return Bytes(ss.begin(), ss.end());
}

template <typename T>
T Deserialize(const Bytes& bytes)
{
    CDataStream ss(
        reinterpret_cast<const char*>(bytes.data()),
        reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_DISK, CLIENT_VERSION);
    T out;
    ss >> out;
    EXPECT_TRUE(ss.empty());
    return out;
}

struct ScopedParams {
    explicit ScopedParams(const std::string& chain) { SelectParams(chain); }
    ~ScopedParams() { SelectParams(CBaseChainParams::MAIN); }
};

std::optional<std::string> CheckTxReject(const CTransaction& tx)
{
    CValidationState state;
    if (CheckTransactionWithoutProofVerification(tx, state)) {
        return std::nullopt;
    }
    return state.GetRejectReason();
}

constexpr int HEIGHT = 1000;
constexpr int SPEND_HEIGHT = 2000;

} // namespace

// case-29 (nu8-152, nu8-63): a v7 transaction pays every legacy output kind beside a PQ
// output. Each output keeps the legacy kind, OP_RETURN outputs leave no coin, and later v7
// legacy inputs may spend the rest.
TEST(NU8Coins, LegacyOutputKindsInV7) {
    Bytes pubkey(33, 0x11);
    pubkey[0] = 0x02;
    const std::vector<CScript> scripts{
        P2pkh(),
        P2shOpTrue(),
        CScript() << pubkey << OP_CHECKSIG,
        CScript() << OP_1 << pubkey << OP_1 << OP_CHECKMULTISIG,
        CScript() << OP_2 << pubkey << pubkey << OP_2 << OP_CHECKMULTISIG,
        CScript() << OP_3 << pubkey << pubkey << pubkey << OP_3 << OP_CHECKMULTISIG,
        CScript() << OP_RETURN,
        CScript() << OP_RETURN << Bytes(80, 0x22),
        CScript() << OP_RETURN << Bytes(81, 0x22),
        CScript() << OP_DUP << OP_DROP << OP_TRUE,
        CScript(),
    };
    const CAmount value = 1000;
    const CAmount pqValue = 7000;
    auto builder = v7_test::new_builder();
    builder->set_header(NU8_BRANCH_ID, 0);
    const Bytes legacySig = ToBytes(CScript() << ToByteVector(OpTrue()));
    builder->add_legacy_input(
        HashBytes(uint256S("29")), 0, Slice(legacySig), SEQUENCE_FINAL, value * scripts.size() + pqValue);
    for (const auto& script : scripts) {
        builder->add_legacy_output(value, Slice(ToBytes(script)));
    }
    builder->add_pq_output(pqValue, v7_test::pq_commitment(0));
    const CTransaction tx = Build(builder);
    ASSERT_EQ(tx.vout.size(), scripts.size());

    CValidationState state;
    EXPECT_TRUE(CheckTransactionWithoutProofVerification(tx, state)) << state.GetRejectReason();

    const CCoins coins(tx, HEIGHT);
    ASSERT_EQ(coins.nLegacyOutputs, scripts.size());
    ASSERT_EQ(coins.vout.size(), scripts.size() + 1);
    std::vector<Spent> spendable;
    for (unsigned int i = 0; i < scripts.size(); i++) {
        EXPECT_FALSE(coins.IsPqCoin(i)) << i;
        const bool opReturn = scripts[i].IsUnspendable();
        EXPECT_EQ(coins.IsAvailable(i), !opReturn) << i;
        if (!opReturn) {
            EXPECT_EQ(coins.vout[i], tx.vout[i]) << i;
            spendable.push_back({COutPoint(tx.GetHash(), i), value});
        }
    }
    EXPECT_TRUE(coins.IsPqCoin(scripts.size()));
    EXPECT_TRUE(coins.IsAvailable(scripts.size()));
    EXPECT_EQ(coins.vout[scripts.size()].nValue, pqValue);
    EXPECT_EQ(spendable.size(), scripts.size() - 3);

    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    AddCoins(view, tx, HEIGHT);
    const CTransaction spend = V7(spendable, {}, {value * CAmount(spendable.size())}, {});
    EXPECT_EQ(InputsReject(spend, view, SPEND_HEIGHT), std::nullopt);

    // An OP_RETURN output leaves no coin to spend, for either input kind.
    const COutPoint opReturn(tx.GetHash(), 6);
    EXPECT_EQ(InputsReject(V7({{opReturn, value}}, {}, {value}, {}), view, SPEND_HEIGHT), "");
    EXPECT_EQ(InputsReject(V7({}, {{opReturn, value}}, {value}, {}), view, SPEND_HEIGHT), "");
}

// case-31 (nu8-61, nu8-275): PQ output j of a transaction with n legacy outputs is the coin
// (txid, n + j), and a PQ input that names (txid, j) with j < n names a legacy coin.
TEST(NU8Coins, PqOutputsSitAtNPlusJ) {
    for (size_t n : {0, 1, 3}) {
        for (size_t m : {1, 2}) {
            const std::vector<CAmount> legacyValues(n, 1000);
            std::vector<CAmount> pqValues;
            for (size_t j = 0; j < m; j++) pqValues.push_back(2000 + j);
            const CTransaction tx = Funding(legacyValues, pqValues);
            const auto& shape = tx.GetV7().GetShape();
            ASSERT_EQ(shape.pq_outputs.size(), m);

            const CCoins coins(tx, HEIGHT);
            EXPECT_EQ(coins.nLegacyOutputs, n);
            ASSERT_EQ(coins.vout.size(), n + m);
            for (size_t i = 0; i < n; i++) {
                EXPECT_FALSE(coins.IsPqCoin(i));
            }
            CCoinsViewDummy dummy;
            CCoinsViewCache view(&dummy);
            AddCoins(view, tx, HEIGHT);
            for (size_t j = 0; j < m; j++) {
                const CTxOut& out = coins.vout[n + j];
                EXPECT_TRUE(coins.IsPqCoin(n + j));
                EXPECT_EQ(out.nValue, pqValues[j]);
                const auto& script = shape.pq_outputs[j].script;
                EXPECT_EQ(Bytes(out.scriptPubKey.begin(), out.scriptPubKey.end()), Bytes(script.begin(), script.end()));
                EXPECT_EQ(out.scriptPubKey.size(), 34U);

                const CTransaction spend = V7({}, {{COutPoint(tx.GetHash(), n + j), pqValues[j]}}, {pqValues[j]}, {});
                EXPECT_EQ(InputsReject(spend, view, SPEND_HEIGHT), std::nullopt) << n << " " << m << " " << j;
                if (j < n) {
                    const CTransaction wrong = V7({}, {{COutPoint(tx.GetHash(), j), 1000}}, {1000}, {});
                    EXPECT_EQ(InputsReject(wrong, view, SPEND_HEIGHT), "bad-txns-pq-input-spends-legacy-coin");
                }
            }
            // An index past the PQ outputs names no coin.
            const CTransaction past = V7({}, {{COutPoint(tx.GetHash(), n + m), 1}}, {1}, {});
            EXPECT_EQ(InputsReject(past, view, SPEND_HEIGHT), "");
        }
    }
}

namespace {

/** A view over `pool` with `parent` in the pool, or `parent` confirmed when the pool is null. */
struct KindView {
    CCoinsViewDummy dummy;
    CTxMemPool pool{CFeeRate(0)};
    CCoinsViewMemPool poolView{&dummy, pool};
    CCoinsViewCache view{&poolView};

    KindView(const CTransaction& parent, bool inMempool)
    {
        if (inMempool) {
            pool.addUnchecked(parent.GetHash(), CTxMemPoolEntry(parent, 0, 0, HEIGHT, true, false, 0, NU8_BRANCH_ID));
        } else {
            AddCoins(view, parent, HEIGHT);
        }
    }
};

} // namespace

// case-32 (nu8-152, nu8-324): a v7 legacy input may not spend a PQ coin, confirmed or in the
// mempool. CheckTxInputs serves the block and the mempool checks.
TEST(NU8Coins, LegacyInputCannotSpendPqCoin) {
    const CTransaction parent = Funding({1000}, {2000});
    const COutPoint pq(parent.GetHash(), 1);
    for (bool inMempool : {false, true}) {
        KindView kv(parent, inMempool);
        EXPECT_EQ(InputsReject(V7({{pq, 2000}}, {}, {2000}, {}), kv.view, SPEND_HEIGHT),
                  "bad-txns-legacy-input-spends-pq-coin") << inMempool;
        EXPECT_EQ(InputsReject(V7({}, {{pq, 2000}}, {2000}, {}), kv.view, SPEND_HEIGHT), std::nullopt) << inMempool;
    }
}

// case-33 (nu8-152, nu8-324): a PQ input may not spend a legacy coin, confirmed or in the
// mempool, P2PKH or P2SH.
TEST(NU8Coins, PqInputCannotSpendLegacyCoin) {
    auto builder = V7Builder({{COutPoint(uint256S("33"), 0), 3000}}, {}, {1000}, {});
    builder->add_legacy_output(2000, Slice(ToBytes(P2pkh())));
    const CTransaction parent = Build(builder);
    for (bool inMempool : {false, true}) {
        KindView kv(parent, inMempool);
        for (uint32_t n : {0, 1}) {
            const CAmount value = n == 0 ? 1000 : 2000;
            const COutPoint legacy(parent.GetHash(), n);
            EXPECT_EQ(InputsReject(V7({}, {{legacy, value}}, {value}, {}), kv.view, SPEND_HEIGHT),
                      "bad-txns-pq-input-spends-legacy-coin") << inMempool << " " << n;
            EXPECT_EQ(InputsReject(V7({{legacy, value}}, {}, {value}, {}), kv.view, SPEND_HEIGHT), std::nullopt)
                << inMempool << " " << n;
        }
    }
}

// case-34 (nu8-152, nu8-324): a v5 transaction at NU8 whose input names a PQ coin spends a
// legacy coin of the wrong kind.
TEST(NU8Coins, PreV7InputCannotSpendPqCoin) {
    const CTransaction parent = Funding({1000}, {2000});
    for (bool inMempool : {false, true}) {
        KindView kv(parent, inMempool);
        EXPECT_EQ(InputsReject(V5Spend(COutPoint(parent.GetHash(), 1), 2000), kv.view, SPEND_HEIGHT),
                  "bad-txns-legacy-input-spends-pq-coin") << inMempool;
        EXPECT_EQ(InputsReject(V5Spend(COutPoint(parent.GetHash(), 0), 1000), kv.view, SPEND_HEIGHT), std::nullopt)
            << inMempool;
    }
}

// case-36 (nu8-153, nu8-154, nu8-324): a PQ coin, a zero-value one too, keeps its kind and
// value through cache flushes to the coins database and a reload, and leaves the set only
// when spent. The kind comes from the index: a PQ coin whose bytes start with OP_RETURN
// (0x6a), the stand-in script of Zakura's PQ coins, is never pruned as unspendable.
TEST(NU8Coins, PqCoinSurvivesCacheFlushAndPruning) {
    ScopedParams regtestParams(CBaseChainParams::REGTEST);
    const CTransaction tx = Funding({1000}, {0, 5000});
    const CCoins coins(tx, HEIGHT);
    ASSERT_EQ(coins.vout.size(), 3U);
    EXPECT_TRUE(coins.IsAvailable(1));
    EXPECT_EQ(coins.vout[1].nValue, 0);

    CCoins opReturnLike = coins;
    Bytes stand(34, 0);
    stand[0] = OP_RETURN;
    opReturnLike.vout[2].scriptPubKey = CScript(stand.begin(), stand.end());
    ASSERT_TRUE(opReturnLike.vout[2].scriptPubKey.IsUnspendable());
    opReturnLike.ClearUnspendable();
    EXPECT_TRUE(opReturnLike.IsAvailable(2));
    const uint256 opReturnLikeHash = uint256S("36");

    CCoinsViewDB db(1 << 20, true);
    auto reload = [&](const uint256& txid) {
        CCoinsViewCache cache(&db);
        CCoins out;
        if (!cache.GetCoins(txid, out)) {
            out.Clear();
        }
        return out;
    };
    {
        CCoinsViewCache cache(&db);
        AddCoins(cache, tx, HEIGHT);
        *cache.ModifyNewCoins(opReturnLikeHash) = opReturnLike;
        cache.SetBestBlock(uint256S("a1"));
        ASSERT_TRUE(cache.Flush());
    }
    EXPECT_EQ(reload(tx.GetHash()), coins);
    EXPECT_EQ(reload(opReturnLikeHash), opReturnLike);

    // Spend the zero-value PQ coin, then the rest, flushing after each block.
    const CTransaction spendZero = V7({}, {{COutPoint(tx.GetHash(), 1), 0}}, {}, {0});
    const CTransaction spendRest = V7({{COutPoint(tx.GetHash(), 0), 1000}}, {{COutPoint(tx.GetHash(), 2), 5000}}, {6000}, {});
    {
        CCoinsViewCache cache(&db);
        EXPECT_EQ(InputsReject(spendZero, cache, HEIGHT + 1), std::nullopt);
        UpdateCoins(spendZero, cache, HEIGHT + 1);
        cache.SetBestBlock(uint256S("a2"));
        ASSERT_TRUE(cache.Flush());
    }
    CCoins afterZero = reload(tx.GetHash());
    EXPECT_FALSE(afterZero.IsAvailable(1));
    EXPECT_TRUE(afterZero.IsAvailable(0));
    EXPECT_FALSE(afterZero.IsPqCoin(0));
    EXPECT_TRUE(afterZero.IsAvailable(2));
    EXPECT_TRUE(afterZero.IsPqCoin(2));
    EXPECT_EQ(afterZero.vout[2], coins.vout[2]);
    EXPECT_TRUE(reload(spendZero.GetHash()).IsPqCoin(0));
    {
        CCoinsViewCache cache(&db);
        EXPECT_EQ(InputsReject(spendRest, cache, HEIGHT + 2), std::nullopt);
        UpdateCoins(spendRest, cache, HEIGHT + 2);
        cache.SetBestBlock(uint256S("a3"));
        ASSERT_TRUE(cache.Flush());
    }
    EXPECT_TRUE(reload(tx.GetHash()).IsPruned());
}

// Lane test: CCoins and CTxInUndo entries of nVersion 5 serialize as before NU8, and the
// nVersion 7 entries round-trip nLegacyOutputs.
TEST(NU8Coins, CoinsSerializationKeepsPreV7Bytes) {
    CTxOut out(1000, P2pkh());
    const Bytes txout = Serialize(CTxOutCompressor(out));

    CCoins v5;
    v5.nVersion = 5;
    v5.nHeight = 100;
    v5.vout = {out};
    // VARINT(nVersion), VARINT(nCode = 2: vout[0] unspent), the output, VARINT(nHeight).
    Bytes expected{0x05, 0x02};
    expected.insert(expected.end(), txout.begin(), txout.end());
    expected.push_back(100);
    EXPECT_EQ(Serialize(v5), expected);
    EXPECT_EQ(Deserialize<CCoins>(expected), v5);

    CCoins v7 = v5;
    v7.nVersion = 7;
    v7.nLegacyOutputs = 1;
    const Bytes pqScript(34, 0x01);
    v7.vout.push_back(CTxOut(2000, CScript(pqScript.begin(), pqScript.end())));
    const Bytes v7Bytes = Serialize(v7);
    ASSERT_GE(v7Bytes.size(), 2U);
    EXPECT_EQ(v7Bytes[0], 0x07);
    EXPECT_EQ(v7Bytes[1], 0x01);
    const CCoins v7Read = Deserialize<CCoins>(v7Bytes);
    EXPECT_EQ(v7Read, v7);
    EXPECT_FALSE(v7Read.IsPqCoin(0));
    EXPECT_TRUE(v7Read.IsPqCoin(1));

    // Unserializing a pre-v7 CCoins into an already-populated v7 instance resets nLegacyOutputs.
    CCoins reusedCoins = v7Read;
    ASSERT_EQ(reusedCoins.nLegacyOutputs, 1U);
    {
        CDataStream ss(
            reinterpret_cast<const char*>(expected.data()),
            reinterpret_cast<const char*>(expected.data() + expected.size()),
            SER_DISK, CLIENT_VERSION);
        ss >> reusedCoins;
        EXPECT_TRUE(ss.empty());
    }
    EXPECT_EQ(reusedCoins, v5);
    EXPECT_EQ(reusedCoins.nVersion, 5);
    EXPECT_EQ(reusedCoins.nLegacyOutputs, 0U);
    EXPECT_FALSE(reusedCoins.IsPqCoin(0));

    // VARINT(nHeight * 2 + fCoinBase), VARINT(nVersion), the output.
    const CTxInUndo undo5(out, false, 50, 5);
    Bytes expectedUndo{100, 0x05};
    expectedUndo.insert(expectedUndo.end(), txout.begin(), txout.end());
    EXPECT_EQ(Serialize(undo5), expectedUndo);

    const CTxInUndo undo7(out, true, 50, 7, 3);
    const CTxInUndo undo7Read = Deserialize<CTxInUndo>(Serialize(undo7));
    EXPECT_EQ(undo7Read.nVersion, 7);
    EXPECT_EQ(undo7Read.nLegacyOutputs, 3U);
    EXPECT_EQ(undo7Read.nHeight, 50U);
    EXPECT_TRUE(undo7Read.fCoinBase);
    EXPECT_EQ(undo7Read.txout, out);

    // Unserializing a pre-v7 CTxInUndo (both nHeight > 0 and nHeight == 0) into an
    // already-populated v7 instance resets nLegacyOutputs.
    CTxInUndo reusedUndo = undo7Read;
    ASSERT_EQ(reusedUndo.nLegacyOutputs, 3U);
    {
        CDataStream ss(
            reinterpret_cast<const char*>(expectedUndo.data()),
            reinterpret_cast<const char*>(expectedUndo.data() + expectedUndo.size()),
            SER_DISK, CLIENT_VERSION);
        ss >> reusedUndo;
        EXPECT_TRUE(ss.empty());
    }
    EXPECT_EQ(reusedUndo.nVersion, 5);
    EXPECT_EQ(reusedUndo.nLegacyOutputs, 0U);
    EXPECT_EQ(reusedUndo.nHeight, 50U);
    EXPECT_FALSE(reusedUndo.fCoinBase);
    EXPECT_EQ(reusedUndo.txout, out);

    const Bytes nonLastUndoBytes = Serialize(CTxInUndo(out));
    CTxInUndo reusedUndoNonLast = undo7Read;
    ASSERT_EQ(reusedUndoNonLast.nLegacyOutputs, 3U);
    {
        CDataStream ss(
            reinterpret_cast<const char*>(nonLastUndoBytes.data()),
            reinterpret_cast<const char*>(nonLastUndoBytes.data() + nonLastUndoBytes.size()),
            SER_DISK, CLIENT_VERSION);
        ss >> reusedUndoNonLast;
        EXPECT_TRUE(ss.empty());
    }
    EXPECT_EQ(reusedUndoNonLast.nHeight, 0U);
    EXPECT_EQ(reusedUndoNonLast.nLegacyOutputs, 0U);
    EXPECT_FALSE(reusedUndoNonLast.fCoinBase);
    EXPECT_EQ(reusedUndoNonLast.txout, out);
}

// case-91 (nu8-46, nu8-58, nu8-154): (a) a v7 transaction whose deltas claim its PQ coin is
// worth more than it is fails the transparent delta check; (b) a v5 transaction whose
// outputs exceed its inputs fails as before.
TEST(NU8Coins, InputsBelowOutputs) {
    const CTransaction parent = Funding({1000}, {1000});
    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    AddCoins(view, parent, HEIGHT);

    const CTransaction claimsMore = V7({}, {{COutPoint(parent.GetHash(), 1), 5000}}, {4000}, {}, 1000);
    EXPECT_EQ(InputsReject(claimsMore, view, SPEND_HEIGHT), "bad-txns-v7-transparent-delta-mismatch");
    const CTransaction claimsMorePq = V7({}, {{COutPoint(parent.GetHash(), 1), 5000}}, {}, {4000}, 1000);
    EXPECT_EQ(InputsReject(claimsMorePq, view, SPEND_HEIGHT), "bad-txns-v7-transparent-delta-mismatch");

    EXPECT_EQ(InputsReject(V5Spend(COutPoint(parent.GetHash(), 0), 2000), view, SPEND_HEIGHT), "bad-txns-in-belowout");

    // The honest spend pays its fee, which CheckTxInputs returns as the negated fee delta.
    CAmount fee = -1;
    const CTransaction honest = V7({{COutPoint(parent.GetHash(), 0), 1000}}, {{COutPoint(parent.GetHash(), 1), 1000}}, {700}, {800}, 500);
    EXPECT_EQ(InputsReject(honest, view, SPEND_HEIGHT, Regtest(), &fee), std::nullopt);
    EXPECT_EQ(fee, 500);
}

// CheckTxInputs returns the negated fee delta as the fee, so a fee delta that claims more
// or less than the transaction leaves fails, and ConnectBlock never pays it out.
TEST(NU8Coins, FeeDeltaMatchesTheValueLeft) {
    const CTransaction parent = Funding({1000}, {1000});
    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    AddCoins(view, parent, HEIGHT);
    const std::vector<Spent> legacy{{COutPoint(parent.GetHash(), 0), 1000}};
    const std::vector<Spent> pq{{COutPoint(parent.GetHash(), 1), 1000}};

    for (CAmount claimed : {CAmount(0), CAmount(499), CAmount(501), CAmount(1500)}) {
        auto builder = V7Builder(legacy, pq, {700}, {800}, 500);
        builder->set_delta(5, -claimed);
        EXPECT_EQ(InputsReject(Build(builder), view, SPEND_HEIGHT), "bad-txns-v7-fee-delta-mismatch") << claimed;
    }
    auto shielded = V7Builder(legacy, pq, {700}, {}, 500);
    shielded->set_ironwood(1, -800);
    CAmount fee = -1;
    EXPECT_EQ(InputsReject(Build(shielded), view, SPEND_HEIGHT, Regtest(), &fee), std::nullopt);
    EXPECT_EQ(fee, 500);
}

// The legacy and PQ inputs of one transaction name each coin at most once. Lane rules-1
// reports the repeat through Common's DuplicatePrevout first, with its own reason.
TEST(NU8Coins, RepeatedOutpointAcrossInputKindsRejects) {
    const COutPoint a(uint256S("aa"), 0);
    const COutPoint b(uint256S("aa"), 1);
    const std::vector<std::pair<std::vector<Spent>, std::vector<Spent>>> rows{
        {{}, {{a, 1000}, {a, 1000}}},
        {{{a, 1000}}, {{a, 1000}}},
        {{{a, 1000}}, {{b, 1000}}},
    };
    for (size_t i = 0; i < rows.size(); i++) {
        const CTransaction tx = V7(rows[i].first, rows[i].second, {2000}, {});
        CValidationState state;
        const bool ok = CheckTransactionWithoutProofVerification(tx, state);
        if (i + 1 < rows.size()) {
            EXPECT_FALSE(ok) << i;
            EXPECT_THAT(state.GetRejectReason(), testing::AnyOf("bad-txns-inputs-duplicate", "bad-tx-v7-inputs-duplicate")) << i;
        } else {
            EXPECT_TRUE(ok) << state.GetRejectReason();
        }
    }
}

// case-117 (nu8-55, nu8-384): a v7 transaction locked to height L with a non-final PQ
// sequence is not final in the block at L, and is final at L + 1. The mempool checks the
// next height, so tip L - 1 refuses it and tip L accepts it.
TEST(NU8Coins, V7LockTimeByHeight) {
    const uint32_t L = 300;
    auto builder = V7Builder({{COutPoint(uint256S("01"), 0), 1000}}, {{COutPoint(uint256S("02"), 1), 1000, SEQUENCE_NONFINAL}}, {2000}, {});
    builder->set_lock_time(L);
    const CTransaction tx = Build(builder);
    EXPECT_EQ(tx.nLockTime, L);
    EXPECT_FALSE(IsFinalTx(tx, L, 0));
    EXPECT_TRUE(IsFinalTx(tx, L + 1, 0));
}

// case-118 (nu8-55, nu8-384): a time lock T compares with the block time: T is not final,
// T + 1 is.
TEST(NU8Coins, V7LockTimeByTime) {
    const uint32_t T = LOCKTIME_THRESHOLD + 1000;
    auto builder = V7Builder({}, {{COutPoint(uint256S("02"), 1), 1000, SEQUENCE_NONFINAL}}, {}, {1000});
    builder->set_lock_time(T);
    const CTransaction tx = Build(builder);
    EXPECT_EQ(tx.nLockTime, T);
    EXPECT_FALSE(IsFinalTx(tx, HEIGHT, T));
    EXPECT_TRUE(IsFinalTx(tx, HEIGHT, T + 1));
}

// case-119 (nu8-55, nu8-384): any non-final legacy or PQ sequence turns the lock time on.
TEST(NU8Coins, PqSequenceEnablesTheLockTime) {
    const uint32_t L = 300;
    const COutPoint legacy(uint256S("01"), 0);
    const COutPoint pq(uint256S("02"), 1);
    struct Row { uint32_t legacySeq; uint32_t pqSeq; bool final; };
    for (const Row& row : std::vector<Row>{
             {SEQUENCE_FINAL, SEQUENCE_NONFINAL, false},
             {SEQUENCE_NONFINAL, SEQUENCE_FINAL, false},
             {SEQUENCE_NONFINAL, SEQUENCE_NONFINAL, false},
             {SEQUENCE_FINAL, SEQUENCE_FINAL, true}}) {
        auto builder = V7Builder({{legacy, 1000, row.legacySeq}}, {{pq, 1000, row.pqSeq}}, {2000}, {});
        builder->set_lock_time(L);
        EXPECT_EQ(IsFinalTx(Build(builder), L - 10, 0), row.final) << row.legacySeq << " " << row.pqSeq;
    }
    for (uint32_t seq : {SEQUENCE_NONFINAL, SEQUENCE_FINAL}) {
        auto pqOnly = V7Builder({}, {{pq, 1000, seq}}, {}, {1000});
        pqOnly->set_lock_time(L);
        EXPECT_EQ(IsFinalTx(Build(pqOnly), L - 10, 0), seq == SEQUENCE_FINAL);
    }

    // Without inputs the lock time is 0.
    auto noInputs = V7Builder({}, {}, {}, {0});
    const CTransaction tx = Build(noInputs);
    EXPECT_EQ(tx.nLockTime, 0U);
    EXPECT_TRUE(IsFinalTx(tx, 1, 0));
}

namespace {

/** A coinbase coin of nVersion 7 at HEIGHT: legacy output 0 and PQ output 1. */
CCoins PqCoinbaseCoins(CAmount pqValue)
{
    CCoins coins;
    coins.fCoinBase = true;
    coins.nHeight = HEIGHT;
    coins.nVersion = 7;
    coins.nLegacyOutputs = 1;
    const auto commitment = v7_test::pq_commitment(0);
    Bytes script{0x00, 0x01};
    script.insert(script.end(), commitment.begin(), commitment.end());
    coins.vout = {CTxOut(1000, P2shOpTrue()), CTxOut(pqValue, CScript(script.begin(), script.end()))};
    return coins;
}

const uint256& CoinbaseHash()
{
    static const uint256 hash = uint256S("cb");
    return hash;
}

/** Spends of the PQ coinbase output: (a) to Ironwood, (b) to a PQ output, (c) to P2PKH. */
std::vector<CTransaction> CoinbaseSpends(CAmount value, CAmount fee)
{
    const COutPoint pq(CoinbaseHash(), 1);
    auto ironwood = V7Builder({}, {{pq, value}}, {}, {}, fee);
    ironwood->set_ironwood(1, -(value - fee));
    auto p2pkh = V7Builder({}, {{pq, value}}, {}, {}, fee);
    p2pkh->add_legacy_output(value - fee, Slice(ToBytes(P2pkh())));
    return {Build(ironwood), V7({}, {{pq, value}}, {}, {value - fee}, fee), Build(p2pkh)};
}

} // namespace

// case-121 (nu8-49, nu8-50): a PQ coinbase output matures after 100 blocks, and on Testnet
// may be spent only to shielded outputs: a PQ output counts as transparent. Regtest leaves
// coinbase shielding off, as Zakura's Regtest does (testnet.rs:1589).
TEST(NU8Coins, PqCoinbaseMaturityAndShielding) {
    const CAmount value = 50000;
    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    *view.ModifyNewCoins(CoinbaseHash()) = PqCoinbaseCoins(value);
    const auto spends = CoinbaseSpends(value, 1000);
    const auto& testnet = Params(CBaseChainParams::TESTNET).GetConsensus();
    ASSERT_TRUE(testnet.fCoinbaseMustBeShielded);
    ASSERT_FALSE(Regtest().fCoinbaseMustBeShielded);

    for (size_t i = 0; i < spends.size(); i++) {
        for (const auto* params : {&testnet, &Regtest()}) {
            EXPECT_EQ(InputsReject(spends[i], view, HEIGHT + COINBASE_MATURITY - 1, *params),
                      "bad-txns-premature-spend-of-coinbase") << i;
        }
        EXPECT_EQ(InputsReject(spends[i], view, HEIGHT + COINBASE_MATURITY, Regtest()), std::nullopt) << i;
        EXPECT_EQ(InputsReject(spends[i], view, HEIGHT + COINBASE_MATURITY, testnet),
                  i == 0 ? std::nullopt : std::optional<std::string>("bad-txns-coinbase-spend-has-transparent-outputs")) << i;
    }
}

// case-122 (nu8-49): the mempool checks maturity at the next height. A spend of a PQ
// coinbase output offered at tip h + 98 fails and at tip h + 99 passes, and a reorg back
// to tip h + 98 evicts it from the mempool.
TEST(NU8Coins, PqCoinbaseMaturityUsesTheSpendHeight) {
    const CAmount value = 50000;
    CCoinsViewDummy dummy;
    CCoinsViewCache view(&dummy);
    *view.ModifyNewCoins(CoinbaseHash()) = PqCoinbaseCoins(value);
    const CTransaction spend = CoinbaseSpends(value, 1000)[0];

    const int tip = HEIGHT + COINBASE_MATURITY - 1;
    EXPECT_EQ(InputsReject(spend, view, tip), "bad-txns-premature-spend-of-coinbase");
    EXPECT_EQ(InputsReject(spend, view, tip + 1), std::nullopt);

    LOCK(cs_main);
    CTxMemPool pool(CFeeRate(0));
    pool.addUnchecked(spend.GetHash(), CTxMemPoolEntry(spend, 1000, 0, tip, true, true, 0, NU8_BRANCH_ID));
    pool.removeForReorg(&view, tip + 1, 0);
    EXPECT_TRUE(pool.exists(spend.GetHash()));
    pool.removeForReorg(&view, tip, 0);
    EXPECT_FALSE(pool.exists(spend.GetHash()));
}

// CheckTransactionWithoutProofVerification accumulates PQ outputs into nValueOut so that
// PQ+PQ, legacy+PQ, and PQ+shielded output totals above MAX_MONEY are rejected early
// rather than throwing later in CTransaction::GetValueOut().
TEST(NU8Coins, PqOutputTotalOverflowRejects) {
    const COutPoint in0(uint256S("01"), 0);
    const COutPoint in1(uint256S("02"), 0);

    // Exact MAX_MONEY across PQ output + negative Ironwood value balance passes.
    {
        auto builder = V7Builder({{in0, MAX_MONEY}}, {}, {}, {MAX_MONEY - 1000});
        builder->set_ironwood(1, -1000);
        const CTransaction tx = Build(builder);
        EXPECT_EQ(CheckTxReject(tx), std::nullopt);
        EXPECT_EQ(tx.GetValueOut(), MAX_MONEY);
    }

    // Two PQ outputs summing above MAX_MONEY reject.
    {
        const CTransaction tx = V7({{in0, MAX_MONEY}, {in1, 1}}, {}, {}, {MAX_MONEY, 1});
        EXPECT_THAT(
            CheckTxReject(tx),
            testing::Optional(testing::AnyOf("bad-txns-txouttotal-toolarge", "bad-tx-v7-txouttotal-toolarge")));
        EXPECT_THROW(tx.GetValueOut(), std::runtime_error);
    }

    // Legacy output + PQ output summing above MAX_MONEY reject.
    {
        const CTransaction tx = V7({{in0, MAX_MONEY}, {in1, 1}}, {}, {MAX_MONEY}, {1});
        EXPECT_THAT(
            CheckTxReject(tx),
            testing::Optional(testing::AnyOf("bad-txns-txouttotal-toolarge", "bad-tx-v7-txouttotal-toolarge")));
        EXPECT_THROW(tx.GetValueOut(), std::runtime_error);
    }

    // PQ output + negative Ironwood value balance summing above MAX_MONEY reject.
    {
        auto builder = V7Builder({{in0, MAX_MONEY}, {in1, 1}}, {}, {}, {MAX_MONEY - 999});
        builder->set_ironwood(1, -1000);
        const CTransaction tx = Build(builder);
        EXPECT_EQ(CheckTxReject(tx), "bad-txns-txouttotal-toolarge");
        EXPECT_THROW(tx.GetValueOut(), std::runtime_error);
    }

    // PQ output + negative Orchard value balance summing above MAX_MONEY reject.
    {
        auto builder = V7Builder({{in0, MAX_MONEY}, {in1, 1}}, {}, {}, {MAX_MONEY});
        builder->set_orchard(1, -1);
        const CTransaction tx = Build(builder);
        EXPECT_THAT(
            CheckTxReject(tx),
            testing::Optional(
                testing::AnyOf("bad-txns-txouttotal-toolarge", "bad-tx-v7-orchard-negative-valuebalance")));
        EXPECT_THROW(tx.GetValueOut(), std::runtime_error);
    }

    // PQ output + negative Sapling value balance summing above MAX_MONEY reject.
    {
        auto builder = V7Builder({{in0, MAX_MONEY}, {in1, 1}}, {}, {}, {MAX_MONEY});
        builder->set_sapling(0, 1, -1);
        const CTransaction tx = Build(builder);
        EXPECT_THAT(
            CheckTxReject(tx),
            testing::Optional(
                testing::AnyOf("bad-txns-txouttotal-toolarge", "bad-tx-v7-sapling-negative-valuebalance")));
        EXPECT_THROW(tx.GetValueOut(), std::runtime_error);
    }
}

// Non-coinbase v7 transactions with a null PQ prevout (00..00, 0xffffffff) are rejected
// immediately in CheckTransactionWithoutProofVerification.
TEST(NU8Coins, NullPqPrevoutRejects) {
    const CTransaction nullPq = V7({}, {{COutPoint(), 1000}}, {}, {1000});
    EXPECT_THAT(
        CheckTxReject(nullPq),
        testing::Optional(testing::AnyOf("bad-txns-prevout-null", "bad-tx-v7-prevout-null")));

    const CTransaction zeroHashOnly = V7({}, {{COutPoint(uint256(), 0), 1000}}, {}, {1000});
    EXPECT_EQ(CheckTxReject(zeroHashOnly), std::nullopt);

    const CTransaction maxIndexOnly = V7(
        {}, {{COutPoint(uint256S("01"), std::numeric_limits<uint32_t>::max()), 1000}}, {}, {1000});
    EXPECT_EQ(CheckTxReject(maxIndexOnly), std::nullopt);
}

// A PQ-heavy v7 transaction with no legacy inputs/outputs reports its full dynamic memory
// usage through V7Data::RecursiveDynamicUsage(), MempoolCostAndEvictionWeight, CTxMemPool,
// and CCoins.
TEST(NU8Coins, PqHeavyMempoolCostAndDynamicUsage) {
    constexpr size_t kLargeScriptLen = 128 * 1024;
    const Bytes largePqSig(kLargeScriptLen, 0x51);

    auto builder = v7_test::new_builder();
    builder->set_header(NU8_BRANCH_ID, 0);
    builder->add_pq_input(HashBytes(uint256S("77")), 0, Slice(largePqSig), SEQUENCE_FINAL, 50000);
    for (size_t j = 0; j < 4; j++) {
        builder->add_pq_output(10000, v7_test::pq_commitment(j));
    }
    builder->set_fee(10000);
    const CTransaction tx = Build(builder);
    ASSERT_TRUE(tx.vin.empty());
    ASSERT_TRUE(tx.vout.empty());

    const size_t usage = RecursiveDynamicUsage(tx);
    EXPECT_GE(usage, kLargeScriptLen);
    EXPECT_GT(usage, static_cast<size_t>(MIN_TX_COST));

    const CAmount convFee = tx.GetMempoolConventionalFee();
    const auto [costFull, weightFull] = MempoolCostAndEvictionWeight(tx, convFee);
    EXPECT_EQ(costFull, static_cast<int64_t>(usage));
    EXPECT_EQ(weightFull, costFull);

    const auto [costLow, weightLow] = MempoolCostAndEvictionWeight(tx, convFee - 1);
    EXPECT_EQ(costLow, static_cast<int64_t>(usage));
    EXPECT_EQ(weightLow, costLow + LOW_FEE_PENALTY);

    CTxMemPool pool(CFeeRate(0));
    pool.addUnchecked(tx.GetHash(), CTxMemPoolEntry(tx, 10000, 0, HEIGHT, true, false, 0, NU8_BRANCH_ID));
    EXPECT_GE(pool.DynamicMemoryUsage(), usage);

    const CCoins coins(tx, HEIGHT);
    EXPECT_GE(coins.DynamicMemoryUsage(), 4U * 34U);
}
