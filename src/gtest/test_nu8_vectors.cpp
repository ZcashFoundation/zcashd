// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include <gtest/gtest.h>

#include "chainparams.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "crypto/common.h"
#include "crypto/sha256.h"
#include "main.h"
#include "net.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "protocol.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/standard.h"
#include "streams.h"
#include "test/data/zip0248_pq.json.h"
#include "test/data/zip0248_zakura.json.h"
#include "test/test_util.h"
#include "tinyformat.h"
#include "util/strencodings.h"
#include "util/test.h"
#include "version.h"

#include <rust/bridge.h>

#include <pthread.h>

#include <array>
#include <cstdint>
#include <functional>
#include <ios>
#include <limits>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <vector>

// Lane fz-vectors: tier 1 of the NU8 test plan (out/fuzz-plan.md A.4). Each table feeds
// fixed inputs through zcashd-compat's v7 decoder (Common, through the bridge) and its
// consensus checks, and compares the verdict with the one that the Zakura code cited by
// each case in cases.md gives. A table names its case and its `tab:*` name.
//
// Rows whose rule a later package implements skip until that package lands. Each
// implementation lane removes its package from NU8_VECTOR_SKIP in its own PR.

namespace {

/** Packages whose code this branch does not hold yet. */
const std::set<std::string> NU8_VECTOR_SKIP{};

/** Skips the current test while `package` is in NU8_VECTOR_SKIP. */
#define NU8_VECTORS_NEED(package)                                                         \
    do {                                                                                  \
        if (NU8_VECTOR_SKIP.count(package)) {                                             \
            GTEST_SKIP() << "waits for package " << (package) << " (NU8_VECTOR_SKIP)";   \
        }                                                                                 \
    } while (0)

constexpr uint32_t NU8_BRANCH_ID = 0x42e13092;
constexpr uint32_t V7_HEADER = 0x80000007;
constexpr uint32_t SEQUENCE_FINAL = 0xffffffff;
/** Common's MAX_COMPACT_SIZE (zcash_protocol/src/encoding.rs:25). */
constexpr uint64_t MAX_COMPACT_SIZE = 0x02000000;
/** The NU8 activation height of every chain in this file. */
constexpr int H = 10;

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

Bytes Concat(Bytes a, const Bytes& b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

std::string Sha256Hex(const Bytes& bytes)
{
    uint8_t hash[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(bytes.data(), bytes.size()).Finalize(hash);
    return HexStr(hash, hash + sizeof(hash));
}

// ---------------------------------------------------------------------------------------
// Little-endian and compactSize encoding, for building inputs that Common never writes.

void PutLE(Bytes& out, uint64_t value, size_t width)
{
    for (size_t i = 0; i < width; i++) {
        out.push_back((value >> (8 * i)) & 0xff);
    }
}

/** The width of the canonical compactSize encoding of `value`. */
int CanonicalWidth(uint64_t value)
{
    return value < 253 ? 1 : value <= 0xffff ? 3 : value <= 0xffffffff ? 5 : 9;
}

/** The next wider, and so non-canonical, compactSize width for `value`. */
int WiderThanCanonical(uint64_t value)
{
    switch (CanonicalWidth(value)) {
    case 1: return 3;
    case 3: return 5;
    default: return 9;
    }
}

/** Writes `value` as a compactSize of `width` bytes, or canonically for width 0. */
void PutCompact(Bytes& out, uint64_t value, int width = 0)
{
    if (width == 0) width = CanonicalWidth(value);
    switch (width) {
    case 1: out.push_back(value); break;
    case 3: out.push_back(253); PutLE(out, value, 2); break;
    case 5: out.push_back(254); PutLE(out, value, 4); break;
    default: out.push_back(255); PutLE(out, value, 8); break;
    }
}

/** Reads canonical encodings that Common wrote. */
class Reader
{
    const Bytes& bytes;
    size_t pos = 0;

public:
    explicit Reader(const Bytes& bytesIn) : bytes(bytesIn) {}

    uint64_t LE(size_t width)
    {
        if (pos + width > bytes.size()) throw std::runtime_error("Reader: end of input");
        uint64_t value = 0;
        for (size_t i = 0; i < width; i++) value |= uint64_t(bytes[pos + i]) << (8 * i);
        pos += width;
        return value;
    }

    uint64_t Compact()
    {
        uint64_t flag = LE(1);
        if (flag < 253) return flag;
        return LE(flag == 253 ? 2 : flag == 254 ? 4 : 8);
    }

    Bytes Take(size_t n)
    {
        if (pos + n > bytes.size()) throw std::runtime_error("Reader: end of input");
        Bytes out(bytes.begin() + pos, bytes.begin() + pos + n);
        pos += n;
        return out;
    }

    Bytes Rest() { return Take(bytes.size() - pos); }
    bool Done() const { return pos == bytes.size(); }
};

// ---------------------------------------------------------------------------------------
// The v7 envelope (ZIP 248 "Transaction Format"), with opaque payloads. Tests decode a
// transaction that Common wrote, change one field, and encode it again.

enum MapIndex { DELTAS = 0, EFFECTS = 1, AUTHS = 2 };

struct Entry {
    uint64_t type = 0;
    uint64_t variant = 0;
    /** The payload of an `mEffectBundles` or `mAuthBundles` entry. */
    Bytes payload;
    /** The value of an `mValuePoolDeltas` entry. */
    int64_t delta = 0;
    int typeWidth = 0;
    int variantWidth = 0;
    int lenWidth = 0;
    /** Replaces `nBundleDataLen` when set. */
    std::optional<uint64_t> declaredLen;
};

struct Wire {
    uint32_t header = V7_HEADER;
    uint32_t versionGroupId = V7_VERSION_GROUP_ID;
    uint32_t branchId = NU8_BRANCH_ID;
    uint32_t expiryHeight = 0;
    std::array<std::vector<Entry>, 3> maps;
    std::array<int, 3> countWidth{0, 0, 0};

    static Wire Decode(const Bytes& bytes)
    {
        Reader r(bytes);
        Wire w;
        w.header = r.LE(4);
        w.versionGroupId = r.LE(4);
        w.branchId = r.LE(4);
        w.expiryHeight = r.LE(4);
        for (int map = DELTAS; map <= AUTHS; map++) {
            uint64_t count = r.Compact();
            for (uint64_t i = 0; i < count; i++) {
                Entry e;
                e.type = r.Compact();
                e.variant = r.Compact();
                if (map == DELTAS) {
                    e.delta = int64_t(r.LE(8));
                } else {
                    e.payload = r.Take(r.Compact());
                }
                w.maps[map].push_back(e);
            }
        }
        if (!r.Done()) throw std::runtime_error("Wire::Decode: trailing bytes");
        return w;
    }

    Bytes Encode() const
    {
        Bytes out;
        PutLE(out, header, 4);
        PutLE(out, versionGroupId, 4);
        PutLE(out, branchId, 4);
        PutLE(out, expiryHeight, 4);
        for (int map = DELTAS; map <= AUTHS; map++) {
            PutCompact(out, maps[map].size(), countWidth[map]);
            for (const auto& e : maps[map]) {
                PutCompact(out, e.type, e.typeWidth);
                PutCompact(out, e.variant, e.variantWidth);
                if (map == DELTAS) {
                    PutLE(out, uint64_t(e.delta), 8);
                } else {
                    PutCompact(out, e.declaredLen.value_or(e.payload.size()), e.lenWidth);
                    out.insert(out.end(), e.payload.begin(), e.payload.end());
                }
            }
        }
        return out;
    }

    Entry* Find(int map, uint64_t type)
    {
        for (auto& e : maps[map]) {
            if (e.type == type) return &e;
        }
        return nullptr;
    }

    Entry& Get(int map, uint64_t type)
    {
        Entry* e = Find(map, type);
        if (!e) throw std::runtime_error("Wire::Get: no such entry");
        return *e;
    }

    /** Inserts `e` into `map` before the first entry of a larger type. */
    void Insert(int map, Entry e)
    {
        auto& m = maps[map];
        auto it = m.begin();
        while (it != m.end() && it->type < e.type) ++it;
        m.insert(it, e);
    }

    void Remove(int map, uint64_t type)
    {
        auto& m = maps[map];
        for (auto it = m.begin(); it != m.end(); ++it) {
            if (it->type == type) {
                m.erase(it);
                return;
            }
        }
        throw std::runtime_error("Wire::Remove: no such entry");
    }
};

/** The effecting payload of the transparent bundle (bundle type 0). */
struct TransparentEffects {
    struct Input {
        Bytes prevout; // 32-byte txid and 4-byte index
        uint32_t sequence;
    };
    struct Output {
        uint64_t value;
        Bytes script;
    };
    std::vector<Input> inputs;
    std::vector<Output> outputs;
    std::vector<Input> pqInputs;
    /** Each PQ output: value (8), format (1), scheme (1), commitment (32). */
    std::vector<Bytes> pqOutputs;
    std::optional<uint32_t> lockTime;
    /** Widths of tx_in_count, tx_out_count, pq_in_count and pq_out_count. */
    std::array<int, 4> countWidth{0, 0, 0, 0};
    int scriptLenWidth = 0;

    static TransparentEffects Decode(const Bytes& payload)
    {
        Reader r(payload);
        TransparentEffects t;
        auto inputs = [&](std::vector<Input>& list) {
            uint64_t n = r.Compact();
            for (uint64_t i = 0; i < n; i++) {
                Input in;
                in.prevout = r.Take(36);
                in.sequence = r.LE(4);
                list.push_back(in);
            }
        };
        inputs(t.inputs);
        uint64_t nOut = r.Compact();
        for (uint64_t i = 0; i < nOut; i++) {
            Output out;
            out.value = r.LE(8);
            out.script = r.Take(r.Compact());
            t.outputs.push_back(out);
        }
        inputs(t.pqInputs);
        uint64_t nPqOut = r.Compact();
        for (uint64_t i = 0; i < nPqOut; i++) t.pqOutputs.push_back(r.Take(42));
        if (!t.inputs.empty() || !t.pqInputs.empty()) t.lockTime = r.LE(4);
        if (!r.Done()) throw std::runtime_error("TransparentEffects::Decode: trailing bytes");
        return t;
    }

    Bytes Encode() const
    {
        Bytes out;
        auto putInputs = [&](const std::vector<Input>& list, int width) {
            PutCompact(out, list.size(), width);
            for (const auto& in : list) {
                out.insert(out.end(), in.prevout.begin(), in.prevout.end());
                PutLE(out, in.sequence, 4);
            }
        };
        putInputs(inputs, countWidth[0]);
        PutCompact(out, outputs.size(), countWidth[1]);
        for (const auto& o : outputs) {
            PutLE(out, o.value, 8);
            PutCompact(out, o.script.size(), scriptLenWidth);
            out.insert(out.end(), o.script.begin(), o.script.end());
        }
        putInputs(pqInputs, countWidth[2]);
        PutCompact(out, pqOutputs.size(), countWidth[3]);
        for (const auto& o : pqOutputs) out.insert(out.end(), o.begin(), o.end());
        if (lockTime) PutLE(out, *lockTime, 4);
        return out;
    }
};

/** The authorizing payload of the transparent bundle. */
struct TransparentAuth {
    struct InputAuth {
        /** The whole `sighashInfo` field, its compactSize length included. */
        Bytes sighashInfo;
        Bytes scriptSig;
    };
    std::vector<InputAuth> legacy;
    std::vector<InputAuth> pq;
    int scriptLenWidth = 0;

    static TransparentAuth Decode(const Bytes& payload, size_t nLegacy, size_t nPq)
    {
        Reader r(payload);
        TransparentAuth t;
        auto read = [&](std::vector<InputAuth>& list, size_t n) {
            for (size_t i = 0; i < n; i++) {
                InputAuth a;
                uint64_t len = r.Compact();
                PutCompact(a.sighashInfo, len);
                Bytes info = r.Take(len);
                a.sighashInfo.insert(a.sighashInfo.end(), info.begin(), info.end());
                a.scriptSig = r.Take(r.Compact());
                list.push_back(a);
            }
        };
        read(t.legacy, nLegacy);
        read(t.pq, nPq);
        if (!r.Done()) throw std::runtime_error("TransparentAuth::Decode: trailing bytes");
        return t;
    }

    Bytes Encode() const
    {
        Bytes out;
        for (const auto* list : {&legacy, &pq}) {
            for (const auto& a : *list) {
                out.insert(out.end(), a.sighashInfo.begin(), a.sighashInfo.end());
                PutCompact(out, a.scriptSig.size(), scriptLenWidth);
                out.insert(out.end(), a.scriptSig.begin(), a.scriptSig.end());
            }
        }
        return out;
    }
};

/** The effecting payload of the coinbase bundle (bundle type 1). */
struct CoinbaseEffects {
    uint32_t blockHeight = 0;
    uint64_t blockSubsidy = 0;
    std::vector<std::pair<uint64_t, uint64_t>> deposits;
    Bytes coinbaseData;
    std::vector<std::array<uint8_t, 2>> signals;
    /** The 16-byte pollDigest, encoded exactly when it is set. */
    std::optional<Bytes> pollDigest;
    int depositCountWidth = 0;
    int lockboxIdWidth = 0;
    int dataLenWidth = 0;
    int signalCountWidth = 0;

    static CoinbaseEffects Decode(const Bytes& payload)
    {
        Reader r(payload);
        CoinbaseEffects c;
        c.blockHeight = r.LE(4);
        c.blockSubsidy = r.LE(8);
        uint64_t n = r.Compact();
        for (uint64_t i = 0; i < n; i++) {
            uint64_t id = r.Compact();
            c.deposits.emplace_back(id, r.LE(8));
        }
        c.coinbaseData = r.Take(r.Compact());
        uint64_t signals = r.Compact();
        for (uint64_t i = 0; i < signals; i++) {
            Bytes s = r.Take(2);
            c.signals.push_back({s[0], s[1]});
        }
        if (signals > 0) c.pollDigest = r.Take(16);
        if (!r.Done()) throw std::runtime_error("CoinbaseEffects::Decode: trailing bytes");
        return c;
    }

    Bytes Encode() const
    {
        Bytes out;
        PutLE(out, blockHeight, 4);
        PutLE(out, blockSubsidy, 8);
        PutCompact(out, deposits.size(), depositCountWidth);
        for (const auto& [id, value] : deposits) {
            PutCompact(out, id, lockboxIdWidth);
            PutLE(out, value, 8);
        }
        PutCompact(out, coinbaseData.size(), dataLenWidth);
        out.insert(out.end(), coinbaseData.begin(), coinbaseData.end());
        PutCompact(out, signals.size(), signalCountWidth);
        for (const auto& s : signals) out.insert(out.end(), s.begin(), s.end());
        if (pollDigest) out.insert(out.end(), pollDigest->begin(), pollDigest->end());
        return out;
    }
};

// Sizes of the fixed-length v7 shielded fields (ZIP 248; Common
// components/sapling.rs:520-640 and components/orchard.rs:155-300 at 38ce631413).
constexpr size_t SAPLING_SPEND_EFFECTS = 96;   // cv, nullifier, rk
constexpr size_t SAPLING_OUTPUT_EFFECTS = 756; // cv, cmu, epk, enc, out
constexpr size_t GROTH_PROOF = 192;
constexpr size_t V7_SIGNATURE = 2 + 64;        // sighashInfo 01 00, then the signature
constexpr size_t ORCHARD_ACTION_EFFECTS = 820; // cv, nf, rk, cmx, epk, enc, out

// ---------------------------------------------------------------------------------------
// Transactions that the tables start from. Common writes them (v7_test::new_builder).

const CScript& P2shOpTrue()
{
    static const CScript script = GetScriptForDestination(CScriptID(CScript() << OP_TRUE));
    return script;
}

Bytes PushOf20(uint8_t byte)
{
    Bytes out(21, byte);
    out[0] = 20;
    return out;
}

/** B2 of cases.md: one legacy input worth `coin` and one P2SH(OP_TRUE) output. */
rust::Box<v7_test::V7TestBuilder> LegacyBuilder(CAmount coin = 100000, CAmount fee = 1000)
{
    auto builder = v7_test::new_builder();
    builder->set_header(NU8_BRANCH_ID, 0);
    builder->add_legacy_input(Filled(1), 0, Slice(PushOf20(0x5a)), SEQUENCE_FINAL, coin);
    builder->add_legacy_output(coin - fee, Slice(ToBytes(P2shOpTrue())));
    builder->set_fee(fee);
    return builder;
}

Bytes Build(const rust::Box<v7_test::V7TestBuilder>& builder)
{
    return ToBytes(builder->build());
}

Bytes LegacyTx() { return Build(LegacyBuilder()); }

/** A legacy input and output, a PQ input and a PQ output. */
Bytes PqTx()
{
    auto builder = LegacyBuilder();
    builder->add_pq_input(Filled(2), 1, Slice(PushOf20(0x6b)), SEQUENCE_FINAL, 50000);
    builder->add_pq_output(50000, v7_test::pq_commitment(0));
    return Build(builder);
}

/** B3 of cases.md: legacy, Sapling, Orchard and Ironwood bundles, and a fee. */
Bytes ShieldedTx()
{
    auto builder = LegacyBuilder(100000, 0);
    builder->set_lock_time(77);
    builder->set_sapling(2, 1, 700);
    builder->set_orchard(2, 300);
    builder->set_ironwood(1, -1000);
    return Build(builder);
}

/** A v7 coinbase for height 200 with `coinbaseData` and one deposit into lockbox 0. */
Bytes CoinbaseTx(const Bytes& coinbaseData = Bytes(94, 0x01))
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
    return Build(builder);
}

// ---------------------------------------------------------------------------------------
// Verdicts.

/** The result of parsing bytes as one transaction. */
struct Parsed {
    std::optional<CTransaction> tx;
    /** The decoder's error, when it rejects the bytes. */
    std::string error;
    /** Bytes that follow the transaction. */
    size_t trailing = 0;
};

Parsed ParseTx(const Bytes& bytes)
{
    Parsed out;
    CDataStream ss(
        reinterpret_cast<const char*>(bytes.data()),
        reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    try {
        CTransaction tx;
        ss >> tx;
        out.tx = tx;
        out.trailing = ss.size();
    } catch (const std::ios_base::failure& e) {
        out.error = e.what();
    }
    // Any other exception, a Rust panic included, escapes and fails the test.
    return out;
}

Bytes Serialize(const CTransaction& tx)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << tx;
    return Bytes(ss.begin(), ss.end());
}

/** Expects `bytes` to decode completely and to re-encode to the same bytes. */
void ExpectDecodes(const Bytes& bytes, const std::string& row)
{
    auto parsed = ParseTx(bytes);
    ASSERT_TRUE(parsed.tx.has_value()) << row << ": " << parsed.error;
    EXPECT_EQ(parsed.trailing, 0u) << row;
    EXPECT_EQ(HexStr(Serialize(*parsed.tx)), HexStr(bytes)) << row;
}

/**
 * Expects the decoder to reject `bytes`. When `reason` is not empty, the decoder's error
 * must contain it, so that a row fails for the rule it tests.
 */
void ExpectParseError(const Bytes& bytes, const std::string& row, const std::string& reason = "")
{
    auto parsed = ParseTx(bytes);
    if (parsed.tx && parsed.trailing > 0) {
        // The stream holds more than one transaction; a block or message decoder rejects
        // the bytes that follow (case-19 (b)). The table rows never expect this.
        ADD_FAILURE() << row << ": decoded with " << parsed.trailing << " trailing bytes";
        return;
    }
    ASSERT_FALSE(parsed.tx.has_value()) << row << ": decoded";
    if (!reason.empty()) {
        EXPECT_NE(parsed.error.find(reason), std::string::npos)
            << row << ": rejected for another reason: " << parsed.error;
    }
}

bool NotInIBD(const Consensus::Params&) { return false; }

/**
 * The reject reason that CheckTransactionWithoutProofVerification and then
 * ContextualCheckTransaction give a mined transaction at `height`, or nullopt if both
 * accept it.
 */
std::optional<std::string> ConsensusReject(const CTransaction& tx, int height)
{
    CValidationState state;
    if (!CheckTransactionWithoutProofVerification(tx, state)) {
        return state.GetRejectReason();
    }
    if (!ContextualCheckTransaction(tx, state, Params(), height, true, NotInIBD)) {
        return state.GetRejectReason();
    }
    return std::nullopt;
}

/** Regtest with every upgrade through NU7 from genesis, and NU8 at H. */
class NU8Vectors : public ::testing::Test
{
protected:
    void SetUp() override { RegtestActivateNU8(false, H); }
    void TearDown() override { RegtestDeactivateNU8(); }
};

// ---------------------------------------------------------------------------------------
// [TV] vectors: zcash-test-vectors 14c33fc (src/test/data/zip0248_*.json).

UniValue ReadVectors(const unsigned char* data, size_t size)
{
    return read_json(std::string(reinterpret_cast<const char*>(data), size));
}

/** One row of zip0248_pq.json. */
struct PqVector {
    std::string name;
    Bytes tx;
    std::string txid;
    std::string authDigest;
    std::vector<CAmount> amounts;
    std::vector<Bytes> scriptPubKeys;
    std::vector<Bytes> pqSpentOutputs;
    std::vector<std::string> labels;
    std::vector<std::string> digests;
};

std::vector<std::string> SplitLabels(const std::string& labels)
{
    std::vector<std::string> out;
    if (labels.empty()) return out;
    size_t start = 0;
    while (true) {
        size_t end = labels.find(';', start);
        out.push_back(labels.substr(start, end - start));
        if (end == std::string::npos) return out;
        start = end + 1;
    }
}

std::vector<PqVector> PqVectors()
{
    UniValue rows = ReadVectors(json_tests::zip0248_pq, sizeof(json_tests::zip0248_pq));
    std::vector<PqVector> out;
    // Rows 0 and 1 are the source and the column names.
    for (size_t i = 2; i < rows.size(); i++) {
        const UniValue& row = rows[i];
        PqVector v;
        v.name = row[0].get_str();
        v.tx = ParseHex(row[1].get_str());
        v.txid = row[2].get_str();
        v.authDigest = row[3].get_str();
        for (size_t j = 0; j < row[4].size(); j++) v.amounts.push_back(row[4][j].get_int64());
        for (size_t j = 0; j < row[5].size(); j++) v.scriptPubKeys.push_back(ParseHex(row[5][j].get_str()));
        for (size_t j = 0; j < row[6].size(); j++) v.pqSpentOutputs.push_back(ParseHex(row[6][j].get_str()));
        v.labels = SplitLabels(row[7].get_str());
        for (size_t j = 0; j < row[8].size(); j++) v.digests.push_back(row[8][j].get_str());
        out.push_back(v);
    }
    return out;
}

/** The encodings of zip0248_zakura.json, which use the local test branch 0xfffffffb. */
std::vector<Bytes> ZakuraVectors()
{
    UniValue rows = ReadVectors(json_tests::zip0248_zakura, sizeof(json_tests::zip0248_zakura));
    std::vector<Bytes> out;
    for (size_t i = 2; i < rows.size(); i++) out.push_back(ParseHex(rows[i][0].get_str()));
    return out;
}

Bytes WithBranch(Bytes tx, uint32_t branchId)
{
    for (size_t i = 0; i < 4; i++) tx[8 + i] = (branchId >> (8 * i)) & 0xff;
    return tx;
}

} // namespace

// case-5, case-39, case-82 ([TV]): every v7 vector of zip0248_pq.json decodes, re-encodes
// to the same bytes, and has the vector's txid and auth digest. Zakura computes both
// through Common (zakura-chain/src/transaction.rs, `Transaction::hash`).
TEST_F(NU8Vectors, TvParseReencodeTxidAndAuthDigest) {
    auto vectors = PqVectors();
    ASSERT_EQ(vectors.size(), 5u);
    for (const auto& v : vectors) {
        SCOPED_TRACE(v.name);
        auto parsed = ParseTx(v.tx);
        ASSERT_TRUE(parsed.tx.has_value()) << parsed.error;
        EXPECT_EQ(parsed.trailing, 0u);
        const CTransaction& tx = *parsed.tx;
        EXPECT_TRUE(tx.IsV7());
        EXPECT_EQ(HexStr(Serialize(tx)), HexStr(v.tx));
        EXPECT_EQ(tx.GetHash().GetHex(), v.txid);
        EXPECT_EQ(tx.GetAuthDigest().GetHex(), v.authDigest);

        // The vector's spent coins match the transaction's inputs.
        const auto& shape = tx.GetV7().GetShape();
        EXPECT_EQ(v.amounts.size(), tx.vin.size());
        EXPECT_EQ(v.pqSpentOutputs.size(), shape.pq_inputs.size());
        EXPECT_EQ(v.labels.size(), v.digests.size());
        EXPECT_EQ(v.digests.size(), tx.vin.size() + shape.pq_inputs.size());
    }
}

// case-8 ([TV]): zip0248_zakura.json uses the local test branch 0xfffffffb, which neither
// Common nor Zakura knows, so each vector is a parse error as it stands. With the NU8
// branch, each decodes and re-encodes to the same bytes. Its digests then differ from the
// vector's, because the branch ID personalizes them.
TEST_F(NU8Vectors, TvZakuraLayoutsDecodeUnderNu8) {
    auto vectors = ZakuraVectors();
    ASSERT_EQ(vectors.size(), 5u);
    for (size_t i = 0; i < vectors.size(); i++) {
        const std::string row = "zakura vector " + std::to_string(i);
        ExpectParseError(vectors[i], row, "unknown consensus branch ID");
        ExpectDecodes(WithBranch(vectors[i], NU8_BRANCH_ID), row + " under NU8");
    }
}

/**
 * The signature digests of vector `v` by label, from the bridge (`v7::precompute` with the
 * vector's spent coins). SignatureHash gives no v7 digest (nu8-272). A PQ spent output is
 * an 8-byte little-endian value, then the coin script (format, scheme, commitment, D-10).
 */
static std::map<std::string, std::string> VectorDigests(const PqVector& v, const CTransaction& tx)
{
    std::vector<CTxOut> legacy;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        legacy.emplace_back(v.amounts[i], CScript(v.scriptPubKeys[i].begin(), v.scriptPubKeys[i].end()));
    }
    std::vector<CTxOut> pq;
    for (const auto& spent : v.pqSpentOutputs) {
        EXPECT_GT(spent.size(), 8u);
        pq.emplace_back(CAmount(ReadLE64(spent.data())), CScript(spent.begin() + 8, spent.end()));
    }
    const PrecomputedTransactionData txdata(tx, legacy, pq);
    std::map<std::string, std::string> out;
    if (!txdata.v7Precomputed.has_value()) return out;
    for (const auto& digest : v7_test::signature_digests(*txdata.v7Precomputed.value())) {
        out[std::string(digest.label)] = uint256::FromRawBytes(digest.digest).GetHex();
    }
    return out;
}

/** Expects the bridge's digest of every vector label that starts with `prefix`. */
static void ExpectVectorDigests(const std::string& prefix)
{
    for (const auto& v : PqVectors()) {
        SCOPED_TRACE(v.name);
        auto parsed = ParseTx(v.tx);
        ASSERT_TRUE(parsed.tx.has_value()) << parsed.error;
        const auto digests = VectorDigests(v, *parsed.tx);
        for (size_t i = 0; i < v.labels.size(); i++) {
            if (v.labels[i].rfind(prefix, 0) != 0) continue;
            ASSERT_EQ(digests.count(v.labels[i]), 1u) << v.labels[i];
            EXPECT_EQ(digests.at(v.labels[i]), v.digests[i]) << v.labels[i];
        }
    }
}

// case-81, case-83 ([TV]): the signature digest of each legacy input of a v7 vector equals
// the vector's, through the bridge with the vector's spent coins.
TEST_F(NU8Vectors, TvLegacySignatureDigests) {
    NU8_VECTORS_NEED("digests-1");
    ExpectVectorDigests("t ");
}

// case-81, case-83 ([TV]): the signature digest of each PQ input of a v7 vector equals the
// vector's, through the bridge with the vector's spent coins.
TEST_F(NU8Vectors, TvPqSignatureDigests) {
    NU8_VECTORS_NEED("digests-1");
    ExpectVectorDigests("pq ");
}

// ---------------------------------------------------------------------------------------
// Version and header tables.

// case-1 (tab:v4-nu8): a v4 transaction signed with the NU8 branch ID is invalid at H and
// H + 1. Common `TxVersion::valid_in_branch` rejects v4 from NU7 (ZIP 2003;
// zcash_primitives/src/transaction/mod.rs:239-243), and so does zcashd-compat.
TEST_F(NU8Vectors, V4AtNu8) {
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersionGroupId = SAPLING_VERSION_GROUP_ID;
    mtx.nVersion = SAPLING_TX_VERSION;
    mtx.nConsensusBranchId = NU8_BRANCH_ID;
    mtx.vin.emplace_back(COutPoint(uint256S("01"), 0), CScript() << OP_TRUE);
    mtx.vout.emplace_back(1000, P2shOpTrue());
    const CTransaction tx(mtx);
    for (int height : {H, H + 1}) {
        auto reject = ConsensusReject(tx, height);
        ASSERT_TRUE(reject.has_value()) << height;
        EXPECT_EQ(*reject, "bad-tx-v4-after-nu7") << height;
    }
}

// case-7, case-8 (tab:branch): a v7 transaction decodes only with the NU8 branch ID.
// Every earlier branch fails `TxVersion::V7.valid_in_branch`, 0 fails the envelope, and an
// unknown value fails `BranchId::try_from` (Zakura: zakura-chain codec, cases.md case-7
// and case-8). The table runs every known branch ID, 0, 0xFFFFFFFF, NU8 + 1 and 64 random
// values over each [TV] vector.
TEST_F(NU8Vectors, BranchTable) {
    std::vector<uint32_t> branches{0, 0xffffffff, NU8_BRANCH_ID + 1};
    for (int idx = Consensus::BASE_SPROUT; idx < Consensus::MAX_NETWORK_UPGRADES; idx++) {
        branches.push_back(NetworkUpgradeInfo[idx].nBranchId);
    }
    std::mt19937 rng(248);
    for (int i = 0; i < 64; i++) branches.push_back(rng());

    for (const auto& v : PqVectors()) {
        ExpectDecodes(v.tx, v.name);
        for (uint32_t branch : branches) {
            if (branch == NU8_BRANCH_ID) continue;
            const std::string row = v.name + " branch " + strprintf("%08x", branch);
            std::string reason;
            if (branch == 0) {
                reason = "consensus branch ID is zero";
            }
            ExpectParseError(WithBranch(v.tx, branch), row, reason);
        }
    }
}

// case-9 (tab:header): only version 7 with fOverwintered and VGID 0x8787A320 is v7. (a)
// fOverwintered = 0 is no v7 transaction; (b) v6's VGID 0xD884B698, (c) v5's VGID, (d)
// 0x8787A321, and (e) version 8 with the v7 VGID are parse errors ("bad tx header" and
// "expected the v7 version group ID" in Zakura's codec, cases.md case-9).
TEST_F(NU8Vectors, HeaderTable) {
    const Bytes valid = LegacyTx();
    ExpectDecodes(valid, "valid");
    auto withHeader = [&](uint32_t header, uint32_t vgid) {
        Wire w = Wire::Decode(valid);
        w.header = header;
        w.versionGroupId = vgid;
        return w.Encode();
    };

    // (a) Without fOverwintered the decoder reads a pre-Overwinter transaction, whose
    // input count is the first VGID byte (0x20), and runs out of bytes.
    ExpectParseError(withHeader(0x00000007, V7_VERSION_GROUP_ID), "(a)", "end of data");
    ExpectParseError(withHeader(V7_HEADER, V6_VERSION_GROUP_ID), "(b)", "Unknown transaction format");
    ExpectParseError(withHeader(V7_HEADER, ZIP225_VERSION_GROUP_ID), "(c)", "Unknown transaction format");
    ExpectParseError(withHeader(V7_HEADER, 0x8787A321), "(d)", "Unknown transaction format");
    ExpectParseError(withHeader(0x80000008, V7_VERSION_GROUP_ID), "(e)", "Unknown transaction format");
}

// case-10 (tab:expiry): expiry heights 0, 1 and 499,999,999 decode, and 500,000,000 is
// invalid. Zakura's native decoder accepts 500,000,000 and consensus then rejects it with
// ExpiryHeightOutOfRange through Common (F1 known difference, cases.md case-10). The class
// differs: zcashd-compat decodes through Common, which rejects it at decode.
TEST_F(NU8Vectors, ExpiryTable) {
    const Bytes valid = LegacyTx();
    for (uint32_t expiry : {0u, 1u, 499999999u}) {
        Wire w = Wire::Decode(valid);
        w.expiryHeight = expiry;
        ExpectDecodes(w.Encode(), "expiry " + std::to_string(expiry));
    }
    Wire w = Wire::Decode(valid);
    w.expiryHeight = 500000000;
    ExpectParseError(w.Encode(), "expiry 500000000", "expiry height is out of range");
}

// ---------------------------------------------------------------------------------------
// Envelope and layout tables (codec-1). Zakura's codec is
// zakura-chain/src/transaction/serialize/v7 (cases.md "[Zcodec]"); Common's is
// zcash_primitives/src/transaction/v7 at 38ce631413.

// case-12 (tab:empty-bundles): an empty transparent, Sapling, Orchard or Ironwood effect
// must be omitted ([Zcodec]:453, :623, :729).
TEST_F(NU8Vectors, EmptyBundlesTable) {
    // (a) A transparent effect with 00 legacy inputs, 00 legacy outputs and 00 00 PQ counts.
    {
        Wire w = Wire::Decode(LegacyTx());
        w.Get(EFFECTS, 0).payload = {0x00, 0x00, 0x00, 0x00};
        w.Remove(AUTHS, 0);
        ExpectParseError(w.Encode(), "(a) transparent", "empty v7 transparent bundle");
    }
    // (b) A Sapling effect with no spends and no outputs, with a binding signature.
    {
        Wire w = Wire::Decode(LegacyTx());
        Entry effect;
        effect.type = 2;
        effect.payload = {0x00, 0x00};
        w.Insert(EFFECTS, effect);
        Entry auth;
        auth.type = 2;
        auth.payload = Concat({0x01, 0x00}, Bytes(64, 0));
        w.Insert(AUTHS, auth);
        ExpectParseError(w.Encode(), "(b) Sapling", "empty v7 Sapling bundle");
    }
    // (c) An Orchard, and then an Ironwood, effect with nActions = 0.
    for (uint64_t type : {3, 4}) {
        Wire w = Wire::Decode(LegacyTx());
        Entry effect;
        effect.type = type;
        effect.payload = {0x00, 0x03};
        w.Insert(EFFECTS, effect);
        Entry auth;
        auth.type = type;
        auth.payload = Concat(Concat(Bytes(32, 0), {0x00}), Concat({0x01, 0x00}, Bytes(64, 0)));
        w.Insert(AUTHS, auth);
        ExpectParseError(w.Encode(), "(c) type " + std::to_string(type), "empty v7 Orchard-protocol bundle");
    }
}

// case-13, case-14 (tab:pairs-registry): every (t, v) with t, v <= 8, plus t = 0x02000000
// and v = 0xFFFF, in each map of B2. An unregistered pair is a parse error ("the v7 bundle
// is not registered", [Zcodec]:208), and so is a registered pair in a map that the
// registry forbids: fee (5) and NSM (6) in mEffectBundles or mAuthBundles, and coinbase
// (1) in mAuthBundles ([Zcodec]:210; Common registry.rs `registration`). Other rows may
// fail for other rules, but never for the registry.
TEST_F(NU8Vectors, PairsRegistryTable) {
    const Bytes valid = LegacyTx();
    std::vector<std::pair<uint64_t, uint64_t>> pairs;
    for (uint64_t t = 0; t <= 8; t++) {
        for (uint64_t v = 0; v <= 8; v++) pairs.emplace_back(t, v);
    }
    for (uint64_t t = 0; t <= 6; t++) pairs.emplace_back(t, 0xffff);
    pairs.emplace_back(MAX_COMPACT_SIZE, 0);

    auto permitted = [](int map, uint64_t t) {
        switch (map) {
        case DELTAS: return t <= 6;
        case EFFECTS: return t <= 4;
        default: return t == 0 || (t >= 2 && t <= 4);
        }
    };
    for (int map = DELTAS; map <= AUTHS; map++) {
        for (const auto& [t, v] : pairs) {
            Wire w = Wire::Decode(valid);
            if (Entry* existing = w.Find(map, t)) {
                if (existing->variant == v) continue;
                existing->variant = v;
            } else {
                Entry e;
                e.type = t;
                e.variant = v;
                e.delta = 1;
                w.Insert(map, e);
            }
            const std::string row =
                "map " + std::to_string(map) + " (" + std::to_string(t) + ", " + std::to_string(v) + ")";
            auto parsed = ParseTx(w.Encode());
            const bool registered = v == 0 && t <= 6;
            if (!registered || !permitted(map, t)) {
                EXPECT_FALSE(parsed.tx.has_value()) << row;
            }
            if (registered && permitted(map, t)) {
                EXPECT_EQ(parsed.error.find("not registered"), std::string::npos) << row << ": " << parsed.error;
                EXPECT_EQ(parsed.error.find("does not permit"), std::string::npos) << row << ": " << parsed.error;
            }
        }
    }
}

// case-15 (tab:map-order): each map is strictly ascending by bundle type ([Zcodec]:172,
// :185; Common `UnorderedMap`). B3 with (a) two entries swapped and (b) one type repeated,
// in each map. (c), a delta map ordered differently from the effect map, is (a) on
// mValuePoolDeltas.
TEST_F(NU8Vectors, MapOrderTable) {
    const Bytes valid = ShieldedTx();
    ExpectDecodes(valid, "B3");
    for (int map = DELTAS; map <= AUTHS; map++) {
        const size_t n = Wire::Decode(valid).maps[map].size();
        ASSERT_GE(n, 2u) << map;
        for (size_t i = 0; i + 1 < n; i++) {
            Wire w = Wire::Decode(valid);
            std::swap(w.maps[map][i], w.maps[map][i + 1]);
            ExpectParseError(w.Encode(), "(a) map " + std::to_string(map) + " swap " + std::to_string(i),
                "not in strictly increasing order");
        }
        for (size_t i = 0; i < n; i++) {
            Wire w = Wire::Decode(valid);
            w.maps[map].insert(w.maps[map].begin() + i, w.maps[map][i]);
            ExpectParseError(w.Encode(), "(b) map " + std::to_string(map) + " repeat " + std::to_string(i),
                "not in strictly increasing order");
        }
    }
}

// case-16 (tab:variant): (a) (0,0) in mEffectBundles with (0,1) in mAuthBundles is
// rejected: Zakura finds it unregistered ([Zcodec]:208) and Common reports
// InconsistentVariant; the verdict is the same and the class differs. (b) (0,0) in
// mAuthBundles without an effect fails AuthWithoutEffect ([Zcodec]:196).
TEST_F(NU8Vectors, VariantTable) {
    {
        Wire w = Wire::Decode(LegacyTx());
        w.Get(AUTHS, 0).variant = 1;
        ExpectParseError(w.Encode(), "(a)", "uses different variants across maps");
    }
    {
        Wire w = Wire::Decode(LegacyTx());
        w.Remove(EFFECTS, 0);
        ExpectParseError(w.Encode(), "(b)", "has no effecting bundle");
    }
}

// case-17 (tab:auth-effect): authorizing data is present exactly when the bundle needs it,
// and its length follows from the effect's counts ([Zcodec]:245, :374, :464, :469).
TEST_F(NU8Vectors, AuthEffectTable) {
    // (a) A transparent effect with inputs and no auth entry.
    {
        Wire w = Wire::Decode(LegacyTx());
        w.Remove(AUTHS, 0);
        ExpectParseError(w.Encode(), "(a)", "needs authorizing data");
    }
    // (b) A transparent effect with outputs only and an auth entry.
    {
        Wire w = Wire::Decode(CoinbaseTx());
        Entry auth;
        auth.type = 0;
        auth.payload = {};
        w.Insert(AUTHS, auth);
        ExpectParseError(w.Encode(), "(b)", "without inputs has no authorizing data");
    }
    // (c) A Sapling, Orchard or Ironwood effect without auth.
    for (uint64_t type : {2, 3, 4}) {
        Wire w = Wire::Decode(ShieldedTx());
        w.Remove(AUTHS, type);
        ExpectParseError(w.Encode(), "(c) type " + std::to_string(type), "needs authorizing data");
    }
    // (d) Auth with one more, or one fewer, input auth than tx_in_count or pq_in_count.
    const Bytes pq = PqTx();
    for (bool legacy : {true, false}) {
        for (int change : {+1, -1}) {
            Wire w = Wire::Decode(pq);
            auto effects = TransparentEffects::Decode(w.Get(EFFECTS, 0).payload);
            auto auth = TransparentAuth::Decode(w.Get(AUTHS, 0).payload, effects.inputs.size(), effects.pqInputs.size());
            auto& list = legacy ? auth.legacy : auth.pq;
            if (change > 0) {
                list.push_back(list.back());
            } else {
                list.pop_back();
            }
            w.Get(AUTHS, 0).payload = auth.Encode();
            ExpectParseError(w.Encode(), std::string("(d) ") + (legacy ? "legacy " : "pq ") + std::to_string(change));
        }
    }
}

// case-18 (tab:deltas): mValuePoolDeltas encoding ([Zcodec]:110, :306; Common
// v7/transaction.rs:67-68).
TEST_F(NU8Vectors, DeltasTable) {
    // (a) A zero delta entry.
    {
        Wire w = Wire::Decode(LegacyTx());
        w.Get(DELTAS, 0).delta = 0;
        ExpectParseError(w.Encode(), "(a) transparent", "zero value pool delta");
        Wire nsm = Wire::Decode(LegacyTx());
        Entry e;
        e.type = 6;
        e.delta = 0;
        nsm.Insert(DELTAS, e);
        ExpectParseError(nsm.Encode(), "(a) NSM", "zero value pool delta");
    }
    // (b) A delta with no matching bundle. Zakura's native decoder accepts it and
    // consensus rejects it (V7DeltaWithoutBundle); Common rejects it at decode with
    // DeltaWithoutBundle (F1). The verdict is the same.
    for (uint64_t type : {2, 3, 4}) {
        Wire w = Wire::Decode(LegacyTx());
        Entry e;
        e.type = type;
        e.delta = 1000;
        w.Insert(DELTAS, e);
        ExpectParseError(w.Encode(), "(b) type " + std::to_string(type));
    }
    {
        auto builder = v7_test::new_builder();
        builder->set_header(NU8_BRANCH_ID, 0);
        builder->set_sapling(1, 1, 1000);
        builder->set_fee(1000);
        Wire w = Wire::Decode(Build(builder));
        ASSERT_EQ(w.Find(EFFECTS, 0), nullptr);
        Entry e;
        e.type = 0;
        e.delta = 1000;
        w.Insert(DELTAS, e);
        ExpectParseError(w.Encode(), "(b) transparent");
    }

    // (d) Each registered pair at MAX_MONEY + 1, -(MAX_MONEY + 1), INT64_MAX and INT64_MIN
    // is a parse error in both decoders, in a transaction with every bundle the delta
    // needs; +-MAX_MONEY decodes (audit.md G-24).
    const std::vector<std::pair<uint64_t, Bytes>> carriers{
        {0, LegacyTx()},
        {1, CoinbaseTx()},
        {2, ShieldedTx()},
        {3, ShieldedTx()},
        {4, ShieldedTx()},
        {5, LegacyTx()},
        {6, LegacyTx()},
    };
    for (const auto& [type, carrier] : carriers) {
        auto withDelta = [&, type = type, carrier = carrier](int64_t value) {
            Wire w = Wire::Decode(carrier);
            if (Entry* existing = w.Find(DELTAS, type)) {
                existing->delta = value;
            } else {
                Entry e;
                e.type = type;
                e.delta = value;
                w.Insert(DELTAS, e);
            }
            return w.Encode();
        };
        for (int64_t value : {MAX_MONEY + 1, -(MAX_MONEY + 1), std::numeric_limits<int64_t>::max(),
                 std::numeric_limits<int64_t>::min()}) {
            ExpectParseError(withDelta(value), "(d) type " + std::to_string(type) + " " + std::to_string(value),
                "value pool delta is out of range");
        }
        for (int64_t value : {MAX_MONEY, -MAX_MONEY}) {
            ExpectDecodes(withDelta(value), "(d) control type " + std::to_string(type) + " " + std::to_string(value));
        }
    }
}

// case-19 (tab:trailing): (a) one 0x00 appended inside each bundle payload, with
// nBundleDataLen incremented, is "trailing bytes in a v7 bundle payload" ([Zcodec]:245).
// (b) One byte after a complete v7 transaction inside a block makes the block fail to
// parse. (c), a `tx` message with a trailing byte, is case-142's (fz-peer, link-1).
TEST_F(NU8Vectors, TrailingTable) {
    for (const Bytes& valid : {ShieldedTx(), PqTx(), CoinbaseTx()}) {
        for (int map : {EFFECTS, AUTHS}) {
            for (size_t i = 0; i < Wire::Decode(valid).maps[map].size(); i++) {
                Wire w = Wire::Decode(valid);
                auto& entry = w.maps[map][i];
                entry.payload.push_back(0x00);
                ExpectParseError(w.Encode(),
                    "(a) map " + std::to_string(map) + " type " + std::to_string(entry.type), "trailing bytes");
            }
        }
    }

    // (b) A block of two v7 transactions with one byte after the first.
    auto first = ParseTx(LegacyTx());
    auto second = ParseTx(PqTx());
    ASSERT_TRUE(first.tx && second.tx);
    CBlock block;
    block.vtx = {*first.tx, *second.tx};
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << block;
    Bytes bytes(ss.begin(), ss.end());
    const size_t headerAndCount = Bytes(ss.begin(), ss.end()).size() - Serialize(*first.tx).size() - Serialize(*second.tx).size();
    bytes.insert(bytes.begin() + headerAndCount + Serialize(*first.tx).size(), 0x00);
    CDataStream damaged(
        reinterpret_cast<const char*>(bytes.data()),
        reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    CBlock parsed;
    EXPECT_THROW(damaged >> parsed, std::ios_base::failure) << "(b)";
}

// case-20 (tab:bundle-len): nBundleDataLen (a) one past the bytes that follow and (b) one
// short of the payload are parse errors. (c) 2,097,152 and 2,097,153 with nothing after
// them fail without allocating either length ([Zcodec]:238-249; Common `PayloadTooLong`,
// envelope.rs:341). MAX_COMPACT_SIZE + 1 is not a compactSize at all.
TEST_F(NU8Vectors, BundleLenTable) {
    const Bytes valid = PqTx();
    const size_t nAuths = Wire::Decode(valid).maps[AUTHS].size();
    for (int map : {EFFECTS, AUTHS}) {
        for (size_t i = 0; i < Wire::Decode(valid).maps[map].size(); i++) {
            for (int change : {+1, -1}) {
                Wire w = Wire::Decode(valid);
                auto& e = w.maps[map][i];
                e.declaredLen = e.payload.size() + change;
                ExpectParseError(w.Encode(), "(a/b) map " + std::to_string(map) + " entry " +
                    std::to_string(i) + " " + std::to_string(change));
            }
        }
    }
    for (uint64_t len : {uint64_t(2097152), uint64_t(2097153), MAX_COMPACT_SIZE, MAX_COMPACT_SIZE + 1}) {
        Wire w = Wire::Decode(valid);
        auto& e = w.maps[AUTHS][nAuths - 1];
        e.declaredLen = len;
        Bytes bytes = w.Encode();
        bytes.resize(bytes.size() - e.payload.size());
        ExpectParseError(bytes, "(c) " + std::to_string(len));
    }
}

// case-21 (tab:compactsize): every compactSize field of a v7 transaction re-encoded one
// step wider is a parse error. Zakura's CompactSizeMessage and Common's CompactSize are
// canonical (zcash_protocol/src/encoding.rs:35-83).
TEST_F(NU8Vectors, CompactSizeTable) {
    std::vector<std::pair<std::string, Bytes>> rows;
    // The three map counts, and each entry's bundleType, bundleVariant and nBundleDataLen.
    for (const Bytes& valid : {ShieldedTx(), PqTx(), CoinbaseTx()}) {
        const Wire base = Wire::Decode(valid);
        for (int map = DELTAS; map <= AUTHS; map++) {
            Wire w = base;
            w.countWidth[map] = WiderThanCanonical(w.maps[map].size());
            rows.emplace_back("map count " + std::to_string(map), w.Encode());
            for (size_t i = 0; i < base.maps[map].size(); i++) {
                const std::string at = " map " + std::to_string(map) + " entry " + std::to_string(i);
                Wire t = base;
                t.maps[map][i].typeWidth = 3;
                rows.emplace_back("bundleType" + at, t.Encode());
                Wire v = base;
                v.maps[map][i].variantWidth = 3;
                rows.emplace_back("bundleVariant" + at, v.Encode());
                if (map != DELTAS) {
                    Wire l = base;
                    l.maps[map][i].lenWidth = WiderThanCanonical(l.maps[map][i].payload.size());
                    rows.emplace_back("nBundleDataLen" + at, l.Encode());
                }
            }
        }
    }

    // tx_in_count, tx_out_count, pq_in_count, pq_out_count and a script length.
    const Wire pq = Wire::Decode(PqTx());
    const auto effects = TransparentEffects::Decode(pq.maps[EFFECTS][0].payload);
    const auto auth = TransparentAuth::Decode(pq.maps[AUTHS][0].payload, effects.inputs.size(), effects.pqInputs.size());
    const uint64_t counts[4] = {effects.inputs.size(), effects.outputs.size(), effects.pqInputs.size(), effects.pqOutputs.size()};
    const char* countNames[4] = {"tx_in_count", "tx_out_count", "pq_in_count", "pq_out_count"};
    for (int c = 0; c < 4; c++) {
        Wire w = pq;
        auto e = effects;
        e.countWidth[c] = WiderThanCanonical(counts[c]);
        w.Get(EFFECTS, 0).payload = e.Encode();
        rows.emplace_back(countNames[c], w.Encode());
    }
    {
        Wire w = pq;
        auto e = effects;
        e.scriptLenWidth = 3;
        w.Get(EFFECTS, 0).payload = e.Encode();
        rows.emplace_back("scriptPubKey length", w.Encode());
    }
    // sizeSighashInfo and the scriptSig length of the legacy and the PQ input.
    for (bool legacy : {true, false}) {
        Wire w = pq;
        auto a = auth;
        (legacy ? a.legacy : a.pq)[0].sighashInfo = {0xfd, 0x01, 0x00, 0x00};
        w.Get(AUTHS, 0).payload = a.Encode();
        rows.emplace_back(std::string("sizeSighashInfo ") + (legacy ? "legacy" : "pq"), w.Encode());
    }
    {
        Wire w = pq;
        auto a = auth;
        a.scriptLenWidth = 3;
        w.Get(AUTHS, 0).payload = a.Encode();
        rows.emplace_back("scriptSig length", w.Encode());
    }

    // nLockboxDeposits, lockboxId, coinbaseDataLen and nMinerSignals.
    const Wire cb = Wire::Decode(CoinbaseTx());
    const auto coinbase = CoinbaseEffects::Decode(Wire(cb).Get(EFFECTS, 1).payload);
    for (int field = 0; field < 4; field++) {
        Wire w = cb;
        auto c = coinbase;
        switch (field) {
        case 0: c.depositCountWidth = 3; break;
        case 1: c.lockboxIdWidth = 3; break;
        case 2: c.dataLenWidth = 3; break;
        case 3: c.signalCountWidth = 3; break;
        }
        w.Get(EFFECTS, 1).payload = c.Encode();
        rows.emplace_back("coinbase field " + std::to_string(field), w.Encode());
    }

    // nSpendsSapling, nOutputsSapling, nActionsOrchard and the Orchard proof length.
    const Wire shielded = Wire::Decode(ShieldedTx());
    {
        Wire w = shielded;
        Bytes& p = w.Get(EFFECTS, 2).payload;
        // Two spends: 02 ‖ 2 × 96 bytes ‖ 01 ‖ 756 bytes.
        ASSERT_EQ(p[0], 2);
        Bytes widened = Concat({0xfd, 0x02, 0x00}, Bytes(p.begin() + 1, p.end()));
        w.Get(EFFECTS, 2).payload = widened;
        rows.emplace_back("nSpendsSapling", w.Encode());
        Wire o = shielded;
        Bytes& q = o.Get(EFFECTS, 2).payload;
        const size_t at = 1 + 2 * SAPLING_SPEND_EFFECTS;
        ASSERT_EQ(q[at], 1);
        Bytes widenedOut(q.begin(), q.begin() + at);
        widenedOut.insert(widenedOut.end(), {0xfd, 0x01, 0x00});
        widenedOut.insert(widenedOut.end(), q.begin() + at + 1, q.end());
        o.Get(EFFECTS, 2).payload = widenedOut;
        rows.emplace_back("nOutputsSapling", o.Encode());
    }
    for (uint64_t type : {3, 4}) {
        Wire w = shielded;
        Bytes& p = w.Get(EFFECTS, type).payload;
        Bytes widened = Concat({0xfd, p[0], 0x00}, Bytes(p.begin() + 1, p.end()));
        w.Get(EFFECTS, type).payload = widened;
        rows.emplace_back("nActions type " + std::to_string(type), w.Encode());

        Wire a = shielded;
        Bytes& q = a.Get(AUTHS, type).payload;
        // anchor (32) ‖ compactSize proof length ‖ proof ...
        Reader r(q);
        r.Take(32);
        const uint64_t proofLen = r.Compact();
        const size_t lenAt = 32;
        const size_t lenWidth = CanonicalWidth(proofLen);
        Bytes widenedAuth(q.begin(), q.begin() + lenAt);
        PutCompact(widenedAuth, proofLen, WiderThanCanonical(proofLen));
        widenedAuth.insert(widenedAuth.end(), q.begin() + lenAt + lenWidth, q.end());
        a.Get(AUTHS, type).payload = widenedAuth;
        rows.emplace_back("sizeProofsOrchard type " + std::to_string(type), a.Encode());
    }

    for (const auto& [row, bytes] : rows) {
        ExpectParseError(bytes, row, "non-canonical");
    }
}

// case-22 (tab:map-count): a map count of 8, 255, 0x02000000 or 2^32 - 1 followed by
// nothing is a parse error, before any allocation for the count (MAX_MAP_ENTRIES = 7 in
// Zakura's registry; Common reads entries one at a time and caps compactSize at
// 0x02000000).
TEST_F(NU8Vectors, MapCountTable) {
    const Bytes valid = LegacyTx();
    for (int map = DELTAS; map <= AUTHS; map++) {
        for (uint64_t count : {uint64_t(8), uint64_t(255), MAX_COMPACT_SIZE, uint64_t(0xffffffff)}) {
            Wire w = Wire::Decode(valid);
            for (int later = map; later <= AUTHS; later++) w.maps[later].clear();
            Bytes bytes = w.Encode();
            // Drop the empty counts of this map and the later ones, then write the count.
            bytes.resize(bytes.size() - (AUTHS - map + 1));
            PutCompact(bytes, count);
            ExpectParseError(bytes, "map " + std::to_string(map) + " count " + std::to_string(count));
        }
    }
}

// case-23, case-131 (tab:coinbase-wire): the v7 coinbase bundle's wire layout
// ([Zcodec]:552; Common v7/coinbase.rs:225-400).
TEST_F(NU8Vectors, CoinbaseWireTable) {
    const Bytes valid = CoinbaseTx();
    ExpectDecodes(valid, "valid");
    auto edit = [&](const std::function<void(CoinbaseEffects&)>& change) {
        Wire w = Wire::Decode(valid);
        auto c = CoinbaseEffects::Decode(w.Get(EFFECTS, 1).payload);
        change(c);
        w.Get(EFFECTS, 1).payload = c.Encode();
        return w.Encode();
    };

    // (a) coinbaseDataLen 94 decodes; 95 is a parse error.
    ExpectDecodes(edit([](auto& c) { c.coinbaseData = Bytes(94, 0xae); }), "(a) 94");
    ExpectParseError(edit([](auto& c) { c.coinbaseData = Bytes(95, 0xae); }), "(a) 95", "coinbaseData is longer");

    // (b) lockboxId 0x02000000 decodes; 0x02000001 is above MAX_COMPACT_SIZE.
    ExpectDecodes(edit([](auto& c) { c.deposits[0].first = MAX_COMPACT_SIZE; }), "(b) 0x02000000");
    ExpectParseError(edit([](auto& c) { c.deposits[0].first = MAX_COMPACT_SIZE + 1; }), "(b) 0x02000001");

    // (c) A pollDigest with nMinerSignals = 0, and signals without a pollDigest.
    ExpectParseError(edit([](auto& c) { c.pollDigest = Bytes(16, 0x11); }), "(c) digest without signals", "trailing bytes");
    ExpectParseError(edit([](auto& c) { c.signals = {{1, 0}}; }), "(c) signals without digest");

    // (d) Signals not strictly ascending; ascending signals decode.
    ExpectParseError(edit([](auto& c) { c.signals = {{2, 0}, {1, 0}}; c.pollDigest = Bytes(16, 0x11); }), "(d) descending");
    ExpectParseError(edit([](auto& c) { c.signals = {{1, 0}, {1, 1}}; c.pollDigest = Bytes(16, 0x11); }), "(d) repeated");
    ExpectDecodes(edit([](auto& c) { c.signals = {{1, 0}, {2, 0}}; c.pollDigest = Bytes(16, 0x11); }), "(d) ascending");

    // (e), case-131: blockHeight 2^31 and 2^32 - 1. Zakura fails them at parse; Common
    // accepts any nonzero height (F1), and the block-height rule rejects both
    // (coinbase-1). A height of 0 fails in both decoders.
    ExpectDecodes(edit([](auto& c) { c.blockHeight = 0x80000000; }), "(e) 2^31");
    ExpectDecodes(edit([](auto& c) { c.blockHeight = 0xffffffff; }), "(e) 2^32 - 1");
    ExpectParseError(edit([](auto& c) { c.blockHeight = 0; }), "(e) 0");

    // (f) A v7 coinbase that pays a PQ output decodes (zakura #2919). One with a PQ input
    // is rejected, because PQ inputs count as transparent spends: Zakura's native decoder
    // accepts it and consensus rejects it with CoinbaseSpends(TRANSPARENT); Common rejects
    // it at decode (F1).
    {
        Wire w = Wire::Decode(valid);
        auto t = TransparentEffects::Decode(w.Get(EFFECTS, 0).payload);
        t.pqOutputs.push_back(Concat(Concat(Bytes(8, 0), {0x00, 0x01}), Bytes(32, 0x33)));
        t.pqOutputs.back()[0] = 0x01; // 1 zatoshi, taken from the legacy output
        t.outputs[0].value -= 1;
        w.Get(EFFECTS, 0).payload = t.Encode();
        ExpectDecodes(w.Encode(), "(f) PQ output");
    }
    {
        Wire w = Wire::Decode(valid);
        auto t = TransparentEffects::Decode(w.Get(EFFECTS, 0).payload);
        t.pqInputs.push_back({Concat(Bytes(32, 0x02), {0, 0, 0, 0}), SEQUENCE_FINAL});
        t.lockTime = 0;
        w.Get(EFFECTS, 0).payload = t.Encode();
        TransparentAuth auth;
        auth.pq.push_back({{0x01, 0x00}, PushOf20(0x6b)});
        Entry e;
        e.type = 0;
        e.payload = auth.Encode();
        w.Insert(AUTHS, e);
        ExpectParseError(w.Encode(), "(f) PQ input", "a coinbase transaction spends from bundle type 0");
    }
}

// case-23 (e), case-131: consensus rejects a v7 coinbase whose blockHeight is not the
// block's height, including 2^31 and 2^32 - 1, which Zakura already refuses at parse
// (coinbase-1, ContextualCheckBlock; Zakura v7_coinbase_is_valid).
TEST_F(NU8Vectors, CoinbaseWireHeightConsensus) {
    NU8_VECTORS_NEED("coinbase-1");
    CBlockIndex prev;
    prev.nHeight = H - 1;
    auto reject = [&](uint32_t blockHeight) {
        const uint64_t subsidy = 312500000;
        const std::vector<uint32_t> ids{0};
        const std::vector<uint64_t> deposits{subsidy / 10};
        const Bytes coinbaseData(94, 0x01);
        auto builder = v7_test::new_builder();
        builder->set_header(NU8_BRANCH_ID, H);
        builder->set_coinbase(
            blockHeight, subsidy, {ids.data(), ids.size()}, {deposits.data(), deposits.size()}, 0,
            Slice(coinbaseData));
        builder->add_legacy_output(subsidy - subsidy / 10, Slice(ToBytes(P2shOpTrue())));
        auto parsed = ParseTx(Build(builder));
        EXPECT_TRUE(parsed.tx.has_value()) << blockHeight << ": " << parsed.error;
        CBlock block;
        block.vtx.push_back(*parsed.tx);
        CValidationState state;
        ContextualCheckBlock(block, state, Params(), &prev, true);
        return state.GetRejectReason();
    };
    // The block's own height passes the height rule.
    EXPECT_NE(reject(H), "bad-cb-v7-height-mismatch");
    for (uint32_t blockHeight : {uint32_t(H + 1), uint32_t(0x80000000), uint32_t(0xffffffff)}) {
        EXPECT_EQ(reject(blockHeight), "bad-cb-v7-height-mismatch") << blockHeight;
    }
}

// case-24 (tab:sapling-layout): (a) anchorSapling with nSpendsSapling = 0 is a parse error;
// (c) a v7 coinbase with a Sapling spend is a parse error ([Zcodec]:615); (d) an invalid
// cv encoding decodes in both decoders, and verification of the spend then fails
// (nu8-303). (b), two spends with different anchors, has no v7 encoding: v7 carries one
// anchorSapling for every spend.
TEST_F(NU8Vectors, SaplingLayoutTable) {
    // (a) An outputs-only Sapling bundle with an anchor in front of its auth.
    {
        auto builder = LegacyBuilder(100000, 0);
        builder->set_sapling(0, 1, -1000);
        builder->set_fee(1000);
        const Bytes valid = Build(builder);
        ExpectDecodes(valid, "(a) control");
        Wire w = Wire::Decode(valid);
        Bytes& auth = w.Get(AUTHS, 2).payload;
        auth.insert(auth.begin(), 32, 0x00);
        ExpectParseError(w.Encode(), "(a)");
    }
    // (c) A coinbase with the Sapling spend of B3.
    {
        Wire spend = Wire::Decode(ShieldedTx());
        Wire w = Wire::Decode(CoinbaseTx());
        w.Insert(EFFECTS, spend.Get(EFFECTS, 2));
        w.Insert(AUTHS, spend.Get(AUTHS, 2));
        w.Insert(DELTAS, spend.Get(DELTAS, 2));
        ExpectParseError(w.Encode(), "(c)");
    }
    // (d) A cv that is not a point.
    {
        Wire w = Wire::Decode(ShieldedTx());
        Bytes& p = w.Get(EFFECTS, 2).payload;
        std::fill(p.begin() + 1, p.begin() + 1 + 32, 0xff);
        ExpectDecodes(w.Encode(), "(d)");
    }
}

// case-25 (tab:orchard-layout): Orchard and Ironwood v7 layouts.
TEST_F(NU8Vectors, OrchardLayoutTable) {
    const Bytes valid = ShieldedTx();
    for (uint64_t type : {3, 4}) {
        const std::string pool = type == 3 ? "Orchard" : "Ironwood";
        auto flags = [&](uint8_t byte) {
            Wire w = Wire::Decode(valid);
            w.Get(EFFECTS, type).payload.back() = byte;
            return w.Encode();
        };
        // (a) Reserved flag bits are a parse error ("invalid Orchard flags").
        for (uint8_t bit : {0x08, 0x10, 0x80}) {
            ExpectParseError(flags(0x03 | bit), "(a) " + pool + " bit " + std::to_string(bit), "invalid Orchard flags");
        }
        // (b) enableCrossAddress is a parse error in Orchard and decodes in Ironwood
        // ([Zrej] `checks_orchard_flags_per…`, :260).
        if (type == 3) {
            ExpectParseError(flags(0x07), "(b) Orchard", "invalid Orchard flags");
        } else {
            ExpectDecodes(flags(0x07), "(b) Ironwood");
        }
        // (c) sizeProofsOrchard other than 2720 + 2272 n.
        for (int change : {+1, -1}) {
            Wire w = Wire::Decode(valid);
            Bytes& auth = w.Get(AUTHS, type).payload;
            Reader r(auth);
            r.Take(32);
            const uint64_t proofLen = r.Compact();
            Bytes edited(auth.begin(), auth.begin() + 32);
            PutCompact(edited, proofLen + change);
            const size_t proofAt = 32 + CanonicalWidth(proofLen);
            if (change > 0) {
                edited.insert(edited.end(), auth.begin() + proofAt, auth.begin() + proofAt + proofLen);
                edited.push_back(0x00);
                edited.insert(edited.end(), auth.begin() + proofAt + proofLen, auth.end());
            } else {
                edited.insert(edited.end(), auth.begin() + proofAt, auth.begin() + proofAt + proofLen - 1);
                edited.insert(edited.end(), auth.begin() + proofAt + proofLen, auth.end());
            }
            auth = edited;
            ExpectParseError(w.Encode(), "(c) " + pool + " " + std::to_string(change));
        }
        // (e) An rk that is not a point, and the identity rk; (f) a cv that is not a point.
        // Zakura's native decoder accepts a non-point rk and the spend-auth check fails;
        // Common rejects it at decode (F1). The identity is a parse error in both.
        const size_t action = 1; // after the one-byte nActions
        for (const auto& [field, offset, bytes] : std::vector<std::tuple<std::string, size_t, Bytes>>{
                 {"(e) rk not a point", 64, Bytes(32, 0xff)},
                 {"(e) identity rk", 64, Bytes(32, 0x00)},
                 {"(f) cv not a point", 0, Bytes(32, 0xff)},
             }) {
            Wire w = Wire::Decode(valid);
            Bytes& p = w.Get(EFFECTS, type).payload;
            std::copy(bytes.begin(), bytes.end(), p.begin() + action + offset);
            ExpectParseError(w.Encode(), field + " " + pool);
        }
    }
    // (d) A coinbase with enableSpends = 1 is rejected: Zakura's native decoder accepts
    // it and consensus rejects it with CoinbaseSpends; Common rejects it at decode (F1).
    {
        Wire orchard = Wire::Decode(valid);
        Wire w = Wire::Decode(CoinbaseTx());
        w.Insert(EFFECTS, orchard.Get(EFFECTS, 3));
        w.Insert(AUTHS, orchard.Get(AUTHS, 3));
        w.Insert(DELTAS, orchard.Get(DELTAS, 3));
        ExpectParseError(w.Encode(), "(d)", "a coinbase transaction spends from bundle type 3");
    }
    // (g), the bundle version of the other pool, has no v7 encoding: the decoder derives
    // the version from the bundle type and the branch (Common
    // `bundle_version_for_branch`).
}

// case-26 (tab:sighashinfo): every v7 signing slot accepts only sighashInfo `01 00`
// ([Zcodec]:251-261; Common sighash_info.rs). NU8Codec covers the legacy and PQ input
// slots; this table covers each Sapling spendAuthSig and binding signature, and each
// Orchard and Ironwood spendAuthSig and binding signature.
TEST_F(NU8Vectors, SighashInfoTable) {
    const Bytes valid = ShieldedTx();
    const Wire base = Wire::Decode(valid);
    // The offsets of every signature slot in each auth payload.
    std::vector<std::pair<uint64_t, size_t>> slots;
    {
        const Bytes& effects = base.maps[EFFECTS][1].payload;
        ASSERT_EQ(base.maps[EFFECTS][1].type, 2u);
        Reader r(effects);
        const uint64_t nSpends = r.Compact();
        r.Take(nSpends * SAPLING_SPEND_EFFECTS);
        const uint64_t nOutputs = r.Compact();
        size_t at = 32 + nSpends * GROTH_PROOF;
        for (uint64_t i = 0; i < nSpends; i++) slots.emplace_back(2, at + i * V7_SIGNATURE);
        at += nSpends * V7_SIGNATURE + nOutputs * GROTH_PROOF;
        slots.emplace_back(2, at);
    }
    for (uint64_t type : {3, 4}) {
        Wire w = base;
        Reader e(w.Get(EFFECTS, type).payload);
        const uint64_t nActions = e.Compact();
        const Bytes& auth = w.Get(AUTHS, type).payload;
        Reader r(auth);
        r.Take(32);
        const uint64_t proofLen = r.Compact();
        size_t at = 32 + CanonicalWidth(proofLen) + proofLen;
        for (uint64_t i = 0; i <= nActions; i++) slots.emplace_back(type, at + i * V7_SIGNATURE);
    }
    ASSERT_EQ(slots.size(), 2u + 1 + 3 + 2);

    for (const auto& [type, at] : slots) {
        const std::string slot = "type " + std::to_string(type) + " at " + std::to_string(at);
        {
            Wire w = base;
            const Bytes& auth = w.Get(AUTHS, type).payload;
            ASSERT_EQ(auth[at], 0x01) << slot;
            ASSERT_EQ(auth[at + 1], 0x00) << slot;
        }
        for (const Bytes& info : std::vector<Bytes>{{0x00}, {0x01, 0x01}, {0x01, 0x02}, {0x01, 0xff}, {0x02, 0x00, 0x00}}) {
            Wire w = base;
            Bytes& auth = w.Get(AUTHS, type).payload;
            Bytes edited(auth.begin(), auth.begin() + at);
            edited.insert(edited.end(), info.begin(), info.end());
            edited.insert(edited.end(), auth.begin() + at + 2, auth.end());
            auth = edited;
            ExpectParseError(w.Encode(), slot + " sighashInfo " + HexStr(info));
        }
    }
}

// case-27 (tab:input-caps): tx_in_count and pq_in_count of 50,000, 50,001, 65,536 and
// 65,537, and pq_out_count of 47,619 and 47,620, followed by nothing. Zakura's native
// decoder caps the lists at 50,000 inputs and 47,619 PQ outputs ([Zcodec]:503-513); Common
// caps each input list at 65,536 (v7/mod.rs:39). No valid transaction reaches either cap
// within 2,000,000 bytes, so every row is a parse error, and Common refuses 65,537 before
// reading any entry.
TEST_F(NU8Vectors, InputCapsTable) {
    const Wire base = Wire::Decode(PqTx());
    auto truncated = [&](int list, uint64_t count) {
        Bytes payload;
        if (list >= 1) PutCompact(payload, 0); // tx_in_count
        if (list >= 2) PutCompact(payload, 0); // tx_out_count
        if (list >= 3) PutCompact(payload, 0); // pq_in_count
        PutCompact(payload, count);
        Wire w = base;
        w.Get(EFFECTS, 0).payload = payload;
        w.maps[AUTHS].clear();
        return w.Encode();
    };
    // List 0 is tx_in_count, 2 is pq_in_count and 3 is pq_out_count.
    for (int list : {0, 2}) {
        for (uint64_t count : {50000, 50001, 65536}) {
            ExpectParseError(truncated(list, count), "list " + std::to_string(list) + " " + std::to_string(count));
        }
        ExpectParseError(truncated(list, 65537), "list " + std::to_string(list) + " 65537", "more than 65,536 entries");
    }
    for (uint64_t count : {47619, 47620}) {
        ExpectParseError(truncated(3, count), "pq_out_count " + std::to_string(count));
    }
}

// case-28 (tab:pq-counts, catalog TEST-031): the PQ counts are always encoded, and
// lock_time is encoded exactly when there is a legacy or PQ input ([Zv7pq]:150, :182).
// (a) A legacy-only bundle that omits the 00 00 PQ counts, (b) an outputs-only bundle
// followed by a lock_time, and (c) a bundle with inputs and no lock_time are parse
// errors. (d) Each of the 16 presence rows of (tx_in, tx_out, pq_in, pq_out) decodes
// unless every count is 0; consensus rejects the rows without inputs or outputs
// (NoInputs, NoOutputs, rules-1).
TEST_F(NU8Vectors, PqCountsTable) {
    const Wire legacy = Wire::Decode(LegacyTx());
    {
        Wire w = legacy;
        Bytes& p = w.Get(EFFECTS, 0).payload;
        // Drop the two zero counts before the 4-byte lock_time.
        p.erase(p.end() - 6, p.end() - 4);
        ExpectParseError(w.Encode(), "(a)");
    }
    {
        Wire w = Wire::Decode(CoinbaseTx());
        Bytes& p = w.Get(EFFECTS, 0).payload;
        PutLE(p, 0, 4);
        ExpectParseError(w.Encode(), "(b)", "trailing bytes");
    }
    {
        Wire w = legacy;
        Bytes& p = w.Get(EFFECTS, 0).payload;
        p.resize(p.size() - 4);
        ExpectParseError(w.Encode(), "(c)");
    }

    // (d) The 16 presence rows, built by Common's from-parts constructor.
    for (int mask = 0; mask < 16; mask++) {
        const bool txIn = mask & 1, txOut = mask & 2, pqIn = mask & 4, pqOut = mask & 8;
        auto builder = v7_test::new_builder();
        builder->set_header(NU8_BRANCH_ID, 0);
        uint64_t spent = 0, created = 0;
        if (txIn) {
            builder->add_legacy_input(Filled(1), 0, Slice(PushOf20(0x5a)), SEQUENCE_FINAL, 100000);
            spent += 100000;
        }
        if (pqIn) {
            builder->add_pq_input(Filled(2), 0, Slice(PushOf20(0x6b)), SEQUENCE_FINAL, 50000);
            spent += 50000;
        }
        if (txOut) {
            builder->add_legacy_output(10000, Slice(ToBytes(P2shOpTrue())));
            created += 10000;
        }
        if (pqOut) {
            builder->add_pq_output(20000, v7_test::pq_commitment(0));
            created += 20000;
        }
        builder->set_fee(spent > created ? spent - created : 0);
        if (spent < created) builder->set_zip233_amount(0);
        auto bytes = builder->build();
        const std::string row = "(d) mask " + std::to_string(mask);
        if (mask == 0) {
            // Nothing to encode: the bundle is omitted, and the transaction has no inputs
            // and no outputs at all.
            ASSERT_TRUE(Wire::Decode(ToBytes(bytes)).Find(EFFECTS, 0) == nullptr) << row;
            continue;
        }
        Wire w = Wire::Decode(ToBytes(bytes));
        const auto t = TransparentEffects::Decode(w.Get(EFFECTS, 0).payload);
        EXPECT_EQ(t.lockTime.has_value(), txIn || pqIn) << row;
        EXPECT_EQ(w.Find(AUTHS, 0) != nullptr, txIn || pqIn) << row;
        ExpectDecodes(ToBytes(bytes), row);
    }
}

// case-41 (tab:pairs): every one of the 65,536 PQ output (format, scheme) pairs. Only
// format 0 with scheme 1 (Bonsai) is defined; every other pair is a parse error ("PQ
// output format and scheme are not defined", Common v7/pq.rs:155-161; Zakura's codec).
// The stage is parse for every undefined pair at H - 1, H and H + 1, because decoding
// does not depend on the height. The defined pair decodes, and consensus rejects it at
// H - 1 (v7 before NU8).
TEST_F(NU8Vectors, PairsTable) {
    const Bytes valid = PqTx();
    Wire base = Wire::Decode(valid);
    const auto effects = TransparentEffects::Decode(base.Get(EFFECTS, 0).payload);
    ASSERT_EQ(effects.pqOutputs.size(), 1u);
    ASSERT_EQ(effects.pqOutputs[0][8], 0x00);
    ASSERT_EQ(effects.pqOutputs[0][9], 0x01);

    size_t decoded = 0;
    for (uint32_t pair = 0; pair < 65536; pair++) {
        Wire w = base;
        auto e = effects;
        e.pqOutputs[0][8] = pair >> 8;
        e.pqOutputs[0][9] = pair & 0xff;
        w.Get(EFFECTS, 0).payload = e.Encode();
        auto parsed = ParseTx(w.Encode());
        if (parsed.tx) {
            decoded++;
            EXPECT_EQ(pair, 0x0001u);
        } else {
            EXPECT_NE(parsed.error.find("not defined"), std::string::npos) << pair << ": " << parsed.error;
        }
    }
    EXPECT_EQ(decoded, 1u);

    auto parsed = ParseTx(valid);
    ASSERT_TRUE(parsed.tx);
    EXPECT_EQ(ConsensusReject(*parsed.tx, H - 1), std::optional<std::string>("bad-tx-v7-before-nu8"));
}

// case-41: the defined pair is valid at H and H + 1 once PQ outputs are (coins-1).
TEST_F(NU8Vectors, PairsTableConsensus) {
    NU8_VECTORS_NEED("coins-1");
    auto parsed = ParseTx(PqTx());
    ASSERT_TRUE(parsed.tx);
    for (int height : {H, H + 1}) {
        EXPECT_EQ(ConsensusReject(*parsed.tx, height), std::nullopt) << height;
    }
}

// case-107 (tab:lockbox-list): the deposit list is a compactSize count and n entries of a
// compactSize lockboxId and an 8-byte value (1 + 9n bytes for small IDs). n = 0, 1 (ID 0)
// and 2 (IDs 0 and 1) decode. Out-of-order IDs, a repeated ID, a zero deposit and a sum
// above blockSubsidy fail Common's bundle-local checks at decode (v7/coinbase.rs:386-397).
TEST_F(NU8Vectors, LockboxListTable) {
    const Bytes valid = CoinbaseTx();
    auto withDeposits = [&](std::vector<std::pair<uint64_t, uint64_t>> deposits) {
        Wire w = Wire::Decode(valid);
        auto c = CoinbaseEffects::Decode(w.Get(EFFECTS, 1).payload);
        c.deposits = deposits;
        w.Get(EFFECTS, 1).payload = c.Encode();
        return std::make_pair(w.Encode(), c.Encode());
    };
    for (size_t n : {0, 1, 2}) {
        std::vector<std::pair<uint64_t, uint64_t>> deposits;
        for (size_t i = 0; i < n; i++) deposits.emplace_back(i, 1000);
        auto [tx, payload] = withDeposits(deposits);
        // blockHeight (4) ‖ blockSubsidy (8) ‖ the list ‖ coinbaseData ‖ nMinerSignals.
        EXPECT_EQ(payload.size(), 4 + 8 + (1 + 9 * n) + (1 + 94) + 1) << n;
        ExpectDecodes(tx, "n = " + std::to_string(n));
    }
    const uint64_t subsidy = 312500000;
    ExpectParseError(withDeposits({{1, 1000}, {0, 1000}}).first, "IDs 1 then 0");
    ExpectParseError(withDeposits({{0, 1000}, {0, 1000}}).first, "ID 0 twice");
    ExpectParseError(withDeposits({{0, 0}}).first, "zero deposit");
    ExpectParseError(withDeposits({{0, subsidy}, {1, 1}}).first, "above the subsidy");
}

// case-107: Boost nu8_coinbase_tests/coinbase_fields_must_match_the_block mines a v7
// coinbase with an ID 2 entry (UnassignedLockbox) and with an ID 1 entry while no stream
// pays FDLDF (V7CoinbaseLockboxMismatch, [Zbchk]).

// ---------------------------------------------------------------------------------------
// Bonsai known answer (scripts-1).

namespace {

Bytes KatDigest()
{
    // The PQ-only vector's first PQ digest, in internal byte order (cases.md case-64).
    return ParseHex("d56f9ddbaf065520e13ed8acb6b23086349264d04d10ce2622025ed7836f111e");
}

bool Verify(const Bytes& pk, const Bytes& message, const Bytes& context, const Bytes& sig)
{
    return v7_test::pq_verify(Slice(pk), Slice(message), Slice(context), Slice(sig));
}

Bytes Ascii(const std::string& s)
{
    return Bytes(s.begin(), s.end());
}

} // namespace

// case-64, case-72 (tab:kat, tab:construction): Common's published Bonsai test key signs
// D under `ZcashT` with deterministic bytes whose SHA-256 is pinned (refresh.md section 1,
// R-4). The signature verifies under `ZcashT` only: not under (a) each old per-network
// context, (b) the empty context, or (c) the context moved into the message. Common #868
// (draft) or a Bonsai version other than 0.4.0-rc.2 would change the bytes.
TEST_F(NU8Vectors, BonsaiKnownAnswer) {
    const Bytes pk = ToBytes(v7_test::kat_public_key());
    EXPECT_EQ(HexStr(pk),
        "c7dafd90b356690c2fc2e5f89bbe5174172acde07a43fca7707acc43382bdc05"
        "806b20424cc28f12");
    const Bytes context = ToBytes(v7_test::pq_signing_context());
    EXPECT_EQ(context, Ascii("ZcashT"));

    const Bytes d = KatDigest();
    const Bytes sig = ToBytes(v7_test::kat_sign(Slice(d), Slice(context)));
    EXPECT_EQ(sig.size(), 7812u);
    EXPECT_EQ(Sha256Hex(sig), "e9fa9596526019b46f4ce631433e0929b805ef011eddc64b6ccb8660e63cfbac");
    // Signing is deterministic.
    EXPECT_EQ(ToBytes(v7_test::kat_sign(Slice(d), Slice(context))), sig);
    EXPECT_TRUE(Verify(pk, d, context, sig));

    // (a) The old per-network contexts `ZCASH/PQ/OUT/{main,test,regtest}` 00 01.
    for (const std::string net : {"main", "test", "regtest"}) {
        Bytes old = Concat(Ascii("ZCASH/PQ/OUT/" + net), {0x00, 0x01});
        EXPECT_FALSE(Verify(pk, d, old, sig)) << net;
    }
    // (b) The empty context.
    EXPECT_FALSE(Verify(pk, d, {}, sig));
    const Bytes emptyContextSig = ToBytes(v7_test::kat_sign(Slice(d), Slice(Bytes{})));
    EXPECT_EQ(Sha256Hex(emptyContextSig), "ba9bc26830ab72fbf42121ccf7f3a471591293ded1edbba022e88a00a013f9e9");
    // (c) The context moved into the message: 00 06 "ZcashT" ‖ D under the empty context.
    EXPECT_FALSE(Verify(pk, Concat(Concat({0x00, 0x06}, context), d), {}, sig));
    // Another digest.
    Bytes other = d;
    other[0] ^= 1;
    EXPECT_FALSE(Verify(pk, other, context, sig));
}

// case-64, case-217: NU8Scripts.PqSpendVerifiesUnderEveryNetworkKind (scripts-1) verifies
// one PQ spend through the check job under Mainnet, Testnet and Regtest parameters.

// ---------------------------------------------------------------------------------------
// Sidecar link tables.

// case-138 (tab:protocol-floor): zcashd-compat's NU8 protocol version is its floor for
// Zakura once NU8 activates. Zakura advertises 170200 on every network
// (zakura-network/src/constants.rs:450-465), so the floor must not exceed 170200 on a
// network where NU8 has an activation height. Mainnet's floor is 170210 (ZIP 280), and
// Mainnet has no NU8 height; Zakura must reach 170210 before one exists.
TEST(NU8VectorsLink, ProtocolFloorTable) {
    constexpr int ZAKURA_ADVERTISED = 170200;
    // Mainnet: floor 170210 and no NU8 height. Zakura must advertise 170210 first.
    SelectParams(CBaseChainParams::MAIN);
    const auto& mainnet = Params().GetConsensus().vUpgrades[Consensus::UPGRADE_NU8];
    EXPECT_EQ(mainnet.nProtocolVersion, 170210);
    EXPECT_EQ(mainnet.nActivationHeight, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    // Testnet (NU8 at 4,726,000) and Regtest (NU8 at -nuparams): Zakura meets the floor,
    // and so does zcashd-compat.
    for (const auto& network : {CBaseChainParams::TESTNET, CBaseChainParams::REGTEST}) {
        SelectParams(network);
        const auto& nu8 = Params().GetConsensus().vUpgrades[Consensus::UPGRADE_NU8];
        EXPECT_EQ(nu8.nProtocolVersion, 170200) << network;
        EXPECT_LE(nu8.nProtocolVersion, ZAKURA_ADVERTISED) << network;
        EXPECT_GE(PROTOCOL_VERSION, nu8.nProtocolVersion) << network;
    }
    SelectParams(CBaseChainParams::MAIN);
}

// case-139 (tab:service-bits): zcashd-compat advertises NODE_NETWORK, and NODE_BLOOM when
// configured, and never bit 24 (v2 upgrade offer), 25 or 26 (full-block push), each of
// which changes how Zakura treats the peer (peer/block_gossip.rs:581).
TEST(NU8VectorsLink, ServiceBitsTable) {
    const uint64_t zakuraBits = (uint64_t(1) << 24) | (uint64_t(1) << 25) | (uint64_t(1) << 26);
    EXPECT_EQ(nLocalServices & NODE_NETWORK, uint64_t(NODE_NETWORK));
    EXPECT_EQ(nLocalServices & zakuraBits, 0u);
    EXPECT_EQ(uint64_t(NODE_BLOOM) & zakuraBits, 0u);
    EXPECT_EQ((nLocalServices | NODE_BLOOM) & zakuraBits, 0u);
}

// case-139: Boost nu8_link_tests/sidecar_keeps_its_treatment_whatever_zakura_advertises
// sends the sidecar's `version` with bits 24, 25 and 26, where the P2P test helpers live.

// ---------------------------------------------------------------------------------------
// Small stacks.

namespace {

/** Runs `job` on a new thread with a stack of `stackSize` bytes, and waits for it. */
void RunOnStack(size_t stackSize, std::function<void()> job)
{
    pthread_attr_t attr;
    ASSERT_EQ(pthread_attr_init(&attr), 0);
    ASSERT_EQ(pthread_attr_setstacksize(&attr, stackSize), 0);
    pthread_t thread;
    auto run = [](void* arg) -> void* {
        (*static_cast<std::function<void()>*>(arg))();
        return nullptr;
    };
    ASSERT_EQ(pthread_create(&thread, &attr, run, &job), 0);
    ASSERT_EQ(pthread_join(thread, nullptr), 0);
    pthread_attr_destroy(&attr);
}

} // namespace

// case-179 (tab:small-stack): decoding, re-encoding and digesting each [TV] vector and B3
// does not overflow a 256 KiB stack. The script-check threads use the default stack;
// 256 KiB is below it. The script and Bonsai jobs join this table with scripts-1.
TEST_F(NU8Vectors, SmallStackDecode) {
    std::vector<Bytes> inputs{ShieldedTx(), CoinbaseTx()};
    for (const auto& v : PqVectors()) inputs.push_back(v.tx);
    for (const auto& tx : inputs) {
        std::optional<std::string> txid;
        RunOnStack(256 * 1024, [&]() {
            auto parsed = ParseTx(tx);
            if (parsed.tx) {
                txid = parsed.tx->GetHash().GetHex();
            }
        });
        EXPECT_TRUE(txid.has_value());
    }
}

// case-179: NU8Scripts.ChecksRunOnSmallThreadStacks (scripts-1) runs the script jobs (v7
// legacy CHECKMULTISIG with 20 keys, Bonsai verify, PQ bodies at the limits) on a 256 KiB
// stack.
