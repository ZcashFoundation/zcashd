// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

// The exports of libzcashd_nu8diff.so (nu8diff.h). Each export calls the same check that
// zcashd-compat runs on a block or a mempool transaction; none reimplements a rule.

#include "fuzzing/nu8diff/nu8diff.h"
#include "fuzzing/nu8diff/nu8diff_testing.h"

#include "arith_uint256.h"
#include "chain.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "crypto/common.h"
#include "crypto/sha256.h"
#include "fs.h"
#include "key.h"
#include "main.h"
#include "policy/policy.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "proof_verifier.h"
#include "script/interpreter.h"
#include "script/sigcache.h"
#include "serialize.h"
#include "streams.h"
#include "streams_rust.h"
#include "sync.h"
#include "txdb.h"
#include "undo.h"
#include "util/system.h"
#include "version.h"
#include "zcash/History.hpp"
#include "zip317.h"

#include <rust/bridge.h>
#include <rust/ffi_guard.h>
#include <rust/history.h>
#include <rust/init.h>
#include <rust/transaction.h>

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

static_assert(int{NU8DIFF_UPGRADE_OVERWINTER} == int{Consensus::UPGRADE_OVERWINTER});
static_assert(int{NU8DIFF_UPGRADE_NU5} == int{Consensus::UPGRADE_NU5});
static_assert(int{NU8DIFF_UPGRADE_NU7} == int{Consensus::UPGRADE_NU7});
static_assert(int{NU8DIFF_UPGRADE_NU8} == int{Consensus::UPGRADE_NU8});
static_assert(int{NU8DIFF_UPGRADE_COUNT} == int{Consensus::UPGRADE_NU8} + 1);
static_assert(NU8DIFF_HEIGHT_NEVER == Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);

namespace {

bool g_processStarted = false;
bool g_initialized = false;
/** Each network's default activation heights, captured before the first override. */
std::map<std::string, std::array<int, NU8DIFF_UPGRADE_COUNT>> g_defaultHeights;

/** A failure that ends an export with a stage. */
struct Stop {
    int32_t stage;
    std::string reason;
};

void CopyReason(char (&dst)[NU8DIFF_REASON_SIZE], const char* msg) noexcept
{
    if (msg == nullptr) {
        dst[0] = '\0';
        return;
    }
    const char* end = static_cast<const char*>(std::memchr(msg, '\0', sizeof(dst) - 1));
    size_t n = end != nullptr ? static_cast<size_t>(end - msg) : sizeof(dst) - 1;
    if (n > 0) {
        std::memcpy(dst, msg, n);
    }
    dst[n] = '\0';
}

void CopyReason(char (&dst)[NU8DIFF_REASON_SIZE], const std::string& reason) noexcept
{
    size_t n = std::min(reason.size(), sizeof(dst) - 1);
    if (n > 0) {
        std::memcpy(dst, reason.data(), n);
    }
    dst[n] = '\0';
}

bool MentionsRustPanic(const char* what) noexcept
{
    return what != nullptr && std::strstr(what, RUST_PANIC_PREFIX) != nullptr;
}

bool MentionsRustPanic(const std::string& what) noexcept
{
    return what.find(RUST_PANIC_PREFIX) != std::string::npos;
}

/**
 * Runs `body` for an export whose result is `out`: zeroes `out`, checks that the library
 * is initialized, and turns every exception into a stage without allocating in the catch
 * path. Never throws.
 */
template <typename Out, typename Body>
int32_t RunExport(Out* out, Body&& body, bool needsInit = true) noexcept
{
    if (out == nullptr) {
        return NU8DIFF_STAGE_BAD_ARGUMENT;
    }
    std::memset(out, 0, sizeof(*out));
    try {
        if (needsInit && !g_initialized) {
            out->stage = NU8DIFF_STAGE_BAD_ARGUMENT;
            CopyReason(out->reason, "nu8diff_init has not been called");
            return out->stage;
        }
        body(*out);
        out->stage = NU8DIFF_STAGE_OK;
        return out->stage;
    } catch (const Stop& stop) {
        out->stage = stop.stage;
        CopyReason(out->reason, stop.reason);
    } catch (const RustPanicError& e) {
        out->stage = NU8DIFF_STAGE_FATAL;
        CopyReason(out->reason, e.what());
    } catch (const rust::Error& e) {
        out->stage = IsRustPanic(e) ? NU8DIFF_STAGE_FATAL : NU8DIFF_STAGE_BRIDGE;
        CopyReason(out->reason, e.what());
    } catch (const std::exception& e) {
        // A bundle parse error reaches C++ as std::ios_base::failure, with the Rust
        // message, a caught panic included, inside.
        out->stage = MentionsRustPanic(e.what()) ? NU8DIFF_STAGE_FATAL : NU8DIFF_STAGE_EXCEPTION;
        CopyReason(out->reason, e.what());
    } catch (...) {
        out->stage = NU8DIFF_STAGE_EXCEPTION;
        CopyReason(out->reason, "unknown exception");
    }
    return out->stage;
}

/** Throws the stage of a rejecting `state`. A caught Rust panic that a check mapped to
 *  `CValidationState::Error` (MapRustPanicToError) becomes `NU8DIFF_STAGE_FATAL`. */
[[noreturn]] void ThrowState(int32_t stage, const CValidationState& state, nu8diff_verdict& out)
{
    int dos = 0;
    state.IsInvalid(dos);
    out.dos = dos;
    out.reject_code = state.GetRejectCode();
    std::string reason = state.GetRejectReason();
    if (state.IsError() && MentionsRustPanic(reason)) {
        stage = NU8DIFF_STAGE_FATAL;
    }
    throw Stop{stage, reason};
}

void RequireBytes(const uint8_t* bytes, size_t len)
{
    if (bytes == nullptr && len != 0) {
        throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "null input with a nonzero length"};
    }
}

/** Validates `(bytes, len)` and normalizes empty buffers to a non-null dummy byte so
 *  neither `std::memcpy`, `CDataStream`, nor Rust `slice::from_raw_parts` sees `nullptr`. */
const uint8_t* NonNullBytes(const uint8_t* bytes, size_t len)
{
    RequireBytes(bytes, len);
    static const uint8_t empty = 0;
    return len == 0 ? &empty : bytes;
}

/** Deserializes `T` from exactly `len` bytes, or throws a parse stage. */
template <typename T>
T ParseExact(const uint8_t* bytes, size_t len)
{
    const char* begin = reinterpret_cast<const char*>(NonNullBytes(bytes, len));
    CDataStream ss(begin, begin + len, SER_NETWORK, PROTOCOL_VERSION);
    T value;
    try {
        ss >> value;
    } catch (const std::exception& e) {
        if (MentionsRustPanic(e.what())) {
            throw Stop{NU8DIFF_STAGE_FATAL, e.what()};
        }
        throw Stop{NU8DIFF_STAGE_PARSE, std::string("parse: ") + e.what()};
    }
    if (!ss.empty()) {
        throw Stop{NU8DIFF_STAGE_PARSE, strprintf("parse: %d trailing bytes", ss.size())};
    }
    return value;
}

/** Fills the transaction fields of `out` from `tx`. */
void FillTx(const CTransaction& tx, nu8diff_verdict& out)
{
    std::memcpy(out.txid, tx.GetHash().begin(), 32);
    std::memcpy(out.auth_digest, tx.GetAuthDigest().begin(), 32);
    const WTxId& wtxid = tx.GetWTxId();
    std::memcpy(out.wtxid, wtxid.hash.begin(), 32);
    std::memcpy(out.wtxid + 32, wtxid.authDigest.begin(), 32);
    out.version = tx.nVersion;
    out.version_group_id = tx.nVersionGroupId;
    out.size = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
    out.is_coinbase = tx.IsCoinBase() ? 1 : 0;
    out.legacy_inputs = tx.vin.size();
    out.legacy_outputs = tx.vout.size();
    if (tx.IsV7()) {
        const auto& shape = tx.GetV7().GetShape();
        out.pq_inputs = shape.pq_inputs.size();
        out.pq_outputs = shape.pq_outputs.size();
    }
}

CTransaction ParseTx(const uint8_t* bytes, size_t len, nu8diff_verdict& out)
{
    CTransaction tx = ParseExact<CTransaction>(bytes, len);
    FillTx(tx, out);
    return tx;
}

bool NotInitialBlockDownload(const Consensus::Params&) { return false; }

/** zcashd asserts that a height is not negative (NetworkUpgradeState). */
void RequireHeight(int32_t height)
{
    if (height < 0) {
        throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "negative height"};
    }
}

/** One entry of a coin list (nu8diff.h). */
struct Coin {
    uint256 txid;
    uint32_t index;
    uint8_t kind;
    bool isCoinbase;
    uint32_t height;
    CAmount value;
    std::vector<unsigned char> script;
};

/** Reads little-endian fields from caller bytes, and throws a bad-argument stage when
 *  they run out. */
class Reader
{
    const uint8_t* p;
    size_t left;

public:
    Reader(const uint8_t* bytes, size_t len) : p(NonNullBytes(bytes, len)), left(len) {}

    size_t Left() const { return left; }

    const uint8_t* Take(size_t n)
    {
        if (n > left) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "coin list ends early"};
        }
        const uint8_t* r = p;
        p += n;
        left -= n;
        return r;
    }

    uint8_t U8() { return *Take(1); }
    uint32_t U32() { return ReadLE32(Take(4)); }
    uint64_t U64() { return ReadLE64(Take(8)); }
};

std::vector<Coin> ParseCoins(const uint8_t* bytes, size_t len)
{
    Reader r(bytes, len);
    std::vector<Coin> coins;
    if (len == 0) {
        return coins;
    }
    uint32_t count = r.U32();
    for (uint32_t i = 0; i < count; i++) {
        Coin c;
        std::memcpy(c.txid.begin(), r.Take(32), 32);
        c.index = r.U32();
        c.kind = r.U8();
        c.isCoinbase = r.U8() != 0;
        c.height = r.U32();
        c.value = static_cast<CAmount>(r.U64());
        uint32_t scriptLen = r.U32();
        const uint8_t* script = r.Take(scriptLen);
        c.script.assign(script, script + scriptLen);
        // A node never holds such a coin, and CCoins cannot store it: -1 is the null
        // output, and the compressed amount and VARINT height do not round-trip.
        if (!MoneyRange(c.value)) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "coin value out of range"};
        }
        if (c.height > uint32_t(std::numeric_limits<int32_t>::max())) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "coin height out of range"};
        }
        if (c.kind != NU8DIFF_COIN_LEGACY && c.kind != NU8DIFF_COIN_PQ) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, strprintf("unknown coin kind %d", c.kind)};
        }
        coins.push_back(std::move(c));
    }
    if (r.Left() != 0) {
        throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "trailing bytes after the coin list"};
    }
    return coins;
}

/** Writes `coins` into `view`, one `CCoins` per txid. */
void AddCoins(CCoinsViewCache& view, const std::vector<Coin>& coins)
{
    // Cap total allocated vout slots across all txids to bound memory against sparse indices.
    constexpr size_t MAX_TOTAL_SLOTS = MAX_TX_SIZE_AFTER_SAPLING / 9;
    size_t totalSlots = 0;
    struct CoinGroup {
        CCoins entry;
        uint32_t legacyEnd = 0;
        std::optional<uint32_t> firstPq;
    };
    std::map<uint256, CoinGroup> byTxid;
    for (const Coin& c : coins) {
        auto [it, inserted] = byTxid.try_emplace(c.txid);
        auto& [entry, legacyEnd, firstPq] = it->second;
        if (inserted) {
            entry.fCoinBase = c.isCoinbase;
            entry.nHeight = c.height;
        } else if (entry.fCoinBase != c.isCoinbase || entry.nHeight != static_cast<int>(c.height)) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "coins of one txid differ in height or coinbase flag"};
        }
        // No transaction within the size limit has this many outputs.
        if (c.index >= MAX_TOTAL_SLOTS) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "coin index out of range"};
        }
        if (entry.vout.size() <= c.index) {
            size_t needed = static_cast<size_t>(c.index) + 1 - entry.vout.size();
            if (needed > MAX_TOTAL_SLOTS - totalSlots) {
                throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "total coin slots out of range"};
            }
            totalSlots += needed;
            entry.vout.resize(static_cast<size_t>(c.index) + 1);
        }
        if (!entry.vout[c.index].IsNull()) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "duplicate coin"};
        }
        if (c.kind == NU8DIFF_COIN_PQ) {
            firstPq = std::min(firstPq.value_or(c.index), c.index);
        } else {
            legacyEnd = std::max(legacyEnd, c.index + 1);
        }
        entry.vout[c.index] = CTxOut(c.value, CScript(c.script.begin(), c.script.end()));
    }
    for (auto& [txid, group] : byTxid) {
        auto& [entry, legacyEnd, firstPq] = group;
        if (firstPq) {
            if (legacyEnd > *firstPq) {
                throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "legacy coin index follows a PQ coin index"};
            }
            entry.nVersion = V7_TX_VERSION;
        }
        entry.nLegacyOutputs = firstPq.value_or(entry.vout.size());
        CCoinsModifier modifier = view.ModifyCoins(txid);
        *modifier = std::move(entry);
    }
}

void AppendLE32(std::vector<uint8_t>& out, uint32_t v)
{
    uint8_t b[4];
    WriteLE32(b, v);
    out.insert(out.end(), b, b + 4);
}

void AppendLE64(std::vector<uint8_t>& out, uint64_t v)
{
    uint8_t b[8];
    WriteLE64(b, v);
    out.insert(out.end(), b, b + 8);
}

/** Appends the available outputs of `coins` to a coin list body. */
uint32_t AppendCoins(std::vector<uint8_t>& out, const uint256& txid, const CCoins& coins)
{
    uint32_t added = 0;
    for (uint32_t i = 0; i < coins.vout.size(); i++) {
        if (!coins.IsAvailable(i)) {
            continue;
        }
        const CTxOut& txout = coins.vout[i];
        out.insert(out.end(), txid.begin(), txid.end());
        AppendLE32(out, i);
        out.push_back(coins.IsPqCoin(i) ? NU8DIFF_COIN_PQ : NU8DIFF_COIN_LEGACY);
        out.push_back(coins.fCoinBase ? 1 : 0);
        AppendLE32(out, coins.nHeight);
        AppendLE64(out, static_cast<uint64_t>(txout.nValue));
        AppendLE32(out, txout.scriptPubKey.size());
        out.insert(out.end(), txout.scriptPubKey.begin(), txout.scriptPubKey.end());
        added++;
    }
    return added;
}

/** A block index entry at `height - 1`, registered in `mapBlockIndex` while it lives, so
 *  that `GetSpendHeight` of a view whose best block is `Hash()` returns `height`. */
class SpendHeight
{
    uint256 hash;
    CBlockIndex index;

public:
    explicit SpendHeight(int height)
    {
        if (height < 1) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "the spend height must be at least 1"};
        }
        CSHA256().Write(reinterpret_cast<const unsigned char*>("nu8diff spend height"), 20)
            .Write(reinterpret_cast<const unsigned char*>(&height), sizeof(height))
            .Finalize(hash.begin());
        index.nHeight = height - 1;
        LOCK(cs_main);
        auto [it, inserted] = mapBlockIndex.emplace(hash, &index);
        assert(inserted);
        index.phashBlock = &it->first;
    }
    ~SpendHeight()
    {
        LOCK(cs_main);
        mapBlockIndex.erase(hash);
    }
    SpendHeight(const SpendHeight&) = delete;
    SpendHeight& operator=(const SpendHeight&) = delete;

    const uint256& Hash() const { return hash; }
};

/** An in-memory coins database that can read every coin back. */
class CoinsDB : public CCoinsViewDB
{
public:
    CoinsDB() : CCoinsViewDB(1 << 20, true, true) {}

    /** Every available output in the database, as a coin list sorted by txid and index. */
    std::vector<uint8_t> Report() const
    {
        std::unique_ptr<CDBIterator> cursor(const_cast<CDBWrapper&>(db).NewIterator());
        cursor->Seek('c');
        std::vector<uint8_t> body;
        uint32_t count = 0;
        for (; cursor->Valid(); cursor->Next()) {
            std::pair<char, uint256> key;
            if (!cursor->GetKey(key) || key.first != 'c') {
                break;
            }
            CCoins coins;
            if (!cursor->GetValue(coins)) {
                throw Stop{NU8DIFF_STAGE_EXCEPTION, "unreadable coins entry " + key.second.GetHex()};
            }
            count += AppendCoins(body, key.second, coins);
        }
        std::vector<uint8_t> out;
        AppendLE32(out, count);
        out.insert(out.end(), body.begin(), body.end());
        return out;
    }
};

/** Removes the temporary data directory created by `StartProcess` at exit. Declared
 *  before `g_coins` so `g_coins` is destroyed first. */
struct TempDataDir {
    fs::path path;
    ~TempDataDir()
    {
        if (!path.empty()) {
            boost::system::error_code ec;
            fs::remove_all(path, ec);
        }
    }
};
TempDataDir g_tempDataDir;

/** The coins state of the coins exports. */
struct CoinsState {
    std::unique_ptr<CoinsDB> db;
    struct Applied {
        CTransaction tx;
        int height;
        std::vector<unsigned char> undo;
    };
    std::vector<Applied> applied;
    std::vector<uint8_t> report;
};
CoinsState g_coins;

void FlushCoins(CCoinsViewCache& cache)
{
    if (!cache.Flush()) {
        throw Stop{NU8DIFF_STAGE_EXCEPTION, "coins flush failed"};
    }
}

/** Reads every coin back from `g_coins.db` and populates `out`. */
void ReportCoins(nu8diff_coins_result& out)
{
    g_coins.report = g_coins.db->Report();
    out.coins = g_coins.report.data();
    out.coins_len = g_coins.report.size();
    out.undo_depth = g_coins.applied.size();
}

void RequireCoinsDB()
{
    if (!g_coins.db) {
        throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "nu8diff_coins_reset has not been called"};
    }
}

/** Starts the process state once, as `zcashd`'s `main` and `AppInit2` do. Each step
 *  runs at most once, so a retry after a failed step never repeats `ECC_Start`, which
 *  asserts. */
void StartProcess()
{
    if (g_processStarted) {
        return;
    }
    // The coins exports open an in-memory database, whose constructor still creates the
    // data directory. Keep it out of the user's ~/.zcash, in a directory of its own.
    static bool dataDirSet = false;
    if (!dataDirSet && !mapArgs.count("-datadir")) {
        std::string tmpl = (fs::temp_directory_path() / "zcashd-nu8diff-XXXXXX").string();
        if (mkdtemp(tmpl.data()) == nullptr) {
            throw Stop{NU8DIFF_STAGE_EXCEPTION, "mkdtemp failed for " + tmpl};
        }
        g_tempDataDir.path = tmpl;
        mapArgs["-datadir"] = tmpl;
        ClearDatadirCache();
    }
    dataDirSet = true;
    static bool sodiumStarted = false;
    if (!sodiumStarted) {
        if (sodium_init() == -1) {
            throw Stop{NU8DIFF_STAGE_EXCEPTION, "sodium_init failed"};
        }
        sodiumStarted = true;
    }
    static bool eccStarted = false;
    if (!eccStarted) {
        eccStarted = true;
        ECC_Start();
    }
    static bool cachesStarted = false;
    if (!cachesStarted) {
        cachesStarted = true;
        InitSignatureCache(DEFAULT_MAX_SIG_CACHE_SIZE * ((size_t)1 << 20));
        bundlecache::init(DEFAULT_MAX_SIG_CACHE_SIZE * ((size_t)1 << 20));
    }
    static bool paramsStarted = false;
    if (!paramsStarted) {
        paramsStarted = true;
        init::zksnark_params(rust::String(), false);
    }
    g_processStarted = true;
}

std::string ChainName(uint32_t network)
{
    switch (network) {
    case NU8DIFF_NETWORK_MAINNET:
        return CBaseChainParams::MAIN;
    case NU8DIFF_NETWORK_TESTNET:
        return CBaseChainParams::TESTNET;
    case NU8DIFF_NETWORK_REGTEST:
        return CBaseChainParams::REGTEST;
    default:
        throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, strprintf("unknown network %d", network)};
    }
}

void SetHeight(const std::string& chain, Consensus::UpgradeIndex idx, int height)
{
    if (chain == CBaseChainParams::REGTEST) {
        UpdateNetworkUpgradeParameters(idx, height);
    } else if (chain == CBaseChainParams::TESTNET) {
        UpdateTestnetNetworkUpgradeParametersForTesting(idx, height);
    }
}

/** A Rust slice over caller bytes. */
rust::Slice<const uint8_t> Slice(const uint8_t* bytes, size_t len)
{
    static const uint8_t empty = 0;
    return {len == 0 ? &empty : bytes, len};
}

/** A stream over the bytes of `r` that remain. */
RustDataStream StreamOf(Reader& r)
{
    size_t n = r.Left();
    const char* begin = reinterpret_cast<const char*>(Slice(r.Take(n), n).data());
    return RustDataStream(begin, begin + n, SER_NETWORK, PROTOCOL_VERSION);
}

/** Reads `N` bytes, padding with zeroes when the input ends first. */
template <size_t N>
std::array<uint8_t, N> Padded(Reader& r)
{
    std::array<uint8_t, N> a{};
    size_t n = std::min(N, r.Left());
    if (n > 0) {
        std::memcpy(a.data(), r.Take(n), n);
    }
    return a;
}

uint32_t PaddedU32(Reader& r)
{
    auto a = Padded<4>(r);
    return ReadLE32(a.data());
}

/** The history tree nodes of an `mmr::append` or `mmr::remove` input. */
struct HistoryInput {
    uint32_t branch;
    uint32_t tLen;
    std::vector<uint32_t> indices;
    std::vector<HistoryEntry> entries;
};

HistoryInput ReadHistoryInput(Reader& r)
{
    HistoryInput in;
    in.branch = PaddedU32(r);
    in.tLen = PaddedU32(r);
    uint8_t count = Padded<1>(r)[0];
    for (uint8_t i = 0; i < count; i++) {
        in.indices.push_back(PaddedU32(r));
        in.entries.push_back(Padded<ENTRY_SERIALIZED_LENGTH>(r));
    }
    return in;
}

rust::Box<v7::Tx> ParseV7(Reader& r)
{
    // As CTransaction does, read the header and the version group ID; Common's v7::parse
    // reads the rest (src/primitives/v7_data.h).
    uint32_t header = PaddedU32(r);
    PaddedU32(r);
    RustDataStream ss = StreamOf(r);
    return v7::parse(header, *ToRustStream(ss));
}

/** Calls one bridge entry point; returns normally when it returned without error. */
void CallBridge(uint32_t entry, Reader& r)
{
    switch (entry) {
    case NU8DIFF_BRIDGE_MMR_HASH_NODE: {
        uint32_t branch = PaddedU32(r);
        mmr::hash_node(branch, Padded<NODE_SERIALIZED_LENGTH>(r));
        return;
    }
    case NU8DIFF_BRIDGE_MMR_APPEND: {
        HistoryInput in = ReadHistoryInput(r);
        HistoryNode node = Padded<NODE_SERIALIZED_LENGTH>(r);
        std::array<HistoryNode, 32> buf{};
        mmr::append(
            in.branch, in.tLen,
            {in.indices.data(), in.indices.size()},
            {in.entries.data(), in.entries.size()},
            node, {buf.data(), buf.size()});
        return;
    }
    case NU8DIFF_BRIDGE_MMR_REMOVE: {
        HistoryInput in = ReadHistoryInput(r);
        uint32_t peaks = PaddedU32(r);
        mmr::remove(
            in.branch, in.tLen,
            {in.indices.data(), in.indices.size()},
            {in.entries.data(), in.entries.size()},
            peaks);
        return;
    }
    case NU8DIFF_BRIDGE_TRANSACTION_DIGESTS: {
        size_t n = r.Left();
        const uint8_t* bytes = Slice(r.Take(n), n).data();
        uint256 txid, authDigest;
        uint8_t status = zcash_transaction_digests(bytes, n, txid.begin(), authDigest.begin());
        if (status == ZCASH_TX_DIGESTS_PANICKED) {
            throw RustPanicError("Rust panic in zcash_transaction_digests");
        } else if (status != ZCASH_TX_DIGESTS_OK) {
            throw Stop{NU8DIFF_STAGE_BRIDGE, "zcash_transaction_digests: invalid transaction"};
        }
        return;
    }
    case NU8DIFF_BRIDGE_SAPLING_PARSE_V4_SPEND: {
        size_t n = r.Left();
        sapling::parse_v4_spend(Slice(r.Take(n), n));
        return;
    }
    case NU8DIFF_BRIDGE_SAPLING_PARSE_V4_OUTPUT: {
        size_t n = r.Left();
        sapling::parse_v4_output(Slice(r.Take(n), n));
        return;
    }
    case NU8DIFF_BRIDGE_SAPLING_PARSE_V4_COMPONENTS: {
        bool hasSapling = Padded<1>(r)[0] != 0;
        RustDataStream ss = StreamOf(r);
        sapling::parse_v4_components(*ToRustStream(ss), hasSapling);
        return;
    }
    case NU8DIFF_BRIDGE_SAPLING_PARSE_V5_BUNDLE: {
        RustDataStream ss = StreamOf(r);
        sapling::parse_v5_bundle(*ToRustStream(ss));
        return;
    }
    case NU8DIFF_BRIDGE_ORCHARD_PARSE_BUNDLE: {
        uint32_t branch = PaddedU32(r);
        RustDataStream ss = StreamOf(r);
        orchard_bundle::parse(*ToRustStream(ss), branch, orchard::BundleFormat::V5);
        return;
    }
    case NU8DIFF_BRIDGE_SAPLING_CHECK_BUNDLE: {
        auto sighash = Padded<32>(r);
        RustDataStream ss = StreamOf(r);
        auto bundle = sapling::parse_v5_bundle(*ToRustStream(ss));
        auto validator = sapling::init_batch_validator(false);
        if (validator->check_bundle(std::move(bundle), sighash)) {
            validator->validate();
        }
        return;
    }
    case NU8DIFF_BRIDGE_ORCHARD_ADD_BUNDLE: {
        uint32_t branch = PaddedU32(r);
        auto sighash = Padded<32>(r);
        RustDataStream ss = StreamOf(r);
        auto bundle = orchard_bundle::parse(*ToRustStream(ss), branch, orchard::BundleFormat::V5);
        auto validator = orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3);
        validator->add_bundle(std::move(bundle), sighash);
        validator->validate();
        return;
    }
    case NU8DIFF_BRIDGE_V7_PARSE:
        ParseV7(r);
        return;
    case NU8DIFF_BRIDGE_V7_WRITE: {
        auto tx = ParseV7(r);
        RustDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        tx->write(*ToRustStream(ss));
        return;
    }
    case NU8DIFF_BRIDGE_V7_BOX_CLONE:
        ParseV7(r)->box_clone();
        return;
    case NU8DIFF_BRIDGE_V7_SHAPE:
        ParseV7(r)->shape();
        return;
    case NU8DIFF_BRIDGE_V7_SAPLING_BUNDLE:
        ParseV7(r)->sapling_bundle();
        return;
    case NU8DIFF_BRIDGE_V7_ORCHARD_BUNDLE:
        ParseV7(r)->orchard_bundle();
        return;
    case NU8DIFF_BRIDGE_V7_IRONWOOD_BUNDLE:
        ParseV7(r)->ironwood_bundle();
        return;
    case NU8DIFF_BRIDGE_V7_CHECK_RULES:
        ParseV7(r)->check_rules();
        return;
    case NU8DIFF_BRIDGE_V7_PQ_SIGOPS:
        v7::pq_sigops(*ParseV7(r), Slice(nullptr, 0));
        return;
    case NU8DIFF_BRIDGE_V7_PRECOMPUTE:
        v7::precompute(*ParseV7(r), Slice(nullptr, 0), Slice(nullptr, 0));
        return;
    case NU8DIFF_BRIDGE_V7_VERIFY_LEGACY_INPUT: {
        auto tx = ParseV7(r);
        auto pre = v7::precompute(*tx, Slice(nullptr, 0), Slice(nullptr, 0));
        pre->verify_legacy_input(0, Slice(nullptr, 0), Slice(nullptr, 0), 0, true);
        return;
    }
    case NU8DIFF_BRIDGE_V7_VERIFY_PQ_INPUT: {
        auto tx = ParseV7(r);
        v7::precompute(*tx, Slice(nullptr, 0), Slice(nullptr, 0))->verify_pq_input(0);
        return;
    }
    case NU8DIFF_BRIDGE_V7_SAPLING_CHECK_BUNDLE_DIGESTS: {
        auto tx = ParseV7(r);
        auto pre = v7::precompute(*tx, Slice(nullptr, 0), Slice(nullptr, 0));
        sapling::init_batch_validator(false)->check_bundle_digests(tx->sapling_bundle(), *pre);
        return;
    }
    case NU8DIFF_BRIDGE_V7_ORCHARD_ADD_BUNDLE_DIGESTS: {
        auto tx = ParseV7(r);
        auto pre = v7::precompute(*tx, Slice(nullptr, 0), Slice(nullptr, 0));
        orchard::init_batch_validator(false, orchard::OrchardCircuitVersion::PostNu6_3)
            ->add_bundle_digests(tx->orchard_bundle(), *pre, orchard::OrchardValuePool::Orchard);
        return;
    }
    default:
        throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, strprintf("unknown bridge entry %d", entry)};
    }
}

} // namespace

void nu8diff::SkipProcessStartForTesting()
{
    g_processStarted = true;
}

bool nu8diff::SwapUndoForTesting(std::vector<unsigned char>& undo)
{
    if (g_coins.applied.empty()) {
        return false;
    }
    g_coins.applied.back().undo.swap(undo);
    return true;
}

extern "C" {

uint32_t nu8diff_abi_version(void)
{
    return NU8DIFF_ABI_VERSION;
}

int32_t nu8diff_init(uint32_t network, const int32_t* heights)
{
    // nu8diff_init has no result struct; a local one carries the stage.
    struct {
        int32_t stage;
        char reason[NU8DIFF_REASON_SIZE];
    } result;
    return RunExport(&result, [&](auto&) {
        std::string chain = ChainName(network);
        StartProcess();
        g_initialized = false;
        SelectParams(chain);
        const Consensus::Params& consensus = Params().GetConsensus();
        auto [defaults, inserted] = g_defaultHeights.try_emplace(chain);
        if (inserted) {
            for (int idx = Consensus::UPGRADE_OVERWINTER; idx < NU8DIFF_UPGRADE_COUNT; idx++) {
                defaults->second[idx] = consensus.vUpgrades[idx].nActivationHeight;
            }
        }
        std::array<int, NU8DIFF_UPGRADE_COUNT> wanted{};
        for (int idx = Consensus::UPGRADE_OVERWINTER; idx < NU8DIFF_UPGRADE_COUNT; idx++) {
            wanted[idx] = defaults->second[idx];
            if (heights != nullptr && heights[idx] != NU8DIFF_HEIGHT_DEFAULT) {
                if (chain == CBaseChainParams::MAIN) {
                    throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "Mainnet accepts only default heights"};
                }
                if (chain == CBaseChainParams::TESTNET && idx != Consensus::UPGRADE_NU8) {
                    throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "Testnet accepts only NU8 height overrides"};
                }
                if (heights[idx] != NU8DIFF_HEIGHT_NEVER && heights[idx] < 1) {
                    throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, strprintf("bad height for upgrade %d", idx)};
                }
                wanted[idx] = heights[idx];
            }
        }
        // zcashd asserts that each upgrade implies the one before it (for example in
        // ContextualCheckTransaction), so refuse heights out of order before changing any.
        for (int idx = Consensus::UPGRADE_SAPLING; idx < NU8DIFF_UPGRADE_COUNT; idx++) {
            int prev = wanted[idx - 1];
            int cur = wanted[idx];
            if (cur != NU8DIFF_HEIGHT_NEVER && (prev == NU8DIFF_HEIGHT_NEVER || prev > cur)) {
                throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT,
                           strprintf("upgrade %d activates before upgrade %d", idx, idx - 1)};
            }
        }
        for (int idx = Consensus::UPGRADE_OVERWINTER; idx < NU8DIFF_UPGRADE_COUNT; idx++) {
            if (consensus.vUpgrades[idx].nActivationHeight != wanted[idx]) {
                SetHeight(chain, static_cast<Consensus::UpgradeIndex>(idx), wanted[idx]);
            }
        }
        g_initialized = true;
    }, false);
}

int32_t nu8diff_parse_tx(const uint8_t* tx, size_t tx_len, nu8diff_verdict* out)
{
    static std::vector<uint8_t> reserialized;
    return RunExport(out, [&](nu8diff_verdict& v) {
        CTransaction parsed = ParseTx(tx, tx_len, v);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << parsed;
        reserialized.assign(ss.begin(), ss.end());
        v.bytes = reserialized.data();
        v.bytes_len = reserialized.size();
    });
}

int32_t nu8diff_check_tx(
    const uint8_t* tx, size_t tx_len, int32_t height, int32_t is_mined, nu8diff_verdict* out)
{
    return RunExport(out, [&](nu8diff_verdict& v) {
        RequireHeight(height);
        CTransaction parsed = ParseTx(tx, tx_len, v);
        CValidationState state;
        if (!CheckTransactionWithoutProofVerification(parsed, state)) {
            ThrowState(NU8DIFF_STAGE_CONTEXT_FREE, state, v);
        }
        if (!ContextualCheckTransaction(
                parsed, state, Params(), height, is_mined != 0, NotInitialBlockDownload)) {
            ThrowState(NU8DIFF_STAGE_CONTEXTUAL, state, v);
        }
    });
}

int32_t nu8diff_check_inputs(
    const uint8_t* tx, size_t tx_len,
    int32_t height, int64_t mtp,
    const uint8_t* coins, size_t coins_len,
    uint32_t mode,
    nu8diff_verdict* out)
{
    return RunExport(out, [&](nu8diff_verdict& v) {
        if (height < 1) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "the spend height must be at least 1"};
        }
        if (mode != NU8DIFF_MODE_BLOCK && mode != NU8DIFF_MODE_MEMPOOL) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, strprintf("unknown mode %d", mode)};
        }
        CTransaction parsed = ParseTx(tx, tx_len, v);
        std::vector<Coin> spent = ParseCoins(coins, coins_len);
        SpendHeight spendHeight(height);

        if (!IsFinalTx(parsed, height, mtp)) {
            throw Stop{NU8DIFF_STAGE_LOCK_TIME, "bad-txns-nonfinal"};
        }

        CCoinsViewDummy empty;
        CCoinsViewCache view(&empty);
        AddCoins(view, spent);
        view.SetBestBlock(spendHeight.Hash());

        CValidationState state;
        if (parsed.IsCoinBase()) {
            return;
        }
        if (!view.HaveInputs(parsed)) {
            state.Invalid(false, REJECT_INVALID, "bad-txns-inputs-missingorspent");
            ThrowState(NU8DIFF_STAGE_INPUTS, state, v);
        }
        std::vector<CTxOut> allPrevOutputs;
        std::vector<CTxOut> pqPrevOutputs;
        try {
            for (const auto& input : parsed.vin) {
                allPrevOutputs.push_back(view.GetOutputFor(input));
            }
            for (const auto& pqPrevout : parsed.GetPqPrevouts()) {
                pqPrevOutputs.push_back(view.GetOutputFor(pqPrevout));
            }
        } catch (const std::runtime_error&) {
            // AcceptToMemoryPool rejects the same way (src/main.cpp).
            state.DoS(100, false, REJECT_INVALID, "bad-txns-input-value-out-of-range");
            ThrowState(NU8DIFF_STAGE_INPUTS, state, v);
        }
        PrecomputedTransactionData txdata(parsed, allPrevOutputs, pqPrevOutputs);
        const Consensus::Params& consensus = Params().GetConsensus();
        uint32_t branchId = CurrentEpochBranchId(height, consensus);

        if (!Consensus::CheckTxInputs(parsed, state, view, height, consensus)) {
            ThrowState(NU8DIFF_STAGE_INPUTS, state, v);
        }
        // A v7 transaction states its fee as a value pool delta (ZIP 2002).
        v.fee = parsed.IsV7() ? -parsed.GetV7().GetShape().fee_delta
                              : view.GetValueIn(parsed) - parsed.GetValueOut();

        if (mode == NU8DIFF_MODE_BLOCK) {
            unsigned int flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
            if (!ContextualCheckInputs(parsed, state, view, true, flags, true, txdata, consensus, branchId)) {
                ThrowState(NU8DIFF_STAGE_SCRIPTS, state, v);
            }
        } else {
            // AcceptToMemoryPool checks once, with the consensus flags (mempool-1, mp-5).
            if (!ContextualCheckInputs(parsed, state, view, true, MEMPOOL_SCRIPT_VERIFY_FLAGS, true, txdata, consensus, branchId)) {
                ThrowState(NU8DIFF_STAGE_SCRIPTS, state, v);
            }
        }
    });
}

int32_t nu8diff_sigops(
    const uint8_t* tx, size_t tx_len,
    const uint8_t* coins, size_t coins_len,
    nu8diff_verdict* out)
{
    return RunExport(out, [&](nu8diff_verdict& v) {
        CTransaction parsed = ParseTx(tx, tx_len, v);
        std::vector<Coin> spent = ParseCoins(coins, coins_len);
        v.legacy_sigops = GetLegacySigOpCount(parsed);
        if (parsed.fOverwintered && parsed.nVersion >= 7) {
            throw Stop{NU8DIFF_STAGE_UNAVAILABLE, "v7::pq_sigops: scripts-1 wires it to codec-1's V7Data"};
        }
        if (parsed.IsCoinBase()) {
            return;
        }
        CCoinsViewDummy empty;
        CCoinsViewCache view(&empty);
        AddCoins(view, spent);
        if (!view.HaveInputs(parsed)) {
            throw Stop{NU8DIFF_STAGE_INPUTS, "bad-txns-inputs-missingorspent"};
        }
        v.p2sh_sigops = GetP2SHSigOpCount(parsed, view);
    });
}

int32_t nu8diff_coins_reset(const uint8_t* coins, size_t coins_len, nu8diff_coins_result* out)
{
    return RunExport(out, [&](nu8diff_coins_result& r) {
        std::vector<Coin> parsed = ParseCoins(coins, coins_len);
        for (const Coin& c : parsed) {
            if (c.height < 1) {
                throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "coin height must be at least 1 to be undone"};
            }
            if (c.script.size() > MAX_SCRIPT_SIZE) {
                throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "coin script exceeds MAX_SCRIPT_SIZE"};
            }
        }
        auto nextDB = std::make_unique<CoinsDB>();
        CCoinsViewCache cache(nextDB.get());
        AddCoins(cache, parsed);
        FlushCoins(cache);
        std::vector<uint8_t> report = nextDB->Report();
        g_coins.db = std::move(nextDB);
        g_coins.applied.clear();
        g_coins.report = std::move(report);
        r.coins = g_coins.report.data();
        r.coins_len = g_coins.report.size();
        r.undo_depth = 0;
    });
}

int32_t nu8diff_coins_apply(
    const uint8_t* tx, size_t tx_len, int32_t height, nu8diff_coins_result* out)
{
    return RunExport(out, [&](nu8diff_coins_result& r) {
        RequireCoinsDB();
        // Undo data marks the last spent output of a transaction by a nonzero height
        // (ApplyTxInUndo), so a coin at height 0 cannot be undone.
        if (height < 1) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "the height must be at least 1"};
        }
        CTransaction parsed = ParseExact<CTransaction>(tx, tx_len);
        // ConnectBlock only applies transactions that pass the context-free checks, which
        // also keep every output value in range for the coins database.
        CValidationState state;
        if (!CheckTransactionWithoutProofVerification(parsed, state)) {
            throw Stop{NU8DIFF_STAGE_CONTEXT_FREE, state.GetRejectReason()};
        }
        CCoinsViewCache cache(g_coins.db.get());
        // ConnectBlock refuses to overwrite unspent outputs (BIP 30), and UpdateCoins
        // would overwrite them.
        const CCoins* existing = cache.AccessCoins(parsed.GetHash());
        if (existing && !existing->IsPruned()) {
            throw Stop{NU8DIFF_STAGE_INPUTS, "bad-txns-BIP30"};
        }
        // UpdateCoins asserts that every input is unspent. CheckTransaction has already
        // refused duplicate inputs, so HaveInputs suffices.
        if (!parsed.IsCoinBase()) {
            if (!cache.HaveInputs(parsed)) {
                throw Stop{NU8DIFF_STAGE_INPUTS, "bad-txns-inputs-missingorspent"};
            }
        }
        CTxUndo undo;
        UpdateCoins(parsed, cache, undo, height);
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << undo;
        CoinsState::Applied entry{parsed, height, std::vector<unsigned char>(ss.begin(), ss.end())};
        g_coins.applied.reserve(g_coins.applied.size() + 1);
        FlushCoins(cache);
        g_coins.applied.push_back(std::move(entry));
        ReportCoins(r);
    });
}

int32_t nu8diff_coins_undo(nu8diff_coins_result* out)
{
    return RunExport(out, [&](nu8diff_coins_result& r) {
        RequireCoinsDB();
        if (g_coins.applied.empty()) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "nothing to undo"};
        }
        const CoinsState::Applied& last = g_coins.applied.back();
        CTxUndo undo;
        CDataStream ss(last.undo, SER_DISK, CLIENT_VERSION);
        ss >> undo;
        const auto pqPrevouts = last.tx.GetPqPrevouts();
        const size_t legacyInputs = last.tx.IsCoinBase() ? 0 : last.tx.vin.size();
        if (undo.vprevout.size() != legacyInputs + pqPrevouts.size()) {
            throw Stop{NU8DIFF_STAGE_EXCEPTION, "transaction and undo data inconsistent"};
        }

        // The per-transaction steps of DisconnectBlock (src/main.cpp).
        CCoinsViewCache cache(g_coins.db.get());
        bool clean = true;
        {
            CCoinsModifier outs = cache.ModifyCoins(last.tx.GetHash());
            outs->ClearUnspendable();
            CCoins outsBlock(last.tx, last.height);
            if (outsBlock.nVersion < 0) {
                outs->nVersion = outsBlock.nVersion;
            }
            if (*outs != outsBlock) {
                clean = false;
            }
            outs->Clear();
        }
        cache.SetNullifiers(last.tx, false);
        for (size_t j = pqPrevouts.size(); j-- > 0;) {
            clean &= ApplyTxInUndo(undo.vprevout[legacyInputs + j], cache, pqPrevouts[j]);
        }
        for (size_t j = legacyInputs; j-- > 0;) {
            clean &= ApplyTxInUndo(undo.vprevout[j], cache, last.tx.vin[j].prevout);
        }
        if (!clean) {
            throw Stop{NU8DIFF_STAGE_INPUTS, "undo data did not match the coins view"};
        }
        FlushCoins(cache);
        g_coins.applied.pop_back();
        ReportCoins(r);
    });
}

int32_t nu8diff_check_coinbase(
    const uint8_t* tx, size_t tx_len,
    int32_t height, int64_t fees, int64_t nsm_balance, int64_t lockbox,
    nu8diff_verdict* out)
{
    (void)fees;
    (void)nsm_balance;
    (void)lockbox;
    return RunExport(out, [&](nu8diff_verdict& v) {
        RequireHeight(height);
        ParseTx(tx, tx_len, v);
        throw Stop{NU8DIFF_STAGE_UNAVAILABLE,
                   "coinbase checks: pools-1 fills this export (impl-plan.md ip-26)"};
    });
}

int32_t nu8diff_check_block(
    const uint8_t* block, size_t block_len,
    const nu8diff_block_context* ctx,
    nu8diff_verdict* out)
{
    return RunExport(out, [&](nu8diff_verdict& v) {
        if (ctx == nullptr || ctx->prev_time_count > 11 || ctx->height < 0 ||
            (ctx->height > 0 && ctx->prev_time_count == 0)) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "bad block context"};
        }
        CBlock parsed = ParseExact<CBlock>(block, block_len);
        const CChainParams& chainparams = Params();

        // The synthetic chain: prev_times[0] is the parent at height - 1.
        size_t count = ctx->height == 0 ? 0 : std::min<size_t>(ctx->prev_time_count, ctx->height);
        std::vector<uint256> hashes(count);
        std::vector<CBlockIndex> chain(count);
        for (size_t i = count; i-- > 0;) {
            CBlockIndex& index = chain[i];
            index.nHeight = ctx->height - 1 - i;
            index.nTime = ctx->prev_times[i];
            hashes[i] = ArithToUint256(arith_uint256(index.nHeight + 1));
            index.phashBlock = &hashes[i];
            index.pprev = i + 1 < count ? &chain[i + 1] : nullptr;
        }
        CBlockIndex* pindexPrev = count == 0 ? nullptr : &chain[0];
        if (pindexPrev != nullptr) {
            std::memcpy(pindexPrev->hashChainHistoryRoot.begin(), ctx->history_root, 32);
        }

        CValidationState state;
        ProofVerifier verifier = ProofVerifier::Disabled();
        if (!CheckBlock(parsed, state, chainparams, verifier, false, true, true)) {
            ThrowState(NU8DIFF_STAGE_CONTEXT_FREE, state, v);
        }
        if (!ContextualCheckBlock(parsed, state, chainparams, pindexPrev, true)) {
            ThrowState(NU8DIFF_STAGE_CONTEXTUAL, state, v);
        }
    });
}

int32_t nu8diff_policy(
    const uint8_t* tx, size_t tx_len, int32_t height, int64_t fee, nu8diff_verdict* out)
{
    return RunExport(out, [&](nu8diff_verdict& v) {
        RequireHeight(height);
        if (!MoneyRange(fee)) {
            throw Stop{NU8DIFF_STAGE_BAD_ARGUMENT, "fee out of range"};
        }
        CTransaction parsed = ParseTx(tx, tx_len, v);
        for (const CTxOut& txout : parsed.vout) {
            if (txout.IsDust()) {
                v.dust_outputs++;
            }
        }
        for (const CTxOut& txout : parsed.GetPqOutputs()) {
            if (txout.IsPqDust()) {
                v.dust_outputs++;
            }
        }
        v.logical_actions = parsed.GetLogicalActionCount();
        v.conventional_fee = parsed.GetMempoolConventionalFee();
        // CTxMemPoolEntry::GetUnpaidActionCount (src/txmempool.cpp) at the given fee, at
        // the mempool's MEMPOOL_MARGINAL_FEE (mempool-1, mp-3).
        if (!parsed.IsCoinBase()) {
            v.unpaid_actions = CalculateMempoolUnpaidActionCount(parsed.GetLogicalActionCount(), fee);
        }
        std::string reason;
        if (!IsStandardTx(parsed, reason, Params(), height)) {
            throw Stop{NU8DIFF_STAGE_POLICY, reason};
        }
        // AcceptToMemoryPool's size cap, after IsStandardTx, on every network (mp-1).
        if (::GetSerializeSize(parsed, SER_NETWORK, PROTOCOL_VERSION) > MAX_MEMPOOL_TX_SIZE) {
            throw Stop{NU8DIFF_STAGE_POLICY, "tx-size"};
        }
    });
}

int32_t nu8diff_wallet_build(const uint8_t* input, size_t len, nu8diff_wallet_result* out)
{
    return RunExport(out, [&](nu8diff_wallet_result&) {
        RequireBytes(input, len);
#ifdef ENABLE_WALLET
        throw Stop{NU8DIFF_STAGE_UNAVAILABLE,
                   "BuildWalletTransactionForFuzz: im-wallet-4 fills this export (impl-plan.md ip-26)"};
#else
        throw Stop{NU8DIFF_STAGE_UNAVAILABLE, "the library was built with --disable-wallet"};
#endif
    });
}

int32_t nu8diff_bridge_call(
    uint32_t entry, const uint8_t* input, size_t len, nu8diff_verdict* out)
{
    return RunExport(out, [&](nu8diff_verdict&) {
        Reader r(input, len);
        CallBridge(entry, r);
    });
}

} // extern "C"
