// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "test/nu8_chain_setup.h"
#include "test/nu8_pq_spend.h"

#include "addressindex.h"
#include "chain.h"
#include "core_io.h"
#include "experimental_features.h"
#include "key_io.h"
#include "rpc/protocol.h"
#include "rpc/server.h"
#include "script/standard.h"
#include "streams.h"
#include "test/test_util.h"
#include "util/strencodings.h"

#include <rust/bridge.h>
#include <rust/ffi_guard.h>

#include <algorithm>

// Lane rpc-1: the NU8 RPC fields on a regtest chain mined across the NU8 height H. New fields
// copy Zakura's shapes and existing fields keep theirs (decision D-7). Expected output follows
// Zakura's tests: `zakura-rpc/src/methods/types/transaction/v7_tests.rs` (zakura #2921,
// #2814, #2910), `get_blockchain_info.rs` (zakura #2648, #2837, #2835) and
// `methods/tests/pq_address.rs` (zakura #2916, #2927). Legacy inputs spend P2SH(OP_TRUE)
// coins and PQ inputs carry an OP_TRUE scriptSig, which nothing verifies before lane
// scripts-1.

#ifdef ENABLE_MINING

namespace {

constexpr uint32_t SEQUENCE_FINAL = 0xffffffff;
const std::string FDLDF_RECIPIENT = "Future Dev and Legal Defense Fund Lockbox";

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

/** A coin that a test transaction spends, with its value. A PQ coin commits to PqBody(body). */
struct Spent {
    COutPoint prevout;
    CAmount value;
    uint32_t body = 0;
};

/** The PQ body `j OP_DROP OP_1`, which an input spends by revealing it, distinct for each j. */
CScript PqBody(uint32_t j)
{
    return CScript() << int64_t(j) << OP_DROP << OP_1;
}

/**
 * A v7 transaction with the NU8 branch ID that pays `fee`. Legacy outputs pay
 * P2SH(OP_TRUE); PQ output j commits to PqBody(j), and each PQ input reveals the body of
 * its coin.
 */
CMutableTransaction V7(
    const std::vector<Spent>& legacyInputs,
    const std::vector<Spent>& pqInputs,
    const std::vector<CAmount>& legacyOutputs,
    const std::vector<CAmount>& pqOutputs,
    CAmount fee)
{
    const auto legacySig = ToBytes(CScript() << ToByteVector(OpTrue()));
    const auto p2sh = ToBytes(P2shOpTrue());

    auto builder = v7_test::new_builder();
    builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
    for (const auto& in : legacyInputs) {
        builder->add_legacy_input(
            HashBytes(in.prevout.hash), in.prevout.n, {legacySig.data(), legacySig.size()}, SEQUENCE_FINAL, in.value);
    }
    for (const auto& in : pqInputs) {
        const auto pqSig = ToBytes(nu8_pq::InputScript({}, PqBody(in.body)));
        builder->add_pq_input(
            HashBytes(in.prevout.hash), in.prevout.n, {pqSig.data(), pqSig.size()}, SEQUENCE_FINAL, in.value);
    }
    for (CAmount value : legacyOutputs) {
        builder->add_legacy_output(value, {p2sh.data(), p2sh.size()});
    }
    for (size_t j = 0; j < pqOutputs.size(); j++) {
        builder->add_pq_output(pqOutputs[j], nu8_pq::CommitmentTo(PqBody(j)));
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

/** The 34-byte script of a PQ coin whose output commits to PqBody(j). */
std::array<uint8_t, 34> PqKey(uint32_t j)
{
    std::array<uint8_t, 34> key;
    key[0] = 0; // format 0
    key[1] = 1; // Bonsai
    const auto commitment = nu8_pq::CommitmentTo(PqBody(j));
    std::copy(commitment.begin(), commitment.end(), key.begin() + 2);
    return key;
}

/** The canonical Regtest PQ address of the PQ coins that commit to PqBody(j). */
std::string PqAddress(uint32_t j)
{
    return std::string(insight::encode_pq_lookup("regtest", PqKey(j)));
}

/** The JSON form of a list of address strings, for the address RPCs. */
std::string AddressesArg(const std::vector<std::string>& addresses)
{
    std::string arg = "{\"addresses\": [";
    for (size_t i = 0; i < addresses.size(); i++) {
        arg += (i ? ", \"" : "\"") + addresses[i] + "\"";
    }
    return arg + "]}";
}

UniValue AddressRpc(const std::string& method, const std::vector<std::string>& addresses)
{
    // CallRPC splits its argument on spaces, so the JSON argument must not hold any.
    std::string arg = AddressesArg(addresses);
    arg.erase(std::remove(arg.begin(), arg.end(), ' '), arg.end());
    return CallRPC(method + " " + arg);
}

std::vector<std::string> Strings(const UniValue& array)
{
    std::vector<std::string> out;
    for (size_t i = 0; i < array.size(); i++) {
        out.push_back(array[i].get_str());
    }
    return out;
}

bool HasKey(const UniValue& obj, const std::string& key)
{
    return !find_value(obj, key).isNull();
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
        const std::vector<std::string> recipients(64, recipient);
        UpdateFundingStreamParameters(
            idx, Consensus::FundingStream::ParseFundingStream(Params().GetConsensus(), Params(), start, end, recipients, true));
    }
    ~ScopedFundingStream() { UpdateFundingStreamParameters(idx, saved); }
};

/** Turns on -insightexplorer's address index for the scope, restoring prior values on exit. */
struct ScopedInsightExplorer {
    const bool prevInsightExplorer;
    const bool prevAddressIndex;

    ScopedInsightExplorer() :
        prevInsightExplorer(fExperimentalInsightExplorer),
        prevAddressIndex(fAddressIndex)
    {
        fExperimentalInsightExplorer = true;
        fAddressIndex = true;
    }
    ~ScopedInsightExplorer()
    {
        fExperimentalInsightExplorer = prevInsightExplorer;
        fAddressIndex = prevAddressIndex;
    }
};

/** Arms a Rust bridge panic for the lifetime of the object. */
struct ScopedArmedPanic {
    explicit ScopedArmedPanic(const char* entry) { ffi_guard::test_only_arm_panic(entry); }
    ~ScopedArmedPanic() { ffi_guard::test_only_disarm_panic(); }
};

/** Invokes an RPC method directly and checks that it throws the expected JSON-RPC error code. */
void CheckRpcErrorCode(const std::string& method, const UniValue& params, int expectedCode)
{
    try {
        (*tableRPC[method]->actor)(params, false);
        BOOST_FAIL(method + " succeeded unexpectedly");
    } catch (const UniValue& err) {
        BOOST_CHECK_EQUAL(find_value(err, "code").get_int(), expectedCode);
    }
}

/** Builds a v7 coinbase matching `spec` with a miner poll response attached. */
CMutableTransaction V7CoinbaseWithPoll(
    const Nu8ChainSetup::V7CoinbaseSpec& spec,
    const CScript& payTo,
    const std::array<uint8_t, 16>& pollDigest,
    const std::vector<uint8_t>& signalCodes,
    const std::vector<uint8_t>& levelsOfSupport)
{
    std::vector<uint32_t> ids;
    std::vector<uint64_t> values;
    CAmount deposited = 0;
    for (const auto& [id, value] : spec.deposits) {
        ids.push_back(id);
        values.push_back(value);
        deposited += value;
    }
    auto builder = v7_test::new_builder();
    builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
    builder->set_coinbase(
        spec.blockHeight, spec.blockSubsidy, {ids.data(), ids.size()}, {values.data(), values.size()},
        spec.fees, {spec.coinbaseData.data(), spec.coinbaseData.size()});
    builder->set_miner_poll(
        pollDigest,
        {signalCodes.data(), signalCodes.size()},
        {levelsOfSupport.data(), levelsOfSupport.size()});
    CAmount released = spec.blockSubsidy - deposited - spec.fees * 6 / 10 + spec.fees;
    CAmount miner = released - spec.zip233Amount;
    for (const auto& out : spec.outputs) miner -= out.nValue;
    BOOST_REQUIRE(miner > 0);
    const auto minerScript = ToBytes(payTo);
    builder->add_legacy_output(miner, {minerScript.data(), minerScript.size()});
    for (const auto& out : spec.outputs) {
        const auto outScript = ToBytes(out.scriptPubKey);
        builder->add_legacy_output(out.nValue, {outScript.data(), outScript.size()});
    }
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

/** Fixture with four P2SH(OP_TRUE) coins at height 101 for v7 spends. */
struct Nu8RpcSetup : public Nu8ChainSetup {
    uint256 funding;
    CAmount fundValue = 0;

    CMutableTransaction TemplateCoinbase()
    {
        CMutableTransaction coinbase(Template()->block.vtx[0]);
        BOOST_REQUIRE(!coinbase.v7Data.has_value());
        return coinbase;
    }

    /** Splits the coinbase of height 1 into four coins at height 101, and mines to `to`. */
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

    Spent FundCoin(uint32_t n) const { return {COutPoint(funding, n), fundValue}; }

    static void Invalidate(CBlockIndex* pindex)
    {
        {
            LOCK(cs_main);
            CValidationState state;
            BOOST_REQUIRE(InvalidateBlock(state, Params(), pindex));
        }
        CValidationState state;
        BOOST_REQUIRE(ActivateBestChain(state, Params()));
    }

    static void Reconsider(CBlockIndex* pindex)
    {
        {
            LOCK(cs_main);
            CValidationState state;
            BOOST_REQUIRE(ReconsiderBlock(state, pindex));
        }
        CValidationState state;
        BOOST_REQUIRE(ActivateBestChain(state, Params()));
    }
};

/** The verbose transaction of `tx` in the block `blockHash`. */
UniValue VerboseTx(const uint256& txid, const uint256& blockHash)
{
    return CallRPC("getrawtransaction " + txid.GetHex() + " 1 " + blockHash.GetHex());
}

/** Checks a `valuePoolDeltas` array against (bundleType, valueZat) pairs, all variant 0. */
void CheckDeltas(const UniValue& deltas, const std::vector<std::pair<int, CAmount>>& expected)
{
    BOOST_REQUIRE_EQUAL(deltas.size(), expected.size());
    for (size_t i = 0; i < expected.size(); i++) {
        BOOST_CHECK_EQUAL(find_value(deltas[i], "bundleType").get_int(), expected[i].first);
        BOOST_CHECK_EQUAL(find_value(deltas[i], "bundleVariant").get_int(), 0);
        BOOST_CHECK_EQUAL(find_value(deltas[i], "valueZat").get_int64(), expected[i].second);
        BOOST_CHECK_EQUAL(find_value(deltas[i], "value").write(), ValueFromAmount(expected[i].second).write());
    }
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(nu8_rpc_tests, Nu8RpcSetup)

// case-169 (nu8-336, nu8-337): verbose transaction and block RPCs for v7. Zakura lists
// `pqvin` and `pqvout` (omitted when empty), `valuePoolDeltas`, and a `coinbase` object with
// `lockboxDeposits` (zakura #2921, #2814, #2910; `transaction/v7_tests.rs`,
// `snapshots/v7_pq_transaction.snap`). `gettxout` returns null for a PQ outpoint (zebra R30).
BOOST_AUTO_TEST_CASE(verbose_v7_transaction_and_block)
{
    const int H = nu8Height;
    ScopedFundingStream deferred(Consensus::FS_DEFERRED, H, H + 20, "DEFERRED_POOL");
    ScopedFundingStream fdldf(Consensus::FS_FDLDF_H3, H, H + 20, "FDLDF_POOL");
    Fund(H);
    const CAmount fee = 10000;

    // B1: a pays two PQ outputs and one legacy output, in a block whose v7 coinbase
    // deposits into lockboxes 0 and 1.
    const auto a = V7({FundCoin(0)}, {}, {fundValue - fee - 30000}, {20000, 10000}, fee);
    auto spec = NextV7CoinbaseSpec(fee);
    BOOST_REQUIRE_EQUAL(spec.deposits.size(), 2u);
    const auto b1Coinbase = V7Coinbase(spec, coinbaseScript);
    const CBlock b1 = CreateAndProcessBlock({a}, b1Coinbase);

    // B3: b spends a's second PQ coin into a PQ output, in a block whose v7 coinbase
    // carries a minerPoll response.
    const COutPoint aPq1(Txid(a), 2);
    const auto b = V7({}, {{aPq1, 10000, 1}}, {}, {10000 - fee}, fee);
    const std::array<uint8_t, 16> pollDigest = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    };
    const std::vector<uint8_t> signalCodes = {1, 7};
    const std::vector<uint8_t> levelsOfSupport = {2, 9};
    const auto b3Coinbase = V7CoinbaseWithPoll(
        NextV7CoinbaseSpec(fee), coinbaseScript, pollDigest, signalCodes, levelsOfSupport);
    const CBlock b3 = CreateAndProcessBlock({b}, b3Coinbase);

    // a: no PQ inputs, so no "pqvin".
    const UniValue aJson = VerboseTx(Txid(a), b1.GetHash());
    BOOST_CHECK(!HasKey(aJson, "pqvin"));
    BOOST_CHECK(!HasKey(aJson, "coinbase"));
    BOOST_CHECK_EQUAL(find_value(aJson, "vout").size(), 1u);
    const UniValue& pqvout = find_value(aJson, "pqvout");
    BOOST_REQUIRE_EQUAL(pqvout.size(), 2u);
    const CAmount pqValues[] = {20000, 10000};
    for (uint32_t j = 0; j < 2; j++) {
        const UniValue& out = pqvout[j];
        BOOST_CHECK_EQUAL(find_value(out, "n").get_int(), 1 + (int)j);
        BOOST_CHECK_EQUAL(find_value(out, "valueZat").get_int64(), pqValues[j]);
        BOOST_CHECK_EQUAL(AmountFromValue(find_value(out, "value")), pqValues[j]);
        BOOST_CHECK_EQUAL(find_value(out, "parameterSet").get_str(), "bonsai");
        BOOST_CHECK_EQUAL(find_value(out, "format").get_int(), 0);
        BOOST_CHECK_EQUAL(find_value(out, "scheme").get_int(), 1);
        const auto commitment = nu8_pq::CommitmentTo(PqBody(j));
        BOOST_CHECK_EQUAL(find_value(out, "commitment").get_str(), HexStr(commitment.begin(), commitment.end()));
        BOOST_CHECK(!HasKey(out, "scriptPubKey"));
    }
    // As in Zakura's snapshot: the transparent bundle releases the fee, which the fee entry takes.
    CheckDeltas(find_value(aJson, "valuePoolDeltas"), {{0, fee}, {5, -fee}});

    // b: one PQ input whose scriptSig has hex and no asm, and no legacy inputs.
    const UniValue bJson = VerboseTx(Txid(b), b3.GetHash());
    BOOST_CHECK_EQUAL(find_value(bJson, "vin").size(), 0u);
    const UniValue& pqvin = find_value(bJson, "pqvin");
    BOOST_REQUIRE_EQUAL(pqvin.size(), 1u);
    BOOST_CHECK_EQUAL(find_value(pqvin[0], "txid").get_str(), Txid(a).GetHex());
    BOOST_CHECK_EQUAL(find_value(pqvin[0], "vout").get_int(), 2);
    const CScript bScriptSig = nu8_pq::InputScript({}, PqBody(1));
    BOOST_CHECK_EQUAL(
        find_value(find_value(pqvin[0], "scriptSig"), "hex").get_str(), HexStr(bScriptSig.begin(), bScriptSig.end()));
    BOOST_CHECK(!HasKey(find_value(pqvin[0], "scriptSig"), "asm"));
    BOOST_CHECK_EQUAL(find_value(pqvin[0], "sequence").get_int64(), (int64_t)SEQUENCE_FINAL);
    BOOST_CHECK_EQUAL(find_value(bJson, "pqvout").size(), 1u);
    CheckDeltas(find_value(bJson, "valuePoolDeltas"), {{0, fee}, {5, -fee}});

    // The v7 coinbase of B1, in getblock verbosity 2: its coinbase bundle with both deposits.
    const UniValue block = CallRPC("getblock " + b1.GetHash().GetHex() + " 2");
    const UniValue& txs = find_value(block, "tx");
    BOOST_REQUIRE_EQUAL(txs.size(), 2u);
    const UniValue& cb = txs[0];
    BOOST_CHECK_EQUAL(find_value(cb, "vin").size(), 0u);
    const UniValue& bundle = find_value(cb, "coinbase");
    BOOST_REQUIRE(bundle.isObject());
    BOOST_CHECK_EQUAL(find_value(bundle, "blockHeight").get_int(), H + 1);
    BOOST_CHECK_EQUAL(find_value(bundle, "blockSubsidyZat").get_int64(), spec.blockSubsidy);
    BOOST_CHECK_EQUAL(AmountFromValue(find_value(bundle, "blockSubsidy")), spec.blockSubsidy);
    const UniValue& deposits = find_value(bundle, "lockboxDeposits");
    BOOST_REQUIRE_EQUAL(deposits.size(), 2u);
    CAmount deposited = 0;
    for (size_t i = 0; i < 2; i++) {
        BOOST_CHECK_EQUAL(find_value(deposits[i], "lockboxId").get_int(), (int)spec.deposits[i].first);
        BOOST_CHECK_EQUAL(find_value(deposits[i], "lockboxId").get_int(), (int)i);
        BOOST_CHECK_EQUAL(find_value(deposits[i], "valueZat").get_int64(), spec.deposits[i].second);
        BOOST_CHECK_EQUAL(AmountFromValue(find_value(deposits[i], "value")), spec.deposits[i].second);
        deposited += spec.deposits[i].second;
    }
    BOOST_CHECK_EQUAL(spec.deposits[1].second, spec.blockSubsidy * 8 / 100);
    BOOST_CHECK_EQUAL(find_value(bundle, "coinbaseData").get_str(), HexStr(spec.coinbaseData));
    BOOST_CHECK(!HasKey(bundle, "minerPoll"));
    // The coinbase delta (ZIP 235 keeps 60% of the fees out) and the fee entry release what
    // the transparent outputs take.
    const CAmount coinbaseDelta = spec.blockSubsidy - deposited - fee * 6 / 10;
    CheckDeltas(find_value(cb, "valuePoolDeltas"),
                {{0, -(coinbaseDelta + fee)}, {1, coinbaseDelta}, {5, fee}});
    // Verbosity 2 shows each transaction as getrawtransaction does.
    BOOST_CHECK_EQUAL(find_value(txs[1], "pqvout").write(), pqvout.write());

    // The v7 coinbase of B3 carries a minerPoll response; check both getblock verbosity 2
    // and decoderawtransaction.
    auto checkMinerPoll = [&](const UniValue& txJson) {
        const UniValue& cbBundle = find_value(txJson, "coinbase");
        BOOST_REQUIRE(cbBundle.isObject());
        const UniValue& poll = find_value(cbBundle, "minerPoll");
        BOOST_REQUIRE(poll.isObject());
        BOOST_CHECK_EQUAL(
            find_value(poll, "pollDigest").get_str(),
            HexStr(pollDigest.begin(), pollDigest.end()));
        const UniValue& signals = find_value(poll, "signals");
        BOOST_REQUIRE_EQUAL(signals.size(), signalCodes.size());
        for (size_t i = 0; i < signalCodes.size(); i++) {
            BOOST_CHECK_EQUAL(find_value(signals[i], "signalCode").get_int(), (int)signalCodes[i]);
            BOOST_CHECK_EQUAL(find_value(signals[i], "levelOfSupport").get_int(), (int)levelsOfSupport[i]);
        }
    };
    const UniValue block3 = CallRPC("getblock " + b3.GetHash().GetHex() + " 2");
    checkMinerPoll(find_value(block3, "tx")[0]);

    // decoderawtransaction exposes the same v7 fields as getrawtransaction.
    const UniValue decodedA = CallRPC("decoderawtransaction " + EncodeHexTx(a));
    BOOST_CHECK_EQUAL(find_value(decodedA, "txid").get_str(), Txid(a).GetHex());
    BOOST_CHECK(!HasKey(decodedA, "pqvin"));
    BOOST_CHECK(!HasKey(decodedA, "coinbase"));
    BOOST_CHECK_EQUAL(find_value(decodedA, "pqvout").write(), pqvout.write());
    CheckDeltas(find_value(decodedA, "valuePoolDeltas"), {{0, fee}, {5, -fee}});

    const UniValue decodedB = CallRPC("decoderawtransaction " + EncodeHexTx(b));
    BOOST_CHECK_EQUAL(find_value(decodedB, "txid").get_str(), Txid(b).GetHex());
    BOOST_CHECK_EQUAL(find_value(decodedB, "pqvin").write(), pqvin.write());
    BOOST_CHECK_EQUAL(find_value(decodedB, "pqvout").size(), 1u);
    CheckDeltas(find_value(decodedB, "valuePoolDeltas"), {{0, fee}, {5, -fee}});

    const UniValue decodedCb3 = CallRPC("decoderawtransaction " + EncodeHexTx(b3Coinbase));
    BOOST_CHECK_EQUAL(find_value(decodedCb3, "txid").get_str(), Txid(b3Coinbase).GetHex());
    checkMinerPoll(decodedCb3);

    // A pre-v7 transaction has none of the v7 fields.
    const UniValue fundJson = VerboseTx(funding, chainActive[101]->GetBlockHash());
    for (const char* key : {"pqvin", "pqvout", "valuePoolDeltas", "coinbase"}) {
        BOOST_CHECK_MESSAGE(!HasKey(fundJson, key), key);
    }

    // gettxout: null for an unspent PQ coin, with and without the mempool; the legacy output
    // of the same transaction is still listed.
    BOOST_CHECK(CallRPC("gettxout " + Txid(a).GetHex() + " 1").isNull());
    BOOST_CHECK(CallRPC("gettxout " + Txid(a).GetHex() + " 1 false").isNull());
    BOOST_CHECK(CallRPC("gettxout " + Txid(b).GetHex() + " 0").isNull());
    const UniValue legacy = CallRPC("gettxout " + Txid(a).GetHex() + " 0");
    BOOST_REQUIRE(legacy.isObject());
    BOOST_CHECK_EQUAL(AmountFromValue(find_value(legacy, "value")), fundValue - fee - 30000);
}

// case-170 (nu8-340, nu8-341, nu8-343): value pool and subsidy RPCs at H - 1, H and H + 1 on
// a network with FDLDF deposits and NSM activity. Zakura lists `fdldf` as a seventh pool, the
// NSM value balance as an `nsmValueBalance` pool object monitored from the block before NU7,
// and the FDLDF share as a lockbox stream from NU8 (zakura #2837, #2648, #2835). The existing
// `nsmValueBalanceZat` number keeps its shape (D-7, ip-20).
BOOST_AUTO_TEST_CASE(value_pools_and_subsidy_list_fdldf)
{
    const int H = nu8Height;
    // NU7 at H as well, so the NSM value balance is monitored from H - 1 only.
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU7, H);
    ScopedFundingStream deferred(Consensus::FS_DEFERRED, 2, H + 20, "DEFERRED_POOL");
    ScopedFundingStream fdldf(Consensus::FS_FDLDF_H3, H, H + 20, "FDLDF_POOL");
    const auto& consensus = Params().GetConsensus();
    Fund(H - 1);
    const CAmount fee = 1000;
    const CAmount removal = 700;

    // H: a v7 transaction removes 700 zatoshis from circulation (ZIP 233), and the coinbase
    // removes 60% of the fee (ZIP 235).
    auto builder = v7_test::new_builder();
    {
        const auto legacySig = ToBytes(CScript() << ToByteVector(OpTrue()));
        const auto p2sh = ToBytes(P2shOpTrue());
        builder->set_header(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].nBranchId, 0);
        builder->add_legacy_input(HashBytes(funding), 0, {legacySig.data(), legacySig.size()}, SEQUENCE_FINAL, fundValue);
        builder->add_legacy_output(fundValue - fee - removal, {p2sh.data(), p2sh.size()});
        builder->set_fee(fee);
        builder->set_zip233_amount(removal);
    }
    const auto bytes = builder->build();
    CDataStream ss(
        reinterpret_cast<const char*>(bytes.data()),
        reinterpret_cast<const char*>(bytes.data() + bytes.size()),
        SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction removing;
    ss >> removing;
    CreateAndProcessBlock({removing}, NextV7Coinbase(fee));
    MineBlock();
    BOOST_REQUIRE_EQUAL(chainActive.Height(), H + 1);

    const std::vector<std::string> poolIds = {"transparent", "sprout", "sapling", "orchard", "ironwood", "lockbox", "fdldf"};
    for (int height = H - 1; height <= H + 1; height++) {
        const CBlockIndex* pindex = chainActive[height];
        BOOST_TEST_CONTEXT("height " << height) {
            const UniValue block = CallRPC("getblock " + pindex->GetBlockHash().GetHex() + " 1");
            const UniValue& pools = find_value(block, "valuePools");
            BOOST_REQUIRE_EQUAL(pools.size(), poolIds.size());
            for (size_t i = 0; i < poolIds.size(); i++) {
                BOOST_CHECK_EQUAL(find_value(pools[i], "id").get_str(), poolIds[i]);
            }
            const CAmount deposit = height >= H ? consensus.GetBlockSubsidy(height) * 8 / 100 : 0;
            BOOST_CHECK_EQUAL(find_value(pools[6], "chainValueZat").get_int64(), pindex->nChainFdldfValue.value());
            BOOST_CHECK_EQUAL(find_value(pools[6], "valueDeltaZat").get_int64(), deposit);

            // The NSM value balance after the block and the block's change to it.
            const UniValue& nsm = find_value(block, "nsmValueBalance");
            BOOST_REQUIRE(nsm.isObject());
            BOOST_CHECK_EQUAL(find_value(nsm, "id").get_str(), "nsm");
            BOOST_CHECK_EQUAL(find_value(nsm, "monitored").get_bool(), true);
            BOOST_CHECK_EQUAL(find_value(nsm, "chainValueZat").get_int64(), pindex->nChainNSMValueBalance.value());
            BOOST_CHECK_EQUAL(AmountFromValue(find_value(nsm, "chainValue")), pindex->nChainNSMValueBalance.value());
            BOOST_CHECK_EQUAL(
                find_value(nsm, "valueDeltaZat").get_int64(),
                pindex->nChainNSMValueBalance.value() - pindex->pprev->nChainNSMValueBalance.value());
            BOOST_CHECK(!HasKey(block, "nsmValueBalanceZat"));

            // getblocksubsidy lists the FDLDF share as a second lockbox stream from H.
            const UniValue subsidy = CallRPC(strprintf("getblocksubsidy %d", height));
            const UniValue& lockboxes = find_value(subsidy, "lockboxstreams");
            BOOST_REQUIRE_EQUAL(lockboxes.size(), height >= H ? 2u : 1u);
            if (height >= H) {
                BOOST_CHECK_EQUAL(find_value(lockboxes[1], "recipient").get_str(), FDLDF_RECIPIENT);
                BOOST_CHECK_EQUAL(find_value(lockboxes[1], "valueZat").get_int64(), deposit);
            }
            CAmount lockboxTotal = 0;
            for (size_t i = 0; i < lockboxes.size(); i++) {
                lockboxTotal += find_value(lockboxes[i], "valueZat").get_int64();
            }
            BOOST_CHECK_EQUAL(AmountFromValue(find_value(subsidy, "lockboxtotal")), lockboxTotal);
        }
    }

    // H: the removal and the coinbase's fee share raise the NSM value balance.
    BOOST_CHECK_EQUAL(
        find_value(find_value(CallRPC("getblock " + chainActive[H]->GetBlockHash().GetHex() + " 1"), "nsmValueBalance"),
                   "valueDeltaZat").get_int64(),
        removal + fee * 6 / 10);

    // H - 2 is before the block before NU7: Zakura reports the balance, unmonitored.
    const UniValue early = find_value(
        CallRPC("getblock " + chainActive[H - 2]->GetBlockHash().GetHex() + " 1"), "nsmValueBalance");
    BOOST_REQUIRE(early.isObject());
    BOOST_CHECK_EQUAL(find_value(early, "monitored").get_bool(), false);
    BOOST_CHECK_EQUAL(find_value(early, "chainValueZat").get_int64(), chainActive[H - 2]->nChainNSMValueBalance.value());

    // getblockchaininfo: seven pools, the new object, and the old number unchanged.
    const UniValue info = CallRPC("getblockchaininfo");
    const UniValue& pools = find_value(info, "valuePools");
    BOOST_REQUIRE_EQUAL(pools.size(), poolIds.size());
    BOOST_CHECK_EQUAL(find_value(pools[6], "id").get_str(), "fdldf");
    BOOST_CHECK_EQUAL(find_value(pools[6], "chainValueZat").get_int64(), chainActive.Tip()->nChainFdldfValue.value());
    BOOST_CHECK(!HasKey(pools[6], "valueDeltaZat"));
    const UniValue& nsm = find_value(info, "nsmValueBalance");
    BOOST_REQUIRE(nsm.isObject());
    BOOST_CHECK_EQUAL(find_value(nsm, "id").get_str(), "nsm");
    BOOST_CHECK_EQUAL(find_value(nsm, "monitored").get_bool(), true);
    BOOST_CHECK_EQUAL(find_value(nsm, "chainValueZat").get_int64(), chainActive.Tip()->nChainNSMValueBalance.value());
    BOOST_CHECK(!HasKey(nsm, "valueDeltaZat"));
    const UniValue& number = find_value(info, "nsmValueBalanceZat");
    BOOST_REQUIRE(number.isNum());
    BOOST_CHECK_EQUAL(number.get_int64(), chainActive.Tip()->nChainNSMValueBalance.value());
    // The NSM value balance is not a value pool, so chainSupply leaves it out.
    CAmount poolSum = 0;
    for (size_t i = 0; i < pools.size(); i++) {
        poolSum += find_value(pools[i], "chainValueZat").get_int64();
    }
    BOOST_CHECK_EQUAL(find_value(find_value(info, "chainSupply"), "chainValueZat").get_int64(), poolSum);
}

// case-171 (nu8-338) with case-134's rollback: under -insightexplorer, getaddressbalance,
// getaddressutxos and getaddresstxids accept Revision 2 PQ lookup strings and read a PQ
// index keyed on the 34-byte lookup key, zero-value coins included, across a rollback
// (zakura #2915, #2916, #2927; zebra R22 to R28).
BOOST_AUTO_TEST_CASE(address_rpcs_read_pq_lookup_strings)
{
    ScopedInsightExplorer insight;
    Fund(nu8Height);
    const CAmount fee = 1000;
    const std::string pq0 = PqAddress(0);
    const std::string pq1 = PqAddress(1);
    const std::string p2sh = KeyIO(Params()).EncodeDestination(CScriptID(OpTrue()));
    BOOST_REQUIRE(pq0.rfind("turegtest1", 0) == 0);

    // A: a pays 5000 to PQ coin 0 and 0 to PQ coin 1.
    const auto a = V7({FundCoin(0)}, {}, {fundValue - fee - 5000}, {5000, 0}, fee);
    CreateAndProcessBlock({a}, NextV7Coinbase(fee));
    CBlockIndex* blockA = chainActive.Tip();
    const int heightA = blockA->nHeight;

    auto checkBalance = [](const std::vector<std::string>& addresses, CAmount balance, CAmount received) {
        const UniValue result = AddressRpc("getaddressbalance", addresses);
        BOOST_CHECK_EQUAL(find_value(result, "balance").get_int64(), balance);
        BOOST_CHECK_EQUAL(find_value(result, "received").get_int64(), received);
    };
    auto checkUtxos = [&](const std::string& address, const std::vector<std::pair<uint32_t, CAmount>>& coins) {
        const UniValue utxos = AddressRpc("getaddressutxos", {address});
        BOOST_REQUIRE_EQUAL(utxos.size(), coins.size());
        for (size_t i = 0; i < coins.size(); i++) {
            BOOST_CHECK_EQUAL(find_value(utxos[i], "address").get_str(), address);
            BOOST_CHECK_EQUAL(find_value(utxos[i], "txid").get_str(), Txid(a).GetHex());
            BOOST_CHECK_EQUAL(find_value(utxos[i], "outputIndex").get_int(), (int)coins[i].first);
            BOOST_CHECK_EQUAL(find_value(utxos[i], "script").get_str(), "");
            BOOST_CHECK_EQUAL(find_value(utxos[i], "satoshis").get_int64(), coins[i].second);
            BOOST_CHECK_EQUAL(find_value(utxos[i], "height").get_int(), heightA);
        }
    };
    auto checkTxids = [](const std::vector<std::string>& addresses, const std::vector<uint256>& expected) {
        std::vector<std::string> hex;
        for (const auto& txid : expected) hex.push_back(txid.GetHex());
        const auto got = Strings(AddressRpc("getaddresstxids", addresses));
        BOOST_CHECK_EQUAL_COLLECTIONS(got.begin(), got.end(), hex.begin(), hex.end());
    };

    // PQ output j of a, which has one legacy output, has the outputIndex 1 + j.
    checkBalance({pq0}, 5000, 5000);
    checkBalance({pq1}, 0, 0);
    checkUtxos(pq0, {{1, 5000}});
    checkUtxos(pq1, {{2, 0}});
    checkTxids({pq0}, {Txid(a)});
    checkTxids({pq1}, {Txid(a)});
    // a spends a P2SH(OP_TRUE) coin and pays PQ coin 0: one txid for both addresses.
    checkTxids({p2sh, pq0}, {funding, Txid(a)});
    // An uppercase spelling and a repeated address name the same key once.
    std::string upper = pq0;
    for (char& c : upper) {
        if (c >= 'a' && c <= 'z') c = c - 'a' + 'A';
    }
    checkBalance({upper}, 5000, 5000);
    BOOST_CHECK_EQUAL(find_value(AddressRpc("getaddressutxos", {upper})[0], "address").get_str(), pq0);
    checkBalance({pq0, upper}, 5000, 5000);
    checkTxids({pq0, upper}, {Txid(a)});

    // Single-string parameter form works for PQ addresses in all three RPCs.
    {
        const UniValue singleBal = CallRPC("getaddressbalance \"" + pq0 + "\"");
        BOOST_CHECK_EQUAL(find_value(singleBal, "balance").get_int64(), 5000);
        BOOST_CHECK_EQUAL(find_value(singleBal, "received").get_int64(), 5000);
        const UniValue singleUtxos = CallRPC("getaddressutxos \"" + pq0 + "\"");
        BOOST_REQUIRE_EQUAL(singleUtxos.size(), 1u);
        BOOST_CHECK_EQUAL(find_value(singleUtxos[0], "address").get_str(), pq0);
        BOOST_CHECK_EQUAL(find_value(singleUtxos[0], "satoshis").get_int64(), 5000);
        const auto singleTxids = Strings(CallRPC("getaddresstxids \"" + pq0 + "\""));
        BOOST_REQUIRE_EQUAL(singleTxids.size(), 1u);
        BOOST_CHECK_EQUAL(singleTxids[0], Txid(a).GetHex());
    }

    // Unknown PQ scheme (has_lock == false) is accepted and names no coins.
    {
        auto unknownKey = PqKey(0);
        unknownKey[1] = 7;
        const std::string unknownPq(insight::encode_pq_lookup("regtest", unknownKey));
        checkBalance({unknownPq}, 0, 0);
        BOOST_CHECK_EQUAL(AddressRpc("getaddressutxos", {unknownPq}).size(), 0u);
        checkTxids({unknownPq}, {});
    }

    // Mixed transparent + PQ getaddressbalance and getaddressutxos (including chainInfo: true
    // and ascending height-merge sorting).
    {
        const UniValue tBal = AddressRpc("getaddressbalance", {p2sh});
        const CAmount p2shBalance = find_value(tBal, "balance").get_int64();
        const CAmount p2shReceived = find_value(tBal, "received").get_int64();
        checkBalance({p2sh, pq0}, p2shBalance + 5000, p2shReceived + 5000);

        // Pass the PQ address first to ensure height-merge sorting orders height-101
        // transparent outputs before heightA outputs.
        const std::string chainInfoArg =
            "{\"addresses\":[\"" + pq0 + "\",\"" + p2sh + "\"],\"chainInfo\":true}";
        const UniValue withInfo = CallRPC("getaddressutxos " + chainInfoArg);
        BOOST_REQUIRE(withInfo.isObject());
        BOOST_CHECK_EQUAL(find_value(withInfo, "hash").get_str(), blockA->GetBlockHash().GetHex());
        BOOST_CHECK_EQUAL(find_value(withInfo, "height").get_int(), heightA);
        const UniValue& utxos = find_value(withInfo, "utxos");
        // 3 unspent P2SH coins at height 101, 1 P2SH change output at heightA, 1 PQ output at heightA.
        BOOST_REQUIRE_EQUAL(utxos.size(), 5u);
        int prevHeight = 0;
        bool sawPq = false;
        int countAt101 = 0;
        int countAtA = 0;
        for (size_t i = 0; i < utxos.size(); i++) {
            const int h = find_value(utxos[i], "height").get_int();
            BOOST_CHECK_GE(h, prevHeight);
            prevHeight = h;
            if (h == 101) countAt101++;
            if (h == heightA) countAtA++;
            if (find_value(utxos[i], "address").get_str() == pq0) {
                sawPq = true;
                BOOST_CHECK_EQUAL(find_value(utxos[i], "script").get_str(), "");
                BOOST_CHECK_EQUAL(find_value(utxos[i], "satoshis").get_int64(), 5000);
                BOOST_CHECK_EQUAL(find_value(utxos[i], "outputIndex").get_int(), 1);
                BOOST_CHECK_EQUAL(h, heightA);
            }
        }
        BOOST_CHECK(sawPq);
        BOOST_CHECK_EQUAL(countAt101, 3);
        BOOST_CHECK_EQUAL(countAtA, 2);
    }

    // Rust panics in insight FFI map to RPC_INTERNAL_ERROR, while parse errors stay
    // RPC_INVALID_ADDRESS_OR_KEY.
    {
        UniValue pqParam(UniValue::VARR);
        pqParam.push_back(pq0);
        {
            ScopedArmedPanic armed("insight::parse_pq_lookup");
            CheckRpcErrorCode("getaddressbalance", pqParam, RPC_INTERNAL_ERROR);
        }
        {
            ScopedArmedPanic armed("insight::encode_pq_lookup");
            CheckRpcErrorCode("getaddressutxos", pqParam, RPC_INTERNAL_ERROR);
        }
        UniValue badParam(UniValue::VARR);
        badParam.push_back(std::string(insight::encode_pq_lookup("test", PqKey(0))));
        CheckRpcErrorCode("getaddressbalance", badParam, RPC_INVALID_ADDRESS_OR_KEY);
    }

    // Partial-spend rollback: spend only pq0 (leaving a's legacy output and pq1 unspent, so
    // undo.nHeight == 0) and confirm rollback restores pq0 with its original block heightA.
    {
        const auto partial = V7({}, {{COutPoint(Txid(a), 1), 5000}}, {5000 - fee}, {}, fee);
        CreateAndProcessBlock({partial}, NextV7Coinbase(fee));
        CBlockIndex* blockPartial = chainActive.Tip();
        BOOST_REQUIRE_GT(blockPartial->nHeight, heightA);
        checkUtxos(pq0, {});
        checkUtxos(pq1, {{2, 0}});

        Invalidate(blockPartial);
        BOOST_REQUIRE(chainActive.Tip() == blockA);
        checkUtxos(pq0, {{1, 5000}});
        checkUtxos(pq1, {{2, 0}});
    }

    // B: b spends both PQ coins, the zero-value one included.
    const auto b = V7({}, {{COutPoint(Txid(a), 1), 5000, 0}, {COutPoint(Txid(a), 2), 0, 1}}, {5000 - fee}, {}, fee);
    CreateAndProcessBlock({b}, NextV7Coinbase(fee));
    CBlockIndex* blockB = chainActive.Tip();
    const int heightB = blockB->nHeight;
    checkBalance({pq0}, 0, 5000);
    checkUtxos(pq0, {});
    checkUtxos(pq1, {});
    checkTxids({pq0}, {Txid(a), Txid(b)});
    checkTxids({pq1}, {Txid(a), Txid(b)});

    // getaddresstxids with explicit start/end height ranges bracketing blocks A and B
    // (exercises CPqAddressIndexIteratorHeightKey and the blockHeight > end cutoff).
    auto checkTxidsRange = [](const std::vector<std::string>& addresses, int start, int end,
                              const std::vector<uint256>& expected) {
        std::string arg = "{\"addresses\":[";
        for (size_t i = 0; i < addresses.size(); i++) {
            arg += (i ? ",\"" : "\"") + addresses[i] + "\"";
        }
        arg += strprintf("],\"start\":%d,\"end\":%d}", start, end);
        std::vector<std::string> hex;
        for (const auto& txid : expected) hex.push_back(txid.GetHex());
        const auto got = Strings(CallRPC("getaddresstxids " + arg));
        BOOST_CHECK_EQUAL_COLLECTIONS(got.begin(), got.end(), hex.begin(), hex.end());
    };
    checkTxidsRange({pq0}, heightA, heightA, {Txid(a)});
    checkTxidsRange({pq0}, heightB, heightB, {Txid(b)});
    checkTxidsRange({pq0}, heightA, heightB, {Txid(a), Txid(b)});
    checkTxidsRange({pq0}, heightA - 1, heightA - 1, {});
    checkTxidsRange({p2sh, pq0}, heightA, heightA, {Txid(a)});

    // Roll B back: both coins, the zero-value one included, are unspent again.
    Invalidate(blockB);
    checkBalance({pq0}, 5000, 5000);
    checkUtxos(pq0, {{1, 5000}});
    checkUtxos(pq1, {{2, 0}});
    checkTxids({pq1}, {Txid(a)});
    // Re-mine B: the zero-value coin is spent again.
    Reconsider(blockB);
    BOOST_REQUIRE(chainActive.Tip() == blockB);
    checkUtxos(pq1, {});
    checkTxids({pq1}, {Txid(a), Txid(b)});

    // Same-block PQ create + spend, across connect, rollback, and reconsider.
    {
        const auto c1 = V7({FundCoin(1)}, {}, {fundValue - fee - 4000}, {4000}, fee);
        const auto c2 = V7({}, {{COutPoint(Txid(c1), 1), 4000}}, {4000 - fee}, {}, fee);
        CreateAndProcessBlock({c1, c2}, NextV7Coinbase(2 * fee));
        CBlockIndex* blockC = chainActive.Tip();
        const int heightC = blockC->nHeight;
        checkBalance({pq0}, 0, 9000);
        checkUtxos(pq0, {});
        checkTxidsRange({pq0}, heightC, heightC, {Txid(c1), Txid(c2)});
        checkTxids({pq0}, {Txid(a), Txid(b), Txid(c1), Txid(c2)});

        Invalidate(blockC);
        BOOST_REQUIRE(chainActive.Tip() == blockB);
        checkBalance({pq0}, 0, 5000);
        checkUtxos(pq0, {});
        checkTxids({pq0}, {Txid(a), Txid(b)});

        Reconsider(blockC);
        BOOST_REQUIRE(chainActive.Tip() == blockC);
        checkBalance({pq0}, 0, 9000);
        checkUtxos(pq0, {});
        checkTxidsRange({pq0}, heightC, heightC, {Txid(c1), Txid(c2)});

        Invalidate(blockC);
        BOOST_REQUIRE(chainActive.Tip() == blockB);
    }

    // Roll A back too: no rows are left.
    Invalidate(blockA);
    checkBalance({pq0}, 0, 0);
    checkUtxos(pq0, {});
    checkUtxos(pq1, {});
    checkTxids({pq0, pq1}, {});

    // A Revision 2 string for another network, or a corrupt one, is an invalid PQ address.
    const std::string testnet(insight::encode_pq_lookup("test", PqKey(0)));
    BOOST_CHECK_THROW(AddressRpc("getaddressbalance", {testnet}), std::runtime_error);
    std::string corrupt = pq0;
    corrupt.back() = corrupt.back() == 'q' ? 'p' : 'q';
    BOOST_CHECK_THROW(AddressRpc("getaddressutxos", {corrupt}), std::runtime_error);
    // The other insight RPCs still take transparent addresses only.
    BOOST_CHECK_THROW(AddressRpc("getaddressdeltas", {pq0}), std::runtime_error);
}

// Regression test: under -insightexplorer, ConnectBlock must reject a v7 PQ input that tries
// to spend a legacy UTXO (including one whose scriptPubKey exceeds 34 bytes, such as a 35-byte
// P2PK coinbase output) with `bad-txns-pq-input-spends-legacy-coin` instead of aborting or
// overflowing in PqLookupKeyOf before ContextualCheckInputs runs.
BOOST_AUTO_TEST_CASE(pq_input_spending_legacy_coin_rejected_under_insight)
{
    // PqLookupKeyOf validates the 34-byte length unconditionally (never relies on assert alone).
    const auto validKey = PqKey(0);
    const CScript validScript(validKey.begin(), validKey.end());
    BOOST_CHECK(PqLookupKeyOf(validScript) == validKey);
    BOOST_CHECK_THROW(PqLookupKeyOf(P2shOpTrue()), std::runtime_error);
    BOOST_CHECK_THROW(PqLookupKeyOf(coinbaseScript), std::runtime_error);

    ScopedInsightExplorer insight;
    Fund(nu8Height);
    const CAmount fee = 1000;

    // 1. Legacy P2PK coinbase output from height 2 (mature at nu8Height + 1, script size 35 > 34).
    const CTransaction& cb2 = coinbaseTxns.at(1);
    const CTxOut& cbOut = cb2.vout[0];
    BOOST_REQUIRE_GT(cbOut.scriptPubKey.size(), 34u);
    const auto spendCbWithPq = V7(
        {}, {{COutPoint(cb2.GetHash(), 0), cbOut.nValue}},
        {cbOut.nValue - fee}, {}, fee);
    const auto rejectCb = Process(NextBlockWith(NextV7Coinbase(fee), {spendCbWithPq}));
    BOOST_REQUIRE(rejectCb.has_value());
    BOOST_CHECK_EQUAL(*rejectCb, "bad-txns-pq-input-spends-legacy-coin");
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height);

    // 2. Legacy P2SH output (script size 23 < 34).
    const auto spendP2shWithPq = V7({}, {FundCoin(0)}, {fundValue - fee}, {}, fee);
    const auto rejectP2sh = Process(NextBlockWith(NextV7Coinbase(fee), {spendP2shWithPq}));
    BOOST_REQUIRE(rejectP2sh.has_value());
    BOOST_CHECK_EQUAL(*rejectP2sh, "bad-txns-pq-input-spends-legacy-coin");
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height);
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_MINING
