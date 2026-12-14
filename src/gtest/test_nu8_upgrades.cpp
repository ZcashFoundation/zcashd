#include <gtest/gtest.h>

#include "chain.h"
#include "crypto/common.h"
#include "chainparams.h"
#include "consensus/consensus.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "gtest/data/tx-orchard-pre-nu6.3.h"
#include "key.h"
#include "keystore.h"
#include "main.h"
#include "policy/policy.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/sign.h"
#include "streams.h"
#include "txmempool.h"
#include "util/strencodings.h"
#include "util/test.h"
#include "version.h"

#include <rust/bridge.h>
#include <rust/ffi_guard.h>

#include <optional>
#include <string>
#include <tuple>
#include <vector>

// NU8 (ZIP 280): the upgrade, its protocol versions, and the NU7 rules that carry into
// NU8. Zakura is the reference: zakura-chain/src/parameters/network_upgrade.rs:281
// (branch ID), zakura-network/src/protocol/external/types.rs:120-121 (versions).

namespace {

constexpr uint32_t NU8_BRANCH_ID = 0x42e13092;
constexpr int H = 20;

uint32_t BranchId(Consensus::UpgradeIndex idx)
{
    return NetworkUpgradeInfo[idx].nBranchId;
}

bool NotInIBD(const Consensus::Params&) { return false; }

/** An empty v5 or v6 transaction that commits to `branchId` and expires at `expiry`. */
CMutableTransaction EmptyTransaction(int32_t version, uint32_t branchId, uint32_t expiry)
{
    CMutableTransaction mtx;
    mtx.fOverwintered = true;
    mtx.nVersion = version;
    mtx.nVersionGroupId = version == V6_TX_VERSION ? V6_VERSION_GROUP_ID : ZIP225_VERSION_GROUP_ID;
    mtx.nConsensusBranchId = branchId;
    mtx.nExpiryHeight = expiry;
    return mtx;
}

/** The reject reason of ContextualCheckTransaction, or nullopt if it accepts. */
std::optional<std::string> ContextualReject(const CTransaction& tx, int height, bool isMined, int* dos = nullptr)
{
    CValidationState state;
    if (ContextualCheckTransaction(tx, state, Params(), height, isMined, NotInIBD)) {
        return std::nullopt;
    }
    int nDoS = 0;
    EXPECT_TRUE(state.IsInvalid(nDoS));
    if (dos) *dos = nDoS;
    return state.GetRejectReason();
}

} // namespace

TEST(NU8Upgrades, NetworkConstants) {
    // nu8-3, nu8-249, nu8-312: NU8 follows NU7 with branch ID 0x42E13092.
    EXPECT_EQ(Consensus::UPGRADE_NU8, Consensus::UPGRADE_NU7 + 1);
    EXPECT_EQ(BranchId(Consensus::UPGRADE_NU8), NU8_BRANCH_ID);
    EXPECT_EQ(NetworkUpgradeInfo[Consensus::UPGRADE_NU8].strName, "NU8");

    // nu8-5, nu8-6, nu8-305, nu8-306 (case-138): ZIP 280 versions. Zakura advertises
    // 170200 on every network, so the Testnet and Regtest floor must not exceed it.
    // nu8-8, nu8-323: Mainnet and Regtest schedule no NU8 height; Testnet does
    // (TestnetActivatesAt4726000).
    constexpr int zakuraAdvertises = 170200;
    for (const auto& [network, protocolVersion, height] : std::vector<std::tuple<std::string, int, int>>{
             {CBaseChainParams::MAIN, 170210, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT},
             {CBaseChainParams::TESTNET, 170200, 4726000},
             {CBaseChainParams::REGTEST, 170200, Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT}}) {
        const auto& nu8 = Params(network).GetConsensus().vUpgrades[Consensus::UPGRADE_NU8];
        EXPECT_EQ(nu8.nProtocolVersion, protocolVersion) << network;
        EXPECT_EQ(nu8.nActivationHeight, height) << network;
        if (network != CBaseChainParams::MAIN) {
            EXPECT_LE(nu8.nProtocolVersion, zakuraAdvertises) << network;
            EXPECT_GE(PROTOCOL_VERSION, nu8.nProtocolVersion) << network;
        }
    }
    // nu8-7: zcashd-compat advertises what Zakura advertises.
    EXPECT_EQ(PROTOCOL_VERSION, zakuraAdvertises);

    // nu8-300: NU7 activates on Mainnet at 3,543,405. nu8-344: Regtest port 18344.
    EXPECT_EQ(Params(CBaseChainParams::MAIN).GetConsensus().vUpgrades[Consensus::UPGRADE_NU7].nActivationHeight, 3543405);
    EXPECT_EQ(Params(CBaseChainParams::REGTEST).GetDefaultPort(), 18344);

    // nu8-8, nu8-249: the block before the NU8 height follows NU7, and C++ and Rust agree
    // on both sides of the boundary.
    const auto& params = RegtestActivateNU8(false, H);
    auto rustNetwork = Params().RustNetwork();
    EXPECT_EQ(CurrentEpochBranchId(H - 1, params), BranchId(Consensus::UPGRADE_NU7));
    EXPECT_EQ(CurrentEpochBranchId(H, params), NU8_BRANCH_ID);
    EXPECT_EQ(consensus::branch_id(*rustNetwork, H - 1), BranchId(Consensus::UPGRADE_NU7));
    EXPECT_EQ(consensus::branch_id(*rustNetwork, H), NU8_BRANCH_ID);
    // nd-38: at equal heights the later upgrade wins, as in Zakura.
    UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU7, H);
    EXPECT_EQ(CurrentEpochBranchId(H - 1, params), BranchId(Consensus::UPGRADE_NU6_3));
    EXPECT_EQ(CurrentEpochBranchId(H, params), NU8_BRANCH_ID);
    EXPECT_EQ(consensus::branch_id(*Params().RustNetwork(), H), NU8_BRANCH_ID);
    RegtestDeactivateNU8();
}

// case-144 (nu8-4, nu8-250, nu8-313; D-1): NU8 activates on Testnet at 4,726,000, the
// height in Zakura (zakura-chain parameters/constants.rs, zakura #2956) and in Common's
// Testnet table (common #853). C++ and Rust agree on the branch at H - 1, H and H + 1, and
// NU8 keeps NU7's spacing, averaging window and minimum-difficulty gap. Mainnet has no NU8
// height.
TEST(NU8Upgrades, TestnetActivatesAt4726000) {
    constexpr int testnetNU8 = 4726000;
    const auto& testnet = Params(CBaseChainParams::TESTNET);
    const auto& params = testnet.GetConsensus();
    EXPECT_EQ(params.vUpgrades[Consensus::UPGRADE_NU8].nActivationHeight, testnetNU8);
    EXPECT_EQ(params.vUpgrades[Consensus::UPGRADE_NU8].nProtocolVersion, 170200);
    EXPECT_EQ(params.vUpgrades[Consensus::UPGRADE_NU7].nActivationHeight, 4465026);

    const auto rustNetwork = testnet.RustNetwork();
    for (const auto& [height, upgrade] : std::vector<std::tuple<int, Consensus::UpgradeIndex>>{
             {testnetNU8 - 1, Consensus::UPGRADE_NU7},
             {testnetNU8, Consensus::UPGRADE_NU8},
             {testnetNU8 + 1, Consensus::UPGRADE_NU8}}) {
        EXPECT_EQ(CurrentEpoch(height, params), upgrade) << height;
        EXPECT_EQ(CurrentEpochBranchId(height, params), BranchId(upgrade)) << height;
        EXPECT_EQ(consensus::branch_id(*rustNetwork, height), BranchId(upgrade)) << height;
        EXPECT_EQ(params.PoWTargetSpacing(height), 25) << height;
        EXPECT_EQ(params.PoWAveragingWindow(height), 102) << height;
        EXPECT_EQ(params.MinDifficultyGap(height), 450) << height;
    }
    EXPECT_EQ(CurrentEpochBranchId(testnetNU8, params), NU8_BRANCH_ID);
    EXPECT_FALSE(params.NetworkUpgradeActive(testnetNU8 - 1, Consensus::UPGRADE_NU8));
    EXPECT_TRUE(params.NetworkUpgradeActive(testnetNU8, Consensus::UPGRADE_NU8));

    // Never an NU8 Mainnet height (rules.md).
    const auto& mainnet = Params(CBaseChainParams::MAIN).GetConsensus();
    EXPECT_EQ(mainnet.vUpgrades[Consensus::UPGRADE_NU8].nActivationHeight,
              Consensus::NetworkUpgrade::NO_ACTIVATION_HEIGHT);
    EXPECT_EQ(CurrentEpochBranchId(testnetNU8, mainnet), BranchId(Consensus::UPGRADE_NU7));
}

// case-3, nu8-10, nu8-128: from NU8, a v5 or v6 transaction must commit to the NU8 branch.
TEST(NU8Upgrades, StaleBranchIdRejectsFromNU8) {
    const auto& params = RegtestActivateNU8(false, H);
    const uint32_t nu7 = BranchId(Consensus::UPGRADE_NU7);

    for (int32_t version : {ZIP225_TX_VERSION, V6_TX_VERSION}) {
        const CTransaction stale(EmptyTransaction(version, nu7, H + 10));
        const CTransaction current(EmptyTransaction(version, NU8_BRANCH_ID, H + 10));

        EXPECT_EQ(ContextualReject(stale, H - 1, true), std::nullopt) << version;
        int dos = 0;
        EXPECT_EQ(ContextualReject(stale, H, true, &dos), "bad-tx-consensus-branch-id-mismatch") << version;
        EXPECT_EQ(dos, 100);
        EXPECT_EQ(ContextualReject(stale, H, false, &dos), "bad-tx-consensus-branch-id-mismatch") << version;
        EXPECT_EQ(dos, 10);
        EXPECT_EQ(ContextualReject(current, H, true), std::nullopt) << version;
        EXPECT_EQ(ContextualReject(current, H - 1, true), "bad-tx-consensus-branch-id-mismatch") << version;
    }

    // The wallet builds with the branch of the height it builds for, and caps the
    // expiry before NU8, so a transaction built at H - 1 never reaches an NU8 block.
    const auto before = CreateNewContextualCMutableTransaction(params, H - 1, false);
    EXPECT_EQ(before.nConsensusBranchId, nu7);
    EXPECT_EQ(before.nExpiryHeight, H - 1);
    EXPECT_EQ(CreateNewContextualCMutableTransaction(params, H, false).nConsensusBranchId, NU8_BRANCH_ID);

    // Once the next block is an NU8 block, the mempool drops NU7 transactions.
    CTxMemPool pool(CFeeRate(0));
    const CTransaction stale(EmptyTransaction(ZIP225_TX_VERSION, nu7, H + 10));
    const CTransaction current(EmptyTransaction(ZIP225_TX_VERSION, NU8_BRANCH_ID, H + 11));
    pool.addUnchecked(stale.GetHash(), CTxMemPoolEntry(stale, 0, 0, H - 1, true, false, 0, nu7));
    pool.addUnchecked(current.GetHash(), CTxMemPoolEntry(current, 0, 0, H - 1, true, false, 0, NU8_BRANCH_ID));
    pool.removeWithoutBranchId(NU8_BRANCH_ID);
    EXPECT_FALSE(pool.exists(stale.GetHash()));
    EXPECT_TRUE(pool.exists(current.GetHash()));

    RegtestDeactivateNU8();
}

// case-4: a v6 transaction whose Orchard bundle uses a pre-NU6.3 branch. Common's encoder
// refuses this form (draft common#852), so the test splices a stored NU6.2 Orchard
// bundle into v6 framing: the v5 and v6 Orchard bundle encodings are the same
// (zcash_primitives components/orchard.rs read_v5_bundle, read_v6_bundle). zcashd-compat
// must reject it at parse or by the branch-ID check, and must not crash.
TEST(NU8Upgrades, V6OrchardUnderPreNU63BranchRejects) {
    RegtestActivateNU8(false, H);

    std::vector<unsigned char> bytes = ParseHex(txdataOrchardToOrchardNU6point2);
    ASSERT_GT(bytes.size(), 12U);
    // v5 header and version group ID become v6 ones; the NU6.2 branch ID stays.
    const std::vector<unsigned char> v6Header = {0x06, 0x00, 0x00, 0x80, 0x98, 0xb6, 0x84, 0xd8};
    std::copy(v6Header.begin(), v6Header.end(), bytes.begin());
    ASSERT_EQ(ReadLE32(&bytes[8]), BranchId(Consensus::UPGRADE_NU6_2));
    // A v6 transaction ends with an Ironwood bundle; this one is empty.
    bytes.push_back(0x00);

    std::optional<std::string> rejection;
    try {
        CDataStream ss(bytes, SER_NETWORK, PROTOCOL_VERSION);
        CTransaction tx;
        ss >> tx;
        ASSERT_EQ(tx.nVersion, V6_TX_VERSION);
        ASSERT_TRUE(tx.GetOrchardBundle().IsPresent());
        rejection = ContextualReject(tx, H, true);
        EXPECT_EQ(rejection, "bad-tx-consensus-branch-id-mismatch");
    } catch (const RustPanicError& e) {
        ADD_FAILURE() << "Unexpected Rust panic during parse: " << e.what();
    } catch (const rust::Error& e) {
        if (IsRustPanic(e)) {
            ADD_FAILURE() << "Unexpected Rust panic during parse: " << e.what();
        } else {
            rejection = std::string("parse: ") + e.what();
        }
    } catch (const std::exception& e) {
        rejection = std::string("parse: ") + e.what();
    }
    EXPECT_TRUE(rejection.has_value());
    if (rejection.has_value()) {
        EXPECT_EQ(rejection->find(RUST_PANIC_PREFIX), std::string::npos) << *rejection;
        RecordProperty("rejection", rejection.value());
    }

    RegtestDeactivateNU8();
}

// case-77, nu8-10: v5 and v6 legacy inputs sign under the NU8 branch with every defined
// hash type. An undefined hash type has no digest, so the check fails.
TEST(NU8Upgrades, V5AndV6HashTypesSignUnderNU8) {
    RegtestActivateNU8(false, H);
    const uint32_t nu7 = BranchId(Consensus::UPGRADE_NU7);

    CBasicKeyStore keystore;
    const CKey key = CKey::TestOnlyRandomKey(true);
    keystore.AddKey(key);
    const CScript scriptPubKey = CScript() << ToByteVector(key.GetPubKey()) << OP_CHECKSIG;
    const CTxOut prevOut(50000, scriptPubKey);

    for (int32_t version : {ZIP225_TX_VERSION, V6_TX_VERSION}) {
        CMutableTransaction mtx = EmptyTransaction(version, NU8_BRANCH_ID, H + 10);
        mtx.vin.emplace_back(COutPoint(uint256S("01"), 0));
        mtx.vout.emplace_back(40000, scriptPubKey);

        auto verify = [&](const CMutableTransaction& signedTx, uint32_t branchId) {
            const CTransaction tx(signedTx);
            const PrecomputedTransactionData txdata(tx, {prevOut});
            ScriptError err;
            return VerifyScript(
                tx.vin[0].scriptSig, scriptPubKey, MANDATORY_SCRIPT_VERIFY_FLAGS,
                TransactionSignatureChecker(&tx, txdata, 0, prevOut.nValue), branchId, &err);
        };

        for (int hashType : {int(SIGHASH_ALL), int(SIGHASH_NONE), int(SIGHASH_SINGLE)}) {
            for (int anyoneCanPay : {0, int(SIGHASH_ANYONECANPAY)}) {
                CMutableTransaction signedTx = mtx;
                const PrecomputedTransactionData txdata(signedTx, {prevOut});
                ASSERT_TRUE(SignSignature(
                    keystore, scriptPubKey, signedTx, txdata, 0, prevOut.nValue,
                    hashType | anyoneCanPay, NU8_BRANCH_ID));
                EXPECT_TRUE(verify(signedTx, NU8_BRANCH_ID)) << version << " " << (hashType | anyoneCanPay);
            }
        }

        // The ZIP 244 digest commits to the transaction's branch ID: a signature made
        // for the NU7 branch fails once the transaction carries the NU8 branch.
        {
            CMutableTransaction signedTx = mtx;
            signedTx.nConsensusBranchId = nu7;
            const PrecomputedTransactionData txdata(signedTx, {prevOut});
            ASSERT_TRUE(SignSignature(keystore, scriptPubKey, signedTx, txdata, 0, prevOut.nValue, SIGHASH_ALL, nu7));
            EXPECT_TRUE(verify(signedTx, nu7)) << version;
            signedTx.nConsensusBranchId = NU8_BRANCH_ID;
            EXPECT_FALSE(verify(signedTx, NU8_BRANCH_ID)) << version;
        }

        // Undefined hash types 0x00, 0x04, and 0x84 give no digest.
        CMutableTransaction signedTx = mtx;
        {
            const PrecomputedTransactionData txdata(signedTx, {prevOut});
            ASSERT_TRUE(SignSignature(keystore, scriptPubKey, signedTx, txdata, 0, prevOut.nValue, SIGHASH_ALL, NU8_BRANCH_ID));
        }
        CScript::const_iterator pc = signedTx.vin[0].scriptSig.begin();
        opcodetype opcode;
        std::vector<unsigned char> sig;
        ASSERT_TRUE(signedTx.vin[0].scriptSig.GetOp(pc, opcode, sig));
        for (unsigned char undefined : {0x00, 0x04, 0x84}) {
            std::vector<unsigned char> badSig = sig;
            badSig.back() = undefined;
            CMutableTransaction badTx = signedTx;
            badTx.vin[0].scriptSig = CScript() << badSig;
            EXPECT_FALSE(verify(badTx, NU8_BRANCH_ID)) << version << " " << int(undefined);
        }
    }

    RegtestDeactivateNU8();
}

// case-120, nu8-252: the expiry cap below the next activation height and the 120-block
// default delta carry into NU8.
TEST(NU8Upgrades, ExpiryAtTheActivationBoundary) {
    const auto& params = RegtestActivateNU8(false, H);

    // (a) Built at H - 5 under NU7, the transaction expires at H - 1: it is valid at
    // H - 1, and expired and under the wrong branch at H.
    const CTransaction early(CreateNewContextualCMutableTransaction(params, H - 5, false));
    EXPECT_EQ(early.GetConsensusBranchId(), BranchId(Consensus::UPGRADE_NU7));
    EXPECT_EQ(early.nExpiryHeight, H - 1);
    EXPECT_EQ(ContextualReject(early, H - 1, true), std::nullopt);
    EXPECT_TRUE(IsExpiredTx(early, H));
    EXPECT_EQ(ContextualReject(early, H, true), "tx-overwinter-expired");
    CMutableTransaction unexpired(early);
    unexpired.nExpiryHeight = H + 10;
    EXPECT_EQ(ContextualReject(CTransaction(unexpired), H, true), "bad-tx-consensus-branch-id-mismatch");

    // From NU8 the default delta stays 120 blocks (DEFAULT_POST_NU7_TX_EXPIRY_DELTA).
    for (int height : {H, H + 1}) {
        const auto mtx = CreateNewContextualCMutableTransaction(params, height, false);
        EXPECT_EQ(mtx.nVersion, ZIP225_TX_VERSION) << height;
        EXPECT_EQ(mtx.nConsensusBranchId, NU8_BRANCH_ID) << height;
        EXPECT_EQ(mtx.nExpiryHeight, height + 120) << height;
    }
    // requireV4 is ignored from NU7, and still from NU8 (ZIP 2003).
    EXPECT_EQ(CurrentTxVersionInfo(params, H, true).nVersion, ZIP225_TX_VERSION);

    // (c) The expiry threshold (case-10) is unchanged at NU8.
    for (const auto& [expiry, expected] : std::vector<std::pair<uint32_t, std::optional<std::string>>>{
             {TX_EXPIRY_HEIGHT_THRESHOLD - 1, std::nullopt},
             {TX_EXPIRY_HEIGHT_THRESHOLD, "bad-tx-expiry-height-too-high"}}) {
        const CTransaction tx(EmptyTransaction(ZIP225_TX_VERSION, NU8_BRANCH_ID, expiry));
        EXPECT_EQ(ContextualReject(tx, H, true), expected) << expiry;
    }

    RegtestDeactivateNU8();
}

// case-127, nu8-251: the ZIP 218 block limits of NU7 hold at NU8.
TEST(NU8Upgrades, NU7ShieldedLimitsHoldAtNU8) {
    const auto& params = RegtestActivateNU8(false, H);
    EXPECT_EQ(params.PoWTargetSpacing(H), Consensus::POST_NU7_POW_TARGET_SPACING);

    CBlockIndex prev;
    prev.nHeight = H - 1;

    auto blockWithSaplingIOs = [&](size_t spends) {
        CMutableTransaction coinbase = CreateNewContextualCMutableTransaction(params, H, false);
        coinbase.vin.resize(1);
        coinbase.vin[0].prevout.SetNull();
        coinbase.vin[0].scriptSig = CScript() << H << OP_0;
        coinbase.vout.emplace_back(0, CScript() << OP_TRUE);
        coinbase.nExpiryHeight = H;

        CMutableTransaction shielded = EmptyTransaction(ZIP225_TX_VERSION, NU8_BRANCH_ID, H + 10);
        shielded.saplingBundle = sapling::test_only_invalid_bundle(spends, 0, 0);

        CBlock block;
        block.vtx.push_back(CTransaction(coinbase));
        block.vtx.push_back(CTransaction(shielded));
        return block;
    };

    for (const auto& [spends, expected] : std::vector<std::pair<size_t, std::optional<std::string>>>{
             {SAPLING_BLOCK_IO_LIMIT, std::nullopt},
             {SAPLING_BLOCK_IO_LIMIT + 1, "bad-blk-sapling-ios"}}) {
        CValidationState state;
        const bool ok = ContextualCheckBlock(blockWithSaplingIOs(spends), state, Params(), &prev, true);
        EXPECT_EQ(ok, !expected.has_value()) << spends << " " << state.GetRejectReason();
        if (expected) {
            EXPECT_EQ(state.GetRejectReason(), expected.value());
        }
    }

    // The Orchard and Ironwood limits and the global budget use the same counts.
    ShieldedActionCounts counts;
    counts.orchardActions = ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT;
    EXPECT_EQ(counts.ExceededLimit(), std::nullopt);
    counts.orchardActions += 1;
    EXPECT_EQ(counts.ExceededLimit(), "bad-blk-orchard-actions");
    counts.orchardActions = 0;
    counts.ironwoodActions = ORCHARD_PROTOCOL_BLOCK_ACTION_LIMIT + 1;
    EXPECT_EQ(counts.ExceededLimit(), "bad-blk-ironwood-actions");

    RegtestDeactivateNU8();
}
