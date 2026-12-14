// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef ZCASH_TEST_NU8_CHAIN_SETUP_H
#define ZCASH_TEST_NU8_CHAIN_SETUP_H

#include "arith_uint256.h"
#include "chainparams.h"
#include "consensus/merkle.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "crypto/equihash.h"
#include "keystore.h"
#include "main.h"
#include "miner.h"
#include "pow.h"
#include "script/sign.h"
#include "streams.h"
#include "test/test_bitcoin.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include <rust/bridge.h>

#include <boost/test/unit_test.hpp>

#ifdef ENABLE_MINING

/**
 * A regtest chain with every upgrade through NU7 at height 1 and NU8 at `nu8Height`,
 * mined with BlockAssembler. zcashd-compat has no mining RPCs, so each NU8 Boost suite
 * (`src/test/nu8_<topic>_tests.cpp`) mines its own chain with this fixture.
 */
struct Nu8ChainSetup : public TestingSetup {
    /** The default NU8 height: the coinbase of height 1 is mature from height 101. */
    static constexpr int DEFAULT_NU8_HEIGHT = 105;

    const int nu8Height;
    std::vector<int> originalHeights;
    CBasicKeyStore keystore;
    CScript coinbaseScript;
    /** The coinbase transaction of the block at each height, starting at height 1. */
    std::vector<CTransaction> coinbaseTxns;

    explicit Nu8ChainSetup(int nu8HeightIn = DEFAULT_NU8_HEIGHT) :
        TestingSetup(CBaseChainParams::REGTEST), nu8Height(nu8HeightIn)
    {
        for (int idx = Consensus::BASE_SPROUT; idx < Consensus::MAX_NETWORK_UPGRADES; idx++) {
            originalHeights.push_back(Params().GetConsensus().vUpgrades[idx].nActivationHeight);
        }
        for (int idx = Consensus::UPGRADE_OVERWINTER; idx <= Consensus::UPGRADE_NU7; idx++) {
            UpdateNetworkUpgradeParameters(Consensus::UpgradeIndex(idx), 1);
        }
        UpdateNetworkUpgradeParameters(Consensus::UPGRADE_NU8, nu8Height);

        const CKey coinbaseKey = CKey::TestOnlyRandomKey(true);
        keystore.AddKey(coinbaseKey);
        coinbaseScript = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    }

    ~Nu8ChainSetup() {
        for (int idx = Consensus::BASE_SPROUT + 1; idx < Consensus::MAX_NETWORK_UPGRADES; idx++) {
            UpdateNetworkUpgradeParameters(Consensus::UpgradeIndex(idx), originalHeights[idx]);
        }
    }

    /** A template for the next block, with the mempool's transactions, paying coinbaseScript. */
    std::unique_ptr<CBlockTemplate> Template() {
        boost::shared_ptr<CReserveScript> script(new CReserveScript());
        script->reserveScript = coinbaseScript;
        return std::unique_ptr<CBlockTemplate>(BlockAssembler(Params()).CreateNewBlock(script));
    }

    /** Solves the Equihash proof of work for `block`. */
    static void Solve(CBlock& block) {
        const auto& consensus = Params().GetConsensus();
        eh_HashState eh_state = EhInitialiseState(consensus.nEquihashN, consensus.nEquihashK);
        CEquihashInput I{block};
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << I;
        eh_state.Update((unsigned char*)&ss[0], ss.size());
        bool found = false;
        do {
            block.nNonce = ArithToUint256(UintToArith256(block.nNonce) + 1);
            eh_HashState curr_state(eh_state);
            curr_state.Update(block.nNonce.begin(), block.nNonce.size());
            std::function<bool(std::vector<unsigned char>)> validBlock =
                [&block, &consensus](std::vector<unsigned char> soln) {
                    block.nSolution = soln;
                    return CheckProofOfWork(block.GetHash(), block.nBits, consensus);
                };
            found = EhBasicSolveUncancellable(consensus.nEquihashN, consensus.nEquihashK, curr_state, validBlock);
        } while (!found);
    }

    /** The next block with the mempool's transactions, solved but not processed. */
    CBlock NextBlock() {
        auto tmpl = Template();
        unsigned int extraNonce = 0;
        IncrementExtraNonce(tmpl.get(), chainActive.Tip(), extraNonce, Params().GetConsensus());
        CBlock block = tmpl->block;
        Solve(block);
        return block;
    }

    /** Mines the next block with the mempool's transactions, and requires it to become the tip. */
    CBlock MineBlock() {
        CBlock block = NextBlock();
        CValidationState state;
        ProcessNewBlock(state, Params(), NULL, &block, true, NULL);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
        coinbaseTxns.push_back(block.vtx[0]);
        return block;
    }

    /** Mines blocks until the tip is at nHeight. */
    void MineTo(int nHeight) {
        while (chainActive.Height() < nHeight) {
            MineBlock();
        }
    }

    /**
     * The next block with `coinbase` and then `txns`, solved but not processed. Unlike
     * NextBlock, it keeps the coinbase as given, so the coinbase may be a v7 transaction,
     * which has no coinbase script for IncrementExtraNonce to edit.
     */
    CBlock NextBlockWith(const CMutableTransaction& coinbase, const std::vector<CMutableTransaction>& txns) {
        auto tmpl = Template();
        CBlock block = tmpl->block;
        block.vtx.clear();
        block.vtx.push_back(coinbase);
        for (const auto& tx : txns) {
            block.vtx.push_back(tx);
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        if (Params().GetConsensus().NetworkUpgradeActive(chainActive.Height() + 1, Consensus::UPGRADE_NU5)) {
            block.hashBlockCommitments = DeriveBlockCommitmentsHash(
                tmpl->hashChainHistoryRoot, block.BuildAuthDataMerkleTree());
        }
        Solve(block);
        return block;
    }

    /** The reason that `block` is invalid at the tip, or nullopt if it is valid. */
    static std::optional<std::string> RejectAtTip(const CBlock& block) {
        LOCK(cs_main);
        CValidationState state;
        if (TestNewBlockAtTipValidity(state, Params(), block, false)) {
            return std::nullopt;
        }
        return state.GetRejectReason();
    }

    /**
     * Processes `block`, and returns its reject reason, or nullopt if it became the tip.
     * ActivateBestChain drops the reason that ConnectBlock gives, so this reads it with
     * RejectAtTip first.
     */
    std::optional<std::string> Process(const CBlock& block) {
        const auto atTip = RejectAtTip(block);
        CValidationState state;
        ProcessNewBlock(state, Params(), NULL, &block, true, NULL);
        if (chainActive.Tip()->GetBlockHash() != block.GetHash()) {
            return state.GetRejectReason().empty() ? atTip.value_or("not the tip") : state.GetRejectReason();
        }
        BOOST_REQUIRE_MESSAGE(!atTip.has_value(), "connected a block that failed its check: " + atTip.value_or(""));
        coinbaseTxns.push_back(block.vtx[0]);
        return std::nullopt;
    }

    /**
     * Mines the next block with `coinbase` and then `txns`, and requires it to become the
     * tip. `coinbase` may be a v7 coinbase transaction from V7Coinbase.
     */
    CBlock CreateAndProcessBlock(const std::vector<CMutableTransaction>& txns, const CMutableTransaction& coinbase) {
        CBlock block = NextBlockWith(coinbase, txns);
        const auto reject = Process(block);
        BOOST_REQUIRE_MESSAGE(!reject.has_value(), "block rejected: " + reject.value_or(""));
        return block;
    }

    /** The fields of a test v7 coinbase transaction (ZIP 248), which V7Coinbase builds. */
    struct V7CoinbaseSpec {
        uint32_t blockHeight = 0;
        CAmount blockSubsidy = 0;
        /** `mLockboxDeposits` as (lockboxId, value) pairs, in the order given. */
        std::vector<std::pair<uint32_t, CAmount>> deposits;
        /** The fees that the coinbase collects; the fee delta unless feeDelta is set. */
        CAmount fees = 0;
        /** Replaces the coinbase delta that the builder derives from the fields above. */
        std::optional<CAmount> coinbaseDelta;
        /** Replaces the fee delta. */
        std::optional<CAmount> feeDelta;
        /** Legacy outputs after the miner's output, such as funding stream outputs. */
        std::vector<CTxOut> outputs;
        /** PQ output values; PQ output j commits to v7_test::pq_commitment(j). */
        std::vector<CAmount> pqOutputs;
        /** The ZIP 233 amount, which the coinbase removes from circulation. */
        CAmount zip233Amount = 0;
        /** 94 bytes, the length that Zakura's block template uses. */
        std::vector<uint8_t> coinbaseData = std::vector<uint8_t>(94, 0x01);
    };

    /**
     * The fields of a valid v7 coinbase transaction for the next block, whose other
     * transactions pay `fees`: the block subsidy with the ZIP 237 reissuance bonus, the
     * lockbox deposits of GetV7CoinbaseIssuance, and an output for each funding stream
     * that pays an address.
     */
    V7CoinbaseSpec NextV7CoinbaseSpec(CAmount fees) {
        const auto& consensus = Params().GetConsensus();
        const int height = chainActive.Height() + 1;
        CAmount subsidy = consensus.GetBlockSubsidy(height);
        if (consensus.IsNSMReissuanceActive(height)) {
            BOOST_REQUIRE(chainActive.Tip()->nChainNSMValueBalance.has_value());
            subsidy += consensus.AdditionalBlockSubsidy(height, chainActive.Tip()->nChainNSMValueBalance.value());
        }
        V7CoinbaseSpec spec;
        spec.blockHeight = height;
        spec.blockSubsidy = subsidy;
        spec.deposits = GetV7CoinbaseIssuance(consensus, height, subsidy, fees).lockboxDeposits;
        spec.fees = fees;
        for (const auto& [recipient, value] : consensus.GetActiveFundingStreamElements(height, subsidy)) {
            if (const CScript* script = std::get_if<CScript>(&recipient)) {
                spec.outputs.emplace_back(value, *script);
            }
        }
        return spec;
    }

    /**
     * Builds the v7 coinbase transaction that `spec` describes. Its first output pays
     * `payTo` what the coinbase and fee deltas release, less the other outputs and the
     * ZIP 233 amount, so the value pool deltas sum to zero.
     */
    static CMutableTransaction V7Coinbase(const V7CoinbaseSpec& spec, const CScript& payTo) {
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
        // The builder's coinbase delta: ZIP 235 removes 60% of the fees, rounded down.
        CAmount released = spec.coinbaseDelta.value_or(spec.blockSubsidy - deposited - spec.fees * 6 / 10) +
                           spec.feeDelta.value_or(spec.fees);
        if (spec.coinbaseDelta) builder->set_delta(1, spec.coinbaseDelta.value());
        if (spec.feeDelta) builder->set_delta(5, spec.feeDelta.value());
        builder->set_zip233_amount(spec.zip233Amount);

        CAmount miner = released - spec.zip233Amount;
        for (const auto& out : spec.outputs) miner -= out.nValue;
        for (CAmount value : spec.pqOutputs) miner -= value;
        BOOST_REQUIRE_MESSAGE(miner >= 0, "the v7 coinbase outputs exceed what its deltas release");
        auto addOutput = [&](CAmount value, const CScript& script) {
            const std::vector<uint8_t> bytes(script.begin(), script.end());
            builder->add_legacy_output(value, {bytes.data(), bytes.size()});
        };
        if (miner > 0) {
            addOutput(miner, payTo);
        }
        for (const auto& out : spec.outputs) {
            addOutput(out.nValue, out.scriptPubKey);
        }
        for (size_t j = 0; j < spec.pqOutputs.size(); j++) {
            builder->add_pq_output(spec.pqOutputs[j], v7_test::pq_commitment(j));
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

    /** A valid v7 coinbase transaction for the next block, whose other transactions pay `fees`. */
    CMutableTransaction NextV7Coinbase(CAmount fees = 0) {
        return V7Coinbase(NextV7CoinbaseSpec(fees), coinbaseScript);
    }

    /**
     * A transaction for the next block that spends the coinbase output of the block at
     * `height` back to coinbaseScript, paying `fee`.
     */
    CMutableTransaction FeeTransaction(int height, CAmount fee) {
        const auto& consensus = Params().GetConsensus();
        const CTransaction& prev = coinbaseTxns.at(height - 1);
        const int nextHeight = chainActive.Height() + 1;

        CMutableTransaction mtx = CreateNewContextualCMutableTransaction(consensus, nextHeight, false);
        mtx.vin.emplace_back(COutPoint(prev.GetHash(), 0));
        mtx.vout.emplace_back(prev.vout[0].nValue - fee, coinbaseScript);
        const PrecomputedTransactionData txdata(mtx, {prev.vout[0]});
        BOOST_REQUIRE(SignSignature(
            keystore, prev.vout[0].scriptPubKey, mtx, txdata, 0, prev.vout[0].nValue, SIGHASH_ALL,
            CurrentEpochBranchId(nextHeight, consensus)));
        return mtx;
    }
};

#endif // ENABLE_MINING

#endif // ZCASH_TEST_NU8_CHAIN_SETUP_H
