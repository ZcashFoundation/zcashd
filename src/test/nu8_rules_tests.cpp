// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "test/nu8_chain_setup.h"

#include "key_io.h"
#include "util/system.h"
#include "zcash/address/sapling.hpp"

#include <rust/init.h>

#include <mutex>
#include <optional>

// The miner and ZIP 219: from NU8, a coinbase transaction has no Sapling outputs.

#ifdef ENABLE_MINING

namespace {

/** Loads Sapling proving keys once so pre-NU8 Sapling coinbases can be constructed. */
void LoadSaplingProvingParameters()
{
    static std::once_flag loaded;
    std::call_once(loaded, [] {
        const fs::path sprout_groth16 = ZC_GetParamsDir() / "sprout-groth16.params";
        static_assert(
            sizeof(fs::path::value_type) == sizeof(codeunit),
            "librustzcash not configured correctly");
        const auto sprout_groth16_str = sprout_groth16.native();
        init::zksnark_params(
            rust::String(
                reinterpret_cast<const codeunit*>(sprout_groth16_str.data()),
                sprout_groth16_str.size()),
            true);
    });
}

/** Temporarily installs a regtest funding stream and restores the previous slot on exit. */
class ScopedFundingStream
{
    Consensus::FundingStreamIndex idx;
    std::optional<Consensus::FundingStream> previous;

public:
    ScopedFundingStream(Consensus::FundingStreamIndex idxIn, const Consensus::FundingStream& fs) :
        idx(idxIn), previous(Params().GetConsensus().vFundingStreams[idxIn])
    {
        UpdateFundingStreamParameters(idx, fs);
    }

    ~ScopedFundingStream()
    {
        UpdateFundingStreamParameters(idx, previous);
    }
};

/** A regtest chain whose second block activates NU8 (H - 1 = 1 pre-NU8, H = 2 NU8). */
struct Nu8FromHeightTwoSetup : public Nu8ChainSetup {
    Nu8FromHeightTwoSetup() : Nu8ChainSetup(2) {}

    /** Mines the next block paying `minerAddress`, requiring it to become the tip. */
    CBlock MineToAddress(const MinerAddress& minerAddress)
    {
        std::unique_ptr<CBlockTemplate> tmpl(
            BlockAssembler(Params()).CreateNewBlock(minerAddress));
        unsigned int extraNonce = 0;
        IncrementExtraNonce(tmpl.get(), chainActive.Tip(), extraNonce, Params().GetConsensus());
        CBlock block = tmpl->block;
        Solve(block);
        CValidationState state;
        ProcessNewBlock(state, Params(), NULL, &block, true, NULL);
        BOOST_REQUIRE_MESSAGE(
            chainActive.Tip()->GetBlockHash() == block.GetHash(),
            "block rejected: " + FormatStateMessage(state));
        coinbaseTxns.push_back(block.vtx[0]);
        return block;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(nu8_rules_tests, Nu8FromHeightTwoSetup)

// ZIP 219: before NU8 (H - 1), mining to a Sapling miner address succeeds; from NU8 (H),
// the miner refuses a Sapling miner address with a clear error. A coinbase with a Sapling
// output would fail bad-cb-has-output-description.
BOOST_AUTO_TEST_CASE(miner_refuses_a_sapling_address_from_nu8)
{
    LoadSaplingProvingParameters();
    const MinerAddress sapling = libzcash::SaplingSpendingKey::random().default_address();

    // At H - 1 (height 1, before NU8), Sapling coinbase mining still succeeds.
    const CBlock preNu8 = MineToAddress(sapling);
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height - 1);
    BOOST_CHECK_EQUAL(preNu8.vtx[0].GetSaplingOutputsCount(), 1u);

    // At H (height 2, NU8), Sapling miner addresses are refused.
    BOOST_CHECK_EXCEPTION(
        BlockAssembler(Params()).CreateNewBlock(sapling),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string(e.what()).find("invalid from NU8") != std::string::npos;
        });

    // A transparent miner address still mines at H.
    MineBlock();
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height);
}

// ZIP 219: before NU8 (H - 1), a Sapling funding stream recipient succeeds; from NU8 (H),
// the miner refuses Sapling funding stream recipients with a clear error.
BOOST_AUTO_TEST_CASE(miner_refuses_a_sapling_funding_stream_from_nu8)
{
    LoadSaplingProvingParameters();
    const auto& consensus = Params().GetConsensus();
    const int startHeight = nu8Height - 1;
    const int endHeight = nu8Height + 2;
    const size_t periods = consensus.FundingPeriodIndex(startHeight, endHeight - 1) + 1;
    const std::string saplingAddr =
        KeyIO(Params()).EncodePaymentAddress(libzcash::SaplingSpendingKey::random().default_address());
    const std::vector<std::string> addresses(periods, saplingAddr);
    const auto stream = Consensus::FundingStream::ParseFundingStream(
        consensus, Params(), startHeight, endHeight, addresses, false);

    {
        ScopedFundingStream scoped(Consensus::FS_ZIP214_BP, stream);

        // At H - 1 (height 1, before NU8), a Sapling funding stream still mines.
        const CBlock preNu8 = MineBlock();
        BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height - 1);
        BOOST_CHECK_EQUAL(preNu8.vtx[0].GetSaplingOutputsCount(), 1u);

        // At H (height 2, NU8), Sapling funding stream recipients are refused.
        BOOST_CHECK_EXCEPTION(
            Template(),
            std::runtime_error,
            [](const std::runtime_error& e) {
                return std::string(e.what()).find(
                           "Sapling funding stream recipients are invalid from NU8") !=
                       std::string::npos;
            });
    }

    // With the Sapling funding stream cleared, mining succeeds at H.
    MineBlock();
    BOOST_CHECK_EQUAL(chainActive.Height(), nu8Height);
}

BOOST_AUTO_TEST_SUITE_END()

#endif // ENABLE_MINING
