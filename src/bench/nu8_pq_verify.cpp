// Copyright (c) 2026 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "bench.h"

#include "consensus/consensus.h"
#include "serialize.h"
#include "test/nu8_pq_spend.h"
#include "version.h"

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace nu8_pq;

// The Bonsai cost of a full block (lane scripts-1, item 9; nd-35): case-124's block of
// single-key PQ spends, 252 inputs in 2,000,000 bytes (MAX_BLOCK_SIZE), verified with
// `Precomputed::verify_pq_input` on one thread, outside CCheckQueue. One iteration
// verifies every input of the block. ZIP 274 bounds a block at 256 × 62 µs ≈ 16 ms on one
// core.
static void Nu8PqVerifyFullBlock(benchmark::State& state)
{
    constexpr size_t INPUTS = 252;
    constexpr size_t INPUTS_PER_TX = 21;
    const Seed seed = KeySeed(1);
    const CScript body = SingleKeyBody(KeyOf(seed));

    std::vector<Spend> spends;
    std::vector<PrecomputedTransactionData> txdata;
    size_t blockBytes = 0;
    for (size_t first = 0; first < INPUTS; first += INPUTS_PER_TX) {
        Spend spend;
        for (size_t j = 0; j < INPUTS_PER_TX; j++) {
            spend.pq.push_back({TestPrevout(first + j), PqCoin(1000, body), InputScript({}, body)});
        }
        spend.outputs.push_back(LegacyOutput(1000 * INPUTS_PER_TX, CScript() << OP_TRUE));
        spend.Build();
        for (size_t j = 0; j < INPUTS_PER_TX; j++) {
            spend.SignSingleKey(j, seed);
        }
        blockBytes += ::GetSerializeSize(spend.tx, SER_NETWORK, PROTOCOL_VERSION);
        spends.push_back(spend);
    }
    if (blockBytes > MAX_BLOCK_SIZE) {
        throw std::logic_error("the transactions do not fit in a block");
    }
    for (const Spend& spend : spends) {
        txdata.push_back(spend.Precompute());
    }

    size_t blocks = 0;
    benchmark::clock::duration elapsed{};
    while (state.KeepRunning()) {
        const auto start = benchmark::clock::now();
        for (const auto& data : txdata) {
            for (uint32_t j = 0; j < INPUTS_PER_TX; j++) {
                if (data.v7Precomputed.value()->verify_pq_input(j) != 0) {
                    throw std::logic_error("a PQ input failed to verify");
                }
            }
        }
        elapsed += benchmark::clock::now() - start;
        blocks++;
    }

    if (blocks > 0) {
        const double perBlockMs = std::chrono::duration<double, std::milli>(elapsed).count() / blocks;
        std::cout << "Nu8PqVerifyFullBlock: " << INPUTS << " PQ inputs in " << blockBytes
                  << " transaction bytes; " << perBlockMs << " ms per block, "
                  << perBlockMs * 1000 / INPUTS << " us per verification, over " << blocks << " blocks"
                  << std::endl;
    }
}

BENCHMARK(Nu8PqVerifyFullBlock);
