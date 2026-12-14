// Copyright (c) 2023-2023 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#include "zip317.h"

#include <algorithm>

static size_t ceil_div(size_t num, size_t den) {
    return (num + den - 1)/den;
}

CAmount CalculateConventionalFee(size_t logicalActionCount) {
    return MARGINAL_FEE * std::max(GRACE_ACTIONS, logicalActionCount);
}

CAmount CalculateMempoolConventionalFee(size_t logicalActionCount) {
    return MEMPOOL_MARGINAL_FEE * std::max(GRACE_ACTIONS, logicalActionCount);
}

size_t CalculateMempoolUnpaidActionCount(size_t logicalActionCount, CAmount fee) {
    return std::max(
        int64_t {0},
        (int64_t) std::max(GRACE_ACTIONS, logicalActionCount) - (fee / MEMPOOL_MARGINAL_FEE));
}

template<typename T>
static size_t GetTxIOFieldSize(const std::vector<T>& txIOs) {
    auto size = GetSerializeSize(txIOs, SER_NETWORK, PROTOCOL_VERSION);
    auto countSize = GetSizeOfCompactSize(txIOs.size());
    return size - countSize;
}

size_t CalculateLogicalActionCount(
        const std::vector<CTxIn>& vin,
        const std::vector<CTxOut>& vout,
        unsigned int joinSplitCount,
        unsigned int saplingSpendCount,
        unsigned int saplingOutputCount,
        unsigned int orchardActionCount,
        const std::vector<size_t>& pqInputScriptSizes,
        size_t pqOutputCount,
        size_t legacySighashSize,
        size_t inputBytesPerAction) {
    const size_t legacyInputBytes = GetTxIOFieldSize(vin) + legacySighashSize * vin.size();
    size_t pqInputBytes = 0;
    for (size_t scriptSize : pqInputScriptSizes) {
        pqInputBytes += PQ_INPUT_FIXED_SIZE + GetSizeOfCompactSize(scriptSize) + scriptSize;
    }
    // Scale once so legacy and PQ inputs can share a partial action (ZIP 317 revision 3).
    const size_t tx_in_total_size = legacyInputBytes + ceil_div(pqInputBytes, PQ_INPUT_DISCOUNT);
    const size_t tx_out_total_size = GetTxIOFieldSize(vout) + PQ_OUTPUT_SIZE * pqOutputCount;

    return std::max(ceil_div(tx_in_total_size, inputBytesPerAction),
                    ceil_div(tx_out_total_size, P2PKH_STANDARD_OUTPUT_SIZE)) +
           2 * joinSplitCount +
           std::max(saplingSpendCount, saplingOutputCount) +
           orchardActionCount;
}
