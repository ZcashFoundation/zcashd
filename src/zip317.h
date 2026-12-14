// Copyright (c) 2023-2023 The Zcash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

#ifndef ZCASH_ZIP317_H
#define ZCASH_ZIP317_H

#include "amount.h"
#include "primitives/transaction.h"

#include <cstdint>
#include <cstddef>
#include <vector>

// Constants for fee calculation.
// ZIP 317 specifies 5000 zatoshis per logical action. This wallet charges 1000, which still
// covers the 400 that Zakura, the node it runs behind, requires for mempool acceptance.
static const CAmount MARGINAL_FEE = 1000;
static const size_t GRACE_ACTIONS = 2;
static const size_t P2PKH_STANDARD_INPUT_SIZE = 150;
/// The aggregate legacy transparent input bytes that one logical action covers in Zakura's mempool at
/// every height, and in the wallet's fees from NU8 (Common `TRANSPARENT_INPUT_BYTES_PER_ACTION`).
/// Before NU8 the wallet divides by P2PKH_STANDARD_INPUT_SIZE.
static const size_t TRANSPARENT_INPUT_BYTES_PER_ACTION = 160;
/// ZIP 317 revision 3 lets PQ and legacy inputs share the last partial action.
static const size_t PQ_INPUT_BYTES_PER_ACTION = 800;
static_assert(PQ_INPUT_BYTES_PER_ACTION % TRANSPARENT_INPUT_BYTES_PER_ACTION == 0);
static const size_t PQ_INPUT_DISCOUNT = PQ_INPUT_BYTES_PER_ACTION / TRANSPARENT_INPUT_BYTES_PER_ACTION;
static const size_t P2PKH_STANDARD_OUTPUT_SIZE = 34;

// Constants for block template construction.
static const int64_t WEIGHT_RATIO_SCALE = INT64_C(10000000000000000);
static const int64_t WEIGHT_RATIO_CAP = 4;
static const size_t DEFAULT_BLOCK_UNPAID_ACTION_LIMIT = 0;

/// Limit on the number of unpaid actions a transaction can have to be accepted to the mempool.
static const size_t DEFAULT_TX_UNPAID_ACTION_LIMIT = DEFAULT_BLOCK_UNPAID_ACTION_LIMIT;

// ZIP 317's own fee per logical action, which stock zcashd charges.
static const CAmount ZIP317_MARGINAL_FEE = 5000;

// The wallet refuses an explicit fee above this multiple of its conventional fee, as a likely
// mistake. It is the limit stock zcashd applies, `WEIGHT_RATIO_CAP` times its 5000 zatoshis per
// logical action, so every explicit fee that stock zcashd accepted is still accepted here.
// `-maxtxfee` still bounds the total fee of a transaction.
static const int64_t EXPLICIT_FEE_RATIO_CAP = WEIGHT_RATIO_CAP * ZIP317_MARGINAL_FEE / MARGINAL_FEE;

/// This is the lowest the conventional fee can be in ZIP 317.
static const CAmount MINIMUM_FEE = MARGINAL_FEE * GRACE_ACTIONS;

/// The fee per logical action that the mempool requires: Zakura's `zip317::MARGINAL_FEE`,
/// which its mempool and block templates use (decision D-14). The wallet and
/// `getstandardfee` keep paying MARGINAL_FEE, which covers it.
static const CAmount MEMPOOL_MARGINAL_FEE = 400;

/// The fee that the mempool requires for the two grace actions. It also caps the
/// size-based minimum relay fee, as Zakura's `MEMPOOL_TX_FEE_REQUIREMENT_CAP` does.
static const CAmount MEMPOOL_MINIMUM_FEE = MEMPOOL_MARGINAL_FEE * GRACE_ACTIONS;

/// Return the conventional fee for the given `logicalActionCount` calculated according to
/// <https://zips.z.cash/zip-0317#fee-calculation>.
CAmount CalculateConventionalFee(size_t logicalActionCount);

/// Return the conventional fee at the mempool's MEMPOOL_MARGINAL_FEE.
CAmount CalculateMempoolConventionalFee(size_t logicalActionCount);

/// Return the actions that `fee` leaves unpaid at the mempool's MEMPOOL_MARGINAL_FEE:
/// max(0, max(GRACE_ACTIONS, logicalActionCount) - floor(fee / MEMPOOL_MARGINAL_FEE)), as
/// Zakura's `zip317::unpaid_actions` computes it.
size_t CalculateMempoolUnpaidActionCount(size_t logicalActionCount, CAmount fee);

/// The bytes of the `sighashInfo` record that a v7 transaction encodes for each legacy and PQ
/// input (Zakura and Common `SIGHASH_INFO_V0`).
static const size_t V7_SIGHASH_INFO_SIZE = 2;
/// The bytes that ZIP 317 counts for a PQ input apart from its script: a 36-byte previous
/// output, a 4-byte sequence number and the `sighashInfo` of its authorizing record
/// (ZIP 273 "Fees"; Zakura `PQ_INPUT_FIXED_SIZE`).
static const size_t PQ_INPUT_FIXED_SIZE = 36 + 4 + V7_SIGHASH_INFO_SIZE;
/// The bytes that ZIP 317 counts for a PQ output: its 8-byte value, format, scheme and
/// 32-byte commitment (ZIP 273 "Fees"; Zakura `PQ_OUTPUT_BYTES`).
static const size_t PQ_OUTPUT_SIZE = 8 + 1 + 1 + 32;

/// Return the number of logical actions calculated according to
/// <https://zips.z.cash/zip-0317#fee-calculation>.
///
/// `pqInputScriptSizes` holds the script length of each PQ input of a v7 transaction, and
/// `pqOutputCount` its number of PQ outputs. Count each PQ input's fixed fields,
/// CompactSize prefix and script, then divide the aggregate PQ byte count by five
/// before combining it with the legacy inputs. Each PQ output contributes 42 bytes.
///
/// `legacySighashSize` adds the v7 sighash record to each legacy input when applicable.
/// `inputBytesPerAction` is 160 for NU8 and the mempool, 150 for earlier wallet estimates.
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
        size_t inputBytesPerAction);

#endif // ZCASH_ZIP317_H
