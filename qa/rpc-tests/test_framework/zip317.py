#!/usr/bin/env python3
# Copyright (c) 2023-2024 The Zcash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

#
# zip317.py
#
# Utilities for ZIP 317 conventional fee specification, as defined in https://zips.z.cash/zip-0317.
#

from test_framework.mininode import COIN
from decimal import Decimal

# The fee per logical action, in zatoshis. ZIP 317 specifies 5000; zcashd-compat charges 1000
# (MARGINAL_FEE in src/zip317.h). See https://zips.z.cash/zip-0317#fee-calculation.
MARGINAL_FEE = 1000

# The lower bound on the number of logical actions in a tx, for purposes of fee calculation. See
# https://zips.z.cash/zip-0317#fee-calculation.
GRACE_ACTIONS = 2

# The fee per logical action that the mempool requires, as Zakura's does
# (MEMPOOL_MARGINAL_FEE in src/zip317.h). The wallet still pays MARGINAL_FEE.
MEMPOOL_MARGINAL_FEE = 400

# The minimum ZIP 317 fee.
MINIMUM_FEE = MARGINAL_FEE * GRACE_ACTIONS

# Limits the relative probability of picking a given transaction to be at most `WEIGHT_RATIO_CAP`
# times greater than a transaction that pays exactly the conventional fee. See
# https://zips.z.cash/zip-0317#recommended-algorithm-for-block-template-construction
WEIGHT_RATIO_CAP = 4

# The wallet refuses an explicit fee above this multiple of its conventional fee
# (EXPLICIT_FEE_RATIO_CAP in src/zip317.h): the limit stock zcashd applies, 4 times its 5000
# zatoshis per logical action.
ZIP317_MARGINAL_FEE = 5000
EXPLICIT_FEE_RATIO_CAP = WEIGHT_RATIO_CAP * ZIP317_MARGINAL_FEE // MARGINAL_FEE

# Default limit on the number of unpaid actions in a block. See
# https://zips.z.cash/zip-0317#recommended-algorithm-for-block-template-construction
DEFAULT_BLOCK_UNPAID_ACTION_LIMIT = 0

# The zcashd RPC sentinel value to indicate the conventional_fee when a positional argument is
# required.
ZIP_317_FEE = None

def conventional_fee_zats(logical_actions):
    return MARGINAL_FEE * max(GRACE_ACTIONS, logical_actions)

def conventional_fee(logical_actions):
    return Decimal(conventional_fee_zats(logical_actions)) / COIN
