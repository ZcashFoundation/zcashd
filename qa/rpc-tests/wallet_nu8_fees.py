#!/usr/bin/env python3
# Copyright (c) 2026 The Zcash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""Fees and chained spends of PQ sends on a chain that zakurad mines.

Covers case-195 and case-196 with oracle W: zcashd-compat's wallet builds each send, and
zakurad accepts it into its mempool and mines it.

- case-196: on case-187's shape (one PQ input, a P2PKH output and PQ change), the default
  fee is 1,000 per ZIP 317 action. Explicit fees of 400 per action (the mempool minimum)
  and 4 × 5,000 per action (the wallet's ratio cap) accept. The wallet refuses one
  zatoshi above the cap.
- case-195: four PQ sends in a row, each spending the previous send's unconfirmed PQ
  change. zakurad admits a mempool group of at most 3 transactions, so sends 1 to 3
  accept and the wallet refuses the fourth.

The script reuses `wallet_pq_spend.py`'s pair of nodes and its funding.
"""
import argparse
from contextlib import ExitStack
from decimal import Decimal
from pathlib import Path
import tempfile

from wallet_pq_spend import (
    COIN,
    MARGINAL_FEE,
    PQ_INPUT_ACTIONS,
    Pair,
    assert_equal,
    fund,
    pq_address,
    setup,
)

# The mempool's fee per ZIP 317 action (MEMPOOL_MARGINAL_FEE, mp-3).
MEMPOOL_MARGINAL_FEE = 400
# The wallet's ratio cap on explicit fees (EXPLICIT_FEE_RATIO_CAP in src/zip317.h).
EXPLICIT_FEE_RATIO_CAP = 4 * 5_000 // MARGINAL_FEE


def zec(zats):
    return Decimal(zats) / COIN


def exercise(args, root):
    with ExitStack() as stack:
        pair = Pair(args, root, stack)
        with ExitStack() as initial:
            keys = setup(pair, initial)
        pair.start(keys["miner"])
        fund(pair, keys)
        a_pq, _, types = pq_address(pair, keys["a"])
        assert_equal(types, {"pq"})
        # One PQ coin, from the P2PKH coin (case-184). Every later send spends it or its
        # PQ change.
        pair.send(keys["taddr2"], [{"address": a_pq, "amount": 1}])
        to = [{"address": keys["taddr3"], "amount": Decimal("0.01")}]
        conventional = PQ_INPUT_ACTIONS * MARGINAL_FEE

        # case-196: the default fee, and explicit fees at the mempool minimum and at the cap.
        txid = pair.send(a_pq, to)
        assert_equal(pair.fee(txid), conventional)
        for fee in (PQ_INPUT_ACTIONS * MEMPOOL_MARGINAL_FEE, EXPLICIT_FEE_RATIO_CAP * conventional):
            txid = pair.send(a_pq, to, fee=zec(fee))
            assert_equal(pair.fee(txid), fee)
        pair.refused(a_pq, to, "times the conventional fee", fee=zec(EXPLICIT_FEE_RATIO_CAP * conventional + 1))

        # case-195: three chained sends of unconfirmed PQ change enter the mempool together.
        chain = []
        for _ in range(3):
            txid = pair.operation(pair.wallet("z_sendmany", a_pq, to, 0, None, "NoPrivacy"))
            pair.accepted(txid)
            chain.append(txid)
        assert set(chain) <= set(pair.zakura("getrawmempool")), chain
        pair.refused(a_pq, to, "mempool group", minconf=0)
        pair.mine()
        for txid in chain:
            mined = pair.zakura("getrawtransaction", txid, 1)
            assert mined.get("confirmations", 0) >= 1, mined
        # After the block, the coin's change is confirmed and spends again.
        pair.send(a_pq, to)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--zcashd", required=True, type=Path)
    parser.add_argument("--zakurad", required=True, type=Path, help="zakurad with NU8")
    parser.add_argument("--workdir", type=Path, help="Keep logs and regtest data in this new directory")
    args = parser.parse_args(argv)
    if args.workdir:
        args.workdir.mkdir(parents=True, exist_ok=False)
        exercise(args, args.workdir.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix="nu8-fees-") as root:
            exercise(args, Path(root))
    print("zakurad accepted and mined every PQ send at each fee, and the wallet refused the rest.")


if __name__ == "__main__":
    main()
