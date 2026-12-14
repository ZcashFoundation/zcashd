#!/usr/bin/env python3
# Copyright (c) 2026 The Zcash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""ZIP 219 wallet rules across NU8 on Regtest.

Covers case-154: from NU8, z_getaddressforaccount leaves the Sapling receiver out of a
new Unified Address by default (ZIP 219 "Requirements for wallets and node software"),
and an address made before NU8 shows again unchanged.

The upstream RPC harness is disabled in this sidecar build, so the test runs zcashd
directly, like wallet_ironwood_payouts.py. The wallet needs no blocks, so its -connect
peer never answers. The tip is the genesis block, so the next block is block 1: NU8 at
height 2 makes the next block H - 1, and NU8 at height 1 makes it H.

The sends of case-152, case-153, case-155, case-156, case-157, case-158 and case-160 need
an NU8 chain from a Zakura peer, which zcashd-compat follows only after lanes coinbase-1
and pools-1. zcash-gtest checks the wallet's verdicts for them (WalletV7, WalletNu8,
WalletZip219).
"""
import argparse
from contextlib import ExitStack
from pathlib import Path
import tempfile

from wallet_ironwood_payouts import (
    LOCKBOX,
    UPGRADES,
    RpcError,
    free_ports,
    node_process,
    ready,
    rpc,
)

NU8 = ("NU8", "42e13092")


def assert_equal(actual, expected):
    assert actual == expected, f"{actual!r} != {expected!r}"


def exercise(args, root):
    peer, wallet_port = free_ports(2)
    datadir = root / "wallet"
    datadir.mkdir()
    (datadir / "zcash.conf").touch()
    cookie = datadir / "regtest" / ".cookie"
    log = root / "wallet.log"

    def node(method, *params):
        return rpc(wallet_port, method, *params, auth=cookie)

    def start(stack, nu8_height):
        flags = [f"-nuparams={branch}:1" for _, branch in UPGRADES]
        flags.append(f"-nuparams={NU8[1]}:{nu8_height}")
        flags += [f"-onetimelockboxdisbursement=0:4dec4df0:0:{LOCKBOX}",
                  "-regtestnsminitialbalance=1000000000"]
        cmd = [str(args.zcashd), "-regtest", f"-datadir={datadir}", f"-rpcport={wallet_port}",
               f"-connect=127.0.0.1:{peer}", "-listen=0", "-walletrequirebackup=0",
               "-maxtipage=3153600000", *flags]
        proc = stack.enter_context(node_process(cmd, log))
        ready(proc, node, log)
        assert_equal(node("getblockcount"), 0)

    # Before NU8 (next block H - 1), the default receivers include Sapling.
    with ExitStack() as stack:
        start(stack, 2)
        account = node("z_getnewaccount")["account"]
        before = node("z_getaddressforaccount", account)
        assert_equal(before["receiver_types"], ["p2pkh", "sapling", "orchard"])
        assert_equal(set(node("z_listunifiedreceivers", before["address"])),
                     {"p2pkh", "sapling", "orchard"})

    # From NU8 (next block H), the default leaves Sapling out.
    with ExitStack() as stack:
        start(stack, 1)
        after = node("z_getaddressforaccount", account)
        assert_equal(after["receiver_types"], ["p2pkh", "orchard"])
        assert_equal(set(node("z_listunifiedreceivers", after["address"])), {"p2pkh", "orchard"})
        assert after["diversifier_index"] > before["diversifier_index"], (before, after)

        # The address made before NU8 shows again with its Sapling receiver.
        again = node("z_getaddressforaccount", account, [], before["diversifier_index"])
        assert_equal(again["address"], before["address"])
        assert_equal(again["receiver_types"], ["p2pkh", "sapling", "orchard"])
        # So does the one made at NU8, and the wallet still refuses a different list at an
        # index it used.
        again = node("z_getaddressforaccount", account, [], after["diversifier_index"])
        assert_equal(again["address"], after["address"])
        try:
            node("z_getaddressforaccount", account, ["sapling", "orchard"], after["diversifier_index"])
            raise AssertionError("a different receiver list at a used index was accepted")
        except RpcError as error:
            assert "already generated with different receiver types" in str(error), error

        # ZIP 219 only asks the wallet not to add Sapling by default; an explicit request
        # still gets it.
        explicit = node("z_getaddressforaccount", account, ["sapling", "orchard"])
        assert_equal(explicit["receiver_types"], ["sapling", "orchard"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zcashd", required=True, type=Path)
    parser.add_argument("--workdir", type=Path, help="Retain logs and regtest data in a fresh directory")
    args = parser.parse_args(argv)
    if args.workdir:
        args.workdir.mkdir(exist_ok=False)
        exercise(args, args.workdir.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix="nu8-sends-") as root:
            exercise(args, Path(root))
    print("Confirmed the ZIP 219 default receivers across NU8.")


if __name__ == "__main__":
    main()
