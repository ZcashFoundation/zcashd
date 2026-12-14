#!/usr/bin/env python3
# Copyright (c) 2026 The Zcash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""NU8 -nuparams orders on Regtest (case-145, case-182).

A Regtest pair runs NU8 at the same configured height in zcashd-compat and in Zakura, so
zcashd-compat must accept every NU8 configuration that Zakura accepts and refuse the
ones it refuses. Zakura builds configured activation heights in
`ParametersBuilder::with_activation_heights`
(zakura-chain/src/parameters/network/testnet.rs:925-997 at b613f680f9): a later upgrade
at the same height as an earlier one wins from that height; upgrades out of order fail
with OutOfOrderUpgrades, height 0 with InvalidHeightZero, and a height above 2^31 - 1
with InvalidActivationHeight.

The upstream RPC harness is disabled in this sidecar build, so the test runs zcashd
directly, like wallet_ironwood_payouts.py. zcashd connects to a port that nobody
answers, and mines nothing.
"""
import argparse
from contextlib import ExitStack
from pathlib import Path
import subprocess
import tempfile
import time

from wallet_ironwood_payouts import RpcError, free_ports, node_process, ready, rpc

TESTDUMMY = "74736554"
NU7 = "77190ad9"
NU8 = "42e13092"
MAX_HEIGHT = 2**31 - 1

# Configurations that both nodes accept, and the NU7 and NU8 heights that result.
ACCEPTED = [
    # (a) NU7 and NU8 at the same height: NU8's rules apply from that height.
    ([(NU7, 10), (NU8, 10)], 10, 10),
    # (b) NU8 at 1, 2 and 10; -nuparams fills in the earlier upgrades below it.
    ([(NU8, 1)], 1, 1),
    ([(NU7, 1), (NU8, 2)], 1, 2),
    ([(NU7, 5), (NU8, 10)], 5, 10),
    # (c) The largest height that a block height can hold.
    ([(NU7, 5), (NU8, MAX_HEIGHT)], 5, MAX_HEIGHT),
]

# Configurations that both nodes refuse, and zcashd-compat's error.
REFUSED = [
    # (c) 2^31 is above every block height (Zakura: InvalidActivationHeight).
    ([(NU7, 5), (NU8, 2**31)], "Invalid nActivationHeight (2147483648)"),
    # NU8 below NU7 (Zakura: OutOfOrderUpgrades).
    ([(NU7, 20), (NU8, 10)], "Network upgrade NU8 activates at height 10, before NU7 at height 20"),
    # Height 0 belongs to the genesis block (Zakura: InvalidHeightZero).
    ([(NU8, 0)], "Invalid nActivationHeight (0) for 42e13092: height 0 belongs to the genesis block"),
    # Negative heights (including -1 / NO_ACTIVATION_HEIGHT and backfill targets).
    ([(NU8, -1)], "Invalid nActivationHeight (-1) for 42e13092: activation height must be positive"),
    ([(NU7, -1), (NU8, 10)], "Invalid nActivationHeight (-1) for 77190ad9: activation height must be positive"),
    ([(NU8, -2)], "Invalid nActivationHeight (-2) for 42e13092: activation height must be positive"),
    # UPGRADE_TESTDUMMY must also reject height 0 and negative heights.
    ([(TESTDUMMY, 0)], "Invalid nActivationHeight (0) for 74736554: height 0 belongs to the genesis block"),
    ([(TESTDUMMY, -5)], "Invalid nActivationHeight (-5) for 74736554: activation height must be positive"),
]


def start(binary, root, name, nuparams):
    """Prepares a regtest datadir, log path, command line, and RPC caller for `nuparams`."""
    datadir = root / name
    datadir.mkdir()
    (datadir / "zcash.conf").touch()
    peer, port = free_ports(2)
    cookie = datadir / "regtest" / ".cookie"
    log = root / f"{name}.log"
    cmd = [str(binary), "-regtest", f"-datadir={datadir}", f"-rpcport={port}",
           f"-connect=127.0.0.1:{peer}", "-listen=0", "-printtoconsole"]
    cmd += [f"-nuparams={branch}:{height}" for branch, height in nuparams]
    return cmd, log, lambda method, *params: rpc(port, method, *params, auth=cookie)


def check_accepted(binary, root, index, nuparams, nu7, nu8):
    cmd, log, call = start(binary, root, f"accepted-{index}", nuparams)
    with ExitStack() as stack:
        proc = stack.enter_context(node_process(cmd, log))
        ready(proc, call, log)
        upgrades = call("getblockchaininfo")["upgrades"]
        got = (upgrades[NU7]["activationheight"], upgrades[NU8]["activationheight"])
        if got != (nu7, nu8):
            raise AssertionError(f"{nuparams}: NU7 and NU8 at {got}, expected {(nu7, nu8)}")
        if upgrades[NU8]["name"] != "NU8":
            raise AssertionError(f"{nuparams}: upgrade {NU8} is {upgrades[NU8]['name']}")
        call("stop")
        proc.wait(timeout=120)


def check_refused(binary, root, index, nuparams, message, timeout=180):
    cmd, log, call = start(binary, root, f"refused-{index}", nuparams)
    with ExitStack() as stack:
        proc = stack.enter_context(node_process(cmd, log))
        deadline = time.monotonic() + timeout
        while proc.poll() is None:
            try:
                call("getblockcount")
            except (OSError, RpcError):
                pass
            else:
                try:
                    call("stop")
                    proc.wait(timeout=60)
                except (OSError, RpcError, subprocess.TimeoutExpired):
                    pass
                raise AssertionError(f"{nuparams}: zcashd started, see {log}")
            if time.monotonic() >= deadline:
                raise AssertionError(f"{nuparams}: timed out waiting for zcashd to refuse config, see {log}")
            time.sleep(0.1)
        returncode = proc.returncode
    text = log.read_text(encoding="utf-8", errors="replace")
    if returncode == 0:
        raise AssertionError(f"{nuparams}: zcashd started, see {log}")
    if message not in text:
        raise AssertionError(f"{nuparams}: expected {message!r}, see {log}")


def exercise(args, root):
    for index, (nuparams, nu7, nu8) in enumerate(ACCEPTED):
        check_accepted(args.zcashd, root, index, nuparams, nu7, nu8)
        print(f"accepted {nuparams}")
    for index, (nuparams, message) in enumerate(REFUSED):
        check_refused(args.zcashd, root, index, nuparams, message)
        print(f"refused {nuparams}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--zcashd", required=True, type=Path)
    parser.add_argument("--workdir", type=Path, help="Retain logs and data in a fresh directory")
    args = parser.parse_args(argv)
    if args.workdir:
        args.workdir.mkdir(exist_ok=False)
        exercise(args, args.workdir.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix="nu8-nuparams-") as root:
            exercise(args, Path(root))
    print("zcashd-compat accepts and refuses the NU8 -nuparams orders that Zakura does.")


if __name__ == "__main__":
    main()
