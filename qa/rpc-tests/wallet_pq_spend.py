#!/usr/bin/env python3
# Copyright (c) 2026 The Zcash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""PQ sends that the wallet builds on a chain that zakurad mines.

Covers case-184 to case-189 and case-192 with oracle W: zcashd-compat's wallet builds each
send, zakurad accepts it into its mempool, and zakurad mines it. case-185 and case-186 need
note witnesses, which the gtests' synthetic chain does not keep (iw6-4).

zakurad mines every block and pays its coinbase to the wallet. The wallet shields coinbase
into Sapling before NU6.3 and into Ironwood after it, and pays a P2PKH address from
Sapling. From NU8 it funds its first PQ coin from that P2PKH coin (case-184). zcashd-compat
follows zakurad over the sidecar link with one `-connect`, as `wallet_ironwood_payouts.py`
runs it.

The script needs a zakurad with NU8 (Zakura v1.9.3 or later). The upstream RPC harness
is disabled in this sidecar build, so the script runs both nodes directly.
"""
import argparse
from contextlib import ExitStack
from decimal import Decimal
from pathlib import Path
import tempfile

from wallet_ironwood_payouts import (
    LOCKBOX,
    RpcError,
    free_ports,
    node_process,
    ready,
    rpc,
    wait_for,
)

UPGRADES = [
    ("Overwinter", "5ba81b19"), ("Sapling", "76b809bb"), ("Blossom", "2bb40e60"),
    ("Heartwood", "f5b9230b"), ("Canopy", "e9ff75a6"), ("NU5", "c2d6d0b4"),
    ("NU6", "c8e71055"), ("NU6.1", "4dec4df0"), ("NU6.2", "5437f330"),
    ("NU6.3", "37a5165b"), ("NU7", "77190ad9"), ("NU8", "42e13092"),
]
NU63_HEIGHT = 110
NU7_HEIGHT = 115
NU8_HEIGHT = 120
# Zakura Regtest blocks start in 2011. Wallet keys need an earlier birthday.
WALLET_BIRTH = 1296688000
COIN = 100_000_000
MARGINAL_FEE = 1_000
# ZIP 317 logical actions of one single-key PQ input: ceil(7,903 / 160).
PQ_INPUT_ACTIONS = 50
POLICY = "NoPrivacy"


def assert_equal(actual, expected):
    assert actual == expected, f"{actual!r} != {expected!r}"


def json_safe(value):
    """`rpc` sends plain JSON, so Decimal amounts go as numbers with at most 8 decimals."""
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if isinstance(value, dict):
        return {k: json_safe(v) for k, v in value.items()}
    return value


def zats(amount):
    return int(Decimal(amount) * COIN)


class Pair:
    """zakurad and a zcashd-compat wallet that follows it at NU8."""

    def __init__(self, args, root, stack):
        self.args = args
        self.root = root
        self.stack = stack
        self.peer, self.node_port, self.wallet_port = free_ports(3)
        self.datadir = root / "wallet"
        self.datadir.mkdir()
        (self.datadir / "zcash.conf").touch()
        self.cookie = self.datadir / "regtest" / ".cookie"
        self.activation = {name: 1 for name, _ in UPGRADES}
        self.activation.update({"NU6.3": NU63_HEIGHT, "NU7": NU7_HEIGHT, "NU8": NU8_HEIGHT})

    def wallet(self, method, *params):
        return rpc(self.wallet_port, method, *json_safe(params), auth=self.cookie)

    def zakura(self, method, *params):
        return rpc(self.node_port, method, *params)

    def start_wallet(self, stack, extra):
        log = self.root / "wallet.log"
        cmd = [str(self.args.zcashd), "-regtest", f"-datadir={self.datadir}",
               f"-rpcport={self.wallet_port}", f"-connect=127.0.0.1:{self.peer}", "-listen=0",
               "-walletrequirebackup=0", "-allowdeprecated=getnewaddress",
               "-maxtipage=3153600000", "-regtestwalletsetbestchaineveryblock",
               "-regtestshieldcoinbase", "-regtestacceptunvalidatedpow", "-txindex=1", *extra]
        ready(stack.enter_context(node_process(cmd, log)), self.wallet, log)

    def start(self, miner):
        """Starts zakurad, which pays its coinbase to `miner`, and the wallet at NU8 rules."""
        self.start_zakura(miner)
        self.follow(self.stack)

    def start_zakura(self, miner):
        config = self.root / "zakurad.toml"
        heights = "\n".join(f'"{name}" = {height}' for name, height in self.activation.items())
        config.write_text(f'''[network]
network = "Regtest"
listen_addr = "127.0.0.1:{self.peer}"
p2p_stack = "legacy"
initial_testnet_peers = []
max_connections_per_ip = 10
cache_dir = false
[network.testnet_parameters]
initial_nsm_value_balance = 1000000000
lockbox_disbursements = [{{ address = "{LOCKBOX}", amount = 0 }}]
[network.testnet_parameters.activation_heights]
{heights}
[state]
ephemeral = true
[rpc]
listen_addr = "127.0.0.1:{self.node_port}"
enable_cookie_auth = false
[mining]
miner_address = "{miner}"
[mempool]
debug_enable_at_height = 0
''')
        zlog = self.root / "zakura.log"
        ready(self.stack.enter_context(node_process([str(self.args.zakurad), "-c", str(config), "start"], zlog)),
              self.zakura, zlog)

    def follow(self, stack, extra=()):
        branches = dict(UPGRADES)
        flags = [f"-nuparams={branches[name]}:{height}" for name, height in self.activation.items()]
        flags += [f"-onetimelockboxdisbursement=0:4dec4df0:0:{LOCKBOX}",
                  "-regtestnsminitialbalance=1000000000"]
        self.start_wallet(stack, [*flags, *extra])
        wait_for(self.synced, "the wallet to follow zakurad")

    def synced(self):
        return (self.wallet("getbestblockhash") == self.zakura("getbestblockhash")
                and self.wallet("getblockchaininfo")["fullyNotified"])

    def mine(self, count=1):
        if count > 0:
            self.zakura("generate", count)
        wait_for(self.synced, "the wallet to follow mined blocks")

    def mine_to(self, height):
        self.mine(height - self.zakura("getblockcount"))

    def operation(self, opid):
        """Waits for a wallet operation and returns its txid, or raises its error."""
        outcome = wait_for(lambda: self.wallet("z_getoperationresult", [opid]), f"operation {opid}", 360)[0]
        if outcome["status"] != "success":
            raise RpcError(outcome.get("error", {}).get("message", str(outcome)))
        return outcome["result"]["txid"]

    def accepted(self, txid):
        """Oracle W: zakurad holds `txid` in its mempool."""
        wait_for(lambda: txid in self.zakura("getrawmempool"), f"zakurad to accept {txid}")

    def confirm(self, opid):
        """Oracle W for one send: zakurad accepts it, then mines it."""
        txid = self.operation(opid)
        self.accepted(txid)
        self.mine()
        mined = self.zakura("getrawtransaction", txid, 1)
        assert mined.get("confirmations", 0) >= 1, mined
        return txid

    def send(self, source, payments, minconf=1, fee=None, policy=POLICY):
        return self.confirm(self.wallet("z_sendmany", source, payments, minconf, fee, policy))

    def refused(self, source, payments, needle, minconf=1, fee=None, policy=POLICY):
        """The wallet refuses the send, either at once or in its operation."""
        try:
            opid = self.wallet("z_sendmany", source, payments, minconf, fee, policy)
            self.operation(opid)
        except RpcError as error:
            assert needle in str(error), error
            return str(error)
        raise AssertionError(f"the wallet built a send it must refuse ({needle})")

    def tx(self, txid):
        return self.wallet("getrawtransaction", txid, 1)

    def pq_balance(self, account, minconf=1):
        pools = self.wallet("z_getbalanceforaccount", account, minconf)["pools"]
        return pools.get("pq", {}).get("valueZat", 0)

    def pq_coins(self, address):
        return [u for u in self.wallet("z_listunspent", 1, 9999999, False, [address]) if u["pool"] == "pq"]

    def fee(self, txid):
        """The fee in zatoshis, from the wallet's view of the transaction."""
        return -zats(self.wallet("gettransaction", txid)["fee"])


def pq_address(pair, account):
    """The account's PQ address at index 0, and its PQ lookup string."""
    issued = pair.wallet("z_getaddressforaccount", account, ["pq"], 0)
    receivers = pair.wallet("z_listunifiedreceivers", issued["address"])
    return issued["address"], receivers["pq"], set(receivers)


def setup(pair, initial):
    """Makes the wallet's keys before zakurad starts, so the wallet sees every block."""
    pair.start_wallet(initial, ["-mocktime=%d" % WALLET_BIRTH])
    keys = dict(miner=pair.wallet("getnewaddress"), taddr2=pair.wallet("getnewaddress"),
                taddr3=pair.wallet("getnewaddress"))
    keys["a"] = pair.wallet("z_getnewaccount")["account"]
    # Orchard receiver 0 first, so that the account's PQ address holds no Orchard receiver.
    keys["a_orchard"] = pair.wallet("z_getaddressforaccount", keys["a"], ["orchard"])["address"]
    keys["a_sapling"] = pair.wallet("z_getaddressforaccount", keys["a"], ["sapling"])["address"]
    keys["b"] = pair.wallet("z_getnewaccount")["account"]
    keys["c"] = pair.wallet("z_getnewaccount")["account"]
    pair.wallet("z_getaddressforaccount", keys["c"], ["orchard"])
    return keys


def fund(pair, keys):
    """Mines to NU8 and leaves the wallet with Sapling, Ironwood and P2PKH funds."""
    pair.mine(101)
    # Before NU6.3: one coinbase coin into Sapling, then one coin to P2PKH from Sapling.
    pair.confirm(pair.wallet("z_shieldcoinbase", keys["miner"], keys["a_sapling"], None, 1)["opid"])
    pair.send(keys["a_sapling"], [{"address": keys["taddr2"], "amount": 2}], policy="AllowRevealedRecipients")
    # From NU6.3: one coinbase coin into Ironwood.
    pair.mine_to(NU63_HEIGHT)
    pair.confirm(pair.wallet("z_shieldcoinbase", keys["miner"], keys["a_orchard"], None, 1)["opid"])
    pair.mine_to(NU8_HEIGHT)


def exercise(args, root):
    with ExitStack() as stack:
        pair = Pair(args, root, stack)
        with ExitStack() as initial:
            keys = setup(pair, initial)
        pair.start(keys["miner"])
        fund(pair, keys)

        # Each account's PQ address. Accounts A and C showed an Orchard receiver first,
        # so their PQ addresses hold only the PQ receiver; B's holds PQ and Orchard
        # (case-201).
        a_pq, a_lookup, a_types = pq_address(pair, keys["a"])
        b_pq, b_lookup, b_types = pq_address(pair, keys["b"])
        c_pq, c_lookup, c_types = pq_address(pair, keys["c"])
        assert_equal(a_types, {"pq"})
        assert_equal(c_types, {"pq"})
        assert_equal(b_types, {"pq", "orchard"})

        # case-184: legacy coins to a PQ receiver. v7 with one legacy input, one PQ
        # output and legacy change.
        txid = pair.send(keys["taddr2"], [{"address": a_pq, "amount": 1}])
        tx = pair.tx(txid)
        assert_equal(tx["version"], 7)
        assert_equal(len(tx["vin"]), 1)
        assert_equal(pair.pq_balance(keys["a"]), COIN)

        # case-185: Ironwood notes to a PQ receiver, from the account's Orchard-only
        # address. v7 with an Ironwood spend and one PQ output.
        txid = pair.send(keys["a_orchard"], [{"address": c_pq, "amount": Decimal("0.2")}])
        tx = pair.tx(txid)
        assert_equal(tx["version"], 7)
        assert_equal(tx["vin"], [])
        assert len(tx["ironwood"]["actions"]) >= 2, tx["ironwood"]
        assert tx["ironwood"]["valueBalanceZat"] > 0, tx["ironwood"]
        assert_equal(pair.pq_balance(keys["c"]), zats("0.2"))

        # case-186: Sapling notes to a PQ receiver. v7 with Sapling spends and one PQ output.
        txid = pair.send(keys["a_sapling"], [{"address": c_pq, "amount": Decimal("0.1")}])
        tx = pair.tx(txid)
        assert_equal(tx["version"], 7)
        assert len(tx["vShieldedSpend"]) >= 1, tx
        assert_equal(pair.pq_balance(keys["c"]), zats("0.3"))

        # case-187: one PQ coin to a P2PKH address, with PQ change to index 0. ZIP 317
        # counts 50 actions for the PQ input.
        txid = pair.send(a_pq, [{"address": keys["taddr3"], "amount": Decimal("0.1")}])
        tx = pair.tx(txid)
        assert_equal(tx["version"], 7)
        assert_equal(pair.fee(txid), PQ_INPUT_ACTIONS * MARGINAL_FEE)
        assert_equal(pair.pq_balance(keys["a"]), COIN - zats("0.1") - PQ_INPUT_ACTIONS * MARGINAL_FEE)
        assert_equal(len(pair.pq_coins(a_pq)), 1)

        # case-188: PQ to PQ, given as a PQ-only UA and as the PQ lookup string.
        before = pair.pq_balance(keys["c"])
        pair.send(a_pq, [{"address": c_pq, "amount": Decimal("0.05")}])
        pair.send(a_pq, [{"address": c_lookup, "amount": Decimal("0.05")}])
        assert_equal(pair.pq_balance(keys["c"]), before + zats("0.1"))

        # case-189: a PQ coin pays a UA with PQ and Orchard receivers. The wallet pays the
        # Orchard receiver into Ironwood, as Zakura's wallet does (iw6-2).
        txid = pair.send(a_pq, [{"address": b_pq, "amount": Decimal("0.05")}])
        tx = pair.tx(txid)
        assert_equal(tx["version"], 7)
        pools = pair.wallet("z_getbalanceforaccount", keys["b"])["pools"]
        assert "pq" not in pools, pools
        assert_equal(pools["ironwood"]["valueZat"], zats("0.05"))

        # case-192: z_mergetoaddress of C's PQ coins to C's PQ address. One PQ output to
        # index 0, even though C's merges never use an Orchard receiver.
        coins = pair.pq_coins(c_pq)
        assert_equal(len(coins), 4)
        merged = pair.wallet("z_mergetoaddress", [c_pq], c_pq, None, 0, 0, None, POLICY)
        assert_equal(merged["mergingPqCoins"], 4)
        txid = pair.confirm(merged["opid"])
        assert_equal(len(pair.pq_coins(c_pq)), 1)
        assert_equal(pair.pq_balance(keys["c"]), zats("0.4") - pair.fee(txid))

        # Merging PQ coins into a UA with both PQ and Orchard receivers keeps them in the
        # PQ pool rather than routing them into Ironwood.
        b_ironwood = pair.wallet("z_getbalanceforaccount", keys["b"])["pools"]["ironwood"]["valueZat"]
        pair.send(a_pq, [{"address": b_lookup, "amount": Decimal("0.05")}])
        pair.send(a_pq, [{"address": b_lookup, "amount": Decimal("0.05")}])
        assert_equal(len(pair.pq_coins(b_pq)), 2)
        merged_b = pair.wallet("z_mergetoaddress", [b_pq], b_pq, None, 0, 0, None, POLICY)
        assert_equal(merged_b["mergingPqCoins"], 2)
        txid = pair.confirm(merged_b["opid"])
        assert_equal(len(pair.pq_coins(b_pq)), 1)
        assert_equal(pair.pq_balance(keys["b"]), zats("0.1") - pair.fee(txid))
        pools = pair.wallet("z_getbalanceforaccount", keys["b"])["pools"]
        assert_equal(pools["ironwood"]["valueZat"], b_ironwood)

        # A PQ-only send from Ironwood notes at minconf 0 needs a confirmed anchor.
        pair.refused(keys["a_orchard"], [{"address": c_pq, "amount": Decimal("0.01")}],
                     "confirmed anchor", minconf=0)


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
        with tempfile.TemporaryDirectory(prefix="pq-spend-") as root:
            exercise(args, Path(root))
    print("zakurad accepted and mined every PQ send the wallet built.")


if __name__ == "__main__":
    main()
