#!/usr/bin/env python3
# Copyright (c) 2026 The Zcash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""Exercise mining pool payouts on a disposable Zakura regtest chain."""
import argparse
from contextlib import ExitStack
import json
import math
from pathlib import Path
import tempfile
import time

from wallet_pq_recovery import issue, submit_reward
from wallet_pq_spend import COIN, NU8_HEIGHT, Pair, RpcError, setup, wait_for, zats


def payment(address, amount):
    return {"address": address, "amount": amount / COIN}


def report(event, **fields):
    print(json.dumps(dict(event=event, **fields)), flush=True)


class Simulation:
    def __init__(self, args, root, stack):
        self.pool = Pair(args, root, stack)
        worker = root / "worker"
        worker.mkdir()
        self.worker = Pair(args, worker, stack)
        self.worker.peer, self.worker.node_port = self.pool.peer, self.pool.node_port
        self.runtimes = {}
        with ExitStack() as initial:
            self.keys = setup(self.pool, initial)
            self.worker_keys = setup(self.worker, initial)
            self.legacy = []
            self.origins = []
            for _ in range(max(args.batches)):
                self.legacy.append(self.worker.wallet("getnewaddress"))
                account = self.worker.wallet("z_getnewaccount")["account"]
                self.worker.wallet("z_getaddressforaccount", account, ["orchard"])
                self.origins.append((account, args.mode))
        self.sweep = self.keys["a_orchard"]
        self.pool.start_zakura(self.keys["miner"])
        for sender in (self.pool, self.worker):
            self.runtimes[sender] = stack.enter_context(ExitStack())
            sender.follow(self.runtimes[sender])

    def mine(self, count=1):
        self.pool.mine(count)
        wait_for(self.worker.synced, "worker wallet to follow Zakura")

    def confirm(self, sender, opid, restart=None):
        txid = sender.operation(opid)
        sender.accepted(txid)
        if restart == "mined":
            self.mine()
        if restart:
            runtime = self.runtimes[sender]
            runtime.close()
            sender.follow(runtime)
            pending = txid in sender.zakura("getrawmempool")
            assert pending == (restart == "pending")
            assert sender.wallet("gettransaction", txid)["confirmations"] == int(not pending)
        if restart != "mined":
            self.mine()
        tx = sender.tx(txid)
        assert tx["blockhash"] == sender.zakura("getbestblockhash")
        assert sender.zakura("getrawtransaction", txid, 1)["confirmations"] == 1
        assert sender.wallet("gettransaction", txid)["confirmations"] == 1
        assert not sender.zakura("getrawmempool")
        report("confirmed", txid=txid, height=sender.wallet("getblockcount"),
               version=tx["version"], size_bytes=len(sender.wallet("getrawtransaction", txid)) // 2,
               restart=restart)
        return tx

    def balance(self, pool="ironwood"):
        pools = self.pool.wallet("z_getbalanceforaccount", self.keys["a"])["pools"]
        return pools.get(pool, {}).get("valueZat", 0)

    def shield(self, source, target, pool, limit):
        before = self.balance(pool)
        result = self.pool.wallet("z_shieldcoinbase", source, target, None, limit)
        tx = self.confirm(self.pool, result["opid"])
        delta = self.balance(pool) - before
        fee = zats(result["shieldingValue"]) - delta
        assert fee > 0 and delta > 0
        assert len(tx["vin"]) + len(tx.get("pqvin", [])) == result["shieldingUTXOs"]
        if pool == "ironwood":
            assert delta == -tx["ironwood"]["valueBalanceZat"]
        report("shield", txid=tx["txid"], pool=pool, credited_zat=delta, fee_zat=fee)
        return tx

    def activate(self):
        miner, sapling = self.keys["miner"], self.keys["a_sapling"]
        self.mine(NU8_HEIGHT - 2)
        self.shield(miner, sapling, "sapling", 1)
        reserve = self.balance("sapling")
        try:
            result = self.pool.wallet("z_shieldcoinbase", miner, sapling, None, 1)
            self.pool.operation(result["opid"])
        except RpcError as error:
            assert "Sapling" in str(error), error
        else:
            raise AssertionError("Wallet accepted a Sapling deposit at NU8")
        tx = self.shield(miner, self.sweep, "ironwood", 0)
        assert tx["vin"] and self.balance("sapling") == reserve
        assert self.pool.wallet("getblockcount") == NU8_HEIGHT

    def reward(self, mode):
        source, = issue(self.pool, [(self.keys["c"], mode)])
        reward, amount = submit_reward(self.pool, source)
        self.mine(98)
        assert self.pool.wallet("gettransaction", reward)["confirmations"] == 99
        assert not self.pool.pq_coins(source) and self.pool.pq_balance(self.keys["c"]) == 0
        self.mine()
        assert self.pool.wallet("gettransaction", reward)["confirmations"] == 100
        coin, = self.pool.pq_coins(source)
        assert coin["txid"] == reward and coin["spendable"]
        assert self.pool.pq_balance(self.keys["c"]) == amount
        tx = self.shield(source, self.sweep, "ironwood", 1)
        vin, = tx["pqvin"]
        assert (vin["txid"], vin["vout"]) == (reward, 0) and vin["scriptSig"]["hex"]
        assert not self.pool.pq_coins(source) and self.pool.pq_balance(self.keys["c"]) == 0

    def exit_sapling(self):
        reserve = self.balance("sapling")
        before = self.balance()
        dest = self.worker_keys["taddr2"]
        opid = self.pool.wallet("z_sendmany", self.keys["a_sapling"], [payment(dest, 10_000_000)],
                                1, None, "AllowRevealedRecipients")
        tx = self.confirm(self.pool, opid)
        assert tx["vShieldedSpend"] and len(tx["vout"]) == 1 and not tx.get("pqvout")
        coin, = self.worker.wallet("listunspent", 1, 999999, [dest])
        assert coin["txid"] == tx["txid"] and zats(coin["amount"]) == 10_000_000
        debit = reserve - self.balance("sapling")
        assert debit == tx["valueBalanceZat"]
        fee = debit + before - self.balance() - 10_000_000
        assert fee > 0
        report("sapling_exit", txid=tx["txid"], fee_zat=fee)

    def payout(self, legacy, pq, amount=100_000, restart=None):
        start = time.monotonic()
        before = self.balance()
        payments = [payment(a, amount) for a in legacy + pq]
        opid = self.pool.wallet("z_sendmany", self.sweep, payments, 1, None, "AllowRevealedRecipients")
        tx = self.confirm(self.pool, opid, restart)
        assert tx["version"] == (7 if pq else 6)
        assert not tx["vin"] and not tx.get("pqvin")
        debit = before - self.balance()
        assert debit == tx["ironwood"]["valueBalanceZat"]
        fee = debit - len(payments) * amount
        assert fee > 0
        for addresses, field, index in [(legacy, "vout", "vout"), (pq, "pqvout", "outindex")]:
            outputs = tx.get(field, [])
            assert len(outputs) == len(addresses)
            if not addresses:
                continue
            if field == "vout":
                coins = self.worker.wallet("listunspent", 1, 999999, addresses)
            else:
                coins = self.worker.wallet("z_listunspent", 1, 999999, False, addresses)
            credits = [c for c in coins if c["txid"] == tx["txid"]]
            assert sorted(c["address"] for c in credits) == sorted(addresses)
            assert sorted(c[index] for c in credits) == sorted(o["n"] for o in outputs)
            assert all(zats(c["amount"]) == amount for c in credits)
            assert all(zats(o["value"]) == amount for o in outputs)
        report("payout", txid=tx["txid"], legacy=len(legacy), pq=len(pq), fee_zat=fee,
               amount_each_zat=amount, elapsed_s=time.monotonic() - start)

    def redeem(self, address, restart=None):
        worker = self.worker
        before = worker.pq_balance(self.worker_keys["c"])
        coins = {(c["txid"], c["outindex"]) for c in worker.pq_coins(address)}
        destination = self.keys["taddr2"]
        if restart:
            opid = worker.wallet("z_sendmany", address, [payment(destination, 100_000)],
                                 1, None, "NoPrivacy")
        else:
            result = worker.wallet("z_mergetoaddress", [address], address, None, 0, 0, None, "NoPrivacy")
            opid = result["opid"]
        tx = self.confirm(worker, opid, restart)
        inputs = {(i["txid"], i["vout"]) for i in tx["pqvin"] if i["scriptSig"]["hex"]}
        assert len(inputs) == len(tx["pqvin"]) and inputs <= coins
        assert not tx["vin"] and tx["version"] == 7
        change, = tx["pqvout"]
        remaining = {(c["txid"], c["outindex"]) for c in worker.pq_coins(address)}
        assert remaining == (coins - inputs) | {(tx["txid"], change["n"])}
        if restart:
            assert len(inputs) == len(tx["vout"]) == 1
            credits = self.pool.wallet("listunspent", 1, 999999, [destination])
            credit, = [c for c in credits if c["txid"] == tx["txid"]]
            assert len(credits) == (1 if restart == "pending" else 2)
            assert zats(credit["amount"]) == 100_000
        else:
            assert not tx["vout"] and len(inputs) == result["mergingPqCoins"] >= 2
            assert len(coins) - len(inputs) == result["remainingPqCoins"]
        fee = before - worker.pq_balance(self.worker_keys["c"]) - (100_000 if restart else 0)
        assert fee == worker.fee(tx["txid"]) > 0
        report("spend", txid=tx["txid"], available=len(coins), inputs=len(inputs), fee_zat=fee)


def run(args, root, stack):
    report("settings", mode=args.mode, batches=args.batches, inputs=args.inputs,
           jobs=args.jobs, rate=args.rate)
    sim = Simulation(args, root, stack)
    sim.activate()
    sim.reward(args.mode)
    pq = issue(sim.worker, sim.origins)
    for n in args.batches:
        for count in sorted({0, n // 2, n}):
            sim.payout(sim.legacy[count:n], pq[:count])
    sim.exit_sapling()
    address, = issue(sim.worker, [(sim.worker_keys["c"], args.mode)])
    for stage in ("pending", "mined"):
        sim.payout([], [address], 1_000_000, stage)
    assert len(sim.worker.pq_coins(address)) == 2
    for stage in ("pending", "mined"):
        sim.redeem(address, stage)
    for _ in range(args.inputs - 2):
        sim.payout([], [address], 1_000_000)
    assert len(sim.worker.pq_coins(address)) == args.inputs
    sim.redeem(address)

    # Keep arrivals on a fixed clock even when confirmations fall behind.
    start = time.monotonic()
    for job in range(args.jobs):
        planned = job / args.rate
        time.sleep(max(0, start + planned - time.monotonic()))
        submitted = time.monotonic() - start
        n = args.batches[-1]
        count = (0, n // 2, n)[job % 3]
        sim.payout(sim.legacy[count:n], pq[:count])
        report("load", job=job, planned_s=planned, submitted_s=submitted,
               completed_s=time.monotonic() - start)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zcashd", required=True, type=Path)
    parser.add_argument("--zakurad", required=True, type=Path)
    parser.add_argument("--mode", choices=["regular", "high-volume"], default="regular")
    parser.add_argument("--batches", nargs="+", type=int, default=[2])
    parser.add_argument("--inputs", type=int, default=2)
    parser.add_argument("--jobs", type=int, default=0, help="extra paced payouts at the last batch size")
    parser.add_argument("--rate", type=float, default=0.291, help="scheduled payouts per second")
    args = parser.parse_args()
    if args.jobs < 0 or not math.isfinite(args.rate) or args.rate <= 0:
        parser.error("Use a nonnegative job count and a finite positive rate")
    if not __debug__:
        parser.error("Run with Python assertions enabled")
    if not all(1 <= n <= 1000 for n in args.batches) or not 2 <= args.inputs <= 40:
        parser.error("Use 1–1000 recipients per batch and 2–40 available inputs")
    with tempfile.TemporaryDirectory(prefix="nu8-pool-") as directory, ExitStack() as stack:
        run(args, Path(directory), stack)
    report("passed", mode=args.mode)
