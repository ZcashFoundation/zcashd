#!/usr/bin/env python3
# Copyright (c) 2026 The Zcash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""Recover funded Bonsai receivers from a wallet backup that predates PQ issuance."""
import argparse
from contextlib import ExitStack
from decimal import Decimal
from hashlib import blake2b
from pathlib import Path
from struct import pack
import shutil
import tempfile

from wallet_pq_rpc import bech32m_decode, f4jumble_inv
from wallet_pq_spend import (
    MARGINAL_FEE, NU8_HEIGHT, PQ_INPUT_ACTIONS, WALLET_BIRTH, Pair, assert_equal, zats,
)


def issue(pair, origins):
    addresses = []
    for account, mode in origins:
        result = pair.wallet("z_getaddressforaccount", account, ["pq"], 0, mode)
        assert_equal(result["diversifier_index"], 0)
        address = result["address"]
        assert_equal(pair.wallet("z_listunifiedreceivers", address), {"pq": address})
        addresses.append(address)
    assert_equal(len(set(addresses)), len(origins))
    return addresses


def submit_reward(pair, address):
    """Pay a PQ receiver in an empty NU8 block. Zakura supplies a P2PKH template."""
    template = pair.zakura("getblocktemplate")
    assert not template["transactions"] and template["height"] == NU8_HEIGHT + 1
    original = bytes.fromhex(template["coinbasetxn"]["data"])
    # The 16-byte header and two fixed-width delta entries precede the effects map.
    assert original[16] == 2 and original[37:41] == bytes([2, 0, 0, 38])
    effects = original[41:79]
    assert effects[:2] == b'\0\1' and effects[10:13] == b'\x19\x76\xa9'
    assert effects[-4:] == b'\x88\xac\0\0'
    hrp, encoded = bech32m_decode(address)
    raw = f4jumble_inv(encoded)
    assert hrp == "turegtest" and raw[35:] == hrp.encode().ljust(16, b'\0')
    assert raw[:3] == bytes([4, 33, 1])
    # Preserve the reward value. Pay one format-0 output to the wallet's Bonsai receiver.
    payload = bytes([0, 0, 0, 1]) + effects[2:10] + b'\0' + raw[2:35]
    reward = original[:40] + bytes([len(payload)]) + payload + original[79:]
    tx = pair.wallet("decoderawtransaction", reward.hex())
    assert tx["version"] == 7 and "coinbase" in tx and not tx["vout"]
    assert tx["authdigest"] == template["defaultroots"]["authdataroot"]

    # A single transaction supplies both roots directly.
    def wire(value):
        return bytes.fromhex(value)[::-1]

    commitment = blake2b(wire(template["defaultroots"]["chainhistoryroot"]) +
                         wire(tx["authdigest"]) + bytes(32), digest_size=32,
                         person=b"ZcashBlockCommit").digest()
    assert commitment == wire(template["blockcommitmentshash"])
    header = (pack("<I", template["version"]) + wire(template["previousblockhash"]) +
              wire(tx["txid"]) + commitment + pack("<I", template["curtime"]) +
              wire(template["bits"]) + bytes(32) + bytes([36]) + bytes(36))
    result = pair.zakura("submitblock", (header + b'\1' + reward).hex())
    assert result is None, result
    return tx["txid"], tx["pqvout"][0]["valueZat"]


def exercise(args, root):
    with ExitStack() as stack:
        pair = Pair(args, root, stack)
        with ExitStack() as initial:
            pair.start_wallet(initial, [f"-mocktime={WALLET_BIRTH}"])
            miner = pair.wallet("getnewaddress")
            destination = pair.wallet("getnewaddress")
            origins = []
            for mode in ("regular", "high-volume"):
                account = pair.wallet("z_getnewaccount")["account"]
                # Issue Orchard first so the next address contains only PQ.
                pair.wallet("z_getaddressforaccount", account, ["orchard"])
                origins.append((account, mode))
            pool = pair.wallet("z_getnewaccount")["account"]
            sweep = pair.wallet("z_getaddressforaccount", pool, ["orchard"])["address"]

        # Copy the stopped wallet into a fresh data directory before issuing PQ addresses.
        backup = root / "backup"
        backup.mkdir()
        restored = Pair(args, backup, stack)
        restored.peer, restored.node_port = pair.peer, pair.node_port
        (restored.datadir / "regtest").mkdir()
        shutil.copyfile(pair.datadir / "regtest/wallet.dat", restored.datadir / "regtest/wallet.dat")

        pair.start_zakura(miner)
        with ExitStack() as original:
            pair.follow(original)
            pair.mine_to(NU8_HEIGHT)
            addresses = issue(pair, origins)

        with ExitStack() as restarted:
            pair.follow(restarted)
            assert_equal(issue(pair, origins), addresses)
            reward, amount = submit_reward(pair, addresses[0])
            pair.mine_to(NU8_HEIGHT + 100)
            shield = pair.wallet("z_shieldcoinbase", addresses[0], sweep, None, 1)
            txid = pair.confirm(shield["opid"])
            vin, = pair.tx(txid)["pqvin"]
            assert_equal((vin["txid"], vin["vout"]), (reward, 0))
            before = pair.wallet("z_getbalanceforaccount", pool)["pools"]["ironwood"]["valueZat"]
            assert_equal(before + pair.fee(txid), amount)
            payments = [{"address": addr, "amount": Decimal("0.2")} for addr in addresses]
            funding = pair.send(sweep, payments, fee=Decimal("0.0001"), policy="AllowRevealedRecipients")
            tx = pair.tx(funding)
            assert_equal(len(tx["pqvout"]), len(addresses))
            after = pair.wallet("z_getbalanceforaccount", pool)["pools"]["ironwood"]["valueZat"]
            assert_equal(before - after, tx["ironwood"]["valueBalanceZat"])
            assert_equal(before - after, len(addresses) * zats("0.2") + zats("0.0001"))
            outpoints = []
            for address in addresses:
                coin, = pair.pq_coins(address)
                assert_equal(coin["txid"], funding)
                outpoints.append(coin["outindex"])

        with ExitStack() as reissue:
            restored.follow(reissue)
            assert_equal(issue(restored, origins), addresses)

        restored.follow(stack, ["-rescan"])
        assert_equal(issue(restored, origins), addresses)
        for (account, _), address, index in zip(origins, addresses, outpoints):
            assert_equal(restored.pq_balance(account), zats("0.2"))
            coin, = restored.pq_coins(address)
            assert_equal((coin["txid"], coin["outindex"]), (funding, index))
            spend = restored.send(address, [{"address": destination, "amount": Decimal("0.1")}])
            vin, = restored.tx(spend)["pqvin"]
            assert_equal((vin["txid"], vin["vout"]), (funding, index))
            fee = PQ_INPUT_ACTIONS * MARGINAL_FEE
            assert_equal(restored.fee(spend), fee)
            assert_equal(restored.pq_balance(account), zats("0.1") - fee)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zcashd", required=True, type=Path)
    parser.add_argument("--zakurad", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="pq-recovery-") as root:
        exercise(args, Path(root))
    print("The restored wallet spent both regular and high-volume PQ payments.")
