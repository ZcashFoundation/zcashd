#!/usr/bin/env python3
# Copyright (c) 2026 The Zcash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""ZIP 333 post-quantum (PQ) Unified Addresses on Regtest.

Covers case-164 (no raw body is a recipient), case-209 (wallet file compatibility),
case-212 (Revision 2 address inputs), case-213 (PQ lookup strings) and case-214
(wallet-made PQ addresses). Common decides address validity; this test checks that
zcashd passes Common's verdict through.

The upstream RPC harness is disabled in this sidecar build, so the test runs zcashd
directly, like wallet_ironwood_payouts.py. The wallet needs no blocks, so its -connect
peer never answers.
"""
import argparse
from contextlib import ExitStack
from hashlib import blake2b
from pathlib import Path
import struct
import tempfile

from wallet_ironwood_payouts import (
    LOCKBOX,
    NU63_HEIGHT,
    NU7_HEIGHT,
    UPGRADES,
    RpcError,
    free_ports,
    node_process,
    ready,
    rpc,
)

# ZIP 316 F4Jumble and Bech32m, so the test can build Revision 2 inputs that the
# wallet never makes.

def _h(i, u, length):
    return blake2b(u, digest_size=length, person=b'UA_F4Jumble_H' + bytes([i, 0, 0])).digest()

def _g(i, u, length):
    out = b''
    j = 0
    while len(out) < length:
        out += blake2b(u, digest_size=64, person=b'UA_F4Jumble_G' + bytes([i]) + struct.pack('<H', j)).digest()
        j += 1
    return out[:length]

def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def f4jumble(m):
    left = min(64, len(m) // 2)
    a, b = m[:left], m[left:]
    x = _xor(b, _g(0, a, len(b)))
    y = _xor(a, _h(0, x, left))
    d = _xor(x, _g(1, y, len(x)))
    c = _xor(y, _h(1, d, left))
    return c + d

BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
BECH32M_CONST = 0x2bc830a3

def _polymod(values):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((top >> i) & 1) else 0
    return chk

def _hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]

def _to_5bit(data):
    acc, bits, out = 0, 0, []
    for b in data:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append((acc >> bits) & 31)
    if bits:
        out.append((acc << (5 - bits)) & 31)
    return out

def bech32m_encode(hrp, data):
    values = _to_5bit(data)
    polymod = _polymod(_hrp_expand(hrp) + values + [0] * 6) ^ BECH32M_CONST
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + '1' + ''.join(BECH32_CHARSET[d] for d in values + checksum)

def item(typecode, data):
    assert typecode < 0xfd and len(data) < 0xfd
    return bytes([typecode, len(data)]) + data

def encode_ua(hrp, items, jumble=True):
    """Encodes raw items under `hrp`, with the ZIP 316 padding and F4Jumble."""
    raw = b''.join(items) + hrp.encode().ljust(16, b'\0')
    return bech32m_encode(hrp, f4jumble(raw) if jumble else raw)

R0_HRP = 'uregtest'
R2_HRP = 'zuregtest'
R2_TI_HRP = 'turegtest'

# Fixed WalletFeature::FEATURE_PQ constant from src/wallet/wallet.h.
FEATURE_PQ = 6200250

P2PKH = item(0x00, bytes(range(20)))
PQ = item(0x04, bytes([1]) + bytes([0x11] * 32))
EXPIRY_HEIGHT = item(0xe0, struct.pack('<I', 1000000))
EXPIRY_TIME = item(0xe1, struct.pack('<Q', 2000000000))
FEATURE_METADATA = item(0xc0, bytes(6))


def assert_equal(actual, expected):
    assert actual == expected, f"{actual!r} != {expected!r}"


def assert_raises_message(message, call, *params):
    try:
        call(*params)
    except RpcError as error:
        assert message in str(error), f"{message!r} not in {str(error)!r}"
        return
    raise AssertionError(f"no error containing {message!r}")


def exercise(args, root):
    peer, wallet_port = free_ports(2)
    datadir = root / "wallet"
    datadir.mkdir()
    (datadir / "zcash.conf").touch()
    cookie = datadir / "regtest" / ".cookie"
    activation = dict.fromkeys((name for name, _ in UPGRADES), 1)
    activation.update({"NU6.3": NU63_HEIGHT, "NU7": NU7_HEIGHT})
    flags = [f"-nuparams={branch}:{activation[name]}" for name, branch in UPGRADES]
    flags += [f"-onetimelockboxdisbursement=0:4dec4df0:0:{LOCKBOX}", "-regtestnsminitialbalance=1000000000"]
    log = root / "wallet.log"

    def node(method, *params):
        return rpc(wallet_port, method, *params, auth=cookie)

    def start(stack, binary, extra=()):
        cmd = [str(binary), "-regtest", f"-datadir={datadir}", f"-rpcport={wallet_port}",
               f"-connect=127.0.0.1:{peer}", "-listen=0", "-walletrequirebackup=0", "-maxtipage=3153600000", *flags, *extra]
        if binary != args.zcashd:
            cmd = [f for f in cmd if not f.startswith("-nuparams=77190ad9")]
        proc = stack.enter_context(node_process(cmd, log))
        ready(proc, node, log)
        return proc

    def validate(address):
        return node("z_validateaddress", address)

    if args.previous_zcashd:
        # case-209: a wallet that an older binary made opens in this one.
        with ExitStack() as old:
            start(old, args.previous_zcashd)
            node("z_getnewaccount")
    with ExitStack() as stack:
        start(stack, args.zcashd)
        client_version = node("getnetworkinfo")["version"]

        account = node("z_getnewaccount")["account"]
        regular = node("z_getaddressforaccount", account, ["orchard"])
        assert_equal(regular["diversifier_index"], 0)

        # case-209: a wallet without PQ keys keeps its version.
        version_before = node("getwalletinfo")["walletversion"]
        assert version_before < FEATURE_PQ <= client_version, (version_before, FEATURE_PQ, client_version)
        if args.previous_zcashd:
            stack.close()
            with ExitStack() as old:
                start(old, args.previous_zcashd)
                assert_equal(node("getwalletinfo")["walletversion"], version_before)
            start(stack, args.zcashd)

        # case-214: index 0 already showed Orchard 0, so the PQ address leaves it out.
        assert_raises_message(
            "pq_key_mode must be",
            node, "z_getaddressforaccount", account, ["pq", "orchard"], None, "custody")
        pq = node("z_getaddressforaccount", account, ["pq", "orchard"], None, "high-volume")
        assert_equal(pq["diversifier_index"], 0)
        assert_equal(pq["receiver_types"], ["pq"])
        assert pq["address"].startswith(R2_TI_HRP + "1"), pq["address"]
        assert_equal(set(node("z_listunifiedreceivers", pq["address"])), {"pq"})

        # case-209: the first PQ key raises the wallet version to FEATURE_PQ.
        assert_equal(node("getwalletinfo")["walletversion"], FEATURE_PQ)

        # A new account's PQ address holds Orchard at the same index.
        account2 = node("z_getnewaccount")["account"]
        pq2 = node("z_getaddressforaccount", account2, ["pq", "orchard"])
        assert_equal(pq2["diversifier_index"], 0)
        assert_equal(pq2["receiver_types"], ["orchard", "pq"])
        assert_equal(set(node("z_listunifiedreceivers", pq2["address"])), {"orchard", "pq"})
        # The default path then skips index 0.
        assert_equal(node("z_getaddressforaccount", account2, ["orchard"])["diversifier_index"], 1)

        # No new PQ receiver before a payment to the last one settles; an explicit index
        # shows the issued address again.
        assert_raises_message("no new PQ receiver", node, "z_getaddressforaccount", account, ["pq"])
        assert_raises_message(
            "is not an issued PQ index", node, "z_getaddressforaccount", account, ["pq"], 1)
        assert_equal(node("z_getaddressforaccount", account, ["pq"], 0)["address"], pq["address"])
        assert_raises_message(
            'already uses PQ key mode "high-volume"',
            node, "z_getaddressforaccount", account, ["pq"], 0, "regular")
        assert_raises_message(
            'can hold only the "pq" and "orchard"',
            node, "z_getaddressforaccount", account2, ["pq", "sapling"])
        assert_raises_message(
            'pq_key_mode applies only to a "pq" address',
            node, "z_getaddressforaccount", account2, ["orchard"], None, "regular")

        # The wallet lists and recognises its PQ addresses.
        listed = [
            a["address"]
            for source in node("listaddresses") if source["source"] == "mnemonic_seed"
            for group in source.get("unified", [])
            for a in group["addresses"]
        ]
        assert pq["address"] in listed and pq2["address"] in listed, listed
        accounts = {a["account"]: [x["ua"] for x in a["addresses"]] for a in node("z_listaccounts")}
        assert pq["address"] in accounts[account]
        assert pq2["address"] in accounts[account2]
        info = validate(pq2["address"])
        assert_equal((info["isvalid"], info["address_type"], info["ismine"]), (True, "unified", True))

        # case-213: the lookup string of a PQ receiver is valid, is mine, and lists itself.
        lookup = node("z_listunifiedreceivers", pq2["address"])["pq"]
        assert lookup.startswith(R2_TI_HRP + "1"), lookup
        info = validate(lookup)
        assert_equal((info["isvalid"], info["ismine"]), (True, True))
        assert_equal(node("z_listunifiedreceivers", lookup), {"pq": lookup})

        # case-212: Revision 2 inputs. A P2PKH-only `tu` of exactly 38 bytes decodes, so the
        # encoder above is right and the refusals below are Common's.
        p2pkh_only = encode_ua(R2_TI_HRP, [P2PKH])
        assert_equal(validate(p2pkh_only)["isvalid"], True)
        assert_equal(set(node("z_listunifiedreceivers", p2pkh_only)), {"p2pkh"})
        info = validate(encode_ua(R2_TI_HRP, [PQ]))
        assert_equal((info["isvalid"], info["ismine"]), (True, False))
        # A payload of 37 bytes is refused under every prefix.
        short = item(0x00, bytes(19))
        assert_equal(len(short) + 16, 37)
        for hrp in [R0_HRP, R2_HRP, R2_TI_HRP]:
            assert_equal(validate(encode_ua(hrp, [short]))["isvalid"], False)
        # P2PKH-only under Revision 0 is refused, and so is a PQ receiver.
        assert_equal(validate(encode_ua(R0_HRP, [P2PKH]))["isvalid"], False)
        assert_equal(validate(encode_ua(R0_HRP, [P2PKH, PQ]))["isvalid"], False)
        # Metadata-only addresses are refused under both revisions.
        for hrp in [R0_HRP, R2_HRP, R2_TI_HRP]:
            metadata_only = encode_ua(hrp, [FEATURE_METADATA, EXPIRY_HEIGHT, EXPIRY_TIME])
            assert_equal(validate(metadata_only)["isvalid"], False)

        # Expiry metadata: the address is valid, and z_listunifiedreceivers refuses it like
        # Zakura.
        expiring = encode_ua(R2_TI_HRP, [PQ, EXPIRY_HEIGHT])
        assert_equal(validate(expiring)["isvalid"], True)
        assert_raises_message(
            "Unified Address must not carry an expiry", node, "z_listunifiedreceivers", expiring)

        # case-164: a raw single-key body is no recipient.
        raw_body = "28" + "00" * 40 + "ba"
        assert_equal(validate(raw_body)["isvalid"], False)
        assert_equal(node("validateaddress", raw_body)["isvalid"], False)

        # case-209: the wallet reopens with its PQ addresses and version.
        stack.close()
        start(stack, args.zcashd)
        assert_equal(node("getwalletinfo")["walletversion"], FEATURE_PQ)
        assert_equal(node("z_getaddressforaccount", account, ["pq"], 0)["address"], pq["address"])
        assert_equal(node("z_getaddressforaccount", account2, ["pq"], 0)["address"], pq2["address"])
        assert_equal(validate(pq2["address"])["ismine"], True)
        assert_raises_message("no new PQ receiver", node, "z_getaddressforaccount", account, ["pq"])

    # case-209: an older binary refuses the PQ wallet.
    if args.previous_zcashd:
        old_log = root / "previous.log"
        cmd = [str(args.previous_zcashd), "-regtest", f"-datadir={datadir}", f"-rpcport={wallet_port}",
               f"-connect=127.0.0.1:{peer}", "-listen=0", "-walletrequirebackup=0", "-maxtipage=3153600000",
               *[f for f in flags if not f.startswith("-nuparams=77190ad9")]]
        with ExitStack() as old:
            proc = old.enter_context(node_process(cmd, old_log))
            try:
                ready(proc, node, old_log)
            except RuntimeError:
                text = old_log.read_text(errors="replace")
                assert "requires newer version" in text, text[-2000:]
            else:
                raise AssertionError(
                    f"previous binary opened a PQ wallet requiring version {FEATURE_PQ}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zcashd", required=True, type=Path)
    parser.add_argument("--previous-zcashd", type=Path,
                        help="An older compat binary, for the wallet file compatibility checks")
    parser.add_argument("--workdir", type=Path, help="Retain logs and regtest data in a fresh directory")
    args = parser.parse_args(argv)
    if args.workdir:
        args.workdir.mkdir(exist_ok=False)
        exercise(args, args.workdir.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix="pq-addresses-") as root:
            exercise(args, Path(root))
    print("Confirmed ZIP 333 PQ addresses, lookup strings and wallet records.")


if __name__ == "__main__":
    main()
