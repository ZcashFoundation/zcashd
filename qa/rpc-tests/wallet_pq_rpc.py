#!/usr/bin/env python3
# Copyright (c) 2026 The Zcash developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://www.opensource.org/licenses/mit-license.php .

"""Wallet RPC views of post-quantum (PQ) funds and viewing keys on Regtest.

Covers case-210 for a wallet without PQ funds: every RPC keeps today's output, and a
wallet with PQ keys gains only the new "pq" field (wd-8, D-7). Checks that z_validateaddress
answers as Zakura does for Revision 2 PQ addresses. Covers case-215: the
wallet exports the Revision 0 UFVK, which holds no PQ item, and z_importviewingkey refuses
every unified viewing key with an error that names the revision Common decodes (wd-15).

zcashd-compat cannot mine a chain with PQ coins on its own (iw3-1), so the gtests
`WalletPqRpc.*` check the funded views, and fz-pair's `wal:case-210` checks them against
Zakura. Like wallet_pq_addresses.py, the test runs zcashd directly with an unanswered
-connect peer.
"""
import argparse
from pathlib import Path
import struct
import tempfile

from wallet_ironwood_payouts import (
    LOCKBOX,
    NU63_HEIGHT,
    NU7_HEIGHT,
    UPGRADES,
    free_ports,
    node_process,
    ready,
    rpc,
)
from wallet_pq_addresses import (
    BECH32_CHARSET,
    PQ,
    R2_HRP,
    R2_TI_HRP,
    BECH32M_CONST,
    _g,
    _h,
    _hrp_expand,
    _polymod,
    _xor,
    assert_equal,
    assert_raises_message,
    encode_ua,
    item,
)

# ZIP 316 Revision 0 and Revision 2 viewing key prefixes on Regtest (Common
# `zcash_address::constants::regtest`).
R0_UFVK_HRP = 'uviewregtest'
R0_UIVK_HRP = 'uivkregtest'
R2_UFVK_HRP = 'uvfregtest'
R2_UIVK_HRP = 'uviregtest'
R2_UIVK_TESTNET_HRP = 'uvitest'

P2PKH_KEY = item(0x00, bytes([7] * 65))
P2SH_GARBAGE = item(0x01, bytes([7] * 40))
SAPLING_IVK = item(0x02, bytes([3] * 64))
ORCHARD_IVK = item(0x03, bytes([3] * 64))
PQ_ITEM = item(0x04, bytes([1]) + bytes([0x11] * 32))
SEED_FINGERPRINT = item(0xc1, bytes([5] * 32))
DERIVATION_PATHS = item(0xc2, bytes([1, 0x00, 1]) + struct.pack('<I', 0x80000000))
EXPIRY_HEIGHT = item(0xe0, struct.pack('<I', 1000000))
EXPIRY_TIME = item(0xe1, struct.pack('<Q', 2000000000))


def f4jumble_inv(m):
    left = min(64, len(m) // 2)
    c, d = m[:left], m[left:]
    y = _xor(c, _h(1, d, left))
    x = _xor(d, _g(1, y, len(d)))
    a = _xor(y, _h(0, x, left))
    b = _xor(x, _g(0, a, len(x)))
    return a + b


def bech32m_decode(encoded):
    hrp, _, data = encoded.rpartition('1')
    values = [BECH32_CHARSET.index(ch) for ch in data]
    assert _polymod(_hrp_expand(hrp) + values) == BECH32M_CONST, encoded
    acc, bits, out = 0, 0, []
    for v in values[:-6]:
        acc = (acc << 5) | v
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xff)
    return hrp, bytes(out)


def read_compact_size(data, i):
    first = data[i]
    if first < 0xfd:
        return first, i + 1
    size = {0xfd: 2, 0xfe: 4, 0xff: 8}[first]
    return int.from_bytes(data[i + 1:i + 1 + size], 'little'), i + 1 + size


def unified_typecodes(encoded):
    """The HRP and item typecodes of a unified encoding."""
    hrp, jumbled = bech32m_decode(encoded)
    raw = f4jumble_inv(jumbled)
    assert raw[-16:] == hrp.encode().ljust(16, b'\0'), encoded
    raw = raw[:-16]
    typecodes, i = [], 0
    while i < len(raw):
        typecode, i = read_compact_size(raw, i)
        length, i = read_compact_size(raw, i)
        typecodes.append(typecode)
        i += length
    assert i == len(raw), encoded
    return hrp, typecodes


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

    cmd = [str(args.zcashd), "-regtest", f"-datadir={datadir}", f"-rpcport={wallet_port}",
           f"-connect=127.0.0.1:{peer}", "-listen=0", "-walletrequirebackup=0", "-maxtipage=3153600000", *flags]
    with node_process(cmd, log) as proc:
        ready(proc, node, log)

        # case-210: a wallet without PQ keys keeps today's output.
        account = node("z_getnewaccount")["account"]
        orchard = node("z_getaddressforaccount", account, ["orchard"])["address"]
        total = node("z_gettotalbalance")
        assert_equal(list(total), ["transparent", "private", "total"])
        assert_equal(node("z_getbalanceforaccount", account), {"pools": {}, "minimum_confirmations": 1})
        assert_equal(node("z_listunspent"), [])
        assert_equal(node("listunspent"), [])
        assert_equal(node("getbalance"), 0)

        # A wallet with a PQ key gains the "pq" field; a zero balance shows no "pq" pool.
        pq = node("z_getaddressforaccount", account, ["pq"])["address"]
        total = node("z_gettotalbalance")
        assert_equal(list(total), ["transparent", "private", "total", "pq"])
        assert_equal(total["pq"], "0.00")
        assert_equal(node("z_getbalanceforaccount", account), {"pools": {}, "minimum_confirmations": 1})
        assert_equal(node("z_listunspent", 0, 9999999, False, [pq]), [])

        # z_validateaddress answers as Zakura's does (zakura-rpc `z_validate_address`): a
        # Revision 2 address with a PQ receiver is a valid "unified" address, with or without
        # Orchard or expiry metadata; an unknown receiver or a PQ receiver under `zu` is not.
        pq2 = node("z_getaddressforaccount", node("z_getnewaccount")["account"], ["pq", "orchard"])["address"]
        for address, mine in (
            (pq, True),
            (pq2, True),
            (node("z_listunifiedreceivers", pq2)["pq"], True),
            (encode_ua(R2_TI_HRP, [PQ]), False),
            (encode_ua(R2_TI_HRP, [PQ, EXPIRY_HEIGHT]), False),
        ):
            assert_equal(node("z_validateaddress", address),
                         {"isvalid": True, "address": address, "address_type": "unified", "ismine": mine})
        for address in (encode_ua(R2_TI_HRP, [PQ, item(0x50, bytes(10))]), encode_ua(R2_HRP, [PQ])):
            assert_equal(node("z_validateaddress", address), {"isvalid": False})

        # case-215: the export for a PQ address is the account's Revision 0 UFVK, without a
        # PQ item (typecode 0x04).
        exported = node("z_exportviewingkey", pq)
        assert_equal(node("z_exportviewingkey", orchard), exported)
        hrp, typecodes = unified_typecodes(exported)
        assert_equal(hrp, R0_UFVK_HRP)
        assert 0x04 not in typecodes, typecodes

        # z_importviewingkey refuses every unified viewing key and names its revision.
        def refused(kind, revision, key):
            assert_raises_message(
                f"Unified {kind} viewing key import is not yet supported (ZIP 316 Revision {revision} key)",
                node, "z_importviewingkey", key, "no")

        refused("full", 0, exported)
        for items in (
            [P2PKH_KEY],
            [ORCHARD_IVK, PQ_ITEM],
            [P2PKH_KEY, EXPIRY_HEIGHT, EXPIRY_TIME],
            [ORCHARD_IVK, PQ_ITEM, EXPIRY_HEIGHT, EXPIRY_TIME],
        ):
            refused("incoming", 2, encode_ua(R2_UIVK_HRP, items))
        # Common rejects P2PKH alongside PQ before the wallet checks import support.
        assert_raises_message("Invalid viewing key", node, "z_importviewingkey",
                              encode_ua(R2_UIVK_HRP, [P2PKH_KEY, PQ_ITEM]), "no")
        refused("incoming", 0, encode_ua(R0_UIVK_HRP, [SAPLING_IVK]))
        refused("full", 2, encode_ua(R2_UFVK_HRP, [P2PKH_KEY]))
        # nu8-245: Common ignores the derivation metadata of a Revision 2 UFVK.
        refused("full", 2, encode_ua(R2_UFVK_HRP, [P2PKH_KEY, SEED_FINGERPRINT, DERIVATION_PATHS]))
        # nu8-246 and nu8-192: Common refuses a malformed P2SH item and a PQ item in a UFVK.
        for items in ([P2SH_GARBAGE], [PQ_ITEM]):
            assert_raises_message("Invalid viewing key", node, "z_importviewingkey",
                                  encode_ua(R2_UFVK_HRP, items), "no")
        # A key for another network is no key here.
        assert_raises_message("Invalid viewing key", node, "z_importviewingkey",
                              encode_ua(R2_UIVK_TESTNET_HRP, [P2PKH_KEY]), "no")

        # Nothing was imported, so the views are unchanged.
        assert_equal(node("z_exportviewingkey", pq), exported)
        assert_equal(node("z_listunspent"), [])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zcashd", required=True, type=Path)
    parser.add_argument("--workdir", type=Path, help="Retain logs and regtest data in a fresh directory")
    args = parser.parse_args(argv)
    if args.workdir:
        args.workdir.mkdir(exist_ok=False)
        exercise(args, args.workdir.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix="pq-rpc-") as root:
            exercise(args, Path(root))
    print("Confirmed the wallet RPC views of PQ funds and the viewing key refusals.")


if __name__ == "__main__":
    main()
