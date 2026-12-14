# NU8 differential dump spec

This spec extends the NU7 spec in [`../nu7-diff/SPEC.md`](../nu7-diff/SPEC.md) to the NU8
activation height. Read that spec first: this one keeps its record format, its rules and
its quantities, and lists only what changes.

Each implementation computes every quantity with its own production functions. A harness
never re-implements a formula. Where an implementation has no function for a quantity, it
emits a `MISSING` record, which the comparer accepts only for `tx_version_allowed`.

- zcashd-compat: the gtest `NU8Diff.DISABLED_Dump` in `src/gtest/test_nu8_diff_dump.cpp`
  writes `zcashd.jsonl`.
- Zakura: the binary `nu8x_dump` in `valargroup/pq-fuzz` (`tools/nu8x-dump/`) writes
  `zakura.jsonl`. It links stock Zakura `main` and calls only Zakura's public functions.
  No Zakura dump is committed here, because it would go stale at each Zakura move.

`run.sh` builds both dumps at the commits it records and compares them with
[`../nu7-diff/compare.py`](../nu7-diff/compare.py).

## Scenarios

`A` is the NU8 activation height of the scenario. Build each configured network with the
implementation's configured-network builder, starting from its public defaults, and change
only what the table names.

| scenario id    | network                                                                                   | `A`       |
|----------------|-------------------------------------------------------------------------------------------|-----------|
| `testnet-real` | the default public Testnet, unchanged (NU7 at 4,465,026)                                  | 4,726,000 |
| `testnet-B1`   | configured Testnet, public defaults, NU8 at `A`: between NU7 and the end of the ZIP 214 Revision 2 streams (4,497,948), so FDLDF takes the Major Grants share from `A` (case-108) | 4,480,000 |
| `testnet-B2`   | configured Testnet, public defaults, NU8 at `A`, the NU7 height (case-182 (a))            | 4,465,026 |
| `regtest-R`    | Regtest, every upgrade through NU7 at 1, NU8 at `A`                                       | 300       |
| `regtest-S`    | Regtest, every upgrade through NU6.3 at 1, NU7 at 2, NU8 at `A`; one funding stream, Deferred (lockbox 0) with numerator 12 over heights `1..100`; NSM reissuance from height 3 through the implementation's test override (case-103) | 50 |

The pinned Zakura dump covers Testnet and Regtest. The Mainnet activation and funding
stream boundaries are covered separately in the upgrade and lockbox tests.

`regtest-S` needs a test override because Regtest finds no reissuance crossing
(case-101 (c)). Zakura sets `RegtestParameters::test_nsm_reissuance_height`, behind its
`proptest-impl` feature. zcashd-compat calls `UpdateRegtestNSMReissuanceHeightForTesting`.

If an implementation cannot build a scenario, it emits one record
`{"scenario": S, "quantity": "SCENARIO", "key": "", "height": null, "value": "ERR:<why>"}`
and moves on.

## Modes

- Full scan: section A covers `[A - 2,000, A + 12,000,000]` on Testnet scenarios and
  `[1, 2,000,000]` on Regtest scenarios. Section D runs on `testnet-real` (D and D2) and
  `regtest-R` (D). The full scan runs on the campaign node, never on a workstation.
- Window (`--window` for `nu8x_dump`, `NU8_DIFF_WINDOW=1` for the gtest): section A covers
  `[max(1, A - 10), A + 10]`, and section D is skipped. Sections B, C and E stay whole.
  CI runs this mode.

## Quantities

All NU7 quantities stay, with these changes.

### Receivers and lockboxes

- Receiver keys are `Ecc`, `ZcashFoundation`, `MajorGrants`, `Deferred` and `Fdldf`
  (the ZIP 1018 Future Dev and Legal Defense Fund lockbox). Every per-receiver quantity
  covers all five.
- `lockbox_value` (change-point) now has a key: the ZIP 248 `lockboxId` in decimal, `0`
  (deferred pool) and `1` (FDLDF). The value is the deposit into that lockbox that the v7
  coinbase of the block at `h` must state (`mLockboxDeposits`), with a zero parent NSM
  balance and no fees, or `0` when there is no deposit (case-108, case-110).
- `address_period_boundaries` is `none` for both lockbox receivers.

### Section A additions (expensive heights)

- `funding_stream_value_nsm`, key `<receiver>:<B>` for each receiver and each parent NSM
  balance `B` of `nsm_reissuance`: the receiver's funding stream value at `h` when the
  parent NSM balance is `B`. Zakura takes each stream's share of the halving subsidy plus
  the reissuance bonus (case-103, lane `cases-chain` G1).

The expensive heights are those of the NU7 spec, with `[A - 10, A + 10]` around the NU8
height, all clipped to the scan range.

### Section B additions (structural, `height: null`)

- `nsm_reissuance_numerator`: the numerator of the reissuance fraction over
  10,000,000,000 (case-100). Zakura derives it from the halving interval.
- `nsm_reissuance_bonus`, key `B` for `B` in
  {`0`, `1`, `9999999999`, `10000000000`, `10000000001`, `2100000000000000`}: the
  reissuance bonus for parent NSM balance `B`, without the activation gate (case-102).

### Section C at `A - 1`, `A` and `A + 1`

- `fee_burn` and `miner_fee_share` as in the NU7 spec, now around the NU8 height
  (case-104).
- `v7_coinbase_delta`, same fee keys: the value pool delta that a v7 coinbase at `h` must
  state, the block subsidy (zero parent NSM balance) less the lockbox deposits and the
  ZIP 235 fee contribution (case-104).

### Section D

As in the NU7 spec, with `A` the NU8 height. NU8 changes no difficulty rule, so this
section checks that nothing changes at `A`.

TODO(nu8-diff): On post-NU7 heights (`PoWAveragingWindow(h) = 102`, requiring 113
predecessors), the NU7 29-block fixed prefix and `start = A - 200` are too short for
full-scan parity on `testnet-real`. Update `src/gtest/test_nu8_diff_dump.cpp`, this spec,
and `valargroup/pq-fuzz`'s `tools/nu8x-dump` (repinning `PQ_FUZZ_REV`) in lockstep to use
at least a 113-block fixed prefix with `start + 113 <= A - 150` (e.g., `start = A - 300`).

### Section E at `A - 1` and `A`

- `tx_version_allowed` adds keys `v7` and `v7-coinbase`. Zakura has no public pure
  function and emits `MISSING` for every key.

### Branch ID

`branch_id` (change-point) must read `0x42e13092` from `A` (case-132).

## Expected differences

Until zcashd-compat has the NU8 epoch (lane `declare-1`), the FDLDF lockbox and the
ZIP 234 stream base (`coinbase-1`, `pools-1`), and the per-network numerator (`pools-1`),
the comparison reports differences. After those lanes merge it must report none.
