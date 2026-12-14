# NU8 differential check

zcashd-compat and Zakura must agree on every NU8 consensus value, or the sidecar would
reject blocks that Zakura accepts. This directory checks that by comparing both nodes'
values of each quantity in [`SPEC.md`](SPEC.md), computed with each node's production
code.

- `run.sh` writes zcashd-compat's dump with the `NU8Diff.DISABLED_Dump` gtest, builds
  Zakura's `nu8x_dump` from valargroup/pq-fuzz (`tools/nu8x-dump/`) at the commit it
  records, writes Zakura's dump, and compares them with
  [`../nu7-diff/compare.py`](../nu7-diff/compare.py). `--window` limits section A to
  `A ± 10` for CI; the full scan runs on the campaign node.
- No Zakura dump is committed: each Zakura move would make it stale. To follow Zakura,
  move the pins in pq-fuzz's `tools/nu8x-dump/Cargo.toml`, then `PQ_FUZZ_REV` and
  `ZAKURA_REV` in `run.sh`.

Until zcashd-compat has the NU8 epoch (lane `declare-1`), the v7 coinbase (`coinbase-1`),
and the FDLDF lockbox, ZIP 234 stream base and per-network numerator (`pools-1`), the
comparison reports differences. The gtest marks each missing interface at the top of
`src/gtest/test_nu8_diff_dump.cpp`.
