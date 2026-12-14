#!/usr/bin/env bash
# Writes zcashd-compat's NU8 differential dump and Zakura's, and compares them (SPEC.md).
#
# Usage: qa/zcash/nu8-diff/run.sh [--window] [--fail-on-diff]   (after building src/zcash-gtest)
#
# Zakura's dump comes from `nu8x_dump` in valargroup/pq-fuzz at PQ_FUZZ_REV, which links stock
# Zakura at ZAKURA_REV. The script builds it unless NU8X_DUMP names a built binary.
# NU8_DIFF_WORK sets the work directory (default: a new temporary directory, removed on exit).
# --window compares A +- 10 and the structural rows, for CI. Without it the scan is the full
# one, which belongs on the campaign node.
export LC_ALL=C
set -euo pipefail

# PQ_FUZZ_REV must stay reachable on pq-fuzz: once the pq-fuzz PR that adds nu8x_dump merges,
# repin it to the commit on pq-fuzz `main`.

PQ_FUZZ_REV=72675cafac649b14b9448a1114f42a9b9d7e55f2
ZAKURA_REV=b613f680f920c3d5eea331705962a2d79ad4859a

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
WINDOW=0
COMPARE_ARGS=()
DUMP_ARGS=()
for arg in "$@"; do
    case "$arg" in
        --window) WINDOW=1; DUMP_ARGS+=(--window) ;;
        --fail-on-diff) COMPARE_ARGS+=(--fail-on-diff) ;;
        *) echo "usage: $0 [--window] [--fail-on-diff]" >&2; exit 2 ;;
    esac
done

if [ ! -x "$REPO/src/zcash-gtest" ]; then
    echo "missing $REPO/src/zcash-gtest; build zcashd-compat first" >&2
    exit 1
fi

if [ -z "${NU8_DIFF_WORK:-}" ]; then
    WORK="$(mktemp -d)"
    trap 'rm -rf "$WORK"' EXIT
else
    WORK="$NU8_DIFF_WORK"
    mkdir -p "$WORK"
fi
WORK="$(cd "$WORK" && pwd)"

if [ -z "${NU8X_DUMP:-}" ]; then
    SRC="$WORK/pq-fuzz"
    if [ ! -d "$SRC/.git" ]; then
        git init -q "$SRC"
    fi
    git -C "$SRC" remote set-url origin https://github.com/valargroup/pq-fuzz.git 2>/dev/null \
        || git -C "$SRC" remote add origin https://github.com/valargroup/pq-fuzz.git
    if ! git -C "$SRC" cat-file -e "${PQ_FUZZ_REV}^{commit}" 2>/dev/null; then
        git -C "$SRC" fetch -q --depth 1 origin "$PQ_FUZZ_REV"
    fi
    git -C "$SRC" checkout -q --detach "$PQ_FUZZ_REV"
    zakura_deps="$(sed 's/#.*//' "$SRC/tools/nu8x-dump/Cargo.toml" | grep -F 'github.com/zakura-core/zakura.git' || true)"
    if [ -z "$zakura_deps" ] || grep -Fvq "rev = \"$ZAKURA_REV\"" <<< "$zakura_deps"; then
        echo "pq-fuzz $PQ_FUZZ_REV does not pin all Zakura crates to $ZAKURA_REV; update ZAKURA_REV" >&2
        exit 1
    fi
    (cd "$SRC/tools/nu8x-dump" && "${CARGO:-cargo}" build --release --locked --target-dir "$WORK/target")
    NU8X_DUMP="$WORK/target/release/nu8x_dump"
fi

NU8_DIFF_OUT="$WORK/zcashd.jsonl" NU8_DIFF_WINDOW="$WINDOW" \
    "$REPO/src/zcash-gtest" --gtest_also_run_disabled_tests --gtest_filter=NU8Diff.DISABLED_Dump
"$NU8X_DUMP" ${DUMP_ARGS[@]+"${DUMP_ARGS[@]}"} "$WORK/zakura.jsonl"
python3 "$HERE/../nu7-diff/compare.py" ${COMPARE_ARGS[@]+"${COMPARE_ARGS[@]}"} "$WORK/zcashd.jsonl" "$WORK/zakura.jsonl"
