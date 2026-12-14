#!/bin/sh
# Builds libzcashd_nu8diff.so, zcashd-compat's consensus and policy checks as a
# test-only C ABI for the NU8 differential fuzz harness (src/fuzzing/nu8diff/nu8diff.h).
#
# Usage:
#   ./zcutil/nu8diff/build.sh [--coverage] [MAKEARGS...]
#
# --coverage compiles the C++ with -fsanitize=fuzzer-no-link, so that libFuzzer sees
# zcashd-compat's coverage. The fuzz binary must then export the __sanitizer_cov_*
# hooks to the library (-C link-arg=-Wl,--export-dynamic).
#
# The script builds depends for $HOST unless CONFIG_SITE names an existing depends
# prefix. CONFIGURE_FLAGS adds configure flags. The library lands in
# src/libzcashd_nu8diff.so. Without --coverage the script also builds zcash-gtest, whose
# NU8DiffAbi tests cover every export.

export LC_ALL=C
set -eu

cd "$(dirname "$(readlink -f "$0")")/../.."

COVERAGE=
if [ "${1:-}" = "--coverage" ]; then
    COVERAGE=--enable-nu8diff-coverage
    shift
fi

MAKE="${MAKE:-make}"
BUILD="${BUILD:-$(./depends/config.guess)}"
HOST="${HOST:-$BUILD}"

if [ -z "${CONFIG_SITE:-}" ]; then
    HOST="$HOST" BUILD="$BUILD" "$MAKE" "$@" -C ./depends/
    CONFIG_SITE="$PWD/depends/$HOST/share/config.site"
fi
export CONFIG_SITE

./autogen.sh
# shellcheck disable=SC2086
./configure --disable-bench --disable-zmq --disable-hardening --enable-nu8diff $COVERAGE ${CONFIGURE_FLAGS:-}

# Without coverage the default target builds every binary and the library; zcash-gtest
# holds the NU8DiffAbi tests. Under coverage only the library links (src/Makefile.am).
if [ -z "$COVERAGE" ]; then
    "$MAKE" "$@" -C src
else
    "$MAKE" "$@" -C src nu8diff
fi
"$MAKE" -C src check-nu8diff-exports

echo "Built $PWD/src/libzcashd_nu8diff.so"
