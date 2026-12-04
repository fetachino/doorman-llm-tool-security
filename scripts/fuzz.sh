#!/bin/sh
# Build and run the Doorman fuzz targets.
#
# On a toolchain with libFuzzer (Clang) the real fuzzer is built. Elsewhere
# the same harness is built with its deterministic replay/mutation driver,
# so this command works on WinLibs GCC and llvm-mingw too.
#
# Any extra arguments are passed to the fuzz_libfuzzer binary, e.g.
#   scripts/fuzz.sh -runs=1000000 -max_len=8192
set -e

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD=${DOORMAN_FUZZ_BUILD:-build-fuzz}

if [ -z "${CC:-}" ] && command -v clang >/dev/null 2>&1; then
    CC=clang
fi
export CC

cmake -S "$ROOT" -B "$ROOT/$BUILD" \
    -DDOORMAN_ENABLE_FUZZ=ON \
    -DDOORMAN_BUILD_TESTS=ON \
    -DDOORMAN_WERROR=ON
cmake --build "$ROOT/$BUILD" -j

if [ "$#" -gt 0 ]; then
    EXE="$ROOT/$BUILD/tests/fuzz_libfuzzer"
    [ -f "$EXE.exe" ] && EXE="$EXE.exe"
    exec "$EXE" "$@"
fi

ctest --test-dir "$ROOT/$BUILD" --output-on-failure -R 'fuzz'
