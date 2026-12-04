#!/bin/sh
# Build and run the Doorman test suite under AddressSanitizer/UBSan.
#
# The sanitizer flags are probed by CMake against the real compiler and
# runtime, so this script only has to pick a sanitizer-capable compiler.
# On Windows use llvm-mingw (clang); WinLibs GCC has no libasan/libubsan.
#
# Environment:
#   CC                          compiler to use (default: clang, then cc)
#   DOORMAN_SANITIZER_BUILD     build directory (default: build-sanitize)
#   DOORMAN_SANITIZER_DLL_DIR   runtime DLL dir for ctest on Windows
set -e

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD=${DOORMAN_SANITIZER_BUILD:-build-sanitize}

if [ -z "${CC:-}" ]; then
    if command -v clang >/dev/null 2>&1; then
        CC=clang
    elif command -v cc >/dev/null 2>&1; then
        CC=cc
    else
        echo "sanitizers: no C compiler found (set CC)" >&2
        exit 1
    fi
fi
export CC

set -- -DCMAKE_C_COMPILER="$CC" \
    -DDOORMAN_ENABLE_ASAN=ON \
    -DDOORMAN_BUILD_TESTS=ON \
    -DDOORMAN_BUILD_CLI=ON \
    -DDOORMAN_WERROR=ON
if [ -n "${DOORMAN_SANITIZER_DLL_DIR:-}" ]; then
    set -- "$@" -DDOORMAN_SANITIZER_DLL_DIR="$DOORMAN_SANITIZER_DLL_DIR"
fi
cmake -S "$ROOT" -B "$ROOT/$BUILD" "$@"
cmake --build "$ROOT/$BUILD" -j

ctest --test-dir "$ROOT/$BUILD" --output-on-failure
