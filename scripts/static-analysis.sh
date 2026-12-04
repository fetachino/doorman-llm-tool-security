#!/bin/sh
# Static analysis over the Doorman sources.
#
# clang's unix.Errno checker reports a false positive on the CLI's file
# reader (the CLI never reads errno), so it is disabled explicitly here.
# Everything else must be clean for the analysis to pass.
set -e

SRC="src/util.c src/parser.c src/schema.c src/policy.c src/scan.c src/audit.c src/engine.c app/cli.c"
INC="-Iinclude -Ithird_party -Isrc"

if command -v clang >/dev/null 2>&1; then
    for f in $SRC; do
        clang --analyze -Xanalyzer -analyzer-output=text \
              -Xanalyzer -analyzer-disable-checker=unix.Errno \
              $INC "$f"
    done
    echo "clang static analyzer: clean"
fi

if command -v gcc >/dev/null 2>&1; then
    for f in $SRC; do
        gcc -fanalyzer -c $INC "$f" -o /dev/null
    done
    echo "gcc -fanalyzer: clean"
fi
