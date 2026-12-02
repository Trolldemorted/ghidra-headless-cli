#!/usr/bin/env bash
# Rebuild the fixture binaries the end-to-end tests import: `fixture`
# (x86-64 ELF) and `fixture32` (32-bit x86 ELF, freestanding, for call sites
# with stack-passed arguments).
# The binary is committed so the tests need no compiler and see the same
# code everywhere; rerun this only after editing fixture.c.
set -euo pipefail
cd "$(dirname "$0")"
gcc -O1 -fno-pie -no-pie -Wl,--build-id=none -o fixture fixture.c
strip --strip-debug fixture
gcc -m32 -O1 -foptimize-sibling-calls -fno-pic -no-pie -nostdlib -ffreestanding -static \
    -mpreferred-stack-boundary=2 -fno-asynchronous-unwind-tables -fcf-protection=none \
    -Wl,--build-id=none -o fixture32 fixture32.c
strip --strip-debug fixture32
echo "built $(pwd)/fixture32 ($(stat -c %s fixture32) bytes)"
echo "built $(pwd)/fixture ($(stat -c %s fixture) bytes)"
