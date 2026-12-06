#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
flags=(-std=c11 -Wall -Wextra -Werror -DOPENHC_MACH_OWNER_FIXTURE
    -DOPENHC_MACH_ISSUER_DIAGNOSTIC -DOPENHC_MACH_OWNER_SESSION)
out=$(mktemp -d)
trap 'rm -f "$out"/*.o "$out/fixture"; rmdir "$out"' EXIT
sources=(MachReceipt.c OwnerSessionReply.c test-owner-session-reply.c)
if [[ ${1:-} == --compile-only ]]; then
    for src in "${sources[@]}"; do
        zig cc -target aarch64-macos "${flags[@]}" -c "$src" -o "$out/${src%.c}.o"
    done
    echo 'Owner-session fixture: arm64 macOS compile-only (not executed)'
else
    [[ $# == 0 && $(uname -s) == Darwin ]]
    xcrun --sdk macosx clang "${flags[@]}" "${sources[@]}" -o "$out/fixture"
    "$out/fixture" 2>&1
    echo 'Owner-session fixture: Darwin cross-process Mach IPC passed'
fi
