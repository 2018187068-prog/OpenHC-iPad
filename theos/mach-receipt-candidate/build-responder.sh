#!/bin/bash
set -euo pipefail
if [[ $# -lt 1 || $# -gt 2 || -e "$1" || -L "$1" ]]; then
    echo "usage: $0 NEW_EXECUTABLE [--rendezvous | reviewed-responder-platform.c]" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
platform=()
if [[ ${2:-} == --rendezvous ]]; then
    platform+=(-DOPENHC_MACH_RENDEZVOUS_RESPONDER "$here/RendezvousResponder.c")
elif [[ $# == 2 ]]; then
    [[ -f "$2" && "$2" == *.c ]]
    platform+=(-DOPENHC_MACH_RECEIPT_RESPONDER_PLATFORM "$2")
fi
xcrun --sdk iphoneos clang -isysroot "$sdk" -target arm64-apple-ios15.0 \
    -std=c11 -Wall -Wextra -Werror -I "$here" \
    "$here/responder.c" "$here/MachReceipt.c" ${platform[@]+"${platform[@]}"} -o "$1"
