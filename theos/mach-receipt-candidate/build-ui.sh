#!/bin/bash
set -euo pipefail
if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "usage: $0 NEW_OUTPUT.app [reviewed-platform-binding.m]" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
flags=()
platform=()
if [[ $# == 2 ]]; then
    [[ -f "$2" && "$2" == *.m ]]
    flags+=(-DOPENHC_MACH_RECEIPT_PLATFORM_BINDING)
    platform+=("$2")
fi
[[ "$1" == *.app ]]
mkdir -- "$1"
objdir=$(mktemp -d)
trap 'rm -f -- "$objdir/MachReceipt.o"; rmdir -- "$objdir"' EXIT
xcrun --sdk iphoneos clang -isysroot "$sdk" -target arm64-apple-ios15.0 \
    -std=c11 -Wall -Wextra -Werror -c "$here/MachReceipt.c" -o "$objdir/MachReceipt.o"
xcrun --sdk iphoneos clang -isysroot "$sdk" -target arm64-apple-ios15.0 \
    -Wall -Wextra -Werror -fobjc-arc \
    -DOPENHC_LOCAL_SESSION_DEVICE_CANDIDATE -DOPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC \
    ${flags[@]+"${flags[@]}"} -I "$here" \
    "$here/main.m" "$here/../scan-ui/ReceiverController.m" "$objdir/MachReceipt.o" \
    ${platform[@]+"${platform[@]}"} -framework UIKit -framework Foundation -framework QuartzCore \
    -o "$1/OpenHCMachReceipt"
cp -- "$here/Info.plist" "$1/Info.plist"
plutil -lint "$1/Info.plist"
