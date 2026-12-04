#!/bin/bash
# Source-only manual macOS runner step; does not dispatch CI or deploy.
set -euo pipefail
[[ $# == 2 && "$1" == /* && -x "$1" && "$2" == /* && ! -e "$2" && ! -L "$2" ]] || {
  echo 'Usage: build-no-radio-entry-pair.sh /absolute/ldid /absolute/new-output-dir' >&2
  exit 64
}
signer=$1
out=$2
root="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
mkdir -m 700 -- "$out"
for variant in 0 1; do
  case "$variant" in
    0) name=openhc-entry-main ;;
    1) name=openhc-entry-acl ;;
  esac
  binary="$out/$name"
  xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=15.0 \
    -std=c11 -O2 -Wall -Wextra -Werror -DOHC_ENTRY_ACL="$variant" \
    "$root/theos/scan-no-radio-once/EntryPair.c" -o "$binary"
  "$signer" -S -Iorg.openhc.no-radio-entry-pair "$binary"
  test "$(xcrun lipo -archs "$binary")" = arm64
  xcrun vtool -show-build "$binary" | sed '1d' > "$binary.build.txt"
  awk '$1=="platform" {platform++; ios+=($2=="IOS")}
       $1=="minos" {minos++; floor+=($2 ~ /^15\.0(\.0)?$/)}
       $1=="sdk" {sdk++; sdk185+=($2 ~ /^18\.5(\.0)?$/)}
       END {exit !(platform==1 && ios==1 && minos==1 && floor==1 && sdk==1 && sdk185==1)}' "$binary.build.txt"
  test "$(xcrun otool -L "$binary" | awk 'NR>1 {print $1}')" = /usr/lib/libSystem.B.dylib
  xcrun otool -l "$binary" > "$binary.loads.txt"
  if grep -F 'cmd LC_RPATH' "$binary.loads.txt"; then exit 1; fi
  "$signer" -h "$binary" > "$binary.signature.txt" 2>&1
  test "$(sed -n 's/^Identifier=//p' "$binary.signature.txt" | sort -u)" = org.openhc.no-radio-entry-pair
  "$signer" -e "$binary" > "$binary.entitlements.txt"
  test ! -s "$binary.entitlements.txt"
  codesign --display --verbose=4 "$binary" > "$binary.codesign.txt" 2>&1
  grep -Fxq 'Signature=adhoc' "$binary.codesign.txt"
  codesign --verify --strict -R 'identifier "org.openhc.no-radio-entry-pair"' "$binary"
done
cmp "$out/openhc-entry-main.build.txt" "$out/openhc-entry-acl.build.txt"
(cd "$out" && shasum -a 256 openhc-entry-main openhc-entry-acl > SHA256SUMS)
