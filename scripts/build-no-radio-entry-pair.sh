#!/bin/bash
# Source-only manual macOS runner step; does not dispatch CI or deploy.
set -euo pipefail
export LC_ALL=C
[[ $# == 2 && "$1" == /* && -x "$1" && "$2" == /* && ! -e "$2" && ! -L "$2" ]] || {
  echo 'ENTRY_PAIR FAIL step=arguments: expected /absolute/ldid /absolute/new-output-dir' >&2
  exit 64
}
signer=$1
out=$2
subject=pair
step=resolve-source
trap 'rc=$?; printf "ENTRY_PAIR FAIL member=%s step=%s rc=%s\n" "$subject" "$step" "$rc" >&2' ERR
root="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"

start() {
  step=$1
  printf 'ENTRY_PAIR START member=%s step=%s\n' "$subject" "$step"
}

capture() {
  local log=$1 rc=0
  shift
  "$@" > "$log" 2>&1 || rc=$?
  printf 'ENTRY_PAIR OUTPUT member=%s step=%s rc=%s file=%s\n' "$subject" "$step" "$rc" "$log"
  cat "$log"
  return "$rc"
}

start mkdir
(umask 077; mkdir -- "$out")
start sdk-version
capture "$out/sdk.txt" xcrun --sdk iphoneos --show-sdk-version
start signer-digest
capture "$out/signer.txt" shasum -a 256 "$signer"
for variant in 0 1; do
  case "$variant" in
    0) subject=openhc-entry-main; role=baseline ;;
    1) subject=openhc-entry-acl; role=acl ;;
  esac
  binary="$out/$subject"
  start compile
  capture "$binary.compile.txt" xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=15.0 \
    -std=c11 -O2 -Wall -Wextra -Werror -DOHC_ENTRY_ACL="$variant" \
    "$root/theos/scan-no-radio-once/EntryPair.c" -o "$binary"
  start sign
  capture "$binary.sign.txt" "$signer" -S -Cadhoc -Hsha1 -Hsha256 -Iorg.openhc.no-radio-entry-pair "$binary"
  start macho-member
  capture "$binary.macho.txt" python3 "$root/scripts/audit-role-binary.py" --entry-member "$role" "$binary"
  # Keep tool views as evidence, not as the authoritative parse of Apple text.
  start vtool
  capture "$binary.build.txt" xcrun vtool -show-build "$binary"
  start otool
  capture "$binary.loads.txt" xcrun otool -l "$binary"
  start ldid-hash
  capture "$binary.signature.txt" "$signer" -h "$binary"
  start ldid-entitlements
  capture "$binary.entitlements.txt" "$signer" -e "$binary"
  start no-entitlement-output
  test ! -s "$binary.entitlements.txt"
  start codesign-display
  capture "$binary.codesign.txt" codesign --display --verbose=4 "$binary"
  start codesign-verify
  capture "$binary.verify.txt" codesign --verify --strict -R 'identifier "org.openhc.no-radio-entry-pair"' "$binary"
done
subject=pair
start macho-pair
capture "$out/pair-audit.txt" python3 "$root/scripts/audit-role-binary.py" --entry-pair \
  "$out/openhc-entry-main" "$out/openhc-entry-acl"
start checksum
(
  cd "$out"
  shasum -a 256 openhc-entry-main openhc-entry-acl > SHA256SUMS
)
printf 'ENTRY_PAIR PASS output=%s\n' "$out"
