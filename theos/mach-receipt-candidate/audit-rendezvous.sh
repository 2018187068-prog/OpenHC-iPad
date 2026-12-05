#!/bin/bash
set -euo pipefail
trap 'printf "Rendezvous audit failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
[[ $# == 2 ]]
: "${CANDIDATE_LDID:?Set the absolute path to ldid-procursus}"
[[ "$CANDIDATE_LDID" == /* && -x "$CANDIDATE_LDID" ]]
here=$(cd "$(dirname "$0")" && pwd)
python3 "$here/audit-rendezvous.py" "$1" --binary-dir "$2"
for name in OpenHCMachPortTest responder; do
    exe="$2/$name"
    [[ $(xcrun lipo -archs "$exe") == arm64 ]]
    xcrun vtool -show-build "$exe" | tee "$exe.build-version"
    awk '$1=="cmd" {cmd++; build+=($2=="LC_BUILD_VERSION")}
         $1=="platform" {platform++; ios+=($2=="IOS")}
         $1=="minos" {minos++; floor+=($2 ~ /^15\.0(\.0)?$/)}
         END {exit !(cmd==1 && build==1 && platform==1 && ios==1 && minos==1 && floor==1)}' "$exe.build-version"
    xcrun otool -L "$exe" | tee "$exe.libraries"
    awk 'NR>1 && $1 !~ /^\/usr\/lib\/lib(System\.B|objc\.A)\.dylib$/ &&
         $1 !~ /^\/System\/Library\/Frameworks\/(UIKit|Foundation|CoreFoundation|QuartzCore)\.framework\/(UIKit|Foundation|CoreFoundation|QuartzCore)$/ {exit 1}' "$exe.libraries"
    xcrun otool -l "$exe" > "$exe.load-commands"
    if grep -E 'cmd (LC_RPATH|LC_DYLD_ENVIRONMENT)$' "$exe.load-commands"; then exit 1; fi
    xcrun nm -u "$exe" > "$exe.imports"
    xcrun nm "$exe" > "$exe.symbols"
    if [[ "$name" == OpenHCMachPortTest ]]; then
        grep -E '(^|[[:space:]])_bootstrap_look_up$' "$exe.imports"
        if grep -E '(^|[[:space:]])(_bootstrap_check_in|_mach_msg|_ohc_receipt_begin|_ohc_receipt_poll)$' "$exe.symbols"; then exit 1; fi
    else
        grep -E '(^|[[:space:]])_bootstrap_check_in$' "$exe.imports"
        grep -E '(^|[[:space:]])_OHCCheckInRendezvousResponder$' "$exe.symbols"
        grep -E '(^|[[:space:]])_ohc_receipt_receive$' "$exe.symbols"
        if grep -E '(^|[[:space:]])_bootstrap_look_up$' "$exe.imports"; then exit 1; fi
    fi
    "$CANDIDATE_LDID" -h "$exe" 2>&1 | tee "$exe.signature"
    grep -F 'flags=0x2(adhoc)' "$exe.signature"
    identifier=$(sed -n 's/^Identifier=//p' "$exe.signature" | sort -u)
    [[ "$identifier" == "$name" || "$identifier" =~ ^${name}\.[[:alnum:]]+\.unsigned$ ]]
    codesign --verify --strict --test-requirement "=identifier \"$identifier\"" "$exe"
    "$CANDIDATE_LDID" -e "$exe" > "$exe.ldid-entitlements"
    codesign --display --entitlements - "$exe" > "$exe.codesign-entitlements"
    [[ ! -s "$exe.ldid-entitlements" && ! -s "$exe.codesign-entitlements" ]]
done
echo 'RENDEZVOUS_ARCHIVE_AND_SIGNATURE_OK'
