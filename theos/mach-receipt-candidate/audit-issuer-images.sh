#!/bin/bash
set -euo pipefail
[[ $# == 2 ]]
: "${CANDIDATE_LDID:?Set the absolute path to ldid-procursus}"
[[ $CANDIDATE_LDID == /* && -x $CANDIDATE_LDID ]]
stage=$1
out=$2
mkdir "$out"
app=var/jb/Applications/OpenHCMachIssuerTest.app/OpenHCMachIssuerTest
lib=var/jb/usr/libexec/openhc-mach-issuer-test
for rel in "$app" "$lib/issuer" "$lib/launcher" "$lib/guard"; do
    name=${rel##*/}
    # Verify as an extracted, standalone Mach-O, as with the existing receipt audit.
    exe="$out/$name"
    cp "$stage/$rel" "$exe"
    [[ $(xcrun lipo -archs "$exe") == arm64 ]]
    xcrun vtool -show-build "$exe" | tee "$exe.build-version"
    awk '$1=="cmd" {cmd++; build+=($2=="LC_BUILD_VERSION")}
         $1=="platform" {platform++; ios+=($2=="IOS")}
         $1=="minos" {minos++; floor+=($2 ~ /^15\.0(\.0)?$/)}
         END {exit !(cmd==1 && build==1 && platform==1 && ios==1 && floor==1)}' "$exe.build-version"
    xcrun otool -L "$exe" | tee "$exe.libraries"
    awk 'NR>1 && $1 !~ /^\/usr\/lib\/lib(System\.B|objc\.A)\.dylib$/ &&
         $1 !~ /^\/System\/Library\/Frameworks\/(Security|UIKit|Foundation|CoreFoundation|QuartzCore)\.framework\/(Security|UIKit|Foundation|CoreFoundation|QuartzCore)$/ {exit 1}' "$exe.libraries"
    xcrun otool -l "$exe" > "$exe.load-commands"
    if grep -E 'cmd (LC_RPATH|LC_DYLD_ENVIRONMENT)$' "$exe.load-commands"; then exit 1; fi
    xcrun nm -u "$exe" > "$exe.imports"
    xcrun nm "$exe" > "$exe.symbols"
    for symbol in _csops_audittoken _SecKeyCreateWithData _SecKeyVerifySignature; do
        grep -E "(^|[[:space:]])${symbol}([[:space:]]+\(weak( import)?\))?$" "$exe.imports"
    done
    if grep -E '(^|[[:space:]])(_socket|_connect|_task_for_pid|_ohc_native_authority_[[:alnum:]_]+|_ohc_owner_assemble|_ohc_lease_adopt_original|_ohc_native_lease_step)$' "$exe.symbols"; then exit 1; fi
    if [[ "$name" == OpenHCMachIssuerTest ]]; then
        if grep -E '(^|[[:space:]])(_socketpair|_sendmsg|_recvmsg)$' "$exe.symbols"; then exit 1; fi
    elif [[ "$name" == issuer ]]; then
        grep -E '(^|[[:space:]])_socketpair$' "$exe.imports"
        grep -E '(^|[[:space:]])_sendmsg$' "$exe.imports"
    else
        grep -E '(^|[[:space:]])_recvmsg$' "$exe.imports"
    fi
    "$CANDIDATE_LDID" -h "$exe" 2>&1 | tee "$exe.signature"
    grep -F 'flags=0x2(adhoc)' "$exe.signature"
    identifier=$(sed -n 's/^Identifier=//p' "$exe.signature" | sort -u)
    [[ "$identifier" == "$name" || "$identifier" =~ ^${name}\.[[:alnum:]]+\.unsigned$ ]]
    codesign --verify --strict --test-requirement "=identifier \"$identifier\"" "$exe"
    "$CANDIDATE_LDID" -e "$exe" > "$exe.ldid-entitlements"
    codesign --display --entitlements - "$exe" > "$exe.codesign-entitlements"
    [[ ! -s "$exe.ldid-entitlements" && ! -s "$exe.codesign-entitlements" ]]
    shasum -a 256 "$exe"
done
echo 'ISSUER_STRICT_SIGNATURES_OK'
