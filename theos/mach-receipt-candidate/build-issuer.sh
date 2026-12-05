#!/bin/bash
set -euo pipefail
[[ ( $# == 2 || $# == 3 ) && $1 == /* && ! -e $1 && ! -L $1 && $2 == /* && -f $2 ]]
: "${CANDIDATE_LDID:?Set the absolute path to ldid-procursus}"
[[ $CANDIDATE_LDID == /* && -x $CANDIDATE_LDID ]]
out=$1
pub=$2
cd "$(dirname "$0")"
mkdir "$out"
stage="$out/stage"
app="$stage/var/jb/Applications/OpenHCMachIssuerTest.app"
lib="$stage/var/jb/usr/libexec/openhc-mach-issuer-test"
share="$stage/var/jb/usr/share/openhc-mach-issuer-test"
mkdir -p "$app" "$lib" "$share" "$stage/DEBIAN"
python3 receipt_identity_policy.py header "$pub" "$out/ReceiptIdentityKey.h"
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
clang=(xcrun --sdk iphoneos clang -isysroot "$sdk" -target arm64-apple-ios15.0 -Wall -Wextra -Werror
    -I . -I "$out" -DOPENHC_MACH_RENDEZVOUS_IDENTITY -DOPENHC_MACH_ISSUER_DIAGNOSTIC)
security=(-framework Security -framework CoreFoundation)
run_binding=()
if [[ $# == 3 ]]; then
    [[ $3 == /* && -f $3 ]]
    run_binding=(-Xlinker -sectcreate -Xlinker __TEXT -Xlinker __ohc_run -Xlinker "$3")
fi
"${clang[@]}" -std=c11 -c ReceiptIdentity.c -o "$out/identity.o"
"${clang[@]}" -std=c11 -c MachReceipt.c -o "$out/client.o"
lease=("$out/IssuerLease.o" "$out/ScanLeaseProtocol.o" "$out/ScanLeaseChannel.o")
"${clang[@]}" -std=c11 -c IssuerLease.c -o "${lease[0]}"
"${clang[@]}" -std=c11 -c ../scan-owner/ScanLeaseProtocol.c -o "${lease[1]}"
"${clang[@]}" -std=c11 -c ../scan-owner/ScanLeaseChannel.c -o "${lease[2]}"
"${clang[@]}" -fobjc-arc -DOPENHC_LOCAL_SESSION_DEVICE_CANDIDATE -DOPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC \
    main.m ../scan-ui/ReceiverController.m "$out/identity.o" "$out/client.o" ${run_binding[@]+"${run_binding[@]}"} "${security[@]}" \
    -framework UIKit -framework Foundation -framework QuartzCore -o "$app/OpenHCMachIssuerTest"
"${clang[@]}" -std=c11 -DOPENHC_MACH_RENDEZVOUS_RESPONDER IssuerResponder.c MachReceipt.c "${lease[@]}" \
    "$out/identity.o" ${run_binding[@]+"${run_binding[@]}"} "${security[@]}" -o "$lib/issuer"
for role in Launcher Guard; do
    case "$role" in Launcher) leaf=launcher ;; Guard) leaf=guard ;; esac
    "${clang[@]}" -std=c11 "../scan-owner/ScanNative${role}CandidateMain.c" IssuerChild.c "${lease[@]}" \
        "$out/identity.o" "$out/client.o" ${run_binding[@]+"${run_binding[@]}"} "${security[@]}" -o "$lib/$leaf"
done
for image in "$app/OpenHCMachIssuerTest" "$lib/issuer" "$lib/launcher" "$lib/guard"; do
    "$CANDIDATE_LDID" -S -Cadhoc "$image"
    chmod 755 "$image"
done
python3 issuer-package.py prepare "$stage" "$pub" "$out/pins.bin"
