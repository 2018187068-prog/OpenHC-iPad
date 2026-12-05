#!/bin/bash
set -euo pipefail
[[ ( $# == 1 || ( $# == 3 && ( "$2" == --identity || "$2" == --cancel ) ) ) && ! -e "$1" && ! -L "$1" ]]
identity=0
if [[ $# == 3 ]]; then
    [[ "$3" == /* && -f "$3" ]]
    identity=1
fi
: "${CANDIDATE_LDID:?Set the absolute path to ldid-procursus}"
[[ "$CANDIDATE_LDID" == /* && -x "$CANDIDATE_LDID" ]]
cd "$(dirname "$0")"
out="$1"
[[ "$out" == /* ]]
mkdir "$out"
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
stubs=("$sdk/usr/lib/libSystem.B.tbd")
[[ ! -f "$sdk/usr/lib/system/libxpc.tbd" ]] || stubs+=("$sdk/usr/lib/system/libxpc.tbd")
symbols=(_bootstrap_check_in _bootstrap_look_up)
if [[ "$identity" == 1 ]]; then
    [[ ! -f "$sdk/usr/lib/system/libsystem_kernel.tbd" ]] || stubs+=("$sdk/usr/lib/system/libsystem_kernel.tbd")
    symbols+=(_csops_audittoken)
fi
for symbol in "${symbols[@]}"; do
    grep -w "$symbol" "${stubs[@]}"
done
stage="$out/stage"
app="$stage/var/jb/Applications/OpenHCMachPortTest.app"
libexec="$stage/var/jb/usr/libexec/openhc-mach-port-test"
jobdir="$stage/var/jb/usr/share/openhc-mach-port-test"
mkdir -p "$app" "$libexec" "$jobdir" "$stage/DEBIAN"
lnflags=(-isysroot "$sdk" -target arm64-apple-ios15.0 -Wall -Wextra -Werror -I .)
mode=(-DOPENHC_MACH_RENDEZVOUS_PREFLIGHT)
extra=()
if [[ "$identity" == 1 ]]; then
    python3 receipt_identity_policy.py header "$3" "$out/ReceiptIdentityKey.h"
    mode=(-DOPENHC_MACH_RENDEZVOUS_IDENTITY -I "$out")
    app_objects=()
    for source in MachReceipt ReceiptIdentity; do
        obj="$out/$source.app.o"
        xcrun --sdk iphoneos clang "${lnflags[@]}" -std=c11 "${mode[@]}" -c "$source.c" -o "$obj"
        app_objects+=("$obj")
    done
    extra=("${app_objects[@]}" -framework Security -framework CoreFoundation)
fi
xcrun --sdk iphoneos clang "${lnflags[@]}" -fobjc-arc \
    -DOPENHC_LOCAL_SESSION_DEVICE_CANDIDATE -DOPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC \
    "${mode[@]}" main.m ../scan-ui/ReceiverController.m ${extra[@]+"${extra[@]}"} \
    -framework UIKit -framework Foundation -framework QuartzCore -o "$app/OpenHCMachPortTest"
if [[ "$identity" == 1 ]]; then
    responder_mode=()
    if [[ "$2" == --cancel ]]; then responder_mode=(-DOPENHC_MACH_RECEIPT_CANCEL_DIAGNOSTIC); fi
    xcrun --sdk iphoneos clang "${lnflags[@]}" -std=c11 "${mode[@]}" ${responder_mode[@]+"${responder_mode[@]}"} -DOPENHC_MACH_RENDEZVOUS_RESPONDER \
        responder.c MachReceipt.c RendezvousResponder.c ReceiptIdentity.c \
        -framework Security -framework CoreFoundation -o "$libexec/responder"
    python3 receipt_identity_policy.py metadata "$stage" "$2"
else
    bash build-responder.sh "$libexec/responder" --rendezvous
    cp RendezvousApp.plist "$app/Info.plist"
    cp RendezvousControl "$stage/DEBIAN/control"
fi
cp RendezvousJob.plist "$jobdir/com.gcbond.openhc.mach-receipt-preflight.plist"
find "$stage" -type d -exec chmod 755 {} +
chmod 644 "$app/Info.plist" "$jobdir/"*.plist "$stage/DEBIAN/control"
for exe in "$app/OpenHCMachPortTest" "$libexec/responder"; do
    "$CANDIDATE_LDID" -S -Cadhoc "$exe"
    chmod 755 "$exe"
done
if [[ "$identity" == 1 ]]; then
    python3 receipt_identity_policy.py prepare "$3" "$stage" "$out/pins.bin"
else
    dpkg-deb --root-owner-group -Zxz --build "$stage" "$out/com.gcbond.openhc-mach-port-test_0.1.0_iphoneos-arm64.deb"
fi
