#!/bin/bash
set -euo pipefail
[[ $# == 1 && ! -e "$1" && ! -L "$1" ]]
: "${CANDIDATE_LDID:?Set the absolute path to ldid-procursus}"
[[ "$CANDIDATE_LDID" == /* && -x "$CANDIDATE_LDID" ]]
cd "$(dirname "$0")"
out="$1"
[[ "$out" == /* ]]
mkdir "$out"
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
stubs=("$sdk/usr/lib/libSystem.B.tbd")
[[ ! -f "$sdk/usr/lib/system/libxpc.tbd" ]] || stubs+=("$sdk/usr/lib/system/libxpc.tbd")
for symbol in _bootstrap_check_in _bootstrap_look_up; do
    grep -w "$symbol" "${stubs[@]}"
done
stage="$out/stage"
app="$stage/var/jb/Applications/OpenHCMachPortTest.app"
libexec="$stage/var/jb/usr/libexec/openhc-mach-port-test"
jobdir="$stage/var/jb/usr/share/openhc-mach-port-test"
mkdir -p "$app" "$libexec" "$jobdir" "$stage/DEBIAN"
lnflags=(-isysroot "$sdk" -target arm64-apple-ios15.0 -Wall -Wextra -Werror -I .)
xcrun --sdk iphoneos clang "${lnflags[@]}" -fobjc-arc \
    -DOPENHC_LOCAL_SESSION_DEVICE_CANDIDATE -DOPENHC_MACH_RECEIPT_DEVICE_DIAGNOSTIC \
    -DOPENHC_MACH_RENDEZVOUS_PREFLIGHT main.m ../scan-ui/ReceiverController.m \
    -framework UIKit -framework Foundation -framework QuartzCore -o "$app/OpenHCMachPortTest"
bash build-responder.sh "$libexec/responder" RendezvousResponder.c
cp RendezvousApp.plist "$app/Info.plist"
cp RendezvousJob.plist "$jobdir/com.gcbond.openhc.mach-receipt-preflight.plist"
cp RendezvousControl "$stage/DEBIAN/control"
find "$stage" -type d -exec chmod 755 {} +
chmod 644 "$app/Info.plist" "$jobdir/"*.plist "$stage/DEBIAN/control"
for exe in "$app/OpenHCMachPortTest" "$libexec/responder"; do
    "$CANDIDATE_LDID" -S -Cadhoc "$exe"
    chmod 755 "$exe"
done
dpkg-deb --root-owner-group -Zxz --build "$stage" "$out/com.gcbond.openhc-mach-port-test_0.1.0_iphoneos-arm64.deb"
