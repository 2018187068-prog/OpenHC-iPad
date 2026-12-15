#!/usr/bin/env bash
set -euo pipefail

# The public full-build wrapper reads this marker without exposing build output.
mark_stage() {
  if [ -n "${DEMO_V1_STAGE_FILE:-}" ]; then
    printf '%s\n' "$1" > "$DEMO_V1_STAGE_FILE"
  fi
}

mark_stage package-preflight
repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
demo_dir="$repo_root/theos/demo-v1"
out_dir="${DEMO_V1_OUTPUT_DIR:-$repo_root/artifacts/demo-v1}"
theos_dir="${THEOS:-}"
bridge_dir="${OPENHC_BRIDGE_FRAMEWORK_DIR:-$repo_root/artifacts/iosArm64}"
keychain_group="${OHC_DEMO_KEYCHAIN_ACCESS_GROUP:-}"
fail() { echo "demo-v1-build: $*" >&2; exit 1; }
mode=audit
if [ "${1:-}" = "--device-candidate" ]; then
  mode=device-candidate
  shift
fi
[ "$#" -eq 0 ] || fail "usage: scripts/demo-v1-build.sh [--device-candidate]"
[ "$(uname -s)" = Darwin ] || fail "requires macOS and the Apple SDK"
[ -n "$theos_dir" ] || fail "THEOS must point to a Theos checkout"
[ -d "$theos_dir/makefiles" ] || fail "THEOS does not contain makefiles"
[ -x "$(command -v ldid || true)" ] || fail "ldid is required"
[ -x "$(command -v dpkg-deb || true)" ] || fail "dpkg-deb is required"
[ -f "$demo_dir/../demo-local/Sources.mk" ] || fail "missing theos/demo-local/Sources.mk"
[ -f "$demo_dir/../demo-local/DemoClient.h" ] || fail "missing theos/demo-local/DemoClient.h"
[ -f "$bridge_dir/OpenHCBridge.framework/OpenHCBridge" ] || fail "missing OpenHCBridge.framework"
if [ "$mode" = device-candidate ]; then
  [ -n "${DEMO_V1_OUTPUT_DIR:-}" ] || fail "set a fresh private DEMO_V1_OUTPUT_DIR"
  (umask 077; mkdir -p "$out_dir")
  [ "$(stat -f '%Lp' "$out_dir")" = 700 ] || fail "device candidate output directory must be mode 0700"
  [ -z "$(find "$out_dir" -maxdepth 1 -name '*.deb' -print -quit)" ] || fail "output already contains a DEB"
  owner_entitlements="$demo_dir/OwnerTestingEntitlements.plist"
  device_group=$(python3 -c 'import plistlib, sys; print(plistlib.load(open(sys.argv[1], "rb"))["keychain-access-groups"][0])' "$owner_entitlements")
  [ -z "$keychain_group" ] || [ "$keychain_group" = "$device_group" ] || fail "configured group differs from the device candidate"
  keychain_group="$device_group"
else
  [ -n "$keychain_group" ] || fail "OHC_DEMO_KEYCHAIN_ACCESS_GROUP must be supplied by the controlled build environment"
fi
bt_binary="${DEMO_V1_BTDAEMON_BINARY:-}"
[ -n "$bt_binary" ] || fail "DEMO_V1_BTDAEMON_BINARY must name the backend-built BTdaemon"
[ -f "$bt_binary" ] || fail "BTdaemon binary does not exist: $bt_binary"
mkdir -p "$out_dir"
# Theos preserves the modes on directories copied from the layout.
(umask 022; mkdir -p "$demo_dir/layout/usr/libexec/openhc-demo-v1")
rm -rf "$demo_dir/obj" "$demo_dir/packages" "$demo_dir/.theos" "$out_dir/stage" "$out_dir/manifest"
cp "$bt_binary" "$demo_dir/layout/usr/libexec/openhc-demo-v1/OpenHC-BTdaemon"
chmod 755 "$demo_dir/layout/usr/libexec/openhc-demo-v1/OpenHC-BTdaemon"
mark_stage theos-package
# Theos creates DEBIAN and payload directories using the calling umask.
# dpkg-deb rejects a 0700 control directory, and the payload needs normal modes.
if [ "$mode" = device-candidate ]; then
  device_candidate_signing=1
else
  device_candidate_signing=0
fi
(
  umask 022
  make -C "$demo_dir" package FINALPACKAGE=1 THEOS="$theos_dir" \
    TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S \
    OPENHC_BRIDGE_FRAMEWORK_DIR="$bridge_dir" \
    OHC_DEMO_KEYCHAIN_ACCESS_GROUP="$keychain_group" \
    OHC_DEMO_DEVICE_CANDIDATE="$device_candidate_signing"
)
mark_stage package-stage
package=$(find "$demo_dir/packages" -maxdepth 1 -type f -name '*.deb' -print -quit)
[ -n "$package" ] || fail "Theos produced no package"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -m 755 "$stage/data"
dpkg-deb -x "$package" "$stage/data"
mkdir -m 755 "$stage/data/DEBIAN"
dpkg-deb -e "$package" "$stage/data/DEBIAN"
# The private mktemp parent protects the staging tree while the archive uses
# normal installation modes for any directories that need to be added.
(umask 022; mkdir -p "$stage/data/var/jb/Library/LaunchDaemons" "$stage/data/var/jb/usr/libexec/openhc-demo-v1")
cp "$demo_dir/layout/Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist" "$stage/data/var/jb/Library/LaunchDaemons/"
cp "$bt_binary" "$stage/data/var/jb/usr/libexec/openhc-demo-v1/OpenHC-BTdaemon"
chmod 644 "$stage/data/var/jb/Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist"
chmod 755 "$stage/data/var/jb/usr/libexec/openhc-demo-v1/OpenHC-BTdaemon"
audit_args=(--output "$out_dir/manifest" --bt-daemon "$bt_binary" --ldid "$(command -v ldid)")
if [ "$mode" = device-candidate ]; then
  owner="$stage/data/var/jb/usr/libexec/openhc-demo-v1/openhc-demo-owner"
  [ -f "$owner" ] && [ ! -L "$owner" ] || fail "missing regular staged Owner"
  mark_stage owner-sign
  ldid "-S$owner_entitlements" "$owner"
  audit_args+=(--device-candidate)
fi
mark_stage deb-rebuild
rm -f "$package"
dpkg-deb --build --root-owner-group "$stage/data" "$package" >/dev/null
mark_stage deb-audit
python3 "$repo_root/scripts/demo-v1-audit.py" "$package" "${audit_args[@]}"
mark_stage retain-audited-package
cp "$package" "$out_dir/"
cp "$demo_dir/../demo-local/Sources.mk" "$out_dir/source-Sources.mk"
cp "$demo_dir/../demo-local/DemoClient.h" "$out_dir/source-DemoClient.h"
cp "$demo_dir/../demo-local/DemoNetworkInput.h" "$out_dir/source-DemoNetworkInput.h"
echo "demo-v1-build: package and manifest written to $out_dir"