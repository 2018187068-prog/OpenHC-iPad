#!/usr/bin/env bash
set -euo pipefail
repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
demo_dir="$repo_root/theos/demo-v1"
out_dir="${DEMO_V1_OUTPUT_DIR:-$repo_root/artifacts/demo-v1}"
theos_dir="${THEOS:-}"
bridge_dir="${OPENHC_BRIDGE_FRAMEWORK_DIR:-$repo_root/artifacts/iosArm64}"
keychain_group="${OHC_DEMO_KEYCHAIN_ACCESS_GROUP:-}"
fail() { echo "demo-v1-build: $*" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || fail "requires macOS and the Apple SDK"
[ -n "$theos_dir" ] || fail "THEOS must point to a Theos checkout"
[ -d "$theos_dir/makefiles" ] || fail "THEOS does not contain makefiles"
[ -x "$(command -v ldid || true)" ] || fail "ldid is required"
[ -x "$(command -v dpkg-deb || true)" ] || fail "dpkg-deb is required"
[ -f "$demo_dir/../demo-local/Sources.mk" ] || fail "missing theos/demo-local/Sources.mk"
[ -f "$demo_dir/../demo-local/DemoClient.h" ] || fail "missing theos/demo-local/DemoClient.h"
[ -f "$bridge_dir/OpenHCBridge.framework/OpenHCBridge" ] || fail "missing OpenHCBridge.framework"
[ -n "$keychain_group" ] || fail "OHC_DEMO_KEYCHAIN_ACCESS_GROUP must be supplied by the controlled build environment"
bt_binary="${DEMO_V1_BTDAEMON_BINARY:-}"
[ -n "$bt_binary" ] || fail "DEMO_V1_BTDAEMON_BINARY must name the backend-built BTdaemon"
[ -f "$bt_binary" ] || fail "BTdaemon binary does not exist: $bt_binary"
mkdir -p "$out_dir" "$demo_dir/layout/usr/libexec/openhc-demo-v1"
rm -rf "$demo_dir/obj" "$demo_dir/packages" "$demo_dir/.theos" "$out_dir/stage" "$out_dir/manifest"
cp "$bt_binary" "$demo_dir/layout/usr/libexec/openhc-demo-v1/OpenHC-BTdaemon"
chmod 755 "$demo_dir/layout/usr/libexec/openhc-demo-v1/OpenHC-BTdaemon"
make -C "$demo_dir" package FINALPACKAGE=1 THEOS="$theos_dir" \
  TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S \
  OPENHC_BRIDGE_FRAMEWORK_DIR="$bridge_dir" \
  OHC_DEMO_KEYCHAIN_ACCESS_GROUP="$keychain_group"
package=$(find "$demo_dir/packages" -maxdepth 1 -type f -name '*.deb' -print -quit)
[ -n "$package" ] || fail "Theos produced no package"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/data"
dpkg-deb -x "$package" "$stage/data"
mkdir -p "$stage/data/DEBIAN"
dpkg-deb -e "$package" "$stage/data/DEBIAN"
mkdir -p "$stage/data/var/jb/Library/LaunchDaemons" "$stage/data/var/jb/usr/libexec/openhc-demo-v1"
cp "$demo_dir/layout/Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist" "$stage/data/var/jb/Library/LaunchDaemons/"
cp "$bt_binary" "$stage/data/var/jb/usr/libexec/openhc-demo-v1/OpenHC-BTdaemon"
chmod 644 "$stage/data/var/jb/Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist"
chmod 755 "$stage/data/var/jb/usr/libexec/openhc-demo-v1/OpenHC-BTdaemon"
rm -f "$package"
dpkg-deb --build --root-owner-group "$stage/data" "$package" >/dev/null
python3 "$repo_root/scripts/demo-v1-audit.py" "$package" --output "$out_dir/manifest" --bt-daemon "$bt_binary" --ldid "$(command -v ldid)"
cp "$package" "$out_dir/"
cp "$demo_dir/../demo-local/Sources.mk" "$out_dir/source-Sources.mk"
cp "$demo_dir/../demo-local/DemoClient.h" "$out_dir/source-DemoClient.h"
echo "demo-v1-build: package and manifest written to $out_dir"