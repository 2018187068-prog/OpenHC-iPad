#!/usr/bin/env bash
set -euo pipefail

# The public full-build wrapper reads this marker without exposing build output.
mark_stage() {
  if [ -n "${DEMO_V1_STAGE_FILE:-}" ]; then
    printf '%s\n' "$1" > "$DEMO_V1_STAGE_FILE"
  fi
}

mark_stage apple-preflight

repo_root=$(cd -- "$(dirname -- "$0")/.." && pwd)
mode=full
case "${1:-}" in
  --link-only) mode=link-only; shift ;;
  --device-candidate) mode=device-candidate; shift ;;
esac
if [ "$#" -ne 1 ]; then
  echo 'usage: scripts/demo-v1-apple-verify.sh [--link-only | --device-candidate] /path/to/verified-crypto.zip' >&2
  exit 1
fi
crypto_zip_arg=$1
crypto_zip=$(cd -- "$(dirname -- "$crypto_zip_arg")" && pwd)/$(basename -- "$crypto_zip_arg")
if [ -n "${DEMO_V1_OUTPUT_DIR:-}" ]; then
  if [ "$mode" = device-candidate ]; then
    (umask 077; mkdir -p "$DEMO_V1_OUTPUT_DIR")
  fi
  output_dir=$(mkdir -p "$DEMO_V1_OUTPUT_DIR" && cd -- "$DEMO_V1_OUTPUT_DIR" && pwd)
else
  output_dir=$(mktemp -d "${TMPDIR:-/tmp}/openhc-demo-v1-output.XXXXXX")
fi

fail() { printf 'demo-v1-apple-verify: %s\n' "$*" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || fail "requires a macOS host with Xcode"
[ -f "$crypto_zip" ] || fail "pinned Native crypto ZIP not found: $crypto_zip"
[ -n "${THEOS:-}" ] && [ -d "$THEOS/makefiles" ] || fail "THEOS must point to an installed Theos checkout"
keychain_group=${OHC_DEMO_KEYCHAIN_ACCESS_GROUP:-}
if [ "$mode" = link-only ]; then
  keychain_group=${keychain_group:-org.openhc.demo-v1.link-validation}
elif [ "$mode" = full ]; then
  [ -n "$keychain_group" ] || fail "set the non-secret OHC_DEMO_KEYCHAIN_ACCESS_GROUP build value"
fi
required_tools=(xcrun gradle java python3 git ldid)
if [ "$mode" != link-only ]; then
  required_tools+=(zsh dpkg-deb)
fi
for tool in "${required_tools[@]}"; do
  command -v "$tool" >/dev/null 2>&1 || fail "required tool not found: $tool"
done
gradle --version | grep -Eq '^Gradle 8\.13$' || fail "Gradle 8.13 is required"
java -version 2>&1 | grep -Eq 'version "17([.]|\")' || fail "JDK 17 is required"

repo_root=$(cd -- "$repo_root" && pwd)
cd "$repo_root"
mark_stage host-fixtures
python3 scripts/demo-v1-static-check.py
bash scripts/demo-local-run-tests.sh
bash scripts/demo-v1-hotspot-tests.sh
mark_stage crypto-input
python3 scripts/prepare-scan-owner-crypto.py "$crypto_zip"
mark_stage dmsdp-adapter
bash scripts/build-dmsdp-adapter.sh
mark_stage apple-dependencies
python3 scripts/resolve-owner-dependencies.py "$output_dir/dependency-resolution"
mark_stage bridge-link
gradle :bridge:linkReleaseFrameworkIosArm64 --no-daemon --stacktrace
export OPENHC_BRIDGE_FRAMEWORK_DIR="$repo_root/bridge/build/bin/iosArm64/releaseFramework"

if [ "$mode" = link-only ]; then
  make -C "$repo_root/theos/demo-v1" stage FINALPACKAGE=1 THEOS="$THEOS" \
    TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S \
    OPENHC_BRIDGE_FRAMEWORK_DIR="$OPENHC_BRIDGE_FRAMEWORK_DIR" \
    OHC_DEMO_KEYCHAIN_ACCESS_GROUP="$keychain_group"
  printf 'demo-v1-apple-verify: all five iPhoneOS roles linked and staged without BTdaemon or DEB\n'
  exit 0
fi

mark_stage vendor-input
vendor_commit=40e17e07aac2fd46901d2a700d4b6cdb5277a3c6
vendor_tree=fde9029b73cb4336c34ae5b7847289d147a2eda7
vendor_remote=${DEMO_V1_VENDOR_REMOTE:-https://github.com/2018187068-prog/OpenHC-iPad.git}
if ! git cat-file -e "$vendor_commit^{commit}" 2>/dev/null; then
  git fetch --no-tags "$vendor_remote" "$vendor_commit" || fail "unable to fetch pinned vendor commit from $vendor_remote"
fi
[ "$(git rev-parse "$vendor_commit:vendor/btstack-personal")" = "$vendor_tree" ] || fail "pinned vendor tree mismatch"
python3 scripts/demo-local-derive-tests.py

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/openhc-demo-v1.XXXXXX")
trap 'rm -rf "$work_dir"' EXIT
vendor_dir="$work_dir/vendor"
mkdir -p "$vendor_dir"
git archive "$vendor_tree" | tar -x -C "$vendor_dir"
export OPENHC_ROOT="$repo_root"
export SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
export OUT="$work_dir/OpenHC-BTdaemon"
python3 scripts/demo-local-derive-btdaemon.py \
  "$vendor_dir/build_openhc_candidate.sh" \
  "$vendor_dir/build_demo_candidate.sh"
mark_stage btdaemon-build
zsh "$vendor_dir/build_demo_candidate.sh"
mark_stage btdaemon-sign
xcrun lipo "$OUT" -verify_arch arm64
ldid -S "$OUT"
export DEMO_V1_BTDAEMON_BINARY="$OUT"
export DEMO_V1_OUTPUT_DIR="$output_dir"
if [ "$mode" = device-candidate ]; then
  bash scripts/demo-v1-build.sh --device-candidate
else
  bash scripts/demo-v1-build.sh
fi
mark_stage complete
printf 'demo-v1-apple-verify: local package and manifest available in %s\n' "$output_dir"
printf 'No artifact upload, device installation, Bluetooth operation, or QR scan was performed.\n'
