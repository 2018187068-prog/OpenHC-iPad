#!/bin/bash
# Local/restricted Apple-host build. Never wire real values to public Actions.
set -euo pipefail
umask 077
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
test "$(uname -s)" = Darwin || { echo 'REQUIRES_AUTHORIZED_MACOS_BUILDER' >&2; exit 78; }
test -n "${THEOS:-}" && test -d "$THEOS" || { echo 'THEOS_REQUIRED' >&2; exit 78; }
test -n "${OPENHC_BRIDGE_FRAMEWORK_DIR:-}" && test -f "$OPENHC_BRIDGE_FRAMEWORK_DIR/OpenHCBridge.framework/Headers/OpenHCBridge.h" || {
  echo 'MATCHING_OPENHC_BRIDGE_FRAMEWORK_REQUIRED' >&2; exit 78;
}
test -n "${OHC_START_PUBLIC_KEY_FILE:-}" && test -f "$OHC_START_PUBLIC_KEY_FILE" || { echo 'PROJECT_PUBLIC_VERIFIER_FILE_REQUIRED' >&2; exit 78; }
test -n "${OHC_START_POLICY_EPOCH:-}" && [[ "$OHC_START_POLICY_EPOCH" =~ ^[1-9][0-9]{0,19}$ ]] || { echo 'PROJECT_POLICY_EPOCH_REQUIRED' >&2; exit 78; }
test -n "${OHC_START_KEYCHAIN_GROUP:-}" && [[ "$OHC_START_KEYCHAIN_GROUP" =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$ ]] || { echo 'AUTHORIZED_RECEIVER_GROUP_REQUIRED' >&2; exit 78; }
if [[ -n "${OPENHC_START_RECEIVER_TARGET_SHA256:-}" && ! "$OPENHC_START_RECEIVER_TARGET_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
  echo 'INVALID_FIXED_CONTROLLER_SHA256' >&2; exit 78
fi
test -z "$(git status --porcelain --untracked-files=no)" || { echo 'TRACKED_SOURCE_DRIFT' >&2; exit 78; }
source_sha=$(git rev-parse HEAD)
out=${OHC_P1_OUTPUT_DIR:-"$ROOT/artifacts/p1-private-$source_sha"}
test ! -e "$out" || { echo 'OUTPUT_PATH_ALREADY_EXISTS' >&2; exit 78; }
runner_temp=${RUNNER_TEMP:-$(mktemp -d)}
mkdir -p "$out" "$runner_temp/p1-private-policy"
chmod 700 "$out" "$runner_temp/p1-private-policy"
cp "$OHC_START_PUBLIC_KEY_FILE" "$runner_temp/p1-private-policy/public.pem"
python3 theos/mach-receipt-candidate/start_trust_policy.py header \
  "$runner_temp/p1-private-policy/public.pem" "$OHC_START_POLICY_EPOCH" \
  "$runner_temp/p1-private-policy/StartTrustPolicyKey.h"
python3 - "$OHC_START_KEYCHAIN_GROUP" "$runner_temp/p1-private-policy/StartReceiverEntitlements.plist" <<'PY'
import plistlib, sys
with open(sys.argv[2], 'wb') as f:
    plistlib.dump({'keychain-access-groups': [sys.argv[1]]}, f)
PY
export GITHUB_SHA="$source_sha" GITHUB_RUN_ID="local-$source_sha" GITHUB_RUN_ATTEMPT=1
export OHC_START_KEY_SOURCE=offline-project OHC_START_BUILD_EPOCH="$OHC_START_POLICY_EPOCH"
export OPENHC_START_POLICY_INCLUDE_DIR="$runner_temp/p1-private-policy"
export OPENHC_START_KEYCHAIN_ACCESS_GROUP="$OHC_START_KEYCHAIN_GROUP"
export OHC_START_RECEIVER_ENTITLEMENTS="$runner_temp/p1-private-policy/StartReceiverEntitlements.plist"
export OPENHC_P1_START_LINK=1
export OPENHC_START_RECEIVER_TARGET_SHA256
test -f "$ROOT/artifacts/p1/OpenHC-BTdaemon-candidate" || { echo 'MATCHING_PRIVATE_BTDAEMON_BUILD_REQUIRED' >&2; exit 78; }
cp "$ROOT/artifacts/p1/OpenHC-BTdaemon-candidate" "$out/OpenHC-BTdaemon-candidate"
brew install ldid dpkg
make -C theos/scan-ui package FINALPACKAGE=1 TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S
make -C theos/scan-owner-candidate package FINALPACKAGE=1 TARGET_CODESIGN=ldid \
  "TARGET_CODESIGN_FLAGS=-S$OHC_START_RECEIVER_ENTITLEMENTS"
cp theos/scan-ui/packages/*.deb theos/scan-owner-candidate/packages/*.deb "$out/"
cp "$OPENHC_START_POLICY_INCLUDE_DIR/StartTrustPolicyKey.h" "$out/"
cp "$OHC_START_PUBLIC_KEY_FILE" "$out/start-policy-public.pem"
python3 scripts/collect-p1-build.py "$out" "$(command -v ldid)"
chmod -R go-rwx "$out"
echo "PRIVATE_P1_BUILD_SOURCE=$source_sha"
echo "PRIVATE_P1_BUILD_OUTPUT=$out"
echo 'NO_POLICY_ISSUED;NO_INSTALL;NO_DEVICE_OR_RADIO_ACTION'
