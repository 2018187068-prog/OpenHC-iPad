#!/bin/bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
mode="${1:-full}"
[[ "$#" -le 1 && ( "$mode" == full || "$mode" == --fe36-only-case ) ]] || {
  echo 'usage: test-fe35-cli-smoke-simulator.sh [--fe36-only-case]' >&2; exit 2;
}
app="$RUNNER_TEMP/fe35-cli-smoke.app"
bundle_id="com.gcbond.openhc.fe35-cli-smoke"
framework="$repo_root/bridge/build/bin/iosSimulatorArm64/releaseFramework/OpenHCBridge.framework"
mkdir -p "$app/Documents"

python3 - "$app/Info.plist" <<'PY'
import plistlib
import sys

with open(sys.argv[1], "wb") as stream:
    plistlib.dump({
        "CFBundleExecutable": "fe35-cli-smoke",
        "CFBundleIdentifier": "com.gcbond.openhc.fe35-cli-smoke",
        "CFBundleName": "FE35 Bridge Smoke",
        "CFBundlePackageType": "APPL",
        "CFBundleVersion": "1",
        "CFBundleShortVersionString": "1",
        "LSRequiresIPhoneOS": True,
    }, stream)
PY

for qr_source in ScanQRBitmap vendor/qrcodegen/qrcodegen; do
  xcrun --sdk iphonesimulator clang -arch arm64 -mios-simulator-version-min=15.0 \
    -std=c11 -Wall -Wextra -Werror -c "$repo_root/theos/scan-ui/$qr_source.c" \
    -o "$RUNNER_TEMP/owner-$(basename "$qr_source").o"
done
xcrun --sdk iphonesimulator clang -arch arm64 -mios-simulator-version-min=15.0 \
  -fobjc-arc -DOPENHC_CLI_NO_MAIN -DOPENHC_FE35_SIMULATOR_TEST \
  -DOPENHC_TRANSPORT_TEST_TIMEOUTS -DOPENHC_SCAN_OWNER_TEST -DOPENHC_SCAN_OWNER_PROCESS_TEST \
  -DOPENHC_RECEIVER_OWNER_SIM_FIXTURE \
  -F"$(dirname "$framework")" -framework OpenHCBridge -framework Foundation -framework CoreFoundation \
  -framework UIKit -framework CoreGraphics -framework QuartzCore -framework VideoToolbox -framework CoreMedia -framework CoreVideo -framework AVFoundation -framework AudioToolbox \
  "$repo_root/theos/main.m" "$repo_root/theos/fe35-bridge-smoke.m" \
  "$repo_root/theos/fe35-control-bridge.m" "$repo_root/theos/OHCAppleSpeakerSink.m" "$repo_root/theos/btstack-probe.c" \
  "$repo_root/scripts/fe35-cli-smoke-runner.m" \
  "$repo_root/scripts/scan-transport-sim-fixture.m" \
  "$repo_root/theos/scan-owner/ScanOwner.c" "$repo_root/theos/scan-owner/ScanOwnerPeer.c" \
  "$repo_root/theos/scan-owner/ScanOwnerRuntime.m" \
  "$repo_root/theos/scan-owner/ScanOwnerOriginal.c" "$repo_root/theos/scan-owner/ScanLeaseOriginal.c" \
  "$repo_root/theos/scan-owner/ScanNativeRecoveryCandidate.c" "$repo_root/theos/scan-owner/ScanRecoveryRecord.c" \
  "$repo_root/theos/scan-owner/ScanPrivateDescriptors.c" \
  "$repo_root/theos/scan-owner/ScanOwnerConfiguration.m" "$repo_root/theos/scan-owner/ScanOwnerIdentityConfiguration.m" "$repo_root/theos/scan-owner/ScanLocalControllerIdentity.c" "$repo_root/theos/scan-owner/ScanOwnerAssembly.m" \
  "$repo_root/theos/scan-owner/OHCForegroundVideoPipe.m" "$repo_root/theos/scan-owner/ScanVideoChannel.c" \
  "$repo_root/theos/OHCAppleVideoSink.m" "$repo_root/scripts/owner-assembly-sim-tests.m" \
  "$repo_root/theos/scan-owner/ScanOwnerForeground.m" \
  "$repo_root/theos/scan-ui/OHCProjectionSurface.m" \
  "$repo_root/theos/scan-ui/ReceiverController.m" "$repo_root/theos/scan-ui/HotspotReadiness.c" \
  "$repo_root/theos/scan-owner/ScanProcessLeaseAdapter.m" \
  "$repo_root/theos/scan-owner/ScanLeaseProtocol.c" \
  "$repo_root/theos/scan-owner/ScanLeaseChannel.c" \
  "$repo_root/scripts/scan-owner-sim-fixture.m" \
  "$repo_root/scripts/hicar-auth-sim-fixture.m" \
  "$repo_root/scripts/fe36-cid-sim-fixture.m" \
  "$repo_root/scripts/apple-video-sink-tests.m" \
  "$repo_root/theos/scan-ui/ScanQRCode.m" \
  "$RUNNER_TEMP/owner-ScanQRBitmap.o" "$RUNNER_TEMP/owner-qrcodegen.o" \
  "$repo_root/scripts/fe35-inbound-sim-probe-stubs.c" \
  -o "$app/fe35-cli-smoke"
codesign --force --sign - "$app"

udid="$(python3 - <<'PY'
import json
import subprocess

devices = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "devices", "available", "-j"]))["devices"]
for runtime in sorted(devices, reverse=True):
    for device in devices[runtime]:
        if device["name"].startswith("iPhone"):
            print(device["udid"])
            raise SystemExit(0)
raise SystemExit("No available iPhone simulator")
PY
)"
booted_by_test=0
data_dir=""
if ! xcrun simctl list devices | grep -F "$udid" | grep -F '(Booted)' >/dev/null; then
  xcrun simctl boot "$udid"
  booted_by_test=1
fi
cleanup() {
  status=$?
  trap - EXIT
  # Inbound cases save their own evidence. A glob of old container guards
  # or the standalone smoke's result cannot identify the failed attempt.
  if [[ "$booted_by_test" == 1 && "$status" == 0 ]]; then
    xcrun simctl shutdown "$udid" || true
  elif [[ "$booted_by_test" == 1 ]]; then
    # A failed launch may have no exact PID/exit proof. Preserve the failure;
    # do not operate this Simulator again to manufacture process isolation.
    echo FE35_FAILED_RUN_NO_FURTHER_SIMULATOR_CONTROL=1 >&2
  fi
  exit "$status"
}
trap cleanup EXIT
xcrun simctl bootstatus "$udid" -b
xcrun simctl install "$udid" "$app"
data_dir="$(xcrun simctl get_app_container "$udid" "$bundle_id" data)"
test -n "$data_dir" && test -d "$data_dir" || exit 1
rm -f -- "$data_dir/Documents/fe35-cli-result"
xcrun simctl launch "$udid" "$bundle_id" --fe35-bridge-smoke
for _ in $(seq 1 40); do
  if [[ -f "$data_dir/Documents/fe35-cli-result" ]]; then break; fi
  sleep 0.5
done
test "$(cat "$data_dir/Documents/fe35-cli-result")" = 0
echo "FE35_PUBLIC_KOTLIN_BRIDGE_CLI_SMOKE_OK"
if [[ "$mode" == --fe36-only-case ]]; then
  python3 "$repo_root/scripts/test-fe35-cli-inbound-simulator.py" \
    --udid "$udid" --bundle-id "$bundle_id" --data-dir "$data_dir" \
    --fe36-only-case wifi_live_dmsdp_setup
  python3 "$repo_root/scripts/test-fe35-cli-inbound-simulator.py" \
    --udid "$udid" --bundle-id "$bundle_id" --data-dir "$data_dir" \
    --fe36-only-case wifi_live_dmsdp_video_stop
  python3 "$repo_root/scripts/test-fe35-cli-inbound-simulator.py" \
    --udid "$udid" --bundle-id "$bundle_id" --data-dir "$data_dir" \
    --fe36-only-case wifi_live_dmsdp_pcm_stop
  python3 "$repo_root/scripts/test-fe35-cli-inbound-simulator.py" \
    --udid "$udid" --bundle-id "$bundle_id" --data-dir "$data_dir" \
    --fe36-only-case wifi_live_dmsdp_touch_stop
  python3 "$repo_root/scripts/test-fe35-cli-inbound-simulator.py" \
    --udid "$udid" --bundle-id "$bundle_id" --data-dir "$data_dir" \
    --fe36-only-case wifi_live_dmsdp_touch_eof
  exit 0
fi
python3 "$repo_root/scripts/test-fe35-cli-inbound-simulator.py" \
  --udid "$udid" --bundle-id "$bundle_id" --data-dir "$data_dir"
