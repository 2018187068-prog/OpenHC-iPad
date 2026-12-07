#!/bin/bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
python3 "$repo_root/scripts/test-platform-plugin-contract.py"
mode=runtime; sdk=iphonesimulator; target=iosSimulatorArm64; minimum=-mios-simulator-version-min=15.0
simulator_only=0
if [[ "$#" == 1 && "$1" == --simulator-only ]]; then
  simulator_only=1
elif [[ "$#" == 1 && "$1" == --local-session-app ]]; then
  mode=local-session-app
elif [[ "$#" != 0 ]]; then
  [[ "$#" == 2 && "$1" == --compile-only && ( "$2" == iphoneos || "$2" == iphonesimulator ) ]] || {
    echo 'usage: check-scan-ui.sh [--simulator-only | --compile-only iphoneos|iphonesimulator | --local-session-app]' >&2; exit 2;
  }
  mode=compile-only; sdk="$2"
  if [[ "$sdk" == iphoneos ]]; then target=iosArm64; minimum=-miphoneos-version-min=15.0; fi
fi
framework="$repo_root/bridge/build/bin/$target/releaseFramework/OpenHCBridge.framework"
test_root="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/openhc-scan-ui-check"
if [[ "$mode" == compile-only ]]; then test_root="$test_root-preflight-$sdk"; fi
if [[ "$mode" == local-session-app ]]; then test_root="$test_root-local-session"; fi
app="$test_root/OpenHCScanProbe.app"
bundle_id="com.gcbond.openhc-scan-probe"
mkdir -p "$app" "$repo_root/artifacts/scan-ui"
if [[ "$mode" == runtime ]]; then python3 "$repo_root/scripts/test-scan-qr-cpu.py"; fi
# Build the optional status plugin separately for this simulator test bundle.
plugin="$test_root/libopenhcplatformstatus.dylib"
xcrun --sdk "$sdk" clang -arch arm64 "$minimum" -dynamiclib -fvisibility=hidden \
  -Wall -Wextra -Werror -I"$repo_root/theos/platform-status-plugin" \
  "$repo_root/theos/platform-status-plugin/PlatformStatusPlugin.c" \
  "$repo_root/theos/platform-status-plugin/PlatformStatusCore.c" \
  -install_name @rpath/libopenhcplatformstatus.dylib -o "$plugin"
if [[ "$mode" == runtime ]]; then mkdir -p "$app/Frameworks"; cp "$plugin" "$app/Frameworks/"; fi
cp "$repo_root/theos/scan-ui/Resources/Info.plist" "$app/Info.plist"
if [[ "$mode" != compile-only ]]; then
  bundle_id=com.gcbond.openhc-local-session-candidate
  python3 - "$app/Info.plist" "$bundle_id" <<'PYPLIST'
import pathlib, plistlib, sys
path = pathlib.Path(sys.argv[1])
info = plistlib.loads(path.read_bytes())
info.update(CFBundleIdentifier=sys.argv[2], CFBundleDisplayName='OpenHC Local Session',
            OHCReceiverCandidateRevision='simulator-local-session')
path.write_bytes(plistlib.dumps(info))
PYPLIST
fi
for source in ScanQRBitmap vendor/qrcodegen/qrcodegen; do
  xcrun --sdk "$sdk" clang -arch arm64 "$minimum" \
    -std=c11 -O2 -Wall -Wextra -Werror -c "$repo_root/theos/scan-ui/$source.c" \
    -o "$test_root/$(basename "$source").o"
done
xcrun --sdk "$sdk" clang -arch arm64 "$minimum" \
  -std=c11 -O2 -Wall -Wextra -Werror -DOPENHC_SCAN_OWNER_TEST \
  -c "$repo_root/theos/scan-owner/ScanOwner.c" -o "$test_root/HiSightScanOwner.o"
candidate_flags=()
candidate_sources=()
if [[ "$mode" != compile-only ]]; then
  candidate_flags=(-DOPENHC_RECEIVER_OWNER_SIM_FIXTURE -DOPENHC_LOCAL_SESSION_CANDIDATE)
  candidate_flags+=(-DOHC_FOREGROUND_ORIGINAL_START -DOPENHC_MACH_OWNER_SESSION -DOPENHC_MACH_OWNER_FIXTURE -DOPENHC_MACH_ISSUER_DIAGNOSTIC)
  candidate_sources=("$repo_root/theos/scan-ui/LocalSessionService.m" "$repo_root/scripts/local-session-ui-tests.m")
elif [[ "$sdk" == iphoneos ]]; then
  candidate_flags+=(-DOHC_FOREGROUND_ORIGINAL_START -DOHC_MACH_OWNER_CLIENT_ONLY -DOPENHC_MACH_OWNER_SESSION -DOPENHC_MACH_RENDEZVOUS_IDENTITY)
  candidate_sources+=("$repo_root/theos/scan-owner/ScanOwnerForegroundStartUnavailable.m")
fi
if [[ "$mode" != compile-only || "$sdk" == iphoneos ]]; then
  candidate_sources+=("$repo_root/theos/scan-owner/ScanOwnerForegroundMach.m"
    "$repo_root/theos/mach-receipt-candidate/MachReceipt.c"
    "$repo_root/theos/mach-receipt-candidate/OwnerSessionReply.c")
fi
if [[ "$mode" == local-session-app ]]; then candidate_flags+=(-DOPENHC_LOCAL_SESSION_APP); fi
xcrun --sdk "$sdk" clang -arch arm64 "$minimum" \
  -fobjc-arc -Wall -Wextra -Werror -Wno-deprecated-declarations -Wno-sign-compare -DOPENHC_SCAN_UI_TEST -DOPENHC_SCAN_OWNER_TEST \
  ${candidate_flags[@]+"${candidate_flags[@]}"} \
  -F"$(dirname "$framework")" -framework OpenHCBridge -framework UIKit \
  -framework Foundation -framework CoreFoundation -framework CoreImage -framework CoreGraphics -framework QuartzCore \
  -framework VideoToolbox -framework CoreMedia -framework CoreVideo -framework AVFoundation -framework AudioToolbox \
  "$repo_root/theos/scan-ui/main.m" "$repo_root/theos/scan-ui/ScanDemo.m" \
  -DOPENHC_SCAN_UI_TEST -DOPENHC_RECEIVER_PROJECTION_CONSUMER -I"$repo_root/theos/platform-status-plugin" \
  "$repo_root/theos/scan-ui/ReceiverController.m" "$repo_root/theos/scan-ui/OHCProjectionSurface.m" "$repo_root/theos/scan-ui/HotspotReadiness.c" "$repo_root/theos/scan-owner/ScanOwnerForeground.m" \
  "$repo_root/theos/platform-status-plugin/PlatformStatusCore.c" \
  "$repo_root/theos/scan-owner/OHCForegroundVideoPipe.m" "$repo_root/theos/scan-owner/ScanVideoChannel.c" \
  "$repo_root/scripts/receiver-candidate-ui-tests.m" \
  "$repo_root/theos/scan-ui/ScanQRCode.m" \
  "$test_root/ScanQRBitmap.o" "$test_root/qrcodegen.o" \
  "$repo_root/theos/scan-supervisor/ScanHelperClient.m" \
  "$repo_root/scripts/scan-ui-tests.m" \
  "$repo_root/scripts/apple-video-sink-tests.m" "$repo_root/theos/OHCAppleVideoSink.m" \
  "$repo_root/scripts/apple-hisight-control-socket-tests.m" \
  "$repo_root/theos/fe35-control-bridge.m" "$repo_root/theos/OHCAppleSpeakerSink.m" "$test_root/HiSightScanOwner.o" \
  ${candidate_sources[@]+"${candidate_sources[@]}"} -o "$app/OpenHCScanProbe"
if [[ "$mode" == compile-only ]]; then
  # Exact existing carrier and current generated framework/header; no simctl,
  # signing, app launch, VT runtime or package claim. Runtime gates stay below.
  shasum -a 256 "$framework/Headers/OpenHCBridge.h" "$app/OpenHCScanProbe"
  echo "APPLE_VIDEO_CARRIER_COMPILE_LINK_OK=$sdk;RUNTIME_NOT_RUN=1"
  echo "APPLE_HISIGHT_CONTROL_SOCKET_CARRIER_COMPILE_LINK_OK=$sdk;RUNTIME_NOT_RUN=1"
  exit 0
fi
if [[ "$mode" == local-session-app ]]; then
  codesign --force --sign - "$app"
  echo "LOCAL_SESSION_SIMULATOR_APP=$app"
  exit 0
fi
codesign --force --sign - "$app/Frameworks/libopenhcplatformstatus.dylib"
codesign --force --sign - "$app"
udid="$(python3 - <<'PY'
import json, subprocess
devices = json.loads(subprocess.check_output(['xcrun', 'simctl', 'list', 'devices', 'available', '-j']))['devices']
for runtime in sorted(devices, reverse=True):
    for device in devices[runtime]:
        if device['name'].startswith('iPad'):
            print(device['udid'])
            raise SystemExit(0)
raise SystemExit('No available iPad Simulator')
PY
)"
booted_by_test=0
if ! xcrun simctl list devices | grep -F "$udid" | grep -F '(Booted)' >/dev/null; then
  xcrun simctl boot "$udid"
  booted_by_test=1
fi
stdout_log="$test_root/stdout.log"
stderr_log="$test_root/stderr.log"
launch_log="$test_root/launch.log"
stage_log="$test_root/stage.txt"
result_log="$test_root/result.txt"
capture_simulator_failure() {
  local status=$?
  trap - EXIT
  if [[ "$status" != 0 ]]; then
    {
      echo "SIMULATOR_FAILURE_STATUS=$status"
      echo "SIMULATOR_UDID=$udid"
      echo "SIMULATOR_BUNDLE_ID=$bundle_id"
      echo "SIMULATOR_DATA_DIR=${data_dir:-unavailable}"
      echo "SIMULATOR_STAGE=$(cat "$stage_log" 2>/dev/null || echo MISSING)"
      echo "SIMULATOR_RESULT=$(cat "$result_log" 2>/dev/null || echo MISSING)"
      echo '--- launch stdout ---'
      cat "$stdout_log" 2>/dev/null || true
      echo '--- launch stderr ---'
      cat "$stderr_log" 2>/dev/null || true
      echo '--- launch command ---'
      cat "$launch_log" 2>/dev/null || true
      echo '--- simulator state ---'
      xcrun simctl list devices 2>&1 || true
      echo '--- app process snapshot ---'
      xcrun simctl spawn "$udid" launchctl list 2>&1 | grep -F "$bundle_id" || true
      echo '--- recent app unified log ---'
      xcrun simctl spawn "$udid" log show --last 10m --style compact \
        --predicate "process == 'OpenHCScanProbe'" 2>&1 || true
    } > "$test_root/simulator-failure.log"
    mkdir -p "$repo_root/artifacts/scan-ui"
    cp "$test_root/simulator-failure.log" "$repo_root/artifacts/scan-ui/" || true
    cp "$stdout_log" "$stderr_log" "$launch_log" "$stage_log" "$result_log" \
      "$repo_root/artifacts/scan-ui/" 2>/dev/null || true
    cat "$test_root/simulator-failure.log" >&2
  fi
  xcrun simctl terminate "$udid" "$bundle_id" >/dev/null 2>&1 || true
  if [[ "$booted_by_test" == 1 ]]; then xcrun simctl shutdown "$udid" >/dev/null 2>&1 || true; fi
  exit "$status"
}
trap capture_simulator_failure EXIT
xcrun simctl bootstatus "$udid" -b
xcrun simctl install "$udid" "$app"
data_dir="$(xcrun simctl get_app_container "$udid" "$bundle_id" data)"
rm -f "$data_dir/Documents/scan-ui-result" "$data_dir/Documents/scan-ui-stage"
: > "$stdout_log"; : > "$stderr_log"; : > "$launch_log"
rm -f "$stage_log" "$result_log"
if ! xcrun simctl launch --stdout="$stdout_log" --stderr="$stderr_log" "$udid" "$bundle_id" >"$launch_log" 2>&1; then
  echo 'SIMULATOR_LAUNCH_COMMAND_FAILED' >&2
  exit 1
fi
for _ in $(seq 1 60); do
  [[ ! -f "$data_dir/Documents/scan-ui-stage" ]] || cp "$data_dir/Documents/scan-ui-stage" "$stage_log"
  if [[ -f "$stage_log" ]]; then break; fi
  sleep .5
done
if [[ ! -f "$stage_log" ]] || [[ "$(cat "$stage_log")" != READY_FOR_HOME ]]; then
  echo 'SIMULATOR_APP_DID_NOT_REACH_READY_FOR_HOME' >&2
  exit 1
fi
# Launch another system app: UIKit delivers the real resign/background lifecycle.
xcrun simctl launch "$udid" com.apple.Preferences
for _ in $(seq 1 30); do
  [[ ! -f "$data_dir/Documents/scan-ui-result" ]] || cp "$data_dir/Documents/scan-ui-result" "$result_log"
  if [[ -f "$result_log" ]]; then break; fi
  sleep .5
done
if [[ ! -f "$result_log" ]] || [[ "$(cat "$result_log")" != PASS* ]]; then
  echo 'SIMULATOR_APP_DID_NOT_REPORT_PASS' >&2
  exit 1
fi
cat "$stdout_log"
cat "$stderr_log"

grep -qx 'LOCAL_SESSION_UI_OK=1' "$stdout_log"
grep -qx 'LOCAL_SESSION_UI_BACKGROUND_OK=1' "$stdout_log"
grep -q '^RECEIVER_FOREGROUND_SOCKET_CASES_OK=4$' "$stdout_log"
grep -q '^RECEIVER_PRODUCTION_CONNECTION_DENIED_OK=1;ASYNC=1;CANCEL_SUPPRESSES_COMPLETION=1$' "$stdout_log"
grep -q '^RECEIVER_CONTROLLER_PENDING_CANCEL_OK=4;LATE_EOF_WITHOUT_COMMANDS=1;SIMULATOR_SOCKET_ONLY=1$' "$stdout_log"
grep -q '^RECEIVER_CONTROLLER_TERMINATION_OK=3;SIMULATOR_SOCKET_ONLY=1$' "$stdout_log"
grep -qx 'RECEIVER_PROJECTION_CASES_OK=9;SIMULATOR_ONLY=1;VISIBLE_FRAME_NOT_PROVEN=1' "$stdout_log"
grep -qx 'RECEIVER_ORIGINAL_MACH_DELIVERY_OK=4;INERT_SIMULATOR_ISSUER' "$stdout_log"
grep -qx 'RECEIVER_ORIGINAL_START_SILENCE_AND_BAD_PIN_STOP_OK=1' "$stdout_log"
grep -qx 'RECEIVER_PROJECTION_TOUCH_OWNER_SOCKET_STOP_OK=1' "$stdout_log"
grep -qx 'RECEIVER_PROJECTION_MEDIA_EOF_STOPS_OWNER_OK=1' "$stdout_log"
grep -qx 'RECEIVER_PROJECTION_INPUT_RESPONDER_OK=1;SIMULATOR_CALLBACKS_ONLY=1;NO_INPUT_AUTHORITY=1' "$stdout_log"
grep -q '^RECEIVER_FOREGROUND_PRIVATE_AU_CASES_OK=2;EXPECTED_DECODE_ENQUEUE=1;VISIBLE_FRAME_NOT_PROVEN$' "$stdout_log"
grep -q '^RECEIVER_FOREGROUND_PARTIAL_IO_OK=1;SHORT_WRITE=1;WRITE_READY_RESUMED=1;SHORT_READ=1;FRAMING=1;MOCK_RECEIPT_ACK=1;NO_BUFFER_RETAINED=1;DECODE_NOT_CLAIMED=1$' "$stdout_log"
grep -q '^RECEIVER_FOREGROUND_DEADLINE_REVOKE_OK=1;SAME_GENERATION=1;NO_READ_AFTER_EXPIRY=1;NO_BUFFER_RETAINED=1$' "$stdout_log"
grep -q '^RECEIVER_FOREGROUND_PUMP_BACKPRESSURE_OK=1;ONE_SLOT_REJECTED=1;EOF=1;NO_BUFFER_RETAINED=1$' "$stdout_log"
grep -Eq '^RECEIVER_FOREGROUND_SOCKET_ASSERTIONS_OK=[1-9][0-9]*$' "$stdout_log"
grep -q '^HISIGHT_APPLE_ACTUAL_DECODE_ENQUEUE_OK=1$' "$stdout_log"
grep -qx 'SPEAKER_NATIVE_PCM_RENDER_CASES_OK=4' "$stdout_log"
grep -q '^HISIGHT_APPLE_CONTROL_SOCKET_CASES_OK=31$' "$stdout_log"
grep -Eq '^HISIGHT_APPLE_CONTROL_SOCKET_ASSERTIONS_OK=[1-9][0-9]*$' "$stdout_log"
grep -q '^HISIGHT_APPLE_CONTROL_SOCKET_DECODE_ENQUEUE_OK=5$' "$stdout_log"
test "$(grep -c '^HISIGHT_APPLE_CONTROL_SOCKET_CASE_OK=' "$stdout_log")" = 31
test "$(cat "$data_dir/Documents/scan-ui-result")" = PASS
cp "$data_dir/Documents/scan-ui-"*.png "$repo_root/artifacts/scan-ui/"
cp "$stdout_log" "$stderr_log" "$repo_root/artifacts/scan-ui/"
echo SCAN_UI_SIMULATOR_ACCEPTANCE_OK
if [[ "$simulator_only" == 1 ]]; then exit 0; fi

# Independent rootless UIKit package. Existing CLI target and DEB remain intact.
make -C "$repo_root/theos/scan-ui" package FINALPACKAGE=1 THEOS="$THEOS" \
  TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S
package="$(find "$repo_root/theos/scan-ui/packages" -name '*.deb' -print -quit)"
python3 "$repo_root/scripts/check-scan-demo-archive.py" --require-xz "$package"
cp "$package" "$repo_root/artifacts/scan-ui/"
dpkg-deb -c "$package"
dpkg-deb -f "$package" Package Architecture
dpkg-deb -x "$package" "$test_root/device-package"
binary="$test_root/device-package/var/jb/Applications/OpenHCScanProbe.app/OpenHCScanProbe"
test -f "$binary"
lipo "$binary" -verify_arch arm64
# It is an app-side consumer, not a Mach receiver or a launcher authority.
if nm -m "$binary" | grep -Eq '(_ohc_owner_reply|_ohc_receipt_receive_owner|_ohc_owner_grant_foreground)( |$)'; then
  echo 'Production UI must not link the privileged Start responder' >&2
  exit 1
fi
python3 - "$test_root/device-package/var/jb/Applications/OpenHCScanProbe.app/Info.plist" "$binary" <<'PYISOLATION'
import pathlib, plistlib, sys
info = plistlib.loads(pathlib.Path(sys.argv[1]).read_bytes())
assert info['CFBundleIdentifier'] == 'com.gcbond.openhc-scan-probe'
binary = pathlib.Path(sys.argv[2]).read_bytes()
for marker in (b'OHCLocalSessionService', b'localSessionCandidate', b'simulator-local-session',
               b'connectFixtureSource:', b'primeOwnerSmokeConnectionSource:'):
    assert marker not in binary, marker
for marker in (b'OHCProjectionSurface', b'OHCForegroundVideoPipe',
               b'TRUSTED_LAUNCH_FD_CALLER_RECOVERY_UNVERIFIED'):
    assert marker in binary, marker
print('LOCAL_SESSION_PRODUCTION_PACKAGE_ISOLATED=1')
print('RECEIVER_PROJECTION_DEVICE_CONSUMER_LINKED_START_STILL_DENIED=1')
PYISOLATION
otool -L "$binary"
if otool -L "$binary" | grep -E 'CoreImage|OpenGLES'; then
  echo 'Production QR generation must not link CoreImage or OpenGLES' >&2
  exit 1
fi
ldid -h "$binary" 2>&1 | grep CodeDirectory
echo SCAN_UI_ROOTLESS_ARM64_PACKAGE_OK

# Separate optional plugin package; it contains one fixed-status dylib only.
make -C "$repo_root/theos/platform-status-plugin" package FINALPACKAGE=1 THEOS="$THEOS" \
  TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S
plugin_package=("$repo_root"/theos/platform-status-plugin/packages/com.gcbond.openhc-platform-status_*.deb)
test "${#plugin_package[@]}" = 1 && test -f "${plugin_package[0]}"
dpkg-deb -c "${plugin_package[0]}"
python3 "$repo_root/scripts/check-platform-status-plugin.py" --require-xz "${plugin_package[0]}"
cp "${plugin_package[0]}" "$repo_root/artifacts/scan-ui/"
dpkg-deb -c "${plugin_package[0]}"
dpkg-deb -x "${plugin_package[0]}" "$test_root/plugin-package"
plugin_binary="$test_root/plugin-package/var/jb/usr/lib/libopenhcplatformstatus.dylib"
test -f "$plugin_binary"
lipo "$plugin_binary" -verify_arch arm64
nm -gU "$plugin_binary" | grep -q '_ohc_platform_status_query_v1$'
if nm -gU "$plugin_binary" | grep -v '_ohc_platform_status_query_v1$' | grep -q '_ohc_'; then
  echo 'Plugin must export only its versioned query ABI' >&2; exit 1
fi
echo OPENHC_PLATFORM_STATUS_PLUGIN_ROOTLESS_PACKAGE_OK
