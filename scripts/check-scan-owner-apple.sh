#!/bin/bash
# Combined review entry; NOT full S0/device acceptance. Existing tools required:
# Xcode/JDK17/Gradle8.13, Theos/ldid/dpkg; RUNNER_TEMP must name a private work dir.
set -euo pipefail
cd "$(dirname "$0")/.."
test "$#" -eq 1 || { echo 'usage: bash scripts/check-scan-owner-apple.sh /absolute/pinned-source.zip' >&2; exit 2; }
test -n "$RUNNER_TEMP"
mkdir -p artifacts/logs artifacts/scan-owner "$RUNNER_TEMP"
printf 'source_commit=%s\nrun_id=%s\nscope=owner-native-common-UI-focused-not-S0\nproduction_admission=deny-all\njvm_validation=focused-host-job\n' \
  "$(git rev-parse HEAD)" "${GITHUB_RUN_ID:-local}" > artifacts/scan-owner/BUILD.txt
source_manifest() {
python3 - <<'PY'
from pathlib import Path
import hashlib
paths = set()
for directory in ('theos/scan-owner', 'bridge/src', 'native/crypto', 'native/dmsdp'):
    paths.update(p for p in Path(directory).rglob('*')
                 if p.is_file() and not {'.theos', 'packages', 'build'}.intersection(p.parts))
for directory in ('theos/scan-ui','theos/scan-owner-candidate'):
    paths.update(p for p in Path(directory).rglob('*')
                 if p.is_file() and not {'.theos', 'packages', 'build'}.intersection(p.parts)
                 and (p.suffix in ('.c', '.h', '.m', '.plist') or p.name in ('Makefile','control')))
for name in (
    'build.gradle.kts', 'settings.gradle.kts', 'gradle.properties', 'bridge/build.gradle.kts',
    '.github/workflows/scan-app-focused.yml',
    'theos/btstack-probe.c', 'theos/Fe35CleanupCertainty.h', 'theos/fe35-control-bridge.h', 'theos/fe35-control-bridge.m',
    'theos/Fe35BridgeBounds.h', 'theos/Fe36AuthDiagnostics.h',
    'theos/main.m', 'theos/fe35-bridge-smoke.m',
    'theos/session-owner-probe.c', 'theos/scan-supervisor/ScanHelperClient.h',
    'theos/scan-supervisor/ScanHelperClient.m',
    'scripts/check-scan-owner-apple.sh', 'scripts/test-owner-simulator-gate-order.py', 'scripts/prepare-scan-owner-crypto.py', 'scripts/build-dmsdp-adapter.sh',
    'scripts/resolve-owner-dependencies.py', 'scripts/test-owner-dependency-resolution.py',
    'scripts/test-scan-owner.py', 'scripts/scan-owner-tests.c',
    'scripts/test-receiver-candidate.py', 'scripts/receiver-candidate-view-tests.c',
    'scripts/test-receiver-convergence.py', 'scripts/receiver-convergence-tests.c',
    'scripts/test-receiver-native-recovery.py', 'scripts/receiver-native-recovery-tests.c',
    'scripts/receiver-config-snapshot-tests.c',
    'scripts/test-recovery-process-collector.py', 'scripts/recovery-process-collector-tests.c',
    'scripts/receiver-native-fixed-tests.c', 'scripts/test-receiver-native-transaction.py',
    'scripts/test-owner-state-directory.py', 'scripts/owner-state-directory-tests.c',
    'scripts/test-no-radio-once.py', 'scripts/no-radio-once-tests.c',
    'scripts/test-no-radio-job-layout.py', 'theos/scan-no-radio-once/control',
    'theos/scan-no-radio-once/layout/usr/share/openhc-no-radio-once/org.openhc.no-radio-once.plist',
    'theos/scan-no-radio-once/Grant.c', 'theos/scan-no-radio-once/Grant.h',
    'theos/scan-no-radio-once/JobProbe.c', 'theos/scan-no-radio-once/Makefile',
    'theos/scan-owner/ScanRecoveryProcessCollector.h',
    'scripts/receiver-recovery-test-support.h', 'scripts/receiver-recovery-record-tests.c',
    'scripts/receiver-recovery-posix-tests.c',
    'scripts/receiver-config-custody-darwin-tests.m',
    'scripts/darwin-peer-code-probe.c', 'scripts/test-darwin-peer-code-probe.py',
    'docs/DARWIN-PEER-CODE-PROBE.md',
    'scripts/receiver-native-transaction-darwin-tests.c',
    'scripts/test-launch-preflight.py', 'scripts/check-launch-preflight.py',
    'scripts/test-owner-original.py','scripts/owner-original-tests.c',
    'scripts/owner-assembly-sim-tests.m','scripts/owner-configuration-inert-denial.c',
    'scripts/scan-local-controller-source-probe.c',
    'docs/LAUNCH-PREFLIGHT-FIELD-CARD.md',
    'scripts/receiver-socket-load-tests.c',
    'scripts/receiver-candidate-ui-tests.m', 'docs/RECEIVER-CANDIDATE-FIELD-CARD.md',
    'theos/scan-ui/control',
    'scripts/test-scan-owner-process.py', 'scripts/scan-owner-process-tests.c',
    'scripts/scan-owner-process-fixture.c', 'scripts/check-scan-owner-package.py',
    'scripts/test-scan-owner-crypto.py', 'scripts/scan-owner-sim-fixture.m',
    'scripts/test-simulator-failure-evidence.py',
    'scripts/test-fe36-auth-close-diagnostics.py', 'scripts/fe36-auth-close-diagnostics-test.c',
    'docs/FE36-AUTH-CLOSE-DIAGNOSTICS.md',
    'scripts/fe35-cli-smoke-runner.m', 'scripts/scan-transport-sim-fixture.m',
    'scripts/hicar-auth-sim-fixture.m',
    'scripts/fe36-cid-sim-fixture.m', 'scripts/test-fe36-cid-simulator.py',
    'scripts/test-fe36-wifi-diagnostics.py',
    'scripts/test-fe36-cancellation-order.py',
    'scripts/test-fe36-case-matrix.py',
    'scripts/peer_crypto.py', 'scripts/test-peer-crypto.py', 'docs/FE36-RESIDENT-PEER-CRYPTO.md',
    'scripts/test-fe35-cleanup-certainty.py', 'scripts/fe35-cleanup-certainty-test.c',
    'scripts/test-fe35-bridge-input-decoder.py', 'scripts/fe35-bridge-input-decoder-tests.c',
    'scripts/test-fe35-incoming-boundary.py', 'scripts/fe35-incoming-boundary-test.c',
    'scripts/test-fe35-handshake-preparation.py', 'docs/FE35-HANDSHAKE-PREPARATION.md',
    'docs/FE35-LAUNCH-ISOLATION.md',
    'scripts/fe35-windows-socket-test.h', 'docs/FE35-INCOMING-BOUNDARY-DIAGNOSTIC.md',
    'docs/FE35-CLEANUP-CERTAINTY-DIAGNOSTIC.md',
    'docs/FE36-CONSOLIDATED-DIAGNOSTIC-MATRIX.md',
    'scripts/test-fe36-negative-terminal.py',
    'theos/Fe36AuthTransport.h',
    'theos/NearbyWifiTransport.h', 'theos/NearbyWifiListener.h', 'theos/NearbyReceiverSockets.h',
    'scripts/nearby-receiver-sockets-test.c', 'docs/FE36-RECEIVER-SETUP-LIFECYCLE.md',
    'docs/FE36-DEVICE-MESSAGES.md',
    'theos/OHCAppleVideoSink.h', 'theos/OHCAppleVideoSink.m', 'scripts/apple-video-sink-tests.m',
    'theos/OHCAppleSpeakerSink.h', 'theos/OHCAppleSpeakerSink.m', 'theos/OHCSpeakerPlaybackQueue.h',
    'scripts/apple-hisight-control-socket-tests.m',
    'theos/OHCAnnexB.h', 'scripts/hisight-annexb-tests.c',
    'scripts/hisight-outbound-socket-tests.c', 'scripts/nearby-receiver-windows-test.h',
    'docs/HISIGHT-CONTROL-MEDIA-LIFECYCLE.md',
    'docs/HISIGHT-VIDEO-DATA-PATH.md',
    'scripts/test-nearby-wifi-harness.py', 'scripts/test-nearby-wifi-listener.py',
    'theos/NearbySocketInterface.h', 'scripts/nearby-wifi-listener-test.c', 'docs/FE36-NEARBY-LISTENER-CORRECTION.md',
    'scripts/nearby-tcp-test-phone.py', 'docs/FE36-LIVE-TCP-CONTROL.md',
    'scripts/nearby-tcp-pump-test.c',
    'scripts/fe35-inbound-sim-probe-stubs.c', 'scripts/test-fe35-cli-smoke-simulator.sh',
    'scripts/fe35-control-bridge-test-stub.c', 'scripts/btstack-sigpipe-test.c',
    'scripts/test-btstack-probe.py', 'scripts/test-btstack-transport-socket.py',
    'scripts/test-session-owner-probe.py', 'scripts/check-scan-demo-archive.py',
    'scripts/scan-demo-dpkg-deb.sh',
    'scripts/test-fe35-cli-inbound-simulator.py', 'scripts/check-scan-ui.sh',
    'theos/mach-receipt-candidate/MachReceipt.c', 'theos/mach-receipt-candidate/MachReceipt.h',
    'theos/mach-receipt-candidate/OwnerSessionReply.c', 'theos/mach-receipt-candidate/OwnerSessionReply.h',
    'scripts/scan-ui-tests.m', 'scripts/test-scan-qr-cpu.py', 'scripts/build-crypto-backend.sh'):
    paths.add(Path(name))
for p in sorted(paths):
    print(hashlib.sha256(p.read_bytes()).hexdigest(), p.as_posix())
PY
}
source_manifest > artifacts/scan-owner/source-inputs.sha256
python3 scripts/test-owner-simulator-gate-order.py 2>&1 | tee artifacts/logs/owner-simulator-gate-order.log
python3 scripts/test-fe35-bridge-input-decoder.py 2>&1 | tee artifacts/logs/owner-fe35-v1-decoder.log
# Run the new bounded native gates before framework/SDK/UI/package work.
# These runners cannot invoke target fixed effects or issue deployment authority.
python3 scripts/test-owner-state-directory.py 2>&1 | tee artifacts/logs/owner-state-directory.log
python3 scripts/test-no-radio-once.py 2>&1 | tee artifacts/logs/owner-no-radio-grant.log
python3 scripts/test-no-radio-job-layout.py 2>&1 | tee artifacts/logs/owner-no-radio-job-layout.log
# Build from the current probe inputs only. No stage/package/install or job load.
(
  probe_dir="$(mktemp -d "$RUNNER_TEMP/openhc-no-radio-probe.XXXXXX")" &&
    cp theos/scan-no-radio-once/{Makefile,JobProbe.c} "$probe_dir/" &&
    make -C "$probe_dir" all THEOS="$THEOS" TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S
) 2>&1 | tee artifacts/logs/owner-no-radio-probe-build.log
python3 scripts/test-receiver-native-recovery.py 2>&1 | tee artifacts/logs/owner-native-recovery.log
python3 scripts/test-recovery-process-collector.py 2>&1 | tee artifacts/logs/owner-process-collector.log
python3 scripts/test-receiver-native-transaction.py 2>&1 | tee artifacts/logs/owner-native-transaction.log
python3 scripts/test-darwin-peer-code-probe.py 2>&1 | tee artifacts/logs/owner-darwin-peer-code-probe.log
python3 scripts/test-launch-preflight.py 2>&1 | tee artifacts/logs/owner-launch-preflight.log
python3 scripts/test-owner-original.py 2>&1 | tee artifacts/logs/owner-original-core.log
python3 scripts/prepare-scan-owner-crypto.py "$1" 2>&1 | tee artifacts/logs/owner-crypto-source.log
bash scripts/build-dmsdp-adapter.sh 2>&1 | tee artifacts/logs/owner-dmsdp-adapter.log
# Gradle tracks current inputs. NEVER copy an old framework from the ZIP.
# Full JVM validation belongs to focused-host; do not duplicate it on macOS.
python3 scripts/test-owner-dependency-resolution.py 2>&1 | tee artifacts/logs/owner-dependency-fixtures.log
# Only this resolution-only stage can retry an identified Maven Central 429.
# Every attempt and status is retained; compile/test below executes exactly once.
python3 scripts/resolve-owner-dependencies.py artifacts/logs/owner-dependencies
gradle :bridge:linkReleaseFrameworkIosArm64 \
  :bridge:linkReleaseFrameworkIosSimulatorArm64 :bridge:iosSimulatorArm64Test \
  --no-daemon --stacktrace 2>&1 | tee artifacts/logs/owner-current-frameworks.log
export OPENHC_BRIDGE_FRAMEWORK_DIR="$PWD/bridge/build/bin/iosArm64/releaseFramework"
# Preserve the actual current Kotlin/Native interface for initializer compatibility
# review; never substitute declarations or restore a historical framework header.
cp "$OPENHC_BRIDGE_FRAMEWORK_DIR/OpenHCBridge.framework/Headers/OpenHCBridge.h" artifacts/scan-owner/OpenHCBridge-current.h
python3 scripts/test-receiver-native-transaction.py --checked-config-custody artifacts/scan-owner/OpenHCBridge-current.h \
  2>&1 | tee artifacts/logs/owner-config-custody-host.log
python3 - <<'PY' 2>&1 | tee artifacts/logs/owner-nearby-config-export.log
from pathlib import Path
import re
header = Path('artifacts/scan-owner/OpenHCBridge-current.h').read_text()
match = re.search(r'@interface OHCBNearbyReceiverDeviceConfig\b.*?@end', header, re.S)
assert match, 'current generated NearbyReceiverDeviceConfig interface missing'
print(match.group(0))
methods = re.findall(r'-\s*\(instancetype\)\s*(initWithHost:.*?);', match.group(0), re.S)
expected = ['initWithHost', 'deviceId', 'bluetoothMac', 'localIp', 'phoneIp', 'display']
# Method attributes contain Swift argument labels, not Objective-C selector parts.
assert any(re.findall(r'\b(\w+)\s*:', method.split('__attribute__', 1)[0]) == expected for method in methods), 'current generated receiver initializer selector changed'
print('NEARBY_CONFIG_CURRENT_GENERATED_SELECTOR_OK=1')
PY
bash scripts/verify-apple-artifact.sh "$OPENHC_BRIDGE_FRAMEWORK_DIR/OpenHCBridge.framework" 2>&1 | tee artifacts/logs/owner-framework-audit.log
python3 scripts/test-scan-owner.py 2>&1 | tee artifacts/logs/owner-darwin-core.log
python3 scripts/test-receiver-candidate.py 2>&1 | tee artifacts/logs/owner-receiver-candidate.log
python3 scripts/test-receiver-convergence.py 2>&1 | tee artifacts/logs/owner-receiver-convergence.log
python3 scripts/test-scan-owner-process.py --output artifacts/scan-owner/process 2>&1 | tee artifacts/logs/owner-darwin-process.log
# Independent OpenSSL/NIST cross-checks run outside every timed CID fixture.
python3 scripts/test-peer-crypto.py -v 2>&1 | tee artifacts/logs/owner-peer-crypto.log
python3 scripts/test-fe36-negative-terminal.py 2>&1 | tee artifacts/logs/owner-fe36-negative-terminal.log
python3 scripts/test-fe36-wifi-diagnostics.py 2>&1 | tee artifacts/logs/owner-fe36-wifi-diagnostics.log
python3 scripts/test-fe36-cancellation-order.py 2>&1 | tee artifacts/logs/owner-fe36-cancellation-order.log
python3 scripts/test-fe36-case-matrix.py 2>&1 | tee artifacts/logs/owner-fe36-case-matrix.log
python3 scripts/test-fe35-cleanup-certainty.py 2>&1 | tee artifacts/logs/owner-fe35-cleanup-certainty.log
python3 scripts/test-fe36-auth-close-diagnostics.py 2>&1 | tee artifacts/logs/owner-fe36-auth-close-diagnostics.log
python3 scripts/test-nearby-wifi-harness.py 2>&1 | tee artifacts/logs/owner-nearby-wifi-harness.log
python3 scripts/test-nearby-wifi-listener.py 2>&1 | tee artifacts/logs/owner-nearby-wifi-listener.log
clang -std=c11 -Wall -Wextra -Werror scripts/nearby-wifi-listener-test.c -o "$RUNNER_TEMP/nearby-wifi-listener-test"
"$RUNNER_TEMP/nearby-wifi-listener-test" 2>&1 | tee artifacts/logs/owner-nearby-production-listener.log
clang -std=c11 -Wall -Wextra -Werror scripts/nearby-tcp-pump-test.c -o "$RUNNER_TEMP/nearby-tcp-pump-test"
"$RUNNER_TEMP/nearby-tcp-pump-test" 2>&1 | tee artifacts/logs/owner-nearby-production-tcp-pump.log
clang -std=c11 -Wall -Wextra -Werror scripts/nearby-receiver-sockets-test.c -o "$RUNNER_TEMP/nearby-receiver-sockets-test"
"$RUNNER_TEMP/nearby-receiver-sockets-test" 2>&1 | tee artifacts/logs/owner-nearby-receiver-sockets.log
clang -std=c11 -Wall -Wextra -Werror scripts/hisight-outbound-socket-tests.c -o "$RUNNER_TEMP/hisight-outbound-socket-test"
"$RUNNER_TEMP/hisight-outbound-socket-test" 2>&1 | tee artifacts/logs/owner-hisight-outbound-sockets.log
clang -std=c11 -Wall -Wextra -Werror scripts/hisight-annexb-tests.c -o "$RUNNER_TEMP/hisight-annexb-test"
"$RUNNER_TEMP/hisight-annexb-test" 2>&1 | tee artifacts/logs/owner-hisight-annexb.log
for suite in btstack-probe btstack-transport-socket session-owner-probe; do
  python3 "scripts/test-$suite.py" 2>&1 | tee "artifacts/logs/owner-darwin-$suite.log"
done
# Actual deployment branch (no test admission), both SDKs. No helper rebuild.
for sdk in iphoneos iphonesimulator; do
  minimum=-miphoneos-version-min=15.0; target=iosArm64
  if [[ "$sdk" == iphonesimulator ]]; then minimum=-mios-simulator-version-min=15.0; target=iosSimulatorArm64; fi
  {
  xcrun --sdk "$sdk" clang -dM -E -include sys/un.h -x c /dev/null > "artifacts/scan-owner/$sdk-peer-macros.txt"
  if grep -q '^#define LOCAL_PEERTOKEN ' "artifacts/scan-owner/$sdk-peer-macros.txt"; then
    echo "$sdk peer collector branch=kernel-evidence-only production-admission=deny-all"
  else
    echo "$sdk peer collector branch=unsupported-deny production-admission=deny-all"
  fi
  for source in ScanLocalControllerIdentity.c ScanOwner.c ScanOwnerPeer.c ScanLeaseProtocol.c ScanLeaseChannel.c ScanGuardProcess.c ScanBrokerProcess.c ScanLaunchCandidate.c ScanLaunchUnavailable.c ScanLaunchCandidateMain.c ScanVideoChannel.c ScanOwnerOriginal.c ScanOwnerOriginalUnavailable.c ScanLeaseOriginal.c ScanNativeLease.c; do
    xcrun --sdk "$sdk" clang -arch arm64 "$minimum" -std=c11 -Wall -Wextra -Werror \
      -c "theos/scan-owner/$source" -o "$RUNNER_TEMP/$sdk-$source.o"
  done
  for source in ScanOwnerRuntime.m ScanOwnerForeground.m ScanProcessLeaseAdapter.m OHCForegroundVideoPipe.m ScanOwnerConfiguration.m ScanOwnerIdentityConfiguration.m ScanOwnerKeychainIdentity.m ScanOwnerKeychainConfiguration.m ScanOwnerProtectedTrust.m ScanOwnerConfigurationUnavailable.m ScanOwnerAssembly.m ScanOwnerCandidateMain.m ../fe35-control-bridge.m ../OHCAppleSpeakerSink.m ../OHCAppleVideoSink.m; do
    xcrun --sdk "$sdk" clang -arch arm64 "$minimum" -Wall -Wextra -Werror -fobjc-arc \
      -F"$PWD/bridge/build/bin/$target/releaseFramework" \
      -c "theos/scan-owner/$source" -o "$RUNNER_TEMP/$sdk-$(basename "$source").o"
  done
  xcrun --sdk "$sdk" clang -arch arm64 "$minimum" -std=c11 -Wall -Wextra -Werror \
    -c theos/btstack-probe.c -o "$RUNNER_TEMP/$sdk-native-probe.o"
  } 2>&1 | tee "artifacts/logs/owner-$sdk-deployment-compile.log"
  if [[ "$sdk" == iphoneos ]]; then
    xcrun --sdk "$sdk" clang -arch arm64 "$minimum" -std=c11 -Wall -Wextra -Werror \
      scripts/scan-local-controller-source-probe.c theos/scan-owner/ScanLocalControllerIdentity.c \
      -framework CoreFoundation -o artifacts/scan-owner/scan-local-controller-source-probe
    (cd artifacts/scan-owner && shasum -a 256 scan-local-controller-source-probe > LOCAL-CONTROLLER-PROBE.sha256)
  fi
  # Compile/link existing UI + independent video + integrated control/socket/VT against this
  # run's generated framework before any FE35 Simulator launch can fail.
  bash scripts/check-scan-ui.sh --compile-only "$sdk" 2>&1 | tee "artifacts/logs/owner-$sdk-video-carrier-preflight.log"
done
# Link/sign the actual designated executable chain separately, always with the
# unavailable deployment issuers. No test authority, install, job or execution.
{
make -C theos/scan-owner-candidate package FINALPACKAGE=1 THEOS="$THEOS" TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S
candidate="$(find theos/scan-owner-candidate/packages -name '*.deb' -print -quit)"
python3 scripts/check-scan-owner-package.py --candidate "$candidate"
mkdir -p artifacts/scan-owner/denied-candidate-package
cp "$candidate" artifacts/scan-owner/denied-candidate-package/
dpkg-deb -x "$candidate" "$RUNNER_TEMP/owner-denied-candidate-package"
for name in openhc-scan-owner openhc-native-guard openhc-native-launcher; do
  binary="$RUNNER_TEMP/owner-denied-candidate-package/var/jb/usr/libexec/openhc-owner-candidate/$name"
  lipo "$binary" -verify_arch arm64
  ldid -h "$binary" 2>&1 | grep CodeDirectory
  otool -L "$binary"
  shasum -a 256 "$binary"
done
} 2>&1 | tee artifacts/logs/owner-denied-candidate-package.log
# Run the iPad UI/ACK regression on its own Simulator before the FE35 matrix,
# which uses an iPhone Simulator. A UI failure stops here; no later Simulator
# control occurs with unknown UI isolation. FE35 remains a fatal required gate.
# CPU golden/3 system decoders, UIKit, integrated control/socket/VT13 and App DEB; no helper.
bash scripts/check-scan-ui.sh 2>&1 | tee artifacts/logs/owner-ui-app.log
# Original 3 FE35 + 8 scan cases retained, plus 11 real owner/native/common cases.
# Only daemon/admission/lease effects are synthetic. Unsafe FE35 isolation stops its own matrix.
bash scripts/test-fe35-cli-smoke-simulator.sh 2>&1 | tee artifacts/logs/owner-fe35-common-simulator.log
# Build-only inert components: no enabled launch job, no helper replacement.
{
make -C theos/scan-owner package FINALPACKAGE=1 THEOS="$THEOS" TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S
package="$(find theos/scan-owner/packages -name '*.deb' -print -quit)"
python3 scripts/check-scan-owner-package.py "$package"
mkdir -p artifacts/scan-owner/inert-package
cp "$package" artifacts/scan-owner/inert-package/
dpkg-deb -c "$package"
dpkg-deb -x "$package" "$RUNNER_TEMP/owner-inert-package"
for name in broker guard preflight; do
  binary="$RUNNER_TEMP/owner-inert-package/var/jb/usr/libexec/openhc-owner-inert/openhc-scan-$name"
  lipo "$binary" -verify_arch arm64
  ldid -h "$binary" 2>&1 | grep CodeDirectory
  otool -L "$binary"
  shasum -a 256 "$binary"
done
} 2>&1 | tee artifacts/logs/owner-inert-package.log
source_manifest > "$RUNNER_TEMP/owner-source-inputs-after.sha256"
cmp artifacts/scan-owner/source-inputs.sha256 "$RUNNER_TEMP/owner-source-inputs-after.sha256"
shasum -a 256 artifacts/scan-owner/source-inputs.sha256 >> artifacts/scan-owner/BUILD.txt
echo SCAN_OWNER_COMBINED_APPLE_OK_NOT_DEVICE_ACCEPTANCE
