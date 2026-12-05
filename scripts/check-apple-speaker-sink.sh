#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${1:?usage: bash scripts/check-apple-speaker-sink.sh BOOTED_SIMULATOR_UDID [OUTPUT_DIR]}"
udid=$1
out=${2:-$(mktemp -d)}
mkdir -p "$out"
out=$(cd "$out" && pwd)
app="$out/SpeakerSinkFixture.app"
bundle=io.github.gcbond.openhc.speakersinkfixture
mkdir -p "$app"
cat > "$app/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>io.github.gcbond.openhc.speakersinkfixture</string>
<key>CFBundleExecutable</key><string>SpeakerSinkFixture</string>
<key>CFBundleName</key><string>SpeakerSinkFixture</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>MinimumOSVersion</key><string>15.0</string>
<key>CFBundleSupportedPlatforms</key><array><string>iPhoneSimulator</string></array>
<key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array>
</dict></plist>
PLIST
xcrun --sdk iphonesimulator clang -arch "$(uname -m)" -isysroot "$(xcrun --sdk iphonesimulator --show-sdk-path)" \
    -mios-simulator-version-min=15.0 -std=c11 -fobjc-arc -Wall -Wextra -Werror \
    -framework UIKit -framework AVFoundation -framework AudioToolbox \
    theos/OHCAppleSpeakerSink.m scripts/apple-speaker-sink-tests.m -o "$app/SpeakerSinkFixture"
codesign --force --sign - "$app"
stdout_log="$out/stdout.log"
stderr_log="$out/stderr.log"
: > "$stdout_log"
: > "$stderr_log"
echo "Speaker fixture artifacts: $out"
xcrun simctl install "$udid" "$app"
trap 'xcrun simctl terminate "$udid" "$bundle" >/dev/null 2>&1 || true' EXIT
xcrun simctl launch --terminate-running-process --stdout="$stdout_log" --stderr="$stderr_log" "$udid" "$bundle"
for ((attempt=0; attempt<30; attempt++)); do
    if rg -qx SPEAKER_APPLE_RENDER_OK "$stdout_log"; then cat "$stdout_log"; exit 0; fi
    if rg -q SPEAKER_APPLE_RENDER_FAILED "$stderr_log"; then break; fi
    sleep 1
done
cat "$stdout_log" "$stderr_log" >&2
exit 1
