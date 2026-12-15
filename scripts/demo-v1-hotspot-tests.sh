#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -f "$work/demo-hotspot" "$work/demo-owner-runloop" "$work/demo-radio"; rmdir "$work"' EXIT
# Exercise the production store against a deterministic SecItem double, never the host Keychain.
xcrun --sdk macosx clang -fobjc-arc -Wall -Wextra -Werror -I"$root/theos/demo-v1" \
    -DSecItemAdd=demo_fixture_add -DSecItemUpdate=demo_fixture_update \
    -DSecItemCopyMatching=demo_fixture_copy -DSecItemDelete=demo_fixture_delete \
    "$root/theos/demo-v1/DemoHotspotSettings.m" "$root/scripts/demo-v1-hotspot-tests.m" \
    -framework Foundation -framework Security -o "$work/demo-hotspot"
"$work/demo-hotspot"
printf 'demo-v1 hotspot storage fixture: OK\n'

xcrun --sdk macosx clang -fobjc-arc -Wall -Wextra -Werror -I"$root/theos/demo-local" \
    "$root/scripts/demo-owner-runloop-tests.m" -framework CoreFoundation -o "$work/demo-owner-runloop"
# Bound each fresh process even if its event pump stalls.
python3 -c '
import subprocess
import sys

for scenario in ("legacy", "granted", "granted-no-source"):
    try:
        result = subprocess.run([sys.argv[1], scenario], timeout=10,
                                check=True, stdout=subprocess.PIPE, text=True)
    except subprocess.TimeoutExpired:
        sys.exit(f"demo-owner run loop {scenario} timed out")
    except subprocess.CalledProcessError as error:
        sys.exit(f"demo-owner run loop {scenario} failed (status {error.returncode})")
    expected = f"demo-owner run loop {scenario}: OK"
    if result.stdout.splitlines() != [expected]:
        sys.exit(f"demo-owner run loop {scenario} missing completion marker")
    print(expected, flush=True)
' "$work/demo-owner-runloop"

# Exercise the ordinary Demo radio decision with synthetic ioctl replies.
xcrun --sdk macosx clang -std=c11 -Wall -Wextra -Werror \
    -DOHC_HOTSPOT_RADIO_TEST -DOHC_DEMO_LOCAL_OWNER \
    "$root/theos/scan-owner/ScanHotspotRadio.c" "$root/scripts/scan-hotspot-radio-tests.c" -o "$work/demo-radio"
"$work/demo-radio"
