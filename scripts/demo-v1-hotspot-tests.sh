#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -f "$work/demo-hotspot"; rmdir "$work"' EXIT
# Exercise the production store against a deterministic SecItem double, never the host Keychain.
xcrun --sdk macosx clang -fobjc-arc -Wall -Wextra -Werror -I"$root/theos/demo-v1" \
    -DSecItemAdd=demo_fixture_add -DSecItemUpdate=demo_fixture_update \
    -DSecItemCopyMatching=demo_fixture_copy -DSecItemDelete=demo_fixture_delete \
    "$root/theos/demo-v1/DemoHotspotSettings.m" "$root/scripts/demo-v1-hotspot-tests.m" \
    -framework Foundation -framework Security -o "$work/demo-hotspot"
"$work/demo-hotspot"
printf 'demo-v1 hotspot storage fixture: OK\n'
