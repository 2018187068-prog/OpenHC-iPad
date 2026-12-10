#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -f "$work/lifecycle" "$work/ipc" "$work/guard" "$work/launcher" "$work/network" "$work/hotspot" "$work/hotspot-recovery"; rmdir "$work"' EXIT
cc=${CC:-cc}
"$cc" -std=c11 -Wall -Wextra -Werror -I"$root/theos/demo-local" \
    "$root/scripts/demo-v1-network-input-tests.c" -o "$work/network"
"$work/network"
"$cc" -std=c11 -Wall -Wextra -Werror "$root/scripts/scan-hotspot-lifecycle-tests.c" \
    "$root/theos/scan-owner/ScanHotspotLifecycle.c" -o "$work/hotspot"
"$work/hotspot"
"$cc" -std=c11 -Wall -Wextra -Werror -I"$root/theos/demo-local" \
    "$root/scripts/demo-hotspot-recovery-tests.c" "$root/theos/demo-local/DemoHotspotRecovery.c" \
    "$root/theos/scan-owner/ScanHotspotLifecycle.c" -o "$work/hotspot-recovery"
"$work/hotspot-recovery"
"$cc" -std=c11 -Wall -Wextra -Werror -I"$root/theos/demo-local" \
    "$root/scripts/demo-local-lifecycle-tests.c" "$root/theos/demo-local/DemoLifecycle.c" -o "$work/lifecycle"
"$work/lifecycle"
"$cc" -std=gnu11 -Wall -Wextra -Werror -I"$root/theos/demo-local" \
    "$root/scripts/demo-local-ipc-tests.c" "$root/theos/demo-local/DemoDarwin.c" -o "$work/ipc"
"$work/ipc"
"$cc" -std=gnu11 -Wall -Wextra -Werror -I"$root/theos/demo-local" \
    "$root/scripts/demo-local-launcher-tests.c" "$root/theos/demo-local/DemoDarwin.c" -ldl -o "$work/launcher"
"$work/launcher"
"$cc" -std=gnu11 -Wall -Wextra -Werror -I"$root/theos/demo-local" \
    "$root/scripts/demo-local-guard-tests.c" "$root/theos/demo-local/DemoDarwin.c" \
    "$root/theos/demo-local/DemoLifecycle.c" "$root/theos/demo-local/DemoHotspotRecovery.c" \
    "$root/theos/scan-owner/ScanHotspotLifecycle.c" -ldl -o "$work/guard"
"$work/guard" "$work" "$@"
