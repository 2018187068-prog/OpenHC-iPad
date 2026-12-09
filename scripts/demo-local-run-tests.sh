#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -f "$work/lifecycle" "$work/ipc"; rmdir "$work"' EXIT
cc=${CC:-cc}
"$cc" -std=c11 -Wall -Wextra -Werror -I"$root/theos/demo-local" \
    "$root/scripts/demo-local-lifecycle-tests.c" "$root/theos/demo-local/DemoLifecycle.c" -o "$work/lifecycle"
"$work/lifecycle"
"$cc" -std=gnu11 -Wall -Wextra -Werror -I"$root/theos/demo-local" \
    "$root/scripts/demo-local-ipc-tests.c" "$root/theos/demo-local/DemoDarwin.c" -o "$work/ipc"
"$work/ipc"
