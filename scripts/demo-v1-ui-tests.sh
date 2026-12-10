#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -f "$work/demo-ui" "$work/demo-ui.exe" "$work/demo-ui.pdb"; rmdir "$work"' EXIT
cc=${CC:-cc}
"$cc" -std=gnu11 -Wall -Wextra -Werror -pthread -I"$root/theos/demo-v1" \
    "$root/scripts/demo-v1-ui-tests.c" -o "$work/demo-ui"
"$work/demo-ui"
