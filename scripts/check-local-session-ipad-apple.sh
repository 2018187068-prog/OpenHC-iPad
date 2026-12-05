#!/bin/bash
# Audit one already built DEB, using Apple's signature verifier as the final gate.
set -euo pipefail
[[ $# == 1 ]] || { echo "usage: $0 CANDIDATE.deb" >&2; exit 2; }
: "${CANDIDATE_LDID:?Set CANDIDATE_LDID to the absolute path of ldid-procursus}"
[[ "$CANDIDATE_LDID" == /* && -x "$CANDIDATE_LDID" && $(uname -s) == Darwin ]]
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/openhc-ipad-audit.XXXXXXXX")
trap 'rm -f "$tmp"/OpenHCLocalSessionIPad "$tmp"/ldid-entitlements "$tmp"/codesign-entitlements; rmdir "$tmp"' EXIT
binary="$tmp/OpenHCLocalSessionIPad"
python3 "$root/scripts/check-local-session-ipad-archive.py" "$1" --binary-out "$binary"
dpkg-deb --info "$1"
dpkg-deb --contents "$1"
xcrun otool -L "$binary"
metadata=$("$CANDIDATE_LDID" -h "$binary" 2>&1)
printf '%s\n' "$metadata"
grep -F 'CodeDirectory' <<< "$metadata"
grep -F 'flags=0x2(adhoc)' <<< "$metadata"
identifier=$(sed -n 's/^Identifier=//p' <<< "$metadata")
[[ "$identifier" =~ ^OpenHCLocalSessionIPad\.[[:alnum:]]+\.unsigned$ ]]
metadata=$(codesign --display --verbose=4 "$binary" 2>&1)
printf '%s\n' "$metadata"
grep -Fx 'Signature=adhoc' <<< "$metadata"
codesign --verify --strict --test-requirement "=identifier \"$identifier\"" "$binary"
"$CANDIDATE_LDID" -e "$binary" > "$tmp/ldid-entitlements"
codesign --display --entitlements - "$binary" > "$tmp/codesign-entitlements"
[[ ! -s "$tmp/ldid-entitlements" && ! -s "$tmp/codesign-entitlements" ]]
echo 'LOCAL_SESSION_IPAD_APPLE_SIGNATURE_OK (no entitlements; not device launch evidence)'
