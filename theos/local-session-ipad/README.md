# OpenHC Local iPad (TEST ONLY)

This app tests the missing **on-device install and SpringBoard launch** path for
an in-process UIKit session. The actual shared `OHCReceiverController` wires the
Start Receiver and Stop Receiver buttons. Its private `OHCLocalSessionService`
starts only after a foreground tap, uses the same attempt fence as the isolated
Simulator app, and expires ten seconds after issuance. Resigning active cancels
immediately; returning foreground never starts a request. There is no external
request entry, persistent grant, or process outside the app. This is not evidence
of caller identity, trusted FD, Guard, FE35/FE36, radio recovery, or phone pairing.

| | Identity |
|---|---|
| Candidate DEB and bundle ID | `com.gcbond.openhc-local-session-ipad` |
| Candidate SpringBoard display name | `OpenHC LOCAL TEST` (in-app `OpenHC Local iPad · TEST ONLY`) |
| Candidate app / versions | `OpenHCLocalSessionIPad.app`; DEB and marketing `0.1.0`, build `1` |
| Simulator-only bundle ID (not this DEB) | `com.gcbond.openhc-local-session-candidate` |
| Production package (not this app) | `com.gcbond.openhc-scan-probe` |

## Reproducible gate (no install)

From the repo root on a clean Apple build checkout with Xcode's iPhoneOS SDK,
Theos and its dependencies, `dpkg`, and procursus `ldid` available. Use only the
`package` target, not an install target. The output directory is new and separate
from production and Simulator artifacts. Keep build and audit logs and the digest
alongside the one audited DEB. If anything fails, do not hand the package off for
installation.

```bash
set -euo pipefail
: "${THEOS:?Set the path to the reviewed Theos checkout}"
export CANDIDATE_LDID="$(brew --prefix ldid-procursus)/bin/ldid"
test -x "$CANDIDATE_LDID"
out=$(mktemp -d "${TMPDIR:-/tmp}/openhc-local-ipad.XXXXXXXX")
mkdir "$out/staging" "$out/release"
python3 scripts/test-local-session-ipad.py
{
  git rev-parse HEAD
  git -C "$THEOS" rev-parse HEAD
  xcrun --sdk iphoneos --show-sdk-version
  brew list --versions ldid-procursus dpkg
  make -C theos/local-session-ipad clean THEOS="$THEOS"
  make -C theos/local-session-ipad package FINALPACKAGE=1 THEOS="$THEOS" \
    THEOS_PACKAGE_DIR="$out/staging" \
    TARGET_CODESIGN="$CANDIDATE_LDID" TARGET_CODESIGN_FLAGS='-S -Cadhoc'
} 2>&1 | tee "$out/release/build.log"
name=com.gcbond.openhc-local-session-ipad_0.1.0_iphoneos-arm64.deb
set -- "$out/staging/"*.deb
[[ $# == 1 && "$1" == "$out/staging/$name" && -f "$1" ]]
bash scripts/check-local-session-ipad-apple.sh "$1" 2>&1 | tee "$out/release/audit.log"
cp "$1" "$out/release/$name"
(cd "$out/release" && shasum -a 256 "$name") | tee "$out/release/DEB.sha256"
printf 'Audited candidate: %s\n' "$out/release/$name"
```

Hard gates: the candidate define is mutually exclusive with the existing
Simulator candidate and forbidden in Simulator/Catalyst/non-arm64 builds. Only
the app and the two shared implementation files participate. Production owner,
QR, and dynamic hotspot lookup are excluded **at compilation**; the production
makefile and Simulator fixture/packing path remain unchanged. Rootless placement
uses the `/var/jb` package prefix, **not** rootless module linker search paths.
The archive audit requires normalized 0/0 ownership, exact `/var/jb/Applications`
payload and modes, and exact app identity with no external request registration,
background modes, helper, daemon, maintainer scripts, replacement/conflict fields,
or leaf outside the candidate app. The device executable must be thin arm64 iOS
15.0, link only allowlisted public system libraries with no runtime search-path
injection or known forbidden references, and have an intact ad-hoc signature
with no entitlements. The binary scan is a regression check, not a substitute
for reviewing the compiled source list and the shared controller's device branch.

## Coordinator preflight card (prospective; not run)

1. Record the actual iPadOS version, reviewed source SHA, archive SHA-256 and
   package/app/bundle versions. Check the exact candidate package/path is not
   already owned by another package and there is no candidate identity conflict.
   Leave the existing App, Showcase, helper and Bluetooth untouched. Install
   only the audited candidate through the already approved rootless package
   path. Open its distinct **OpenHC LOCAL TEST** icon from SpringBoard. Missing
   icon, registration failure or launch failure is a failed gate: no SSH launch,
   respring, ad-hoc trust changes, entitlement edits, or registration workaround
   as a substitute for success.
2. **Fresh launch:** `Local session idle`, Start enabled once active, Stop
   disabled; wait at idle and confirm nothing starts. **Tap Start:** opening
   may be brief; see `Local session active`, Start disabled, Stop enabled.
   No QR, PIN, network or wireless operation. On a separate attempt left active,
   `Local session expired` and Start re-enabled after the original ten seconds.
3. **Stop:** before expiry, tap Stop; see `Local session stopped`, Start enabled
   and Stop disabled. Wait past the cancelled request's expiry and check no stale
   callback overwrites the status; a new tap may start again.
4. **Home:** before expiry, send the active app home. Reopen via the icon; see
   `Local session ended in background`, no active session, Start enabled and
   Stop disabled. Wait past the old deadline; no stale update or auto-resume.
5. **Force quit and relaunch:** start again, enter the app switcher, swipe away
   only the candidate, then launch again from the icon. Expect fresh `Local
   session idle`, no resumed session or deferred callback; a new Start works.
   The app switcher can itself deliver inactivity before the process exits; this
   confirms no persisted/restarted state, not that iOS called `dealloc` on kill.
6. **Rollback:** close the candidate and use the same approved package manager to
   remove **only** `com.gcbond.openhc-local-session-ipad` (equivalent package
   removal: `dpkg -r com.gcbond.openhc-local-session-ipad`). Confirm the candidate
   package/icon is absent and installed production/Showcase are untouched. If
   normal registration/removal does not behave as expected, record the discrepancy
   rather than changing shared system state.

Host tests exercise actual preprocessing with stand-in SDK headers and synthetic
archive mutations only. The prior Simulator result is not a substitute for the
Apple build, archive/signature verification, or target card.
