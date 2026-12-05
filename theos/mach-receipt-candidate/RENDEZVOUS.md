# Mach port delivery preflight on iPad

This candidate tests the named service `com.gcbond.openhc.mach-receipt-preflight` on iPad5,1 build `19H422`. The real `Start Receiver` action queries the service from the SpringBoard app. The independent responder checks in as `mobile` and rejects every message. A successful lookup establishes that launchd returned a send right. Sender identity and receipt authorization remain separate acceptance gates.

The iPhoneOS 15.2 SDK export list in `usr/lib/libSystem.B.tbd` lists both `_bootstrap_check_in` and `_bootstrap_look_up`. The iPhoneOS 18.5 SDK lists them in `usr/lib/system/libxpc.tbd`. Neither inspected SDK mirror contained `usr/include/servers/bootstrap.h`. This candidate declares only those two functions with the signatures from Apple's launchd source and links through libSystem. The build checks the selected SDK exports and requires actual link success. The rootless layout and entitlement-free `ldid -S -Cadhoc` follow the existing local iPad candidate. The Apple link, signature audit, and target lookup and check-in results for this candidate are pending.

## Build and audit on the Apple host

```bash
set -euo pipefail
export CANDIDATE_LDID="$(brew --prefix ldid-procursus)/bin/ldid"
out=$(mktemp -d)
base=theos/mach-receipt-candidate
bash "$base/build-rendezvous.sh" "$out/build" 2>&1 | tee "$out/build.log"
deb="$out/build/com.gcbond.openhc-mach-port-test_0.1.0_iphoneos-arm64.deb"
bash "$base/audit-rendezvous.sh" "$deb" "$out/audit" 2>&1 | tee "$out/audit.log"
shasum -a 256 "$deb"
```

The audit checks both archive trees and the exact control fields and plist scope. It checks the executable architecture, iOS 15.0 minimum, system library allowlist, bootstrap symbol separation, ad-hoc signatures and empty entitlements. The app excludes MachReceipt and has no request send path. The signed responder reuses the serial receive loop with an unconditional reject policy. The package stores its job plist under `/var/jb/usr/share/openhc-mach-port-test`, where installation leaves registration to the operator. It uses `RunAtLoad=false` and `KeepAlive=false`. Demand activation may still occur on lookup after registration. Review the signed source and archive together.

## Target preflight card for the Run owner

1. Before approval of the device step, record the source SHA, archive SHA-256 and package audit, then check the target is `19H422`. Record the current app, Showcase and PING helper state and confirm the package, app bundle ID, executable path, plist path, system label and service name are unoccupied. Treat an ambiguous collision check as a stop condition. Review pending package triggers before any install action.
2. In a 90-second operator window after manual registration, use the existing authorized system-domain management path for the single audited plist. Verify the exact program and UID 501 of the distinct responder. Look for `check-in kr=0 receive=1 uid=501` under the exact candidate label. Preserve the numeric return and receive flag on failure. The responder's 60-second monotonic timer begins at provider entry and bounds its receive loop. A stalled check-in still requires operator rollback at the external window limit.
3. Launch **OpenHC Port TEST** from SpringBoard and independently confirm UID 501. Tap Start. Capture `Lookup returned a send right (uid=501)`, `Lookup failed (kr=..., uid=501)` or the specific local failure. A name lookup may return a right before the responder checks in. Record both outcomes against the same registration window. Stop or Home releases the attempt's reference. An active lookup expires after ten seconds and a late result is discarded. The app displays no receipt.
4. Revoke the exact registration while the app holds a send right, with enough time left before attempt expiry. Record `Lookup send right revoked` if Mach reports loss of that right. After rollback of the registration, start a fresh lookup and record its exact result. A responder exit can leave launchd ownership of the name while the job is still registered. An observed right surviving exit should be recorded separately from failure to revoke the registration.
5. At cutoff, quit the candidate app, remove only the reviewed registration under the candidate system label, and remove only `com.gcbond.openhc-mach-port-test`. Verify the candidate label, process, paths and bundle registration are gone and compare the shared App, Showcase and PING state with baseline. Stop on lookup or check-in failure that would require wider entitlements, sandbox rules or trust. If linking the fixed exports or signing with the existing configuration fails, preserve that output. The smallest remaining alternative is a platform-supported handoff of paired rights with the existing signing policy, once a concrete interface has been identified.
