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

## Timed retest on 19H422

Build and audit the updated DEB with the commands above. The app bundle build
number is `2`. Use the new archive digest to identify the retest build. Before
registration, verify the previous candidate is absent, review the shared app
and helper baseline, launch this candidate from SpringBoard, and confirm UID
501 through the existing USB session. The evidence directory below must be
absent. Ensure that no other operator will register or start the candidate
label during the measurement.

In the authorized USB management session, pass the reviewed script to the
device `zsh` at its verified path. The script registers only the candidate job.
It verifies the absence of that label, starts the 90-second watchdog, and checks
that both the watchdog shell and its sleep process are alive before bootstrap.
Keep the management session open. The cutoff starts at watchdog arming, before
registration. The recorded begin and end timestamps bracket the actual service
registration and removal. If bootout fails, resolve the exact candidate label
through the same USB session and verify absence before removing any files.

```sh
/bin/zsh /path/to/reviewed/observe-rendezvous-window.zsh
```

Wait for `BOOTSTRAP_END rc=0` and a successful `PRINT_END` with the expected
program and service. Record the first `runs` count and state. Tap **Start
Receiver** once, early enough to capture post-click samples before cutoff.
Capture `click=`, `rpc=...`, and the full lookup result immediately. These
numbers and the USB markers are device Unix seconds. Use strictly interior
seconds for conclusions. A timestamp equal to a boundary is ambiguous at this
resolution. Discard comparisons if the device clock changes or any UI timestamp is negative. The app's
original ten-second deadline still uses the monotonic clock.

| Evidence | Interpretation |
| --- | --- |
| RPC completes before `BOOTSTRAP_BEGIN` or starts after verified `BOOTOUT_END` | Lookup outside the registration window. Record a fresh attempt after cleanup as an outside-window control. |
| Click and RPC bracket inside the confirmed window, lookup fails, full post-RPC `launchctl print` shows `runs = 0`, stderr empty | Lookup failed during registration and launchd recorded no responder run through that sample. |
| Lookup succeeds, responder stderr records `check-in` with nonzero `kr` or `receive=0` | Lookup returned a send right and the separately observed responder failed check-in. Capture the entry, PID and launchd exit state. |
| `runs` increases and the responder has exited, but stderr lacks a check-in result | Record the run and exit status. The check-in outcome remains unresolved. |
| Lookup succeeds and launchd still reports zero runs | Record lookup-only success. Because this app sends no Mach request, check-in may require a separate, timestamped operator start of the same registered job after the lookup-only samples are captured. Keep those observations separate. |

Archive `baseline`, `armed`, `window.log`, `watchdog.log`, `responder.stderr`
and the UI result. The fixed `StandardErrorPath` is the only job log leaf.
The script precreates it inside the root-owned evidence directory and grants
write access to UID 501 on that leaf. Use it for diagnostic events and correlate
with launchd's independently sampled `runs`, state and last exit status.
After the window, confirm the script has returned, successful bootout is
recorded, and the label and process are absent. Then use the existing candidate
rollback card. After archiving the evidence, delete only the seven known leaves
`baseline`, `armed`, `window.log`, `watchdog.log`, `responder.stderr`, `cutoff`,
`finished`, and remove the now-empty `/private/var/tmp/openhc-mach-port-window`
directory. A verified post-removal lookup supplies the outside-window control.
