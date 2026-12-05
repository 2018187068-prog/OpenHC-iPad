# Mach port delivery preflight on iPad

This candidate tests the named service `com.gcbond.openhc.mach-receipt-preflight` on iPad5,1 build `19H422`. The real `Start Receiver` action queries the service from the SpringBoard app. The independent responder checks in as `mobile` and rejects every message. A successful lookup establishes that launchd returned a send right. Sender identity and receipt authorization remain separate acceptance gates.

The iPhoneOS 15.2 SDK export list in `usr/lib/libSystem.B.tbd` lists both `_bootstrap_check_in` and `_bootstrap_look_up`. The iPhoneOS 18.5 SDK lists them in `usr/lib/system/libxpc.tbd`. Neither inspected SDK mirror contained `usr/include/servers/bootstrap.h`. This candidate declares only those two functions with the signatures from Apple's launchd source and links through libSystem. The build checks the selected SDK exports and requires actual link success. The rootless layout and entitlement-free `ldid -S -Cadhoc` follow the existing local iPad candidate. The `c54f5ec` archive passed the Apple link and signature audit in run `47484792757`. The responder diagnostic below requires a new Apple build and audit.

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

## Responder entry retest on 19H422

The `c54f5ec` archive SHA-256 is `b00b79f719300ecaa27ca13bb8af853de2bea3aa33cc7f9eb06a08333ab81920`.
Its signed responder has SHA-256 `f5f747224f246509009b89cb46eb20cf5e2103c6b8f36092908ce324dfc1cf78`.
The executable's `LC_MAIN` points to `_main`, which directly calls the linked
`OHCProvideReceiptResponderEndpoint`. The executable imports `_bootstrap_check_in`.
For that source, a provider returning false maps to `EX_UNAVAILABLE` and
`EX_CONFIG` is reserved for endpoint validation in `main`. Package inspection
establishes that compiled control flow. The field record establishes a successful
kickstart, `runs=1`, exit 78 and an empty stderr leaf. Entry into `main` and the
actual check-in result remain unresolved. The UIKit lookup already returned a
send right during a separate registration with `runs=0`.

The running PING job establishes a working system-domain rootless executable
path with an entitlement-free binary, explicit `UserName=root` and no
`StandardErrorPath`. That baseline has different credentials and activation
settings. The old candidate used a root-owned `0711` directory and a UID 501
write-only leaf. Those mode bits allowed directory traversal and write-only
open by `mobile`. The field evidence does not establish how launchd opened or
attached fd 2, or whether it received a write. The revised candidate removes
the log path from both the job and the window script and reports its stages
through process exit status. This leaves the original stderr failure unresolved.

1. Build and audit the new DEB using the commands above. Record source SHA,
   DEB SHA-256 and signature audit. Verify the target is `19H422`, the previous
   candidate is absent, and no other operator owns the candidate label. Record
   the shared App, Showcase and PING baseline. Use the new archive digest to
   identify the package since its Debian version is unchanged.
2. Use the reviewed `observe-rendezvous-window.zsh` through the authorized USB
   management session. The script checks label absence, arms the independent
   90-second bootout timer before registration, and samples full `launchctl
   print` output. Wait for `BOOTSTRAP_END rc=0` and a successful first sample
   with the audited program and `runs=0`. In a second session, manually
   kickstart the exact `system/com.gcbond.openhc.mach-receipt-preflight` job
   once, promptly after registration. Record the device epoch and result.
   Keep the UIKit app closed for this retest.
3. Capture `runs`, `state`, PID if present, and `last exit code` from the same
   instance before bootout. Allow up to 60 seconds from responder entry for
   its receive loop to finish. Correlate the status with the single manual
   start and the audited responder bytes.

| Exit status | What the audited responder reached |
| --- | --- |
| 40 | Entered `main`. Signal handler setup failed before check-in. |
| 41 | Entered `main`. Real or effective UID was other than 501. |
| 42 | Entered `main`. The initial monotonic clock read failed. |
| 43 | `bootstrap_check_in` returned a failure. |
| 44 | `bootstrap_check_in` returned success. The returned name failed receive-right validation. |
| 45 | `bootstrap_check_in` returned a valid receive right. The reject-only loop ended and the process released the right. |
| 46 | Initial check-in and right validation succeeded. The subsequent endpoint validation, receive loop or cleanup failed. |

A different status, signal, or absence of a terminal sample is inconclusive.
For `runs=1` without one of the listed statuses, capture the launchd state and
any launch reason available in the same session. A run count alone does not
establish entry into `main`. Status 43 establishes the returned RPC outcome.
The raw bootstrap error number is unavailable in this exit-status-only build.

At cutoff, verify `BOOTOUT_END rc=0` and the expected missing-service response
from `POST_BOOTOUT_PRINT_END`. If bootout fails, resolve only this label and
verify its absence before removing files. Remove only
`com.gcbond.openhc-mach-port-test` and verify the candidate label, process,
paths and app registration are gone. Archive `baseline`, `armed`, `window.log`,
`watchdog.log`, `cutoff` and `finished`, then remove those six files and the
empty `/private/var/tmp/openhc-mach-port-window` directory. Compare the shared
App, Showcase and PING with baseline.
