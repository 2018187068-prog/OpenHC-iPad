# Receipt negatives and late-cancellation card — 19H422

The `0.2.0` positive on 19H422 is complete: the real SpringBoard Start showed `Authenticated Mach request observed (diagnostic only)` and the independently watched job showed `runs=1`, exit **50** in the same window. The package was removed. Do not repeat lookup or check-in as stand-alone tests. The controls below use the exact original signed pin policy; they are not admissible packages and do not establish FE35 authority.

## Produce and independently audit the two controls (Apple host only)

Start from the audited CI `47489091412` DEB (SHA-256 `674cd736f6213888f6126fff4779a93e527c50ffeef4c642f3df2071ca88a120`). The build changes only one role's embedded signature, with a different same-length signing identifier. It copies the original DEB control stream and every other payload byte unchanged. The audit compares all Mach-O bytes before the embedded signature, all other payload bytes, the job and metadata, and the complete original signed policy. It checks the changed role's strict signature, different unpinned CDHash and empty entitlements, and independently verifies the original policy with the pinned release public key. If the signer changes any byte outside the signature or changes the signature allocation, stop; do not relax the gate. Use the same Procursus ldid as the reviewed pipeline. Do not sign new policy pins or change app bundle ID, service identity, or job user.

```bash
set -euo pipefail
export CANDIDATE_LDID="$(brew --prefix ldid-procursus)/bin/ldid"
base=theos/mach-receipt-candidate
pub="$base/ReceiptIdentityRelease02.pem"
# DEB = original archived DEB; OUT = a fresh host directory
mkdir "$OUT"
for role in app responder; do
  python3 "$base/receipt_negative.py" make "$role" "$DEB" "$OUT/wrong-$role.deb" "$pub"
done
# Independent reviewer: use their own copy of the original and release public key.
for role in app responder; do
  python3 "$base/receipt_negative.py" audit "$role" "$DEB" "$OUT/wrong-$role.deb" "$pub"
done
```

Save each `NEGATIVE_SIGNATURE_ONLY_OK` digest plus the printed pin and changed CDHash. Archive names are deliberately distinct; installed package/version, entitlement state, app bundle ID and job labels remain the same. Install only one variant per case; remove it and check absence before the next. Do not confuse the specialized negative audit with release admission: the changed role necessarily fails the original pin equality check. Host byte-delta regression (no signing): `python3 "$base/test-receipt-negative.py" "$DEB"`.

## Device cases — Run owner only; exact artifacts and the existing watchdog

Before each case, confirm the selected archive digest, target `19H422`, absence of conflicting diagnostic resources and shared App/Showcase/PING baseline. Use the [existing 90-second observer and cleanup](RENDEZVOUS.md). Tap Start only once per registered window. For the identity negatives, confirm both running roles are UID 501 from the USB operator boundary and the selected role is the exact changed binary, independently of App labels and request data. Do not permit elevated or differently entitled execution. A launch/permission/query failure is inconclusive, not a successful wrong-code rejection.

| Case | Input | Required evidence |
| --- | --- | --- |
| Wrong App | `wrong-app.deb`; responder unchanged | Real Start reaches waiting; UI never displays an observation and times out; watched responder `runs=1`, exit **49**. That reports actual sender mismatch, unlike exit 45 or 48. |
| Wrong responder | `wrong-responder.deb`; App unchanged | Responder `runs=1`, exit **50**, but unchanged App displays `Mach receipt denied: responder identity mismatch`. This is an echo from unpinned code, not an absent reply or SPI denial. |
| Stop late | Exact original DEB; hold the receiver as below | While UI is waiting, tap Stop and capture `Mach receipt stopped` before releasing the receiver. No observation after release, before or after the original deadline. |
| Home late | Exact original DEB; hold the receiver as below | While waiting, press Home before release. Release while backgrounded, then reopen the same App process and capture `Mach receipt cancelled in background`, with no receipt. Record the same App PID before and after, without treating PID as identity. |

**Hold/release sequence for each cancellation case:** In a fresh watched window manually start the exact original responder. Verify from the watched system label its exact executable and PID. Suspend only that process via `SIGSTOP` and independently confirm the same PID is stopped before the click. Keep the original responder alive and do not pause launchd, UIKit, shared helpers or the watchdog; stop if the operator cannot confirm exact PID custody or suspended state. Tap Start and confirm `Waiting for authenticated diagnostic receipt…` while that responder is suspended. Perform Stop or Home, note device times for Start/cancel and for release, confirm the label still owns that same PID, then `SIGCONT` the stopped responder promptly, strictly inside the original ten-second attempt and well before cutoff. For Home do not reopen the App until after release. Keep watching the exact same run to its exit. Do not send another Start in the cancellation window: it would make the final responder exit status ambiguous. Never leave the responder suspended for bootout; if a step fails, resume the verified process promptly, then verify watchdog removal and process absence before uninstall. No automated script sends either signal.

`Waiting …` means enqueue succeeded; it does not mean the responder received the request. The strongest late-path evidence with the current logs is **51** (matched request, no successful send) with release inside the deadline and unchanged cancellation UI. If Mach has already destroyed the send-once right before copyout, the responder can exit **45** without reaching policy: record cancellation after queueing, **not** proof of a processed late reply. Exit **50** with a conclusively canceled UI is distinct evidence of a successful kernel send but no UI adoption; without exact event and single-request correlation, treat it as inconclusive. If times are ambiguous, no waiting state was observed, or the App restarted, do not count the late-path case. A separate fresh Start may be checked only after the canceled run has been resolved; do not reuse its evidence. Verify `BOOTOUT_END rc=0`, missing label and candidate process absence; uninstall only the candidate and compare the shared baseline. No approval to change permissions or operate wireless is implied.

## First FE35 Guard precondition after these cases

Demonstrate **live, independently issued `ohc_native_authority` at the fixed launcher → Guard exec boundary, without effects**. The existing `ScanNativeLauncherCandidateMain.c` stops at `ohc_native_authority_acquire()`; production links `ScanNativeAuthorityUnavailable.c`, which returns NULL. The next review needs a concrete issuer and custody mechanism provisioning the actual Guard role across `ohc_native_fixed_launch_guard()` and yielding fresh same-incarnation ARMED evidence through the existing interface. No receipt, CDHash match, PID, argv or inherited descriptor by itself conveys that role. Keep `ScanOwnerForeground` denied; before `ohc_native_begin`, retain the separate trusted configuration preflight, original private lease and fresh independent recovery baseline in `ScanNativeGuardCandidateMain.c`, and retain original control/media/lease provenance in `ScanOwnerAssembly.m`. The receipt card does not authorize wiring any of these or modifying the existing denial links.
