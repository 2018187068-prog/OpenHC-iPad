# Cancellation diagnostic on 19H422

The previous Stop attempt started 168 seconds after watchdog removal. Use a single prearranged gesture per window. The operator confirms registration and starts the responder before the participant taps Start. The participant completes the selected cancellation gesture as soon as the App shows `Waiting for authenticated diagnostic receipt…`. The gesture needs no acknowledgment over chat.

The `0.2.1` responder holds the reply for five seconds after validating the request, sender and original deadline. It then rechecks the token-bound pin, endpoint state and original deadline before using the existing send-once path. An interrupted wait discards the request. Each run retains evidence for one authenticated request. The App uses the existing ten-second attempt and UIKit cancellation paths. The existing responder lifetime and 90-second operator watchdog bound cleanup.

## Build and seal on the Apple host

Use a fresh offline P-256 policy key for this release. Supply its independently reviewed public PEM as `PUB`. In the commands below `OUT` is a new absolute directory and `SIG` is the absolute path to the detached signature. Use the Procursus signer from the audited Apple path.

```bash
set -euo pipefail
export CANDIDATE_LDID="$(brew --prefix ldid-procursus)/bin/ldid"
base=theos/mach-receipt-candidate
bash "$base/build-rendezvous.sh" "$OUT" --cancel "$PUB"
shasum -a 256 "$PUB" "$OUT/pins.bin" \
  "$OUT/stage/var/jb/Applications/OpenHCMachPortTest.app/OpenHCMachPortTest" \
  "$OUT/stage/var/jb/usr/libexec/openhc-mach-port-test/responder"
```

Independently audit both final ad hoc executable signatures and role CDHashes. The custodian signs only this reviewed `pins.bin` with `openssl dgst -sha256 -sign OFFLINE_PRIVATE_KEY.pem -out signature.der pins.bin` on the offline host. Use the returned signature below. The package audit checks the exact `0.2.1` layout and both pins, plus the delay symbol confined to the responder. Record the source commit, staged image digests, public-key fingerprint and final DEB digest. This uses the same two-phase procedure as 0.2.0. Its fixed-input CI sealing step remains tied to the original release.

```bash
deb="$OUT/com.gcbond.openhc-mach-port-test_0.2.1_iphoneos-arm64.deb"
python3 "$base/receipt_identity_policy.py" seal "$PUB" "$OUT/stage" "$OUT/pins.bin" "$SIG" "$deb"
bash "$base/audit-rendezvous.sh" "$deb" "$OUT/audit" --cancel "$PUB"
shasum -a 256 "$deb"
```

## Two one-click cases

1. Before arming each fresh window, confirm the audited version, existing baseline and candidate resource absence as in the [watcher card](RENDEZVOUS.md). Have `OpenHC Cancel TEST` open on the iPad and the participant ready with the selected gesture. Keep the existing USB observer open. Use `observe-rendezvous-window.zsh` through the authorized USB management session. Wait for `BOOTSTRAP_END rc=0` and the first successful sample. Kickstart `system/com.gcbond.openhc.mach-receipt-preflight` once while at least 65 seconds remain before watchdog cutoff. Confirm the exact mobile responder is running before the participant taps Start. Use one Start in that run. If readiness comes after removal, record the missed window and arrange a fresh one.
2. **Stop**. Tap Start once and tap Stop immediately on `Waiting for authenticated diagnostic receipt…`. Record `Mach receipt stopped` and keep observing the screen through the original ten seconds. **Home**. In a separate fresh window, tap Start once and press Home immediately on the same waiting text. Reopen the same App process after the ten seconds and capture `Mach receipt cancelled in background`. Capture the selected gesture and UI locally so the operator can correlate them with the watched window without exchanging messages during the attempt.
3. Keep watching the same responder through exit. Require `runs=1` and **53** alongside the matching cancellation UI and no authenticated observation. The destroyed reply right is independently observable through that Mach send result. **52** records an authenticated request whose send was skipped after the wait began. **54** records another Mach send failure after delay. **55** records `MACH_MSG_SUCCESS` after delay and warrants timing review against the recorded gesture. These three results do not satisfy the exit-53 criterion. **45** means the request did not reach identity policy. **48/49** identify an initial policy failure and **51** an initial pin match without an eligible delayed send. Keep these outcomes in the record and repeat only a genuinely ambiguous or mistimed case in a fresh window.
4. Capture bootout success, missing label and process absence. Remove only this diagnostic package and its watcher evidence paths per the established rollback card, then compare the shared baseline.
