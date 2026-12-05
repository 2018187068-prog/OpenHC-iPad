# Isolated receipt candidate (0.2.0)

This version reuses the lookup-only diagnostic's package, install paths and single temporary job; the two versions cannot coexist. It does not replace a production or local-session App. The real UIKit Start sends one non-secret request; the responder checks its kernel trailer before using the send-once reply right; the App checks the reply's independent trailer before displaying one diagnostic observation. Stop, Home, destruction, loss of the send right and the original ten-second monotonic deadline dispose of the attempt. The responder keeps its 60-second lifetime and the operator keeps the independent 90-second watchdog. No FD, Guard, production Start or wireless action is introduced.

## Apple build and independent approval

The policy custodian provisions a **fresh offline P-256 key for this one release**. Keep the private key off the builder, CI and iPad. Provide its uncompressed PEM public key to the builder and independently to the auditor. Both final executable images embed the public key before code signing. The custodian reviews the final signed artifacts independently and signs just one approved hash pair with this key. The configuration file cannot introduce different pins without that key, even if someone with the App's UID can replace the file. A signature from another release key cannot be replayed.

On the Apple host, use absolute paths. `OUT` must not exist.

```bash
set -euo pipefail
export CANDIDATE_LDID="$(brew --prefix ldid-procursus)/bin/ldid"
base=theos/mach-receipt-candidate
bash "$base/build-rendezvous.sh" "$OUT" --identity "$POLICY_PUB"
shasum -a 256 "$POLICY_PUB" "$OUT/pins.bin" \
  "$OUT/stage/var/jb/Applications/OpenHCMachPortTest.app/OpenHCMachPortTest" \
  "$OUT/stage/var/jb/usr/libexec/openhc-mach-port-test/responder"
```

`pins.bin` is `OHCRCP01`, the 20-byte App CDHash, then the 20-byte responder CDHash. Verify the final binaries independently with `codesign --verify --strict` and `ldid -h`, compare both role hashes, and record the reviewed source, executable and public-key SHA-256s. The App uses the responder's pin and the responder uses the App's. The independent signer runs `openssl dgst -sha256 -sign OFFLINE_PRIVATE_KEY.pem -out signature.der pins.bin` on its offline host and returns only the DER signature. The packaging tool never signs on the custodian's behalf.

```bash
deb="$OUT/com.gcbond.openhc-mach-port-test_0.2.0_iphoneos-arm64.deb"
python3 "$base/receipt_identity_policy.py" seal "$POLICY_PUB" "$OUT/stage" "$OUT/pins.bin" "$OFFLINE_SIGNATURE" "$deb"
bash "$base/audit-rendezvous.sh" "$deb" "$OUT/audit" --identity "$POLICY_PUB"
shasum -a 256 "$deb"
```

Audit with the public key authenticated independently of the archive. Audit checks exact root-owned layout/job, iOS 15 arm64 and imports, ad hoc signatures/empty entitlements, and signed pins matching the two actual archived images. Local command: `python3 theos/mach-receipt-candidate/test-receipt-identity-policy.py` with OpenSSL on PATH. Tests exercise actual offline signatures and synthetic layout bytes, not iOS identity, app lifecycle or sandbox permissions.

## 19H422 card (owner only; no repeat of lookup/check-in)

The positive is complete for CI `47489091412`. Use the [exact-archive negative and cancellation card](RECEIPT-NEGATIVES.md) for the follow-on cases.

- Verify exact reviewed archive/key fingerprints, build `19H422`, candidate conflicts and App/Showcase/PING baseline. Use the existing [90-second watcher and rollback](RENDEZVOUS.md). After arming and registration are confirmed, kickstart the exact mobile job promptly. Use one case per watched window.
- **Positive:** Launch from SpringBoard and tap the real Start once. The App must show `Authenticated Mach request observed (diagnostic only)` once, and the corresponding independently sampled responder must exit **50** (verified request and successful Mach send). Exit 50 alone does not establish App validation. Exit **47** means responder policy invalid/missing; **48** its token query was denied/unavailable; **49** its sender failed the identity check; **51** was an identity match without a successful reply. Exit **45** means no request reached policy. The App separately reports local policy denial and an observed replier mismatch/query failure; it cannot infer why a responder did not reply.
- **Same UID, wrong code in both directions:** Independently review a control that changes the CDHash of exactly one role, e.g. re-sign just that role with `ldid -S -Cadhoc -I<different-control-identifier>`. Verify its distinct hash, no entitlements, unchanged second binary and original signed pin policy; do not sign a new policy for the control. The positive archive audit must reject it: record the expected pin mismatch and audit the exact control delta separately before any device approval. Wrong-code App: responder exits **49**, no receipt. Wrong-code responder: its request validation may produce exit **50**, but the App must deny the reply despite the matching echo. Same-path launch failure or no message reaching policy is inconclusive, not an identity-negative pass.
- For Stop/Home/expiry, arrange for the App to be waiting while the responder has not yet begun receiving. Cancel or wait beyond the original deadline before the responder processes that request. Observe no late UI update and a fresh Start with a new attempt. For withdrawal, boot out only the exact registration while a request is pending, record whether/when the send right dies and verify the attempt retires without observation. Record exact run and exit results separately from the UI. Do not change permissions on SPI denial.
- Verify removal and label absence before uninstalling only the diagnostic package. Archive evidence, remove only the known watcher leaves/directory as in the existing card, and compare the shared baseline.

The weak-imported SPI refuses when missing; there is no PID-only fallback. XNU checks the trailer PID and identity version in the same kernel operation that selects the executable hash. The check does not pin one operator-selected launch among executions of the same approved image, attest a clean runtime, or guarantee the peer remains live afterward. The exact `0.2.0` positive exercised the SPI in both roles on 19H422; the same-UID and late-cancellation controls are separate evidence.
