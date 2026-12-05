# UIKit Start to fixed launcher and Guard on 19H422

OpenHC Issuer TEST `0.3.1` reuses the UIKit Start action and the ten-second monotonic attempt. The independent `mobile` issuer checks the kernel audit trailer against the signed App pin. It retains the original attempt on the outer Mach request and holds its send-once reply. It gives the fixed launcher an anonymous pipe containing one challenge per role. The launcher consumes its role and execs the fixed Guard entry in the same direct child. Both entrypoints contact the issuer over the named Mach transport and must present the private challenge, the original deadline and the audit token for the expected signed role and direct child. The child authenticates each response against the issuer pin. Each role is consumed once, in order. The transaction rejects subsequent messages after observing expiry, loss of the original reply right, sender death or issuer shutdown. UIKit also drops a final response that loses its lifecycle race. A cancellation after a role has already been consumed cannot undo that observation.

The 0.3.1 diagnostic provisions one anonymous `AF_UNIX` stream pair per accepted UIKit attempt. The existing signed launcher plays only the diagnostic owner role. After each role consumes its original challenge, the issuer sends that end once via `SCM_RIGHTS` on the inherited private datagram channel. Each recipient waits for the authenticated Mach reply before reading its descriptor and checks the role nonce and exact original monotonic deadline. The launcher writes a diagnostic `OHC_L_DENIED` marker bound to the original attempt and deadline using the existing lease codec, closes its end, and execs Guard. Guard checks that marker and owner EOF, then closes its end. Before the final receipt, the issuer reaps the direct child, shuts down the retained Guard-side anchor, and closes the descriptor channel. Cancellation, issuer shutdown or failure before completion revokes the pair and denies the final receipt. No diagnostic descriptor enters `ScanLeaseOriginal` adoption or `ScanNativeLease` ACTIVE processing; those remain gated by actual authority, control/media provenance and recovery. `ScanPrivateDescriptors` supplies the socketpair, close-on-exec, one-shot transfer and retained-anchor pattern; its authority-dependent factory is not instantiated by a diagnostic stand-in.

Exit `60` requires both role consumptions, the paired lease marker and EOF check, the Guard diagnostic entry's successful exit, and the final Mach send. The App displays `Owner and Guard lease endpoints checked (diagnostic only)` after authenticating that reply. Both entrypoints select their diagnostic branch at build time. They provide no native authority object, effect, original owner FD, recovery sample or ARMED result.

## Apple CI handoff

Use `scan-app-focused.yml` on a ref that resolves to the same commit for both dispatches. The build run uploads the reviewed stage, four CDHash pins and public PEM. Each signed executable includes the build run and attempt in its signed bytes, so a signature for another build cannot authorize new pins. The GitHub run summary records the artifact ZIP SHA-256. Use that digest for sealing. The artifact's `SHA256SUMS` checks the files inside the ZIP.

```bash
pub64=$(openssl base64 -A -in "$PUB")
gh workflow run scan-app-focused.yml --ref "$REF" \
  -f validation_scope=mach-receipt -f issuer_phase=build -f issuer_public_key="$pub64"
gh run watch "$BUILD_RUN" --exit-status
```

Review the build log and the `issuer-stage-<run>-<attempt>` artifact. The offline custodian signs that artifact's `pins.bin` after reviewing the four final signed images and pin order. Supply the DER signature and exact ZIP digest for the second dispatch.

```bash
sig64=$(openssl base64 -A -in "$SIG")
gh workflow run scan-app-focused.yml --ref "$REF" \
  -f validation_scope=mach-receipt -f issuer_phase=seal -f issuer_public_key="$pub64" \
  -f issuer_build_run="$BUILD_RUN" -f issuer_artifact_sha="$ZIP_SHA" -f issuer_signature="$sig64"
gh run watch "$SEAL_RUN" --exit-status
```

Set `BUILD_RUN` and `SEAL_RUN` to the IDs of the new dispatches. Download `issuer-deb-<run>-<attempt>` after a successful seal run and check `DEB.sha256` and `seal-source.json`. The same reviewed inputs can reproduce an archive on a retry. Substituting a prior run, attempt, artifact or signature fails the corresponding checks.

## Apple build and archive

Use the reviewed Apple toolchain and a fresh offline P-256 policy key. Set `OUT` to a new absolute directory, `PUB` to the reviewed public PEM and `SIG` to the returned detached DER signature.

```bash
export CANDIDATE_LDID="$(brew --prefix ldid-procursus)/bin/ldid"
base=theos/mach-receipt-candidate
bash "$base/build-issuer.sh" "$OUT" "$PUB"
```

Review the final signed app, issuer, launcher and guard in `OUT/stage` in that order. Check iOS arm64 with minimum 15.0, verify each signature independently and check empty entitlements. Record each signed image SHA-256 and CDHash and the public-key fingerprint. Compare the CDHashes to the role order in `pins.bin`. The offline custodian signs the reviewed `pins.bin` using `openssl dgst -sha256 -sign OFFLINE_PRIVATE_KEY.pem -out signature.der pins.bin`.

```bash
deb="$OUT/com.gcbond.openhc-mach-issuer-test_0.3.1_iphoneos-arm64.deb"
python3 "$base/issuer-package.py" seal "$OUT/stage" "$PUB" "$OUT/pins.bin" "$SIG" "$deb"
mkdir "$OUT/audit"
dpkg-deb -R "$deb" "$OUT/audit"
python3 "$base/issuer-package.py" audit-stage "$OUT/audit" "$PUB"
shasum -a 256 "$deb"
```

## Target acceptance

Use the existing managed system-domain diagnostic window procedure with this candidate's distinct label `com.gcbond.openhc.mach-issuer-test`. The existing watcher is specific to the receipt label. Use the issuer plist from `/var/jb/usr/share/openhc-mach-issuer-test` with the same independent 90-second watchdog procedure. Observe the one job and its cleanup. Before Start, confirm the previous diagnostic windows are absent, the candidate's four images and policy match the reviewed archive, and its issuer is running as `mobile`. Use a fresh window for each case. Operators can identify the first uncompleted stage through the launchd last-exit status.

| Exit | Observation |
| --- | --- |
| 45 | No eligible App request reached the issue step |
| 60 | Both roles consumed, diagnostic pair checked and closed, and the final send succeeded |
| 61 | No fixed launcher was spawned |
| 62 | Spawn succeeded, launcher role unconsumed |
| 63 | Launcher role consumed, Guard role unconsumed |
| 64 | Expiry, cancellation or issuer shutdown observed during handoff |
| 65 | Launcher reached the fixed Guard exec call and that call returned an error |
| 66 | Guard role consumed with an incomplete final handoff, or final Mach send failed |
| 77 | Descriptor offer, receive, or lease marker/EOF check failed |
| 67–69 | Identity/setup, signed pin load or named receive right failed |

For the positive result require the actual UIKit text and exit `60` from the same window. In separate windows check same-UID independently signed wrong-role controls against the original policy. A different launcher image must stop at `62`, and a different Guard image must stop at `63` if the target permits that image to exec. If target exec rejects the image first, retain the exact stage as a separate result. An immediate Stop, Home or forced exit only exercises a mid-flight rejection if the recorded timing places cancellation or exit before the applicable consumption. Record the actual UI, event order and exit code. Keep direct-child exit evidence and bootout confirmation, then remove only this candidate package and its temporary observation resources.

The host transaction test exercises ordered consumption, replay, role mismatch, expiry and a latched liveness failure. The Apple SDK link and 19H422 acceptance remain separate, including the rootless fixed spawn and exec path, live token-based `csops` for each new role and reply-right revocation as observed by the independent issuer.

The Apple workflow also runs the POSIX descriptor test, covering wrong role/challenge, expiry, one-time transfer, paired EOF and anchor revocation. Device acceptance still requires the same-window UI and exit 60, plus independently observed cleanup. A Stop/Home without a timestamp that precedes the tested consumption is not evidence of mid-flight revocation.

Before any real FE35 deployment, the production path still requires the platform owner's supported BTstack readiness handoff, trusted configuration, an actual original lease and same-Guard independent recovery. This diagnostic does not supply those prerequisites.
