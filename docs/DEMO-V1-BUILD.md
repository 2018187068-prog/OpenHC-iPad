# OpenHC Demo V1 build and packaging

`demo-v1-build.sh` is the independent rootless entry point for the Demo package. It is deliberately fail-closed and requires a macOS host with Theos, an Apple SDK, `ldid`, `dpkg-deb`, the Kotlin/Native `OpenHCBridge.framework`, the backend `Sources.mk` and `DemoClient.h`, and a backend-built BTdaemon binary.

## Package contents

The package installs the following fixed paths under `/var/jb`.

- `/var/jb/Applications/OpenHCDemo.app` with bundle identifier `org.openhc.demo-v1`
- `/var/jb/usr/libexec/openhc-demo-v1/openhc-demo-launcher`
- `/var/jb/usr/libexec/openhc-demo-v1/openhc-demo-guard`
- `/var/jb/usr/libexec/openhc-demo-v1/openhc-demo-observer`
- `/var/jb/usr/libexec/openhc-demo-v1/openhc-demo-owner`
- `/var/jb/usr/libexec/openhc-demo-v1/OpenHC-BTdaemon`
- `/var/jb/Library/LaunchDaemons/org.openhc.demo-v1.launcher.plist`

The launchd job uses label `org.openhc.demo-v1.launcher`, `RunAtLoad`, `KeepAlive`, and a stream control socket at `/var/run/openhc-demo-v1.sock` with mode `438`. The fixed helper directory is `/var/jb/usr/libexec/openhc-demo-v1/`.

## Source and link inputs

`theos/demo-v1/Makefile` includes `theos/demo-local/Sources.mk`. The backend owns the role source lists. The Makefile consumes `OHC_DEMO_LOCAL_LAUNCHER`, `OHC_DEMO_LOCAL_GUARD`, `OHC_DEMO_LOCAL_OBSERVER`, `OHC_DEMO_LOCAL_OWNER`, and the Owner framework list and flags. `DemoClient.c` is linked into the App with `DemoClient.h` included directly by the UI. The App calls `ohc_demo_client_start`, `ohc_demo_client_read`, and `ohc_demo_client_stop`.

The UI adopts both descriptors only for an `OHC_DEMO_STAGE_OWNER_CONNECTED` event. It forwards the event video binding to `adoptOriginalControlDescriptor`, keeps the owner connection for the current session, renders status with stage, errno and raw child status, and only renders pairing data received through the Owner publication after the Owner chain says it is ready. The App links the existing `ScanOwnerForegroundStartUnavailable.m` implementation required by the reused foreground class, which keeps the legacy Mach start API unavailable on this path. Stopping clears pairing state and closes the current client session.

The launchd activation socket is the only launcher entry point. Launcher resolves the `Control` descriptor through `launch_activate_socket` and validates that it is a stream socket with the expected path, owner and mode before performing side effects or transferring descriptors. Caller signing identity and device symbols remain stage-B device measurements.

Guard uses fd 3 for the private request, cancellation and OFF-receipt channel. It creates one socketpair and passes the daemon endpoint as fd 4 and Owner endpoint as fd 6. The same exclusive lock descriptors are inherited as fd 7 and fd 8. Descriptor validation and cleanup remain part of the backend role sources.

The workflow runs on pushes to exactly `2018187068-prog/demo-v1-build`. All public build modes run the Demo UI session fixture on Linux and macOS. Ordinary pushes also run Linux and Darwin lifecycle/IPC fixtures, test the DEB auditor against synthetic packages on Linux, rebuild the bridge, and stage iPhoneOS arm64 links for App, Launcher, Guard, Observer, and Owner.

In `2018187068-prog/OpenHC-iPad`, the first workflow attempt for a push to that branch runs the full iPhoneOS build and DEB audit when the pushed head commit has exactly one `OpenHC-Demo-V1-Full-Audit: yes` Git trailer. Put it in the trailer block at the end of the coordinator-approved commit message. A trailer on an earlier commit or a workflow rerun leaves the build in link-only mode. The full path uses the pinned vendor tree and same-repository Native crypto artifact. It uses `org.openhc.demo-v1.package-audit` as the build/audit access-group marker. Device builds require the configured access group for the existing Owner Keychain item and trust integration.

The public full path keeps the build transcript, BTdaemon, DEB and full audit manifest in the runner. Its public summary and summary-step log record the candidate SHA, build and UI fixture results, package architecture, package and key payload SHA-256 values, and signature checks for the six fixed executable paths. The private full path still requires a manual dispatch on a private repository with `authorize_private_vendor_build=true`. Both paths use the GitHub-hosted `macos-15-intel` label and select Xcode through `DEVELOPER_DIR`.

The local Apple entry is `scripts/demo-v1-apple-verify.sh`. It requires the verified crypto ZIP, JDK 17, Gradle 8.13, Theos, Xcode/iPhoneOS SDK, and `ldid`. Pass `--link-only` to run lifecycle/IPC fixtures, reuse only digest-checked crypto archives, rebuild the current DMSDP adapter, resolve Apple dependencies, link `OpenHCBridge.framework`, and stage the five iPhoneOS roles without vendor access or DEB packaging. When no access-group value is configured, that compile-only path uses the explicit `org.openhc.demo-v1.link-validation` marker. The default full path requires a configured non-secret access-group value plus `zsh` and `dpkg-deb`, verifies the pinned vendor tree, runs its transformation fixture, derives the BTdaemon, and builds the package and manifest locally. Neither path installs or operates a device, uses Bluetooth, scans a QR code, uploads artifacts, or publishes a package.

The workflow and local entry derive and build the BTdaemon from the pinned `vendor/btstack-personal` tree. They check vendor commit `40e17e07aac2fd46901d2a700d4b6cdb5277a3c6` contains tree `fde9029b73cb4336c34ae5b7847289d147a2eda7`, archive that tree to a temporary directory, then run the backend transformation and build:

```sh
python3 scripts/demo-local-derive-btdaemon.py \
  "$vendor_dir/build_openhc_candidate.sh" \
  "$vendor_dir/build_demo_candidate.sh"
zsh "$vendor_dir/build_demo_candidate.sh"
```

The workflow uses the iPhoneOS SDK, sets `OPENHC_ROOT` to the checked-out repository, and writes `OpenHC-BTdaemon` under the runner temp directory. It verifies arm64 and signs the executable with `ldid -S` before passing it through `DEMO_V1_BTDAEMON_BINARY`. The build entry point accepts an already built daemon so a coordinated Apple run can reuse the same handoff contract.

## Signing and manifest

Theos builds arm64 rootless output with `TARGET_CODESIGN=ldid` and `TARGET_CODESIGN_FLAGS=-S`. The resulting package is audited by `scripts/demo-v1-audit.py`. The audit rejects missing or extra payload files, symlinks, non-root ownership, invalid modes, an unexpected App identity, and a BTdaemon hash mismatch. It requires the actual archive layout under `var/jb/` and writes `demo-v1-manifest.json` with prefix-free payload keys, the DEB and payload SHA-256 values, the BTdaemon input hash, and the signing input and inspection results. The App uses `ldid -S<AppEntitlements.plist> -Iorg.openhc.demo-v1`. Its primary and alternate CodeDirectory identifiers still match the runtime peer check; its only entitlement is the matching `application-identifier`, which gives the App its own default Keychain group for hotspot settings. The other five executables use `ldid -S` for the audit build. The audit requires an embedded primary CodeDirectory on every executable, verifies the App’s exact entitlement in XML, `ldid -e`, and DER when present, and rejects all entitlements on the other executables in the audit build. Public evidence lists each fixed installed path and its check result. Without `--ldid`, the CLI performs a payload audit only and the public summary rejects the missing signing evidence.

No project identity, password, private key, P-256 signing material, OHCST005/006 path, six-CDHash authorization tuple or per-attempt ticket is consumed by this target. `OHC_DEMO_KEYCHAIN_ACCESS_GROUP` is a non-secret compile-time configuration value used by the existing Owner Keychain integration. The package audit checks embedded signing metadata. Platform trust and effective Keychain access require device validation.

## Stage B device candidate

For the authorized iPad5,1 test device, use this entry point on the macOS builder
with the same verified inputs described above.

```bash
bash scripts/demo-v1-apple-verify.sh --device-candidate /path/to/verified-crypto.zip
```

Use a fresh working copy and a private output directory. The entry point creates
one when `DEMO_V1_OUTPUT_DIR` is omitted. The device profile reads the single
group in `theos/demo-v1/OwnerTestingEntitlements.plist` and uses it both for
`OHC_DEMO_KEYCHAIN_ACCESS_GROUP` and to sign the staged Owner before rebuilding
the DEB. The App uses the same explicit identifier as the audit build. The
Launcher, Guard, Observer, and BTdaemon use `ldid -S`. The device audit
requires that exact group and no other keys in the Owner XML entitlements. It
also checks an embedded DER slot against the same policy if the signer emits
one. Every other executable must have neither slot. This profile is scoped to
the approved test by the deployment operator. The access group does not bind a
package to a device or establish access to a particular Keychain item.

Keep the candidate source SHA and build run ID with the DEB and its
`manifest/demo-v1-manifest.json`. Match the manifest's DEB SHA-256, installed
paths and six executable digests against the exact package being delivered.
The Stage A public workflow keeps the no-entitlement profile and requires its
own summary policy. The device candidate uses a separate head trailer,
`OpenHC-Demo-V1-Device-Candidate: yes`. On attempt 1 of a push to the existing
public candidate branch, give HEAD exactly one Demo V1 build trailer. If both
trailers are present, or a trailer is duplicated or malformed, the mode check
fails. An ordinary push or rerun uses the link-only path. The device path calls
the local Apple entry point with `--device-candidate` and records the candidate
SHA, mode, six executable signing checks, DEB, manifest and allowlisted role
hashes. Full-mode build logs stay on the runner and the Gradle cache is disabled.

The device path pins `age` v1.4.0 and checks the Intel macOS archive digest.
The runner encrypts a tar stream to the sole public recipient recorded in
`.github/openhc-demo-v1-recipient.agepub`. The archive carries `package.deb`,
`manifest/demo-v1-manifest.json` and the fixed vendor
`BTstack-LICENSE-AND-SCOPE.md` required for binary delivery. The upload step
uses the single `demo-v1-device-candidate.tar.age` file and one-day retention.
Signed-in readers of the public repository can download the ciphertext.
The identity stays in a user-only local directory. Review delivery under
`vendor/btstack-personal/LICENSE-AND-SCOPE.md` at vendor commit
`40e17e07aac2fd46901d2a700d4b6cdb5277a3c6` before pushing a device trailer.
The scope records personal, non-commercial use and excludes public
redistribution.

On the recipient's machine, perform the following in a directory restricted to
that user.

1. Check that the successful run summary names the approved SHA and
   `device-candidate` mode. Download `demo-v1-device-candidate-encrypted` using
   `gh run download RUN_ID -R 2018187068-prog/OpenHC-iPad -n demo-v1-device-candidate-encrypted`.
2. Compare the downloaded `demo-v1-device-candidate.tar.age` SHA-256 with the
   ciphertext digest in that run's summary. On Windows, use
   `Get-FileHash demo-v1-device-candidate.tar.age -Algorithm SHA256`.
3. With `age` v1.4.0, decrypt using the local identity:
   `age --decrypt -i <local-identity> -o delivery.tar demo-v1-device-candidate.tar.age`.
   After decryption succeeds, extract with `tar -xf delivery.tar`.
4. Compare `package.deb` and `manifest/demo-v1-manifest.json` to the DEB and
   manifest digests from the summary. An encrypted copy can be produced by
   anyone with the public recipient. Comparing with the trusted run summary
   ties these bytes to the audited run.

The installed P1 Owner, Guard and Launcher digests from the USB preflight match
the binaries in `com.gcbond.openhc-owner-candidate_0.1.0_iphoneos-arm64.deb`
from [P1 build 48201145829](https://github.com/2018187068-prog/OpenHC-iPad/actions/runs/48201145829),
source `9ac07b7a494407e4a30f7c6c64cb35534b8360b7`, artifact `16235418536`.
The original DEB SHA-256 is
`b00eacc0961939827d41d9d1cf7f7ecaa42c118596ce824e8f19b11b3d113581`.
This is the package recovery reference for those P1 binaries.

For the Demo test, keep the installed P1 packages, job configuration and
policy in place. Record their baseline, ensure P1 is idle, and confirm that
there is no pending recovery before starting Demo. The Demo package ID,
installation paths and job label are distinct, but Demo and P1 share the P1
start lease and the configured Keychain trust group. After Stop and independent
confirmation that the Apple Bluetooth baseline is restored, remove only the Demo
job and package as authorized and verify that P1 still matches the recorded
baseline. Leave recovery components in place if recovery is unconfirmed. A P1
DEB reinstall restores package bytes only. Agree separately how to handle any
shared pairing or protected trust changes before testing.

## Local checks on Windows

The Windows worktree can run:

```powershell
python scripts/demo-v1-static-check.py
python scripts/demo-v1-audit-test.py
python -m py_compile scripts/demo-v1-audit.py scripts/demo-v1-static-check.py
python scripts/demo-v1-audit.py --help
```

The checks validate file presence, the fixed identities and paths, Makefile role inputs, launchd socket settings, the DemoClient API, the pinned vendor build commands and Python syntax. `scripts/demo-local-derive-tests.py` also checks the BTdaemon source transformation against the pinned vendor input without building an Apple binary. The DEB fixture uses real `dpkg-deb` when available and Python tar extraction otherwise. Use `--require-dpkg` to require the real tool. The fixture covers the App temporary-file identifier regression in primary and alternate slots, rejected signature layouts, `ldid` extraction failures, and public summary filtering with synthetic Mach-O records and an `ldid` stub. Use `--require-age` with `age` v1.4.0 and `age-keygen` on `PATH` to also exercise encrypted delivery, round-trip equality and ciphertext tamper rejection. Actual iPhoneOS builds and signature inspection require the Apple toolchain.

Run `bash scripts/demo-v1-ui-tests.sh` on a host with a C compiler. The fixture exercises the UI session guards and uses real descriptors to check delayed Owner delivery after Stop and restart. It also checks that a delayed pairing publication is rejected and that the current generation can publish. UIKit callback execution requires an Apple runtime.

## Required macOS verification

The public macOS job links `OpenHCBridge.framework` with `:bridge:linkReleaseFrameworkIosArm64`, builds the five Demo roles, signs them with `ldid -S`, and runs the Darwin lifecycle/IPC fixtures. The full mode also links the pinned BTdaemon, checks its arm64 architecture, builds the rootless DEB, and audits the extracted payload. Device Start, real RFCOMM and SDP readiness, HiCar authentication, first-frame display, Stop and Apple Bluetooth restoration require separate device verification.
