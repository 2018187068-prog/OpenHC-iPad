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

The workflow runs on pushes to exactly `2018187068-prog/demo-v1-build` and supports manual dispatch. Its two public jobs run on that candidate push, while the private full path requires a manual dispatch on a private repository with `authorize_private_vendor_build=true`. The public path runs Linux and Darwin lifecycle/IPC fixtures, rebuilds the bridge, and stages iPhoneOS arm64 links for App, Launcher, Guard, Observer, and Owner. It never reads the pinned personal vendor tree, builds the BTdaemon, or creates a DEB. GitHub retains the step logs and the job writes a validation summary, with no artifact upload. When enabled, the private path builds and audits the BTdaemon and DEB on the runner without uploading them. Both macOS jobs use the GitHub-hosted `macos-15-intel` label and pin Xcode through `DEVELOPER_DIR`. The workflow definition does not upload build artifacts.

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

Theos builds arm64 rootless output with `TARGET_CODESIGN=ldid` and `TARGET_CODESIGN_FLAGS=-S`. The resulting package is audited by `scripts/demo-v1-audit.py`. The audit rejects missing or extra payload files, symlinks, non-root ownership, invalid modes, an unexpected App identity, and a BTdaemon hash mismatch. It writes `demo-v1-manifest.json` containing payload SHA-256 values, the BTdaemon input hash and the signing input declaration.

No project identity, password, private key, P-256 signing material, OHCST005/006 path, six-CDHash authorization tuple or per-attempt ticket is consumed by this target. `OHC_DEMO_KEYCHAIN_ACCESS_GROUP` is a non-secret build configuration value used by the existing Owner Keychain integration.

## Local checks on Windows

The Windows worktree can run:

```powershell
python scripts/demo-v1-static-check.py
python -m py_compile scripts/demo-v1-audit.py scripts/demo-v1-static-check.py
python scripts/demo-v1-audit.py --help
```

The checks validate file presence, the fixed identities and paths, Makefile role inputs, launchd socket settings, the DemoClient API, the pinned vendor build commands and Python syntax. `scripts/demo-local-derive-tests.py` also checks the BTdaemon source transformation against the pinned vendor input without building an Apple binary. These checks cannot compile Objective-C, link an iOS framework or inspect an Apple code signature.

## Required macOS verification

The public macOS job links the bridge framework with `:bridge:linkReleaseFrameworkIosArm64`, compiles and stages the five roles from `Sources.mk`, signs them with `ldid -S`, and runs the Darwin lifecycle/IPC fixtures. The private full job additionally derives and compiles the pinned BTdaemon for iPhoneOS arm64, creates the rootless DEB, and runs the local package/hash/signature audit. Logs and package outputs remain on the runner. The job summary records the dispatched commit and outcome. This workflow has not yet run, so Apple compilation, iPhoneOS architecture/minimum-version audit, and package audit remain unverified.

This worker did not run the Apple toolchain, install the package, operate Bluetooth, scan a QR code, or read any identity, password or private key. The workflow is therefore a build-and-audit definition. Device Start, real RFCOMM and SDP readiness, HiCar authentication, first-frame display, Stop and Apple Bluetooth restoration remain integration-stage verification items.