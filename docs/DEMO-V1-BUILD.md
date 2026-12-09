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

The workflow derives and builds the BTdaemon from the pinned `vendor/btstack-personal` tree. It checks vendor commit `40e17e07aac2fd46901d2a700d4b6cdb5277a3c6` contains tree `fde9029b73cb4336c34ae5b7847289d147a2eda7`, archives that tree to a temporary directory, then runs the backend transformation and build:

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

The macOS workflow builds the bridge framework with `:bridge:linkReleaseFrameworkIosArm64`, derives and compiles the pinned BTdaemon for iPhoneOS arm64, compiles every role from `Sources.mk`, links Owner against the supplied `OpenHCBridge.framework` and listed Apple frameworks, signs each executable with `ldid -S`, and audits the resulting package. The package audit checks exact payload paths, file modes, payload hashes, BTdaemon input hash and executable permission blobs through `ldid -e`. The integrated run must retain its logs and verify Mach-O arm64 architecture and iOS minimum version for all six executables.

This worker did not run the Apple toolchain, install the package, operate Bluetooth, scan a QR code, or read any identity, password or private key. The workflow is therefore a build-and-audit definition. Device Start, real RFCOMM and SDP readiness, HiCar authentication, first-frame display, Stop and Apple Bluetooth restoration remain integration-stage verification items.