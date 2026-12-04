# OpenHC TEST ONLY: UIKit to inert child (review instructions)

Standalone Theos project; it is not in a production build or workflow. `ReceiverController.m` is compiled unchanged, including its actual UIKit Start/Stop target registration. The diagnostic subclass receives those same selectors; it does **not** execute the production `startReceiver` body. Fail-only link stubs satisfy the inherited view, not the Owner wire protocol. No foreground transport, grant, bridge, provider, pairing or radio is linked. This exercises the diagnostic app's real iOS sandbox/launch context, not necessarily the production bundle's identity or sandbox profile.

## Apple build and package review (not executed here)

On the existing Stage 0 Apple toolchain, use the existing Theos, iPhoneOS SDK, `ldid` and `dpkg-deb` setup; replace the project directory only. No Framework/Kotlin build or workflow edits are needed:

```sh
python3 scripts/test-scan-inert-diagnostic.py
cd theos/scan-inert-diagnostic
make package FINALPACKAGE=1 THEOS="$THEOS" TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S
pkg=packages/com.gcbond.openhc-inert-diagnostic_0.1.0_iphoneos-arm64.deb
shasum -a 256 "$pkg"
dpkg-deb --contents "$pkg"
dpkg-deb --info "$pkg"
cd ../..
python3 scripts/test-scan-inert-diagnostic.py --deb "theos/scan-inert-diagnostic/$pkg"
```

Review expected package contents: `/var/jb/Applications/OpenHCInertDiagnostic.app/{Info.plist,OpenHCInertDiagnostic}` and `/var/jb/usr/libexec/openhc-inert-diagnostic/openhc-inert-child`, with no jobs, scripts, custom entitlements, or production targets. The existing `scan-demo-dpkg-deb.sh` always selects `dpkg-deb --root-owner-group`; `--deb` checks UID/GID 0/0 in both archives. Confirm executables, architecture, signature metadata and minimum system. If Theos names the output differently, report actual filename/hash; do not use a guessed path or package. No DEB digest or Apple build result exists yet.

**Prospective target commands for approval only:** from the existing authorized session, after separate hash/path review, `dpkg -i <reviewed-local-DEB-path>`; launch **OpenHC TEST ONLY** from Home Screen (not SSH), tap Start and record the final TEST ONLY receipt result. In separate attempts, tap Stop or send the app to background once the test displays `synthetic snapshot verified; holding`, then record the actual result. Only `CANCEL_EOF_REAPED` counts as a graceful cancellation; separately verify that the diagnostic fence cleared by trying another Start. `CANCEL_FORCED_REAP` is a graceful-cancel failure even though the child is gone. A pre-launch cancellation or any other reap is not EOF evidence. No SpringBoard restart, registration workaround, entitlement change or fallback to SSH if the app does not appear or launch. `dpkg -r com.gcbond.openhc-inert-diagnostic` is the proposed package rollback after known child exit; app data/fence may persist and must not be deleted to turn an unknown result into success. No command has been run on target.

Installation adds only the temporary app/tool and normal package metadata. Running creates a private test storage subdirectory and `inert-unresolved` while work/cleanup is in progress; it starts only the fixed unprivileged child with an empty environment. User actions are limited to Start, Stop/background and observing the test label. No production readiness verdict follows from any outcome.

## Boundaries and checks

- Fresh private socketpair each launch; Darwin uses `POSIX_SPAWN_CLOEXEC_DEFAULT`, dup to child fd 3 from a distinct CLOEXEC source, and no external path/argv configuration. Exact frame, role, nonce, generation, original deadline, and a separate eight-byte synthetic config (schema, test pattern, sample count, bounded hold and reserved bytes) are verified. Staged and final receipts echo the exact accepted bytes. The nonce check relates the receipt to this private attempt; it is not an issuer or process-signing credential. Full-frame replay inside a stream is rejected as trailing data; reuse across attempts is excluded by one-shot FD topology and fresh binding.
- Original 3 s monotonic work budget begins on UIKit callback entry. Child can only shorten its own read window. The child stages validated config then waits for an explicit finish byte followed by EOF; the parent sends it only after at least 1800 ms in the hold, still inside the original 3 s. EOF without that byte immediately cancels the child wait and produces no final receipt. Stop/background closes work via cancellation; UIKit background-task expiration cancels, it does not extend work. Direct-child cleanup has separate 1.2 s budget, closes endpoints first, gives the child 800 ms for EOF-driven exit, then may send SIGKILL only to the still-unreaped direct child. The diagnostic distinguishes the dedicated held-EOF exit code from a reaped SIGKILL it sent; merely observing a wait result is not graceful cancellation evidence. Known successful reap and exact receipt are independently required for PASS. A local fence is persisted before spawn; loss of wait ownership, unconfirmed cleanup or suspension/crash before cleanup leaves it in place and later invocation cannot spawn. It does not survive deletion of app storage, and never tells production that recovery occurred.
- A running target is needed to verify sandbox permission for fixed `posix_spawn`, file actions, filesystem sync semantics, actual UIKit route, background task/suspension and cleanup. The diagnostic-only hold gives a bounded, visible target Stop/background window; neither the hold nor a late UI callback renews the deadline. Expiry before a confirmed receipt/reap is not a pass. The POSIX runner has controls for held EOF, forced reap, lost wait ownership and per-operation FD snapshots; the wire runner checks monotonic rejection. These test cases are not measured target evidence; neither substitutes for device behavior. Test code and stall child are not packaged.
- A nondefault SIGCHLD disposition, private directory/intent durability failure, or target spawn rejection is not worked around. Unconfirmed exit retains the local fence; no PID adoption and no timer renewal. The inert child is bounded even if the app disappears and does not depend on work from an SSH host. No Showcase, BTstack, radio, identity, grant, CI, or production file changes are part of this experiment.
