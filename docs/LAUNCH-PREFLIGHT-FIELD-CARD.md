# One read-only launch preflight window

Production admission remains deny-all. This card consolidates the **next**
target evidence step; it does not authorize execution, package installation or
any receiver/radio/service action. Use only the new run's audited artifact.
The old green run46577973080 does not contain this tool.

## Concrete artifact and command

The existing owner CI builds the rootless Theos DEB using ldid -S. Its only
new payload is var/jb/usr/libexec/openhc-owner-inert/openhc-scan-preflight.
The package checker permits exactly broker, guard and this tool, and rejects
launch jobs, links, config and maintainer scripts. No package installation is
needed for preflight: an operator can extract the **audited** executable on the
host and, in a separately authorized window, temporarily copy it to an agreed
private target directory. Verify the copied executable against the exact CI
SHA256 before execution. Do not replace an existing tool.

The operator's single target action is to run that copied executable with
--preflight once, retaining exit status and stdout. Do not supply identity,
address, PIN, token, payload, path or configuration arguments. The process
normally finishes within three seconds; if it fails, preserve the report and
stop rather than retrying. It creates two private socketpairs and one direct
exec child of itself, closes its own descriptors and observes its own child's
exit. It never connects to the owner, Showcase or BTstack endpoints.

On the host, validate the returned stdout with:

    python scripts/check-launch-preflight.py target-preflight.txt --target-ipad

The report contains only machine class, OS release/build, /var/jb symlink
presence, numeric API errors and boolean self-exec/descriptor/child observations.
No serial/UDID/account, PID/UID, audit token, address, PIN, key or payload is
collected. Unknown or duplicate fields and claimed authority/recovery are
rejected by the reader. An unsupported peer API is recorded, not upgraded to
success. Host macOS/Linux reports cannot pass the iPad metadata check.

## What this resolves, and what cannot be inferred

| Required evidence | Exact observation / consequence |
| --- | --- |
| Rootless target build and self-exec behavior | Machine/OS/build, rootless link; real fd3/fd4 connected streams; unrelated non-CLOEXEC sentinel excluded by Darwin POSIX_SPAWN_CLOEXEC_DEFAULT; direct child reaped. Failure blocks the corresponding launch design. |
| Peer API behavior on this kernel | LOCAL_PEERTOKEN errno, child last_pid match and getpeereid consistency after the child writes. Boolean checks on self-created sockets, **not** immutable caller identity or app signing authority. |
| Actual sealed caller / issuer | Still required: a reviewed fixed launcher and foreground executable/signature policy, kernel credentials tied to that exact launch, private descriptor custody and exec/replay threat handling. Neither root UID nor this probe supplies it. |
| Actual config provider | Still required: a source-backed original local identity plus matching auth selfAuthId, selected permitted local network provider and display/profile commitment, all assembled within the same owner/deadline. This probe reads no identity or network addresses. |
| Independent recovery | Still required: a pinned guard incarnation/durable directory and separate observations for original exit, Apple jobs/processes, BTstack absence, baseline registration, actual OFF and fence finalization. Probe child cleanup supplies none of those receipts. |

Do not run takeover/recovery to obtain metadata. This first window authorizes
no Bluetooth/hotspot ownership change, daemon launch/unload, pairing, helper,
identity, entitlements/trustcache, installation or receiver Start. A successful
report leaves issuer_authority=0, independent_recovery=0 and
production_admission=deny-all. Actual effects and visible phone frame
acceptance need their own later bounded target window.

## Fixed implementation references

OpenHC 8132399bea6aa86d68da6d3e1d9e3e001c0a7643,
WirelessReceiverSession.kt: original same-owner auth/network/teardown order.
Showcase ce9d1d50758f67307deb3f00c901a8e82894930c,
btstack-rootless/README.rootless.md and source/carplay_bt.m: rootless
BTstack route and real controller address source, not a fabricated identifier.
Continue Theos arm64 rootless DEB and ldid -S; this tool introduces no Apple
certificate/TestFlight route. Existing candidate and full acceptance details
remain in [RECEIVER-CANDIDATE-FIELD-CARD.md](RECEIVER-CANDIDATE-FIELD-CARD.md).
