# Uninstalled no-radio job candidate

The isolated filesystem library implements real issuance storage and one-time
consumption. Neither operation is reachable from the build-only job probe.
There is no installed service, issuer CLI, child, recovery journal, or radio
operation. Do not package or load this target as part of the deployed owner.

## Candidate system job (not installed)

Use label `org.openhc.no-radio-once`, a fixed administrator-installed probe
executable, `RunAtLoad=false`, no `KeepAlive`, no Mach service or mobile IPC,
and a single named `Sockets` entry `OpenHCNoRadioOnce`: stream, passive Unix
socket, `SockPathName=/private/var/run/openhc-no-radio-once/job.sock`,
`SockPathMode=384` (0600). Independently verify that the physical socket parent
is root-owned, exact 0700, not a symlink, and in a namespace root controls.
An administrator explicitly starts the system job; no one connects to the
socket. Socket registration itself is on-demand activation, so connecting
could also trigger it; never use a connection as the authorization event.

`launch_activate_socket` is documented for macOS and Mac Catalyst, not
iPhoneOS. The probe resolves that exact public name to observe availability,
never uses private bootstrap fallback calls, never `accept`s, and always
returns a denial. On the target, separately compare the fixed job to direct
execution as root, direct execution with an inherited lookalike FD, and a
different root job without the matching registration. Only the first may
report `candidate-socket`. Check launched service identity independently;
symbol absent, every unexpected result, or success in a negative control is
unknown, stop. Also verify the returned local address length and pathname
against the target's real socket representation. A successful check-in is
evidence for socket delivery only, not the origin of the start or the grant.
UID/PID/PPID, launchctl success, unsolicited FDs, and an unrelated job's PING
do not discriminate the sources. Mach services would expose a bootstrap
endpoint and need a different origin test; they are not a fallback.

## Persisted terms and remaining wiring

Only after independently verifying the physical root FD should a trusted
bootstrap call `ohc_owner_noradio_state_directory_open`. It walks to the fixed
private `var/lib/openhc/no-radio-once` sibling, not `owner`. Never use a supplied
path, generic inherited FD, or the state contents as authentication. Trusted
issuance and job must independently pin the same complete non-production
binding, boot UUID, scope, signing time and original deadline. The boot UUID
and monotonic samples must be available in the actual role; an SSH positive
control does not establish job availability. There is no verified source for
independent pinned terms in the job today. Do not synthesize them by reading
`terms` and passing its fields to the comparison.

Publish writes a fixed-size exclusive `terms` inode and syncs it and its
directory before exposing `published`. If the empty publication signal is
lost in a crash before consumption, deny; do not retry or repair. Consume
checks complete bytes against independent terms, then creates `spent` with
`O_EXCL`, writes the evidence, syncs file and directory, and samples monotonic
time again. Even a partial `spent` poisons the state. No successful result
before both syncs; if a crash loses an unsynced claim then no authorized child
could have started from it. This is process-filesystem behavior, not proof of
power-loss guarantees on target storage. Use one provisioned directory for
one transaction, never unlink or reuse it. All I/O failures deny; no cleanup.

An authenticated administrator entry, verified job/pinned-term handoff, and
fixed no-effect child are intentionally not wired. After evidence closes
those gaps, use the existing fixed-path spawn discipline: recheck the original
deadline, fixed argv and environment, supervise and reap only the exact child
in the backend. Service exit/crash must never restore the grant or run a
replacement child. No interaction with Showcase or production authority.

Review entry points: `make -C theos/scan-no-radio-once all` on the existing
Theos Mac; `python scripts/test-no-radio-once.py` for local filesystem tests.
