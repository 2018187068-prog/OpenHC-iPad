# Standalone no-radio job observation package

This test-only target builds just `JobProbe.c` and ships one inactive job
manifest. It never issues or consumes a grant, accepts a connection, spawns a
child, starts a session, or exercises radio/production recovery. The manifest
is deliberately in `usr/share`, not `Library/LaunchDaemons`; there are no
maintainer scripts. Neither installing the archive nor booting the device is
a request to run it. Do not incorporate it into the Owner package.

## Build and audit (coordinator only, after review)

On the project's Mac with Theos, iPhoneOS SDK, `ldid` and `dpkg-deb`:

```sh
make -C theos/scan-no-radio-once package FINALPACKAGE=1 THEOS="$THEOS" \
  TARGET_CODESIGN=ldid TARGET_CODESIGN_FLAGS=-S
```

A successful build should place the distinct `org.openhc.no-radio-once-probe`
archive in `theos/scan-no-radio-once/packages/`. Before deployment, record its
SHA-256, audit control/data members with `dpkg-deb`, and verify the actual
Mach-O platform/arm64 slice, minimum iOS 15, ad-hoc signature and absence of
additional entitlements per project practice. Expected regular data files
(root-owned, with only the executable marked executable):

- `/var/jb/usr/libexec/openhc-no-radio-once/openhc-no-radio-job-probe`
- `/var/jb/usr/share/openhc-no-radio-once/org.openhc.no-radio-once.plist`

Reject unexpected members, maintainer scripts, path substitutions or any
changes to the existing PING, Showcase, or Owner. The CPU/build check alone
is not an archive audit or proof that iPadOS accepts the load.

## One bounded system-job observation (coordinator only)

1. Before activation verify target identity, the physical rootless prefix,
   ownership, modes, no untrusted symlinks or effective ACL/namespace writers,
   and audit both installed files against the archive. Check for collisions
   with the label `org.openhc.no-radio-once`, package ID, and the runtime leaf
   `/private/var/run/openhc-no-radio-once`. An unknown query is not proof of
   absence. Stop on uncertainty or existing unexpected paths; do not adopt
   or delete any prior object.
2. Only under the verified system-controlled runtime parent, provision the
   dedicated physical runtime leaf as root, exact 0700. For stdout precreate
   only `probe.log` as a fresh root-owned regular file, mode 0600; leave
   `job.sock` absent for launchd to create. Confirm the same protections for
   these objects before interpreting results. Do not create or alter the
   grant directory, an app Library, or any production state.
3. In the reviewed maintenance window, explicitly register the archived
   manifest using `launchctl bootstrap system <installed-plist>`; no
   `RunAtLoad`/`KeepAlive`. Independently confirm the exact registered label,
   program, no initial execution and protected endpoint; if observed
   otherwise, stop and clean up the reviewed registration. Start once with
   `launchctl kickstart system/org.openhc.no-radio-once` (no `-k`). Record the
   earliest observation, last exit and that the exact job is no longer
   running in a bounded window; expected probe exit is 78. Kickstart's return
   alone does not report the probe result. There is no supervised child in
   this archive, so this cannot establish child cleanup/recovery. The named
   socket is on-demand activation; never connect to it, and never interpret
   bootstrapping, kickstarting, or receipt of a launchd FD as a grant.
4. Complete the negative controls below, then use
   `launchctl bootout system/org.openhc.no-radio-once` **only** for the registration just made;
   verify it is removed and no owned probe is running. If that cannot be
   verified, stop before removing anything it might still use. Remove only
   `org.openhc.no-radio-once-probe` with the package manager; verify the two
   payload paths are gone. If needed remove only the exact recorded
   `job.sock` (if still present, verified as its owned socket) and `probe.log`
   (verified as its owned file), then `rmdir` the exact owned runtime leaf.
   Check identities before removal; no recursive deletion, broad kills, or
   changes to system state outside this probe's owned objects.

`launch_activate_socket` is documented for macOS and Mac Catalyst, not
iPhoneOS. The probe resolves that exact public name to observe availability,
never uses private bootstrap fallback calls, never `accept`s, and always
returns a denial. Preserve the job result before running negative controls;
collect their output separately from `probe.log`. Compare the registered job
to direct execution as root, direct execution with an inherited lookalike FD
(not connected to the real job socket), and a separately reviewed temporary
root control job without the matching registration. Do not use an existing
unrelated job for the last control; remove only the registration and files
created for that control. Require `candidate-socket` in the positive and
`checkin-rejected` in each bound negative; otherwise the distinction is
unproven. Check launched service identity independently. If the symbol is
absent or any result is ambiguous, stop. Also verify the returned local address length and pathname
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

Review entry points: `python scripts/test-no-radio-job-layout.py` (source
contract) and `python scripts/test-no-radio-once.py` (isolated grant storage;
POSIX compile-only on Windows). The first distinguishing observation here is
job socket delivery, not independent boot/clock/terms provenance, durable
consumption on-device, or authorization to enable the fixed child.
