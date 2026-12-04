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
archive (version `0.1.1`) in `theos/scan-no-radio-once/packages/`. Do not use
`0.1.0`: it names the rejected `/private/var/run` namespace. Before deployment, record its
SHA-256, audit control/data members with `dpkg-deb`, and verify the actual
Mach-O platform/arm64 slice, minimum iOS 15, ad-hoc signature and absence of
additional entitlements per project practice. Expected regular data files
(root-owned, with only the executable marked executable):

- `/var/jb/usr/libexec/openhc-no-radio-once/openhc-no-radio-job-probe`
- `/var/jb/usr/share/openhc-no-radio-once/org.openhc.no-radio-once.plist`

Reject unexpected members, maintainer scripts, path substitutions or any
changes to the existing PING, Showcase, or Owner. The CPU/build check alone
is not an archive audit or proof that iPadOS accepts the load.

## Fixed runtime namespace and read-only ACL preflight

Use a dedicated `/private/var/openhc-no-radio-once` leaf, owned by root,
mode 0700. The recorded target `/private/var/run` is root:daemon 0775:
0700 on a child there cannot prevent a writer of the parent from replacing
its name. `/private/var/root` (recorded root:wheel 0750) would require the
same ancestor and ACL verification plus another component in a personal
home namespace; it adds no demonstrated protection for the system-domain
job. The direct leaf adds one temporary directory, needs no data from the
root home, and is independent of `HOME`, app containers, and rootless
package placement. Neither candidate's recorded mode establishes ACL safety.
Do not change any ancestor's mode, owner, or ACL or fall back to another path.

Before provisioning, the coordinator should check `/`, `/private`, and
`/private/var` individually, in that order, for physical directories with
UID 0, no non-root mode write bits, and no extended ACL. After provisioning,
repeat for those ancestors and the leaf; also check the log and, once bound,
the socket for expected type, UID 0, exact 0600 and no ACL. Record numeric
UID/GID, mode, type and device/inode for comparison before collection and
cleanup. Separately apply the same no-untrusted-writer requirement to the
installed program/manifest and their physical prefix; the runtime check
cannot validate the package path.

The target currently has GNU `ls` only (`-e` rejected) and no `getfacl`;
ordinary mode output is not ACL evidence. `AclProbe.c` is a standalone,
read-only check, excluded from both the DEB and launchd. It takes exactly one
profile and no caller-selected paths: `ancestors` checks `/`, `/private`,
`/private/var`; `prepared` adds the directory and log; `bound` adds the
socket. It stops on the first failure. `prepared` does not assert socket
absence; still check that separately before bootstrap. This tool deliberately
does not inspect or resolve the package's rootless prefix.

For each object it calls Darwin `lstatx_np` (no follow on the final
component), then `filesec_query_property(FILESEC_ACL)` on that snapshot. A
nonzero value is **present** and rejected. A zero needs matching metadata,
`pathconf(_PC_EXTENDED_SECURITY_NP) == 1`, and unchanged identity/metadata in
a follow-up `lstat`; otherwise do not treat an empty or unsupported result
as absence. `ACL=unknown` includes the stage of failure (missing symbol,
lookup including ENOENT, query failure, unsupported ACL volume or unstable
metadata); never use a fallback to mode only. Present/unknown/metadata
rejection return 78; invalid invocation returns 64. Exit 0 is a bounded
observation, not an authorization token or an atomic namespace lock.
Preflight and observation must use the verified administrator maintenance
window; stop on a collision, change or uncertainty. The launchd JobProbe's
ordinary `lstat` checks still do not inspect ACLs.

### Standalone build and controls (coordinator only)

```sh
python3 scripts/test-no-radio-acl-darwin.py
```

This checks actual iPhoneOS SDK declarations and links a disposable arm64
witness against the exact APIs at minimum iOS 15; it never runs the witness.
It tests the same checker core under macOS with ACL-free and explicitly
ACL-marked directories, a symlink and a missing path. The only ACL changes
are to test-owned Mac temporary directories; they and the link outputs are
removed by the test. SDK header/stub evidence (inspect `sys/stat.h`,
`sys/fcntl.h`, `sys/unistd.h` and `libsystem_c.tbd`) is compile/link evidence,
not proof that target iPadOS exports the same symbols or that its volumes
support ACL reads. The implementation uses Apple's Darwin libc filesec
semantics, not a guessed iOS xattr name.

After review and successful controls, build one raw binary on the project Mac
(no packaging, no entitlement file) in a fresh temporary directory:

```sh
acl_work="$(mktemp -d "${TMPDIR:-/tmp}/openhc-acl-build.XXXXXX")" &&
  acl_probe="$acl_work/openhc-no-radio-acl" &&
  xcrun --sdk iphoneos clang -std=c11 -arch arm64 -miphoneos-version-min=15.0 \
    -Wall -Wextra -Werror theos/scan-no-radio-once/AclProbe.c -o "$acl_probe" &&
  ldid -S "$acl_probe" && shasum -a 256 "$acl_probe"
```

Audit the binary's platform, signature and absence of entitlement payload
before any transfer. Run only from an independently verified private rootless
temporary path chosen by the coordinator, outside the runtime namespace being
measured. Use no transfer fallback that changes trust or permissions on
ancestors. Preserve output and exit status, then unlink only the uploaded
binary proved to be this run's copy and `rmdir` its owned staging leaf if one
was created. On the Mac, `rm -f "$acl_probe"` and `rmdir "$acl_work"` only for
the exact paths from this successful `mktemp` invocation. The helper creates
no files on the target and requires no launchd or package cleanup of its own.

## One bounded system-job observation (coordinator only)

1. Before activation verify target identity, the physical rootless prefix,
   ownership, modes, no untrusted symlinks or effective ACL/namespace writers,
   and audit both installed files against the archive. Check for collisions
   with the label `org.openhc.no-radio-once`, package ID, and the runtime leaf
   `/private/var/openhc-no-radio-once`. An unknown query is not proof of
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
   `/private/var/openhc-no-radio-once/job.sock` (if still present, verified
   as its owned socket) and `/private/var/openhc-no-radio-once/probe.log`
   (verified as its owned file), then `rmdir /private/var/openhc-no-radio-once`
   for the exact owned leaf. Check recorded identities before removal; no
   recursive deletion, broad kills, or changes outside this probe's owned
   objects. This revision does not own any path under `/private/var/run`
   from a previous trial; never clean it up by inference.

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

## Matched entry-point pair (standalone, not part of the DEB)

The first ACL preflight on iPad5,1 (19H422) was killed with shell status 137
and no output. That does not establish whether it entered `main`. The
recorded Mach-O comparison found matching architecture, deployment target,
SDK and libSystem linkage against the already running PING, but different
RPATHs, code identifiers and deployment contexts. This pair holds the
build/link/signing rules constant **between its members**; it is not a PING
replacement, and neither sample supplies a cross-context positive control.
It deliberately keeps the failing helper's **no RPATH** direct-link shape
rather than changing the program and the loader search paths at once.

Both compile the same `EntryPair.c`; only `OHC_ENTRY_ACL` differs. Both use
normal iOS startup and the standard `libSystem` `write(2)` wrapper. The
baseline executes no ACL code. Do not replace libSystem with a private raw
syscall or custom entry/loader to make an otherwise unsupported no-libc
executable. No other dylibs, entitlement file, trust change or package.
Both get the same new project diagnostic identifier, not PING's identifier.
The binaries necessarily have different content hashes and load/import
sizes; ACL symbols are resolved after the first marker, not imported by
name at launch.

Exact manual `macos-15` runner commands (coordinator only, after review;
this is not a workflow dispatch or package/install step):

```bash
set -euo pipefail
export DEVELOPER_DIR=/Applications/Xcode_16.4.app/Contents/Developer
xcodebuild -version
xcrun --sdk iphoneos --show-sdk-version
brew install ldid-procursus
brew list --versions ldid-procursus
signer="$(brew --prefix ldid-procursus)/bin/ldid"
bash scripts/build-no-radio-entry-pair.sh "$signer" "$RUNNER_TEMP/openhc-entry-pair"
```

The script expects a new output directory and fails on an audit mismatch.
Preserve the two raw executables, `SHA256SUMS` and per-binary audit text from
that directory; no files from PING or Showcase are inputs. For an offline
Mac build use the same command with a fresh private temporary parent in place
of `RUNNER_TEMP`. Reuse neither an output directory nor a binary from a failed
build. Audit compares both iOS build records, requires arm64/iOS 15 and SDK 18.5, exactly
libSystem, no LC_RPATH, the shared identifier, ad-hoc verification and no
entitlement payload. Keep the raw signer/loader audit with the results.

If the coordinator subsequently approves an on-device comparison, verify
both hashes after transfer and use **one verified private staging leaf**,
the same user, shell, working directory, permissions, stderr capture and
bounded execution for both. Pass **no arguments**. Check stderr capture with
an independent shell marker first; do not reuse the production log or write
under the job's runtime leaf. Run the baseline once. Only if it reports
both fixed markers and exits 0, run the ACL variant once in the same
context. Stop on partial/truncated capture, signal, timeout or ambiguity:

- `OHC_ENTRY=main` is the first application marker for both. No marker means
  **not observed**; it cannot distinguish loader/admission, early failure,
  or loss of stderr. The baseline then emits `OHC_ENTRY=baseline-complete`
  (0); unexpected arguments (64) and unsuccessful marker writes (74) are
  not successful controls.
- The ACL variant emits fixed `before-*` markers for symbol lookup, filesec
  allocation, `lstatx_np` on `/`, ACL property query, and filesec release.
  The last marker locates a bounded stage, not the underlying cause of a
  signal. Missing symbol, allocation, stat or query failure returns 78
  with its marker; release is attempted on every allocated normal path.
  A completed query prints `property-present` or `property-not-reported`
  (0 for either). Not reported does **not** prove absence or storage
  support, and no result here substitutes for the full ACL preflight.

The programs create no target files. After evidence capture and confirming
both exact invocations have exited, unlink only the two verified uploads and
any captures this invocation created, then `rmdir` the recorded staging leaf
if empty. No broad kills or changes to existing installations, directories or
protection controls. Runner artifacts can be kept for audit; otherwise remove
only the named executables, `SHA256SUMS`, and their generated `.build.txt`,
`.loads.txt`, `.signature.txt`, `.entitlements.txt` and `.codesign.txt` files
from the new output directory, then `rmdir` it.
