# Inactive rootless entry-diagnostic pair — design and review gate

**Source review only. No device or CI action is implied.** The audited raw
pair from run `47313639978` was tried from one verified private SSH staging
leaf; the baseline was killed (137, no stderr), so the ACL variant was not
attempted. This does not show why launch failed or that launchd will accept
these bytes. The package tests the installed system-job context as a unit;
installation path, registration and invocation context change relative to
SSH direct exec. Do not attribute any difference to one of those variables.
Do not alter signature, entitlement, trust, permissions of existing paths,
or copy PING's identifier, settings or executable.

## Design and feasibility

- The separate DEB `org.openhc.no-radio-entry-jobs` version `0.1.0` owns two
  executables and two inert XML manifests under its unique rootless directory
  `/var/jb/usr/libexec/openhc-no-radio-entry-jobs/`. Plists are **not** in any
  auto-discovered `LaunchDaemons` directory. No maintainer scripts, triggers,
  preferences, grants, pidfiles or runtime directories are shipped. Existing
  archive ancestors may be shared by dpkg; verify compatible metadata and
  that the target's supported rootless package manager preserves its trusted
  physical prefix mapping. Stop if package installation would replace the
  mapping, alter shared ownership/ACLs, or affect other packages.
- The build pins and structurally re-audits the two exact run 47313639978
  executables, then uses `dpkg-deb` only as an archive writer. No recompile,
  relink, re-sign, or transport identity changes. The four-file allowlist
  checks bytes, type, numeric root owner/group, modes, and control contents.
- There are two fixed system jobs, `.main` and `.acl` on the package ID.
  Both specify root, exactly one absolute program argument (argv[0]),
  `RunAtLoad=false`, `KeepAlive=false`, and distinct `StandardErrorPath`s.
  No Mach service, socket, network, radio, WatchPaths, calendar, or child.
  No automatic handoff from baseline to ACL. A root operator can retrigger
  a registered label: this is a manual single-attempt protocol, **not** an
  enforced nonce, grant, or process authorization. Register at most one
  label at a time and remove it immediately after observing termination.
- **Deployment blocker:** the prior standalone ACL helper was not observed
  running in SSH; mode bits and GNU `ls` cannot prove the absence of ACLs.
  The ACL member of this pair examines only `/` after launch and is **not**
  a preflight. An independent, already verified, read-only way to check
  effective ACLs on all relevant target objects is required before install
  or bootstrap. Missing support, ambiguous inheritance or unproven prefix
  or archive placement means stop; do not use launchd or this package to
  bootstrap trust in its own paths. No substitute based on UID alone.
- Review the target's supported launchctl interface and read-only syntax for
  exact-label observation before execution. `print` output is diagnostic,
  not a stable API; missing fields or unrecognized formats are not proof
  of either launch or cleanup. The working PING is a contextual observation,
  not evidence for execution or filesystem security of these two jobs.

## Offline archive build and audit (coordinator, after review)

With Python 3 and a `dpkg-deb` that supports `--root-owner-group`, use the
already verified artifact directory as `PAIR` and a fresh destination:

```sh
OUT=org.openhc.no-radio-entry-jobs_0.1.0_iphoneos-arm64.deb
python3 scripts/test-no-radio-entry-jobs-package.py
python3 scripts/package-no-radio-entry-jobs.py --pair-dir "$PAIR" "$OUT"
python3 scripts/package-no-radio-entry-jobs.py "$OUT"
```

Retain the reported DEB SHA-256, exact source run, and archive audit. On
failure there is no approved archive; do not use a partially written file.
No package should be transferred on the basis of successful synthetic tests.

## Field protocol — conditional on closing the review gate

1. Verify the target, known admin transport, fresh archive digest, fixed
   package identity/version, absent conflicting package/labels, and absent
   dedicated install and log leaves. Record the physical resolution and
   numeric metadata for each ancestor, including the `/var/jb` mapping,
   and `/`, `/private`, `/private/var` for stderr. Independently confirm
   effective ACLs and no untrusted writers (including delete/replace on
   ancestors and inherited entries). `print` failure alone does not prove a
   label is unregistered. Ensure the package manager will not alter shared
   ancestors; unknown means stop. Do not adopt prior runtime files.
2. By the target's supported package manager, install only the reviewed
   archive, with no force flags, and verify its version and exact four
   regular data files via dpkg inventory, payload hashes and root ownership,
   modes 0755/0644 and ACL/physical-path checks; verify shared ancestors
   didn't change. Stop if either job appeared or ran without intervention.
   Separately provision `/private/var/openhc-no-radio-entry-jobs` as a fresh
   root-owned physical directory (0700). Pre-create `main.stderr` and
   `acl.stderr` exclusively as empty root-owned regular files (0600, one
   hard link); do not truncate any existing file. Record device/inode and
   verify effective ACLs and no symlinks. Those are operator-owned files,
   **not** package files; launchd may open stderr before program entry.
3. For `main` only, explicitly `launchctl bootstrap system <installed .main.plist>`.
   Then `launchctl print system/org.openhc.no-radio-entry-jobs.main` must
   show the expected exact job and program, an inactive job with zero runs
   and no PID or completion since registration. If state cannot establish
   this, stop and clean up; do not invoke. After verifying the same empty
   log, `launchctl kickstart system/org.openhc.no-radio-entry-jobs.main`
   once, with no `-k` and no retry on any response. Its exit is not the
   executable's exit. In a finite observation window, use only exact-label
   `print` to verify a single new run from that fresh registration, no
   active PID, and the same invocation's last exit status or terminating
   signal. Unbound/stale fields, unexpected start, no record, repeated
   run, or still running at deadline are inconclusive. Do not signal a
   historical PID, and do not issue another kickstart.
4. While the log leaf is protected and the job has exited, recheck the
   expected path identity, owner, mode, link count, ACL and bounded size;
   export only the two exact fixed stderr files (only the relevant one per
   job) over the verified admin channel to fresh local files and capture
   their SHA-256, byte count, and exact-label launchd evidence. For example,
   stream the verified regular log via the existing admin transport into an
   exclusive local file; no world-readable copy, glob, archive of the
   directory, or symlink following by a generic export tool. Preserve raw
   launchd output privately and redact device paths/IDs in summaries.
   No `OHC_ENTRY=main` means not observed, regardless of return code;
   shell 137 from the earlier SSH run is not the format for a launchd signal.
5. For the registered `main`, `launchctl bootout system/org.openhc.no-radio-entry-jobs.main`;
   confirm exact registration removal and no active associated program using
   the target's independently reviewed observations. Do not infer either
   solely from one nonzero `print` return. Only if main completed exactly
   once with exit 0, both expected baseline stderr markers, no ambiguity,
   **and verified removal**, repeat steps 3–4 for `.acl` with its own plist,
   unchanged fixed context, fresh verified log and one explicit kickstart.
   ACL markers and exit only classify progress through its fixed `/` query;
   `property-not-reported` is not an ACL absence result.
6. Immediately `bootout` the exact `.acl` label if registered and verify
   removal separately; on any failure only attempt exact-label cleanup for
   a registration established by this trial, never broad kills/bootout.
   If registration or stop cannot be verified, leave its files and report
   the unresolved state. Once both labels are confirmed absent and no owned
   process remains, remove only `org.openhc.no-radio-entry-jobs` via the
   package manager (no autoremove), verify its four files are gone and the
   existing services/prefix unaffected. Unlink only the individually
   verified `main.stderr` and `acl.stderr` created in this trial and `rmdir`
   the exact owned runtime leaf if empty; same for any exact owned uploaded
   archive. Do not remove unknown files, old probe leaves, or any package
   ancestor. A failed cleanup remains a blocker, not a reason to start
   another trial.
