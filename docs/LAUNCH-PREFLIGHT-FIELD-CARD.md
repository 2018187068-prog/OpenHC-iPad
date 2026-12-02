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

## Issuer evidence acceptance — offline review only

This section does not authorize running the target probe above. It defines
what must be evidenced before reviewing a production implementation of
`ohc_launch_platform_open` for begin (`resume=false`) or resume (`resume=true`).
A connected FD alone is not an issuer credential.

| Applies to | Concrete witness required | Independent source | Fail-closed rule |
| --- | --- | --- | --- |
| Begin and resume: executable attribution | Evidence for the exact target OS/build that identifies the executable participating in this handoff and verifies it against an independently approved signing requirement. The evidence must bind the check to the handoff, not merely to an earlier process sample. | A supported target kernel/code-identity interface and a requirement pinned by the independent deployment policy reviewer, not by the peer. | Unsupported API, missing signer policy, ambiguous attribution, or mismatch: no actor. No PID- or UID-only fallback. |
| Begin and resume: original binding and descriptor custody | A transaction record established before handoff that pins instance, caller and guard tokens, generation, policy epoch, connection, original deadline and guard incarnation. A descriptor custody record must identify which authorized endpoint and role reached the intended recipient across exec or transfer without an unverified alias or replay. | The trusted launch/issuer transaction and independent descriptor custodian or an equivalent supported OS custody witness; not FD shape, payload fields, or worker/UI claims. | No actor on a missing or mismatched pin, unproven custody, or replay. An expired binding cannot authorize a new begin, takeover, or worker lease. |
| Resume: outstanding owner and fence | Authoritative lookup returns the same outstanding owner, full original binding, and guard incarnation. The attached actor answers a fresh same-binding query; the original deadline is preserved, even if already expired. | The independent recovery custodian's outstanding-owner record and live guard observations, not a local journal, cached reply, or worker acknowledgement. | Missing, ambiguous, or mismatched lookup leaves the fence in place; do not treat it as idle. A verified expired owner may be attached for recovery only. No renewal or worker restart; only independent recovery completion can clear the fence. |

Paper negatives (no execution):

- **Endpoint transferred:** a peer match before transfer does not identify the
  later writer. With no independently proved custody for that handoff, refuse.
- **Exec after a point-in-time sample:** an earlier code match does not bind the
  executable at use. If that binding cannot be proved, refuse.
- **Replay or expiry:** a repeated handoff cannot issue a fresh lease; expiry
  denies begin and does not preclude verified same-owner recovery under the
  unchanged deadline.
- **Resume without authoritative lookup:** remain fenced; no fresh launch or
  fence release based on local IDLE, a journal entry, or a prior acknowledgement.

**BLOCKED — target attribution and issuer provenance.** Audited Owner run
`46868489836` exercised the macOS host `LOCAL_PEERTOKEN` / Security.framework
fixture, which provides point-in-time socket attribution, not an iPadOS API
witness or proof of a non-delegated handoff. It establishes neither a supported
attribution mechanism for the target build nor a production signer policy or
real issuer. See [Darwin peer-code probe](DARWIN-PEER-CODE-PROBE.md).

**BLOCKED — configuration and recovery provenance.** Synthetic custody and
checked preflight do not establish the real source of configuration, identity,
trust, network or profile material, or its association with the pinned
transaction. Fixture exit and revocation are not independent target evidence
of original exit, Apple job/process restoration, baseline registration,
BTstack OFF or fence finalization. The deployment providers remain unavailable;
production admission stays deny-all.

## Fixed implementation references

OpenHC 8132399bea6aa86d68da6d3e1d9e3e001c0a7643,
WirelessReceiverSession.kt: original same-owner auth/network/teardown order.
Showcase ce9d1d50758f67307deb3f00c901a8e82894930c,
btstack-rootless/README.rootless.md and source/carplay_bt.m: rootless
BTstack route and real controller address source, not a fabricated identifier.
Continue Theos arm64 rootless DEB and ldid -S; this tool introduces no Apple
certificate/TestFlight route. Existing candidate and full acceptance details
remain in [RECEIVER-CANDIDATE-FIELD-CARD.md](RECEIVER-CANDIDATE-FIELD-CARD.md).
