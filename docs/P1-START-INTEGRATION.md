# P1 Start integration, 2026-12-07

Base: 8e01e88619dfbc9a475674207c91e9c4925d0c7e. Selected Guard source:
40e17e07aac2fd46901d2a700d4b6cdb5277a3c6. This is a selective import,
not a Guard tree merge. Core foreground, media, absolute deadline and
independent recovery observation remain authoritative. No vendor import.

`OPENHC_P1_START_LINK=1` links the actual Mach Start client, Launcher
ingress, Guard exec custody and Owner release gates. It requires an explicit
StartTrustPolicyKey.h include directory. The separate platform provider
denies every authority request; configuration readers and authenticated
packets cannot substitute for an authorized receiver configuration,
independent observer custody or device effects ownership.

The P1 workflow builds five cooperating images and the private BTdaemon from one commit. A temporary build-only
key supplies only the public-key compile input; its private half is deleted
before build, and no Start policy is issued. Artifacts cannot perform legal
Start. The package has no service jobs, installer scripts or receiver identity.
No install, launchctl operation or device access is part of this workflow.

Acceptance here: Linux/Darwin custody, failure and recovery fixtures; iPad
arm64 compilation and five actual linked images, package audits and a manifest
with source SHA, binary SHA256, CDHash, entitlements and dependencies.
Host fixture acceptance does not establish real iPad startup.

Remaining first-gate work: actual trusted platform/issuer/observer providers,
official iPad-applicable receiver configuration and separately approved device
deployment/acceptance. Auxiliary roles must join the same source/signing
manifest when implemented. Next gates require user confirmation.

The direct Mach Start path uses five cooperating binaries. `OHCST004`
reserves the old Receipt Issuer slot and pins the five images plus the
separately built private BTdaemon. The five images must embed the same
public verifier and epoch. The independently authenticated BTdaemon is
pinned by its signed arm64 CDHash. The detached policy signature also
covers the approved receiver asset digest and media presentation fields.
CI records the daemon CDHash and the five package image CDHashes. An
operator can prepare and seal the policy with `start_trust_policy.py
prepare --direct-start` and `seal --direct-start` against those images
using the independently held signing key. The policy tool receives only
the public key and the detached signature.

The App, Launcher, Guard and Owner require `OHCST005` or `OHCST006` for
normal Start. `OHCST006` additionally binds the controller in the signed policy
and is required without a compiled controller pin. For either shape, use `--direct-start --media-peer <commitment>
--media-values <sw> <sh> <vw> <vh> <fps> <dpi> <gop> <bitrate> <device-type>`
with both `prepare` and `seal`. The tool derives the profile commitment
and advertised video dimensions. GOP and bitrate use zero for absent
values. The signed canonical record carries single-finger touch capability.
At runtime the policy decoder checks its shape, dimensions and commitment,
and the Owner config constructor reconstructs the corresponding HiSight
profile and recomputes the commitment before assembling the receiver.
The original Guard also constructs and checks the signed HiSight profile
and opens the protected trust store read-only under the same Start deadline.
These checks precede acceptance of the protected receiver record. The
original Guard marks that same custody eligible for transfer only before the
original deadline. The Owner compares its snapshot to the exact v1 record
retained by Guard and pins an inert, single-use Nearby entry. Neither its
construction nor Guard configuration preflight requires a hotspot. The
entry checks generation/deadline and samples hotspot OFF/down **after** FE36
authentication and private key commit, before Wi-Fi advertisement or socket
creation. The platform backend still denies because no independently
recoverable hotspot provider is linked. This denial ends the session without
inventing a hotspot, pairing result or media result.
Once
it returns a listener, the device Owner requires the configured IPv4 on the
live `bridge100` interface and verifies the listener's Darwin `IP_BOUND_IF`
scope before publishing its port. The same index scopes the DMSDP, HiSight,
and speaker sockets. The network provider must still independently attest
that the authenticated phone is associated with this hotspot. Independently,
the Owner now checks advertised BSSID and frequency against the fixed `ap1`
radio in host AP mode, then confirms that exact AP contains the FE36-reported
station in a fresh driver table before accepting bootstrap TCP. These are
read-only compatibility queries; neither a failed query nor a station-table
entry substitutes for AP ownership, the station-to-IPv4 check, or cleanup.
The ioctl layout is tested with synthetic replies and compiled for iPad;
operation on iPad5,1 / 15.8.8 remains unverified. The device Owner also checks
actual TCP endpoints against the pinned hotspot addresses and requires a
unique, unexpired `bridge100` kernel IPv4 neighbor entry for the station.
The private Darwin routing-table read is bounded and never initiates ARP.
An unavailable or redacted table denies. Target support for that read still
needs device validation.

At the post-FE36 boundary the original Owner checks that Personal Hotspot
reports OFF and `bridge100` is down before considering network admission. The owned hotspot
lifecycle can request ON once from that baseline, but treats ON as ready only
when the system reports ON and the bridge has IPv4. After a possibly delivered
ON, Stop issues one compensating OFF and requires a new OFF/down observation;
request success alone is not cleanup. The effect backend is not a grant and
is not yet invoked by the Owner. Starting the system service, obtaining
session-valid hotspot credentials and independent cleanup after Owner death
remain gated; no Wi-Fi discovery or power overrides are made by this link.

The Launcher now reserves an exclusive, root-only private BTstack namespace
under its Start lock and supplies only the exact session name and device/inode
pin to the signed Observer. Observer independently opens that directory,
checks it is the only entry in the namespace, and does not use shared BTstack.
The authenticated Launcher-to-Guard offer also carries that same session pin.
Guard reopens and holds the original inode before accepting custody; no second
session or caller-selected path is allowed. The signed daemon artifact remains standalone and is not installed. The P1
recipe embeds the same verifier pin in the daemon and checks its own
policy image and the signed Guard parent before refusing unavailable issuer
provisioning. The verifier alone does not authorize a role or initialize radio.
After the Guard's authenticated turn, it serves the bound PREARM / RUNNING /
FINAL loop. The live private daemon must match its signed CDHash, installed
program, sole process, original Guard parent, retained incarnation and durable
session pin before the Observer asks for controller state. No standalone
BTdaemon is installed or executed by this change. The Guard still lacks the
private daemon launch/provision and Owner release links; an unfinished
transaction preserves its private session and recovery data rather than
clearing them on an unverified exit.

The collector checks the same journal snapshot before and after sampling;
records an Observer-local timestamp only when VERIFY_OFF independently matches
the Apple baseline and the private listener/process are absent; and requires
a fresh equivalent sample at FINAL. It rejects a restarted Observer without
the prior checkpoint, a changed baseline or a skipped finalize sequence. This
timestamp does not replace the earlier authenticated HCI OFF witness while
the original private daemon is still live.

### First device scan: gating and signature inputs

| Transition | Requirement |
| --- | --- |
| App Start / authenticated Launcher request | Offline-project P-256 public key and epoch embedded in the build; matching detached-signed `OHCST005` or `OHCST006` installed. Package CDHashes alone are not the Start policy. The App checks the fixed policy path before contacting Launcher and logs `OPENHC_START_POLICY_MISSING`, `OPENHC_START_POLICY_UNREADABLE`, or `OPENHC_START_POLICY_INVALID` without policy contents. |
| Launcher/Guard admission and original Owner | Approved exact v1 receiver digest, same Keychain access group on Launcher/Guard/Owner, actual protected item, local Bluetooth address and protected trust. Signed media peer/profile/dimensions are currently bound into Start and checked before QR; live frames and media transport are not. |
| Before Bluetooth effects | After configuration preflight, the device Guard denies a missing recovery backend before handing off to the Observer, acknowledging custody, or opening the recovery journal (`OPENHC_START_GUARD_RECOVERY_BACKEND_UNAVAILABLE`). A complete backend still needs pinned private BTdaemon provision/release and independent Stop/recovery. |
| Original Owner to iPad QR | FE35 dual readiness and original foreground fence. App logs `PAIRING_QR_DISPLAYED` after rendering without QR text or PIN. Then check `CONTROL_CONNECTED` and `FE36_AUTHENTICATED` for the same generation. |
| After FE36 key commit | Hotspot eligibility, AP/credential facts, association, scoped TCP, and then live HiCar video. None is claimed by QR display. |

On the formal Start path, the Launcher binds the Observer and transfers its
socket in the Guard custody offer. In `4287361`, the Guard sent the Observer
turn before checking configuration and backend readiness. On refusal, the
Observer was already expecting bound recovery traffic and exited abnormally
on EOF, so the Launcher kept the empty private-stack reservation.

The Guard now reaches those same gates while the Observer still awaits its
turn. The current backend returns false, so the Guard exits 78 and closes the
original custody stream without an acknowledgment. EOF before the turn lets
the Observer exit cleanly within its original wait. The Launcher can remove
the pinned empty private-stack reservation after reaping the Guard, confirming
that no journal was created, and reaping a clean Observer. A missing exit,
missed deadline, or unexpected journal still leaves cleanup subject to the
existing proof requirements. A successful future readiness check would still
require verified Observer adoption and independent PREARM evidence before
arming effects.

Offline verification for this change covered the Guard source-order check
(fails on `4287361` and passes with the fix), the Windows native recovery
suite, and the inert `GUARD_RECOVERY_UNAVAILABLE_DISPATCH_DENIAL_OK` test. The
Guard entry compiled with the custody flags for macOS arm64. The Observer and
unavailable backend also compiled for that target. POSIX spawn fixtures were
cross-compiled for Linux and did not run. The iPhoneOS SDK and Darwin runtime
were unavailable on the Windows host. Device cleanup and Start remain
unverified on hardware.

The production App distinguishes a missing local policy, a rejected receiver
configuration, and an unavailable Guard recovery backend. A pre-PREARM Guard
refusal travels on the same post-exec custody socket, with the Launcher
rechecking the exact Guard identity. The Launcher sends only an allowlisted
numeric refusal on the original Mach send-once reply; the App verifies the
kernel audit trailer against the signed Launcher pin before presenting it.
The transport disposal witness only bounds how long Launcher stays alive for
the App's check. It carries no grant or recovery assertion. Unknown, expired,
or unverified outcomes remain generic, and the first terminal response settles
the attempt without reopening the Start fence. No policy/configuration contents
are sent. This is denial reporting, not a recovery provider or a device result.

A standalone preparation pair (`ohc_recovery_prepare_current` and
`ohc_target_recovery_serve_preparation`) can exercise the application-owned
recovery boundary with a fresh exclusive reservation and a dedicated verified
Observer channel. The first PREARM query independently checks the baseline; the
writer appends and syncs it while holding the journal lock. Only after that
succeeds does the second PREARM query ask the Observer to read back the exact
bound NEW checkpoint and corroborate the baseline with another live sample. The
Observer checks its pinned private namespace and never connects to a listener
in this operation. Any record left behind remains outstanding, including when
witnessing fails. This is not wired to formal Start. It does not prepare a
runnable Guard, perform ARM/FINALIZE, attest controller OFF, or make the backend
ready. `ARMED` derived from the journal's recovery state is transaction metadata,
not independent evidence of a fence effect. Formal Start still refuses before
the Observer turn and PREARM until a trusted effect backend exists.

The signer is the authorized project offline key custodian, not CI, the App
or the receiver asset supplier by default. This checkout and the build
manifest establish neither an assigned custodian nor an existing authorized
key. Build inputs are the public PEM, selected positive epoch, and authorized
receiver Keychain access group. After the same-source build, the custodian
signs the prepared policy bytes outside CI; `seal` verifies the detached
signature. Do not put the private key or raw receiver record in chat, Git or
CI. The asset digest requires a decision that the proposed asset is applicable
to, and authorized for, this iPad role. Actual package files, not a previous
build's hashes, supply the six CDHashes (five roles plus BTdaemon). All six
images must carry the matching verifier pin before direct policy preparation.

For the Windows project signer, use `scripts/sign-start-policy-cng.ps1`
under PowerShell 7.4+ after `prepare` and review of the body SHA-256. Pass
the prepared `OHCST005` or `OHCST006` body, the build public PEM, the reviewed SHA-256, the
matching epoch and a new detached signature path. The script neither issues
a deployment policy nor copies a key; run `seal` against the exact build
images and authorized inputs before treating the result as a policy.

The earlier Apple Simulator regression in run 47732052841 at 8bccedee
failed at `same-peer-video-clean-control-eof:388`. Run 47753055405 at
`ffd31af` passed that case and `original-association-revoked-stops-media`.
Its focused FE36 Simulator run also passed same-session video decode and
queueing, PCM, touch, and Stop cleanup with a simulated peer and recovery
source. Device Start, radio pairing, hotspot association, and first frame
from the physical phone still require device evidence.

### Offline identity audit (2026-12-07)

The existing Android asset passed a read-only, value-free check: strict
JSON with no duplicate fields, the expected v1 root and nested field sets,
non-empty host and auth-service strings, model/submodel hex shapes, and
strict Base64 for the three Nearby fields with equal decoded lengths within
the parser bounds. No explicit role grant, certificate, or certificate chain
is present. The check did not derive an iPad identity, provision Keychain, or
prove that the asset may be used as an iPad receiver. In particular,
`authService` field presence is not proof of an authorized receiver role.
An authorized asset's acceptance by the Honor phone and the same-session
FE36 authentication result require a device scan; neither replaces evidence
of receiver-role applicability.

The device candidate must have a verified provision/release path before the
first controlled Start. Today `ohc_private_stack_daemon_provision` revokes
admission and returns false; Owner release source/Guard providers also return
false. The Observer loop can check restoration, but these links do not yet
establish custody of a real private daemon and its release into the original
Owner. The pre-device gate is a reviewed stop/rollback path for partial
startup, showing how the private daemon exits and the Apple baseline is
restored; the actual restoration still needs an independent target-device
observation. Do not treat the deferred post-FE36 network backend as this gate.
