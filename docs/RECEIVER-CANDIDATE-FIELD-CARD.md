# Receiver R1 — default-deny integration candidate

Current base: c24925d83345ff191e6f69cb62993958ee86216d; owner run
46272604594 failed at injected send_failure because simctl launch returned
nonzero before exact PID certification. That run retained no launch return/output
classification, so its environmental cause remains unknown; the current
uncommitted candidate adds bounded sanitized launch evidence without relaxing
nonzero/PID predicates. Its own UI socketpair, media-pipe, package and source-cmp
gates have NOT RUN. The candidate has no device binary. App bundle
com.gcbond.openhc-scan-demo/executable OpenHCScanDemo retains package layout and
version0.1.0; App build2, revision receiver-r1-default-deny, name OpenHC Receiver.
The delivery inventory has exact source/diff hashes; no new DEB, Apple compile or
device execution is claimed locally.

## Gaps and exact seams

| Boundary | Existing implementation / seam | Offline work in R1 | First target proof |
|---|---|---|---|
| Start → native/private FD/caller | ScanOwnerForeground START/STOP; ScanBrokerProcess unavailable; ScanOwner/Peer default-deny | Uninstalled ScanLaunchCandidateMain + fixed unavailable backend; full audit-token/instance/generation binding contract and separate-link simulation; App restart remains fenced | Reviewed rootless launch chain, private connected FD provenance, race-free kernel caller/endpoint binding |
| Owner/lease/guard | ScanOwnerRuntime → ScanLeaseAdapter; productionAdapter nil; independent ScanGuardProcess fixture | ScanLaunchCandidate arms before start, queries same independent actor; missing/stale/unverified restore cannot unlock; existing lease grammar reused | Target exclusive ownership, immutable deadline, sole heartbeat, independent recovery actor effects and authoritative restart lookup |
| Config/BD_ADDR | ScanReceiverConfig, trusted in-memory bridge/auth/network inputs; no loader | No placeholder address/credential loader; video assembly rejects selfAuthId/input deviceId mismatch | Supported read-only address API/permission and coherent trusted config origin (contents not collected) |
| FE35 → QR/PIN | ScanReceiverSession RFCOMM+SDP; runtime publishes real readiness | Receiver consumes owner events, checks generation and nonextending absolute deadline; Stop/background/EOF withdraw | Both actual registrations, same-generation pairing publication; never record QR/PIN |
| FE36 → WiFi/TCP | Existing auth/network/worker retain original owner/lease | Video opt-in into original runtime; actual connected-socket observation, no second PIN/key/lease | Same-session auth, network ownership, peer association and TCP accept |
| DMSDP → media | NearbyReceiverDeviceMessages command104; optional display binding absent by default | Exact display-only 104 mask8→102 branch requires validated explicit profile/density and the same already-configured HiSight consumer; no defaults, audio/control or readiness claim | Trusted launcher FD delivery/revocation and original-owner result path to foreground sink; actual decode/enqueue then independently visible frame |

Fixed references: OpenHC@8132399bea6aa86d68da6d3e1d9e3e001c0a7643,
core/session/.../WirelessReceiverSession.kt (one pinCode, auth before network,
same nested receiver/ordered teardown), ReceiverConfig.kt (address/config
binding, optional audio/mic/input). Showcase@ce9d1d50758f67307deb3f00c901a8e82894930c,
btstack-rootless/README.rootless.md (separate rootless daemon/transport/hardware
dependence). References do not authorize Showcase execution, file replacement,
helper installation or an assumption of identical target APIs.

## Call path and limits

Installed entry: main → OHCReceiverDelegate → OHCReceiverController Start →
OHCScanOwnerForeground.productionClient → **nil / fixed blocked reason**.
No launch, public socket lookup, arbitrary path/FD loader, environment/defaults
grant, local PIN generator, delayed-ready or synthetic fallback exists. The
production App source list no longer links the PING/demo helper client. Original
UI70 remains a test branch; it cannot enable production factory/core admission.

After a separately implemented/reviewed trusted launcher exists, the private
foreground client uses existing START/STOP/BACKGROUND. Owner alone controls the
lease. STARTED carries original owner deadline; later publications carry retained
min(owner, common) absolute deadline, never a fresh timeout. Real dual-ready
PAIRING_READY alone contains original QR/PIN. ACCEPTED clears pairing, common
AUTH_HANDOFF preserves the same PIN internally, successful auth privately stores
the continuing-session key, and network/TCP stays in the same worker/owner/lease.

Internal configureVideoAuthentication:trust:network:profile:sink: opts into
existing enableLiveControl/enableHiSight BEFORE handoff. No new authenticator,
crypto, wire service or detached session. Profile must fit the sink's fixed
decoder bounds and disable unimplemented inputs. Observer forwards to the real
sink; only an actual enqueue-counter increase after successful consumption can cause the
first-frame notification. Same owner/common fences are checked again before
publication. Consumed/dropped units are not first frames. Existing cancellation
closes that SAME sink. Enqueue does not prove a human saw pixels or device trust.

A root actor cannot receive UIKit's AVSampleBufferDisplayLayer object across a
root/mobile process boundary. Internal media opt-in requires a same-process sink.
**Deployment FD/media ownership is unresolved**: prove the target privilege and
process route before connecting the UI surface to native processing. Never pass
a pointer across processes, serialize a key, expose an endpoint, or repurpose
the Simulator relay as production authority.

The bridge handles command104 conditionally: it emits the pinned 102
display1/serviceType8 descriptor only when receiver config carries an explicit
validated display profile/density and the same consumer already configured on the
HiSight path. No config, no peer identity or a mask without bit8 returns
DMSDP_SERVICES_EMPTY. The App has no production profile/provider, and this branch
does not establish foreground FD ownership or a frame-result path. It claims no
audio/mic, touch/key/UIBC, projection readiness or phone connection. QR readiness,
AUTH_HANDOFF, TCP accept, PLAY, service declaration or an accepted/dropped unit
alone never proves a visible projection.

## First user participation: bounded read-only target evidence

No device operation is authorized/performed here. First needed iPad participation
is **before launch/admission enablement or a phone session**: user confirms target
and permits narrow read-only capability evidence. Do not install this unreviewed
patch to obtain evidence.

Record only model class, OS/build, jailbreak/rootless layout and exact candidate
build/DEB hash once available; omit serial/UDID/accounts/address values. A reviewed
read-only probe should report numeric success/unsupported/errno classifications
for caller token/endpoint metadata APIs, private FD connected/type/CLOEXEC
provenance, and availability/permission of chosen local BD_ADDR/network APIs.
Do not query identity stores, export addresses/PINs/keys/payloads, dump argv/env,
system logs or credential-bearing settings. Do not start/replace a daemon, take
Bluetooth ownership, toggle radios/hotspot, run Trial/helper/Showcase or exercise
recovery to collect metadata. API existence alone is not launch/caller/recovery
proof. Actual recovery effects need a separately authorized bounded target test.

Use these facts to implement/review launcher, independent recovery and network
providers. Production admission must remain denied until those actual predicates
are proved. Current Start must show TRUSTED_LAUNCH_FD_CALLER_RECOVERY_UNVERIFIED
with no QR/PIN, helper request or fake readiness. Stop/background keep pairing hidden.
Once a nonnil client has begun, Start also stays disabled after Stop, background,
EOF, expiry, CLEANED, worker return or local WITHDRAWN. Only a trusted independent
guard/lease restoration result for that same owner generation may unlock it.
The App has no such restoration publisher yet, so this candidate intentionally
keeps that fence closed indefinitely after any actual client start; local UI
withdrawal, Stop-send or cleanup status cannot substitute.

## Later separately authorized field sequence

1. Bind exact reviewed candidate commit/build/run/DEB and trusted route. Confirm
   independent guard/original lease armed before takeover.
2. Start once; show QR/PIN only after genuine RFCOMM+SDP readiness. User may scan,
   but never copy/log QR/PIN. Keep original owner/common generation/deadline.
3. ACCEPTED withdraws QR; same-PIN FE36 verification precedes network creation.
   Record fixed stages/bounded counters only, never authentication contents.
4. Prove actual association/TCP accept under that lease. Valid local service
   declaration must exist before calling the device projection-ready.
5. Require HiSight negotiation, actual H264 decode and enqueue count>0. Record
   visible first frame separately. Audio/input stay unavailable until proved.
6. Stop/background/expiry hide QR/PIN immediately and revoke via existing path.
   Require typed cleanup AND independent recovery. Stop sent, worker return,
   socket EOF, CLEANED or UI withdrawal alone does not prove restoration. On
   uncertainty retain fence/delegate to original guard; do not start another owner.

After coordinator review, existing owner CI still must run full CID47,
integrated13/four enqueues, video210/VT, UI70/systemQR3, dual DEB signing and final
source cmp on new bytes. New fence/default-deny UI checks supplement those gates.

The existing UI carrier also executes three bounded real socketpair scenarios
against the actual foreground adapter: START command, length-prefixed JSON,
accepted STARTED with original generation/no pairing material, pure fence bind,
valid pairing, stale-generation rejection, EOF/Stop withdrawal and attempted
deadline extension rejection. These synthetic private frames prove adapter
wiring only; they are not original-owner execution, genuine FE35 readiness or
independent restoration. No test factory opens production admission.

## Consolidated launch/recovery candidate and precise deployment blocker

Offline executable: `zig cc -std=c11 theos/scan-owner/ScanLaunchCandidateMain.c
theos/scan-owner/ScanLaunchCandidate.c theos/scan-owner/ScanLaunchUnavailable.c
-o openhc-scan-launch-candidate` (one command, platform executable suffix as
needed). Invocation has no arguments and only inherited private bootstrap fd3.
It always exits78 with the unavailable linked backend. It is not installed,
setuid, launchd-registered, or selected by either production Makefile. This is
an executable denial boundary, NOT a working trusted target launcher.

`ScanLaunchCandidate` is the reviewed-backend integration contract: fence before
lookup, full caller and independent guard audit tokens, launch-instance16,
generation/policy epoch/connection/original deadline; arm guard before starting
the original executor; one Stop request; fresh same-actor query sequence and
full binding comparison. Restart queries authoritative outstanding ownership,
including after expiry; it cannot infer IDLE from an absent client. Restoration
requires original execution exit, Apple jobs restored, baseline registration,
independent OFF observation and guard finalization together. It cannot be
published by UI/worker JSON. Tests link an inert backend separately and use the
existing lease grammar, not a production injection flag. Backend calls must be
bounded by the existing transaction/lease; no such target backend is supplied.

Exact fixed-effect mapping for a future backend is existing Trial
`scripts/btstack-power-trial.py` arm/takeover/restore plus
`scripts/btstack-power-recovery.sh`: exclusive root-only active directory;
independent launchd guard ready before takeover; unload bluetoothd then BlueTool,
verify absent; unload old baseline BTstack, verify absent, remove only its known
socket, load baseline BTstack. Recovery is guard-owned: restore Apple jobs
including BTServer.le, register baseline BTstack, independently observe OFF,
then disarm guard/release fence. Shell RESTORED alone is insufficient. Fixed
paths remain the existing rootless launchctl/timeout and known plists; no caller
path, shell command, arbitrary root RPC or UID/PID/path/PONG-only trust is added.
Existing `scan-owner-process-fixture.c` exercises socketpair/fork/exec fd3/dir4
and independent guard in host fixtures; it does not prove target caller trust.

The missing native backend is a real blocker: establish available race-free
caller/exec identity and private-FD delivery APIs on this rootless iPad, which
trusted service owns lookup/restart state and independent recovery transport,
and how the original fixed effects map to native bounded calls. Kernel peer
metadata alone does not prove the running signed launch instance. Do not turn
the backend on, install this candidate, or substitute an asserted verified bit.

## Display-only declaration and foreground media route

Pinned `DmsdpConfig.Display` / `DeviceMessageHandler` prove serviceType8,
serviceId display1, command104 mask8 → command102; properties4001=density,
1009/1010=screen dimensions, status={}. Device101 uses1005/1006 video dimensions,
1012/1013 screen dimensions,1011 DPI,1015 FPS,1014=1 H264, optional1016 GOP/
1017 bitrate. ReceiverDisplayCandidate supplies only these fields from an
explicit bounded profile/density to the conditional live104 handler branch.
Command103 status is not a capability grant. Peer display port is negotiated
module5/type−1, exact EA(101)+EA(port1..65535), not an invented local port.

The proposed compressed-AU boundary keeps crypto/control state inside the
original owner and moves compressed Annex-B only through a dedicated private
AF_UNIX channel. ScanVideoChannel framing binds launch instance, original
generation/deadline, peer/profile commitments, sequence, size and PTS, with one
bounded slot, nonblocking partial I/O and EOF/Stop zeroization. The pipe source
uses readiness events and calls the supplied authorization predicate before each
read/write. This remains a candidate interface and separate carrier test: no
trusted launcher provisions both FD ends, no production caller instantiates the
pipe, and no same-owner enqueue-result channel connects it back to the UI. The
existing runtime still consumes video directly in its own process. Do not infer
root/mobile ownership, lease revocation or visible output from the interface.

The existing HiSight runtime path still sends decrypted AUs directly to its
same-process OHCAppleVideoSink and publishes only a successful enqueue-counter
increase. The new OHCForegroundVideoPipe uses serial read/write readiness sources,
per-I/O authorization/revocation callbacks, one bounded AU slot, partial-I/O
accounting and generation-bound terminal results. The Apple carrier exercises
that pipe separately; it is not instantiated by OHCScanOwnerRuntime or packaged
as a trusted root/mobile route. The required original-owner descriptor grant and
same-owner enqueue-result channel are absent, so transfer results are not frame
evidence. New carrier checks cover a bounded large-AU socket partial-write/EAGAIN/re-readiness/short-read
round trip, expiry denial before read, one-slot backpressure, EOF and buffer
zeroing/release; these Apple cases are NOT RUN on Windows. iOS15.8.8 ABI, root/mobile FD
grants, layer ownership and visible pixels need target evidence. Transfer is not
decode, enqueue or display.

Whole-fixture validation adds actual production socket short-read/backpressure
load with controlled withheld reads, two ordered fragmented AUs, duplicate
rejection/original-FD retention and EOF cleanup. No fixed sleep, deadline widening
or swallowed error. Current run's later simctl nonzero launch has no retained
return code/stdout/stderr/PID proof; it is not a proved socket scheduling defect.
Keep that gate failing until process isolation is established; do not accept a
nonzero launch merely because native result files exist.

## 2026-11-30 software follow-up

The offline candidate now wires ScanOwnerRuntime's real HiSight call through
OHCScanOwnerVideoConsumer when a trusted provider supplies an already-bound
foreground endpoint. OHCForegroundVideoPipe carries bounded compressed AUs in
one direction and exact generation/peer/profile/sequence-bound OHVR result
frames in the reverse direction; the writer slot remains occupied until its
matching result, and the owner executor checks the original deadline and
revokes on Stop, expiry, EOF, close or cleanup. The result counters keep
decoded, enqueued and displayed separate, so no transfer or enqueue is called
visible output.

ScanLaunchCandidate also exposes actor-bound revoke/query/recovery-complete
wrappers. The linked deployment backend remains unavailable, productionClient
is nil, and no target API proves launch-instance/caller identity, descriptor
provenance/CLOEXEC/revoke authority, independent guard recovery, or root/mobile
decoder ownership. The candidate is therefore source-complete for review but
still deny-by-default; Apple compile/runtime, target metadata and visible-frame
gates remain pending.
