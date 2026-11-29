# Receiver R1 — default-deny integration candidate

Base: 6c0c3fa76b5c6a091fc28d966e37f9d6101121f1; baseline owner software gates are
audited in run46249602614. This patch is NOT that tested build. App bundle
com.gcbond.openhc-scan-demo/executable OpenHCScanDemo retains package layout and
version0.1.0; App build2, revision receiver-r1-default-deny, name OpenHC Receiver.
The delivery inventory supplies exact candidate source/diff hashes; a future
reviewed commit/run/DEB hash must identify any field binary. No new candidate
DEB, Apple compile or device execution is claimed locally.

## Gaps and exact seams

| Boundary | Existing implementation / seam | Offline work in R1 | First target proof |
|---|---|---|---|
| Start → native/private FD/caller | ScanOwnerForeground START/STOP; ScanBrokerProcess unavailable; ScanOwner/Peer default-deny | Receiver calls only productionClient, which always returns nil; synthetic demo retained for tests | Reviewed rootless launch chain, private connected FD provenance, kernel caller/endpoint binding |
| Owner/lease/guard | ScanOwnerRuntime → ScanLeaseAdapter; productionAdapter nil; independent ScanGuardProcess fixture | Reuse original executor/arm/takeover/heartbeat/typed completion/recovery | Target exclusive ownership, immutable deadline, sole heartbeat, independent recovery actor effects |
| Config/BD_ADDR | ScanReceiverConfig, trusted in-memory bridge/auth/network inputs; no loader | No placeholder address/credential loader; video assembly rejects selfAuthId/input deviceId mismatch | Supported read-only address API/permission and coherent trusted config origin (contents not collected) |
| FE35 → QR/PIN | ScanReceiverSession RFCOMM+SDP; runtime publishes real readiness | Receiver consumes owner events, checks generation and nonextending absolute deadline; Stop/background/EOF withdraw | Both actual registrations, same-generation pairing publication; never record QR/PIN |
| FE36 → WiFi/TCP | Existing auth/network/worker retain original owner/lease | Video opt-in into original runtime; actual connected-socket observation, no second PIN/key/lease | Same-session auth, network ownership, peer association and TCP accept |
| DMSDP → media | Existing DMSDP/HiSight sockets and VT sink | Explicit H264-only sink wiring; first-frame event requires real enqueue; no unsupported input/dimensions | Valid service declaration and actual media; empty services is NOT projection-ready |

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

DMSDP command104 still yields DMSDP_SERVICES_EMPTY; no service102 is fabricated.
H264 decode/control socket plumbing exists internally, but this candidate claims
no discoverable projection service, audio/mic, touch/key/UIBC or phone connection.
Empty services, QR readiness, AUTH_HANDOFF, TCP accept, PLAY or a dropped/accepted
access unit are never complete projection-ready.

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
