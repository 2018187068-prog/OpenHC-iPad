# HiSight control and media under the original receiver owner

This review slice assembles HiSight control and the existing video consumer inside
the original NearbyTcpControlBridge. It does not activate a production provider,
advertise a display service, or establish phone/iPad interoperability. Production
admission remains deny-all; DMSDP local services remain empty. There is no default
iPad profile. The GitHub macOS, Theos rootless DEB and ldid -S route is unchanged.

## Fixed source basis

Read-only OpenHC is pinned to 8132399bea6aa86d68da6d3e1d9e3e001c0a7643:

- core/hisight/src/main/kotlin/io/github/gcbond/openhc/core/hisight/HiSightReceiver.kt:
  start/feedControl, per-frame crypto transition, ANNOUNCE, GET/SET_PARAMETER,
  SETUP, required media connections, PLAY, carryOver and shutdown ordering.
- That directory's control/ControlFraming.kt, RtspParser.kt, ParameterText.kt,
  RtspTemplates.kt and Capabilities.kt, plus HiSightConfig.kt and crypto/AesCtr.kt.
- core/session/src/main/kotlin/io/github/gcbond/openhc/core/session/ReceiverSession.kt:
  beginHiSight uses the actual business20 remote host and original authentication
  key; same-port announcements are ignored, changed ports fail. handleHiSight
  defers remote-control connection until video is open; onHiSightControlClosed
  permits control EOF after accepted PLAY while video stays open; finish closes
  the original resources. DMSDP control EOF is allowed only with HiSight active.
- core/hisight/src/test/resources/hisight-vectors.json and control/ parser tests:
  independent fixed wire/parser expectations and explicit historical differences.

Read-only Showcase is pinned to ce9d1d50758f67307deb3f00c901a8e82894930c.
btstack-rootless/platform/daemon/src/daemon.c daemon_disconnect_client releases
the specific client's SDP/RFCOMM/L2CAP/GATT resources, and daemon_retry_parked is
explicitly nonreentrant. This is the existing per-client ownership basis; no
Showcase implementation is copied into this slice and no second owner is created.

There is no DESCRIBE exchange in this fixed HiSight receiver. Do not insert one
from generic RTSP descriptions. Preserve the actual template quirks: Cseq versus
CSeq spelling, RTP/AVP/UDP Transport text even over TCP, client_port=0 for SETUP,
client_port=-1 for PLAY, no Session header in PLAY, and empty TEARDOWN target.

## Assembly and authority

1. Before start/handoff, explicitly configure HiSightConfig and an actual
   HiSightVideoConsumer. OHCNearbyWifiTransport also requires a synchronous
   closeSink block for that same consumer. No production caller is enabled.
   Input flags are rejected because this port has no UIBC encoder. The supported
   subset is H.264; audio, HEVC, input and VTP are not advertised or implemented.
2. DMSDP module5/type-1 command101 supplies a validated numeric port. It starts
   endpoint3, the outbound HiSight control socket. It is not a URL or DNS target.
   Endpoints1/2 remain the original DMSDP session/control listeners.
3. The native helper binds to the original local IPv4 and connects to the same
   actual IPv4 peer captured from the owned business20 TCP connection. Endpoints
   3/4/5 cannot choose a URI host, another lease, another key or another deadline.
   Nonblocking completion requires poll, SO_ERROR and getpeername, then emits one
   connected transition. POLLOUT alone does not authorize ANNOUNCE or PLAY.
4. On actual endpoint3 connection, send the fixed plaintext ANNOUNCE. The peer's
   accepted ANNOUNCE is acknowledged in plaintext, then both directions switch
   to independent IV16/AES-128-CTR units, framed as BE32 payload length + payload.
   The state is checked per frame, including coalesced plain/encrypted input.
5. GET_PARAMETER replies contain only the explicitly configured capabilities;
   empty queries are keepalives. SET_PARAMETER selects parameters or triggers
   SETUP/TEARDOWN; reference no-op triggers are acknowledged without implementing
   the named service. Unknown request methods and invalid CSeq fail closed.
6. A valid SETUP reply creates endpoint4 to the same peer's video port. If the
   peer supplied a remote-control port, endpoint5 is connected only after video
   actually connects. PLAY is generated only after all required connections are
   actually ready. Remote-control ingress is undefined and terminates this slice;
   connecting its required socket does not claim input support.
7. Video bytes feed the existing HiSightVideoStream and borrowed synchronous
   consumer, using the same private authentication key. Selected dimensions/fps
   cannot exceed explicit configuration. The actual Apple sink still validates
   bitstream dimensions and performs VT decode/display enqueue independently.
   HISIGHT_NEGOTIATED and HISIGHT_PLAY_ACCEPTED are internal protocol milestones,
   not media-ready, display, frame-rate, or synchronized-clock claims.

Every bridge operation validates the original generation, connection and absolute
deadline, including after PLAY. The native driver also revalidates the original
owner before each bounded endpoint turn. No retry, production timeout or deadline
extension is added. Wall-clock Date generation is separate from lease authority.

## Terminal ordering and cleanup

- A malformed later control frame preserves only earlier valid writes from the
  same call, then attempts TEARDOWN while that original operation is authorized,
  and finally returns TCP_REJECTED. Deferred connect intents are discarded.
  A coalesced valid terminal batch also discards earlier deferred HiSight connects.
- Valid peer TEARDOWN produces peer ACK, own TEARDOWN, then terminal disconnect.
  Output buffers are transferred before close wipes keys/scratch; carry-over
  clearing must not zero the returned writes. The native terminal path makes one
  bounded nonblocking flush of endpoint3 in that authorized turn. EAGAIN/partial
  output left pending is a conservative failure, never a drained-success claim.
- Stale owner, wrong generation/connection, backwards time, expiry, Stop and
  background revocation close local state directly. They do not acquire authority
  to send a fresh TEARDOWN. No callback can resurrect a key or reconnect after
  terminal cleanup, including an endpoint that had never previously been opened.
- Control EOF checks for a partial frame before applying the post-PLAY exception.
  Clean RTSP EOF after accepted PLAY can leave video alive; video EOF still checks
  complete packet/PES state and ends the original session. DMSDP control EOF with
  active HiSight disables its keepalive and rejects later control data.
- Consumer false/exception is terminal. Reentrant cancellation closes the video
  stream before a later coalesced access unit can reach that consumer. Native
  state locking is recursive for same-thread consumer/revoke callbacks; original
  owner admission callbacks still occur outside that state lock.
- Original owner revoke wipes the private key, closes common protocol state and
  invokes the sink's close block at most once. A sink-close or bridge-close
  NSException records sticky media cleanup failure. cancel still closes sockets
  and network resources and combines those results; a later call cannot turn
  uncertain cleanup into success. Socket close failure is independently sticky.

The synchronous Apple decoder call cannot be preempted mid-call by a Kotlin
deadline. Do not interpret these local checks as hardware latency/cancellation
evidence or invoke a callback that synchronously waits for another executor
which is itself blocked on the consumer's call.

## Review evidence and next platform gate

Common tests include original-owner post-PLAY expiry and reentrant cancellation,
terminal coalescing, carry-over order, cipher transition, partial RTSP/video EOF,
sink failure and existing independent RTP/PES consumer vectors. Golden tests use
42 selected parser entries, all18 request lines, all22 Transport vectors,17 GET
queries for two supported no-input configs, two SET selections, and12 fixed
conversations. Expected outgoing plaintext is offline independent Python
cryptography decryption of pinned golden wire; incoming ciphertext is unchanged.
Production IVs stay random, so this asserts exact framing/plaintext and crypto
transition rather than equality of independently random outbound ciphertext.
Four explicit golden parser control-character cases require the fixed source's
stricter rejection; no test accepts either success or failure unconditionally.
The independent synthetic-key DMSDP TCP peer also validates complete, sequential
encrypted keepalives already queued before terminal FIN, then still requires EOF
within its unchanged socket timeout. At most eight such frames are consumed;
wrong flags, payloads, sequence, truncation, excess output and missing FIN fail.
Native cases export no key and retain immediate EOF expectations. This fixes a
local test-oracle scheduling assumption, not a production timer or the historical
Apple intermittent issue.

scripts/hisight-outbound-socket-tests.c runs the production socket helper over
actual host TCP, including three endpoints, pending cancellation, terminal
no-reopen, refusal, invalid addresses/ports, bind failure, sticky close failure,
and backpressure/order/drain. The Windows-only Winsock binding adapts OS APIs,
not the protocol state machine. Its success does not prove Darwin ABI/fcntl/
SIGPIPE behavior. A target .o cross-compile is compile-only, never Apple runtime.
The owner Apple entry point manifests these sources/docs and runs the actual
Darwin socket test when a later exact reviewed revision is authorized for CI.

This local slice has not run its new NSDateFormatter actual, generated ObjC
selectors, recursive native callbacks, closeSink exception path, or combined
control-to-socket-to-VT assembly on Apple. Prior run46219461431 was fully audited
for its prior source bytes; its successful JVM153/Native145, actual Apple video
carrier compile/link, Simulator VT/UI70/QR3/47CID and dual packages cannot certify
this new uncommitted slice, physical interoperability or an intermittent root cause.

The existing scripts/check-scan-ui.sh now links and calls
scripts/apple-hisight-control-socket-tests.m through
OHCCheckAppleHiSightControlSockets, immediately after the original independent
OHCCheckAppleVideoSink. Both --compile-only iphoneos and --compile-only
iphonesimulator compile/link this same carrier plus the actual
theos/fe35-control-bridge.m against that SDK's current generated framework/header.
The existing owner entry already invokes these two preflights and the Simulator
runtime; no second workflow, owner or dispatch is added. The source manifest
includes the new carrier and all owner/UI/bridge sources.

This integration fixture explicitly injects only synthetic preauthenticated
identity/key, network ownership, admission and monotonic samples. It compiles
the existing ScanOwner.c with its existing test-only admission switch; production
builds retain deny-all and do not contain the socket observation method. It
drives the real START/guard/working/FE35-readiness/accepted/handoff state sequence
and retains the original 240010 absolute deadline (START at 10). This does not
exercise authentication, kernel evidence, full ScanOwnerRuntime/Trial adaptation
or real OS app authorization; the existing 47CID and owner gates remain required.
The network object owns an actual bound loopback listener; the accepted main
TCP descriptor is still borrowed by OHCNearbyWifiTransport.

The actual path is Nearby encrypted handshake/resource request -> DMSDP real
session/control listeners -> plaintext crypto selection -> independently
CommonCrypto-encrypted module5 command101 -> same-peer outbound HiSight control
socket -> literal ANNOUNCE -> encrypted GET/SET_PARAMETER -> SETUP -> actual
video/optional-remote connections -> PLAY -> real socket RTP/PES -> original
HiSightVideoStream inside NearbyTcpControlBridge -> that same configured real
OHCAppleVideoSink -> VT decode and display enqueue. The integrated carrier never
constructs or directly feeds HiSightVideoStream. It reuses only the original
system H264 encoder and independent CommonCrypto peer packet fixture, preserving
the original video suite's assertion counter/output. No device profile/default
or production caller is supplied.

The 13 required runtime cases are clean control EOF with video continuing;
required remote connection plus decode/ordered peer teardown; original Stop;
original BACKGROUND; exact original owner expiry; partial control EOF; partial
video EOF; actual pending-connect cancellation; coalesced SETUP+terminal with
no video accept; carry-over GET reply before error TEARDOWN; consumer reentrant
owner Stop; once-only throwing closeSink with sticky cleanup failure; and actual
bitstream dimension rejection. Coalesced tests wait for FIONREAD to show the
entire batch on the actual native descriptor before allowing its reader to run.
Pending-connect uses real nonblocking loopback backlog saturation, not a mocked
connect result; if that platform cannot reach an observed connecting/not-connected
state, the assertion fails rather than certifying the case. Socket observations
are read-only test-build fields, not readiness/event injection.

Peer ACK, own TEARDOWN and earlier valid replies are checked by decrypting actual
socket bytes, followed by exact terminal kind and FIN. Cleanup checks actual
captured owned fds for EBADF, all native endpoint fds/flags/buffers closed/empty,
the real network listener closed, sink close count one, repeat cancel result,
sticky exception state, late tcp_step rejection and unchanged endpoint state.
Required peer sockets must reach FIN without unconsumed output. Test watchdogs
use real monotonic time only; they do not change the production clock, deadlines
or retry policy. A stopped pending SYN has no established peer on which to demand
FIN; that case instead requires its actual native fd closed and no reopen.

The carrier must print one HISIGHT_APPLE_CONTROL_SOCKET_CASE_OK per case,
HISIGHT_APPLE_CONTROL_SOCKET_CASES_OK=13, a positive measured
HISIGHT_APPLE_CONTROL_SOCKET_ASSERTIONS_OK count, and
HISIGHT_APPLE_CONTROL_SOCKET_DECODE_ENQUEUE_OK=4 (two happy paths, reentrant
consumer and throwing-close path). These are assertions to execute, not results
observed on this Windows host. check-scan-ui.sh requires those outputs alongside
the original HISIGHT_APPLE_ACTUAL_DECODE_ENQUEUE_OK=1 and retains original
video/VT, UI70, QR3 and package checks; owner 47CID and both DEBs stay intact.
Next shortest Apple check is the reviewed revision's existing owner entry: both
current generated-header preflights, common/Darwin tests and this one Simulator
carrier, then unchanged packages. It remains synthetic-peer software validation,
not a phone/iPad acceptance claim.

No device interaction is required for that software review/platform gate. Before
later production service activation or physical validation, obtain read-only
target model/iPadOS/Dopamine/screen/API capability evidence, use an accurately
bounded sink configuration and service declaration, and separately authorize
installation and the same-session FE35 -> QR/PIN -> Honor -> FE36 -> WiFi/TCP ->
DMSDP -> media sequence. No device, wireless, credentials, helper or pins actions
are part of this review patch.
