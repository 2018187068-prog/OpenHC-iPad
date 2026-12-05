# DMSDP speaker receive: common Kotlin slice

## Pinned OpenHC path and provenance

OpenHC upstream commit `8132399bea6aa86d68da6d3e1d9e3e001c0a7643`:

- `app/.../wireless/WirelessController.kt` constructs `AudioOutput` and passes
  it as the audio listener to `WirelessReceiverSession`. `ReceiverSession`
  owns the endpoint and feeds accepted speaker bytes as `DmsdpChannel.AUDIO`.
- `core/dmsdp/.../DmsdpSession.kt` dispatches AUDIO connect/data/close to
  `SpeakerSession`; speaker trigger, listener binding and `SETUP` precede
  data. `SpeakerSession.Link` uses `AudioDepacketizer` for framed
  RTP→payload and `AudioRouter` for route selection, then calls
  `AudioStreamListener.onAudioPacket`. `AudioOutput.onAudioPacket` chooses a
  player and queues PCM or AAC; it closes the players on session teardown.
- `AudioWire.kt` extracts and adapts `FrameKind`, `RtpView`, `Adts` and the
  endian readers from `core/dmsdp/.../audio/AudioDepacketizer.kt`, dropping
  probe-only diagnostics. `SpeakerReceive` adapts that file's 12-byte
  payload header / little-endian bus trailer rules. `AudioRouting.kt` adapts
  `AudioBus` and `AudioRouter` from the upstream file of the same name and
  the route/usage map from `AudioFocusMessages.kt`. These portions are from
  GPL-3.0 OpenHC; the exact upstream license text is already present as
  `docs/OpenHC-LICENSE.txt` (Git blob `f288702d2fa16d3cdf0035b15a9fcbc552cd88e7`).

## Scope and behavior

`SpeakerReceive` is one **already admitted TCP data endpoint**, with explicit
framing, payload format, codec and encryption settings. It accepts feed
fragmentation/coalescing, bounds frame memory, handles RTP CSRC, extension and
padding lengths, ignores RTCP, and delivers complete PCM16 sample frames or
complete ADTS frames on the media/navigation routes only. It reuses the
bridge's existing AES-128 CTR platform adapter when the profile requires IV16
sealing. CTR is not message authentication; this does not replace admission
or trust the shape of a packet as proof of a peer. The output bytes are
borrowed during the synchronous callback and must be copied before enqueueing.

Routing follows the upstream media bus 8 / split bus 0 rule, including the
4096 trailer alias and SSRC usage. `observeSplitFocus` and
`observeSplitPolicy` accept already parsed, same-session control evidence;
there is no control ingress here. Unsplit audio remains on the media route;
this does not separate a navigation prompt that the phone mixed into music.
Malformed data terminates only this endpoint. Clean EOF, truncated EOF and
cancellation clear buffers, cipher state and the callback without flushing
partials. Replacement gets a new endpoint and does not inherit split state.

The receive profile explicitly supplies framing, codec, PCM byte order and
sealing. UDP, FillP and the separate `ControlChannelAudio` path are outside
this slice. Synthetic JVM vectors exercise the protocol and receive lifetime.

## Authenticated TCP handoff

`NearbyTcpControlBridge` can be configured before `start` with a verified
`SpeakerReceiveProfile`, trigger codec, socket authority and frame sink. The
Kotlin fixture drives the sequence pinned in `DmsdpSession` and
`SpeakerSession` at `8132399`. An authenticated DMSDP `speaker1` OPTIONS trigger
with matching simple-mode `ParaAudio` passes the lease preflight, gets a 200
ACK and requests one listener. The authority checks the listener's distinct
port and opaque incarnation before readiness. `takeSpeakerSetup` seals one
TCP SETUP for endpoint 2 using the existing DMSDP CSeq allocator. Its `TCP: 1`,
`Fillp: 0` and `Transport` spelling follow the pinned TCP template.

The owner takes SETUP at the authorized write turn and obtains
`SPEAKER_WRITE_ALLOWED` before each continuation of a partial write. It reports
completion immediately after the final byte and before processing another
callback. The 200 answer must match the outstanding CSeq on the same control
connection, plus the service, data session and advertised port when echoed.
A bare CSeq answer is supported by the upstream fixture. The owner reports
arrivals in order and closes candidates that arrive before the answer. Admission
rechecks the original lease, authenticated peer, generation, control connection,
ticket and both socket incarnations. The same admission check applies to reads.

All callbacks run synchronously on the serialized owner turn. The socket
authority and frame sink must return without reentering the bridge. For
listener preflight the port and socket handles are empty. For readiness and
SETUP the accepted handle is empty. `SPEAKER_REJECT` clears only the candidate
passed to the call. `SPEAKER_CLOSE` releases the ticket, including its listener,
accepted socket, unsent SETUP bytes and playback queue. Whole-owner Stop and
control teardown also release these resources through the owner's teardown.
The owner must drop unsent SETUP bytes after revocation and avoid resuming a
partially emitted DMSDP frame as though it were a clean control stream.

## iOS integration gap

- `OHCNearbyWifiTransport.receiverEvents:now:` in `theos/fe35-control-bridge.m`
  needs the verified profile and a ticket-owned audio listener branch. The
  existing `ohc_receiver_listen` and `ohc_receiver_accept` in
  `theos/NearbyReceiverSockets.h` cover endpoints 1 and 2 and use an IPv4
  address check for inbound acceptance. The missing primitive is a proof that
  a separate accepted audio FD belongs to the same authenticated peer and lease
  generation. Listener and accepted FD incarnations must carry that binding.
- `driveReceiver:now:` needs the ticket-specific SETUP write and completion
  calls, and a bounded read, EOF and revoke path for the audio endpoint. These
  calls belong to the existing owner, alongside the endpoint 2 control stream
  and separate from endpoints 1–5. The adapter must preserve the framing of
  endpoint 2 on partial SETUP failure and retire the audio resources at Stop.
- The frame sink copies borrowed bytes into bounded queues scoped to the owner
  generation, data session and lane or route. The iOS playback adapter still
  needs PCM scheduling, AAC decoding, AVAudioSession or AVAudioEngine playback,
  and queue revocation. Default discovery continues to omit `speaker1` and
  multi-bus capability pending native admission, playback and teardown.

Host checks run with `gradle :bridge:jvmTest --tests '*NearbyReceiverLifecycleTest'
--tests '*SpeakerReceiveTest'` and `gradle :bridge:jvmTest`.
