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
The owner may discard an authorized SETUP if zero bytes reached endpoint 2.
If revocation or timeout interrupts a partially written frame, the owner must
stop endpoint 2 writes and enter its framing-failure teardown for that control
connection. Sending subsequent messages or retrying the tail would violate
framing. This case requires owner-level handling even if the speaker ticket has
already ended.

## iOS playback outlet

`OHCAppleSpeakerSink` takes a generation at construction and a monotonically
increasing ticket for each admitted data session within that generation. The
caller keeps the `SpeakerFrame` byte range valid until `offerGeneration:` returns.
The sink copies into a fixed FIFO for each `(lane, route)` following the
independent media and navigation player model in upstream `AudioOutput` at
`8132399`. For PCM16 the sink converts interleaved LE or BE samples to planar
Float32. For AAC it checks one MPEG-4 AAC-LC ADTS raw block with the configured
sample rate and channel count, strips the header and decodes with AudioToolbox
`AudioConverter`. The engine mixes one `AVAudioPlayerNode` per active lane.
The outlet supports mono or stereo and rates from 8 to 96 kHz within its
explicit PCM/ADTS format bounds.

- Four lane/route keys per ticket, including ended keys to prevent reopening.
- Four waiting packets per lane, each up to 8,192 bytes. Fixed queue payload
  storage totals 131,072 bytes. An offer beyond a lane/key limit drops the
  newest packet. A stale generation, ticket, ended lane, format change or
  malformed packet is rejected.
- Two scheduled PCM buffers per lane. Each holds at most 2,048 sample frames,
  with up to two Float32 samples per frame. Scheduled payload storage totals
  at most 131,072 bytes across four lanes. AAC-LC produces 1,024 frames. Each
  player reserves up to 8,192 extra bytes for converter input and one decode
  uses 8,192 bytes of stack scratch. These bounds cover app payload storage.
  CoreAudio and AVAudioEngine own their internal memory and rendering latency.

Call `pump` once per bounded owner turn from the same serialized context that
calls offer, EOF and Stop. Each active lane can queue two buffers ahead so the
render callback does not have to wake the owner between adjacent packets. Late
owner turns or network jitter can still underrun. A render completion marks
its private receipt. It never queues work or mutates the sink from the render callback.
The next pump checks the current lane's receipt and serial. A decode failure
ends the affected lane. Engine configuration invalidation closes the sink on
the next owner call to pump, begin or offer. A lane EOF or revoke discards its
pending data and stops its player. Ticket EOF or revoke discards all ticket
lanes and resets the engine. Owner Stop calls idempotent `close`, following the
existing `OHCAppleVideoSink` owner cleanup pattern. Samples already rendered
into system output can remain audible for the system's output latency.

## iOS receiver integration

The playback opt-in uses LENGTH32, BARE, PCM16 little-endian, stereo 48 kHz.
The original owner attests generation, connection, deadline, data session, port
and socket incarnations. Raw FD numbers never become incarnation handles. This
outlet supports media/navigation; it is not an implicit AAC or call-audio grant.

The existing Wi-Fi worker runs a separate ticket-owned nonblocking listener.
It waits for a complete SETUP write and matching DMSDP 200 before accepting.
The authenticated network adapter must explicitly attest the audio FD against
its original peer association; the transport IPv4 check alone does not grant
admission. Each owner turn rechecks the live lease and association, reads at
most 4,096 bytes and pumps `OHCAppleSpeakerSink`. Audio EOF/revoke retires the
socket and queues without tearing down valid video. Whole-owner Stop and expiry
also close the sink. The setup-only provider remains separate and unchanged.

`OHCScanOwnerRuntime.configureSpeakerPlayback:` accepts the generation-bound
sink before START after live-video configuration. The caller owns audio-session
policy. After peer device information, this same binding may return the pinned
speaker1 type-4 service for a type-104 mask including audio, with the single-bus
PCM profile. The network provider must separately attest advertisement, as
well as listener and accepted socket use; an unsolicited trigger cannot bypass
advertisement. Recognized legacy focus notifications confer no system focus or
new permission. The default and setup-only paths still omit speaker1. There is
no production attestation provider or change to production admission.

The Apple socket fixture adds four scenarios with the actual listener, parser,
PCM queue and offline renderer: service discovery, phone focus notification,
fragmented receive, matching-200 admission,
two adjacent PCM packets rendered in one offline pull, video continuing after audio EOF, Stop, expiry and attestation
revocation. The exact Apple CI result is required before claiming that evidence.

## Verification

The C fixture exercises the production queue, PCM conversion, ADTS header
admission and lifetime bookkeeping using synthetic input.

```sh
cc -std=c11 -Wall -Wextra -Werror scripts/speaker-playback-queue-tests.c -o /tmp/speaker-playback-queue-tests
/tmp/speaker-playback-queue-tests
```

On a Mac with a booted iOS Simulator, the standalone fixture builds and invokes
Apple's AAC converter and AVAudioEngine offline renderer. It expects copied
PCM to render, verifies the AAC lane survives decode, and exercises lane end,
ticket end, engine invalidation and repeated Stop. It prints result markers and
retains launch stdout and stderr at the supplied artifact directory. Physical
iPad output and audio-session behavior require separate device validation.

```sh
bash scripts/check-apple-speaker-sink.sh "$SIMULATOR_UDID" /tmp/openhc-speaker-apple
```

The existing protocol regressions use `gradle :bridge:jvmTest --tests
'*NearbyReceiverLifecycleTest' --tests '*SpeakerReceiveTest'`. The full JVM
suite uses `gradle :bridge:jvmTest`.
