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

This slice deliberately does **not** guess the framing, codec, PCM byte
order or encryption from a few plausible packets, and does not implement
speaker negotiation, UDP/FillP fallback, or the separate `ControlChannelAudio`
path (`SpeakerSession.onControlAudio` on some phones). Phone compatibility,
AAC decoding and actual iOS playback are not shown by the synthetic JVM
vectors. No production callsite or capability is added; FE35/FE36, the
DMSDP services response and the current video sink are unchanged.

## Next iOS connection point

In the existing authenticated DMSDP owner (the `NearbyTcpControlBridge`
entry reached through `OHCNearbyWifiTransport`), first bind the upstream
speaker listener/SETUP lifecycle to the same peer and generation, with an
explicitly verified wire profile. Construct `SpeakerReceive` on accepted
speaker data, feed only that endpoint, and finish or close at EOF/owner
revocation. At the synchronous packet sink, copy validated PCM/AAC into
bounded per-generation, per-data-session, per-lane/route queues; the iOS
adapter owns PCM scheduling, AAC decoding and AVAudioSession/AVAudioEngine
playback, and drains or revokes those queues with the existing owner. Do not
advertise `speaker1` or multi-bus audio until negotiation, receive, playback
and teardown are all wired and verified. Do not substitute the video
endpoint, open an independent owner, or enable mic/capture.

Host check: `gradle :bridge:jvmTest --tests '*SpeakerReceiveTest'`.
