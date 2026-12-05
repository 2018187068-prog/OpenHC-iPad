package io.github.gcbond.openhc.core.dmsdp.audio

import io.github.gcbond.openhc.bridge.auth.invoke
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SpeakerReceiveTest {
    private val pcm = byteArrayOf(0, 0, 1, 0)
    private val pcmProfile = SpeakerReceiveProfile(FrameKind.LENGTH32, SpeakerCodec.PCM16,
        SpeakerPayload.BARE, sampleRate = 48_000, channels = 2, multiBus = true)
    private data class Seen(val session: String, val lane: Long, val route: AudioRoute, val seq: Int)
    private fun SpeakerFrame.seen() = Seen(dataSessionId, lane, route, sequence)

    @Test fun fragmentedAndCoalescedPacketsKeepNavigationAndMediaLanesSeparate() {
        val frames = mutableListOf<Seen>()
        val receiver = SpeakerReceive("a", pcmProfile) {
            frames += it.seen()
            assertContentEquals(pcm, it.data.copyOfRange(it.offset, it.offset + it.length))
        }
        val music = frame(rtp(65535, 1008, pcm))
        val navigation = frame(rtp(40, 1000, pcm))
        receiver.feed(byteArrayOf(42) + music, 1, 2)
        receiver.feed(music, 2, music.size - 3)
        assertTrue(frames.isEmpty())
        receiver.feed(music.takeLast(1).toByteArray() + navigation + frame(rtp(0, 0x4000 + 1008, pcm)))
        assertEquals(listOf(Seen("a", 1008, AudioRoute.MEDIA, 65535),
            Seen("a", 1000, AudioRoute.NAVIGATION, 40), Seen("a", 1008, AudioRoute.MEDIA, 0)), frames)
        assertEquals(SpeakerEnd.EOF, receiver.finish())
    }

    @Test fun trailerLaneOverridesSsrcAndSessionReplacementDoesNotInheritSplit() {
        val frames = mutableListOf<Seen>()
        val profile = pcmProfile.copy(payload = SpeakerPayload.BUS_TRAILER)
        val first = SpeakerReceive("first", profile) { frames += it.seen() }
        val second = SpeakerReceive("second", profile) { frames += it.seen() }
        val navLooking = frame(rtp(1, 1008, trailer(pcm, 4096)))
        first.observeSplitFocus(12, true)
        first.observeSplitFocus(12, false) // tail audio stays on navigation
        first.feed(navLooking)
        second.feed(navLooking)
        first.feed(frame(rtp(2, (2 shl 16) + 1000, trailer(pcm, 4096)))) // call is not delivered
        first.feed(frame(rtp(3, 1000, trailer(pcm, 8))))
        assertEquals(SpeakerEnd.CANCELLED, first.close())
        first.feed(navLooking)
        val mixed = SpeakerReceive("mixed", profile.copy(multiBus = false)) { frames += it.seen() }
        mixed.observeSplitPolicy()
        mixed.feed(frame(rtp(4, (12 shl 16) + 1000, trailer(pcm, 4096))))
        assertEquals(listOf(Seen("first", 1000, AudioRoute.NAVIGATION, 1),
            Seen("second", 1000, AudioRoute.MEDIA, 1), Seen("first", 1008, AudioRoute.MEDIA, 3),
            Seen("mixed", 1000, AudioRoute.MEDIA, 4)), frames)
        second.close(); mixed.close()
    }

    @Test fun aacRequiresACompleteAdtsFrameAndDeclaredLengthHeader() {
        // Synthetic seven-byte ADTS header + one fake payload byte; not decodable AAC.
        val adts = byteArrayOf(0xff.toByte(), 0xf1.toByte(), 0x4c, 0x80.toByte(), 1, 0x1f, 0xfc.toByte(), 0x55)
        val profile = pcmProfile.copy(codec = SpeakerCodec.AAC_ADTS, payload = SpeakerPayload.LENGTH_HEADER)
        val frames = mutableListOf<Seen>()
        val receiver = SpeakerReceive("aac", profile) {
            frames += it.seen()
            assertEquals(SpeakerCodec.AAC_ADTS, it.profile.codec)
            assertContentEquals(adts, it.data.copyOfRange(it.offset, it.offset + it.length))
        }
        receiver.feed(frame(rtp(1, 1008, prefix(adts))))
        receiver.feed(frame(rtp(2, 1000, prefix(adts))))
        receiver.feed(frame(rtp(3, 1000, prefix(adts.dropLast(1).toByteArray()))))
        assertEquals(SpeakerEnd.MALFORMED, receiver.finish())
        assertEquals(listOf(Seen("aac", 1008, AudioRoute.MEDIA, 1),
            Seen("aac", 1000, AudioRoute.NAVIGATION, 2)), frames)
    }

    @Test fun eofRejectsEveryIncompletePrefixOrBodyWithoutFlushing() {
        val packet = frame(rtp(1, 1008, pcm))
        for (end in 1 until packet.size) {
            val receiver = SpeakerReceive("truncated", pcmProfile) { error("partial audio published") }
            receiver.feed(packet, length = end)
            assertNull(receiver.end)
            assertEquals(SpeakerEnd.TRUNCATED, receiver.finish())
            receiver.feed(packet, offset = end)
            assertEquals(SpeakerEnd.TRUNCATED, receiver.close())
        }
    }

    @Test fun malformedHeadersAndMisalignedPcmAreTerminalForThisEndpoint() {
        val prefixed = pcmProfile.copy(payload = SpeakerPayload.LENGTH_HEADER)
        val badExtension = rtp(1, 1008, byteArrayOf(0, 0, 0, 2)).also { it[0] = 0x90.toByte() }
        val badPadding = rtp(1, 1008, byteArrayOf(0, 0, 0, 5)).also { it[0] = 0xa0.toByte() }
        val invalid = listOf(
            pcmProfile to byteArrayOf(0, 1, 0, 1), // exceeds 64 KiB
            pcmProfile to frame(badExtension),
            pcmProfile to frame(badPadding),
            pcmProfile to frame(rtp(1, 1008, byteArrayOf(1, 2))), // half a stereo frame
            prefixed to frame(rtp(1, 1008, prefix(pcm, declared = pcm.size + 1))),
            prefixed to frame(rtp(1, 1008, pcm)), // absent header cannot fall back to bare
        )
        for ((profile, bytes) in invalid) {
            val receiver = SpeakerReceive("bad", profile) { error("malformed audio published") }
            receiver.feed(bytes)
            assertEquals(SpeakerEnd.MALFORMED, receiver.end)
            receiver.feed(frame(rtp(2, 1008, pcm)))
            assertEquals(SpeakerEnd.MALFORMED, receiver.finish())
        }
    }

    @Test fun allExplicitFramingsIgnoreRtcpAndDeliverRtp() {
        val rtcp = byteArrayOf(0x80.toByte(), 201.toByte(), 0, 1, 0, 0, 0, 0)
        for (kind in FrameKind.entries) {
            val seq = mutableListOf<Int>()
            val receiver = SpeakerReceive("framing", pcmProfile.copy(framing = kind)) { seq += it.sequence }
            receiver.feed(frame(rtcp, kind) + frame(rtp(7, 1008, pcm), kind))
            assertEquals(listOf(7), seq)
            assertEquals(SpeakerEnd.EOF, receiver.finish())
        }
    }

    @Test fun negotiatedCtrUsesExistingBackendAndCloseClearsBorrowedStorage() {
        val key = ByteArray(16) { (it + 1).toByte() }
        val profile = pcmProfile.copy(framing = FrameKind.CONTROL, sealedFrame = true, sealedPayload = true)
        fun seal(clear: ByteArray, nonce: Int): ByteArray {
            val iv = ByteArray(16) { (nonce + it).toByte() }
            return iv + checkNotNull(invoke(14, key = key, a = iv, c = clear, size = clear.size))
        }
        val packet = frame(seal(rtp(1, 1008, seal(pcm, 7)), 42), FrameKind.CONTROL, sealed = true)
        var calls = 0
        lateinit var scratch: ByteArray
        val receiver = SpeakerReceive("encrypted", profile, key) {
            calls++
            scratch = it.data
            assertContentEquals(pcm, it.data.copyOfRange(it.offset, it.offset + it.length))
        }
        receiver.feed(packet)
        assertEquals(1, calls)
        assertFalse(scratch.all { it == 0.toByte() })
        receiver.feed(packet, length = 5) // incomplete next frame is revoked
        assertEquals(SpeakerEnd.CANCELLED, receiver.close())
        assertTrue(scratch.all { it == 0.toByte() })
        receiver.feed(packet)
        assertEquals(1, calls)
        assertEquals(SpeakerEnd.CANCELLED, receiver.finish())
    }

    private fun rtp(seq: Int, ssrc: Int, payload: ByteArray): ByteArray =
        byteArrayOf(0x80.toByte(), 96, (seq ushr 8).toByte(), seq.toByte(), 0, 0, 0, 0,
            (ssrc ushr 24).toByte(), (ssrc ushr 16).toByte(), (ssrc ushr 8).toByte(), ssrc.toByte()) + payload

    private fun frame(body: ByteArray, kind: FrameKind = FrameKind.LENGTH32, sealed: Boolean = false): ByteArray {
        val length = byteArrayOf((body.size ushr 8).toByte(), body.size.toByte())
        return when (kind) {
            FrameKind.LENGTH32 -> byteArrayOf(0, 0) + length
            FrameKind.LENGTH16 -> length
            FrameKind.CONTROL -> byteArrayOf(if (sealed) 0xab.toByte() else 0) + length
            FrameKind.INTERLEAVED -> byteArrayOf('$'.code.toByte(), 0) + length
        } + body
    }

    private fun prefix(payload: ByteArray, declared: Int = payload.size) = ByteArray(12).also {
        it[1] = 1; it[10] = (declared ushr 8).toByte(); it[11] = declared.toByte()
    } + payload

    private fun trailer(payload: ByteArray, bus: Int) = prefix(payload).also {
        it[2] = 1; it[3] = 1
    } + byteArrayOf(bus.toByte(), (bus ushr 8).toByte(), (bus ushr 16).toByte(), (bus ushr 24).toByte())
}
