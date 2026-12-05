package io.github.gcbond.openhc.core.dmsdp.audio

import io.github.gcbond.openhc.core.hisight.crypto.AesCtr

internal enum class SpeakerCodec { PCM16, AAC_ADTS }
internal enum class SpeakerPayload { BARE, LENGTH_HEADER, BUS_TRAILER }
internal enum class SpeakerByteOrder { LITTLE_ENDIAN, BIG_ENDIAN }
internal enum class SpeakerEnd { EOF, TRUNCATED, MALFORMED, CANCELLED }

/** Explicit profile from the caller, not inferred from RTP-looking bytes or from SETUP alone. */
internal data class SpeakerReceiveProfile(
    val framing: FrameKind,
    val codec: SpeakerCodec,
    val payload: SpeakerPayload,
    val sampleRate: Int,
    val channels: Int,
    val multiBus: Boolean,
    val pcmByteOrder: SpeakerByteOrder = SpeakerByteOrder.LITTLE_ENDIAN,
    val sealedFrame: Boolean = false,
    val sealedPayload: Boolean = false,
) {
    init {
        require(sampleRate in 8_000..96_000 && channels in 1..8)
    }
}

/** One negotiated data session + normalized lane + route identify a playback queue. */
internal data class SpeakerFrame(
    val dataSessionId: String,
    val lane: Long,
    val route: AudioRoute,
    val sequence: Int,
    val timestamp: Long,
    val profile: SpeakerReceiveProfile,
    val data: ByteArray,
    val offset: Int,
    val length: Int,
)

/**
 * One already-admitted DMSDP speaker TCP data endpoint. The owner serializes calls and
 * creates a fresh instance on endpoint replacement. No socket, negotiation, or capability
 * advertisement here. Output is synchronous; the sink must copy bytes it needs after return
 * and must not reenter feed. EOF never flushes incomplete data. Failure ends only audio.
 */
internal class SpeakerReceive(
    private val dataSessionId: String,
    private val profile: SpeakerReceiveProfile,
    sessionKey: ByteArray? = null,
    onFrame: (SpeakerFrame) -> Unit,
) {
    init {
        require(dataSessionId.isNotBlank())
        require((profile.sealedFrame || profile.sealedPayload) == (sessionKey != null))
    }

    private val cipher = sessionKey?.let(::AesCtr)
    private val router = AudioRouter(profile.multiBus)
    private var sink: ((SpeakerFrame) -> Unit)? = onFrame
    private val framed = ByteArray(FrameKind.MAX_BODY.toInt() + profile.framing.headerBytes)
    private val clearFrame = if (profile.sealedFrame) ByteArray(FrameKind.MAX_BODY.toInt()) else null
    private val clearPayload = if (profile.sealedPayload) ByteArray(FrameKind.MAX_BODY.toInt()) else null
    private var used = 0
    private var frameSize = 0
    private var feeding = false
    var end: SpeakerEnd? = null
        private set

    fun observeSplitPolicy() { if (end == null) router.observeSplitPolicy() }
    fun observeSplitFocus(usage: Int, request: Boolean) { if (end == null) router.observeSplitFocus(usage, request) }

    fun feed(data: ByteArray, offset: Int = 0, length: Int = data.size - offset) {
        require(offset >= 0 && length >= 0 && offset <= data.size - length)
        if (end != null) return
        check(!feeding)
        feeding = true
        try {
            val header = profile.framing.headerBytes
            var at = offset
            val limit = offset + length
            while (at < limit && end == null) {
                val target = if (frameSize == 0) header else frameSize
                val count = minOf(target - used, limit - at)
                data.copyInto(framed, used, at, at + count)
                used += count
                at += count
                if (used != target) break
                if (frameSize == 0) {
                    val body = profile.framing.bodyLength(framed, 0, header)
                    val conflictingFlag = profile.framing == FrameKind.CONTROL &&
                        (framed[0].toInt() and 0xff == 0xab) != profile.sealedFrame
                    if (body < 0 || conflictingFlag) terminate(SpeakerEnd.MALFORMED)
                    else frameSize = header + body
                } else {
                    val size = frameSize
                    used = 0
                    frameSize = 0
                    if (!receive(header, size - header)) terminate(SpeakerEnd.MALFORMED)
                }
            }
        } finally {
            feeding = false
        }
    }

    fun finish(): SpeakerEnd = terminate(if (used == 0) SpeakerEnd.EOF else SpeakerEnd.TRUNCATED)
    fun close(): SpeakerEnd = terminate(SpeakerEnd.CANCELLED)

    private fun terminate(reason: SpeakerEnd): SpeakerEnd {
        end?.let { return it }
        end = reason
        used = 0
        frameSize = 0
        sink = null
        cipher?.close()
        framed.fill(0)
        clearFrame?.fill(0)
        clearPayload?.fill(0)
        return reason
    }

    private fun open(input: ByteArray, offset: Int, size: Int, out: ByteArray): Int {
        val length = size - AesCtr.IV_BYTES
        if (length <= 0) return -1
        return try {
            checkNotNull(cipher).decryptInto(input, offset, input, offset + AesCtr.IV_BYTES, length, out, 0)
            length
        } catch (_: IllegalStateException) {
            -1
        }
    }

    private fun receive(header: Int, body: Int): Boolean {
        val rtp = RtpView()
        if (clearFrame == null) {
            if (!rtp.parse(framed, header, header + body)) return false
        } else {
            val length = open(framed, header, body, clearFrame)
            if (length < 0 || !rtp.parse(clearFrame, 0, length)) return false
        }
        if (rtp.isRtcp) return true
        var data = clearFrame ?: framed
        var start = rtp.payloadStart
        var length = rtp.payloadEnd - start
        if (clearPayload != null) {
            length = open(data, start, length, clearPayload)
            if (length < 0) return false
            data = clearPayload
            start = 0
        }
        var trailerBus = -1L
        if (profile.payload != SpeakerPayload.BARE) {
            // AudioDepacketizer.PayloadHeader at 8132399; an explicit profile makes
            // missing header bytes or a bad declared size terminal, not bare PCM.
            val prefix = 12
            if (length <= prefix || data[start] != 0.toByte() || data[start + 1].toInt() !in 1..3) return false
            val hasTrailer = data[start + 2] == 1.toByte() && data[start + 3] != 0.toByte()
            if (hasTrailer != (profile.payload == SpeakerPayload.BUS_TRAILER)) return false
            if (hasTrailer) {
                if (length <= prefix + 4) return false
                val trailerAt = start + length - 4
                trailerBus = 0L
                for (i in 3 downTo 0) trailerBus = (trailerBus shl 8) or (data[trailerAt + i].toLong() and 0xff)
                length -= prefix + 4
            } else {
                val declared = be16(data, start + 10)
                if (declared == 0 || length - prefix - declared !in 0..16) return false
                length = declared
            }
            start += prefix
        }
        when (profile.codec) {
            SpeakerCodec.PCM16 -> if (length % (2 * profile.channels) != 0) return false
            SpeakerCodec.AAC_ADTS -> if (Adts.frameLength(data, start, length) != length) return false
        }
        val lane = AudioBus.lane(rtp.ssrc, trailerBus)
        val route = router.route(AudioBus.ofLane(lane), AudioBus.usageOf(rtp.ssrc))
        if (route == AudioRoute.MEDIA || route == AudioRoute.NAVIGATION) {
            sink?.invoke(SpeakerFrame(dataSessionId, lane, route, rtp.sequence, rtp.timestamp, profile, data, start, length))
        }
        return true
    }
}
