package io.github.gcbond.openhc.core.dmsdp.audio

// Adapted from OpenHC 8132399 AudioDepacketizer.kt (GPL-3.0; docs/OpenHC-LICENSE.txt).
// Framing and RTP/ADTS bounds only: the session supplies an explicit profile.

internal const val NEED_MORE = -1
internal const val INVALID = -2

/** 候选的帧头格式。帧体长度都不含帧头本身。 */
internal enum class FrameKind(val label: String, val headerBytes: Int) {
    /** `BE32 长度 ‖ 帧体`（投屏视频连接就是这样）。 */
    LENGTH32("4 字节大端长度", 4) {
        override fun bodyLength(data: ByteArray, at: Int, end: Int): Int {
            if (end - at < headerBytes) return NEED_MORE
            val length = be32(data, at)
            return if (length < MIN_BODY || length > MAX_BODY) INVALID else length.toInt()
        }
    },

    /** `BE16 长度 ‖ 帧体`（RFC 4571 的做法）。 */
    LENGTH16("2 字节大端长度", 2) {
        override fun bodyLength(data: ByteArray, at: Int, end: Int): Int {
            if (end - at < headerBytes) return NEED_MORE
            val length = be16(data, at)
            return if (length < MIN_BODY) INVALID else length
        }
    },

    /** 与设备控制连接相同的外层：`标志(00 明文 / AB 加密) ‖ BE16 长度 ‖ 帧体`。 */
    CONTROL("标志 00/AB + 2 字节大端长度", 3) {
        override fun bodyLength(data: ByteArray, at: Int, end: Int): Int {
            if (end - at < headerBytes) return NEED_MORE
            val flag = data[at].toInt() and 0xFF
            if (flag != 0x00 && flag != 0xAB) return INVALID
            val length = be16(data, at + 1)
            return if (length < MIN_BODY) INVALID else length
        }
    },

    /** RTSP 的交织格式：`'$' ‖ 通道号 ‖ BE16 长度 ‖ 帧体`。 */
    INTERLEAVED("'$' + 通道号 + 2 字节大端长度", 4) {
        override fun bodyLength(data: ByteArray, at: Int, end: Int): Int {
            if (end - at < 1) return NEED_MORE
            if (data[at].toInt() != '$'.code) return INVALID
            if (end - at < headerBytes) return NEED_MORE
            val length = be16(data, at + 2)
            return if (length < MIN_BODY) INVALID else length
        }
    },
    ;

    /** 从 `data[at]` 起的帧头算帧体长度：帧头还不全返回 [NEED_MORE]，帧头不合法返回 [INVALID]。 */
    abstract fun bodyLength(data: ByteArray, at: Int, end: Int): Int

    companion object {
        /** 帧体至少能放下最短的 RTCP 包。 */
        const val MIN_BODY = RtpView.MIN_RTCP

        /** 本机限制：一帧音频最多 64KiB（48kHz 双声道 16 位 PCM 也有 340ms）。 */
        const val MAX_BODY = 64L * 1024
    }
}

internal object Adts {
    fun looksLike(data: ByteArray, offset: Int, length: Int): Boolean = frameLength(data, offset, length) >= 0

    /** 像 ADTS 头时返回头里的帧长，否则返回 -1。 */
    fun frameLength(data: ByteArray, offset: Int, length: Int): Int {
        if (length < HEADER) return -1
        fun u8(i: Int) = data[offset + i].toInt() and 0xFF
        if (u8(0) != 0xFF || u8(1) and 0xF6 != 0xF0) return -1
        val header = if (u8(1) and 0x01 != 0) HEADER else HEADER_WITH_CRC
        if ((u8(2) ushr 2) and 0x0F > MAX_SAMPLE_RATE_INDEX) return -1
        val frameLength = ((u8(3) and 0x03) shl 11) or (u8(4) shl 3) or (u8(5) ushr 5)
        return if (frameLength in header..length) frameLength else -1
    }

    private const val HEADER = 7
    private const val HEADER_WITH_CRC = 9
    private const val MAX_SAMPLE_RATE_INDEX = 12
}

internal class RtpView {
    var isRtcp = false
        private set
    var payloadType = 0
        private set
    var marker = false
        private set
    var sequence = 0
        private set
    var timestamp = 0L
        private set
    var ssrc = 0L
        private set
    var payloadStart = 0
        private set
    var payloadEnd = 0
        private set

    /** 解析 `data[start, end)`。版本不是 2、各段长度装不下、或媒体包没有载荷时返回 false。 */
    fun parse(data: ByteArray, start: Int, end: Int): Boolean {
        val n = end - start
        if (n < MIN_RTCP) return false
        val b0 = data[start].toInt() and 0xFF
        if (b0 ushr 6 != 2) return false
        val b1 = data[start + 1].toInt() and 0xFF
        if (b1 in RTCP_FIRST..RTCP_LAST) {
            // RTCP 的长度字段是「32 位字数减一」。
            if ((be16(data, start + 2) + 1) * 4 > n) return false
            isRtcp = true
            payloadType = b1
            return true
        }
        if (n < FIXED_HEADER) return false
        isRtcp = false
        marker = b1 and 0x80 != 0
        payloadType = b1 and 0x7F
        sequence = be16(data, start + 2)
        timestamp = be32(data, start + 4)
        ssrc = be32(data, start + 8)
        val csrcCount = b0 and 0x0F
        val extension = b0 and 0x10 != 0
        val hasPadding = b0 and 0x20 != 0
        var header = FIXED_HEADER + 4 * csrcCount
        if (header > n) return false
        if (extension) {
            if (header + 4 > n) return false
            val extensionLength = be16(data, start + header + 2)
            header += 4 + 4 * extensionLength
            if (header > n) return false
        }
        var payloadLength = n - header
        if (hasPadding) {
            val padding = data[end - 1].toInt() and 0xFF
            if (padding == 0 || padding > payloadLength) return false
            payloadLength -= padding
        }
        if (payloadLength <= 0) return false
        payloadStart = start + header
        payloadEnd = payloadStart + payloadLength
        return true
    }

    companion object {
        const val FIXED_HEADER = 12

        /** 最短的 RTCP 包（不带报告块的 RR）。 */
        const val MIN_RTCP = 8
        private const val RTCP_FIRST = 200
        private const val RTCP_LAST = 204
    }
}

internal fun be16(data: ByteArray, at: Int): Int = ((data[at].toInt() and 0xFF) shl 8) or (data[at + 1].toInt() and 0xFF)

internal fun be32(data: ByteArray, at: Int): Long =
    ((data[at].toLong() and 0xFF) shl 24) or ((data[at + 1].toLong() and 0xFF) shl 16) or
        ((data[at + 2].toLong() and 0xFF) shl 8) or (data[at + 3].toLong() and 0xFF)
