package io.github.gcbond.openhc.core.dmsdp.audio

// Adapted from OpenHC 8132399 AudioRouting.kt and AudioFocusMessages.kt.
// GPL-3.0; docs/OpenHC-LICENSE.txt.

/**
 * RTP 头里 SSRC 那 4 个字节不是随机数：低 12 位是 1000 + 路号（第 0 路是 1000、第 8 路是 1008），高 16 位是用途号
 * （安卓 `USAGE_*` 的取值，例如通话 2、铃声 6；为 0 表示没带用途）。中间第 12～15 位不属于路号（第 14～15 位是用途号
 * 再往上的两位，这里不用）：同一路声音会在带不带第 14 位之间来回换（例如 1003 和 17387 交替出现、序号接着走），分路只看
 * 低 12 位。低 12 位不在约定范围的路号按未知（-1）处理，不猜。
 *
 * 载荷带包尾路号时（见 PayloadHeader.trailerBus）以包尾为准，SSRC 里的路号不算，见 [lane]。
 */
internal object AudioBus {
    const val UNKNOWN = -1

    /** 多音频总线下音乐固定走的路号。 */
    const val MUSIC = 8

    /** 多音频总线下导航语音单独走的路号（只在播报时有包）。 */
    const val SPLIT = 0

    private const val BASE = 1000L
    private const val MAX_BUS = 63

    /** 路号：SSRC 低 12 位减 1000。 */
    fun of(ssrc: Long): Int = ofLane(keyOf(ssrc))

    /** 分路用的源编号：SSRC 低 12 位（附加标志位不算）。 */
    fun keyOf(ssrc: Long): Long = ssrc and KEY_MASK

    /** 用途号：SSRC 高 16 位（0 表示没带）。 */
    fun usageOf(ssrc: Long): Int = ((ssrc ushr USAGE_SHIFT) and LOW_MASK).toInt()

    fun label(bus: Int): String = if (bus == UNKNOWN) "未知路号" else "第 $bus 路"

    /**
     * 一路声音的编号，同一个值的包是同一路：各自按序号排、放进同一个播放器。载荷不带包尾路号（[trailerBus] < 0）时
     * 是 SSRC 的源编号（[keyOf]）；带的时候是 1000 + 包尾路号，和 SSRC 一样只留低 12 位，SSRC 不参与——
     * 包尾路号相同的包就是同一路，不管 SSRC 怎么变。
     *
     * 只留低 12 位是因为包尾写的是多音频总线策略串里的完整路号：分流那一路是 4096，SSRC 里同一路回绕成 1000，
     * 也就是第 0 路（[SPLIT]）。两边按同一套编号算，才能把分流那一路认成导航。
     */
    fun lane(ssrc: Long, trailerBus: Long): Long =
        if (trailerBus < 0) keyOf(ssrc) else (BASE + trailerBus) and KEY_MASK

    /** [lane] 对应的路号：编号减 1000，不在约定范围时为 [UNKNOWN]。 */
    fun ofLane(lane: Long): Int = if (lane in BASE..BASE + MAX_BUS) (lane - BASE).toInt() else UNKNOWN

    /** [lane] 的日志说法，例如「第 3 路」「源 836」。 */
    fun laneLabel(lane: Long): String = if (ofLane(lane) == UNKNOWN) "源 $lane" else "第 ${lane - BASE} 路"

    private const val LOW_MASK = 0xFFFFL
    private const val USAGE_SHIFT = 16
    private const val KEY_BITS = 12
    private const val KEY_MASK = (1L shl KEY_BITS) - 1
}

/**
 * 出声通道：车机按用途分开放的几路声音，各自一个播放器、各自申请音频焦点。
 *
 * 通话和铃声与媒体在同一个扬声器数据会话里，按 SSRC 分路（SSRC 高 16 位是用途，见 [AudioBus.usageOf]）。
 */
internal enum class AudioRoute(val label: String) {
    MEDIA("媒体"),
    NAVIGATION("导航"),

    /** 提示音、语音助手、通知等短促的声音。 */
    VOICE("提示与语音"),
    CALL("通话"),
    RINGTONE("铃声"),
    ;

    companion object {
        /**
         * 用途号对应的出声通道。用途号与安卓 `AudioAttributes.USAGE_*` 的取值相同：1 媒体、14 游戏 → 媒体；12 导航 → 导航；
         * 2、3 通话 → 通话；6 铃声 → 铃声；4、5、7～11、13、16～18（闹钟、通知、提示音、语音助手等）→ 提示与语音
         * （本机的归类）。0（未知）和其他值返回 null。
         */
        fun ofUsage(usage: Int): AudioRoute? = when (usage) {
            USAGE_MEDIA, USAGE_GAME -> MEDIA
            USAGE_NAVIGATION -> NAVIGATION
            USAGE_CALL, USAGE_CALL_SIGNALLING -> CALL
            USAGE_RINGTONE -> RINGTONE
            4, 5, in 7..11, 13, 16, 17, 18 -> VOICE
            else -> null
        }

        const val USAGE_MEDIA = 1
        const val USAGE_CALL = 2
        const val USAGE_CALL_SIGNALLING = 3
        const val USAGE_RINGTONE = 6
        const val USAGE_NAVIGATION = 12
        const val USAGE_GAME = 14
    }
}

/** The upstream routing rule, with already-parsed owner focus/policy inputs. */
internal class AudioRouter(private val multiBus: Boolean) {
    private var splitting = false
    private var splitRoute = AudioRoute.NAVIGATION

    fun observeSplitPolicy() {
        if (multiBus) splitting = true
    }

    fun observeSplitFocus(usage: Int, request: Boolean) {
        if (!multiBus) return
        splitting = true
        val route = AudioRoute.ofUsage(usage)
        if (request && route != null && route != AudioRoute.MEDIA) splitRoute = route
    }

    fun route(bus: Int, usage: Int): AudioRoute {
        if (multiBus && bus == AudioBus.MUSIC) splitting = true
        when (val byUsage = AudioRoute.ofUsage(usage)) {
            AudioRoute.CALL, AudioRoute.RINGTONE -> return byUsage
            AudioRoute.NAVIGATION, AudioRoute.VOICE -> if (multiBus) return byUsage
            AudioRoute.MEDIA, null -> Unit
        }
        return if (multiBus && splitting && bus == AudioBus.SPLIT) splitRoute else AudioRoute.MEDIA
    }
}
