package io.github.gcbond.openhc.bridge

import io.github.gcbond.openhc.core.hisight.HiSightConfig
import kotlinx.serialization.json.*

/** Pinned display-only declaration builder used by the live command104 branch
 * only when an explicit profile/density and the identical configured HiSight
 * consumer are supplied. This does not prove a foreground sink/FD is owned by the
 * original launch/peer/lease. No defaults, audio/input service or invented port. */
internal class ReceiverDisplayCandidate(val profile: HiSightConfig, val density: Double) {
    init {
        require(density.isFinite() && density > 0)
        require(profile.deviceType == 4)
        require(profile.screenWidth <= 4096 && profile.screenHeight <= 4096)
        require(profile.videoWidth <= 4096 && profile.videoHeight <= 4096)
        require(!profile.touchInput && !profile.keyInput && !profile.mediaKeyInput && !profile.textInput)
    }
    fun deviceProperties(): JsonObject = buildJsonObject {
        put("1005", profile.videoWidth); put("1006", profile.videoHeight)
        put("1012", profile.screenWidth); put("1013", profile.screenHeight)
        put("1011", profile.dpi); put("1015", profile.fps); put("1014", 1) // H264 only
        profile.gop?.let { put("1016", it) }; profile.bitrate?.let { put("1017", it) }
    }
    fun services(mask: Long, deviceId: String, deviceName: String): List<JsonObject> {
        require(mask in 0..0xffffffffL && deviceId.isNotEmpty() && deviceId.length <= 64 && deviceName.isNotEmpty())
        if (mask and 8L == 0L) return emptyList()
        return listOf(buildJsonObject {
            put("deviceId", deviceId); put("deviceName", deviceName)
            put("serviceType", 8); put("serviceId", "display1")
            put("properties", buildJsonObject {
                put("4001", density); put("1009", profile.screenWidth); put("1010", profile.screenHeight)
            })
            put("status", JsonObject(emptyMap()))
        })
    }
    override fun toString() = "ReceiverDisplayCandidate(H264-only; advertisement-disabled)"
}
