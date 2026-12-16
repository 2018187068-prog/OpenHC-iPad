package io.github.gcbond.openhc.core.nearby

import io.github.gcbond.openhc.core.common.codec.Ipv4Text

/** Trusted network readiness, without a claimed TCP listener/port. Validation reuses the pinned
 * connection-info grammar. Credentials never enter toString or diagnostic events. */
class WifiNetworkConfig(mode: WifiMode, phoneIp: String, ssid: String, bssid: String,
    passphrase: String, frequencyMhz: Int, carIp: String) {
    // The pinned parser describes complete addresses. Keep it strict for all normal callers.
    private val validated = if (mode == WifiMode.HOTSPOT && bssid.isEmpty()) null else
        WifiConnectionInfo(mode, phoneIp, ssid, bssid, passphrase, frequencyMhz, 1, carIp)
    val mode = mode
    val bssid = validated?.bssid ?: ""
    val frequencyMhz = frequencyMhz
    val phoneIp = phoneIp
    val carIp = carIp
    private val name = validated?.ssid ?: ssid
    private val password = passphrase

    init {
        if (validated == null) {
            require(Ipv4Text.isCanonical(phoneIp) && Ipv4Text.isCanonical(carIp) && phoneIp != carIp)
            require(WifiChannels.channelOf(frequencyMhz) != null)
            require(name.isNotEmpty() && name.encodeToByteArray().size <= 32 && "##" !in name)
            require(name.none { it < ' ' || it == '\u007F' } && !(name.startsWith('"') && name.endsWith('"')))
            require("##" !in password && ((password.length in 8..63 && password.all { it in ' '..'~' }) ||
                (password.length == 64 && password.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' })))
        }
    }

    fun connectionInfo(port: Int): WifiConnectionInfo {
        requireNotNull(validated) { "A complete connection descriptor requires a BSSID" }
        return WifiConnectionInfo(mode, phoneIp, validated.ssid, bssid, password, frequencyMhz, port, carIp)
    }

    internal fun encodeForJoin(port: Int): String {
        if (validated != null) return connectionInfo(port).encode()
        require(port in 1..65535)
        val channel = requireNotNull(WifiChannels.channelOf(frequencyMhz))
        val escaped = name.replace("\\", "\\\\")
        return "$phoneIp##$escaped\n\n$password\n$frequencyMhz\n1##version:${WifiConnectionInfo.VERSION}" +
            "##$port##$channel##hicarApIp:$carIp"
    }
    override fun toString() = "WifiNetworkConfig(configured)"
}
