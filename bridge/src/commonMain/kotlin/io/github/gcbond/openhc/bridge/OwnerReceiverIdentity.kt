package io.github.gcbond.openhc.bridge

import io.github.gcbond.openhc.bridge.hicarauth.AuthServiceIdentity
import io.github.gcbond.openhc.bridge.hicarauth.crypto.Sha256
import io.github.gcbond.openhc.bridge.hicarauth.toHex
import io.github.gcbond.openhc.core.common.identity.BluetoothAddress
import io.github.gcbond.openhc.core.common.identity.HostIdentity
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/** Products of a single owner-selected identity asset and pre-effect local address.
 * This adapter neither opens files nor attests its inputs. Keep it inside the provisioner. */
class OwnerReceiverIdentity private constructor(
    val receiver: ScanReceiverConfig,
    val authentication: Fe36AuthConfig,
    private val wireRecord: ByteArray,
) {
    /** Move the one record to custody; the caller must wipe it after use. Serial owner only. */
    private var consumed = false
    fun takeBridgeRecord(): ByteArray? {
        if (consumed) return null
        consumed = true
        return wireRecord.copyOf().also { wireRecord.fill(0) }
    }

    /** Abandon unopened configuration without retaining its key material. */
    fun discardBridgeRecord() {
        consumed = true
        wireRecord.fill(0)
    }

    override fun toString() = "OwnerReceiverIdentity(redacted)"

    companion object {
        private const val MAX_ASSET_BYTES = 64 * 1024

        /** Reads the upstream v1 asset shape. Invalid input returns null with no source diagnostics. */
        @OptIn(ExperimentalEncodingApi::class)
        fun parse(asset: ByteArray, localAddress: String, lifetimeMillis: Long): OwnerReceiverIdentity? {
            if (asset.isEmpty() || asset.size > MAX_ASSET_BYTES || lifetimeMillis <= 0) return null
            val keys = ArrayList<ByteArray>(3)
            return try {
                val address = BluetoothAddress.format(BluetoothAddress.parse(localAddress))
                require(address !in setOf(BluetoothAddress.UNAVAILABLE, "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"))
                val source = asset.decodeToString(throwOnInvalidSequence = true).removePrefix("\uFEFF")
                val root = Json.parseToJsonElement(source) as? JsonObject ?: return null
                val format = root["format"] as? JsonPrimitive ?: return null
                require(!format.isString && format.content == "1")
                val hostFields = root.obj("host")
                val host = HostIdentity(hostFields.text("modelId", 6).uppercase(),
                    hostFields.text("subModelId", 2).uppercase(), hostFields.text("brand", 256),
                    hostFields.text("deviceName", 256))
                val authFields = root.obj("authService")
                val service = AuthServiceIdentity(authFields.text("packageName", 256), authFields.text("serviceType", 256))
                val deviceId = Sha256.digest((host.fullModel + address.replace(":", "")).encodeToByteArray())
                    .toHex().uppercase()
                val receiver = ScanReceiverConfig(host, address, supportsUsb = false, lifetimeMillis = lifetimeMillis)
                val auth = Fe36AuthConfig(service, deviceId, authFields.text("envelopeVersion", 128),
                    linkedMapOf("CONNECT_ABILITY_KEY" to "1", "CAR_MODE_ID" to host.fullModel, "CAR_BRAND" to host.brand))
                val material = root.obj("nearbyKeys")
                for (field in listOf("rootKey", "constA", "constB")) {
                    val key = Base64.decode(material.text(field, 88))
                    keys += key
                    require(key.size in 5..64 && key.size == keys[0].size)
                }
                val id = deviceId.encodeToByteArray()
                val record = ByteArray(2 + id.size + keys.sumOf { 1 + it.size })
                record[0] = 1
                record[1] = id.size.toByte()
                id.copyInto(record, 2)
                var offset = 2 + id.size
                for (key in keys) {
                    record[offset++] = key.size.toByte()
                    key.copyInto(record, offset)
                    offset += key.size
                }
                OwnerReceiverIdentity(receiver, auth, record)
            } catch (_: Exception) {
                null
            } finally {
                keys.forEach { it.fill(0) }
            }
        }

        private fun JsonObject.obj(name: String): JsonObject = this[name] as? JsonObject ?: error("Invalid identity asset")

        private fun JsonObject.text(name: String, max: Int): String {
            val entry = this[name] as? JsonPrimitive ?: error("Invalid identity asset")
            require(entry.isString && entry.content.length <= max && entry.content.isNotBlank())
            return entry.content
        }
    }
}
