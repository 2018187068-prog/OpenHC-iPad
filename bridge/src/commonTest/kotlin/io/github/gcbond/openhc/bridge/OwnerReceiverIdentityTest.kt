package io.github.gcbond.openhc.bridge

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class OwnerReceiverIdentityTest {
    private val source = """
        {"format":1,"host":{"modelId":"a1b2c3","subModelId":"d4","brand":"Synthetic","deviceName":"Synthetic"},
        "nearbyKeys":{"rootKey":"AQIDBAU=","constA":"BgcICQo=","constB":"CwwNDg8="},
        "authService":{"packageName":"org.example.auth","serviceType":"EXAMPLE","envelopeVersion":"X_0@00000000000000"}}
    """.trimIndent()
    private val address = "a0:b1:c2:d3:e4:f5"

    @Test
    fun buildsCoherentReceiverAuthAndExistingFe35Record() {
        val config = assertNotNull(OwnerReceiverIdentity.parse(source.encodeToByteArray(), address, 20_000))
        val id = "22483783410B375A1451DE4C0E537E6BFC8C4BEB0F8737444E26CDE90F5BA08E"
        assertEquals("A0:B1:C2:D3:E4:F5", config.receiver.bluetoothAddress)
        assertEquals(20_000L, config.receiver.lifetimeMillis)
        assertEquals(id, config.authentication.selfAuthId)
        assertEquals("org.example.auth", config.authentication.service.packageName)
        assertEquals(mapOf("CONNECT_ABILITY_KEY" to "1", "CAR_MODE_ID" to "A1B2C3D4", "CAR_BRAND" to "Synthetic"),
            config.authentication.deviceInfo)
        assertContentEquals(byteArrayOf(1, 64) + id.encodeToByteArray() +
            byteArrayOf(5, 1, 2, 3, 4, 5, 5, 6, 7, 8, 9, 10, 5, 11, 12, 13, 14, 15), config.takeBridgeRecord())
        assertNull(config.takeBridgeRecord())
    }

    @Test
    fun refusesUnavailableAddressMalformedAssetAndUnequalKeys() {
        for (invalid in listOf("00:00:00:00:00:00", "02:00:00:00:00:00", "FF:FF:FF:FF:FF:FF", "bad")) {
            assertNull(OwnerReceiverIdentity.parse(source.encodeToByteArray(), invalid, 20_000))
        }
        for (bad in listOf("{", source.replace("\"format\":1", "\"format\":\"1\""),
                source.replace("AQIDBAU=", "AQIDBAUG"), source.replace("AQIDBAU=", "AQIDBAU*"),
                source.replace("a1b2c3", "a1b2cx"))) {
            assertNull(OwnerReceiverIdentity.parse(bad.encodeToByteArray(), address, 20_000))
        }
        assertNull(OwnerReceiverIdentity.parse(byteArrayOf(-1), address, 20_000))
        assertNull(OwnerReceiverIdentity.parse(ByteArray(65_537), address, 20_000))
        assertNull(OwnerReceiverIdentity.parse(source.encodeToByteArray(), address, 0))
        val abandoned = assertNotNull(OwnerReceiverIdentity.parse(source.encodeToByteArray(), address, 1))
        abandoned.discardBridgeRecord()
        assertNull(abandoned.takeBridgeRecord())
    }
}
