package io.github.gcbond.openhc.bridge

import io.github.gcbond.openhc.bridge.hicarauth.toHex
import io.github.gcbond.openhc.core.hisight.HiSightConfig
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

class OwnerMediaProfileTest {
    private fun commitment(width: Int = 32, fps: Int = 30, gop: Int? = null, touch: Boolean = true) =
        OwnerMediaProfile.commitment(HiSightConfig(32, 32, width, 32, fps, 160, gop = gop, touchInput = touch)).toHex()

    @Test
    fun canonicalCommitmentMatchesIndependentNetworkOrderVector() {
        val expected = "3c3ce318a068db5939ae16489f7963469bcc615fc01bb62b46dd0dfd04e4afa0"
        assertEquals(expected, commitment())
        assertNotEquals(expected, commitment(width = 33))
        assertNotEquals(expected, commitment(fps = 60))
        assertNotEquals(expected, commitment(gop = 60))
        assertNotEquals(expected, commitment(touch = false))
    }
}
