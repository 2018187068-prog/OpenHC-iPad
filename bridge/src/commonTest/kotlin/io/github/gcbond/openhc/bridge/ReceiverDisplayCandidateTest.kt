package io.github.gcbond.openhc.bridge

import io.github.gcbond.openhc.core.hisight.HiSightConfig
import kotlin.test.*

class ReceiverDisplayCandidateTest {
    private fun profile() = HiSightConfig(1280, 720, 1280, 720, 30, 160)
    @Test fun exactPinnedDisplayOnlyFields() {
        val c = ReceiverDisplayCandidate(profile(), 1.5)
        assertEquals("""{"1005":1280,"1006":720,"1012":1280,"1013":720,"1011":160,"1015":30,"1014":1}""", c.deviceProperties().toString())
        assertEquals("""{"deviceId":"SYNTHETIC","deviceName":"TEST","serviceType":8,"serviceId":"display1","properties":{"4001":1.5,"1009":1280,"1010":720},"status":{}}""", c.services(8, "SYNTHETIC", "TEST").single().toString())
        assertEquals(c.services(8, "SYNTHETIC", "TEST"), c.services(0xffffffffL, "SYNTHETIC", "TEST"))
        for (mask in listOf(0L, 2L, 4L, 6L)) assertTrue(c.services(mask, "SYNTHETIC", "TEST").isEmpty())
    }
    @Test fun rejectsUnknownOrUnsupportedLimits() {
        for (d in listOf(Double.NaN, Double.POSITIVE_INFINITY, 0.0, -1.0))
            assertFailsWith<IllegalArgumentException> { ReceiverDisplayCandidate(profile(), d) }
        assertFailsWith<IllegalArgumentException> { ReceiverDisplayCandidate(HiSightConfig(5000, 720, 1280, 720, 30, 160), 1.0) }
        assertFailsWith<IllegalArgumentException> { ReceiverDisplayCandidate(profile(), 1.0).services(-1, "SYNTHETIC", "TEST") }
    }
}
