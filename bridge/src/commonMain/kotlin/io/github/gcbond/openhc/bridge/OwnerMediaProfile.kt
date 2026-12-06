package io.github.gcbond.openhc.bridge

import io.github.gcbond.openhc.bridge.hicarauth.crypto.Sha256
import io.github.gcbond.openhc.core.common.ByteWriter
import io.github.gcbond.openhc.core.hisight.HiSightConfig

/** Commitment to the chosen wire capability, not a way to select or authorize a profile.
 * Issuer and Owner compute this independently; the UI admits only the pinned commitment. */
object OwnerMediaProfile {
    fun commitment(profile: HiSightConfig): ByteArray {
        val record = ByteWriter(64).bytes("OPENHC-HISIGHT-V1".encodeToByteArray())
        for (value in listOf(profile.screenWidth, profile.screenHeight, profile.videoWidth,
                profile.videoHeight, profile.fps, profile.dpi, profile.gop ?: 0, profile.bitrate ?: 0,
                profile.deviceType)) {
            record.u32Be(value.toLong())
        }
        val flags = (if (profile.touchInput) 1 else 0) or (if (profile.keyInput) 2 else 0) or
            (if (profile.mediaKeyInput) 4 else 0) or (if (profile.textInput) 8 else 0)
        record.u8(flags)
        return Sha256.digest(record.toByteArray())
    }
}
