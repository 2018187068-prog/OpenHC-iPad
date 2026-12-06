package io.github.gcbond.openhc.bridge

import io.github.gcbond.openhc.core.dmsdp.audio.SpeakerCodec
import io.github.gcbond.openhc.core.dmsdp.audio.SpeakerFrame
import io.github.gcbond.openhc.core.dmsdp.audio.SpeakerReceive
import io.github.gcbond.openhc.core.dmsdp.audio.SpeakerReceiveProfile
import io.github.gcbond.openhc.core.nearby.Fe35SessionEvent

/** Host-side contract for the existing owner to attest both socket incarnations.
 * All handles are opaque, positive, non-reused owner handles, not bare FD numbers.
 * Check the original lease and authenticated peer on every call, including reads.
 * The check is synchronous on the owner turn and must not reenter the bridge. */
internal fun interface SpeakerSocketAuthority {
    fun permits(binding: SpeakerSocketBinding): Boolean
}

internal data class SpeakerSocketBinding(
    val generation: Long,
    val controlConnection: Long,
    val ticket: Int,
    val dataSessionId: String,
    val port: Int?,
    val listener: Long?,
    val accepted: Long?,
)

internal class SpeakerEndpointConfig(
    val profile: SpeakerReceiveProfile,
    val authority: SpeakerSocketAuthority,
    val onFrame: (SpeakerFrame) -> Unit,
    val triggerCodec: SpeakerCodec = profile.codec,
    val advertise: (() -> Boolean)? = null,
)

/** One optional speaker endpoint inside the admitted DMSDP control session. */
internal class NearbySpeakerLifecycle {
    private var config: SpeakerEndpointConfig? = null
    private var current: Attempt? = null
    val ticket: Int get() = current?.ticket ?: 0
    fun mayAdvertise(): Boolean = config?.advertise?.invoke() == true
    fun canAccept(ticket: Int): Boolean = current?.let { it.ticket == ticket && it.phase == Phase.ACCEPT } == true
    private val issuedSetups = mutableSetOf<String>()
    private var nextTicket = 0

    private enum class Phase { LISTEN, SETUP, WRITING, ANSWER, ACCEPT, STREAM }

    private class Attempt(val ticket: Int, val id: String, var expires: Long) {
        var phase = Phase.LISTEN
        var setup: String? = null
        var port = 0
        var listener = 0L
        var accepted: Long? = null
        var receiver: SpeakerReceive? = null
    }

    fun configure(value: SpeakerEndpointConfig): Boolean {
        if (config != null) return false
        config = value
        return true
    }

    /** The speaker text is already decoded by the existing DMSDP control parser. */
    fun message(first: String, headers: Map<String, String>, body: String, validLength: Boolean,
                generation: Long, connection: Long, now: Long, advertised: Boolean): List<Fe35SessionEvent>? {
        val seq = headers["cseq"]?.takeIf { it.length in 1..10 && it.all { c -> c in '0'..'9' } }
        val service = headers["serviceid"]
        if (first.startsWith("DMSDP/1.0 ") && seq in issuedSetups) {
            val attempt = current ?: return emptyList()
            if (attempt.phase != Phase.ANSWER || seq != attempt.setup) return emptyList()
            if (!validLength || body.isNotEmpty() || service != null && service != "speaker1" ||
                headers["servicetype"]?.let { it != "3" } == true ||
                headers["datasessionid"]?.let { it != attempt.id } == true ||
                headers["transport"]?.let { it != transport(attempt.port) } == true) return emptyList()
            if (first.substringAfter(' ').substringBefore(' ') != "200") return end()
            attempt.phase = Phase.ACCEPT
            attempt.expires = timeout(now)
            return emptyList()
        }
        // Unlabelled answers are supported upstream. Ignore unmatched bare answers
        // while our SETUP is pending, without handing them to the video/terminal path.
        if (first.startsWith("DMSDP/1.0 ") && seq != null && validLength && body.isEmpty() &&
            headers.keys == setOf("cseq") && current?.phase in setOf(Phase.WRITING, Phase.ANSWER))
            return emptyList()
        if (service != "speaker1") return null
        val configured = config ?: return emptyList()
        if (!validLength || first != "SET_PARAMETER * DMSDP/1.0" || seq == null ||
            headers["servicetype"] != "3") return emptyList()
        val id = headers["datasessionid"]?.takeIf { sessionId.matches(it) } ?: return emptyList()
        // SpeakerSession at OpenHC 8132399 accepts the trigger in the body or header.
        val trigger = body.lineSequence().firstOrNull {
            it.substringBefore(':').trim().equals("msdp_trigger_method", ignoreCase = true)
        }?.substringAfter(':')?.trim() ?: headers["msdp_trigger_method"]
        val ack = "DMSDP/1.0 200 OK\r\nServiceID: speaker1\r\nServiceType: 3\r\nDataSessionID: $id\r\nCSeq: $seq\r\n\r\n"
        return when (trigger?.uppercase()) {
            "OPTIONS" -> {
                if (configured.advertise != null && (!advertised || !mayAdvertise())) return emptyList()
                if (headers["simple"] != "1" || !matches(configured, headers["paraaudio"])) return emptyList()
                if (current?.id == id) return listOf(reply(ack))
                if (nextTicket >= MAX_ATTEMPTS) return emptyList()
                val next = Attempt(nextTicket + 1, id, timeout(now))
                if (!permits(generation, connection, next, null, null, null)) return emptyList()
                val replaced = end()
                nextTicket++
                current = next
                replaced + reply(ack) + event("SPEAKER_LISTEN", next.ticket)
            }
            "TEARDOWN", "CLOSE" -> listOf(reply(ack)) + if (current?.id == id) end() else emptyList()
            else -> emptyList()
        }
    }

    fun ready(generation: Long, connection: Long, ticket: Int, port: Int, listener: Long, now: Long): List<Fe35SessionEvent> {
        val attempt = current
        if (attempt == null || ticket != attempt.ticket || attempt.phase != Phase.LISTEN) return reject(ticket)
        if (listener <= 0 || port !in 1..65535 || !authorized(generation, connection, attempt, port, listener, null))
            return end() + reject(ticket)
        attempt.port = port
        attempt.listener = listener
        attempt.phase = Phase.SETUP
        return listOf(event("SPEAKER_SETUP_READY", ticket))
    }

    fun setup(generation: Long, connection: Long, ticket: Int, now: Long,
              nextCseq: () -> Int): List<Fe35SessionEvent> {
        val attempt = current ?: return emptyList()
        if (ticket != attempt.ticket || attempt.phase != Phase.SETUP) return emptyList()
        if (!authorized(generation, connection, attempt, attempt.port, attempt.listener, null)) return end()
        val seq = nextCseq().toString()
        issuedSetups += seq
        attempt.setup = seq
        attempt.phase = Phase.WRITING
        attempt.expires = timeout(now)
        val codec = checkNotNull(config).profile.codec.wire
        // Preserve pinned SETUP header order and the upstream TCP Transport spelling.
        val setup = "SETUP * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n" +
            "DataSessionID: ${attempt.id}\r\nCSeq: $seq\r\nSimple: 1\r\nCryptoVer: 1\r\nCryptoAbility: 222\r\n" +
            "CryptoAlg: aes128-ctr\r\nFillp: 0\r\nTCP: 1\r\nCodec: $codec\r\nTransport: ${transport(attempt.port)}\r\n\r\n"
        return listOf(Fe35SessionEvent("SPEAKER_SETUP", frame = setup.encodeToByteArray(), channel = 2, byteCount = ticket))
    }

    fun setupWrite(generation: Long, connection: Long, ticket: Int, complete: Boolean,
                   now: Long): List<Fe35SessionEvent> {
        val attempt = current ?: return reject(ticket)
        if (ticket != attempt.ticket || attempt.phase != Phase.WRITING) return reject(ticket)
        if (!authorized(generation, connection, attempt, attempt.port, attempt.listener, null)) return end()
        if (complete) {
            attempt.phase = Phase.ANSWER
            attempt.expires = timeout(now)
            return emptyList()
        }
        return listOf(event("SPEAKER_WRITE_ALLOWED", ticket))
    }

    fun accept(generation: Long, connection: Long, ticket: Int, listener: Long, accepted: Long,
               key: () -> ByteArray): List<Fe35SessionEvent> {
        val attempt = current
        if (attempt == null || attempt.ticket != ticket || attempt.phase != Phase.ACCEPT ||
            listener != attempt.listener || accepted <= 0 || accepted == listener ||
            !authorized(generation, connection, attempt, attempt.port, listener, accepted)) return reject(ticket)
        val selected = checkNotNull(config)
        val profile = selected.profile
        attempt.receiver = SpeakerReceive(attempt.id, profile,
            if (profile.sealedFrame || profile.sealedPayload) key() else null, selected.onFrame)
        attempt.accepted = accepted
        attempt.phase = Phase.STREAM
        return listOf(event("SPEAKER_ACCEPTED", ticket))
    }

    fun data(generation: Long, connection: Long, ticket: Int, accepted: Long,
             data: ByteArray): List<Fe35SessionEvent> {
        val attempt = active(ticket, accepted) ?: return reject(ticket)
        if (!authorized(generation, connection, attempt, attempt.port, attempt.listener, accepted)) return end()
        val receiver = checkNotNull(attempt.receiver)
        if (data.isEmpty() || data.size > 65_536) return end()
        try { receiver.feed(data) } catch (_: Exception) { return end() }
        return if (receiver.end != null) end() else emptyList()
    }

    fun eof(ticket: Int, accepted: Long): List<Fe35SessionEvent> {
        val attempt = active(ticket, accepted) ?: return reject(ticket)
        attempt.receiver?.finish()
        return end()
    }

    fun revoke(ticket: Int): List<Fe35SessionEvent> = if (current?.ticket == ticket) end() else emptyList()

    fun tick(now: Long): List<Fe35SessionEvent> {
        val attempt = current ?: return emptyList()
        return if (attempt.phase != Phase.STREAM && now >= attempt.expires) end() else emptyList()
    }

    fun end(): List<Fe35SessionEvent> {
        val attempt = current ?: return emptyList()
        current = null
        attempt.receiver?.close()
        return listOf(event("SPEAKER_CLOSE", attempt.ticket))
    }

    fun close() { end(); config = null; issuedSetups.clear() }

    private fun active(ticket: Int, accepted: Long): Attempt? = current?.takeIf {
        it.phase == Phase.STREAM && it.ticket == ticket && it.accepted == accepted
    }

    private fun authorized(generation: Long, connection: Long, attempt: Attempt, port: Int,
                           listener: Long, accepted: Long?): Boolean = permits(generation, connection, attempt, port, listener, accepted) && current === attempt

    private fun permits(generation: Long, connection: Long, attempt: Attempt, port: Int?,
                        listener: Long?, accepted: Long?): Boolean = try {
        config?.authority?.permits(SpeakerSocketBinding(generation, connection, attempt.ticket, attempt.id,
            port, listener, accepted)) == true
    } catch (_: Exception) { false }

    private fun matches(config: SpeakerEndpointConfig, text: String?): Boolean {
        val parameters = text?.split(';', ',') ?: return false
        if (parameters.size != 4) return false
        val values = mutableMapOf<String, Int>()
        for (parameter in parameters) {
            val fields = parameter.split('=', limit = 2)
            if (fields.size != 2) return false
            val value = fields[1].trim().toIntOrNull() ?: return false
            if (values.put(fields[0].trim().lowercase(), value) != null) return false
        }
        return values["samplerate"] == config.profile.sampleRate && values["channelnum"] == config.profile.channels &&
            values["format"] == 16 && values["codec"] == config.triggerCodec.wire
    }

    companion object {
        // Keep consumed CSeqs for this bounded control lifetime to ignore delayed replies.
        private const val MAX_ATTEMPTS = 16
        private const val WAIT_MS = 3_000L
        private val sessionId = Regex("-?[0-9]{1,19}")
        private fun timeout(now: Long) = now.coerceAtMost(Long.MAX_VALUE - WAIT_MS) + WAIT_MS
        private fun transport(port: Int) = "RTP/AVP/UDP;unicast;client_port=$port--1"
        private val SpeakerCodec.wire get() = if (this == SpeakerCodec.PCM16) 0 else 1
        private fun event(kind: String, ticket: Int) = Fe35SessionEvent(kind, byteCount = ticket)
        private fun reject(ticket: Int) = listOf(event("SPEAKER_REJECT", ticket))
        private fun reply(text: String) = Fe35SessionEvent("SPEAKER_REPLY", frame = text.encodeToByteArray(), channel = 2)
    }
}
