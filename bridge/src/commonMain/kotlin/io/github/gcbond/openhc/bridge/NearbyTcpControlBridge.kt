package io.github.gcbond.openhc.bridge

import io.github.gcbond.openhc.core.nearby.*
import io.github.gcbond.openhc.core.dmsdp.audio.*
import io.github.gcbond.openhc.core.hisight.HiSightConfig

/** Setup-only permission, supplied by the existing owner; never an accepted-FD proof.
 * Zero port/handle denotes the initial ticket request. Called synchronously on
 * the serialized transport turn: verify the authenticated peer/original lease,
 * and do not reenter the transport or bridge. */
interface NearbySpeakerSetupPermission {
    fun permitsSpeakerSetup(generation: Long, connection: Long, deadlineMillis: Long,
                            ticket: Int, dataSessionId: String, port: Int, listener: Long): Boolean
}

/** The original owner attests the listener and accepted socket incarnations on every
 * synchronous turn. Zero handles represent a ticket before listener/accept. */
interface NearbySpeakerPlaybackPermission {
    fun permitsSpeakerAdvertisement(generation: Long, connection: Long, deadlineMillis: Long): Boolean
    fun permitsSpeakerPlayback(generation: Long, connection: Long, deadlineMillis: Long,
                               ticket: Int, dataSessionId: String, port: Int,
                               listener: Long, accepted: Long): Boolean
}

/** Borrowed interleaved little-endian PCM16, stereo, 48 kHz. Copy before returning.
 * Only media/navigation are supported. False retires this audio ticket. */
fun interface NearbySpeakerPcmConsumer {
    fun accept(generation: Long, ticket: Int, lane: Long, navigation: Boolean,
               data: ByteArray, offset: Int, length: Int): Boolean
}

/** Preauthenticated WiFi ControlLink and bounded ReceiverSession/DMSDP setup lifecycle.
 * Root material encrypts Nearby frames; the PAKE key stays private for DMSDP CTR.
 * The owner must serialize cancellation and authorize every I/O using its original lease.
 * No timer or detached key creates new authority. */
class NearbyTcpControlBridge(deviceIdText: String, rootKey: ByteArray, constA: ByteArray, constB: ByteArray) {
    private val lock = Fe35ControlBridgeLock()
    private val expectedDeviceId=deviceIdText
    private var receiverConfigured=false
    private val session = Fe35NearbyControlSession(deviceIdText, rootKey, constA, constB,
        Fe35RandomSource(::nearbySecureRandomBytes), wifiControl = true)
    private var key: ByteArray? = null
    private var generation = 0L
    private var connection = 0L
    private var deadline = 0L
    private var last = 0L
    private var started = false
    private var closed = false
    private var detached = false
    private var listenerRequested = false
    private var listenerPort = 0
    private val pending = arrayListOf<Pair<Int,SocketMessages.Request>>()
    private var hisight:NearbyHiSightLifecycle?=null
    private var configuredHiSight:Pair<HiSightConfig,HiSightVideoConsumer>?=null
    private val receiver = NearbyReceiverLifecycle({ checkNotNull(key) }) { port ->
        hisight?.begin(port,checkNotNull(key)) ?: listOf(Fe35SessionEvent("DMSDP_HISIGHT_REQUIRED",channel=port))
    }

    /** Explicit verified platform limits and actual sink, before original start only.
     * No default screen profile or local service advertisement is introduced. */
    fun configureHiSight(config:HiSightConfig,consumer:HiSightVideoConsumer):Boolean=lock.withLock {
        if(started || closed || hisight!=null)return@withLock false
        configuredHiSight= config to consumer
        hisight=NearbyHiSightLifecycle(config,consumer);true
    }

    init { session.wifiSocketRequest = ::socketRequest }

    fun configureReceiver(config: NearbyReceiverDeviceConfig): Boolean = lock.withLock {
        if(started || closed || receiverConfigured || config.deviceId!=expectedDeviceId) return@withLock false
        if(config.display!=null) {
            val live=configuredHiSight ?: return@withLock false
            if(!sameHiSight(live.first,config.display.profile) || live.second!==config.display.consumer) return@withLock false
        }
        receiver.configure(config);receiverConfigured=true;true
    }

    fun start(generation: Long, connection: Long, deadlineMillis: Long, nowMillis: Long,
              sessionKey: ByteArray): List<Fe35ControlBridgeEvent> = lock.withLock {
        if (started || closed || generation <= 0 || connection <= 0 || sessionKey.size != 16 ||
            nowMillis < 0 || deadlineMillis <= nowMillis) return@withLock finish("TCP_REJECTED")
        this.generation = generation; this.connection = connection
        deadline = deadlineMillis;last = nowMillis;started = true; key = sessionKey.copyOf()
        try { session.start(nowMillis).map(::Fe35ControlBridgeEvent) }
        catch (_: Exception) { finish("TCP_REJECTED") }
    }

    fun feed(generation: Long, connection: Long, data: ByteArray, nowMillis: Long): List<Fe35ControlBridgeEvent> =
        invoke(generation, connection, nowMillis) { check(!detached); session.feed(data) }

    fun tick(generation: Long, connection: Long, nowMillis: Long): List<Fe35ControlBridgeEvent> =
        invoke(generation, connection, nowMillis) { session.onTick(nowMillis) + receiver.tick(nowMillis) }

    fun listenerReady(generation: Long, connection: Long, endpoint: Int, port: Int, nowMillis: Long): List<Fe35ControlBridgeEvent> =
        invoke(generation, connection, nowMillis) {
            if (endpoint == 2) receiver.listenerReady(port) else {
                check(endpoint == 1 && listenerRequested && listenerPort == 0 && port in 1..65535)
                listenerPort = port
                pending.map { session.answerWifiSocket(it.first,it.second,port) }.also { pending.clear() }
            }
        }
    fun endpointConnected(generation: Long, connection: Long, endpoint: Int, nowMillis: Long): List<Fe35ControlBridgeEvent> =
        invoke(generation, connection, nowMillis) { check(listenerPort > 0); if(endpoint>=3) checkNotNull(hisight).connected(endpoint) else receiver.connected(endpoint) }
    fun endpointData(generation: Long, connection: Long, endpoint: Int, data: ByteArray, nowMillis: Long): List<Fe35ControlBridgeEvent> =
        invoke(generation, connection, nowMillis) { if(endpoint>=3)checkNotNull(hisight).feed(endpoint,data) else receiver.feed(endpoint, data, generation, connection, nowMillis) }
    fun endpointClosed(generation: Long, connection: Long, endpoint: Int, nowMillis: Long): List<Fe35ControlBridgeEvent> =
        invoke(generation, connection, nowMillis) {
            if(endpoint>=3)checkNotNull(hisight).closed(endpoint)
            else receiver.closed(endpoint,hisight?.active==true)
        }
    /** Explicit PCM16 stereo setup slice. No Apple accept/read/sink API is exported. */
    fun configureSpeakerSetup(permission: NearbySpeakerSetupPermission): Boolean = configureSpeaker(
        SpeakerEndpointConfig(SpeakerReceiveProfile(FrameKind.LENGTH32, SpeakerCodec.PCM16,
            SpeakerPayload.BARE, 48_000, 2, true), SpeakerSocketAuthority { binding ->
            binding.accepted == null && permission.permitsSpeakerSetup(binding.generation, binding.controlConnection,
                deadline, binding.ticket, binding.dataSessionId, binding.port ?: 0, binding.listener ?: 0L)
        }, onFrame = { error("setup-only speaker") }))

    /** Explicit PCM profile matching configureSpeakerSetup, with a real admitted data outlet. */
    fun configureSpeakerPlayback(permission: NearbySpeakerPlaybackPermission,
                                 consumer: NearbySpeakerPcmConsumer): Boolean = configureSpeaker(
        SpeakerEndpointConfig(SpeakerReceiveProfile(FrameKind.LENGTH32, SpeakerCodec.PCM16,
            SpeakerPayload.BARE, 48_000, 2, true), SpeakerSocketAuthority { binding ->
            permission.permitsSpeakerPlayback(binding.generation, binding.controlConnection, deadline,
                binding.ticket, binding.dataSessionId, binding.port ?: 0,
                binding.listener ?: 0L, binding.accepted ?: 0L)
        }, advertise = { permission.permitsSpeakerAdvertisement(generation, connection, deadline) }, onFrame = { frame ->
            check(frame.route == AudioRoute.MEDIA || frame.route == AudioRoute.NAVIGATION)
            check(consumer.accept(generation, receiver.speaker.ticket, frame.lane,
                frame.route == AudioRoute.NAVIGATION, frame.data, frame.offset, frame.length))
        }))

    fun speakerPlaybackReady(generation: Long, connection: Long, ticket: Int, nowMillis: Long): Boolean = lock.withLock {
        started && !closed && generation == this.generation && connection == this.connection &&
            nowMillis >= last && nowMillis < deadline && receiver.speaker.canAccept(ticket)
    }

    fun speakerPlaybackAccepted(generation: Long, connection: Long, ticket: Int,
                                listener: Long, accepted: Long, nowMillis: Long): List<Fe35ControlBridgeEvent> =
        speakerAccepted(generation, connection, ticket, listener, accepted, nowMillis)

    fun speakerPlaybackData(generation: Long, connection: Long, ticket: Int,
                            accepted: Long, data: ByteArray, nowMillis: Long): List<Fe35ControlBridgeEvent> =
        speakerData(generation, connection, ticket, accepted, data, nowMillis)

    fun speakerPlaybackEof(generation: Long, connection: Long, ticket: Int,
                           accepted: Long, nowMillis: Long): List<Fe35ControlBridgeEvent> =
        speakerEof(generation, connection, ticket, accepted, nowMillis)

    fun speakerSetupListener(generation: Long, connection: Long, ticket: Int, port: Int,
                             listener: Long, nowMillis: Long): List<Fe35ControlBridgeEvent> =
        speakerListenerReady(generation, connection, ticket, port, listener, nowMillis)

    fun consumeSpeakerSetup(generation: Long, connection: Long, ticket: Int,
                            nowMillis: Long): List<Fe35ControlBridgeEvent> =
        takeSpeakerSetup(generation, connection, ticket, nowMillis)

    fun reportSpeakerSetupWrite(generation: Long, connection: Long, ticket: Int, complete: Boolean,
                                nowMillis: Long): List<Fe35ControlBridgeEvent> =
        speakerSetupWrite(generation, connection, ticket, complete, nowMillis)

    fun cancelSpeakerSetup(generation: Long, connection: Long, ticket: Int,
                           nowMillis: Long): List<Fe35ControlBridgeEvent> =
        revokeSpeaker(generation, connection, ticket, nowMillis)

    // Shared lifecycle used by the setup-only and admitted playback adapters.
    internal fun configureSpeaker(config: SpeakerEndpointConfig): Boolean = lock.withLock {
        !started && !closed && receiver.speaker.configure(config)
    }

    internal fun speakerListenerReady(g: Long, c: Long, ticket: Int, port: Int, listener: Long, now: Long) =
        speakerEvent(g, c, ticket, now) {
            if (port == listenerPort || receiver.usesControlPort(port))
                receiver.speaker.ready(g, c, ticket, 0, listener, now)
            else receiver.speaker.ready(g, c, ticket, port, listener, now)
        }

    // Consume at the actual authorized control write turn. Never queue a ready notification as bytes.
    internal fun takeSpeakerSetup(g: Long, c: Long, ticket: Int, now: Long) =
        speakerEvent(g, c, ticket, now) { receiver.speakerSetup(g, c, ticket, now) }

    internal fun speakerSetupWrite(g: Long, c: Long, ticket: Int, complete: Boolean, now: Long) =
        speakerEvent(g, c, ticket, now) { receiver.speaker.setupWrite(g, c, ticket, complete, now) }

    internal fun speakerAccepted(g: Long, c: Long, ticket: Int, listener: Long, accepted: Long, now: Long) =
        speakerEvent(g, c, ticket, now) { receiver.speaker.accept(g, c, ticket, listener, accepted) { checkNotNull(key) } }

    internal fun speakerData(g: Long, c: Long, ticket: Int, accepted: Long, data: ByteArray, now: Long) =
        speakerEvent(g, c, ticket, now) { receiver.speaker.data(g, c, ticket, accepted, data) }

    internal fun speakerEof(g: Long, c: Long, ticket: Int, accepted: Long, now: Long) =
        speakerEvent(g, c, ticket, now) { receiver.speaker.eof(ticket, accepted) }

    internal fun revokeSpeaker(g: Long, c: Long, ticket: Int, now: Long) =
        speakerEvent(g, c, ticket, now) { receiver.speaker.revoke(ticket) }

    private fun speakerEvent(g: Long, c: Long, ticket: Int, now: Long, op: () -> List<Fe35SessionEvent>) = lock.withLock {
        val rejected = Fe35SessionEvent("SPEAKER_REJECT", byteCount = ticket)
        if (!started || closed || g != generation || c != connection || now < last || now >= deadline)
            return@withLock listOf(Fe35ControlBridgeEvent(rejected))
        last = now
        val expired = receiver.speaker.tick(now)
        try { (expired + op()).map(::Fe35ControlBridgeEvent) }
        catch (_: Exception) { (expired + receiver.speaker.revoke(ticket) + rejected).map(::Fe35ControlBridgeEvent) }
    }

    /** Read-only readiness for the native owner. Never extends the deadline. */
    fun touchReady(generation: Long, connection: Long, nowMillis: Long): Boolean = lock.withLock {
        started && !closed && generation==this.generation && connection==this.connection &&
            nowMillis>=last && nowMillis<deadline && hisight?.touchReady()==true
    }

    /** Existing authenticated owner may submit normalized single-finger DOWN(0),
     * UP(1), MOVE(2). No new grant: same invoke fences and HISIGHT_WRITE output.
     * Future UIKit handoff: bind normalized video-rect events to the original
     * private foreground channel, then drain them on OHCNearbyWifiTransport's
     * already-authorized driveReceiver turn. Route results through receiverEvents
     * and the existing bounded endpoint-5 queue/flush; close on failure, never
     * retry the gesture. No UIKit caller or touch-enabled deployment profile. */
    fun touch(generation: Long, connection: Long, action: Int, x: Double, y: Double,
              nowMillis: Long): List<Fe35ControlBridgeEvent> =
        invoke(generation, connection, nowMillis) { hisight?.touch(action,x,y).orEmpty() }

    fun controlClosed(generation: Long, connection: Long, nowMillis: Long): List<Fe35ControlBridgeEvent> =
        invoke(generation, connection, nowMillis) { detach() }

    private fun detach(): List<Fe35SessionEvent> {
        check(!detached && listenerPort > 0 && pending.isEmpty() && !session.hasBufferedInput)
        detached = true; session.close()
        return listOf(Fe35SessionEvent("TCP_CONTROL_DETACHED"))
    }
    private fun socketRequest(outer: Int, r: SocketMessages.Request): List<Fe35SessionEvent> {
        if (r.channel != 3 || r.businessId != 20 || !r.tag.contentEquals("DMSDP".encodeToByteArray()) ||
            r.protocol and 1 == 0 || r.uuid != null)
            return listOf(session.answerWifiSocket(outer,r,0), Fe35SessionEvent("SOCKET_REQUEST_REJECTED"))
        if (listenerPort > 0) return listOf(session.answerWifiSocket(outer,r,listenerPort))
        check(pending.size < 8);pending += outer to r
        if (listenerRequested) return emptyList()
        listenerRequested = true
        return listOf(Fe35SessionEvent("DMSDP_LISTEN",channel=1))
    }

    fun close() = lock.withLock { finish("TCP_CLOSED"); Unit }

    private fun invoke(g: Long, c: Long, now: Long, op: () -> List<Fe35SessionEvent>): List<Fe35ControlBridgeEvent> = lock.withLock {
        if (!started || closed || g != generation || c != connection || now < last || now >= deadline)
            return@withLock finish("TCP_REJECTED")
        last = now
        try {
            val expired = receiver.speaker.tick(now)
            val events = (expired + op()).flatMap {
                if (it.kind == "TCP_DISCONNECT" && listenerPort > 0) detach() else listOf(it)
            }
            if (events.any { it.kind in setOf("INPUT_DISCARDED", "OUT_OF_ORDER", "HANDSHAKE_TIMED_OUT") })
                return@withLock finish("TCP_REJECTED")
            val terminal=events.any { it.kind in setOf("TCP_DISCONNECT","DMSDP_CAPABILITY_REQUIRED",
                    "DMSDP_CONFIG_REQUIRED","DMSDP_HISIGHT_REQUIRED","HISIGHT_ENDED") }
            // Replies stay ordered, but a terminal batch cannot authorize a
            // deferred media connection from an earlier coalesced message.
            val result = events.filterNot { terminal && it.kind in setOf("HISIGHT_CONNECT", "SPEAKER_LISTEN") ||
                it.kind == "SPEAKER_LISTEN" && events.any { later -> later.kind == "SPEAKER_CLOSE" && later.byteCount == it.byteCount } }.map {
                Fe35ControlBridgeEvent(if(it.kind=="HISIGHT_ENDED") Fe35SessionEvent("TCP_DISCONNECT") else it)
            }
            if (terminal) finish("TCP_CLOSED")
            result
        } catch (_: Exception) {
            val replies=hisight?.failureWrites().orEmpty().map(::Fe35ControlBridgeEvent)
            replies+finish("TCP_REJECTED")
        }
    }

    private fun finish(kind: String): List<Fe35ControlBridgeEvent> {
        closed = true; key?.fill(0); key = null; session.close();receiver.close();hisight?.close();hisight=null;configuredHiSight=null;pending.clear()
        return listOf(Fe35ControlBridgeEvent(Fe35SessionEvent(kind)))
    }
    private fun sameHiSight(a:HiSightConfig,b:HiSightConfig)=
        a.screenWidth==b.screenWidth && a.screenHeight==b.screenHeight &&
        a.videoWidth==b.videoWidth && a.videoHeight==b.videoHeight && a.fps==b.fps && a.dpi==b.dpi &&
        a.gop==b.gop && a.bitrate==b.bitrate && a.touchInput==b.touchInput &&
        a.keyInput==b.keyInput && a.mediaKeyInput==b.mediaKeyInput && a.textInput==b.textInput && a.deviceType==b.deviceType
    internal val hasPrivateKey: Boolean get() = key != null
    override fun toString() = "NearbyTcpControlBridge(started=$started, closed=$closed)"
}
