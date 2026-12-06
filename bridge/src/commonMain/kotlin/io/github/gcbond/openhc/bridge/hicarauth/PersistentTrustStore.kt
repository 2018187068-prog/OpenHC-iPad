package io.github.gcbond.openhc.bridge.hicarauth

import io.github.gcbond.openhc.bridge.hicarauth.crypto.Ed25519Keys
import io.github.gcbond.openhc.core.common.ByteReader
import io.github.gcbond.openhc.core.common.MalformedMessageException

/**
 * Owner-provided protected storage. Commit the entire replacement only if the stored bytes still
 * match [expected] (null means absent). A false return leaves storage untouched. The implementation
 * must serialize this operation across owners, protect seeds at rest, and copy any bytes it retains.
 */
interface ProtectedTrustWriter {
    fun replace(expected: ByteArray?, replacement: ByteArray): Boolean
}

/** One serial authentication owner per instance. The writer detects competing owners at commit. */
class PersistentTrustStore private constructor(
    private var current: TrustStoreSnapshot,
    private var present: Boolean,
    private val writer: ProtectedTrustWriter,
) : TrustStore {
    override fun findLocalIdentity(serviceId: ServiceId, authId: ByteArray): LocalIdentity? =
        current.identities.firstOrNull { it.matches(serviceId, authId) }

    override fun findPeer(serviceId: ServiceId, authId: ByteArray): TrustedPeer? =
        current.peers.firstOrNull { it.matches(serviceId, authId) }

    override fun commitPairing(identity: LocalIdentity, peer: TrustedPeer) {
        require(identity.serviceId == peer.serviceId) { "Pairing service mismatch" }
        val working = InMemoryTrustStore(current)
        working.commitPairing(identity, peer)
        val next = working.snapshot()
        val replacement = TrustStoreCodec.encode(next)
        try {
            val expected = if (present) TrustStoreCodec.encode(current) else null
            try {
                check(writer.replace(expected, replacement)) { "Protected trust update was rejected" }
            } finally {
                expected?.fill(0)
            }
        } finally {
            replacement.fill(0)
        }
        current = next
        present = true
    }

    companion object {
        /** [encoded] is null only when the protected backend confirmed the record is absent. */
        @Throws(MalformedMessageException::class)
        fun open(encoded: ByteArray?, writer: ProtectedTrustWriter): PersistentTrustStore =
            PersistentTrustStore(encoded?.let(TrustStoreCodec::decode) ?: TrustStoreSnapshot.EMPTY,
                encoded != null, writer)
    }
}

/** OHTS v1 wire format from OpenHC 8132399, with an owner-side record bound. */
internal object TrustStoreCodec {
    private val magic = "OHTS".encodeToByteArray()
    private const val VERSION = 1
    private const val MAX_RECORDS = 256
    private const val KEY_BYTES = Ed25519Keys.KEY_LENGTH
    private const val MAX_ID_BYTES = AccessoryAuthConfig.MAX_AUTH_ID_BYTES
    private const val LOCAL_BYTES = ServiceId.SIZE + 1 + 2 * KEY_BYTES
    private const val PEER_BYTES = ServiceId.SIZE + 1 + KEY_BYTES + 2
    private const val HEADER_BYTES = 10 // magic, version and two record counts
    private const val MAX_BYTES = HEADER_BYTES + MAX_RECORDS * (LOCAL_BYTES + PEER_BYTES + 2 * MAX_ID_BYTES)

    fun encode(snapshot: TrustStoreSnapshot): ByteArray {
        require(snapshot.identities.size <= MAX_RECORDS && snapshot.peers.size <= MAX_RECORDS) {
            "Too many trust records"
        }
        val size = HEADER_BYTES + snapshot.identities.sumOf { LOCAL_BYTES + it.authId.size } +
            snapshot.peers.sumOf { PEER_BYTES + it.authId.size }
        val out = ByteArray(size)
        var at = magic.size
        fun u8(value: Int) { out[at++] = value.toByte() }
        fun u16(value: Int) { u8(value ushr 8); u8(value and 255) }
        fun bytes(value: ByteArray) { value.copyInto(out, at); at += value.size }
        fun id(serviceId: ServiceId, authId: ByteArray) {
            bytes(serviceId.toByteArray())
            u8(authId.size)
            bytes(authId)
        }
        magic.copyInto(out)
        u16(VERSION)
        u16(snapshot.identities.size)
        for (identity in snapshot.identities) {
            id(identity.serviceId, identity.authId)
            val seed = identity.privateKey
            try {
                bytes(seed)
            } finally {
                seed.fill(0)
            }
            bytes(identity.publicKey)
        }
        u16(snapshot.peers.size)
        for (peer in snapshot.peers) {
            id(peer.serviceId, peer.authId)
            bytes(peer.publicKey)
            u8(peer.userType)
            u8(peer.pairType)
        }
        return out
    }

    fun decode(data: ByteArray): TrustStoreSnapshot {
        if (data.size !in HEADER_BYTES..MAX_BYTES) throw MalformedMessageException("Invalid trust store size")
        val reader = ByteReader(data)
        if (!reader.bytes(magic.size).contentEquals(magic) || reader.u16Be() != VERSION) {
            throw MalformedMessageException("Unsupported trust store format")
        }
        val identities = List(reader.recordCount()) {
            val service = ServiceId.fromBytes(reader.bytes(ServiceId.SIZE))
            val authId = reader.authId()
            val seed = reader.bytes(KEY_BYTES)
            val identity = try {
                LocalIdentity(service, authId, seed)
            } finally {
                seed.fill(0)
            }
            if (!identity.publicKey.contentEquals(reader.bytes(KEY_BYTES))) {
                throw MalformedMessageException("Inconsistent trust store identity")
            }
            identity
        }
        val peers = List(reader.recordCount()) {
            val service = ServiceId.fromBytes(reader.bytes(ServiceId.SIZE))
            TrustedPeer(service, reader.authId(), reader.bytes(KEY_BYTES), reader.u8(), reader.u8())
        }
        if (reader.remaining != 0) throw MalformedMessageException("Trailing trust store data")
        return try {
            TrustStoreSnapshot(identities, peers)
        } catch (_: IllegalArgumentException) {
            throw MalformedMessageException("Duplicate trust store record")
        }
    }

    private fun ByteReader.recordCount(): Int = u16Be().also {
        if (it > MAX_RECORDS) throw MalformedMessageException("Too many trust records")
    }

    private fun ByteReader.authId(): ByteArray = bytes(u8().also {
        if (it !in 1..MAX_ID_BYTES) throw MalformedMessageException("Invalid trust record identity length")
    })
}
