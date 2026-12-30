package app.privacyscope.quic

import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Builds protected QUIC v1 Initial packets for tests, following RFC 9001 sections 5.3 and 5.4 independently of the decoder. */
internal object QuicTestPackets {
    val RFC_DCID = QuicCrypto.hex("8394c8f03e515708")

    fun varint(v: Long): ByteArray = when {
        v < 0x40 -> byteArrayOf(v.toByte())
        v < 0x4000 -> byteArrayOf((0x40 or (v shr 8).toInt()).toByte(), v.toByte())
        v < 0x40000000 -> byteArrayOf((0x80 or (v shr 24).toInt()).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())
        else -> ByteArray(8) { i -> (v shr (8 * (7 - i))).toByte() }.also { it[0] = (it[0].toInt() or 0xC0).toByte() }
    }

    fun crypto(offset: Long, data: ByteArray) = byteArrayOf(0x06) + varint(offset) + varint(data.size.toLong()) + data
    fun padding(n: Int) = ByteArray(n)
    fun ping() = byteArrayOf(0x01)

    /** ACK of [largest] with [ranges] extra (gap, length) pairs; ECN counts added if [ecn]. */
    fun ack(largest: Long, ranges: List<Pair<Long, Long>> = emptyList(), ecn: Boolean = false): ByteArray {
        var f = byteArrayOf(if (ecn) 0x03 else 0x02) + varint(largest) + varint(0) + varint(ranges.size.toLong()) + varint(0)
        for ((gap, len) in ranges) f += varint(gap) + varint(len)
        if (ecn) f += varint(1) + varint(2) + varint(3)
        return f
    }

    fun connectionClose(reason: String) = byteArrayOf(0x1C) + varint(0x0A) + varint(0) + varint(reason.length.toLong()) + reason.toByteArray()

    /**
     * Builds one protected Initial packet. [keyDcid] is the DCID the keys derive from (the client's
     * original DCID, also for server packets). The header carries [dcid]/[scid] as given.
     */
    fun initial(
        payload: ByteArray,
        fromClient: Boolean = true,
        dcid: ByteArray = RFC_DCID,
        scid: ByteArray = byteArrayOf(1, 2, 3, 4),
        keyDcid: ByteArray = dcid,
        packetNumber: Long = 0,
        pnLength: Int = 2,
        token: ByteArray = ByteArray(0),
        padTo: Int = 0,
    ): ByteArray {
        val keys = QuicCrypto.deriveInitialKeys(QuicCrypto.VERSION_1, keyDcid, fromClient)
        val firstByte = 0xC0 or (pnLength - 1)
        fun header(lengthField: ByteArray) = byteArrayOf(firstByte.toByte(), 0, 0, 0, 1) +
            byteArrayOf(dcid.size.toByte()) + dcid + byteArrayOf(scid.size.toByte()) + scid + varint(token.size.toLong()) + token + lengthField
        val pn = ByteArray(pnLength) { i -> (packetNumber shr (8 * (pnLength - 1 - i))).toByte() }

        // Pad the plaintext so the whole datagram reaches padTo bytes (length field is always 2 bytes here).
        var body = payload
        val overhead = header(ByteArray(2)).size + pnLength + QuicCrypto.TAG_LENGTH
        if (padTo > overhead + body.size) body += ByteArray(padTo - overhead - body.size)
        val lengthField = varint((pnLength + body.size + QuicCrypto.TAG_LENGTH).toLong()).let { if (it.size == 1) byteArrayOf(0x40, it[0]) else it }
        val unprotectedHeader = header(lengthField) + pn

        val nonce = keys.iv.copyOf()
        for (i in 0 until 8) nonce[11 - i] = (nonce[11 - i].toInt() xor ((packetNumber shr (8 * i)).toInt() and 0xFF)).toByte()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keys.key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(unprotectedHeader)
        val packet = unprotectedHeader + cipher.doFinal(body)

        // Header protection: sample starts 4 bytes after the start of the packet number.
        val pnOffset = unprotectedHeader.size - pnLength
        val sample = packet.copyOfRange(pnOffset + 4, pnOffset + 20)
        val ecb = Cipher.getInstance("AES/ECB/NoPadding")
        ecb.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keys.hp, "AES"))
        val mask = ecb.doFinal(sample)
        packet[0] = (packet[0].toInt() xor (mask[0].toInt() and 0x0F)).toByte()
        for (i in 0 until pnLength) packet[pnOffset + i] = (packet[pnOffset + i].toInt() xor mask[1 + i].toInt()).toByte()
        return packet
    }

    /** A Handshake packet shell (type 2) with a plausible length, to coalesce after an Initial. Contents are opaque. */
    fun handshakeShell(dcid: ByteArray = byteArrayOf(1, 2, 3, 4), scid: ByteArray = RFC_DCID, size: Int = 60): ByteArray =
        byteArrayOf(0xE0.toByte(), 0, 0, 0, 1) + byteArrayOf(dcid.size.toByte()) + dcid + byteArrayOf(scid.size.toByte()) + scid +
            varint(size.toLong()).let { if (it.size == 1) byteArrayOf(0x40, it[0]) else it } + ByteArray(size) { 0x55 }
}
