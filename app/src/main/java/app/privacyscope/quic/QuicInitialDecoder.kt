package app.privacyscope.quic

import java.security.GeneralSecurityException

class QuicParseException(message: String) : Exception(message)

/** A CRYPTO frame: bytes of the TLS handshake at [offset] in the crypto stream. */
class CryptoFrame(val offset: Long, val data: ByteArray)

/** One decrypted Initial packet. Only the handshake bytes are kept. */
class QuicInitial(
    val version: Int,
    val dcid: ByteArray,
    val scid: ByteArray,
    val packetNumber: Long,
    val crypto: List<CryptoFrame>,
)

class DecodedDatagram(val initials: List<QuicInitial>, val undecodable: Int)

private class QuicReader(private val buf: ByteArray, private var pos: Int, private val end: Int) {
    val remaining: Int get() = end - pos
    val position: Int get() = pos

    private fun need(n: Long) {
        if (n < 0 || n > end - pos) throw QuicParseException("truncated")
    }

    fun u8(): Int {
        need(1)
        return buf[pos++].toInt() and 0xFF
    }

    fun u32(): Int {
        need(4)
        val v = ((buf[pos].toInt() and 0xFF) shl 24) or ((buf[pos + 1].toInt() and 0xFF) shl 16) or
            ((buf[pos + 2].toInt() and 0xFF) shl 8) or (buf[pos + 3].toInt() and 0xFF)
        pos += 4
        return v
    }

    /** RFC 9000 section 16: the top two bits give the length (1, 2, 4 or 8 bytes). */
    fun varint(): Long {
        val first = u8()
        var v = (first and 0x3F).toLong()
        repeat((1 shl (first ushr 6)) - 1) { v = (v shl 8) or u8().toLong() }
        return v
    }

    fun bytes(n: Int): ByteArray {
        need(n.toLong())
        return buf.copyOfRange(pos, pos + n).also { pos += n }
    }

    fun skip(n: Long) {
        need(n)
        pos += n.toInt()
    }
}

/**
 * Finds and decrypts QUIC v1 Initial packets (RFC 9001) and extracts their CRYPTO frames.
 *
 * Handles datagrams that carry several coalesced packets. Anything that is not a v1 Initial
 * (short headers, Handshake, 0-RTT, Retry, Version Negotiation, other versions) is skipped.
 * Never throws on bad input: unreadable packets are counted in [DecodedDatagram.undecodable].
 */
object QuicInitialDecoder {
    private const val MAX_CID_LENGTH = 20 // QUIC v1

    private enum class Kind { INITIAL, SKIPPABLE, END_OF_DATAGRAM }

    private class Header(val version: Int, val dcid: ByteArray, val scid: ByteArray, val kind: Kind, val pnOffset: Int, val packetEnd: Int)

    /**
     * @param fromClient true for packets sent by the client. Their keys come from the packet's own DCID.
     * @param clientDcid for server packets: the DCID of the client's Initial, from which the server's
     * keys derive. The DCID in a server packet is the client's SCID and is useless for this.
     */
    fun decodeDatagram(buf: ByteArray, off: Int, len: Int, fromClient: Boolean, clientDcid: ByteArray? = null): DecodedDatagram {
        val initials = ArrayList<QuicInitial>()
        var undecodable = 0
        var pos = off
        val end = off + len
        while (pos < end) {
            if ((buf[pos].toInt() and 0x80) == 0) break // short header: one packet, never an Initial
            val header = try {
                parseHeader(buf, pos, end)
            } catch (e: QuicParseException) {
                undecodable++
                break
            }
            if (header.kind == Kind.END_OF_DATAGRAM) break
            if (header.kind == Kind.INITIAL) {
                try {
                    initials += decodeInitial(buf, pos, header, fromClient, clientDcid)
                } catch (e: QuicParseException) {
                    undecodable++
                } catch (e: GeneralSecurityException) {
                    undecodable++
                }
            }
            pos = header.packetEnd
        }
        return DecodedDatagram(initials, undecodable)
    }

    /** Cheap test for the start of a client's first flight: long header, v1, Initial, at least 1200 bytes. */
    fun looksLikeClientInitial(buf: ByteArray, off: Int, len: Int): Boolean {
        if (len < 1200 || off < 0 || off + len > buf.size) return false
        val first = buf[off].toInt() and 0xFF
        if ((first and 0xF0) != 0xC0) return false // long header, fixed bit, type 0 (Initial)
        val version = ((buf[off + 1].toInt() and 0xFF) shl 24) or ((buf[off + 2].toInt() and 0xFF) shl 16) or
            ((buf[off + 3].toInt() and 0xFF) shl 8) or (buf[off + 4].toInt() and 0xFF)
        return version == QuicCrypto.VERSION_1
    }

    private fun parseHeader(buf: ByteArray, pos: Int, end: Int): Header {
        val r = QuicReader(buf, pos, end)
        val first = r.u8()
        val version = r.u32()
        val dcidLength = r.u8()
        if (dcidLength > MAX_CID_LENGTH) throw QuicParseException("DCID too long")
        val dcid = r.bytes(dcidLength)
        val scidLength = r.u8()
        if (scidLength > MAX_CID_LENGTH) throw QuicParseException("SCID too long")
        val scid = r.bytes(scidLength)

        // Only the version, DCID and SCID are guaranteed to be readable for unknown versions.
        if (version != QuicCrypto.VERSION_1) return Header(version, dcid, scid, Kind.END_OF_DATAGRAM, 0, end)
        if ((first and 0x40) == 0) throw QuicParseException("fixed bit not set")

        return when ((first ushr 4) and 3) {
            0 -> {
                r.skip(r.varint()) // token
                val length = r.varint()
                if (length > r.remaining) throw QuicParseException("length beyond datagram")
                Header(version, dcid, scid, Kind.INITIAL, r.position, r.position + length.toInt())
            }
            1, 2 -> { // 0-RTT, Handshake: skip using the length field
                val length = r.varint()
                if (length > r.remaining) throw QuicParseException("length beyond datagram")
                Header(version, dcid, scid, Kind.SKIPPABLE, r.position, r.position + length.toInt())
            }
            else -> Header(version, dcid, scid, Kind.END_OF_DATAGRAM, 0, end) // Retry has no length: it ends the datagram
        }
    }

    private fun decodeInitial(buf: ByteArray, pos: Int, h: Header, fromClient: Boolean, clientDcid: ByteArray?): QuicInitial {
        val keyDcid = if (fromClient) h.dcid else clientDcid ?: throw QuicParseException("server packet before any client Initial")
        val keys = QuicCrypto.deriveInitialKeys(h.version, keyDcid, fromClient)

        // Work on a copy: header protection is removed in place, and the caller's buffer is reused.
        val packet = buf.copyOfRange(pos, h.packetEnd)
        val pnOffset = h.pnOffset - pos
        val sampleStart = pnOffset + 4 // the sample assumes a 4-byte packet number (RFC 9001 section 5.4.2)
        if (packet.size < sampleStart + QuicCrypto.HP_SAMPLE_LENGTH) throw QuicParseException("too short to sample")
        val mask = QuicCrypto.headerProtectionMask(keys.hp, packet.copyOfRange(sampleStart, sampleStart + QuicCrypto.HP_SAMPLE_LENGTH))

        packet[0] = (packet[0].toInt() xor (mask[0].toInt() and 0x0F)).toByte()
        if ((packet[0].toInt() and 0x0C) != 0) throw QuicParseException("reserved bits set")
        val pnLength = (packet[0].toInt() and 0x03) + 1
        var packetNumber = 0L
        for (i in 0 until pnLength) {
            val b = (packet[pnOffset + i].toInt() xor mask[1 + i].toInt()) and 0xFF
            packet[pnOffset + i] = b.toByte()
            packetNumber = (packetNumber shl 8) or b.toLong()
        }
        // Initial packet numbers start at 0 and stay small, so the truncated value is the full one.

        val payloadStart = pnOffset + pnLength
        if (packet.size - payloadStart < QuicCrypto.TAG_LENGTH) throw QuicParseException("no room for the AEAD tag")
        val nonce = keys.iv.copyOf()
        for (i in 0 until 8) {
            nonce[11 - i] = (nonce[11 - i].toInt() xor ((packetNumber ushr (8 * i)).toInt() and 0xFF)).toByte()
        }
        val plaintext = QuicCrypto.decrypt(keys.key, nonce, packet.copyOfRange(0, payloadStart), packet, payloadStart, packet.size - payloadStart)
        return QuicInitial(h.version, h.dcid, h.scid, packetNumber, parseFrames(plaintext))
    }

    /** Initial packets may only carry PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE (RFC 9000 section 12.4). */
    internal fun parseFrames(payload: ByteArray): List<CryptoFrame> {
        val r = QuicReader(payload, 0, payload.size)
        val out = ArrayList<CryptoFrame>()
        while (r.remaining > 0) {
            when (val type = r.varint()) {
                0x00L, 0x01L -> Unit // PADDING, PING
                0x02L, 0x03L -> skipAck(r, ecn = type == 0x03L)
                0x06L -> {
                    val offset = r.varint()
                    val length = r.varint()
                    if (length > r.remaining) throw QuicParseException("CRYPTO frame beyond packet")
                    out += CryptoFrame(offset, r.bytes(length.toInt()))
                }
                0x1CL -> { // CONNECTION_CLOSE (transport)
                    r.varint()
                    r.varint()
                    r.skip(r.varint())
                }
                else -> throw QuicParseException("frame type $type is not allowed in an Initial")
            }
        }
        return out
    }

    private fun skipAck(r: QuicReader, ecn: Boolean) {
        r.varint() // largest acknowledged
        r.varint() // delay
        val rangeCount = r.varint()
        r.varint() // first range
        if (rangeCount > r.remaining / 2) throw QuicParseException("ACK range count beyond packet")
        repeat(rangeCount.toInt()) {
            r.varint() // gap
            r.varint() // range length
        }
        if (ecn) repeat(3) { r.varint() }
    }
}
