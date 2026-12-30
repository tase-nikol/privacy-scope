package app.privacyscope.capture

import java.net.InetAddress

/** IP protocol numbers we handle. */
object Protocol {
    const val TCP = 6
    const val UDP = 17
}

internal fun ByteArray.u8(i: Int): Int = this[i].toInt() and 0xFF
internal fun ByteArray.u16(i: Int): Int = (u8(i) shl 8) or u8(i + 1)
internal fun ByteArray.i32(i: Int): Int = (u8(i) shl 24) or (u8(i + 1) shl 16) or (u8(i + 2) shl 8) or u8(i + 3)
internal fun ByteArray.u32(i: Int): Long = i32(i).toLong() and 0xFFFFFFFFL
internal fun ByteArray.putU16(i: Int, v: Int) {
    this[i] = (v ushr 8).toByte()
    this[i + 1] = v.toByte()
}
internal fun ByteArray.putI32(i: Int, v: Int) {
    this[i] = (v ushr 24).toByte()
    this[i + 1] = (v ushr 16).toByte()
    this[i + 2] = (v ushr 8).toByte()
    this[i + 3] = v.toByte()
}
internal fun ByteArray.putU32(i: Int, v: Long) = putI32(i, v.toInt())

fun ipToAddress(ip: Int): InetAddress = InetAddress.getByAddress(
    byteArrayOf((ip ushr 24).toByte(), (ip ushr 16).toByte(), (ip ushr 8).toByte(), ip.toByte()),
)

fun ipToString(ip: Int): String =
    "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"

/**
 * A validated IPv4 packet. Views the caller's buffer without copying, so it must not be kept
 * after the buffer is reused. Fragments are rejected (not reassembled).
 */
class Ipv4Packet private constructor(val buf: ByteArray) {
    val headerLength: Int = (buf.u8(0) and 0x0F) * 4
    val totalLength: Int = buf.u16(2)
    val protocol: Int = buf.u8(9)
    val src: Int = buf.i32(12)
    val dst: Int = buf.i32(16)
    val payloadLength: Int get() = totalLength - headerLength

    companion object {
        fun parse(buf: ByteArray, length: Int): Ipv4Packet? {
            if (length < 20 || length > buf.size) return null
            if ((buf.u8(0) ushr 4) != 4) return null
            val ihl = (buf.u8(0) and 0x0F) * 4
            if (ihl < 20 || length < ihl) return null
            val total = buf.u16(2)
            if (total < ihl || total > length) return null
            // More-fragments flag or non-zero fragment offset.
            if ((buf.u16(6) and 0x3FFF) != 0) return null
            return Ipv4Packet(buf)
        }
    }
}

class TcpSegment private constructor(val ip: Ipv4Packet) {
    private val b = ip.buf
    private val o = ip.headerLength

    val srcPort: Int = b.u16(o)
    val dstPort: Int = b.u16(o + 2)
    val seq: Long = b.u32(o + 4)
    val ack: Long = b.u32(o + 8)
    val headerLength: Int = (b.u8(o + 12) ushr 4) * 4
    val flags: Int = b.u8(o + 13)
    val window: Int = b.u16(o + 14)
    val payloadOffset: Int = o + headerLength
    val payloadLength: Int = ip.payloadLength - headerLength

    val isFin get() = flags and FIN != 0
    val isSyn get() = flags and SYN != 0
    val isRst get() = flags and RST != 0
    val isAck get() = flags and ACK != 0

    companion object {
        const val FIN = 0x01
        const val SYN = 0x02
        const val RST = 0x04
        const val PSH = 0x08
        const val ACK = 0x10

        fun parse(ip: Ipv4Packet): TcpSegment? {
            if (ip.protocol != Protocol.TCP || ip.payloadLength < 20) return null
            val headerLength = (ip.buf.u8(ip.headerLength + 12) ushr 4) * 4
            if (headerLength < 20 || headerLength > ip.payloadLength) return null
            return TcpSegment(ip)
        }
    }
}

class UdpDatagram private constructor(val ip: Ipv4Packet) {
    private val o = ip.headerLength

    val srcPort: Int = ip.buf.u16(o)
    val dstPort: Int = ip.buf.u16(o + 2)
    val payloadOffset: Int = o + 8
    val payloadLength: Int = ip.buf.u16(o + 4) - 8

    companion object {
        fun parse(ip: Ipv4Packet): UdpDatagram? {
            if (ip.protocol != Protocol.UDP || ip.payloadLength < 8) return null
            val udpLength = ip.buf.u16(ip.headerLength + 4)
            if (udpLength < 8 || udpLength > ip.payloadLength) return null
            return UdpDatagram(ip)
        }
    }
}

internal fun partialSum(buf: ByteArray, off: Int, len: Int, initial: Long = 0): Long {
    var sum = initial
    var i = off
    val end = off + len
    while (i + 1 < end) {
        sum += buf.u16(i)
        i += 2
    }
    if (i < end) sum += buf.u8(i) shl 8
    return sum
}

internal fun finishChecksum(partial: Long): Int {
    var s = partial
    while ((s ushr 16) != 0L) s = (s and 0xFFFF) + (s ushr 16)
    return s.inv().toInt() and 0xFFFF
}

/** TCP/UDP checksum over [len] bytes at [off], including the IPv4 pseudo-header. */
internal fun transportChecksum(src: Int, dst: Int, protocol: Int, buf: ByteArray, off: Int, len: Int): Int {
    var s = 0L
    s += (src ushr 16) and 0xFFFF
    s += src and 0xFFFF
    s += (dst ushr 16) and 0xFFFF
    s += dst and 0xFFFF
    s += protocol
    s += len
    return finishChecksum(partialSum(buf, off, len, s))
}

object PacketBuilder {
    private const val IP_HEADER = 20

    fun tcp(
        srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int,
        seq: Long, ack: Long, flags: Int, window: Int,
        payload: ByteArray? = null, payloadOff: Int = 0, payloadLen: Int = 0,
        mss: Int = 0,
    ): ByteArray {
        val tcpHeader = if (mss > 0) 24 else 20
        val total = IP_HEADER + tcpHeader + payloadLen
        val p = ByteArray(total)
        writeIpHeader(p, total, Protocol.TCP, srcIp, dstIp)
        val o = IP_HEADER
        p.putU16(o, srcPort)
        p.putU16(o + 2, dstPort)
        p.putU32(o + 4, seq)
        p.putU32(o + 8, ack)
        p[o + 12] = ((tcpHeader / 4) shl 4).toByte()
        p[o + 13] = flags.toByte()
        p.putU16(o + 14, window)
        if (mss > 0) {
            p[o + 20] = 2
            p[o + 21] = 4
            p.putU16(o + 22, mss)
        }
        if (payloadLen > 0) System.arraycopy(payload!!, payloadOff, p, o + tcpHeader, payloadLen)
        p.putU16(o + 16, transportChecksum(srcIp, dstIp, Protocol.TCP, p, o, total - o))
        return p
    }

    fun udp(
        srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int,
        payload: ByteArray, payloadOff: Int, payloadLen: Int,
    ): ByteArray {
        val total = IP_HEADER + 8 + payloadLen
        val p = ByteArray(total)
        writeIpHeader(p, total, Protocol.UDP, srcIp, dstIp)
        val o = IP_HEADER
        p.putU16(o, srcPort)
        p.putU16(o + 2, dstPort)
        p.putU16(o + 4, 8 + payloadLen)
        System.arraycopy(payload, payloadOff, p, o + 8, payloadLen)
        val sum = transportChecksum(srcIp, dstIp, Protocol.UDP, p, o, total - o)
        p.putU16(o + 6, if (sum == 0) 0xFFFF else sum)
        return p
    }

    private fun writeIpHeader(p: ByteArray, total: Int, protocol: Int, src: Int, dst: Int) {
        p[0] = 0x45
        p.putU16(2, total)
        p.putU16(6, 0x4000) // don't fragment
        p[8] = 64
        p[9] = protocol.toByte()
        p.putI32(12, src)
        p.putI32(16, dst)
        p.putU16(10, finishChecksum(partialSum(p, 0, IP_HEADER)))
    }
}
