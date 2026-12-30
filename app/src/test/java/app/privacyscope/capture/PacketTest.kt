package app.privacyscope.capture

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

internal fun ipv4(a: Int, b: Int, c: Int, d: Int) = (a shl 24) or (b shl 16) or (c shl 8) or d

class PacketTest {
    private val src = ipv4(10, 215, 173, 2)
    private val dst = ipv4(93, 184, 216, 34)

    @Test
    fun tcpRoundTripWithValidChecksums() {
        val payload = "hello".toByteArray()
        val p = PacketBuilder.tcp(src, 40000, dst, 443, 0xFFFFFFF0L, 77, TcpSegment.PSH or TcpSegment.ACK, 65535, payload, 0, payload.size)

        assertEquals(0, finishChecksum(partialSum(p, 0, 20)))
        assertEquals(0, transportChecksum(src, dst, Protocol.TCP, p, 20, p.size - 20))

        val ip = Ipv4Packet.parse(p, p.size)!!
        assertEquals(src, ip.src)
        assertEquals(dst, ip.dst)
        val seg = TcpSegment.parse(ip)!!
        assertEquals(40000, seg.srcPort)
        assertEquals(443, seg.dstPort)
        assertEquals(0xFFFFFFF0L, seg.seq)
        assertEquals(77L, seg.ack)
        assertTrue(seg.isAck)
        assertFalse(seg.isSyn)
        assertEquals(65535, seg.window)
        assertArrayEquals(payload, p.copyOfRange(seg.payloadOffset, seg.payloadOffset + seg.payloadLength))
    }

    @Test
    fun synAckCarriesMssOption() {
        val p = PacketBuilder.tcp(src, 1, dst, 2, 5, 6, TcpSegment.SYN or TcpSegment.ACK, 1000, mss = 1400)
        assertEquals(0, transportChecksum(src, dst, Protocol.TCP, p, 20, p.size - 20))
        val seg = TcpSegment.parse(Ipv4Packet.parse(p, p.size)!!)!!
        assertEquals(24, seg.headerLength)
        assertEquals(0, seg.payloadLength)
        assertEquals(1400, p.u16(20 + 22))
    }

    @Test
    fun udpRoundTripWithValidChecksums() {
        val payload = ByteArray(33) { it.toByte() } // odd length exercises checksum padding
        val p = PacketBuilder.udp(src, 5353, dst, 53, payload, 0, payload.size)

        assertEquals(0, finishChecksum(partialSum(p, 0, 20)))
        assertEquals(0, transportChecksum(src, dst, Protocol.UDP, p, 20, p.size - 20))

        val d = UdpDatagram.parse(Ipv4Packet.parse(p, p.size)!!)!!
        assertEquals(5353, d.srcPort)
        assertEquals(53, d.dstPort)
        assertArrayEquals(payload, p.copyOfRange(d.payloadOffset, d.payloadOffset + d.payloadLength))
    }

    @Test
    fun rejectsMalformedPackets() {
        val good = PacketBuilder.udp(src, 1, dst, 2, ByteArray(4), 0, 4)
        assertNotNull(Ipv4Packet.parse(good, good.size))
        assertNull("too short", Ipv4Packet.parse(good, 10))
        assertNull("length beyond buffer", Ipv4Packet.parse(good, good.size + 1))
        assertNull("truncated read", Ipv4Packet.parse(good, good.size - 1))

        val v6 = good.copyOf().also { it[0] = 0x60 }
        assertNull("not IPv4", Ipv4Packet.parse(v6, v6.size))

        val fragment = good.copyOf().also { it.putU16(6, 0x2000) }
        assertNull("fragment", Ipv4Packet.parse(fragment, fragment.size))

        val badUdpLen = good.copyOf().also { it.putU16(24, 500) }
        assertNull(UdpDatagram.parse(Ipv4Packet.parse(badUdpLen, badUdpLen.size)!!))

        val badTcpOffset = PacketBuilder.tcp(src, 1, dst, 2, 0, 0, TcpSegment.ACK, 0).also { it[32] = 0xF0.toByte() }
        assertNull(TcpSegment.parse(Ipv4Packet.parse(badTcpOffset, badTcpOffset.size)!!))
    }

    @Test
    fun sequenceArithmeticWraps() {
        assertEquals(1L, seqAdd(0xFFFFFFFFL, 2))
        assertTrue(seqLe(0xFFFFFFF0L, 5))
        assertEquals(-21, seqDiff(0xFFFFFFF0L, 5))
    }

    @Test
    fun formatsAddresses() {
        assertEquals("10.215.173.2", ipToString(src))
        assertEquals("93.184.216.34", ipToAddress(dst).hostAddress)
    }
}
