package app.privacyscope.quic

import app.privacyscope.quic.QuicTestPackets.ack
import app.privacyscope.quic.QuicTestPackets.crypto
import app.privacyscope.quic.QuicTestPackets.padding
import app.privacyscope.tls.NamedGroup
import app.privacyscope.tls.TlsBuilder
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

class QuicInitialDecoderTest {
    private val dcid = QuicTestPackets.RFC_DCID
    private val clientHello = TlsBuilder.clientHelloMessage(sni = "example.com")
    private val serverHello = TlsBuilder.serverHelloMessage(NamedGroup.X25519_MLKEM768)

    private fun decodeClient(datagram: ByteArray) = QuicInitialDecoder.decodeDatagram(datagram, 0, datagram.size, fromClient = true)
    private fun decodeServer(datagram: ByteArray, clientDcid: ByteArray? = dcid) =
        QuicInitialDecoder.decodeDatagram(datagram, 0, datagram.size, fromClient = false, clientDcid = clientDcid)

    @Test
    fun decryptsAClientInitialAndReturnsTheClientHello() {
        val datagram = QuicTestPackets.initial(crypto(0, clientHello), packetNumber = 2, pnLength = 4, padTo = 1200)
        // A post-quantum ClientHello alone is ~1.4 kB, so padding to 1200 adds nothing here.
        assertTrue(datagram.size >= 1200)

        val d = decodeClient(datagram)
        assertEquals(0, d.undecodable)
        val p = d.initials.single()
        assertEquals(1, p.version)
        assertArrayEquals(dcid, p.dcid)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), p.scid)
        assertEquals(2L, p.packetNumber)
        val frame = p.crypto.single()
        assertEquals(0L, frame.offset)
        assertArrayEquals(clientHello, frame.data)
    }

    @Test
    fun theWireBytesAreActuallyProtected() {
        val datagram = QuicTestPackets.initial(crypto(0, clientHello), padTo = 1200)
        assertFalse("SNI must not be visible", String(datagram, Charsets.ISO_8859_1).contains("example.com"))
        assertNotEquals("header protection hides the reserved/pn-length bits", 0xC1, datagram[0].toInt() and 0xFF)
    }

    @Test
    fun everyPacketNumberLengthWorks() {
        for (len in 1..4) {
            val pn = if (len == 1) 7L else 0x1234L and ((1L shl (8 * len)) - 1)
            val d = decodeClient(QuicTestPackets.initial(crypto(0, clientHello), packetNumber = pn, pnLength = len, padTo = 1200))
            assertEquals("pn length $len", pn, d.initials.single().packetNumber)
        }
    }

    @Test
    fun serverInitialUsesKeysDerivedFromTheClientsDcid() {
        // The server's header DCID is the client's SCID, but the keys still come from the client's original DCID.
        val packet = QuicTestPackets.initial(
            ack(0) + crypto(0, serverHello), fromClient = false,
            dcid = byteArrayOf(1, 2, 3, 4), scid = byteArrayOf(9, 9, 9, 9, 9, 9, 9, 9), keyDcid = dcid, padTo = 1200,
        )
        val p = decodeServer(packet).initials.single()
        assertArrayEquals(serverHello, p.crypto.single().data)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), p.dcid)
    }

    @Test
    fun serverInitialCannotBeReadWithoutOrWithTheWrongClientDcid() {
        val packet = QuicTestPackets.initial(crypto(0, serverHello), fromClient = false, dcid = byteArrayOf(1, 2, 3, 4), keyDcid = dcid)
        assertEquals(1, decodeServer(packet, clientDcid = null).undecodable)
        assertEquals(1, decodeServer(packet, clientDcid = byteArrayOf(0, 0, 0, 0)).undecodable)
        assertTrue(decodeServer(packet, clientDcid = null).initials.isEmpty())
    }

    @Test
    fun aClientPacketIsNotReadableWithServerKeys() {
        val packet = QuicTestPackets.initial(crypto(0, clientHello), padTo = 1200)
        assertTrue(decodeServer(packet).initials.isEmpty())
    }

    @Test
    fun skipsAckPingPaddingAndEcnToReachTheCryptoFrame() {
        val payload = padding(3) + QuicTestPackets.ping() + ack(5, listOf(1L to 2L, 3L to 0L), ecn = true) +
            padding(10) + ack(1) + crypto(7, byteArrayOf(1, 2, 3)) + QuicTestPackets.connectionClose("bye") + padding(20)
        val p = decodeClient(QuicTestPackets.initial(payload, padTo = 1200)).initials.single()
        val frame = p.crypto.single()
        assertEquals(7L, frame.offset)
        assertArrayEquals(byteArrayOf(1, 2, 3), frame.data)
    }

    @Test
    fun severalCryptoFramesInOnePacket() {
        val payload = crypto(0, byteArrayOf(1, 2)) + padding(5) + crypto(2, byteArrayOf(3, 4, 5))
        val frames = decodeClient(QuicTestPackets.initial(payload, padTo = 1200)).initials.single().crypto
        assertEquals(listOf(0L, 2L), frames.map { it.offset })
    }

    @Test
    fun tokenFromARetryIsSkipped() {
        val token = ByteArray(40) { it.toByte() }
        val d = decodeClient(QuicTestPackets.initial(crypto(0, clientHello), token = token, padTo = 1200))
        assertArrayEquals(clientHello, d.initials.single().crypto.single().data)
    }

    @Test
    fun frameTypesNotAllowedInAnInitialMakeThePacketUndecodable() {
        val streamFrame = byteArrayOf(0x08, 0x01, 0x02)
        val d = decodeClient(QuicTestPackets.initial(crypto(0, clientHello) + streamFrame, padTo = 1200))
        assertTrue(d.initials.isEmpty())
        assertEquals(1, d.undecodable)
    }

    @Test
    fun truncatedFramesMakeThePacketUndecodable() {
        val badCrypto = byteArrayOf(0x06, 0x00, 0x40, 0x64) + ByteArray(5) // claims 100 bytes, has 5
        assertEquals(1, decodeClient(QuicTestPackets.initial(badCrypto)).undecodable)
        val hugeAckRanges = byteArrayOf(0x02, 0x00, 0x00, 0x3F, 0x00) // 63 ranges, none present
        assertEquals(1, decodeClient(QuicTestPackets.initial(hugeAckRanges)).undecodable)
    }

    @Test
    fun tamperingBreaksAuthentication() {
        val good = QuicTestPackets.initial(crypto(0, clientHello), padTo = 1200)
        for (index in listOf(60, 200, 700, good.size - 1, good.size - 10)) {
            val bad = good.copyOf().also { it[index] = (it[index].toInt() xor 0x01).toByte() }
            val d = decodeClient(bad)
            assertTrue("flip at $index", d.initials.isEmpty())
        }
    }

    @Test
    fun coalescedDatagramYieldsTheInitialAndSkipsTheHandshakePacket() {
        val initial = QuicTestPackets.initial(crypto(0, serverHello), fromClient = false, dcid = byteArrayOf(1, 2, 3, 4), keyDcid = dcid)
        val datagram = initial + QuicTestPackets.handshakeShell()
        val d = decodeServer(datagram)
        assertEquals(1, d.initials.size)
        assertEquals(0, d.undecodable)
    }

    @Test
    fun twoInitialsInOneDatagram() {
        val a = QuicTestPackets.initial(crypto(0, byteArrayOf(1, 2, 3)), packetNumber = 0)
        val b = QuicTestPackets.initial(crypto(3, byteArrayOf(4, 5)), packetNumber = 1, padTo = 1200)
        val d = decodeClient(a + b)
        assertEquals(listOf(0L, 1L), d.initials.map { it.packetNumber })
    }

    @Test
    fun aBadPacketDoesNotHideAGoodOneAfterIt() {
        val bad = QuicTestPackets.initial(crypto(0, byteArrayOf(1)), keyDcid = byteArrayOf(7, 7, 7, 7)) // wrong keys
        val good = QuicTestPackets.initial(crypto(0, clientHello), padTo = 1200)
        val d = decodeClient(bad + good)
        assertEquals(1, d.undecodable)
        assertEquals(1, d.initials.size)
    }

    @Test
    fun nonInitialTrafficIsIgnored() {
        val shortHeader = byteArrayOf(0x41) + ByteArray(40) { 3 }
        assertTrue(decodeClient(shortHeader).initials.isEmpty())
        assertEquals(0, decodeClient(shortHeader).undecodable)

        val versionNegotiation = byteArrayOf(0x80.toByte(), 0, 0, 0, 0, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8, 0, 0, 0, 1)
        assertEquals(0, decodeClient(versionNegotiation).initials.size)

        val otherVersion = QuicTestPackets.initial(crypto(0, clientHello), padTo = 1200).also { it[4] = 2 } // version 2
        assertTrue(decodeClient(otherVersion).initials.isEmpty())

        val retry = byteArrayOf(0xF0.toByte(), 0, 0, 0, 1, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8) + ByteArray(30)
        assertTrue(decodeClient(retry).initials.isEmpty())
    }

    @Test
    fun cleanlyRejectsMalformedHeaders() {
        val tooLongDcid = byteArrayOf(0xC0.toByte(), 0, 0, 0, 1, 21) + ByteArray(40)
        assertEquals(1, decodeClient(tooLongDcid).undecodable)
        val noFixedBit = QuicTestPackets.initial(crypto(0, clientHello), padTo = 1200).also { it[0] = (it[0].toInt() and 0xBF).toByte() }
        assertTrue(decodeClient(noFixedBit).initials.isEmpty())
    }

    @Test
    fun decodesFromAnOffsetWithinALargerBuffer() {
        val datagram = QuicTestPackets.initial(crypto(0, clientHello), padTo = 1200)
        val buf = ByteArray(50) + datagram + ByteArray(30)
        val d = QuicInitialDecoder.decodeDatagram(buf, 50, datagram.size, fromClient = true)
        assertEquals(1, d.initials.size)
    }

    @Test
    fun doesNotModifyTheCallersBuffer() {
        val datagram = QuicTestPackets.initial(crypto(0, clientHello), padTo = 1200)
        val copy = datagram.copyOf()
        decodeClient(datagram)
        assertArrayEquals(copy, datagram)
    }

    @Test
    fun everyTruncationFailsCleanly() {
        val datagram = QuicTestPackets.initial(crypto(0, clientHello), padTo = 1200)
        for (n in 0 until datagram.size step 7) {
            val d = QuicInitialDecoder.decodeDatagram(datagram, 0, n, fromClient = true)
            assertTrue("prefix $n", d.initials.isEmpty())
        }
    }

    @Test
    fun randomAndMutatedDatagramsNeverThrow() {
        val rnd = Random(99)
        repeat(2000) {
            val noise = rnd.nextBytes(rnd.nextInt(0, 1500))
            QuicInitialDecoder.decodeDatagram(noise, 0, noise.size, fromClient = rnd.nextBoolean(), clientDcid = dcid)
        }
        val good = QuicTestPackets.initial(crypto(0, clientHello), padTo = 1200)
        repeat(2000) {
            val m = good.copyOf()
            repeat(rnd.nextInt(1, 4)) { m[rnd.nextInt(m.size)] = rnd.nextInt().toByte() }
            QuicInitialDecoder.decodeDatagram(m, 0, m.size, fromClient = true)
            // Long-header-shaped noise reaches the header parser rather than bailing on byte 0.
            val shaped = rnd.nextBytes(rnd.nextInt(7, 300)).also { it[0] = 0xC0.toByte(); it[1] = 0; it[2] = 0; it[3] = 0; it[4] = 1 }
            QuicInitialDecoder.decodeDatagram(shaped, 0, shaped.size, fromClient = true)
        }
    }

    @Test
    fun cheapPrefilterAcceptsOnlyFullSizeV1ClientInitials() {
        val ok = QuicTestPackets.initial(crypto(0, clientHello), padTo = 1200)
        assertTrue(QuicInitialDecoder.looksLikeClientInitial(ok, 0, ok.size))
        assertFalse("under 1200 bytes", QuicInitialDecoder.looksLikeClientInitial(ok, 0, 1199))
        assertFalse(QuicInitialDecoder.looksLikeClientInitial(ByteArray(1300), 0, 1300))
        assertFalse("DNS-like", QuicInitialDecoder.looksLikeClientInitial(ByteArray(1300) { 0x81.toByte() }, 0, 1300))
        assertFalse(QuicInitialDecoder.looksLikeClientInitial(ok, 0, ok.size + 5)) // beyond the buffer
    }
}
