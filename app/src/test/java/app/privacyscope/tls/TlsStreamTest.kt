package app.privacyscope.tls

import app.privacyscope.tls.TlsBuilder.APPLICATION_DATA
import app.privacyscope.tls.TlsBuilder.CCS
import app.privacyscope.tls.TlsBuilder.HANDSHAKE
import app.privacyscope.tls.TlsBuilder.record
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Record framing and handshake-message reassembly, exercised through the tracker. */
class TlsStreamTest {
    private val clientHello = TlsBuilder.clientHelloMessage()
    private val serverHello = TlsBuilder.serverHelloMessage(NamedGroup.X25519_MLKEM768)

    private fun runWith(clientStream: ByteArray, serverStream: ByteArray, chunk: Int): HandshakeObservation {
        val t = TlsHandshakeTracker()
        clientStream.toList().chunked(chunk).forEach { t.client(it.toByteArray()) }
        serverStream.toList().chunked(chunk).forEach { t.server(it.toByteArray()) }
        return t.observation()
    }

    @Test
    fun segmentationDoesNotChangeTheResult() {
        val c = record(HANDSHAKE, clientHello)
        val s = record(HANDSHAKE, serverHello)
        val whole = runWith(c, s, Int.MAX_VALUE)
        assertEquals(HandshakeState.COMPLETE, whole.state)
        assertEquals(NamedGroup.X25519_MLKEM768, whole.selectedGroup)
        for (chunk in listOf(1, 2, 3, 5, 7, 100, 536, 1460)) {
            assertEquals("chunk size $chunk", whole, runWith(c, s, chunk))
        }
    }

    @Test
    fun everySingleSplitPointWorks() {
        val c = record(HANDSHAKE, clientHello)
        val s = record(HANDSHAKE, serverHello)
        val expected = runWith(c, s, Int.MAX_VALUE)
        for (i in 1 until c.size) {
            val t = TlsHandshakeTracker()
            t.onClientBytes(c, 0, i)
            t.onClientBytes(c, i, c.size - i)
            t.server(s)
            assertEquals("client split at $i", expected, t.observation())
        }
        for (i in 1 until s.size) {
            val t = TlsHandshakeTracker()
            t.client(c)
            t.onServerBytes(s, 0, i)
            t.onServerBytes(s, i, s.size - i)
            assertEquals("server split at $i", expected, t.observation())
        }
    }

    @Test
    fun clientHelloSpreadOverSeveralRecords() {
        val c = TlsBuilder.records(HANDSHAKE, clientHello, chunk = 300)
        assertTrue("sanity: more than one record", c.size > clientHello.size + 5)
        val o = runWith(c, record(HANDSHAKE, serverHello), chunk = 97)
        assertEquals(HandshakeState.COMPLETE, o.state)
        assertEquals("example.com", o.clientHello?.serverName)
        assertEquals(listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519), o.clientHello?.keyShareGroups)
    }

    @Test
    fun handshakeMessageSplitMidHeaderAcrossRecords() {
        // Records of 1 byte: even the 4-byte handshake header is split.
        val o = runWith(TlsBuilder.records(HANDSHAKE, clientHello, chunk = 1), record(HANDSHAKE, serverHello), chunk = 4096)
        assertEquals(HandshakeState.COMPLETE, o.state)
        assertNotNull(o.clientHello)
    }

    @Test
    fun severalMessagesInOneRecordAreSplit() {
        val r = HandshakeReassembler()
        val a = TlsBuilder.handshake(2, ByteArray(10))
        val b = TlsBuilder.handshake(11, ByteArray(300))
        val both = a + b
        r.append(both, 0, both.size)
        assertEquals(2, r.next()!!.type)
        val second = r.next()!!
        assertEquals(11, second.type)
        assertEquals(300, second.body.size)
        assertNull(r.next())
    }

    @Test
    fun tls12ServerFlightInOneRecordStillYieldsServerHello() {
        val flight = TlsBuilder.serverHelloMessage(group = null, version = TlsVersion.TLS_1_2) +
            TlsBuilder.handshake(11, ByteArray(800)) + TlsBuilder.handshake(14, ByteArray(0))
        val o = runWith(record(HANDSHAKE, clientHello), record(HANDSHAKE, flight), chunk = 4096)
        assertEquals(HandshakeState.COMPLETE, o.state)
        assertEquals(TlsVersion.TLS_1_2, o.negotiatedVersion)
    }

    @Test
    fun changeCipherSpecRecordsAreSkipped() {
        val s = record(HANDSHAKE, serverHello) + record(CCS, byteArrayOf(1))
        val c = record(CCS, byteArrayOf(1)) + record(HANDSHAKE, clientHello)
        assertEquals(HandshakeState.COMPLETE, runWith(c, s, 4096).state)
    }

    @Test
    fun nonTlsBytesAreRejectedImmediately() {
        val t = TlsHandshakeTracker()
        t.client("GET / HTTP/1.1\r\n".toByteArray())
        assertEquals(HandshakeState.NOT_TLS, t.observation().state)
        assertTrue(t.isFinished())
    }

    @Test
    fun singleBadByteIsEnoughToSayNotTls() {
        val t = TlsHandshakeTracker()
        t.client(byteArrayOf(0x47))
        assertEquals(HandshakeState.NOT_TLS, t.observation().state)
    }

    @Test
    fun sslv2StyleHelloIsNotTls() {
        val t = TlsHandshakeTracker()
        t.client(byteArrayOf(0x80.toByte(), 0x2E, 0x01, 0x03, 0x01))
        assertEquals(HandshakeState.NOT_TLS, t.observation().state)
    }

    @Test
    fun brokenLaterRecordIsMalformedNotNotTls() {
        val t = TlsHandshakeTracker()
        t.client(record(HANDSHAKE, clientHello.copyOf(10))) // valid record, incomplete message
        t.client(byteArrayOf(0x55, 3, 3, 0, 1, 0))
        val o = t.observation()
        assertEquals(HandshakeState.MALFORMED, o.state)
        assertNotNull(o.failure)
    }

    @Test
    fun oversizedRecordIsRejected() {
        val t = TlsHandshakeTracker()
        t.client(record(HANDSHAKE, clientHello))
        t.server(byteArrayOf(22, 3, 3, 0x7F, 0xFF.toByte()))
        assertEquals(HandshakeState.MALFORMED, t.observation().state)
    }

    @Test
    fun hugeDeclaredHandshakeLengthIsRejectedWithoutBuffering() {
        val t = TlsHandshakeTracker()
        // ClientHello header declaring a 16 MB body, then only a few bytes of it.
        t.client(record(HANDSHAKE, byteArrayOf(1, 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0, 0)))
        assertEquals(HandshakeState.MALFORMED, t.observation().state)
    }

    @Test
    fun alertBeforeServerHelloIsAborted() {
        val t = TlsHandshakeTracker()
        t.client(record(HANDSHAKE, clientHello))
        t.server(record(TlsBuilder.ALERT, byteArrayOf(2, 40)))
        val o = t.observation()
        assertEquals(HandshakeState.ABORTED, o.state)
        assertNotNull(o.clientHello)
        assertNull(o.selectedGroup)
    }

    @Test
    fun encryptedDataBeforeAnyHelloIsAborted() {
        val t = TlsHandshakeTracker()
        t.server(record(APPLICATION_DATA, ByteArray(40))) // we joined mid-connection
        assertEquals(HandshakeState.ABORTED, t.observation().state)
    }

    @Test
    fun unfinishedHandshakeBecomesTruncatedWhenConnectionCloses() {
        val t = TlsHandshakeTracker()
        val c = record(HANDSHAKE, clientHello)
        t.onClientBytes(c, 0, c.size / 2)
        assertEquals(HandshakeState.IN_PROGRESS, t.observation().state)
        t.onConnectionClosed()
        val o = t.observation()
        assertEquals(HandshakeState.TRUNCATED, o.state)
        assertNull(o.clientHello)
    }

    @Test
    fun wrongFirstMessageTypesAreMalformed() {
        val t = TlsHandshakeTracker()
        t.client(record(HANDSHAKE, TlsBuilder.handshake(2, ByteArray(40)))) // a ServerHello from the client
        assertEquals(HandshakeState.MALFORMED, t.observation().state)

        val t2 = TlsHandshakeTracker()
        t2.server(record(HANDSHAKE, TlsBuilder.handshake(1, ByteArray(40)))) // a ClientHello from the server
        assertEquals(HandshakeState.MALFORMED, t2.observation().state)
    }

    @Test
    fun scanLimitStopsEndlessEncryptedLookingInput() {
        val t = TlsHandshakeTracker()
        val junk = record(APPLICATION_DATA, ByteArray(16000))
        // The client side tolerates application data (0-RTT), but only up to a scan budget of 128 KiB.
        repeat(7) { t.client(junk) }
        assertEquals("still within budget", HandshakeState.IN_PROGRESS, t.observation().state)
        repeat(3) { t.client(junk) }
        assertEquals("budget exhausted with no ClientHello", HandshakeState.ABORTED, t.observation().state)
    }
}
