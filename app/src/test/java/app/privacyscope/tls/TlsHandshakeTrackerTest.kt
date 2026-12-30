package app.privacyscope.tls

import app.privacyscope.tls.TlsBuilder.APPLICATION_DATA
import app.privacyscope.tls.TlsBuilder.CCS
import app.privacyscope.tls.TlsBuilder.HANDSHAKE
import app.privacyscope.tls.TlsBuilder.record
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext

/** The handshake sequence: classical, hybrid, fallback, HelloRetryRequest. */
class TlsHandshakeTrackerTest {
    private val ccs = record(CCS, byteArrayOf(1))

    private fun hello(groups: List<Int>, shares: List<Int>) =
        record(HANDSHAKE, TlsBuilder.clientHelloMessage(groups = groups, keyShares = shares))

    private fun serverHello(group: Int?, hrr: Boolean = false, version: Int = TlsVersion.TLS_1_3) =
        record(HANDSHAKE, TlsBuilder.serverHelloMessage(group, version, hrr))

    @Test
    fun classicalConnection() {
        val t = TlsHandshakeTracker()
        t.client(hello(groups = listOf(NamedGroup.X25519, NamedGroup.SECP256R1), shares = listOf(NamedGroup.X25519)))
        t.server(serverHello(NamedGroup.X25519))
        val o = t.observation()
        assertEquals(HandshakeState.COMPLETE, o.state)
        assertEquals(NamedGroup.X25519, o.selectedGroup)
        assertEquals(TlsVersion.TLS_1_3, o.negotiatedVersion)
        assertEquals(listOf(NamedGroup.X25519, NamedGroup.SECP256R1), o.offeredGroups)
        assertFalse(o.retried)
        assertNull(o.retryClientHello)
    }

    @Test
    fun hybridGroupSelected() {
        val t = TlsHandshakeTracker()
        t.client(hello(listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519), listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519)))
        t.server(serverHello(NamedGroup.X25519_MLKEM768))
        assertEquals(NamedGroup.X25519_MLKEM768, t.observation().selectedGroup)
    }

    @Test
    fun hybridOfferedButClassicalSelected() {
        val t = TlsHandshakeTracker()
        t.client(hello(listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519), listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519)))
        t.server(serverHello(NamedGroup.X25519))
        val o = t.observation()
        assertTrue(NamedGroup.X25519_MLKEM768 in o.offeredGroups)
        assertEquals(NamedGroup.X25519, o.selectedGroup)
    }

    @Test
    fun tls12HasNoSelectedGroup() {
        val t = TlsHandshakeTracker()
        t.client(hello(listOf(NamedGroup.X25519), listOf(NamedGroup.X25519)))
        t.server(serverHello(group = null, version = TlsVersion.TLS_1_2))
        val o = t.observation()
        assertEquals(HandshakeState.COMPLETE, o.state)
        assertEquals(TlsVersion.TLS_1_2, o.negotiatedVersion)
        assertNull(o.selectedGroup)
    }

    @Test
    fun echIsReportedFromTheOuterHello() {
        val t = TlsHandshakeTracker()
        t.client(record(HANDSHAKE, TlsBuilder.clientHelloMessage(ech = true)))
        t.server(serverHello(NamedGroup.X25519))
        assertTrue(t.observation().clientHello!!.hasEch)
    }

    // --- HelloRetryRequest -------------------------------------------------------------------

    /** The client offers ML-KEM but only sends an X25519 share; the server asks for the ML-KEM share. */
    private val ch1 = hello(
        groups = listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519),
        shares = listOf(NamedGroup.X25519),
    )
    private val ch2 = hello(
        groups = listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519),
        shares = listOf(NamedGroup.X25519_MLKEM768),
    )

    @Test
    fun helloRetryRequestFlow() {
        val t = TlsHandshakeTracker()
        t.client(ch1)
        t.server(serverHello(NamedGroup.X25519_MLKEM768, hrr = true) + ccs)

        // After a bare HRR nothing has been negotiated yet.
        val mid = t.observation()
        assertEquals(HandshakeState.IN_PROGRESS, mid.state)
        assertTrue(mid.retried)
        assertEquals(NamedGroup.X25519_MLKEM768, mid.retryRequestedGroup)
        assertNull("an HRR group is a request, not the negotiated group", mid.selectedGroup)
        assertNull(mid.negotiatedVersion)

        t.client(ccs + ch2)
        t.server(serverHello(NamedGroup.X25519_MLKEM768))
        val o = t.observation()
        assertEquals(HandshakeState.COMPLETE, o.state)
        assertTrue(o.retried)
        assertEquals(NamedGroup.X25519_MLKEM768, o.selectedGroup)
        assertFalse(o.serverHello!!.isHelloRetryRequest)
        assertEquals(listOf(NamedGroup.X25519), o.clientHello!!.keyShareGroups)
        assertEquals(listOf(NamedGroup.X25519_MLKEM768), o.retryClientHello!!.keyShareGroups)
        assertEquals(listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519), o.offeredGroups)
    }

    @Test
    fun helloRetryRequestCanLandOnAClassicalGroup() {
        // The server does not do ML-KEM and asks for X25519 instead.
        val t = TlsHandshakeTracker()
        t.client(hello(listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519), listOf(NamedGroup.X25519_MLKEM768)))
        t.server(serverHello(NamedGroup.X25519, hrr = true) + ccs)
        t.client(ccs + hello(listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519), listOf(NamedGroup.X25519)))
        t.server(serverHello(NamedGroup.X25519))
        val o = t.observation()
        assertEquals(NamedGroup.X25519, o.selectedGroup)
        assertTrue(NamedGroup.X25519_MLKEM768 in o.offeredGroups)
    }

    @Test
    fun serverBytesMayArriveBeforeTheRetriedClientHello() {
        // The two directions are fed from different threads in practice, so order is not guaranteed.
        val t = TlsHandshakeTracker()
        t.client(ch1)
        t.server(serverHello(NamedGroup.X25519_MLKEM768, hrr = true) + ccs)
        t.client(ccs + ch2)
        t.server(serverHello(NamedGroup.X25519_MLKEM768))
        val inOrder = t.observation()

        val u = TlsHandshakeTracker()
        u.client(ch1)
        u.client(ccs + ch2) // retried hello processed before the HRR
        u.server(serverHello(NamedGroup.X25519_MLKEM768, hrr = true) + ccs)
        u.server(serverHello(NamedGroup.X25519_MLKEM768))
        assertEquals(inOrder, u.observation())
    }

    @Test
    fun earlyDataBetweenTheTwoClientHellosIsSkipped() {
        val t = TlsHandshakeTracker()
        t.client(ch1 + ccs + record(APPLICATION_DATA, ByteArray(120)) + ch2)
        t.server(serverHello(NamedGroup.X25519_MLKEM768, hrr = true))
        t.server(serverHello(NamedGroup.X25519_MLKEM768))
        val o = t.observation()
        assertEquals(HandshakeState.COMPLETE, o.state)
        assertNotNull(o.retryClientHello)
    }

    @Test
    fun retriedHelloWithoutAnHrrIsIgnored() {
        val t = TlsHandshakeTracker()
        t.client(ch1 + ch2)
        t.server(serverHello(NamedGroup.X25519))
        val o = t.observation()
        assertEquals(HandshakeState.COMPLETE, o.state)
        assertFalse(o.retried)
        assertNull(o.retryClientHello)
    }

    @Test
    fun twoHelloRetryRequestsAreMalformed() {
        val t = TlsHandshakeTracker()
        t.client(ch1)
        t.server(serverHello(NamedGroup.X25519_MLKEM768, hrr = true) + ccs + serverHello(NamedGroup.X25519, hrr = true))
        assertEquals(HandshakeState.MALFORMED, t.observation().state)
    }

    @Test
    fun helloRetryRequestWithoutFollowUpIsTruncated() {
        val t = TlsHandshakeTracker()
        t.client(ch1)
        t.server(serverHello(NamedGroup.X25519_MLKEM768, hrr = true))
        t.onConnectionClosed()
        val o = t.observation()
        assertEquals(HandshakeState.TRUNCATED, o.state)
        assertNull(o.selectedGroup)
    }

    // --- Other situations --------------------------------------------------------------------

    @Test
    fun joiningMidCaptureStillReportsTheServerSide() {
        val t = TlsHandshakeTracker()
        t.server(serverHello(NamedGroup.X25519_MLKEM768))
        val o = t.observation()
        assertEquals(HandshakeState.COMPLETE, o.state)
        assertNull("client side never seen", o.clientHello)
        assertEquals(NamedGroup.X25519_MLKEM768, o.selectedGroup)
    }

    @Test
    fun bytesAfterCompletionAreIgnored() {
        val t = TlsHandshakeTracker()
        t.client(hello(listOf(NamedGroup.X25519), listOf(NamedGroup.X25519)))
        t.server(serverHello(NamedGroup.X25519))
        assertTrue(t.isFinished())
        val before = t.observation()
        t.server(ByteArray(100) { 0x55 })
        t.client("garbage".toByteArray())
        assertEquals(before, t.observation())
    }

    @Test
    fun clientJunkAfterServerHelloDoesNotUndoCompletion() {
        val t = TlsHandshakeTracker()
        t.server(serverHello(NamedGroup.X25519))
        t.client("not tls at all".toByteArray())
        assertEquals(HandshakeState.COMPLETE, t.observation().state)
    }

    @Test
    fun quicStyleRawHandshakeStream() {
        // QUIC hands over the CRYPTO stream with no record layer, in arbitrary pieces.
        val t = TlsHandshakeTracker(Framing.RAW_HANDSHAKE)
        val c = TlsBuilder.clientHelloMessage()
        for (part in c.toList().chunked(333)) t.client(part.toByteArray())
        t.server(TlsBuilder.serverHelloMessage(NamedGroup.X25519_MLKEM768))
        val o = t.observation()
        assertEquals(HandshakeState.COMPLETE, o.state)
        assertEquals("example.com", o.clientHello?.serverName)
        assertEquals(NamedGroup.X25519_MLKEM768, o.selectedGroup)
    }

    @Test
    fun quicStyleStreamRejectsOversizedMessage() {
        val t = TlsHandshakeTracker(Framing.RAW_HANDSHAKE)
        t.client(byteArrayOf(1, 0x7F, 0, 0, 1, 2, 3))
        assertEquals(HandshakeState.MALFORMED, t.observation().state)
    }

    @Test
    fun parsesARealClientHelloFromTheJdkTlsStack() {
        val engine = SSLContext.getDefault().createSSLEngine("example.com", 443).apply {
            useClientMode = true
            sslParameters = sslParameters.apply { serverNames = listOf(SNIHostName("example.com")) }
        }
        engine.beginHandshake()
        val out = ByteBuffer.allocate(engine.session.packetBufferSize)
        engine.wrap(ByteBuffer.allocate(0), out)
        out.flip()
        val bytes = ByteArray(out.remaining()).also { out.get(it) }
        assertEquals("a TLS handshake record", HANDSHAKE, bytes[0].toInt())

        val t = TlsHandshakeTracker()
        t.client(bytes)
        val h = t.observation().clientHello!!
        assertEquals("example.com", h.serverName)
        assertTrue(h.offersTls13)
        assertTrue(TlsVersion.TLS_1_2 in h.supportedVersions)
        assertTrue(NamedGroup.X25519 in h.supportedGroups || NamedGroup.SECP256R1 in h.supportedGroups)
        assertTrue("TLS 1.3 clients always send a key share", h.keyShareGroups.isNotEmpty())
        assertEquals(HandshakeState.IN_PROGRESS, t.observation().state)
    }
}
