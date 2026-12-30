package app.privacyscope.integration

import app.privacyscope.quic.QuicHandshakeTracker
import app.privacyscope.readiness.PqClassifier
import app.privacyscope.readiness.PqLabel
import app.privacyscope.tls.HandshakeObservation
import app.privacyscope.tls.HandshakeState
import app.privacyscope.tls.NamedGroup
import app.privacyscope.tls.TlsHandshakeTracker
import app.privacyscope.tls.TlsVersion
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Real handshakes captured on 29/12/2026 (emulator, Chrome / Play Store / YouTube, relayed through
 * PrivacyScope), cut to the handshake and anonymised by research/paperA/cut_fixtures.py. The expected
 * values were read from the same capture by research/paperA/validate_pcap.py and agree with the app's
 * own export of that session.
 */
class RealCaptureTest {
    private val chromeOffer = listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519, NamedGroup.SECP256R1, 0x0018)
    private val classicalOffer = listOf(NamedGroup.X25519, NamedGroup.SECP256R1, 0x0018)

    /** Feeds the segments as they arrived, interleaving the two directions the way the relay sees them. */
    private fun tls(name: String): HandshakeObservation {
        val f = PcapFixture.load(name)
        val t = TlsHandshakeTracker()
        val up = f.tcpSegments(fromClient = true)
        val down = f.tcpSegments(fromClient = false)
        // Client first flight, then server, then any further client data (e.g. the hello after an HRR).
        var u = 0
        var d = 0
        while (u < up.size || d < down.size) {
            if (u < up.size) t.onClientBytes(up[u++])
            if (d < down.size) t.onServerBytes(down[d++])
        }
        t.onConnectionClosed()
        return t.observation()
    }

    private fun quic(name: String): HandshakeObservation {
        val f = PcapFixture.load(name)
        val t = QuicHandshakeTracker()
        f.datagrams(fromClient = true).forEach { t.onClientDatagram(it, 0, it.size) }
        f.datagrams(fromClient = false).forEach { t.onServerDatagram(it, 0, it.size) }
        return t.observation()
    }

    @Test
    fun pqClientHelloSplitAcrossTcpSegments() {
        val segments = PcapFixture.load("tls-pq-split").tcpSegments(fromClient = true)
        assertTrue("the hello should span several segments, got ${segments.size}", segments.size >= 2)
        val obs = tls("tls-pq-split")
        assertEquals(HandshakeState.COMPLETE, obs.state)
        assertEquals("www.kernel.org", obs.clientHello!!.serverName)
        assertEquals(chromeOffer, obs.offeredGroups)
        assertEquals(NamedGroup.X25519_MLKEM768, obs.selectedGroup)
        assertEquals(TlsVersion.TLS_1_3, obs.negotiatedVersion)
        assertEquals(PqLabel.PQ_PROTECTED, PqClassifier.classify(obs)!!.label)
    }

    @Test
    fun pqOfferedButServerChoseClassical() {
        val obs = tls("tls-capable-not-used")
        assertEquals("lwn.net", obs.clientHello!!.serverName)
        assertTrue(obs.clientHello!!.hasEch) // Chrome's GREASE ECH: must not hide the outcome
        assertEquals(NamedGroup.X25519, obs.selectedGroup)
        assertEquals(PqLabel.PQ_CAPABLE_NOT_USED, PqClassifier.classify(obs)!!.label)
    }

    @Test
    fun classicalOnlyAppHandshake() {
        val obs = tls("tls-classical-only")
        assertEquals("play.googleapis.com", obs.clientHello!!.serverName)
        assertFalse(obs.clientHello!!.hasEch)
        assertEquals(classicalOffer, obs.offeredGroups)
        assertEquals(NamedGroup.X25519, obs.selectedGroup)
        assertEquals(PqLabel.CLASSICAL_ONLY, PqClassifier.classify(obs)!!.label)
    }

    @Test
    fun helloRetryRequestFromARealServer() {
        val obs = tls("tls-hrr")
        assertEquals(HandshakeState.COMPLETE, obs.state)
        assertEquals("westeurope-5.in.applicationinsights.azure.com", obs.clientHello!!.serverName)
        assertTrue(obs.retried)
        assertEquals(0x0018, obs.retryRequestedGroup)
        assertEquals("the retried hello", 0x0018, obs.retryClientHello!!.keyShareGroups.single())
        assertEquals(0x0018, obs.selectedGroup)
        assertEquals(chromeOffer, obs.offeredGroups) // from the first hello
        assertEquals(PqLabel.PQ_CAPABLE_NOT_USED, PqClassifier.classify(obs)!!.label)
    }

    @Test
    fun quicInitialWithPostQuantumKeyExchange() {
        val obs = quic("quic-pq")
        assertEquals(HandshakeState.COMPLETE, obs.state)
        assertEquals("www.google.com", obs.clientHello!!.serverName)
        assertEquals(chromeOffer, obs.offeredGroups)
        assertEquals(NamedGroup.X25519_MLKEM768, obs.selectedGroup)
        assertEquals(PqLabel.PQ_PROTECTED, PqClassifier.classify(obs)!!.label)
    }

    @Test
    fun quicInitialFromAnAppThatOffersNoPostQuantumGroup() {
        val obs = quic("quic-classical")
        assertEquals(HandshakeState.COMPLETE, obs.state)
        assertEquals("youtubei.googleapis.com", obs.clientHello!!.serverName)
        assertEquals(classicalOffer, obs.offeredGroups)
        assertEquals(NamedGroup.X25519, obs.selectedGroup)
        assertNull(obs.retryRequestedGroup)
        assertEquals(PqLabel.CLASSICAL_ONLY, PqClassifier.classify(obs)!!.label)
    }
}
