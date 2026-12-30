package app.privacyscope.quic

import app.privacyscope.quic.QuicTestPackets.ack
import app.privacyscope.quic.QuicTestPackets.crypto
import app.privacyscope.readiness.PqClassifier
import app.privacyscope.readiness.PqLabel
import app.privacyscope.tls.HandshakeState
import app.privacyscope.tls.NamedGroup
import app.privacyscope.tls.TlsBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** QUIC handshakes end to end: datagrams in, TLS observation and PQ label out. */
class QuicHandshakeTrackerTest {
    private val dcid = QuicTestPackets.RFC_DCID
    private val clientCid = byteArrayOf(1, 2, 3, 4)
    private val serverCid = byteArrayOf(9, 9, 9, 9, 9, 9, 9, 9)

    private val groups = listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519)
    private val pqClientHello = TlsBuilder.clientHelloMessage(sni = "www.example.com", groups = groups, keyShares = groups)

    private fun QuicHandshakeTracker.client(d: ByteArray) = onClientDatagram(d, 0, d.size)
    private fun QuicHandshakeTracker.server(d: ByteArray) = onServerDatagram(d, 0, d.size)

    private fun clientInitial(offset: Long, data: ByteArray, pn: Long, dcid: ByteArray = this.dcid) =
        QuicTestPackets.initial(crypto(offset, data), dcid = dcid, scid = clientCid, packetNumber = pn, padTo = 1200)

    private fun serverInitial(offset: Long, data: ByteArray, pn: Long, keyDcid: ByteArray = dcid) =
        QuicTestPackets.initial(ack(0) + crypto(offset, data), fromClient = false, dcid = clientCid, scid = serverCid, keyDcid = keyDcid, packetNumber = pn, padTo = 1200)

    @Test
    fun postQuantumClientHelloSplitOverTwoPacketsAndDeliveredOutOfOrder() {
        val t = QuicHandshakeTracker()
        val half = pqClientHello.size / 2
        // The second half arrives first: Chrome's two datagrams may be reordered on the path.
        t.client(clientInitial(half.toLong(), pqClientHello.copyOfRange(half, pqClientHello.size), pn = 1))
        assertEquals(HandshakeState.IN_PROGRESS, t.observation().state)
        assertNull(t.observation().clientHello)
        t.client(clientInitial(0, pqClientHello.copyOf(half), pn = 0))
        assertEquals("www.example.com", t.observation().clientHello!!.serverName)

        t.server(serverInitial(0, TlsBuilder.serverHelloMessage(NamedGroup.X25519_MLKEM768), pn = 0) + QuicTestPackets.handshakeShell())
        val o = t.observation()
        assertEquals(HandshakeState.COMPLETE, o.state)
        assertEquals(NamedGroup.X25519_MLKEM768, o.selectedGroup)
        assertEquals(groups, o.offeredGroups)
        assertEquals(PqLabel.PQ_PROTECTED, PqClassifier.classify(o)!!.label)
        assertTrue(t.isFinished())
    }

    @Test
    fun classicalServerGivesCapableNotUsed() {
        val t = QuicHandshakeTracker()
        t.client(clientInitial(0, pqClientHello, pn = 0))
        t.server(serverInitial(0, TlsBuilder.serverHelloMessage(NamedGroup.X25519), pn = 0))
        assertEquals(PqLabel.PQ_CAPABLE_NOT_USED, PqClassifier.classify(t.observation())!!.label)
    }

    @Test
    fun helloRetryRequestContinuesTheCryptoStreamAtTheRightOffsets() {
        val ch1 = TlsBuilder.clientHelloMessage(groups = groups, keyShares = listOf(NamedGroup.X25519))
        val ch2 = TlsBuilder.clientHelloMessage(groups = groups, keyShares = listOf(NamedGroup.X25519_MLKEM768))
        val hrr = TlsBuilder.serverHelloMessage(NamedGroup.X25519_MLKEM768, hrr = true)
        val sh = TlsBuilder.serverHelloMessage(NamedGroup.X25519_MLKEM768)

        val t = QuicHandshakeTracker()
        t.client(clientInitial(0, ch1, pn = 0))
        t.server(serverInitial(0, hrr, pn = 0))
        assertTrue(t.observation().retried)
        assertNull("a bare HRR is not an outcome", t.observation().selectedGroup)
        assertNull(PqClassifier.classify(t.observation()))

        t.client(clientInitial(ch1.size.toLong(), ch2, pn = 1)) // CH2 continues right after CH1
        t.server(serverInitial(hrr.size.toLong(), sh, pn = 1))
        val o = t.observation()
        assertEquals(HandshakeState.COMPLETE, o.state)
        assertEquals(listOf(NamedGroup.X25519), o.clientHello!!.keyShareGroups)
        assertEquals(listOf(NamedGroup.X25519_MLKEM768), o.retryClientHello!!.keyShareGroups)
        assertEquals(PqLabel.PQ_PROTECTED, PqClassifier.classify(o)!!.label)
    }

    @Test
    fun retransmittedClientInitialsDoNotConfuseIt() {
        val t = QuicHandshakeTracker()
        val first = clientInitial(0, pqClientHello, pn = 0)
        t.client(first)
        t.client(clientInitial(0, pqClientHello, pn = 1)) // PTO retransmission
        t.client(first)
        t.server(serverInitial(0, TlsBuilder.serverHelloMessage(NamedGroup.X25519_MLKEM768), pn = 0))
        assertEquals(HandshakeState.COMPLETE, t.observation().state)
    }

    @Test
    fun serverKeysFollowTheClientsNewDcidAfterARetry() {
        val retryDcid = byteArrayOf(5, 5, 5, 5, 5, 5, 5, 5)
        val sh = TlsBuilder.serverHelloMessage(NamedGroup.X25519_MLKEM768)
        val t = QuicHandshakeTracker()
        t.client(clientInitial(0, pqClientHello, pn = 0))
        // After a Retry the client resends its Initial under the DCID the server chose.
        t.client(clientInitial(0, pqClientHello, pn = 1, dcid = retryDcid))
        t.server(serverInitial(0, sh, pn = 0, keyDcid = retryDcid))
        assertEquals(HandshakeState.COMPLETE, t.observation().state)
    }

    @Test
    fun serverDatagramsBeforeAnyClientInitialAreIgnored() {
        val t = QuicHandshakeTracker()
        t.server(serverInitial(0, TlsBuilder.serverHelloMessage(NamedGroup.X25519), pn = 0))
        assertEquals(HandshakeState.IN_PROGRESS, t.observation().state)
        assertNull(t.observation().serverHello)
    }

    @Test
    fun ecnAndLargeAckBeforeTheServerHelloAreFine() {
        val t = QuicHandshakeTracker()
        t.client(clientInitial(0, pqClientHello, pn = 0))
        val payload = ack(3, listOf(0L to 1L, 2L to 3L), ecn = true) + crypto(0, TlsBuilder.serverHelloMessage(NamedGroup.X25519_MLKEM768))
        t.server(QuicTestPackets.initial(payload, fromClient = false, dcid = clientCid, keyDcid = dcid))
        assertEquals(HandshakeState.COMPLETE, t.observation().state)
    }

    @Test
    fun unreadableTrafficLeavesNothingToClassify() {
        val t = QuicHandshakeTracker()
        t.client(ByteArray(1300) { 0xC0.toByte() })
        t.client(byteArrayOf(0x41) + ByteArray(100)) // short header
        t.server(ByteArray(200))
        assertEquals(0L, t.observation().clientBytesSeen)
        t.onConnectionClosed()
        assertEquals(HandshakeState.TRUNCATED, t.observation().state)
    }

    @Test
    fun unfinishedHandshakeIsTruncatedWhenTheFlowEnds() {
        val t = QuicHandshakeTracker()
        t.client(clientInitial(0, pqClientHello, pn = 0)) // the server never answers
        assertFalse(t.isFinished())
        t.onConnectionClosed()
        val o = t.observation()
        assertEquals(HandshakeState.TRUNCATED, o.state)
        assertTrue(o.clientBytesSeen > 0)
        assertEquals("www.example.com", o.clientHello!!.serverName)
    }

    @Test
    fun stopsExaminingAFlowThatNeverCompletes() {
        val t = QuicHandshakeTracker()
        repeat(40) { t.client(clientInitial(0, byteArrayOf(1), pn = it.toLong())) }
        repeat(40) { t.server(serverInitial(0, byteArrayOf(1), pn = it.toLong())) }
        assertTrue("gives up after a bounded number of datagrams", t.isFinished())
    }

    @Test
    fun quicExtensionsAreVisibleToTheSameTlsLogic() {
        val ech = TlsBuilder.clientHelloMessage(groups = groups, keyShares = groups, ech = true)
        val t = QuicHandshakeTracker()
        t.client(clientInitial(0, ech, pn = 0))
        t.server(serverInitial(0, TlsBuilder.serverHelloMessage(NamedGroup.X25519), pn = 0))
        assertTrue(t.observation().clientHello!!.hasEch)
        // ECH does not hide the outcome: the server picked a classical group although ML-KEM was offered.
        assertEquals(PqLabel.PQ_CAPABLE_NOT_USED, PqClassifier.classify(t.observation())!!.label)
    }
}
