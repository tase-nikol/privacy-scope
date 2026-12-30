package app.privacyscope.readiness

import app.privacyscope.tls.ClientHello
import app.privacyscope.tls.HandshakeObservation
import app.privacyscope.tls.HandshakeState
import app.privacyscope.tls.NamedGroup
import app.privacyscope.tls.ServerHello
import app.privacyscope.tls.TlsBuilder
import app.privacyscope.tls.TlsHandshakeTracker
import app.privacyscope.tls.TlsVersion
import app.privacyscope.tls.client
import app.privacyscope.tls.server
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PqClassifierTest {
    private val mlkem = NamedGroup.X25519_MLKEM768
    private val x25519 = NamedGroup.X25519

    private fun hello(groups: List<Int>, shares: List<Int> = groups.take(1), ech: Boolean = false) =
        ClientHello(0x0303, "example.com", listOf(0x0304, 0x0303), groups, shares, ech)

    private fun reply(group: Int?, version: Int = TlsVersion.TLS_1_3, psk: Boolean = false) =
        ServerHello(false, 0x0303, version, 0x1301, group, psk)

    private fun observe(client: ClientHello?, server: ServerHello?, state: HandshakeState = HandshakeState.COMPLETE) =
        HandshakeObservation(state, null, client, null, null, server, clientBytesSeen = 100)

    private fun classify(client: ClientHello?, server: ServerHello?) = PqClassifier.classify(observe(client, server))!!

    @Test
    fun hybridSelectedIsProtected() {
        for (g in listOf(NamedGroup.X25519_MLKEM768, NamedGroup.SECP256R1_MLKEM768, 0x11ED, 0x0201)) {
            val c = classify(hello(listOf(g, x25519)), reply(g))
            assertEquals("group $g", PqLabel.PQ_PROTECTED, c.label)
            assertFalse(c.legacyDraft)
        }
    }

    @Test
    fun obsoleteKyberDraftIsProtectedButFlaggedLegacy() {
        val c = classify(hello(listOf(NamedGroup.X25519_KYBER768_DRAFT00, x25519)), reply(NamedGroup.X25519_KYBER768_DRAFT00))
        assertEquals(PqLabel.PQ_PROTECTED, c.label)
        assertTrue(c.legacyDraft)
    }

    @Test
    fun offeredButServerChoseClassical() {
        val c = classify(hello(listOf(mlkem, x25519)), reply(x25519))
        assertEquals(PqLabel.PQ_CAPABLE_NOT_USED, c.label)
        assertFalse(c.legacyDraft)
    }

    @Test
    fun offeredOnlyThroughKeyShareStillCounts() {
        assertEquals(PqLabel.PQ_CAPABLE_NOT_USED, classify(hello(listOf(x25519), shares = listOf(mlkem)), reply(x25519)).label)
    }

    @Test
    fun noMlKemOfferedIsClassicalOnly() {
        assertEquals(PqLabel.CLASSICAL_ONLY, classify(hello(listOf(x25519, NamedGroup.SECP256R1)), reply(x25519)).label)
    }

    @Test
    fun tls12IsJudgedByWhatTheClientOffered() {
        val tls12 = reply(group = null, version = TlsVersion.TLS_1_2)
        assertEquals(PqLabel.CLASSICAL_ONLY, classify(hello(listOf(x25519)), tls12).label)
        assertEquals(PqLabel.PQ_CAPABLE_NOT_USED, classify(hello(listOf(mlkem, x25519)), tls12).label)
    }

    @Test
    fun echIsJudgedFromTheServerHelloLikeAnyOtherConnection() {
        assertEquals(PqLabel.PQ_CAPABLE_NOT_USED, classify(hello(listOf(mlkem, x25519), ech = true), reply(x25519)).label)
        assertEquals(PqLabel.CLASSICAL_ONLY, classify(hello(listOf(x25519), ech = true), reply(x25519)).label)
        val tls12 = reply(group = null, version = TlsVersion.TLS_1_2)
        assertEquals(PqLabel.PQ_CAPABLE_NOT_USED, classify(hello(listOf(mlkem, x25519), ech = true), tls12).label)
        assertEquals(PqLabel.PQ_PROTECTED, classify(hello(listOf(mlkem), ech = true), reply(mlkem)).label)
        val legacy = classify(hello(listOf(NamedGroup.X25519_KYBER768_DRAFT00), ech = true), reply(NamedGroup.X25519_KYBER768_DRAFT00))
        assertEquals(PqLabel.PQ_PROTECTED, legacy.label)
        assertTrue(legacy.legacyDraft)
    }

    @Test
    fun pskOnlyResumptionHasNoKeyExchangeToJudge() {
        val c = classify(hello(listOf(mlkem)), reply(group = null, psk = true))
        assertEquals(PqLabel.UNKNOWN, c.label)
        assertEquals(UnknownReason.NO_KEY_SHARE, c.unknownReason)
    }

    @Test
    fun missingClientHelloIsUnknown() {
        assertEquals(UnknownReason.CLIENT_HELLO_NOT_SEEN, classify(null, reply(mlkem)).unknownReason)
    }

    @Test
    fun failedHandshakesMapToTheirReasons() {
        val expected = mapOf(
            HandshakeState.NOT_TLS to UnknownReason.NOT_TLS,
            HandshakeState.MALFORMED to UnknownReason.MALFORMED,
            HandshakeState.ABORTED to UnknownReason.ABORTED,
            HandshakeState.TRUNCATED to UnknownReason.TRUNCATED,
        )
        for ((state, reason) in expected) {
            val c = PqClassifier.classify(observe(hello(listOf(mlkem)), null, state))!!
            assertEquals(PqLabel.UNKNOWN, c.label)
            assertEquals(reason, c.unknownReason)
        }
    }

    @Test
    fun inProgressHasNoVerdictYet() {
        assertNull(PqClassifier.classify(observe(hello(listOf(mlkem)), null, HandshakeState.IN_PROGRESS)))
    }

    // --- Through the real parser, including HelloRetryRequest --------------------------------

    private fun record(msg: ByteArray) = TlsBuilder.record(TlsBuilder.HANDSHAKE, msg)

    @Test
    fun helloRetryRequestIntoMlKemIsProtected() {
        val t = TlsHandshakeTracker()
        val groups = listOf(mlkem, x25519)
        t.client(record(TlsBuilder.clientHelloMessage(groups = groups, keyShares = listOf(x25519))))
        t.server(record(TlsBuilder.serverHelloMessage(mlkem, hrr = true)))
        assertNull("after a bare HRR there is no verdict", PqClassifier.classify(t.observation()))
        t.client(record(TlsBuilder.clientHelloMessage(groups = groups, keyShares = listOf(mlkem))))
        t.server(record(TlsBuilder.serverHelloMessage(mlkem)))
        assertEquals(PqLabel.PQ_PROTECTED, PqClassifier.classify(t.observation())!!.label)
    }

    @Test
    fun helloRetryRequestIntoClassicalIsCapableNotUsed() {
        val t = TlsHandshakeTracker()
        val groups = listOf(mlkem, x25519)
        t.client(record(TlsBuilder.clientHelloMessage(groups = groups, keyShares = listOf(mlkem))))
        t.server(record(TlsBuilder.serverHelloMessage(x25519, hrr = true)))
        t.client(record(TlsBuilder.clientHelloMessage(groups = groups, keyShares = listOf(x25519))))
        t.server(record(TlsBuilder.serverHelloMessage(x25519)))
        assertEquals(PqLabel.PQ_CAPABLE_NOT_USED, PqClassifier.classify(t.observation())!!.label)
    }

    @Test
    fun registryHelpers() {
        assertTrue(PqGroups.isPostQuantum(0x11EC))
        assertFalse(PqGroups.isPostQuantum(x25519))
        assertFalse(PqGroups.isPostQuantum(NamedGroup.SECP256R1))
        assertTrue(PqGroups.isLegacyDraft(0x6399))
        assertFalse(PqGroups.isLegacyDraft(0x11EC))
    }
}
