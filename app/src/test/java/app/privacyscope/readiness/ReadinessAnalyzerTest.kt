package app.privacyscope.readiness

import app.privacyscope.capture.FlowKey
import app.privacyscope.capture.FlowSnapshot
import app.privacyscope.capture.Protocol
import app.privacyscope.capture.ipv4
import app.privacyscope.tls.ClientHello
import app.privacyscope.tls.HandshakeObservation
import app.privacyscope.tls.HandshakeState
import app.privacyscope.tls.NamedGroup
import app.privacyscope.tls.ServerHello
import app.privacyscope.trackers.DestinationCategory
import app.privacyscope.trackers.SeedDestinationClassifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ReadinessAnalyzerTest {
    private val analyzer = ReadinessAnalyzer(SeedDestinationClassifier())
    private val client = ipv4(10, 215, 173, 2)
    private var port = 40000

    private fun obs(
        sni: String?, selected: Int, offeredPq: Boolean = false, state: HandshakeState = HandshakeState.COMPLETE,
        ech: Boolean = false, bytes: Long = 500,
    ): HandshakeObservation {
        val groups = if (offeredPq) listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519) else listOf(NamedGroup.X25519)
        val ch = ClientHello(0x0303, sni, listOf(0x0304), groups, groups.take(1), ech)
        val sh = if (state == HandshakeState.COMPLETE) ServerHello(false, 0x0303, 0x0304, 0x1301, selected, false) else null
        return HandshakeObservation(state, null, ch, null, null, sh, bytes)
    }

    private fun tcp(uid: Int, pkg: String?, hs: HandshakeObservation?, dstPort: Int = 443, dstIp: Int = ipv4(1, 1, 1, 1)) = FlowSnapshot(
        key = FlowKey(Protocol.TCP, client, port++, dstIp, dstPort),
        uid = uid, packageName = pkg, startedAtMs = 1000, lastSeenMs = 2000, closedAtMs = 3000,
        bytesUp = 1, bytesDown = 1, packetsUp = 1, packetsDown = 1, handshake = hs,
    )

    private fun udp(uid: Int, dstPort: Int) = FlowSnapshot(
        key = FlowKey(Protocol.UDP, client, port++, ipv4(1, 1, 1, 1), dstPort),
        uid = uid, packageName = "p", startedAtMs = 1000, lastSeenMs = 2000, closedAtMs = null,
        bytesUp = 1, bytesDown = 1, packetsUp = 1, packetsDown = 1,
    )

    private val pq = NamedGroup.X25519_MLKEM768
    private val classical = NamedGroup.X25519

    @Test
    fun scoreIsTheWeightedShareOfProtectedConnections() {
        // messaging (w3) protected, analytics (w2) classical, CDN (w1) classical: 3 / 6
        val flows = listOf(
            tcp(1, "a", obs("mmg.whatsapp.net", pq, offeredPq = true)),
            tcp(1, "a", obs("www.google-analytics.com", classical)),
            tcp(1, "a", obs("d1.cloudfront.net", classical, offeredPq = true)),
        )
        val app = analyzer.byApp(flows).single()
        assertEquals(0.5, app.score!!, 1e-12)
        assertEquals(3, app.assessed)
        assertEquals(1.0, app.coverage!!, 1e-12)
        assertEquals(1, app.labelCounts[PqLabel.PQ_PROTECTED])
        assertEquals(1, app.labelCounts[PqLabel.PQ_CAPABLE_NOT_USED])
        assertEquals(1, app.labelCounts[PqLabel.CLASSICAL_ONLY])
    }

    @Test
    fun sensitiveDestinationsMoveTheScoreMoreThanCdns() {
        val protectedCdn = analyzer.byApp(listOf(tcp(1, "a", obs("x.fastly.net", pq)), tcp(1, "a", obs("api.paypal.com", classical)))).single()
        val protectedFinance = analyzer.byApp(listOf(tcp(1, "a", obs("x.fastly.net", classical)), tcp(1, "a", obs("api.paypal.com", pq)))).single()
        assertEquals(1.0 / 4.0, protectedCdn.score!!, 1e-12)
        assertEquals(3.0 / 4.0, protectedFinance.score!!, 1e-12)
    }

    @Test
    fun echConnectionsAreScoredFromTheServerHello() {
        val app = analyzer.byApp(listOf(tcp(1, "a", obs("example.org", classical, offeredPq = true, ech = true)))).single()
        assertEquals(0.0, app.score!!, 1e-12)
        assertEquals(1, app.labelCounts[PqLabel.PQ_CAPABLE_NOT_USED])
    }

    @Test
    fun unknownAndPendingStayOutOfTheScoreButShowInCoverage() {
        val flows = listOf(
            tcp(1, "a", obs("example.org", pq)),
            tcp(1, "a", obs("example.org", classical, state = HandshakeState.MALFORMED)),
            tcp(1, "a", obs("example.org", pq, state = HandshakeState.TRUNCATED)),
            tcp(1, "a", obs("example.org", pq, state = HandshakeState.IN_PROGRESS)),
        )
        val app = analyzer.byApp(flows).single()
        assertEquals(1.0, app.score!!, 1e-12)
        assertEquals(1, app.assessed)
        assertEquals(3, app.decidedCount)
        assertEquals(1.0 / 3.0, app.coverage!!, 1e-12)
        assertEquals(1, app.pending)
        assertEquals(mapOf(UnknownReason.MALFORMED to 1, UnknownReason.TRUNCATED to 1), app.unknownReasons)
    }

    @Test
    fun nothingAssessableMeansNoScore() {
        val app = analyzer.byApp(listOf(tcp(1, "a", obs("example.org", classical, state = HandshakeState.TRUNCATED)))).single()
        assertNull(app.score)
        assertEquals(0.0, app.coverage!!, 1e-12)
    }

    @Test
    fun legacyDraftCountsAsProtectedAndIsReported() {
        val app = analyzer.byApp(listOf(tcp(1, "a", obs("example.org", NamedGroup.X25519_KYBER768_DRAFT00)))).single()
        assertEquals(1.0, app.score!!, 1e-12)
        assertEquals(1, app.legacyDraftConnections)
    }

    @Test
    fun onlyRealConnectionsAreCounted() {
        val flows = listOf(
            tcp(1, "a", obs("example.org", pq, bytes = 0)), // refused or idle: never sent data
            udp(1, 53), // DNS
            udp(1, 5353),
            udp(1, 443), // QUIC
        )
        val app = analyzer.byApp(flows).single()
        assertEquals(1, app.connections.size)
        assertTrue(app.connections.single().isQuic)
        assertEquals(UnknownReason.QUIC_NOT_PARSED, app.connections.single().classification!!.unknownReason)
        assertNull(app.score)
    }

    @Test
    fun aReadQuicHandshakeCountsOnAnyPortAndIsClassifiedLikeTls() {
        val onOtherPort = udp(1, 8443).copy(handshake = obs("www.cloudflare.com", pq, offeredPq = true))
        val dns = udp(1, 53).copy(handshake = null)
        val app = analyzer.byApp(listOf(onOtherPort, dns)).single()
        val c = app.connections.single()
        assertTrue(c.isQuic)
        assertEquals(PqLabel.PQ_PROTECTED, c.classification!!.label)
        assertEquals(1.0, app.score!!, 1e-12)
    }

    @Test
    fun quicOn443StillInProgressIsPendingNotUnknown() {
        val flow = udp(1, 443).copy(handshake = obs("example.org", pq, state = HandshakeState.IN_PROGRESS))
        val app = analyzer.byApp(listOf(flow)).single()
        assertEquals(1, app.pending)
        assertEquals(0, app.decidedCount)
    }

    @Test
    fun appsWithNoRelevantConnectionsAreOmitted() {
        assertTrue(analyzer.byApp(listOf(udp(1, 53))).isEmpty())
    }

    @Test
    fun separatesAppsAndKeepsUnknownOwnerApart() {
        val flows = listOf(
            tcp(10, "com.a", obs("example.org", pq)),
            tcp(11, "com.b", obs("example.org", classical)),
            tcp(-1, null, obs("example.org", classical)),
        )
        val apps = analyzer.byApp(flows).associateBy { it.uid }
        assertEquals(1.0, apps.getValue(10).score!!, 1e-12)
        assertEquals(0.0, apps.getValue(11).score!!, 1e-12)
        assertNull(apps.getValue(-1).packageName)
    }

    @Test
    fun usesIpWhenThereIsNoSniAndTreatsItAsOther() {
        val app = analyzer.byApp(listOf(tcp(1, "a", obs(null, classical), dstIp = ipv4(93, 184, 216, 34)))).single()
        val c = app.connections.single()
        assertEquals("93.184.216.34", c.host)
        assertEquals(DestinationCategory.OTHER, c.category)
    }

    @Test
    fun tcpFlowWithoutTrackerIsUnknown() {
        val c = analyzer.byApp(listOf(tcp(1, "a", null))).single().connections.single()
        assertEquals(UnknownReason.NOT_OBSERVED, c.classification!!.unknownReason)
    }

    @Test
    fun groupsConnectionsByDestination() {
        val flows = listOf(
            tcp(1, "a", obs("api.example.org", pq)),
            tcp(1, "a", obs("api.example.org", classical)),
            tcp(1, "a", obs("cdn.example.org", classical)),
        )
        val dests = analyzer.byApp(flows).single().destinations
        assertEquals(listOf("api.example.org", "cdn.example.org"), dests.map { it.host })
        val api = dests.first()
        assertEquals(2, api.connections)
        assertEquals(setOf(pq, classical), api.selectedGroups)
        assertEquals(1, api.labelCounts[PqLabel.PQ_PROTECTED])
        assertNotNull(api.labelCounts[PqLabel.CLASSICAL_ONLY])
    }

    @Test
    fun customWeightsApply() {
        val custom = ReadinessAnalyzer(SeedDestinationClassifier(), SensitivityWeights(cdn = 0.0, other = 1.0))
        val app = custom.byApp(listOf(tcp(1, "a", obs("x.fastly.net", pq)), tcp(1, "a", obs("example.org", classical)))).single()
        assertEquals(0.0, app.score!!, 1e-12) // the CDN connection weighs nothing
    }

    @Test
    fun blockedFlowsAreNotAssessed() {
        val blocked = tcp(1, "a", obs("mmg.whatsapp.net", pq, offeredPq = true)).copy(blocked = app.privacyscope.blocking.BlockReason.DOMAIN_RULE)
        assertNull(analyzer.assess(blocked))
        assertTrue("an app with only blocked attempts has nothing to score", analyzer.byApp(listOf(blocked)).isEmpty())
    }

    @Test
    fun dnsNameIsUsedWhenThereIsNoSni() {
        val f = tcp(1, "a", obs(null, classical)).copy(dnsName = "mmg.whatsapp.net")
        val c = analyzer.assess(f)!!
        assertEquals("mmg.whatsapp.net", c.host)
        assertEquals(DestinationCategory.MESSAGING, c.category)
    }

    @Test
    fun sniWinsOverDnsName() {
        val f = tcp(1, "a", obs("www.example.org", classical)).copy(dnsName = "mmg.whatsapp.net")
        assertEquals("www.example.org", analyzer.assess(f)!!.host)
    }
}
