package app.privacyscope.trackers

import app.privacyscope.blocking.BlockReason
import app.privacyscope.capture.DnsName
import app.privacyscope.capture.FlowKey
import app.privacyscope.capture.FlowSnapshot
import app.privacyscope.capture.Protocol
import app.privacyscope.capture.ipv4
import app.privacyscope.tls.ClientHello
import app.privacyscope.tls.HandshakeObservation
import app.privacyscope.tls.HandshakeState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainAnalyzerTest {
    private val analyzer = DomainAnalyzer(SeedTrackers.load())
    private val client = ipv4(10, 215, 173, 2)
    private var port = 40000

    private fun hs(sni: String?) = HandshakeObservation(
        HandshakeState.COMPLETE, null, ClientHello(0x0303, sni, listOf(0x0304), emptyList(), emptyList(), false), null, null, null, 100,
    )

    private fun flow(
        uid: Int = 1, pkg: String? = "com.a", sni: String? = null, dnsName: String? = null, blocked: BlockReason? = null,
        proto: Int = Protocol.TCP, dstPort: Int = 443, dstIp: Int = ipv4(1, 1, 1, 1), seen: Long = 10,
    ) = FlowSnapshot(
        key = FlowKey(proto, client, port++, dstIp, dstPort), uid = uid, packageName = pkg, startedAtMs = 1, lastSeenMs = seen,
        closedAtMs = null, bytesUp = 1, bytesDown = 1, packetsUp = 1, packetsDown = 1,
        handshake = if (sni != null || proto == Protocol.TCP) hs(sni) else null, blocked = blocked, dnsName = dnsName,
    )

    private fun run(flows: List<FlowSnapshot>, dns: Map<Int, List<DnsName>> = emptyMap()) =
        analyzer.byApp(flows, dns) { null }

    @Test fun groupsConnectionsByNameAndFlagsTrackers() {
        val app = run(
            listOf(flow(sni = "www.example.org"), flow(sni = "WWW.example.org"), flow(sni = "app-measurement.com")),
        ).single()
        assertEquals("com.a", app.packageName)
        assertEquals(2, app.domains.size)
        assertEquals("app-measurement.com", app.domains.first().name) // trackers first
        assertNotNull(app.domains.first().tracker)
        assertEquals(2, app.domains.single { it.name == "www.example.org" }.connections)
        assertEquals(1, app.trackerCount)
    }

    @Test fun fallsBackToDnsNameThenIp() {
        val app = run(listOf(flow(sni = null, dnsName = "api.example.org"), flow(sni = null, dstIp = ipv4(9, 9, 9, 9)))).single()
        assertTrue(app.domains.any { it.name == "api.example.org" && !it.isIp })
        val ip = app.domains.single { it.isIp }
        assertEquals("9.9.9.9", ip.name)
        assertNull(ip.tracker)
    }

    @Test fun blockedFlowsCountAsAttemptsNotConnections() {
        val d = run(listOf(flow(sni = "app-measurement.com", blocked = BlockReason.DOMAIN_RULE))).single().domains.single()
        assertEquals(0, d.connections)
        assertEquals(1, d.blockedAttempts)
    }

    @Test fun mergesDnsLookups() {
        val dns = mapOf(1 to listOf(DnsName("only-dns.example.com", 4, 0, 50), DnsName("app-measurement.com", 2, 2, 60)))
        val app = run(listOf(flow(sni = "app-measurement.com")), dns).single()
        val t = app.domains.single { it.name == "app-measurement.com" }
        assertEquals(1, t.connections)
        assertEquals(2, t.dnsLookups)
        assertEquals(2, t.blockedAttempts)
        assertEquals(60, t.lastSeenMs)
        assertEquals(4, app.domains.single { it.name == "only-dns.example.com" }.dnsLookups)
        assertEquals(2, app.blockedAttempts)
    }

    @Test fun dnsFlowsAreNotDestinations() {
        val flows = listOf(flow(proto = Protocol.UDP, dstPort = 53, sni = null), flow(sni = "www.example.org"))
        assertEquals(listOf("www.example.org"), run(flows).single().domains.map { it.name })
    }

    @Test fun appsAreSeparatedByUid() {
        val apps = run(listOf(flow(uid = 1, pkg = "com.a", sni = "a.example.org"), flow(uid = 2, pkg = "com.b", sni = "b.example.org")))
        assertEquals(setOf("com.a", "com.b"), apps.map { it.packageName }.toSet())
    }

    @Test fun packageFallsBackToTheDnsLogsPackage() {
        val apps = analyzer.byApp(emptyList(), mapOf(5 to listOf(DnsName("x.example.org", 1, 0, 1)))) { if (it == 5) "com.dns" else null }
        assertEquals("com.dns", apps.single().packageName)
        assertFalse(apps.single().domains.single().isIp)
    }
}
