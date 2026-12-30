package app.privacyscope.export

import app.privacyscope.blocking.BlockReason
import app.privacyscope.capture.FlowKey
import app.privacyscope.capture.FlowSnapshot
import app.privacyscope.capture.Protocol
import app.privacyscope.capture.ipv4
import app.privacyscope.readiness.ReadinessAnalyzer
import app.privacyscope.tls.ClientHello
import app.privacyscope.tls.EchKind
import app.privacyscope.tls.HandshakeObservation
import app.privacyscope.tls.HandshakeState
import app.privacyscope.tls.NamedGroup
import app.privacyscope.tls.ServerHello
import app.privacyscope.trackers.SeedDestinationClassifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HandshakeCsvTest {
    private val analyzer = ReadinessAnalyzer(SeedDestinationClassifier())
    private val client = ipv4(10, 215, 173, 2)
    private var port = 40000

    private fun obs(
        sni: String? = "example.org",
        offered: List<Int> = listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519),
        selected: Int? = NamedGroup.X25519_MLKEM768,
        state: HandshakeState = HandshakeState.COMPLETE,
        ech: Boolean = false,
        hrr: ServerHello? = null,
    ): HandshakeObservation {
        val ch = ClientHello(0x0303, sni, listOf(0x0304), offered, offered.take(1), ech)
        val sh = if (state == HandshakeState.COMPLETE) ServerHello(false, 0x0303, 0x0304, 0x1301, selected, false) else null
        return HandshakeObservation(state, null, ch, null, hrr, sh, 500)
    }

    private fun flow(
        hs: HandshakeObservation?, protocol: Int = Protocol.TCP, pkg: String? = "com.example", uid: Int = 10001,
        dnsName: String? = null, blocked: BlockReason? = null, startedAtMs: Long = 1_767_000_000_000,
        echKind: EchKind? = hs?.clientHello?.let { if (it.hasEch) EchKind.UNVERIFIED else EchKind.NONE },
    ) = FlowSnapshot(
        key = FlowKey(protocol, client, port++, ipv4(93, 184, 216, 34), 443),
        uid = uid, packageName = pkg, startedAtMs = startedAtMs, lastSeenMs = startedAtMs + 1, closedAtMs = null,
        bytesUp = 1, bytesDown = 1, packetsUp = 1, packetsDown = 1, handshake = hs, blocked = blocked, dnsName = dnsName, echKind = echKind,
    )

    private fun rows(vararg flows: FlowSnapshot): List<Map<String, String>> {
        val lines = HandshakeCsv.toCsv(flows.toList(), analyzer).split("\r\n").filter { it.isNotEmpty() }
        assertEquals(HandshakeCsv.COLUMNS.joinToString(","), lines.first())
        return lines.drop(1).map { line ->
            val cells = line.split(",")
            assertEquals("column count in: $line", HandshakeCsv.COLUMNS.size, cells.size)
            HandshakeCsv.COLUMNS.zip(cells).toMap()
        }
    }

    @Test
    fun protectedHandshakeRow() {
        val r = rows(flow(obs())).single()
        assertEquals("com.example", r["app_package"])
        assertEquals("example.org", r["host"])
        assertEquals("sni", r["host_source"])
        assertEquals("93.184.216.34", r["dst_ip"])
        assertEquals("443", r["dst_port"])
        assertEquals("tcp", r["transport"])
        assertEquals("TLS1.3", r["tls_version"])
        assertEquals("0x11ec;0x001d", r["offered_groups"])
        assertEquals("0x11ec", r["selected_group"])
        assertEquals("COMPLETE", r["handshake_state"])
        assertEquals("PQ_PROTECTED", r["pq_label"])
        assertEquals("false", r["legacy_draft"])
        assertEquals("", r["unknown_reason"])
        assertEquals("1767000000000", r["timestamp_ms"])
        assertEquals("2025-12-29T09:20:00Z", r["timestamp_utc"])
    }

    @Test
    fun classicalServerChoiceAfterPqOfferIsLabelled() {
        val r = rows(flow(obs(selected = NamedGroup.X25519))).single()
        assertEquals("PQ_CAPABLE_NOT_USED", r["pq_label"])
        assertEquals("0x001d", r["selected_group"])
    }

    @Test
    fun legacyDraftIsFlagged() {
        val r = rows(flow(obs(selected = NamedGroup.X25519_KYBER768_DRAFT00))).single()
        assertEquals("PQ_PROTECTED", r["pq_label"])
        assertEquals("true", r["legacy_draft"])
    }

    @Test
    fun unknownCarriesItsReasonAndEmptyGroup() {
        val r = rows(flow(obs(state = HandshakeState.TRUNCATED))).single()
        assertEquals("UNKNOWN", r["pq_label"])
        assertEquals("TRUNCATED", r["unknown_reason"])
        assertEquals("", r["selected_group"])

    }

    @Test
    fun echRowsAreLabelledFromTheServerHelloAndCarryTheirKind() {
        val grease = rows(flow(obs(selected = NamedGroup.X25519, ech = true), echKind = EchKind.GREASE)).single()
        assertEquals("PQ_CAPABLE_NOT_USED", grease["pq_label"])
        assertEquals("true", grease["ech"])
        assertEquals("grease", grease["ech_kind"])
        val real = rows(flow(obs(sni = "cloudflare-ech.com", ech = true), echKind = EchKind.REAL)).single()
        assertEquals("PQ_PROTECTED", real["pq_label"])
        assertEquals("real", real["ech_kind"])
        assertEquals("none", rows(flow(obs())).single()["ech_kind"])
        assertEquals("", rows(flow(null, protocol = Protocol.UDP)).single()["ech_kind"])
    }

    @Test
    fun helloRetryRequestIsRecorded() {
        val hrr = ServerHello(true, 0x0303, 0x0304, 0x1301, NamedGroup.X25519_MLKEM768, false)
        val r = rows(flow(obs(selected = NamedGroup.X25519_MLKEM768, hrr = hrr))).single()
        assertEquals("true", r["hello_retry"])
        assertEquals("0x11ec", r["retry_requested_group"])
    }

    @Test
    fun hostFallsBackToDnsThenIp() {
        val dns = rows(flow(obs(sni = null), dnsName = "cdn.example.net")).single()
        assertEquals("cdn.example.net", dns["host"])
        assertEquals("dns", dns["host_source"])
        val ip = rows(flow(obs(sni = null))).single()
        assertEquals("93.184.216.34", ip["host"])
        assertEquals("ip", ip["host_source"])
    }

    @Test
    fun quicRowsAreMarkedAndUnreadQuicIsUnknown() {
        val read = rows(flow(obs(), protocol = Protocol.UDP)).single()
        assertEquals("quic", read["transport"])
        assertEquals("PQ_PROTECTED", read["pq_label"])
        val unread = rows(flow(null, protocol = Protocol.UDP)).single()
        assertEquals("QUIC_NOT_PARSED", unread["unknown_reason"])
        assertEquals("", unread["tls_version"])
    }

    @Test
    fun blockedFlowsAndNonConnectionsAreLeftOut() {
        val out = rows(
            flow(obs(), blocked = BlockReason.DOMAIN_RULE),
            flow(null, protocol = Protocol.UDP).copy(key = FlowKey(Protocol.UDP, client, 1, ipv4(8, 8, 8, 8), 53)),
            flow(obs()),
        )
        assertEquals(1, out.size)
    }

    @Test
    fun unknownOwnerIsNotLeftBlank() {
        assertEquals("unknown", rows(flow(obs(), pkg = null, uid = -1)).single()["app_package"])
        assertEquals("uid:10050", rows(flow(obs(), pkg = null, uid = 10050)).single()["app_package"])
    }

    @Test
    fun rowsAreOldestFirst() {
        val out = rows(flow(obs(sni = "b.example"), startedAtMs = 2000), flow(obs(sni = "a.example"), startedAtMs = 1000))
        assertEquals(listOf("a.example", "b.example"), out.map { it["host"] })
    }

    @Test
    fun noFlowsGivesHeaderOnly() {
        assertEquals(HandshakeCsv.COLUMNS.joinToString(",") + "\r\n", HandshakeCsv.toCsv(emptyList(), analyzer))
    }

    @Test
    fun escapingFollowsRfc4180() {
        assertEquals("plain", HandshakeCsv.escape("plain"))
        assertEquals("\"a,b\"", HandshakeCsv.escape("a,b"))
        assertEquals("\"say \"\"hi\"\"\"", HandshakeCsv.escape("say \"hi\""))
        assertTrue(HandshakeCsv.escape("a\nb").startsWith("\""))
        assertFalse(HandshakeCsv.escape("x;y").startsWith("\""))
    }
}
