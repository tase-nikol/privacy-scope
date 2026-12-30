package app.privacyscope.capture

import app.privacyscope.dns.DnsAnswer
import app.privacyscope.tls.EchKind
import app.privacyscope.tls.HandshakeState
import app.privacyscope.tls.NamedGroup
import app.privacyscope.tls.TlsBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Once a handshake is parsed, only the parsed result may stay in memory, never the raw hellos. */
class HandshakeFreezeTest {
    private val table = FlowTable(identify = { AppIdentity(10001, "com.example") })
    private fun key() = FlowKey(Protocol.TCP, ipv4(10, 0, 0, 2), 40000, ipv4(1, 1, 1, 1), 443)

    private fun feed(flow: Flow, client: ByteArray, server: ByteArray) {
        flow.observeClientBytes(client, 0, client.size)
        flow.observeServerBytes(server, 0, server.size)
    }

    @Test
    fun finishedTlsHandshakeDropsTheTrackerAndKeepsTheResult() {
        val flow = table.getOrCreate(key())
        feed(
            flow,
            TlsBuilder.record(TlsBuilder.HANDSHAKE, TlsBuilder.clientHelloMessage(sni = "example.org")),
            TlsBuilder.record(TlsBuilder.HANDSHAKE, TlsBuilder.serverHelloMessage(NamedGroup.X25519_MLKEM768)) +
                TlsBuilder.record(TlsBuilder.APPLICATION_DATA, ByteArray(40)),
        )
        // The client side ends at its first encrypted record.
        val appData = TlsBuilder.record(TlsBuilder.APPLICATION_DATA, ByteArray(40))
        flow.observeClientBytes(appData, 0, appData.size)

        assertNull("tracker should be released once the handshake is finished", flow.tls)
        val obs = flow.handshakeObservation()!!
        assertEquals(HandshakeState.COMPLETE, obs.state)
        assertEquals(NamedGroup.X25519_MLKEM768, obs.selectedGroup)
        assertEquals("example.org", obs.clientHello!!.serverName)
    }

    @Test
    fun closingMidHandshakeFreezesTheTruncatedResult() {
        val flow = table.getOrCreate(key())
        val hello = TlsBuilder.record(TlsBuilder.HANDSHAKE, TlsBuilder.clientHelloMessage(sni = "example.org"))
        flow.observeClientBytes(hello, 0, hello.size)
        table.close(flow)
        assertNull(flow.tls)
        assertEquals(HandshakeState.TRUNCATED, flow.handshakeObservation()!!.state)
        assertEquals(HandshakeState.TRUNCATED, table.snapshots().single().handshake!!.state)
    }

    @Test
    fun snapshotCarriesTheEchKindFromDns() {
        table.dns.recordAnswer(10001, DnsAnswer("pq.example.com", 65, emptyList(), 1, listOf("ech.example.net")))
        val flow = table.getOrCreate(key())
        val hello = TlsBuilder.record(TlsBuilder.HANDSHAKE, TlsBuilder.clientHelloMessage(sni = "ech.example.net", ech = true))
        flow.observeClientBytes(hello, 0, hello.size)
        assertEquals(EchKind.REAL, table.snapshots().single().echKind)
    }
}
