package app.privacyscope.capture

import app.privacyscope.quic.QuicTestPackets
import app.privacyscope.readiness.PqLabel
import app.privacyscope.readiness.ReadinessAnalyzer
import app.privacyscope.tls.HandshakeState
import app.privacyscope.tls.NamedGroup
import app.privacyscope.tls.TlsBuilder
import app.privacyscope.trackers.SeedDestinationClassifier
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** A QUIC handshake crossing the UDP relay must end up as a label on the flow. */
class QuicRelayTest {
    private val client = ipv4(10, 215, 173, 2)
    private val loopback = ipv4(127, 0, 0, 1)
    private val toApp = LinkedBlockingQueue<ByteArray>()
    private val pool = Executors.newCachedThreadPool()
    private lateinit var flows: FlowTable
    private lateinit var engine: VpnEngine

    @Before
    fun setUp() {
        flows = FlowTable(identify = { AppIdentity(10123, "com.example.app") })
        engine = VpnEngine(
            tun = { toApp.add(it) },
            protector = object : SocketProtector {
                override fun protect(socket: Socket) = true
                override fun protect(socket: DatagramSocket) = true
            },
            flows = flows,
            executor = pool,
        )
    }

    @After
    fun tearDown() {
        engine.shutdown()
        pool.shutdownNow()
    }

    private fun serveQuic(server: DatagramSocket, group: Int) = thread {
        val buf = ByteArray(4000)
        val p = DatagramPacket(buf, buf.size)
        server.receive(p)
        val reply = QuicTestPackets.initial(
            QuicTestPackets.ack(0) + QuicTestPackets.crypto(0, TlsBuilder.serverHelloMessage(group)),
            fromClient = false, dcid = byteArrayOf(1, 2, 3, 4), scid = ByteArray(8) { 9 },
            keyDcid = QuicTestPackets.RFC_DCID, padTo = 1200,
        )
        server.send(DatagramPacket(reply, reply.size, p.socketAddress))
    }

    private fun relay(group: Int, hello: ByteArray): FlowSnapshot {
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { server ->
            val t = serveQuic(server, group)
            val initial = QuicTestPackets.initial(QuicTestPackets.crypto(0, hello), scid = byteArrayOf(1, 2, 3, 4), padTo = 1200)
            val packet = PacketBuilder.udp(client, 41000, loopback, server.localPort, initial, 0, initial.size)
            engine.onPacket(packet, packet.size)
            assertTrue("server answered", toApp.poll(5, TimeUnit.SECONDS) != null)
            t.join(5_000)
        }
        val deadline = System.currentTimeMillis() + 5_000
        while (flows.snapshots().single().handshake?.state != HandshakeState.COMPLETE && System.currentTimeMillis() < deadline) Thread.sleep(20)
        return flows.snapshots().single()
    }

    @Test(timeout = 30_000)
    fun postQuantumQuicHandshakeIsLabelledProtected() {
        val groups = listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519)
        val snap = relay(NamedGroup.X25519_MLKEM768, TlsBuilder.clientHelloMessage(sni = "www.cloudflare.com", groups = groups, keyShares = groups))
        assertEquals(HandshakeState.COMPLETE, snap.handshake!!.state)
        assertEquals("www.cloudflare.com", snap.handshake!!.clientHello!!.serverName)

        val c = ReadinessAnalyzer(SeedDestinationClassifier()).byApp(listOf(snap)).single().connections.single()
        assertTrue(c.isQuic)
        assertEquals(PqLabel.PQ_PROTECTED, c.classification!!.label)
        assertEquals(NamedGroup.X25519_MLKEM768, c.selectedGroup)
    }

    @Test(timeout = 30_000)
    fun classicalQuicHandshakeIsLabelledCapableNotUsed() {
        val groups = listOf(NamedGroup.X25519_MLKEM768, NamedGroup.X25519)
        val snap = relay(NamedGroup.X25519, TlsBuilder.clientHelloMessage(groups = groups, keyShares = groups))
        val c = ReadinessAnalyzer(SeedDestinationClassifier()).byApp(listOf(snap)).single().connections.single()
        assertEquals(PqLabel.PQ_CAPABLE_NOT_USED, c.classification!!.label)
    }

    @Test(timeout = 30_000)
    fun ordinaryUdpGetsNoQuicTracking() {
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { server ->
            val query = ByteArray(1300) { 0x81.toByte() } // big enough, high bit set, but not a QUIC Initial
            engine.onPacket(PacketBuilder.udp(client, 41001, loopback, server.localPort, query, 0, query.size), 28 + query.size)
            Thread.sleep(200)
        }
        assertEquals(null, flows.snapshots().single().handshake)
    }
}
