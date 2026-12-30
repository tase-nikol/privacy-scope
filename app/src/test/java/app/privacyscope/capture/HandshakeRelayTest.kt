package app.privacyscope.capture

import app.privacyscope.readiness.PqLabel
import app.privacyscope.readiness.ReadinessAnalyzer
import app.privacyscope.readiness.UnknownReason
import app.privacyscope.tls.HandshakeState
import app.privacyscope.tls.NamedGroup
import app.privacyscope.tls.TlsBuilder
import app.privacyscope.trackers.SeedDestinationClassifier
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Real TLS bytes crossing the relay must end up as a label on the flow. */
class HandshakeRelayTest {
    private val client = ipv4(10, 215, 173, 2)
    private val loopback = ipv4(127, 0, 0, 1)
    private val toApp = LinkedBlockingQueue<ByteArray>()
    private val pool = Executors.newCachedThreadPool()
    private val analyzer = ReadinessAnalyzer(SeedDestinationClassifier())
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

    private fun feed(p: ByteArray) = engine.onPacket(p, p.size)

    private fun nextTcp(): TcpSegment {
        val p = toApp.poll(5, TimeUnit.SECONDS) ?: throw AssertionError("timed out waiting for a packet")
        return TcpSegment.parse(Ipv4Packet.parse(p, p.size)!!)!!
    }

    private fun toServer(port: Int, seq: Long, ack: Long, flags: Int, data: ByteArray = ByteArray(0)) =
        PacketBuilder.tcp(client, 40000, loopback, port, seq, ack, flags, 65535, data, 0, data.size)

    /** Opens the connection and returns the next sequence numbers (client, server). */
    private fun connect(port: Int): Pair<Long, Long> {
        feed(toServer(port, 1000, 0, TcpSegment.SYN))
        val synAck = nextTcp()
        val serverNext = seqAdd(synAck.seq, 1)
        feed(toServer(port, 1001, serverNext, TcpSegment.ACK))
        return 1001L to serverNext
    }

    private fun awaitSnapshot(timeoutMs: Long = 5_000, until: (FlowSnapshot) -> Boolean): FlowSnapshot {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            val s = flows.snapshots().singleOrNull()
            if (s != null && until(s)) return s
            if (System.currentTimeMillis() > deadline) throw AssertionError("condition not met; last = $s")
            Thread.sleep(20)
        }
    }

    @Test(timeout = 30_000)
    fun postQuantumHandshakeIsLabelledProtected() {
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { server ->
            val t = thread {
                server.accept().use { s ->
                    s.getInputStream().read(ByteArray(8192)) // the ClientHello
                    s.getOutputStream().write(
                        TlsBuilder.record(TlsBuilder.HANDSHAKE, TlsBuilder.serverHelloMessage(NamedGroup.X25519_MLKEM768)),
                    )
                    s.getOutputStream().flush()
                    s.getInputStream().read()
                }
            }
            val (clientNext, _) = connect(server.localPort)
            val hello = TlsBuilder.record(
                TlsBuilder.HANDSHAKE,
                TlsBuilder.clientHelloMessage(sni = "mmg.whatsapp.net"),
            )
            feed(toServer(server.localPort, clientNext, 0, TcpSegment.PSH or TcpSegment.ACK, hello))

            val snap = awaitSnapshot { it.handshake?.state == HandshakeState.COMPLETE }
            assertEquals(NamedGroup.X25519_MLKEM768, snap.handshake!!.selectedGroup)
            assertEquals("mmg.whatsapp.net", snap.handshake!!.clientHello!!.serverName)

            val app = analyzer.byApp(listOf(snap)).single()
            assertEquals("com.example.app", app.packageName)
            assertEquals(PqLabel.PQ_PROTECTED, app.connections.single().classification!!.label)
            assertEquals(1.0, app.score!!, 1e-12)
            t.interrupt()
        }
    }

    @Test(timeout = 30_000)
    fun classicalServerIsLabelledCapableNotUsed() {
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { server ->
            thread {
                server.accept().use { s ->
                    s.getInputStream().read(ByteArray(8192))
                    s.getOutputStream().write(TlsBuilder.record(TlsBuilder.HANDSHAKE, TlsBuilder.serverHelloMessage(NamedGroup.X25519)))
                    s.getOutputStream().flush()
                    s.getInputStream().read()
                }
            }
            val (clientNext, _) = connect(server.localPort)
            val hello = TlsBuilder.record(TlsBuilder.HANDSHAKE, TlsBuilder.clientHelloMessage())
            // Split the ClientHello over two TCP segments to exercise reassembly through the relay.
            val half = hello.size / 2
            feed(toServer(server.localPort, clientNext, 0, TcpSegment.ACK, hello.copyOf(half)))
            feed(toServer(server.localPort, clientNext + half, 0, TcpSegment.PSH or TcpSegment.ACK, hello.copyOfRange(half, hello.size)))

            val snap = awaitSnapshot { it.handshake?.state == HandshakeState.COMPLETE }
            val c = analyzer.byApp(listOf(snap)).single().connections.single()
            assertEquals(PqLabel.PQ_CAPABLE_NOT_USED, c.classification!!.label)
            assertEquals(NamedGroup.X25519, c.selectedGroup)
        }
    }

    @Test(timeout = 30_000)
    fun plainHttpIsUnknownNotTls() {
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { server ->
            thread { server.accept().use { it.getInputStream().read(ByteArray(100)) } }
            val (clientNext, _) = connect(server.localPort)
            feed(toServer(server.localPort, clientNext, 0, TcpSegment.PSH or TcpSegment.ACK, "GET / HTTP/1.1\r\n\r\n".toByteArray()))
            val snap = awaitSnapshot { it.handshake?.state == HandshakeState.NOT_TLS }
            val c = analyzer.byApp(listOf(snap)).single().connections.single()
            assertEquals(UnknownReason.NOT_TLS, c.classification!!.unknownReason)
        }
    }

    @Test(timeout = 30_000)
    fun connectionClosedMidHandshakeBecomesTruncated() {
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { server ->
            // Keep the server side open until the relay closes it; closing early with unread data sends an RST and races the assertion below.
            thread { server.accept().use { s -> while (s.getInputStream().read(ByteArray(100)) >= 0) { /* drain */ } } }
            val (clientNext, serverNext) = connect(server.localPort)
            val hello = TlsBuilder.record(TlsBuilder.HANDSHAKE, TlsBuilder.clientHelloMessage())
            feed(toServer(server.localPort, clientNext, 0, TcpSegment.PSH or TcpSegment.ACK, hello.copyOf(hello.size / 2)))
            assertEquals(HandshakeState.IN_PROGRESS, awaitSnapshot { it.handshake!!.clientBytesSeen > 0 }.handshake!!.state)

            feed(toServer(server.localPort, clientNext + hello.size / 2, serverNext, TcpSegment.RST)) // app gives up

            val snap = awaitSnapshot { !it.isActive }
            assertEquals(HandshakeState.TRUNCATED, snap.handshake!!.state)
            val c = analyzer.byApp(listOf(snap)).single().connections.single()
            assertEquals(UnknownReason.TRUNCATED, c.classification!!.unknownReason)
        }
    }

    @Test(timeout = 30_000)
    fun refusedConnectionIsNotCountedAsAConnection() {
        val port = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        feed(toServer(port, 1000, 0, TcpSegment.SYN))
        assertTrue(nextTcp().isRst)
        val snap = awaitSnapshot { !it.isActive }
        assertEquals(0L, snap.handshake!!.clientBytesSeen)
        assertTrue(analyzer.byApp(listOf(snap)).isEmpty())
    }
}
