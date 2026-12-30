package app.privacyscope.capture

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Drives the engine like an app would, against real loopback servers. */
class VpnEngineTest {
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

    private fun feed(p: ByteArray) = engine.onPacket(p, p.size)

    private fun nextPacket(): Ipv4Packet {
        val p = toApp.poll(5, TimeUnit.SECONDS) ?: throw AssertionError("timed out waiting for a packet")
        return Ipv4Packet.parse(p, p.size)!!
    }

    private fun nextTcp(): TcpSegment = TcpSegment.parse(nextPacket())!!

    private fun payload(seg: TcpSegment) = String(seg.ip.buf, seg.payloadOffset, seg.payloadLength)

    private fun tcpToServer(port: Int, seq: Long, ack: Long, flags: Int, data: String = "") =
        PacketBuilder.tcp(client, 40000, loopback, port, seq, ack, flags, 65535, data.toByteArray(), 0, data.length)

    @Test(timeout = 30_000)
    fun relaysTcpEchoAndTracksFlowForApp() {
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { server ->
            val port = server.localPort
            val echo = thread {
                server.accept().use { s ->
                    val buf = ByteArray(100)
                    val n = s.getInputStream().read(buf)
                    s.getOutputStream().write(buf, 0, n)
                    s.getInputStream().read() // wait for the app's FIN
                }
            }

            feed(tcpToServer(port, 1000, 0, TcpSegment.SYN))
            val synAck = nextTcp()
            assertTrue(synAck.isSyn && synAck.isAck)
            assertEquals(1001L, synAck.ack)
            assertEquals(0, transportChecksum(loopback, client, Protocol.TCP, synAck.ip.buf, 20, synAck.ip.totalLength - 20))
            var serverNext = seqAdd(synAck.seq, 1)

            feed(tcpToServer(port, 1001, serverNext, TcpSegment.ACK))
            feed(tcpToServer(port, 1001, serverNext, TcpSegment.PSH or TcpSegment.ACK, "hello"))

            var acked = false
            val got = StringBuilder()
            while (!(acked && got.length >= 5)) {
                val seg = nextTcp()
                if (seg.isAck && seg.ack == 1006L) acked = true
                if (seg.payloadLength > 0) {
                    got.append(payload(seg))
                    serverNext = seqAdd(serverNext, seg.payloadLength)
                }
            }
            assertEquals("hello", got.toString())

            feed(tcpToServer(port, 1006, serverNext, TcpSegment.ACK))
            feed(tcpToServer(port, 1006, serverNext, TcpSegment.FIN or TcpSegment.ACK))

            var sawFinAck = false
            var serverFin: TcpSegment? = null
            while (serverFin == null) {
                val seg = nextTcp()
                if (seg.isAck && seg.ack == 1007L) sawFinAck = true
                if (seg.isFin) serverFin = seg
            }
            assertTrue(sawFinAck)
            feed(tcpToServer(port, 1007, seqAdd(serverFin.seq, 1), TcpSegment.ACK))
            echo.join(5_000)

            val deadline = System.currentTimeMillis() + 5_000
            while (flows.snapshots().none { !it.isActive } && System.currentTimeMillis() < deadline) Thread.sleep(20)
            val flow = flows.snapshots().single()
            assertEquals("com.example.app", flow.packageName)
            assertEquals(10123, flow.uid)
            assertEquals(port, flow.key.dstPort)
            assertTrue("flow should be closed after both FINs", !flow.isActive)
            assertTrue(flow.bytesUp > 0)
            assertTrue(flow.bytesDown > 0)
        }
    }

    @Test(timeout = 30_000)
    fun refusedConnectionGetsRst() {
        val port = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort } // now closed
        feed(tcpToServer(port, 5000, 0, TcpSegment.SYN))
        val rst = nextTcp()
        assertTrue(rst.isRst)
        assertEquals(5001L, rst.ack)
    }

    @Test(timeout = 30_000)
    fun segmentForUnknownConnectionGetsRst() {
        feed(tcpToServer(9, 100, 200, TcpSegment.ACK, "x"))
        val rst = nextTcp()
        assertTrue(rst.isRst)
        assertEquals(200L, rst.seq)
        assertTrue(flows.snapshots().isEmpty())
    }

    @Test(timeout = 30_000)
    fun dataIsNotAcknowledgedBeyondWhatWasReceived() {
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { server ->
            val port = server.localPort
            val t = thread { server.accept().use { it.getInputStream().read() } }
            feed(tcpToServer(port, 1000, 0, TcpSegment.SYN))
            val synAck = nextTcp()
            val srv = seqAdd(synAck.seq, 1)
            feed(tcpToServer(port, 1001, srv, TcpSegment.ACK))
            // A segment from the future (gap): must be answered with a duplicate ACK for 1001.
            feed(tcpToServer(port, 1500, srv, TcpSegment.PSH or TcpSegment.ACK, "late"))
            val dup = nextTcp()
            assertEquals(1001L, dup.ack)
            t.join(100)
        }
    }

    @Test(timeout = 30_000)
    fun relaysUdpAndTracksFlow() {
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { server ->
            val echo = thread {
                val buf = ByteArray(100)
                val p = DatagramPacket(buf, buf.size)
                server.receive(p)
                server.send(DatagramPacket(buf, p.length, p.socketAddress))
            }
            val query = "ping".toByteArray()
            feed(PacketBuilder.udp(client, 41000, loopback, server.localPort, query, 0, query.size))

            val ip = nextPacket()
            val d = UdpDatagram.parse(ip)!!
            assertEquals(server.localPort, d.srcPort)
            assertEquals(41000, d.dstPort)
            assertEquals(loopback, ip.src)
            assertEquals(client, ip.dst)
            assertEquals("ping", String(ip.buf, d.payloadOffset, d.payloadLength))
            assertEquals(0, transportChecksum(ip.src, ip.dst, Protocol.UDP, ip.buf, 20, ip.totalLength - 20))
            echo.join(5_000)

            val flow = flows.snapshots().single()
            assertEquals(Protocol.UDP, flow.key.protocol)
            assertEquals("com.example.app", flow.packageName)
            assertTrue(flow.bytesUp > 0 && flow.bytesDown > 0)
        }
    }

    @Test
    fun dropsAndCountsUnsupportedTraffic() {
        val v6 = ByteArray(40).also { it[0] = 0x60 }
        feed(v6)
        val icmp = PacketBuilder.udp(client, 1, loopback, 2, ByteArray(0), 0, 0).also { it[9] = 1 }
        feed(icmp)
        val multicast = PacketBuilder.udp(client, 5353, ipv4(224, 0, 0, 251), 5353, ByteArray(1), 0, 1)
        feed(multicast)
        assertEquals(3, engine.unsupportedPackets)
        assertNotNull(flows)
        assertTrue(flows.snapshots().isEmpty())
    }
}
