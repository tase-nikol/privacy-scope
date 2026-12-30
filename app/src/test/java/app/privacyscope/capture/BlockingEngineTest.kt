package app.privacyscope.capture

import app.privacyscope.blocking.BlockReason
import app.privacyscope.blocking.BlockRule
import app.privacyscope.blocking.BlockRules
import app.privacyscope.dns.DnsMessage
import app.privacyscope.quic.QuicTestPackets
import app.privacyscope.tls.TlsBuilder
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Block rules enforced in the relay, against real loopback servers. */
class BlockingEngineTest {
    private val pkg = "com.example.app"
    private val client = ipv4(10, 215, 173, 2)
    private val loopback = ipv4(127, 0, 0, 1)
    private val toApp = LinkedBlockingQueue<ByteArray>()
    private val pool = Executors.newCachedThreadPool()
    private lateinit var flows: FlowTable
    private lateinit var engine: VpnEngine
    @Volatile private var rules = BlockRules.EMPTY

    @Before
    fun setUp() {
        flows = FlowTable(identify = { AppIdentity(10123, pkg) })
        engine = VpnEngine(
            tun = { toApp.add(it) },
            protector = object : SocketProtector {
                override fun protect(socket: Socket) = true
                override fun protect(socket: DatagramSocket) = true
            },
            flows = flows,
            executor = pool,
            rules = { rules },
        )
    }

    @After
    fun tearDown() {
        engine.shutdown()
        pool.shutdownNow()
    }

    private fun block(vararg r: BlockRule) { rules = BlockRules(r.toList()) }

    private fun feed(p: ByteArray) = engine.onPacket(p, p.size)

    private fun nextTcp(): TcpSegment {
        val p = toApp.poll(5, TimeUnit.SECONDS) ?: throw AssertionError("timed out waiting for a packet")
        return TcpSegment.parse(Ipv4Packet.parse(p, p.size)!!)!!
    }

    /** Reads packets (ACKs may come first) until the app is reset. */
    private fun awaitRst() {
        repeat(5) { if (nextTcp().isRst) return }
        throw AssertionError("no RST reached the app")
    }

    private fun toServer(port: Int, seq: Long, ack: Long, flags: Int, data: ByteArray = ByteArray(0)) =
        PacketBuilder.tcp(client, 40000, loopback, port, seq, ack, flags, 65535, data, 0, data.size)

    private fun connect(port: Int): Pair<Long, Long> {
        feed(toServer(port, 1000, 0, TcpSegment.SYN))
        val synAck = nextTcp()
        val serverNext = seqAdd(synAck.seq, 1)
        feed(toServer(port, 1001, serverNext, TcpSegment.ACK))
        return 1001L to serverNext
    }

    private fun hello(sni: String) = TlsBuilder.record(TlsBuilder.HANDSHAKE, TlsBuilder.clientHelloMessage(sni = sni))

    private fun send(port: Int, seq: Long, data: ByteArray) =
        feed(toServer(port, seq, 0, TcpSegment.PSH or TcpSegment.ACK, data))

    /** Accepts one connection and collects what arrives. */
    private class CollectingServer {
        val socket = ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))
        private val received = ByteArrayOutputStream()
        val port get() = socket.localPort

        init {
            thread(isDaemon = true) {
                try {
                    socket.accept().use { s ->
                        val buf = ByteArray(8192)
                        while (true) {
                            val n = s.getInputStream().read(buf)
                            if (n < 0) break
                            synchronized(received) { received.write(buf, 0, n) }
                        }
                    }
                } catch (e: Exception) {
                    // closed or reset
                }
            }
        }

        fun bytes(): ByteArray = synchronized(received) { received.toByteArray() }

        fun awaitBytes(n: Int, timeoutMs: Long = 5_000): ByteArray {
            val deadline = System.currentTimeMillis() + timeoutMs
            while (bytes().size < n && System.currentTimeMillis() < deadline) Thread.sleep(20)
            return bytes()
        }

        fun close() = socket.close()
    }

    private inline fun withServer(body: (CollectingServer) -> Unit) {
        val s = CollectingServer()
        try { body(s) } finally { s.close() }
    }

    private fun awaitBlocked(reason: BlockReason): FlowSnapshot {
        val deadline = System.currentTimeMillis() + 5_000
        while (System.currentTimeMillis() < deadline) {
            flows.snapshots().firstOrNull { it.blocked != null }?.let {
                assertEquals(reason, it.blocked)
                return it
            }
            Thread.sleep(20)
        }
        throw AssertionError("no blocked flow; flows = ${flows.snapshots()}")
    }

    @Test(timeout = 30_000)
    fun blockedAppIsResetOnSynAndNeverReachesServer() {
        block(BlockRule(pkg, BlockRule.WHOLE_APP))
        withServer { server ->
            feed(toServer(server.port, 1000, 0, TcpSegment.SYN))
            val rst = nextTcp()
            assertTrue(rst.isRst)
            assertEquals(1001L, rst.ack)
            awaitBlocked(BlockReason.APP_RULE)
            Thread.sleep(300)
            assertEquals(0, server.bytes().size)
        }
    }

    @Test(timeout = 30_000)
    fun otherAppsRulesDoNotAffectThisApp() {
        block(BlockRule("com.other", BlockRule.WHOLE_APP), BlockRule("com.other", "ok.example.com"))
        withServer { server ->
            val (c, _) = connect(server.port)
            val h = hello("ok.example.com")
            send(server.port, c, h)
            assertEquals(h.size, server.awaitBytes(h.size).size)
        }
        assertTrue(flows.snapshots().none { it.blocked != null })
    }

    @Test(timeout = 30_000)
    fun blockedDomainIsResetBeforeTheHelloReachesTheServer() {
        block(BlockRule(pkg, "blocked.example.com"))
        withServer { server ->
            val (c, _) = connect(server.port)
            send(server.port, c, hello("cdn.blocked.example.com"))
            assertTrue(nextTcp().isRst)
            awaitBlocked(BlockReason.DOMAIN_RULE)
            Thread.sleep(300)
            assertEquals("the server must not see the hello", 0, server.bytes().size)
        }
    }

    @Test(timeout = 30_000)
    fun allowedDomainPassesWhileDomainRulesExist() {
        block(BlockRule(pkg, "blocked.example.com"))
        withServer { server ->
            val (c, _) = connect(server.port)
            val h = hello("fine.example.org")
            send(server.port, c, h)
            assertEquals(h.size, server.awaitBytes(h.size).size)
        }
    }

    @Test(timeout = 30_000)
    fun splitHelloIsHeldUntilTheSniIsKnown() {
        block(BlockRule(pkg, "blocked.example.com"))
        withServer { server ->
            val (c, _) = connect(server.port)
            val h = hello("fine.example.org")
            val cut = 30 // inside the ClientHello, before the SNI
            send(server.port, c, h.copyOfRange(0, cut))
            Thread.sleep(500)
            assertEquals("nothing is forwarded while the SNI is unknown", 0, server.bytes().size)
            send(server.port, c + cut, h.copyOfRange(cut, h.size))
            assertEquals(h.size, server.awaitBytes(h.size).size)
            assertTrue(server.bytes().contentEquals(h))
        }
    }

    @Test(timeout = 30_000)
    fun splitHelloForBlockedDomainNeverReachesServer() {
        block(BlockRule(pkg, "blocked.example.com"))
        withServer { server ->
            val (c, _) = connect(server.port)
            val h = hello("blocked.example.com")
            send(server.port, c, h.copyOfRange(0, 30))
            send(server.port, c + 30, h.copyOfRange(30, h.size))
            awaitRst()
            Thread.sleep(300)
            assertEquals(0, server.bytes().size)
        }
    }

    @Test(timeout = 30_000)
    fun nonTlsTrafficIsNotHeldBack() {
        block(BlockRule(pkg, "blocked.example.com"))
        withServer { server ->
            val (c, _) = connect(server.port)
            val http = "GET / HTTP/1.1\r\nHost: example.org\r\n\r\n".toByteArray()
            send(server.port, c, http)
            assertTrue(server.awaitBytes(http.size).contentEquals(http))
        }
    }

    @Test(timeout = 30_000)
    fun noDomainRulesMeansNoHolding() {
        block(BlockRule("com.other", BlockRule.WHOLE_APP))
        withServer { server ->
            val (c, _) = connect(server.port)
            val partial = hello("x.example.org").copyOfRange(0, 30)
            send(server.port, c, partial)
            assertEquals(30, server.awaitBytes(30).size)
        }
    }

    @Test(timeout = 30_000)
    fun enforceRulesStopsARunningConnection() {
        withServer { server ->
            val (c, _) = connect(server.port)
            val h = hello("later.blocked.example.com")
            send(server.port, c, h)
            assertEquals(h.size, server.awaitBytes(h.size).size) // let through: no rule yet

            block(BlockRule(pkg, "blocked.example.com"))
            engine.enforceRules()
            awaitRst()
            awaitBlocked(BlockReason.DOMAIN_RULE)
        }
    }

    @Test(timeout = 30_000)
    fun enforceRulesStopsARunningAppWithoutSni() {
        withServer { server ->
            val (c, _) = connect(server.port)
            send(server.port, c, "hello".toByteArray())
            server.awaitBytes(5)
            block(BlockRule(pkg, BlockRule.WHOLE_APP))
            engine.enforceRules()
            awaitRst()
            awaitBlocked(BlockReason.APP_RULE)
        }
    }

    // ---- DNS

    private fun dnsQuery(name: String, type: Int = 1, id: Int = 0xABCD): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf((id shr 8).toByte(), id.toByte(), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        name.split('.').forEach { out.write(it.length); out.write(it.toByteArray()) }
        out.write(0)
        out.write(byteArrayOf(0, type.toByte(), 0, 1))
        return out.toByteArray()
    }

    private fun feedDns(name: String, type: Int = 1, srcPort: Int = 50000) {
        val q = dnsQuery(name, type)
        feed(PacketBuilder.udp(client, srcPort, loopback, 53, q, 0, q.size))
    }

    @Test(timeout = 30_000)
    fun dnsReplyIsAnNxdomainFromTheServerAddress() {
        block(BlockRule(pkg, "tracker.example.net"))
        feedDns("sdk.tracker.example.net")
        val raw = toApp.poll(5, TimeUnit.SECONDS) ?: throw AssertionError("no reply")
        val ip = Ipv4Packet.parse(raw, raw.size)!!
        val udp = UdpDatagram.parse(ip)!!
        assertEquals(53, udp.srcPort)
        assertEquals(50000, udp.dstPort)
        assertEquals(loopback, ip.src)
        assertEquals(client, ip.dst)
        val flags = ((raw[udp.payloadOffset + 2].toInt() and 0xFF) shl 8) or (raw[udp.payloadOffset + 3].toInt() and 0xFF)
        assertEquals(3, flags and 0xF)
        assertEquals(0xAB.toByte(), raw[udp.payloadOffset])

        val names = flows.dns.namesByUid().getValue(10123).single()
        assertEquals("sdk.tracker.example.net", names.name)
        assertEquals(1, names.blockedLookups)
        assertTrue("refused lookups are not listed as flows", flows.snapshots().isEmpty())
    }

    @Test(timeout = 30_000)
    fun unblockedLookupIsRecordedButNotAnswered() {
        block(BlockRule(pkg, "tracker.example.net"))
        feedDns("www.example.org")
        Thread.sleep(200)
        val n = flows.dns.namesByUid().getValue(10123).single()
        assertEquals("www.example.org", n.name)
        assertEquals(1, n.lookups)
        assertEquals(0, n.blockedLookups)
        assertNull("not blocked, so no synthetic reply", toApp.poll(300, TimeUnit.MILLISECONDS))
    }

    @Test(timeout = 30_000)
    fun aaaaForABlockedDomainIsRefusedButNotCounted() {
        block(BlockRule(pkg, "tracker.example.net"))
        feedDns("tracker.example.net", type = DnsMessage.TYPE_AAAA)
        assertNotNull(toApp.poll(5, TimeUnit.SECONDS))
        val n = flows.dns.namesByUid().getValue(10123).single()
        assertEquals(0, n.lookups)
        assertEquals(0, n.blockedLookups)
    }

    // ---- UDP / QUIC

    @Test(timeout = 30_000)
    fun blockedAppUdpIsDropped() {
        block(BlockRule(pkg, BlockRule.WHOLE_APP))
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 500
            val data = "ping".toByteArray()
            repeat(2) { feed(PacketBuilder.udp(client, 41000, loopback, server.localPort, data, 0, data.size)) }
            try {
                server.receive(DatagramPacket(ByteArray(100), 100))
                throw AssertionError("datagram must not arrive")
            } catch (e: SocketTimeoutException) {
                // expected
            }
        }
        assertEquals(BlockReason.APP_RULE, flows.snapshots().single().blocked)
    }

    @Test(timeout = 30_000)
    fun quicToBlockedDomainIsDroppedAndStaysDropped() {
        block(BlockRule(pkg, "blocked.example.com"))
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 600
            val h = TlsBuilder.clientHelloMessage(sni = "www.blocked.example.com")
            val initial = QuicTestPackets.initial(QuicTestPackets.crypto(0, h), scid = byteArrayOf(1, 2, 3, 4), padTo = 1200)
            repeat(2) { feed(PacketBuilder.udp(client, 41001, loopback, server.localPort, initial, 0, initial.size)) }
            try {
                server.receive(DatagramPacket(ByteArray(2000), 2000))
                throw AssertionError("datagram must not arrive")
            } catch (e: SocketTimeoutException) {
                // expected
            }
        }
        assertEquals(BlockReason.DOMAIN_RULE, awaitBlocked(BlockReason.DOMAIN_RULE).blocked)
    }

    @Test(timeout = 30_000)
    fun quicToAllowedDomainIsRelayed() {
        block(BlockRule(pkg, "blocked.example.com"))
        DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 5000
            val h = TlsBuilder.clientHelloMessage(sni = "fine.example.org")
            val initial = QuicTestPackets.initial(QuicTestPackets.crypto(0, h), scid = byteArrayOf(1, 2, 3, 4), padTo = 1200)
            feed(PacketBuilder.udp(client, 41002, loopback, server.localPort, initial, 0, initial.size))
            val p = DatagramPacket(ByteArray(2000), 2000)
            server.receive(p)
            assertEquals(initial.size, p.length)
        }
    }
}
