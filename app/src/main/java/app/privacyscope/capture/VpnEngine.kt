package app.privacyscope.capture

import app.privacyscope.blocking.BlockReason
import app.privacyscope.blocking.BlockRules
import app.privacyscope.dns.DnsMessage
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicLong

/** Writes a finished IP packet back to the app via the TUN device. Must be thread-safe. */
fun interface TunWriter {
    fun write(packet: ByteArray)
}

/** Exempts a socket from the VPN so relayed traffic does not loop back into the TUN. */
interface SocketProtector {
    fun protect(socket: java.net.Socket): Boolean
    fun protect(socket: java.net.DatagramSocket): Boolean
}

object VpnConfig {
    const val MTU = 1500
    const val CLIENT_ADDRESS = "10.215.173.2"
}

/**
 * Takes packets read from the TUN, tracks each flow against its app, and relays TCP and UDP to
 * the real network. Contains no Android classes so it can be unit-tested on the JVM.
 *
 * Handles IPv4 TCP and UDP only. Everything else is counted in [unsupportedPackets] and dropped.
 */
class VpnEngine(
    private val tun: TunWriter,
    private val protector: SocketProtector,
    val flows: FlowTable,
    private val executor: Executor,
    private val clock: () -> Long = System::currentTimeMillis,
    /** The current block rules. Read on every new flow, so a change applies at once. */
    private val rules: () -> BlockRules = { BlockRules.EMPTY },
) {
    private val tcp = ConcurrentHashMap<FlowKey, TcpSession>()
    private val udp = ConcurrentHashMap<FlowKey, UdpSession>()
    private val unsupported = AtomicLong()

    /** UDP flows stopped by a rule, with when we last saw a packet for them. Their packets are dropped. */
    private val blockedUdp = ConcurrentHashMap<FlowKey, Long>()

    val unsupportedPackets: Long get() = unsupported.get()

    /** Called from the single TUN read thread. [buf] is reused after return, so nothing may keep it. */
    fun onPacket(buf: ByteArray, len: Int) {
        val ip = Ipv4Packet.parse(buf, len)
        if (ip == null || isMulticastOrBroadcast(ip.dst)) {
            unsupported.incrementAndGet()
            return
        }
        when (ip.protocol) {
            Protocol.TCP -> handleTcp(ip)
            Protocol.UDP -> handleUdp(ip)
            else -> unsupported.incrementAndGet()
        }
    }

    private fun handleTcp(ip: Ipv4Packet) {
        val seg = TcpSegment.parse(ip) ?: return
        val key = FlowKey(Protocol.TCP, ip.src, seg.srcPort, ip.dst, seg.dstPort)
        val existing = tcp[key]?.takeIf { !it.isClosed }

        if (seg.isSyn && !seg.isAck) {
            if (existing != null) {
                existing.flow.recordUp(ip.totalLength)
                existing.onSegment(seg) // retransmitted SYN
                return
            }
            val flow = flows.getOrCreate(key)
            if (rules().appBlocked(flow.app.packageName)) {
                flow.recordUp(ip.totalLength)
                flows.block(flow, BlockReason.APP_RULE)
                rejectUnknown(ip, seg) // refuse at once so the app fails fast
                return
            }
            val session = TcpSession(flow, tun, protector, executor, clock, rules) { closed ->
                tcp.remove(key, closed)
                flows.close(closed.flow)
            }
            tcp[key] = session
            flow.recordUp(ip.totalLength)
            session.onSyn(seg)
        } else if (existing != null) {
            flows.retryIdentity(existing.flow)
            existing.flow.recordUp(ip.totalLength)
            existing.onSegment(seg)
        } else {
            rejectUnknown(ip, seg)
        }
    }

    private fun handleUdp(ip: Ipv4Packet) {
        val d = UdpDatagram.parse(ip) ?: return
        val key = FlowKey(Protocol.UDP, ip.src, d.srcPort, ip.dst, d.dstPort)
        if (blockedUdp.containsKey(key)) {
            blockedUdp[key] = clock()
            return
        }
        var session = udp[key]?.takeIf { !it.isClosed }
        if (session == null) {
            val flow = flows.getOrCreate(key)
            val r = rules()
            if (r.appBlocked(flow.app.packageName)) {
                flow.recordUp(ip.totalLength)
                flows.block(flow, BlockReason.APP_RULE)
                blockedUdp[key] = clock()
                return
            }
            if (key.dstPort == DNS_PORT && handleDnsQuery(ip, d, flow, r)) {
                flows.discard(flow) // nothing was relayed, so there is no flow to list
                return
            }
            val isDns = key.dstPort == DNS_PORT
            session = UdpSession(flow, tun, protector, executor, clock, rules, if (isDns) ::recordDnsAnswer else null) { closed ->
                udp.remove(key, closed)
                flows.close(closed.flow)
                if (closed.flow.blocked != null) blockedUdp[key] = clock()
            }
            udp[key] = session
            if (!session.start()) return
        } else if (key.dstPort == DNS_PORT && handleDnsQuery(ip, d, session.flow, rules())) {
            return
        }
        flows.retryIdentity(session.flow)
        session.flow.recordUp(ip.totalLength)
        session.send(ip.buf, d.payloadOffset, d.payloadLength)
    }

    /**
     * Notes a DNS query and, if the name is blocked, answers NXDOMAIN ourselves instead of forwarding it.
     * Returns true when the datagram was consumed.
     */
    private fun handleDnsQuery(ip: Ipv4Packet, d: UdpDatagram, flow: Flow, r: BlockRules): Boolean {
        val q = DnsMessage.parseQuery(ip.buf, d.payloadOffset, d.payloadLength) ?: return false
        flows.retryIdentity(flow)
        val pkg = flow.app.packageName
        val blocked = r.domainBlocked(pkg, q.name)
        flows.dns.recordQuery(flow.app.uid, pkg, q.name, q.type, blocked)
        if (!blocked) return false
        val reply = DnsMessage.nxdomain(ip.buf, d.payloadOffset, q)
        tun.write(PacketBuilder.udp(ip.dst, d.dstPort, ip.src, d.srcPort, reply, 0, reply.size))
        return true
    }

    private fun recordDnsAnswer(flow: Flow, buf: ByteArray, len: Int) {
        val answer = DnsMessage.parseResponse(buf, 0, len) ?: return
        flows.dns.recordAnswer(flow.app.uid, answer)
    }

    /** Stops running connections that a rule now covers. Call whenever the rules change, and periodically. */
    fun enforceRules() {
        if (rules().isEmpty) return
        tcp.values.forEach { it.enforce() }
        udp.values.forEach { it.enforce() }
    }

    /** A segment for a connection we do not know (e.g. after a restart): reset it so the app fails fast. */
    private fun rejectUnknown(ip: Ipv4Packet, seg: TcpSegment) {
        if (seg.isRst) return
        val rst = if (seg.isAck) {
            PacketBuilder.tcp(ip.dst, seg.dstPort, ip.src, seg.srcPort, seg.ack, 0, TcpSegment.RST, 0)
        } else {
            val consumed = seg.payloadLength + (if (seg.isSyn) 1 else 0) + (if (seg.isFin) 1 else 0)
            PacketBuilder.tcp(ip.dst, seg.dstPort, ip.src, seg.srcPort, 0, seqAdd(seg.seq, consumed), TcpSegment.RST or TcpSegment.ACK, 0)
        }
        tun.write(rst)
    }

    /** Closes idle sessions. Call periodically. */
    fun sweep() {
        val now = clock()
        tcp.values.forEach { it.expireIfIdle(now) }
        udp.values.forEach { it.expireIfIdle(now) }
        blockedUdp.entries.removeIf { now - it.value > BLOCKED_UDP_TTL_MS }
    }

    /** Closes every session, without sending anything to the apps. */
    fun shutdown() {
        tcp.values.forEach { it.shutdown() }
        udp.values.forEach { it.close() }
    }

    private companion object {
        const val DNS_PORT = 53
        const val BLOCKED_UDP_TTL_MS = 30_000L
    }

    private fun isMulticastOrBroadcast(ip: Int): Boolean = (ip ushr 28) >= 0xE
}
