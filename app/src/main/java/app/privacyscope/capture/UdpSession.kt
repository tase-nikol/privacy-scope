package app.privacyscope.capture

import app.privacyscope.blocking.BlockReason
import app.privacyscope.blocking.BlockRules
import app.privacyscope.dns.DnsMessage
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.util.concurrent.Executor

/** Relays one UDP flow through a protected socket. */
internal class UdpSession(
    val flow: Flow,
    private val tun: TunWriter,
    private val protector: SocketProtector,
    private val executor: Executor,
    private val clock: () -> Long,
    private val rules: () -> BlockRules,
    /** Called with each datagram that arrives from the server (DNS answers are read from it). */
    private val onServerDatagram: ((Flow, ByteArray, Int) -> Unit)?,
    private val onClosed: (UdpSession) -> Unit,
) {
    private val key = flow.key
    private val socket = DatagramSocket()

    @Volatile private var closed = false
    @Volatile private var lastActivityMs = clock()

    val isClosed: Boolean get() = closed

    fun start(): Boolean {
        try {
            if (!protector.protect(socket)) throw IOException("protect failed")
            socket.connect(InetSocketAddress(ipToAddress(key.dstIp), key.dstPort))
        } catch (e: IOException) {
            close()
            return false
        }
        executor.execute(::pump)
        return true
    }

    /** Sends one datagram's payload upstream. Reads synchronously from [buf]. */
    fun send(buf: ByteArray, off: Int, len: Int) {
        lastActivityMs = clock()
        flow.observeQuicClient(buf, off, len)
        if (isBlockedByDomain()) { // the datagram that revealed the SNI is dropped too
            blockNow(BlockReason.DOMAIN_RULE)
            return
        }
        try {
            socket.send(DatagramPacket(buf, off, len))
        } catch (e: IOException) {
            close()
        }
    }

    private fun isBlockedByDomain(): Boolean {
        val r = rules()
        if (!r.hasDomainRules) return false
        val host = flow.observedServerName() ?: return false
        return r.domainBlocked(flow.app.packageName, host)
    }

    private fun blockNow(reason: BlockReason) {
        flow.markBlocked(reason)
        close()
    }

    /** Applies the current rules to a flow that is already running. */
    fun enforce() {
        if (closed) return
        if (rules().appBlocked(flow.app.packageName)) blockNow(BlockReason.APP_RULE)
        else if (isBlockedByDomain()) blockNow(BlockReason.DOMAIN_RULE)
    }

    private fun pump() {
        val buf = ByteArray(RECEIVE_BUFFER)
        try {
            while (!closed) {
                val packet = DatagramPacket(buf, buf.size)
                socket.receive(packet)
                lastActivityMs = clock()
                flow.observeQuicServer(buf, 0, packet.length)
                onServerDatagram?.invoke(flow, buf, packet.length)
                if (IP_UDP_HEADERS + packet.length > VpnConfig.MTU) continue
                val p = PacketBuilder.udp(key.dstIp, key.dstPort, key.srcIp, key.srcPort, buf, 0, packet.length)
                flow.recordDown(p.size)
                tun.write(p)
            }
        } catch (e: IOException) {
            // closed or network error
        } finally {
            close()
        }
    }

    fun expireIfIdle(now: Long) {
        val limit = if (key.dstPort == 53) DNS_IDLE_MS else IDLE_MS
        if (now - lastActivityMs > limit) close()
    }

    fun close() {
        if (closed) return
        closed = true
        socket.close()
        onClosed(this)
    }

    private companion object {
        const val RECEIVE_BUFFER = 2048
        const val IP_UDP_HEADERS = 28
        const val DNS_IDLE_MS = 30_000L
        const val IDLE_MS = 120_000L
    }
}
