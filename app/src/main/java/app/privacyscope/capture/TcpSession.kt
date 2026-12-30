package app.privacyscope.capture

import app.privacyscope.blocking.BlockReason
import app.privacyscope.blocking.BlockRules
import app.privacyscope.tls.HandshakeState
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.min
import kotlin.random.Random

internal fun seqAdd(a: Long, n: Int): Long = (a + n) and 0xFFFFFFFFL
internal fun seqDiff(a: Long, b: Long): Int = (a - b).toInt()
internal fun seqLe(a: Long, b: Long): Boolean = seqDiff(a, b) <= 0

/**
 * Terminates one app TCP connection locally and relays its bytes over a protected socket to the
 * real server. Bytes are copied through without being inspected or stored.
 *
 * Deliberately simple: no TCP options beyond MSS (so the app's window is never scaled, capped at
 * 64 KiB), no retransmission towards the app (the TUN link is lossless), no out-of-order buffering.
 */
internal class TcpSession(
    val flow: Flow,
    private val tun: TunWriter,
    private val protector: SocketProtector,
    private val executor: Executor,
    private val clock: () -> Long,
    private val rules: () -> BlockRules,
    private val onClosed: (TcpSession) -> Unit,
) {
    private enum class State { CONNECTING, ESTABLISHED, CLOSED }

    private val clientIp = flow.key.srcIp
    private val clientPort = flow.key.srcPort
    private val serverIp = flow.key.dstIp
    private val serverPort = flow.key.dstPort

    private val lock = ReentrantLock()
    private val windowOpened = lock.newCondition()

    @Volatile private var state = State.CONNECTING
    @Volatile private var socket: Socket? = null
    @Volatile private var lastActivityMs = clock()
    @Volatile private var clientFin = false
    @Volatile private var serverFin = false
    @Volatile private var windowShrunk = false

    // Sequence state, guarded by [lock].
    private var rcvNxt = 0L // next byte expected from the app
    private var sndIsn = 0L
    private var sndUna = 0L // oldest byte of ours the app has not acknowledged
    private var sndNxt = 0L // next byte we will send
    private var sndWnd = 0 // app's advertised receive window

    // Bytes from the app waiting to be written to the server.
    private val upLock = Any()
    private val upQueue = ArrayDeque<ByteArray>()
    private var draining = false
    private val queuedBytes = AtomicInteger()

    /**
     * While domain rules exist, nothing is sent to the server until the ClientHello (and so the SNI)
     * has been read, so a blocked host never receives the hello. Guarded by [upLock].
     */
    private var gated = rules().hasDomainRules

    val isClosed: Boolean get() = state == State.CLOSED

    /** Handles the app's SYN: connect to the server, then answer with SYN-ACK. */
    fun onSyn(seg: TcpSegment) {
        lock.withLock {
            rcvNxt = seqAdd(seg.seq, 1)
            sndIsn = Random.nextLong(0, 1L shl 32)
            sndUna = sndIsn
            sndNxt = sndIsn
            sndWnd = seg.window
        }
        executor.execute(::connect)
    }

    private fun connect() {
        val s = Socket()
        try {
            // An unbound java.net.Socket has no file descriptor yet, and protect() needs one.
            s.bind(null)
            if (!protector.protect(s)) throw IOException("protect failed")
            s.tcpNoDelay = true
            s.connect(InetSocketAddress(ipToAddress(serverIp), serverPort), CONNECT_TIMEOUT_MS)
        } catch (e: IOException) {
            runCatching { s.close() }
            abort()
            return
        }
        lock.withLock {
            if (state == State.CLOSED) {
                s.close()
                return
            }
            socket = s
            state = State.ESTABLISHED
            lastActivityMs = clock()
            sendSynAckLocked()
        }
        executor.execute { pumpDownstream(s) }
    }

    /** Handles any non-initial segment from the app. */
    fun onSegment(seg: TcpSegment) {
        lock.withLock {
            if (state == State.CLOSED) return
            lastActivityMs = clock()
            if (seg.isRst) {
                closeLocked()
                return
            }
            if (seg.isSyn) { // retransmitted SYN
                if (state == State.ESTABLISHED && sndNxt != sndIsn) resendSynAckLocked()
                return
            }
            if (state == State.CONNECTING) return

            if (seg.isAck) {
                if (seqLe(sndUna, seg.ack) && seqLe(seg.ack, sndNxt)) sndUna = seg.ack
                sndWnd = seg.window
                windowOpened.signalAll()
            }

            var needAck = false
            if (seg.payloadLength > 0 || seg.isFin) {
                needAck = true
                // Bytes at the start of this segment that we already have (retransmission).
                val skip = seqDiff(rcvNxt, seg.seq)
                if (skip in 0..seg.payloadLength) {
                    val fresh = seg.payloadLength - skip
                    if (fresh > 0) {
                        flow.observeClientBytes(seg.ip.buf, seg.payloadOffset + skip, fresh)
                        val data = seg.ip.buf.copyOfRange(seg.payloadOffset + skip, seg.payloadOffset + seg.payloadLength)
                        rcvNxt = seqAdd(rcvNxt, fresh)
                        if (isGated()) evaluateGate(pending = data.size)
                        if (state == State.CLOSED) return // blocked just now
                        enqueueUp(data)
                    }
                    if (seg.isFin && !clientFin) {
                        clientFin = true
                        rcvNxt = seqAdd(rcvNxt, 1)
                        openGate() // no hello will follow
                        enqueueUp(UP_FIN)
                    }
                }
                // Otherwise a gap: the duplicate ACK below asks the app to retransmit.
            }
            if (needAck) sendAckLocked()
            maybeFinishLocked()
        }
    }

    private fun enqueueUp(data: ByteArray) {
        queuedBytes.addAndGet(data.size)
        synchronized(upLock) {
            upQueue.addLast(data)
            if (!draining && !gated) {
                draining = true
                executor.execute(::drainUp)
            }
        }
    }

    private fun isGated(): Boolean = synchronized(upLock) { gated }

    /** Lets queued and future bytes through to the server. */
    private fun openGate() {
        synchronized(upLock) {
            if (!gated) return
            gated = false
            if (upQueue.isNotEmpty() && !draining) {
                draining = true
                executor.execute(::drainUp)
            }
        }
    }

    /** Called with [lock] held after the app's bytes were observed. Decides whether to open the gate or block. */
    private fun evaluateGate(pending: Int) {
        val host = flow.observedServerName()
        if (host != null) {
            if (rules().domainBlocked(flow.app.packageName, host)) blockNow(BlockReason.DOMAIN_RULE) else openGate()
            return
        }
        val hs = flow.handshakeObservation()
        val undecidable = hs == null || hs.state != HandshakeState.IN_PROGRESS // not TLS, broken, or a hello with no SNI
        if (undecidable || queuedBytes.get() + pending > MAX_GATED_BYTES) openGate()
    }

    private fun blockNow(reason: BlockReason) {
        flow.markBlocked(reason)
        abort()
    }

    /** Applies the current rules to a connection that is already running. */
    fun enforce() {
        lock.withLock {
            if (state == State.CLOSED) return
            val r = rules()
            val pkg = flow.app.packageName
            if (r.appBlocked(pkg)) return blockNow(BlockReason.APP_RULE)
            val host = flow.observedServerName() ?: return
            if (r.domainBlocked(pkg, host)) blockNow(BlockReason.DOMAIN_RULE)
        }
    }

    private fun drainUp() {
        val s = socket ?: return
        while (true) {
            val item = synchronized(upLock) {
                val next = if (gated) null else upQueue.removeFirstOrNull()
                if (next == null) draining = false
                next
            } ?: return
            try {
                if (item === UP_FIN) {
                    s.shutdownOutput()
                } else {
                    s.getOutputStream().write(item)
                    queuedBytes.addAndGet(-item.size)
                    if (windowShrunk && queuedBytes.get() < WINDOW_REOPEN_BELOW) {
                        lock.withLock { if (state != State.CLOSED) sendAckLocked() }
                    }
                }
            } catch (e: IOException) {
                abort()
                return
            }
        }
    }

    private fun pumpDownstream(s: Socket) {
        try {
            val input = s.getInputStream()
            val buf = ByteArray(MSS)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                flow.observeServerBytes(buf, 0, n)
                if (!sendDownstream(buf, n)) return
            }
            lock.withLock {
                if (state == State.ESTABLISHED && !serverFin) {
                    emit(PacketBuilder.tcp(serverIp, serverPort, clientIp, clientPort, sndNxt, rcvNxt, TcpSegment.FIN or TcpSegment.ACK, rcvWindow()))
                    sndNxt = seqAdd(sndNxt, 1)
                    serverFin = true
                    maybeFinishLocked()
                }
            }
        } catch (e: IOException) {
            abort()
        }
    }

    /** Sends [n] bytes to the app, never exceeding its receive window. */
    private fun sendDownstream(buf: ByteArray, n: Int): Boolean {
        var off = 0
        lock.withLock {
            while (off < n) {
                if (state == State.CLOSED) return false
                val available = sndWnd - seqDiff(sndNxt, sndUna)
                if (available <= 0) {
                    windowOpened.await(1, TimeUnit.SECONDS)
                    continue
                }
                val chunk = min(n - off, available)
                emit(PacketBuilder.tcp(serverIp, serverPort, clientIp, clientPort, sndNxt, rcvNxt, TcpSegment.PSH or TcpSegment.ACK, rcvWindow(), buf, off, chunk))
                sndNxt = seqAdd(sndNxt, chunk)
                off += chunk
                lastActivityMs = clock()
            }
        }
        return true
    }

    private fun rcvWindow(): Int {
        val w = (MAX_WINDOW - queuedBytes.get()).coerceIn(0, MAX_WINDOW)
        windowShrunk = w < WINDOW_REOPEN_BELOW
        return w
    }

    private fun emit(packet: ByteArray) {
        flow.recordDown(packet.size)
        tun.write(packet)
    }

    private fun sendSynAckLocked() {
        emit(PacketBuilder.tcp(serverIp, serverPort, clientIp, clientPort, sndIsn, rcvNxt, TcpSegment.SYN or TcpSegment.ACK, rcvWindow(), mss = MSS))
        sndNxt = seqAdd(sndIsn, 1)
    }

    private fun resendSynAckLocked() {
        emit(PacketBuilder.tcp(serverIp, serverPort, clientIp, clientPort, sndIsn, rcvNxt, TcpSegment.SYN or TcpSegment.ACK, rcvWindow(), mss = MSS))
    }

    private fun sendAckLocked() {
        emit(PacketBuilder.tcp(serverIp, serverPort, clientIp, clientPort, sndNxt, rcvNxt, TcpSegment.ACK, rcvWindow()))
    }

    private fun sendRstLocked() {
        emit(PacketBuilder.tcp(serverIp, serverPort, clientIp, clientPort, sndNxt, rcvNxt, TcpSegment.RST or TcpSegment.ACK, 0))
    }

    private fun maybeFinishLocked() {
        if (clientFin && serverFin && sndUna == sndNxt) closeLocked()
    }

    private fun closeLocked() {
        if (state == State.CLOSED) return
        state = State.CLOSED
        runCatching { socket?.close() }
        windowOpened.signalAll()
        onClosed(this)
    }

    /** Resets the app's connection (if still open) and tears the session down. */
    fun abort() {
        lock.withLock {
            if (state == State.CLOSED) return
            sendRstLocked()
            closeLocked()
        }
    }

    /** Tears down without telling the app, for when the TUN itself is going away. */
    fun shutdown() = lock.withLock { closeLocked() }

    fun expireIfIdle(now: Long) {
        val limit = when {
            state == State.CONNECTING -> CONNECT_TIMEOUT_MS + 5_000L
            clientFin || serverFin -> CLOSING_IDLE_MS
            else -> ESTABLISHED_IDLE_MS
        }
        if (now - lastActivityMs > limit) abort()
    }

    companion object {
        const val MSS = 1400
        private const val MAX_WINDOW = 65535
        private const val WINDOW_REOPEN_BELOW = 16384
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val MAX_GATED_BYTES = 32 * 1024
        private const val CLOSING_IDLE_MS = 60_000L
        private const val ESTABLISHED_IDLE_MS = 60 * 60_000L
        private val UP_FIN = ByteArray(0)
    }
}
