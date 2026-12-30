package app.privacyscope.capture

import app.privacyscope.blocking.BlockReason
import app.privacyscope.quic.QuicHandshakeTracker
import app.privacyscope.tls.EchKind
import app.privacyscope.tls.HandshakeObservation
import app.privacyscope.tls.TlsHandshakeTracker
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/** Who owns a flow. [uid] is -1 when the owner could not be determined. */
data class AppIdentity(val uid: Int, val packageName: String?) {
    companion object {
        val UNKNOWN = AppIdentity(-1, null)
    }
}

/** The client side is always the TUN address, so [srcIp]/[srcPort] identify the app's socket. */
data class FlowKey(val protocol: Int, val srcIp: Int, val srcPort: Int, val dstIp: Int, val dstPort: Int)

/** Immutable copy of a flow's state. Metadata only: no payload is ever kept. */
data class FlowSnapshot(
    val key: FlowKey,
    val uid: Int,
    val packageName: String?,
    val startedAtMs: Long,
    val lastSeenMs: Long,
    val closedAtMs: Long?,
    val bytesUp: Long,
    val bytesDown: Long,
    val packetsUp: Long,
    val packetsDown: Long,
    /** What the cleartext handshake revealed. Null for UDP flows and for TCP flows whose tracking failed. */
    val handshake: HandshakeObservation? = null,
    /** Set if a rule stopped this flow. */
    val blocked: BlockReason? = null,
    /** The name the app resolved for [FlowKey.dstIp], if it was seen in DNS. Used when there is no SNI. */
    val dnsName: String? = null,
    /** Real ECH or GREASE, when a ClientHello was seen. Null when there is no ClientHello. */
    val echKind: EchKind? = null,
) {
    val isActive: Boolean get() = closedAtMs == null
}

class Flow internal constructor(
    val key: FlowKey,
    val startedAtMs: Long,
    app: AppIdentity,
    private val clock: () -> Long,
) {
    @Volatile var app: AppIdentity = app
        internal set
    @Volatile var lastSeenMs: Long = startedAtMs
        private set
    @Volatile private var closedAtMs: Long = 0
    @Volatile private var closed = false
    internal var identityAttempts = 0

    /** Follows the TLS handshake of a TCP flow. Dropped if it ever throws, so the relay is never affected. */
    @Volatile internal var tls: TlsHandshakeTracker? =
        if (key.protocol == Protocol.TCP) TlsHandshakeTracker() else null

    internal fun observeClientBytes(buf: ByteArray, off: Int, len: Int) {
        val t = tls ?: return
        if (t.isFinished()) return
        try {
            t.onClientBytes(buf, off, len)
            if (t.isFinished()) freeze(t.observation())
        } catch (e: RuntimeException) {
            tls = null
        }
    }

    internal fun observeServerBytes(buf: ByteArray, off: Int, len: Int) {
        val t = tls ?: return
        if (t.isFinished()) return
        try {
            t.onServerBytes(buf, off, len)
            if (t.isFinished()) freeze(t.observation())
        } catch (e: RuntimeException) {
            tls = null
        }
    }

    /** Follows a QUIC handshake on a UDP flow. Created lazily, only once a datagram looks like a client Initial. */
    @Volatile private var quic: QuicHandshakeTracker? = null
    @Volatile private var quicFailed = false

    internal fun observeQuicClient(buf: ByteArray, off: Int, len: Int) {
        if (key.protocol != Protocol.UDP || quicFailed) return
        val t = quic ?: run {
            if (!QuicHandshakeTracker.startsClientHandshake(buf, off, len)) return
            QuicHandshakeTracker().also { quic = it }
        }
        if (t.isFinished()) return
        try {
            t.onClientDatagram(buf, off, len)
            if (t.isFinished()) freeze(t.observation())
        } catch (e: RuntimeException) {
            quic = null
            quicFailed = true
        }
    }

    internal fun observeQuicServer(buf: ByteArray, off: Int, len: Int) {
        val t = quic ?: return
        if (t.isFinished()) return
        try {
            t.onServerDatagram(buf, off, len)
            if (t.isFinished()) freeze(t.observation())
        } catch (e: RuntimeException) {
            quic = null
            quicFailed = true
        }
    }

    @Volatile var blocked: BlockReason? = null
        private set

    /** Records why the flow was stopped. The first reason sticks. */
    internal fun markBlocked(reason: BlockReason) {
        synchronized(this) { if (blocked == null) blocked = reason }
    }

    /** The finished handshake. Once set, the trackers and the raw hello bytes they buffered are dropped. */
    @Volatile private var finished: HandshakeObservation? = null

    /** Keeps only the parsed result, so raw hellos (random, session id, key shares) do not stay in memory. */
    private fun freeze(obs: HandshakeObservation) {
        finished = obs
        tls = null
        quic = null
        quicFailed = true // a later datagram must not start a new tracker
    }

    /** The current handshake view, for TCP (TLS) or UDP (QUIC). */
    internal fun handshakeObservation(): HandshakeObservation? =
        finished ?: tls?.observation() ?: quic?.observation()

    /** The SNI seen so far, or null while the ClientHello is incomplete or has none. */
    internal fun observedServerName(): String? = handshakeObservation()?.clientHello?.serverName

    internal fun closeHandshakeTracking() {
        val t = tls
        val q = quic
        t?.onConnectionClosed() // an unfinished handshake is now truncated
        q?.onConnectionClosed()
        (t?.observation() ?: q?.observation())?.let(::freeze)
    }

    private val bytesUp = AtomicLong()
    private val bytesDown = AtomicLong()
    private val packetsUp = AtomicLong()
    private val packetsDown = AtomicLong()

    fun recordUp(bytes: Int) {
        bytesUp.addAndGet(bytes.toLong())
        packetsUp.incrementAndGet()
        lastSeenMs = clock()
    }

    fun recordDown(bytes: Int) {
        bytesDown.addAndGet(bytes.toLong())
        packetsDown.incrementAndGet()
        lastSeenMs = clock()
    }

    /** Returns true only for the call that closed it. */
    internal fun markClosed(): Boolean = synchronized(this) {
        if (closed) {
            false
        } else {
            closedAtMs = clock()
            closed = true
            true
        }
    }

    fun snapshot(dnsName: String? = null, echKind: (HandshakeObservation) -> EchKind? = { null }): FlowSnapshot {
        val hs = handshakeObservation()
        return FlowSnapshot(
            key = key,
            uid = app.uid,
            packageName = app.packageName,
            startedAtMs = startedAtMs,
            lastSeenMs = lastSeenMs,
            closedAtMs = if (closed) closedAtMs else null,
            bytesUp = bytesUp.get(),
            bytesDown = bytesDown.get(),
            packetsUp = packetsUp.get(),
            packetsDown = packetsDown.get(),
            handshake = hs,
            blocked = blocked,
            dnsName = dnsName,
            echKind = hs?.let(echKind),
        )
    }
}

/**
 * Tracks flows with their owning app. Active flows are kept live; the most recent
 * [maxCompleted] finished flows are kept as snapshots.
 */
class FlowTable(
    private val clock: () -> Long = System::currentTimeMillis,
    private val identify: (FlowKey) -> AppIdentity,
    private val maxCompleted: Int = 2000,
) {
    private val active = ConcurrentHashMap<FlowKey, Flow>()
    private val completed = ArrayDeque<FlowSnapshot>()

    /** Names apps resolved, filled by the engine from the DNS it relays. */
    val dns = DnsLog(clock)

    fun getOrCreate(key: FlowKey): Flow =
        active[key] ?: active.computeIfAbsent(key) { Flow(key, clock(), identify(key), clock) }

    /** Owner lookup can miss right after a socket is created; retry a few times. */
    fun retryIdentity(flow: Flow) {
        if (flow.app.uid >= 0 || flow.identityAttempts >= MAX_IDENTITY_ATTEMPTS) return
        flow.identityAttempts++
        flow.app = identify(flow.key)
    }

    fun close(flow: Flow) {
        if (!flow.markClosed()) return
        flow.closeHandshakeTracking()
        active.remove(flow.key, flow)
        // DNS lookups are tracked in [dns]; a flow per query would push real connections out of the list.
        if (flow.key.protocol == Protocol.UDP && flow.key.dstPort == DNS_PORT) return
        synchronized(completed) {
            completed.addLast(snapshotOf(flow))
            while (completed.size > maxCompleted) completed.removeFirst()
        }
    }

    /** Stops a flow because of a rule. It stays in the list so the attempt is visible. */
    fun block(flow: Flow, reason: BlockReason) {
        flow.markBlocked(reason)
        close(flow)
    }

    /** Forgets a flow without listing it (used for refused DNS lookups). */
    fun discard(flow: Flow) {
        if (flow.markClosed()) active.remove(flow.key, flow)
    }

    private fun snapshotOf(flow: Flow): FlowSnapshot =
        flow.snapshot(dns.nameFor(flow.app.uid, flow.key.dstIp)) { hs ->
            hs.clientHello?.let { dns.echKind(it.serverName, it.hasEch) }
        }

    fun snapshots(): List<FlowSnapshot> {
        val done = synchronized(completed) { completed.toList() }
        return done + active.values.map(::snapshotOf)
    }

    fun summarizeByApp(): List<AppFlowSummary> = snapshots().summarizeByApp()

    private companion object {
        const val MAX_IDENTITY_ATTEMPTS = 3
        const val DNS_PORT = 53
    }
}

data class AppFlowSummary(
    val uid: Int,
    val packageName: String?,
    val flows: Int,
    val activeFlows: Int,
    val destinations: Int,
    val bytesUp: Long,
    val bytesDown: Long,
    val blockedFlows: Int = 0,
)

fun List<FlowSnapshot>.summarizeByApp(): List<AppFlowSummary> =
    groupBy { it.uid }
        .map { (uid, flows) ->
            AppFlowSummary(
                uid = uid,
                packageName = flows.firstNotNullOfOrNull { it.packageName },
                flows = flows.size,
                activeFlows = flows.count { it.isActive },
                destinations = flows.map { it.key.dstIp }.toSet().size,
                bytesUp = flows.sumOf { it.bytesUp },
                bytesDown = flows.sumOf { it.bytesDown },
                blockedFlows = flows.count { it.blocked != null },
            )
        }
        .sortedByDescending { it.bytesUp + it.bytesDown }
