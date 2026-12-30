package app.privacyscope.capture

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import app.privacyscope.PrivacyScopeApplication
import app.privacyscope.data.CaptureEventType
import app.privacyscope.readiness.ReadinessAnalyzer
import app.privacyscope.trackers.DomainAnalyzer
import app.privacyscope.trackers.SeedDestinationClassifier
import app.privacyscope.trackers.SeedTrackers
import app.privacyscope.trackers.TrackerAwareClassifier
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Socket
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/**
 * Local VPN that routes all IPv4 traffic through [VpnEngine] to see which app talks to what.
 * Traffic is relayed untouched: nothing is decrypted, and nothing leaves the device except the
 * apps' own connections. Per-app and per-domain block rules are applied in the relay.
 */
class PrivacyVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var engine: VpnEngine? = null
    private var flowTable: FlowTable? = null
    private var readThread: Thread? = null
    private var workers: ExecutorService? = null
    private var scheduler: ScheduledExecutorService? = null
    private var recorder: HandshakeRecorder? = null
    private var running = false

    private val app get() = application as PrivacyScopeApplication

    /**
     * START_STICKY: if the process dies, Android starts the service again with a null intent.
     * Capture then resumes only while VPN consent is still ours ([VpnService.prepare] returns null);
     * otherwise the attempt is recorded and the user is told.
     */
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> stopCapture(CaptureEventType.STOP, "user")
            ACTION_START -> startCapture("user")
            SERVICE_INTERFACE -> startCapture("always_on") // the system starts always-on VPNs with this action
            else -> startCapture("restart") // null intent: sticky restart after the process died
        }
        return START_STICKY
    }

    @Synchronized
    private fun startCapture(startedBy: String) {
        if (running) return
        if (prepare(this) != null) {
            refuseStart(CaptureEventType.RESTART_BLOCKED, startedBy, notify = { CaptureNotifications.restartBlocked(this) })
            return
        }
        val pfd = try {
            establishTun()
        } catch (e: RuntimeException) {
            Log.w(TAG, "could not establish the VPN interface", e)
            null
        }
        if (pfd == null) {
            refuseStart(CaptureEventType.ESTABLISH_FAILED, startedBy, notify = { CaptureNotifications.restartBlocked(this) })
            return
        }
        tun = pfd

        val resolver = UidResolver(this)
        val flows = FlowTable(identify = resolver::identify)
        flowTable = flows
        val ruleStore = (application as PrivacyScopeApplication).ruleStore
        val pool = Executors.newCachedThreadPool()
        val out = FileOutputStream(pfd.fileDescriptor)
        val eng = VpnEngine(
            tun = { packet ->
                synchronized(out) {
                    try {
                        out.write(packet)
                    } catch (e: IOException) {
                        // TUN closed during shutdown
                    }
                }
            },
            protector = object : SocketProtector {
                override fun protect(socket: Socket) = this@PrivacyVpnService.protect(socket).also {
                    if (!it) Log.w(TAG, "protect(Socket) failed")
                }
                override fun protect(socket: DatagramSocket) = this@PrivacyVpnService.protect(socket).also {
                    if (!it) Log.w(TAG, "protect(DatagramSocket) failed")
                }
            },
            flows = flows,
            executor = pool,
            rules = { ruleStore.rules.value },
        )
        engine = eng
        workers = pool

        val trackers = SeedTrackers.load()
        val analyzer = ReadinessAnalyzer(TrackerAwareClassifier(trackers, SeedDestinationClassifier()))
        val domainAnalyzer = DomainAnalyzer(trackers)
        val storage = app.storage
        val handshakes = app.database.handshakeDao()
        val recorder = HandshakeRecorder(analyzer) { batch -> storage.execute { handshakes.insertAll(batch) } }
        this.recorder = recorder
        val ticker = Executors.newSingleThreadScheduledExecutor()
        var ticks = 0
        ticker.scheduleWithFixedDelay({
            try {
                ticks++
                if (ticks % SWEEP_EVERY_TICKS == 0) eng.sweep()
                if (ticks % HEARTBEAT_EVERY_TICKS == 0) storage.execute { app.journal.heartbeat() }
                if (ticks % PURGE_EVERY_TICKS == 0) storage.execute { app.purgeExpired() }
                eng.enforceRules() // picks up rules changed since the last tick, and apps whose package is now known
                val snapshots = flows.snapshots()
                synchronized(recorder) { recorder.record(snapshots) }
                CaptureState.domains.value = domainAnalyzer.byApp(snapshots, flows.dns.namesByUid(), flows.dns::packageOf)
                CaptureState.flows.value = snapshots
                CaptureState.apps.value = snapshots.summarizeByApp()
                CaptureState.readiness.value = analyzer.byApp(snapshots)
                CaptureState.unsupportedPackets.value = eng.unsupportedPackets
            } catch (e: RuntimeException) {
                Log.w(TAG, "tick failed", e) // an exception would cancel the schedule
            }
        }, 1, 1, TimeUnit.SECONDS)
        scheduler = ticker

        CaptureState.apps.value = emptyList()
        CaptureState.readiness.value = emptyList()
        CaptureState.domains.value = emptyList()
        CaptureState.flows.value = emptyList()
        CaptureState.running.value = true
        running = true
        storage.execute {
            val gap = app.journal.started(startedBy)
            if (gap != null) CaptureNotifications.interrupted(this, gap, resumed = true)
        }

        readThread = Thread({ readLoop(pfd, eng) }, "privacyscope-tun").also { it.start() }
    }

    private fun establishTun(): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("PrivacyScope")
            .setMtu(VpnConfig.MTU)
            .addAddress(VpnConfig.CLIENT_ADDRESS, 32)
            .addRoute("0.0.0.0", 0) // IPv4 only: IPv6 is not routed here, so it is not captured
            .setBlocking(true)
        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            Log.w(TAG, "could not exclude own package", e)
        }
        // Keep the user's resolvers; their queries now pass through the TUN like any other UDP.
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        cm.getLinkProperties(cm.activeNetwork)?.dnsServers
            ?.filterIsInstance<Inet4Address>()
            ?.forEach { runCatching { builder.addDnsServer(it) } }
        return builder.establish()
    }

    private fun readLoop(pfd: ParcelFileDescriptor, eng: VpnEngine) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buf = ByteArray(32767)
        try {
            while (!Thread.currentThread().isInterrupted) {
                val n = input.read(buf)
                if (n < 0) break
                if (n == 0) continue
                try {
                    eng.onPacket(buf, n)
                } catch (e: RuntimeException) {
                    Log.w(TAG, "dropped a packet that failed to process", e)
                }
            }
        } catch (e: IOException) {
            // TUN closed
        }
    }

    /** Records why an automatic or user start did not happen, and tells the user unless they started it. */
    private fun refuseStart(type: CaptureEventType, startedBy: String, notify: () -> Unit) {
        app.storage.execute {
            val gap = app.journal.notStarted(type, startedBy)
            when {
                gap != null -> CaptureNotifications.interrupted(this, gap, resumed = false)
                startedBy != "user" -> notify()
            }
        }
        stopSelf()
    }

    @Synchronized
    private fun stopCapture(type: CaptureEventType, detail: String) {
        if (running) {
            running = false
            scheduler?.shutdownNow()
            readThread?.interrupt()
            runCatching { tun?.close() }
            engine?.shutdown()
            flowTable?.let { table ->
                val last = table.snapshots()
                CaptureState.flows.value = last // flows that closed after the last tick
                recorder?.let { synchronized(it) { it.record(last, final = true) } }
            }
            workers?.shutdownNow()
            CaptureState.running.value = false
            app.storage.execute { app.journal.ended(type, detail) }
        }
        tun = null
        engine = null
        flowTable = null
        recorder = null
        stopSelf()
    }

    override fun onRevoke() {
        val wasRunning = running
        stopCapture(CaptureEventType.REVOKED, "")
        if (wasRunning) CaptureNotifications.revoked(this)
        super.onRevoke()
    }

    override fun onDestroy() {
        // Reached without a stop only if the system tore the service down; a sticky restart follows.
        stopCapture(CaptureEventType.UNEXPECTED_END, "service_destroyed")
        super.onDestroy()
    }

    companion object {
        private const val TAG = "PrivacyVpn"
        private const val SWEEP_EVERY_TICKS = 10
        private const val HEARTBEAT_EVERY_TICKS = 30
        private const val PURGE_EVERY_TICKS = 3600
        const val ACTION_START = "app.privacyscope.action.START_CAPTURE"
        const val ACTION_STOP = "app.privacyscope.action.STOP_CAPTURE"

        fun start(context: Context) {
            context.startService(Intent(context, PrivacyVpnService::class.java).setAction(ACTION_START))
        }

        fun stop(context: Context) {
            context.startService(Intent(context, PrivacyVpnService::class.java).setAction(ACTION_STOP))
        }
    }
}
