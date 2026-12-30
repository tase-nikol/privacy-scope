package app.privacyscope.capture

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.ServiceCompat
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
     * otherwise the attempt is recorded and the user is told. Android does not always honour
     * START_STICKY (see docs/test-plan-vpn-resilience.md), so [CaptureWatchdogJob] checks every 15
     * minutes as well.
     */
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopCapture(CaptureEventType.STOP, "user")
            return START_STICKY
        }
        goForeground() // first: a start through startForegroundService must reach this within seconds
        when (intent?.action) {
            ACTION_START -> startCapture("user")
            ACTION_WATCHDOG -> startCapture(intent.getStringExtra(EXTRA_STARTED_BY) ?: "watchdog")
            SERVICE_INTERFACE -> startCapture("always_on") // the system starts always-on VPNs with this action
            else -> startCapture("restart") // null intent: sticky restart after the process died
        }
        return START_STICKY
    }

    /** Shows the ongoing low-priority notification. Capture still runs if Android refuses it. */
    private fun goForeground() {
        try {
            ServiceCompat.startForeground(
                this,
                CaptureNotifications.ID_RUNNING,
                CaptureNotifications.running(this),
                if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED else 0,
            )
        } catch (e: RuntimeException) { // e.g. ForegroundServiceStartNotAllowedException from the background
            Log.w(TAG, "could not show the capture notification", e)
        }
    }

    private fun leaveForeground() = ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)

    /** Whether capture should come back by itself, and the 15-minute check that brings it back. */
    private fun setWanted(wanted: Boolean) {
        if (wanted) CaptureWatchdogJob.schedule(this) else CaptureWatchdogJob.cancel(this)
        app.storage.execute { CaptureWanted(this).wanted = wanted }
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
        setWanted(true)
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
        // No consent: another VPN or a withdrawn permission. Never try to take it back.
        if (type == CaptureEventType.RESTART_BLOCKED) setWanted(false)
        app.storage.execute {
            val gap = app.journal.notStarted(type, startedBy)
            when {
                gap != null -> CaptureNotifications.interrupted(this, gap, resumed = false)
                startedBy != "user" -> notify()
            }
        }
        leaveForeground()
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
        // The user stopped it, or another VPN took over: stay stopped. Otherwise (the system tore
        // the service down) the sticky restart or the 15-minute check brings capture back.
        if (type == CaptureEventType.STOP || type == CaptureEventType.REVOKED) setWanted(false)
        leaveForeground()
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
        const val ACTION_WATCHDOG = "app.privacyscope.action.WATCHDOG_START"
        private const val EXTRA_STARTED_BY = "started_by"

        fun start(context: Context) {
            context.startService(Intent(context, PrivacyVpnService::class.java).setAction(ACTION_START))
        }

        /**
         * From [CaptureWatchdogJob] or [UpdateReceiver]; [startedBy] is the START event's detail.
         * Throws if Android does not let the app start it from the background.
         */
        fun startFromBackground(context: Context, startedBy: String = "watchdog") {
            val intent = Intent(context, PrivacyVpnService::class.java).setAction(ACTION_WATCHDOG)
                .putExtra(EXTRA_STARTED_BY, startedBy)
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent) else context.startService(intent)
        }

        fun stop(context: Context) {
            context.startService(Intent(context, PrivacyVpnService::class.java).setAction(ACTION_STOP))
        }
    }
}
