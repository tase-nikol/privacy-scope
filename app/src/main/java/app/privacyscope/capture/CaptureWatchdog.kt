package app.privacyscope.capture

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.net.VpnService
import android.os.Build
import android.util.Log
import app.privacyscope.PrivacyScopeApplication
import app.privacyscope.data.CaptureEventType

/**
 * Whether capture should be running: set when capture starts, cleared when the user stops it, when
 * another VPN takes over or when consent is gone. Kept in app-private SharedPreferences.
 */
class CaptureWanted(context: Context) {
    private val prefs = context.getSharedPreferences("capture_watchdog", Context.MODE_PRIVATE)
    var wanted: Boolean
        get() = prefs.getBoolean("wanted", false)
        set(v) {
            prefs.edit().putBoolean("wanted", v).putLong("since", if (v) System.currentTimeMillis() else 0L).commit()
        }

    /** When capture was last wanted (its last start), or 0. */
    val sinceMs: Long get() = prefs.getLong("since", 0L)
}

/**
 * When the user force-stopped the app since capture was last started (Android 11+ keeps the exit
 * reasons). A force-stop is the user saying stop: the watchdog must not undo it. Null if none,
 * or on Android 10 and older, where a force-stop also keeps the job from running until the app
 * is opened again.
 */
fun forceStoppedAt(context: Context, sinceMs: Long): Long? {
    if (Build.VERSION.SDK_INT < 30 || sinceMs == 0L) return null
    val am = context.getSystemService(ActivityManager::class.java)
    return am.getHistoricalProcessExitReasons(null, 0, 0)
        .filter { it.reason == ApplicationExitInfo.REASON_USER_REQUESTED && it.timestamp >= sinceMs }
        .maxOfOrNull { it.timestamp }
}

/**
 * After a force-stop: stand down (wanted off, job cancelled) and record the end of capture as the
 * user's STOP at the exit time. True if the app had been force-stopped since capture last started.
 */
fun standDownIfForceStopped(context: Context, app: PrivacyScopeApplication): Boolean {
    val wanted = CaptureWanted(context)
    val at = forceStoppedAt(context, wanted.sinceMs) ?: return false
    wanted.wanted = false
    CaptureWatchdogJob.cancel(context)
    app.journal.forceStopped(at)
    return true
}

/** What the 15-minute check should do. Pure, for tests. */
enum class WatchdogAction { NOTHING, RESTART, GIVE_UP }

object WatchdogDecision {
    fun decide(wanted: Boolean, running: Boolean, consentValid: Boolean): WatchdogAction = when {
        !wanted || running -> WatchdogAction.NOTHING
        consentValid -> WatchdogAction.RESTART
        else -> WatchdogAction.GIVE_UP // another VPN or withdrawn permission: never take it back
    }
}

/**
 * Every 15 minutes (the shortest period JobScheduler allows), restarts capture if it should be
 * running, is not, and VPN consent is still ours. Covers process deaths that Android does not
 * restart (see docs/test-plan-vpn-resilience.md, "Sticky restart race"). Persisted across reboots.
 */
class CaptureWatchdogJob : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        val app = application as PrivacyScopeApplication
        app.storage.execute {
            try {
                check(app)
            } catch (e: RuntimeException) {
                Log.w(TAG, "watchdog check failed", e)
            } finally {
                jobFinished(params, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters) = false

    private fun check(app: PrivacyScopeApplication) {
        if (!CaptureState.running.value && standDownIfForceStopped(this, app)) {
            Log.i(TAG, "watchdog: force-stopped by the user, standing down")
            return
        }
        val wanted = CaptureWanted(this)
        val action = WatchdogDecision.decide(
            wanted = wanted.wanted,
            running = CaptureState.running.value,
            consentValid = VpnService.prepare(this) == null,
        )
        Log.i(TAG, "watchdog: $action")
        when (action) {
            WatchdogAction.NOTHING -> Unit
            WatchdogAction.RESTART -> try {
                PrivacyVpnService.startFromBackground(this)
            } catch (e: RuntimeException) { // background start not allowed on this device or version
                app.journal.notStarted(CaptureEventType.RESTART_BLOCKED, "watchdog: ${e.javaClass.simpleName}")
                    ?.let { CaptureNotifications.interrupted(this, it, resumed = false) }
            }
            WatchdogAction.GIVE_UP -> {
                wanted.wanted = false
                app.journal.notStarted(CaptureEventType.RESTART_BLOCKED, "watchdog: no consent")
                    ?.let { CaptureNotifications.interrupted(this, it, resumed = false) }
                cancel(this)
            }
        }
    }

    companion object {
        private const val TAG = "PrivacyWatchdog"
        const val JOB_ID = 4201
        private const val PERIOD_MS = 15L * 60 * 1000

        fun schedule(context: Context) {
            val js = context.getSystemService(JobScheduler::class.java)
            if (js.getPendingJob(JOB_ID) != null) return
            js.schedule(
                JobInfo.Builder(JOB_ID, ComponentName(context, CaptureWatchdogJob::class.java))
                    .setPeriodic(PERIOD_MS)
                    .setPersisted(true)
                    .build(),
            )
        }

        fun cancel(context: Context) = context.getSystemService(JobScheduler::class.java).cancel(JOB_ID)
    }
}
