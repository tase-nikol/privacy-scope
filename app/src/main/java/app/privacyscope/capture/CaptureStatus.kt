package app.privacyscope.capture

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import app.privacyscope.MainActivity
import app.privacyscope.data.CaptureEventDao
import app.privacyscope.data.CaptureEventEntity
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/** Journal state in app-private SharedPreferences; events in the app's database. Blocking: not on the main thread. */
class PrefsJournalStore(context: Context, private val events: CaptureEventDao) : JournalStore {
    private val prefs = context.getSharedPreferences("capture_journal", Context.MODE_PRIVATE)

    override var runningSince: Long?
        get() = prefs.getLong(KEY_RUNNING, 0L).takeIf { it != 0L }
        set(v) {
            prefs.edit().putLong(KEY_RUNNING, v ?: 0L).commit() // commit: must survive an immediate kill
        }

    override var lastAliveMs: Long
        get() = prefs.getLong(KEY_ALIVE, 0L)
        set(v) {
            prefs.edit().putLong(KEY_ALIVE, v).commit()
        }

    override fun insert(event: CaptureEventEntity) = events.insert(event)

    private companion object {
        const val KEY_RUNNING = "running_since"
        const val KEY_ALIVE = "last_alive_ms"
    }
}

/** Tells the user when capture stopped without being asked to. No hosts or apps in the text. */
object CaptureNotifications {
    private const val CHANNEL = "capture_status"
    private const val ID_STATUS = 1
    private val time = DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneId.systemDefault())

    fun interrupted(context: Context, gap: Interruption, resumed: Boolean) {
        val from = time.format(Instant.ofEpochMilli(gap.endedAtMs))
        if (resumed) {
            post(context, "Capture was interrupted", "Capture stopped unexpectedly at $from and has resumed. Connections in between were not recorded.")
        } else {
            post(context, "Capture stopped", "Capture stopped unexpectedly at $from. Open PrivacyScope to start it again.")
        }
    }

    fun restartBlocked(context: Context) = post(
        context,
        "Capture could not restart",
        "VPN permission is no longer granted to PrivacyScope (another VPN may be active). Open the app to start capture again.",
    )

    fun revoked(context: Context) = post(
        context,
        "Capture stopped",
        "Another VPN took over or VPN permission was withdrawn. Open PrivacyScope to start capture again.",
    )

    private fun post(context: Context, title: String, text: String) {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val nm = NotificationManagerCompat.from(context)
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL, "Capture status", NotificationManager.IMPORTANCE_DEFAULT).apply {
                    description = "Tells you when capture stops without you stopping it"
                },
            )
        }
        val open = PendingIntent.getActivity(
            context, 0,
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notification = NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_notify_error)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(open)
            .setAutoCancel(true)
            .build()
        try {
            nm.notify(ID_STATUS, notification)
        } catch (e: SecurityException) {
            // permission withdrawn between the check and the call
        }
    }
}
