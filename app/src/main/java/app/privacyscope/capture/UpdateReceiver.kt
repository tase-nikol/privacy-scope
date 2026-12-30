package app.privacyscope.capture

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import app.privacyscope.PrivacyScopeApplication

/**
 * Installing an update stops the app, and with it checking. App stores update apps without asking,
 * so without this checking would stay off until the 15-minute watchdog noticed. Restarts at once if
 * checking was on and VPN consent is still ours; the journal records the gap as for any interruption.
 */
class UpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val app = context.applicationContext as PrivacyScopeApplication
        val pending = goAsync()
        app.storage.execute {
            try {
                val action = WatchdogDecision.decide(
                    wanted = CaptureWanted(context).wanted,
                    running = CaptureState.running.value,
                    consentValid = VpnService.prepare(context) == null,
                )
                Log.i("PrivacyUpdate", "after update: $action")
                if (action == WatchdogAction.RESTART) PrivacyVpnService.startFromBackground(context, "after_update")
                // GIVE_UP and NOTHING: leave it to the watchdog, which records and tells the user.
            } catch (e: RuntimeException) {
                Log.w("PrivacyUpdate", "could not restart after the update", e)
            } finally {
                pending.finish()
            }
        }
    }
}
