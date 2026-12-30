package app.privacyscope

import android.os.Bundle
import app.privacyscope.capture.CaptureState
import app.privacyscope.capture.standDownIfForceStopped
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import app.privacyscope.ui.PrivacyScopeApp
import app.privacyscope.ui.theme.PrivacyScopeTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        // A capture whose process died and was not restarted: record the gap and say so on the
        // Capture screen. A force-stop is the user's own stop: recorded as such, not reported.
        val app = application as PrivacyScopeApplication
        app.storage.execute {
            if (CaptureState.running.value || standDownIfForceStopped(this, app)) return@execute
            app.journal.reconcile()?.let { CaptureState.interruptedAtMs.value = it.endedAtMs }
        }
        setContent {
            PrivacyScopeTheme {
                PrivacyScopeApp()
            }
        }
    }
}
