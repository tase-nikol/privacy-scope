package app.privacyscope

import android.os.Bundle
import app.privacyscope.capture.CaptureState
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import app.privacyscope.ui.PrivacyScopeApp
import app.privacyscope.ui.theme.PrivacyScopeTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // A capture whose process died and was not restarted: record the gap and say so on the Capture screen.
        val app = application as PrivacyScopeApplication
        app.storage.execute {
            app.journal.reconcile()?.let { CaptureState.interruptedAtMs.value = it.endedAtMs }
        }
        setContent {
            PrivacyScopeTheme {
                PrivacyScopeApp()
            }
        }
    }
}
