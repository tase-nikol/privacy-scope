package app.privacyscope.ui

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import app.privacyscope.capture.CaptureState
import app.privacyscope.capture.PrivacyVpnService

/**
 * Starts capture the way a person expects: asks for notifications once (Android 13+; used only for
 * the "running" and "stopped unexpectedly" notices), then for VPN consent if needed. [onDone] gets
 * true if capture was started, false if the user said no to the VPN.
 */
@Composable
fun rememberCaptureStarter(onDone: (Boolean) -> Unit = {}): () -> Unit {
    val context = LocalContext.current
    val done by rememberUpdatedState(onDone)

    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val ok = result.resultCode == Activity.RESULT_OK
        if (ok) PrivacyVpnService.start(context)
        done(ok)
    }

    fun startCapture() {
        CaptureState.interruptedAtMs.value = null
        val intent = VpnService.prepare(context)
        if (intent == null) {
            PrivacyVpnService.start(context)
            done(true)
        } else {
            consent.launch(intent)
        }
    }

    // Whatever the answer, go on: notifications are optional.
    val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { startCapture() }

    return {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            startCapture()
        }
    }
}
