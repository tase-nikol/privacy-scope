package app.privacyscope.ui

import android.app.Activity
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import android.widget.Toast
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.provider.DocumentsContract
import androidx.compose.runtime.remember
import androidx.core.content.ContextCompat
import app.privacyscope.PrivacyScopeApplication
import app.privacyscope.export.StoreExport
import java.io.IOException
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.privacyscope.capture.AppFlowSummary
import app.privacyscope.capture.CaptureState
import app.privacyscope.capture.PrivacyVpnService

@Composable
fun CaptureScreen() {
    val context = LocalContext.current
    val running by CaptureState.running.collectAsStateWithLifecycle()
    val apps by CaptureState.apps.collectAsStateWithLifecycle()
    val unsupported by CaptureState.unsupportedPackets.collectAsStateWithLifecycle()

    val interruptedAt by CaptureState.interruptedAtMs.collectAsStateWithLifecycle()
    val app = context.applicationContext as PrivacyScopeApplication
    val stored by remember { app.database.handshakeDao().observeCount() }.collectAsStateWithLifecycle(0)

    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) PrivacyVpnService.start(context)
    }

    fun startCapture() {
        CaptureState.interruptedAtMs.value = null
        val intent = VpnService.prepare(context)
        if (intent == null) PrivacyVpnService.start(context) else consent.launch(intent)
    }

    // Asked once, when capture is first started: used only to say that capture stopped unexpectedly.
    val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { startCapture() }

    val export = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { tree ->
        if (tree == null) return@rememberLauncherForActivityResult
        val main = ContextCompat.getMainExecutor(context)
        app.storage.execute {
            val message = runCatching {
                val resolver = context.contentResolver
                val dir = DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
                StoreExport(app.database.handshakeDao(), app.database.captureEventDao())
                    .export(CaptureState.running.value) { name ->
                        val doc = DocumentsContract.createDocument(resolver, dir, "text/csv", name)
                            ?: throw IOException("could not create $name")
                        val stream = resolver.openOutputStream(doc) ?: throw IOException("could not open $name")
                        stream.bufferedWriter(Charsets.UTF_8)
                    }
            }.fold(
                { "Exported ${it.handshakes} handshakes and ${it.events} capture events, then deleted them from the app" },
                { "Export failed; nothing was deleted" },
            )
            main.execute { Toast.makeText(context, message, Toast.LENGTH_LONG).show() }
        }
    }

    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Capture", style = MaterialTheme.typography.headlineSmall)
        Text(
            "Routes this device's IPv4 traffic through a local VPN to show which app talks to which " +
                "destination. Traffic is not decrypted and nothing leaves your device.",
            style = MaterialTheme.typography.bodyMedium,
        )
        Button(onClick = {
            when {
                running -> PrivacyVpnService.stop(context)
                Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(
                    context, Manifest.permission.POST_NOTIFICATIONS,
                ) != PackageManager.PERMISSION_GRANTED -> notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                else -> startCapture()
            }
        }) { Text(if (running) "Stop capture" else "Start capture") }

        interruptedAt?.let {
            Text(
                "Capture stopped unexpectedly at ${clock.format(Instant.ofEpochMilli(it))}. Connections since then were not recorded.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
        }

        OutlinedButton(onClick = { export.launch(null) }) { Text("Export handshakes (CSV)") }
        Text(
            "$stored handshakes stored on this device. Export saves them, with the times capture ran, " +
                "as two CSV files in a folder you choose, then deletes them from the app. " +
                "Anything not exported is deleted after 30 days. Nothing is sent anywhere.",
            style = MaterialTheme.typography.bodySmall,
        )

        if (running && unsupported > 0) {
            Text("$unsupported packets not handled (non-TCP/UDP or fragmented)", style = MaterialTheme.typography.bodySmall)
        }

        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(apps, key = { it.uid }) { AppRow(it) }
        }
    }
}

@Composable
private fun AppRow(app: AppFlowSummary) {
    Column {
        Text(app.packageName ?: if (app.uid < 0) "Unknown app" else "uid ${app.uid}", style = MaterialTheme.typography.titleMedium)
        Text(
            "${app.flows} flows (${app.activeFlows} active) · ${app.destinations} destinations · " +
                "↑ ${formatBytes(app.bytesUp)}  ↓ ${formatBytes(app.bytesDown)}" +
                if (app.blockedFlows > 0) " · ${app.blockedFlows} blocked" else "",
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

private fun formatBytes(b: Long): String = when {
    b >= 1_000_000 -> "%.1f MB".format(b / 1_000_000.0)
    b >= 1_000 -> "%.1f kB".format(b / 1_000.0)
    else -> "$b B"
}

private val clock = DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneId.systemDefault())
