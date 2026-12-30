package app.privacyscope.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.privacyscope.capture.CaptureState
import app.privacyscope.readiness.AppReadiness
import app.privacyscope.readiness.DestinationReadiness
import app.privacyscope.readiness.PqLabel
import app.privacyscope.readiness.UnknownReason
import app.privacyscope.tls.NamedGroup
import app.privacyscope.tls.TlsVersion
import app.privacyscope.trackers.DestinationCategory

private fun appName(app: AppReadiness) = app.packageName ?: if (app.uid < 0) "Unknown app" else "uid ${app.uid}"

internal fun scoreText(score: Double?): String = if (score == null) "n/a" else "${Math.round(score * 100)} %"

internal fun labelText(label: PqLabel): String = when (label) {
    PqLabel.PQ_PROTECTED -> "Post-quantum key exchange used"
    PqLabel.PQ_CAPABLE_NOT_USED -> "Offered by the app, not chosen by the server"
    PqLabel.CLASSICAL_ONLY -> "Classical key exchange only"
    PqLabel.UNKNOWN -> "Could not be assessed"
}

internal fun reasonText(reason: UnknownReason): String = when (reason) {
    UnknownReason.CLIENT_HELLO_NOT_SEEN -> "Start of the connection was not seen"
    UnknownReason.TRUNCATED -> "Connection ended before the handshake finished"
    UnknownReason.NOT_TLS -> "Not TLS (for example plain HTTP)"
    UnknownReason.MALFORMED -> "Handshake could not be parsed"
    UnknownReason.ABORTED -> "Server refused or the traffic was already encrypted"
    UnknownReason.NO_KEY_SHARE -> "Resumed session without a new key exchange"
    UnknownReason.QUIC_NOT_PARSED -> "QUIC handshake could not be read (other QUIC version, or not QUIC)"
    UnknownReason.NOT_OBSERVED -> "Handshake tracking failed"
}

private fun categoryText(c: DestinationCategory) = when (c) {
    DestinationCategory.HEALTH -> "health"
    DestinationCategory.FINANCE -> "finance"
    DestinationCategory.MESSAGING -> "messaging"
    DestinationCategory.ANALYTICS -> "analytics"
    DestinationCategory.CDN -> "CDN / static"
    DestinationCategory.OTHER -> "other"
}

private fun versionText(v: Int) = when (v) {
    TlsVersion.TLS_1_3 -> "TLS 1.3"
    TlsVersion.TLS_1_2 -> "TLS 1.2"
    else -> "0x%04X".format(v)
}

@Composable
fun ReadinessScreen(onOpenApp: (Int) -> Unit) {
    val apps by CaptureState.readiness.collectAsStateWithLifecycle()
    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Post-quantum readiness", style = MaterialTheme.typography.headlineSmall)
        if (apps.isEmpty()) {
            Text(
                "Nothing to show yet. Start a capture on the Capture tab, then use some apps.",
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            items(apps, key = { it.uid }) { app ->
                Column(Modifier.fillMaxWidth().clickable { onOpenApp(app.uid) }) {
                    Text(appName(app), style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Score ${scoreText(app.score)} · ${app.assessed} of ${app.decidedCount} connections assessed",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }
    }
}

@Composable
fun AppDetailScreen(uid: Int, onBack: () -> Unit) {
    val all by CaptureState.readiness.collectAsStateWithLifecycle()
    val app = all.firstOrNull { it.uid == uid }

    LazyColumn(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { TextButton(onClick = onBack) { Text("← Back") } }
        if (app == null) {
            item { Text("No data for this app.", style = MaterialTheme.typography.bodyMedium) }
            return@LazyColumn
        }
        item { Text(appName(app), style = MaterialTheme.typography.headlineSmall) }
        item {
            Column {
                Text(scoreText(app.score), style = MaterialTheme.typography.displaySmall)
                Text("post-quantum score", style = MaterialTheme.typography.labelLarge)
                Text(
                    "Share of this app's assessed connections that used a post-quantum key exchange, " +
                        "weighted by how sensitive the destination is. Provisional weights.",
                    style = MaterialTheme.typography.bodySmall,
                )
                Text(
                    "Based on ${app.assessed} of ${app.decidedCount} connections" +
                        if (app.pending > 0) " (${app.pending} still in progress)." else ".",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        item { HorizontalDivider() }
        item { Text("Connections", style = MaterialTheme.typography.titleMedium) }
        items(PqLabel.entries) { label ->
            Text("${labelText(label)}: ${app.labelCounts[label] ?: 0}", style = MaterialTheme.typography.bodyMedium)
        }
        if (app.legacyDraftConnections > 0) {
            item {
                Text(
                    "${app.legacyDraftConnections} used the obsolete X25519Kyber768Draft00 draft (legacy).",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        if (app.unknownReasons.isNotEmpty()) {
            item { Text("Why some could not be assessed", style = MaterialTheme.typography.titleSmall) }
            items(app.unknownReasons.entries.sortedByDescending { it.value }) { (reason, n) ->
                Text("$n × ${reasonText(reason)}", style = MaterialTheme.typography.bodySmall)
            }
        }
        item { HorizontalDivider() }
        item { Text("Destinations", style = MaterialTheme.typography.titleMedium) }
        items(app.destinations, key = { it.host }) { DestinationRow(it) }
        item {
            Text(
                "Measured from cleartext handshake metadata only; traffic is never decrypted. " +
                    "PrivacyScope does not use quantum computing: this score only estimates exposure " +
                    "to future quantum decryption of recorded traffic.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

@Composable
private fun DestinationRow(d: DestinationReadiness) {
    Column {
        Text(d.host, style = MaterialTheme.typography.bodyLarge)
        Text("${categoryText(d.category)} · ${d.connections} connections", style = MaterialTheme.typography.bodySmall)
        val labels = PqLabel.entries.filter { (d.labelCounts[it] ?: 0) > 0 }
            .joinToString(" · ") { "${d.labelCounts[it]} × ${labelText(it)}" }
        if (labels.isNotEmpty()) Text(labels, style = MaterialTheme.typography.bodySmall)
        if (d.selectedGroups.isNotEmpty()) {
            Text("Key exchange: " + d.selectedGroups.joinToString { NamedGroup.name(it) }, style = MaterialTheme.typography.bodySmall)
        }
    }
}
