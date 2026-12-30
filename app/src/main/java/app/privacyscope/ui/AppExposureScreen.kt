package app.privacyscope.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.privacyscope.PrivacyScopeApplication
import app.privacyscope.readiness.AppExposure
import app.privacyscope.readiness.DestinationCount
import app.privacyscope.readiness.PqLabel
import app.privacyscope.tls.NamedGroup
import app.privacyscope.trackers.DestinationCategory

/** One app: plain label, one-sentence reason, what you can do. Technical details are folded away. */
@Composable
fun AppExposureScreen(appPackage: String, onBack: () -> Unit) {
    val app = LocalContext.current.applicationContext as PrivacyScopeApplication
    val summary by app.exposure.collectAsStateWithLifecycle()
    val a = summary?.apps?.firstOrNull { it.appPackage == appPackage }
    val info = rememberAppInfo(appPackage)

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 24.dp)) {
        item {
            Centered {
                Row(Modifier.padding(4.dp), verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back") }
                }
            }
        }
        item {
            Centered {
                Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                        AppIcon(info, 56.dp)
                        Text(info.name, style = MaterialTheme.typography.headlineSmall, modifier = Modifier.semantics { heading() })
                    }
                    if (a == null) {
                        Text(
                            "Nothing recorded for this app. Records are deleted after export, after the time you set in Settings, or when you delete all data.",
                            style = MaterialTheme.typography.bodyLarge,
                        )
                    } else {
                        Verdict(a)
                    }
                }
            }
        }
        if (a != null) {
            item {
                Centered {
                    Collapsible("Technical details", Modifier.padding(horizontal = 4.dp, vertical = 8.dp)) { TechnicalDetails(a) }
                }
            }
        }
    }
}

@Composable
private fun Verdict(a: AppExposure) {
    StatusChip(a.exposure, large = true)
    Text(PlainText.reason(a.reason, a.sensitiveExposed), style = MaterialTheme.typography.bodyLarge)
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("What you can do", style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
            PlainText.advice(a.reason).forEach { Bullet(it) }
        }
    }
}

/** For people who want the measurement: same terms as the research export. */
@Composable
private fun TechnicalDetails(a: AppExposure) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("App id: ${a.appPackage}", style = MaterialTheme.typography.bodySmall)
        Text(
            "Weighted post-quantum score: ${scoreText(a.score)} (share of assessed TLS/QUIC handshakes whose " +
                "key exchange was a hybrid ML-KEM group, weighted by destination sensitivity; provisional weights)",
            style = MaterialTheme.typography.bodySmall,
        )
        Text("Handshakes: ${a.connections}, assessed: ${a.assessed}", style = MaterialTheme.typography.bodySmall)
        PqLabel.entries.forEach { label ->
            Text("${label.name}: ${a.labels[label] ?: 0} (${labelText(label)})", style = MaterialTheme.typography.bodySmall)
        }
        HorizontalDivider()
        Text("Destinations", style = MaterialTheme.typography.titleSmall)
        a.destinations.forEach { DestinationLine(it) }
        HorizontalDivider()
        Text(
            "Measured from cleartext handshake metadata only (ClientHello, ServerHello, QUIC Initial); traffic is " +
                "never decrypted. PrivacyScope does not use quantum computing.",
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

@Composable
private fun DestinationLine(d: DestinationCount) {
    Column {
        Text(d.host, style = MaterialTheme.typography.bodyMedium)
        val labels = PqLabel.entries.filter { (d.labels[it] ?: 0) > 0 }.joinToString(" · ") { "${d.labels[it]} × ${it.name}" }
        Text("${categoryName(d.category)} · $labels", style = MaterialTheme.typography.bodySmall)
        if (d.selectedGroups.isNotEmpty()) {
            Text(
                "Key exchange: " + d.selectedGroups.joinToString { g -> g.removePrefix("0x").toIntOrNull(16)?.let(NamedGroup::name) ?: g },
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

private fun categoryName(c: DestinationCategory) = when (c) {
    DestinationCategory.HEALTH -> "health"
    DestinationCategory.FINANCE -> "finance"
    DestinationCategory.MESSAGING -> "messaging"
    DestinationCategory.ANALYTICS -> "analytics / tracking"
    DestinationCategory.CDN -> "CDN / static"
    DestinationCategory.OTHER -> "other"
}
