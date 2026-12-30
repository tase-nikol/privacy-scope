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
import app.privacyscope.explain.AppStacks
import app.privacyscope.explain.Detection
import app.privacyscope.explain.DeviceStack
import app.privacyscope.explain.LikelyReason
import app.privacyscope.explain.LikelyReasons
import app.privacyscope.explain.Outcome
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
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
    val stack = rememberAppStack(appPackage)
    val likely = remember(a?.reason, a?.labels, stack) {
        if (a == null || stack == null) null
        else LikelyReasons.explain(
            a.reason,
            LikelyReasons.assess(stack.detections, stack.device),
            sawBoth = (a.labels[PqLabel.PQ_PROTECTED] ?: 0) > 0 &&
                ((a.labels[PqLabel.CLASSICAL_ONLY] ?: 0) + (a.labels[PqLabel.PQ_CAPABLE_NOT_USED] ?: 0)) > 0,
            mostServicesDecline = a.mostServicesDecline,
        )
    }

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
                        Verdict(a, likely)
                    }
                }
            }
        }
        if (a != null) {
            item {
                Centered {
                    Collapsible("Technical details", Modifier.padding(horizontal = 4.dp, vertical = 8.dp)) { TechnicalDetails(a, stack, likely) }
                }
            }
        }
    }
}

@Composable
private fun Verdict(a: AppExposure, likely: LikelyReason?) {
    StatusChip(a.exposure, large = true)
    Text(PlainText.reason(a.reason, a.sensitiveExposed, a.mostServicesDecline), style = MaterialTheme.typography.bodyLarge)
    // Inferred from the app's code and this phone's versions: secondary to what was observed.
    likely?.let { Text(it.text, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("What you can do", style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
            PlainText.advice(a.reason).forEach { Bullet(it) }
        }
    }
}

private fun expected(o: Outcome) = when (o) {
    Outcome.PQ -> "quantum-safe"
    Outcome.CLASSICAL -> "not quantum-safe"
    Outcome.UNTESTED -> "not tested"
}

/** For people who want the measurement: same terms as the research export. */
@Composable
private fun TechnicalDetails(a: AppExposure, stack: AppStack?, likely: LikelyReason?) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (stack != null) {
            Text("Networking found in the app", style = MaterialTheme.typography.titleSmall)
            if (stack.detections.isEmpty()) {
                Text("None of the libraries PrivacyScope recognises (Android's own HTTPS is assumed).", style = MaterialTheme.typography.bodySmall)
            }
            stack.detections.forEach { d ->
                Text(
                    "${d.library.displayName}${d.version?.let { " $it" } ?: ""} (found: ${d.evidence})",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            val dev = stack.device
            Text(
                "This phone: ${dev.android.label} (SDK ${dev.android.sdkInt}), Conscrypt module ${dev.conscryptModule ?: "n/a"}, " +
                    "WebView ${dev.webViewVersion ?: "n/a"}, Play services ${dev.playServicesVersion?.substringBefore(' ') ?: "n/a"}, " +
                    "HttpEngine ${dev.httpEngineVersion ?: "n/a"}",
                style = MaterialTheme.typography.bodySmall,
            )
            likely?.basis?.forEach { b ->
                Text("Expected for ${b.name}: ${expected(b.outcome)}", style = MaterialTheme.typography.bodySmall)
            }
            Text(
                "The likely reason is inferred from the app's files and the libmatrix measurements " +
                    "(research/libmatrix, 30/12/2026, emulators, Android 14 to 18 beta). The observed label above is the result.",
                style = MaterialTheme.typography.bodySmall,
            )
            HorizontalDivider()
        }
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

/** An app's networking libraries and the phone's components. */
data class AppStack(val detections: List<Detection>, val device: DeviceStack)

/** Reads the APK in the background (a second or two for large apps); null until done, or if not an installed app. */
@Composable
private fun rememberAppStack(appPackage: String): AppStack? {
    val context = LocalContext.current.applicationContext
    val state by produceState<AppStack?>(null, appPackage) {
        value = withContext(Dispatchers.IO) {
            AppStacks.detect(context, appPackage)?.let { AppStack(it, AppStacks.device(context)) }
        }
    }
    return state
}
