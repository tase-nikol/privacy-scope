package app.privacyscope.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.privacyscope.PrivacyScopeApplication
import app.privacyscope.capture.CaptureState
import app.privacyscope.capture.PrivacyVpnService
import app.privacyscope.readiness.AppExposure
import app.privacyscope.readiness.Exposure
import app.privacyscope.readiness.PhoneExposure
import app.privacyscope.readiness.PqLabel
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/** Phone-wide score and the apps, most exposed first. No jargon. */
@Composable
fun HomeScreen(onOpenApp: (String) -> Unit) {
    val context = LocalContext.current
    val app = context.applicationContext as PrivacyScopeApplication
    val summary by app.exposure.collectAsStateWithLifecycle()
    val running by CaptureState.running.collectAsStateWithLifecycle()
    val interruptedAt by CaptureState.interruptedAtMs.collectAsStateWithLifecycle()
    val start = rememberCaptureStarter()

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(vertical = 16.dp)) {
        item {
            Centered {
                Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    Text("PrivacyScope", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.semantics { heading() })
                    CheckingCard(running, interruptedAt, onStart = start, onStop = { PrivacyVpnService.stop(context) })
                    ScoreCard(summary)
                }
            }
        }
        val apps = summary?.apps.orEmpty()
        if (apps.isNotEmpty()) {
            item {
                Centered {
                    Text(
                        "Your apps, most exposed first",
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 24.dp, bottom = 8.dp).semantics { heading() },
                    )
                }
            }
            items(apps, key = { it.appPackage }) { a -> Centered { AppRow(a) { onOpenApp(a.appPackage) } } }
        }
    }
}

@Composable
private fun CheckingCard(running: Boolean, interruptedAt: Long?, onStart: () -> Unit, onStop: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(if (running) "Checking is on" else "Checking is off", style = MaterialTheme.typography.titleMedium)
            Text(
                if (running) "PrivacyScope is looking at how your apps connect. Use your phone as usual."
                else "Start checking to see how well your apps protect your data.",
                style = MaterialTheme.typography.bodyMedium,
            )
            if (!running && interruptedAt != null) {
                Text(
                    "Checking stopped unexpectedly at ${clock.format(Instant.ofEpochMilli(interruptedAt))}.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            if (running) {
                OutlinedButton(onClick = onStop, modifier = Modifier.heightIn(min = 48.dp)) { Text("Stop checking") }
            } else {
                Button(onClick = onStart, modifier = Modifier.heightIn(min = 48.dp)) { Text("Start checking") }
            }
        }
    }
}

@Composable
private fun ScoreCard(summary: PhoneExposure?) {
    val exposure = summary?.exposure ?: Exposure.NOT_ENOUGH_DATA
    val score = summary?.score?.takeIf { exposure != Exposure.NOT_ENOUGH_DATA }
    val color = statusColor(exposure)
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerHigh)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Quantum-safe score", style = MaterialTheme.typography.titleMedium)
            val percent = score?.let { "${Math.round(it * 100)}%" }
            Column(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.clearAndSetSemantics {
                    contentDescription = if (percent != null) "$percent ${PlainText.SCORE_CAPTION}. ${PlainText.label(exposure)}."
                    else "No score yet. ${PlainText.label(exposure)}."
                },
            ) {
                Text(
                    percent ?: "–",
                    style = MaterialTheme.typography.displayMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = if (percent != null) color.content else MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (percent != null) Text(PlainText.SCORE_CAPTION, style = MaterialTheme.typography.bodyMedium)
                StatusChip(exposure)
            }
            Text(PlainText.phoneSummary(exposure), style = MaterialTheme.typography.bodyMedium)
            Collapsible(PlainText.QUANTUM_SAFE_TITLE) {
                Text(PlainText.QUANTUM_SAFE_MEANS, style = MaterialTheme.typography.bodyMedium)
            }
            Collapsible("Why this matters") {
                Text(PlainText.WHY_IT_MATTERS, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
private fun AppRow(a: AppExposure, onClick: () -> Unit) {
    val info = rememberAppInfo(a.appPackage)
    val protected = a.labels[PqLabel.PQ_PROTECTED] ?: 0
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onClick).heightIn(min = 64.dp).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        AppIcon(info)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(info.name, style = MaterialTheme.typography.titleMedium)
            StatusChip(a.exposure)
            Text(
                if (a.exposure == Exposure.NOT_ENOUGH_DATA) "${a.connections} ${plural(a.connections, "connection")} seen so far"
                else "$protected of ${a.assessed} ${plural(a.assessed, "connection")} protected",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

internal fun plural(n: Int, word: String) = if (n == 1) word else "${word}s"

private val clock = DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneId.systemDefault())
