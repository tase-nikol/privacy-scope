package app.privacyscope.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.privacyscope.PrivacyScopeApplication
import app.privacyscope.blocking.BlockRule
import app.privacyscope.capture.CaptureState
import app.privacyscope.trackers.AppDomain
import app.privacyscope.trackers.AppDomains
import app.privacyscope.trackers.TrackerCategory

private fun appName(a: AppDomains) = a.packageName ?: if (a.uid < 0) "Unknown app" else "uid ${a.uid}"

private fun trackerCategoryText(c: TrackerCategory) = when (c) {
    TrackerCategory.ADVERTISING -> "advertising"
    TrackerCategory.ANALYTICS -> "analytics"
    TrackerCategory.SOCIAL -> "social"
    TrackerCategory.CRASH_REPORTING -> "crash reporting"
    TrackerCategory.FINGERPRINTING -> "fingerprinting"
    TrackerCategory.OTHER_TRACKING -> "tracking"
}

/** Apps with the number of destinations and known trackers seen while capturing. */
@Composable
fun DestinationsScreen(onOpenApp: (Int) -> Unit) {
    val apps by CaptureState.domains.collectAsStateWithLifecycle()
    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Destinations", style = MaterialTheme.typography.headlineSmall)
        Text(
            "Where each app connects, from the server name in its TLS or QUIC handshake and from its own DNS " +
                "lookups. Tracker matching uses a small built-in list, so it is not complete.",
            style = MaterialTheme.typography.bodyMedium,
        )
        if (apps.isEmpty()) {
            Text("Nothing to show yet. Start a capture on the Capture tab, then use some apps.", style = MaterialTheme.typography.bodyMedium)
        }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            items(apps, key = { it.uid }) { app ->
                Column(Modifier.fillMaxWidth().clickable { onOpenApp(app.uid) }) {
                    Text(appName(app), style = MaterialTheme.typography.titleMedium)
                    val blocked = if (app.blockedAttempts > 0) " · ${app.blockedAttempts} blocked" else ""
                    Text(
                        "${app.domains.size} destinations · ${app.trackerCount} known trackers$blocked",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    HorizontalDivider(Modifier.padding(top = 8.dp))
                }
            }
        }
    }
}

/** One app's destinations with switches to block the app or a single domain. */
@Composable
fun DomainsScreen(uid: Int, onBack: () -> Unit) {
    val all by CaptureState.domains.collectAsStateWithLifecycle()
    val app = all.firstOrNull { it.uid == uid }
    val store = (LocalContext.current.applicationContext as PrivacyScopeApplication).ruleStore
    val rules by store.rules.collectAsStateWithLifecycle()
    val pkg = app?.packageName

    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        TextButton(onClick = onBack) { Text("‹ Back") }
        if (app == null) {
            Text("No data for this app yet.", style = MaterialTheme.typography.bodyMedium)
            return@Column
        }
        Text(appName(app), style = MaterialTheme.typography.headlineSmall)

        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
            Column(Modifier.weight(1f)) {
                Text("Block this app", style = MaterialTheme.typography.titleMedium)
                Text(
                    if (pkg == null) "The app could not be identified, so it cannot be blocked."
                    else "Stops all its connections while capture is running.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Switch(
                checked = pkg != null && rules.hasRule(pkg, BlockRule.WHOLE_APP),
                enabled = pkg != null,
                onCheckedChange = { if (pkg != null) store.setAppBlocked(pkg, it) },
            )
        }
        Text(
            "Domain blocks also cover subdomains. Apps that use encrypted DNS (DNS over HTTPS or Private DNS) can " +
                "skip the DNS check; their connections are still stopped by the server name when it can be read.",
            style = MaterialTheme.typography.bodySmall,
        )
        HorizontalDivider()
        LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            items(app.domains, key = { it.name }) { d -> DomainRow(d, pkg, rules, store) }
        }
    }
}

@Composable
private fun DomainRow(
    d: AppDomain,
    pkg: String?,
    rules: app.privacyscope.blocking.BlockRules,
    store: app.privacyscope.blocking.RuleStore,
) {
    val exact = pkg != null && rules.hasRule(pkg, d.name)
    val coveredByParent = !exact && rules.domainBlocked(pkg, d.name)
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Column(Modifier.weight(1f)) {
            Text(d.name, style = MaterialTheme.typography.bodyLarge)
            d.tracker?.let {
                val company = it.company?.let { c -> " · $c" } ?: ""
                Text("Tracker: ${trackerCategoryText(it.category)}$company", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }
            val parts = buildList {
                if (d.connections > 0) add("${d.connections} connections")
                if (d.dnsLookups > 0) add("${d.dnsLookups} lookups")
                if (d.blockedAttempts > 0) add("${d.blockedAttempts} blocked")
                if (coveredByParent) add("covered by a rule for a parent domain")
                if (d.isIp) add("no name seen")
            }
            Text(parts.joinToString(" · "), style = MaterialTheme.typography.bodySmall)
        }
        Switch(
            checked = exact || coveredByParent,
            enabled = pkg != null && !d.isIp && !coveredByParent,
            onCheckedChange = { if (pkg != null) store.setDomainBlocked(pkg, d.name, it) },
        )
    }
}
