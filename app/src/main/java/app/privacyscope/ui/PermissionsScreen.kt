package app.privacyscope.ui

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
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import app.privacyscope.permissions.AppPermissions
import app.privacyscope.permissions.PermissionScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Dangerous permissions each app has been granted. This shows what an app may do, not what it does. */
@Composable
fun PermissionsScreen() {
    val context = LocalContext.current
    var apps by remember { mutableStateOf<List<AppPermissions>?>(null) }
    var showSystem by remember { mutableStateOf(false) }

    androidx.compose.runtime.LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) { PermissionScanner(context).scan() }
    }

    val shown = apps.orEmpty().filter { it.granted.isNotEmpty() && (showSystem || !it.isSystemApp) }

    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Permissions", style = MaterialTheme.typography.headlineSmall)
        Text(
            "Dangerous permissions each app has been granted. A permission shows what an app is allowed " +
                "to do, not whether it uses it.",
            style = MaterialTheme.typography.bodyMedium,
        )
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Show system apps", style = MaterialTheme.typography.bodyMedium)
            Switch(checked = showSystem, onCheckedChange = { showSystem = it })
        }
        when {
            apps == null -> Text("Reading installed apps…", style = MaterialTheme.typography.bodyMedium)
            shown.isEmpty() -> Text("No app has been granted a dangerous permission.", style = MaterialTheme.typography.bodyMedium)
            else -> LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                items(shown, key = { it.packageName }) { PermissionRow(it) }
            }
        }
    }
}

@Composable
private fun PermissionRow(app: AppPermissions) {
    Column {
        Text(app.label, style = MaterialTheme.typography.titleMedium)
        Text(app.packageName, style = MaterialTheme.typography.bodySmall)
        Text(app.groups.joinToString(" · ") { it.label }, style = MaterialTheme.typography.bodyMedium)
        if (app.hasBackgroundLocation) {
            Text("Can read location while not in use", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
        HorizontalDivider(Modifier.padding(top = 8.dp))
    }
}
