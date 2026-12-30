package app.privacyscope.ui

import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.privacyscope.PrivacyScopeApplication
import app.privacyscope.capture.CaptureState
import app.privacyscope.data.Retention

/** Delete all data, how long records are kept, and the research export. Plus the technical views. */
@Composable
fun SettingsScreen(onOpenCapture: () -> Unit, onOpenReadiness: () -> Unit) {
    val context = LocalContext.current
    val app = context.applicationContext as PrivacyScopeApplication
    val days by app.settings.retentionDays.collectAsStateWithLifecycle()
    val stored by remember { app.database.handshakeDao().observeCount() }.collectAsStateWithLifecycle(0)
    val export = rememberExportLauncher()
    var confirmDelete by rememberSaveable { mutableStateOf(false) }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp)) {
        item {
            Centered {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Settings", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.semantics { heading() })

                    Section("Keep records for")
                    Text(
                        "PrivacyScope deletes what it has recorded after this time. Shorter means less is kept, " +
                            "but your score covers less of your phone use.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Column(Modifier.selectableGroup()) {
                        Retention.CHOICES_DAYS.forEach { d ->
                            Row(
                                Modifier.fillMaxWidth().heightIn(min = 48.dp)
                                    .selectable(selected = d == days, role = Role.RadioButton) {
                                        app.settings.setRetentionDays(d)
                                        app.storage.execute { app.purgeExpired() }
                                    },
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                RadioButton(selected = d == days, onClick = null)
                                Text(if (d == 1) "1 day" else "$d days", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.padding(start = 12.dp))
                            }
                        }
                    }

                    HorizontalDivider()
                    Section("Delete all data")
                    Text(
                        "Removes everything PrivacyScope has recorded on this phone. Your score starts again from zero.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    OutlinedButton(
                        onClick = { confirmDelete = true },
                        modifier = Modifier.heightIn(min = 48.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    ) { Text("Delete all data") }

                    HorizontalDivider()
                    Section("Export for research")
                    Text(
                        "Saves what PrivacyScope has recorded ($stored ${plural(stored, "connection")}) as two spreadsheet " +
                            "files (CSV) in a folder you choose, then deletes it from PrivacyScope. Meant for researchers " +
                            "studying app encryption. Nothing is sent anywhere.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    OutlinedButton(onClick = export, modifier = Modifier.heightIn(min = 48.dp)) { Text("Export data") }

                    HorizontalDivider()
                    Section("Advanced")
                    Text("Technical views of the live measurement, for experts.", style = MaterialTheme.typography.bodyMedium)
                    TextButton(onClick = onOpenCapture, modifier = Modifier.heightIn(min = 48.dp)) { Text("Live capture") }
                    TextButton(onClick = onOpenReadiness, modifier = Modifier.heightIn(min = 48.dp)) { Text("Post-quantum readiness (live)") }
                }
            }
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Delete all data?") },
            text = { Text("Everything PrivacyScope has recorded on this phone will be deleted. This can't be undone. Your blocking rules are kept.") },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmDelete = false
                        val main = ContextCompat.getMainExecutor(context)
                        app.storage.execute {
                            app.deleteAllRecords()
                            main.execute {
                                CaptureState.interruptedAtMs.value = null
                                Toast.makeText(context, "All data deleted", Toast.LENGTH_SHORT).show()
                            }
                        }
                    },
                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
                ) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun Section(title: String) {
    Text(title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 8.dp).semantics { heading() })
}
