package app.privacyscope.ui

import android.provider.DocumentsContract
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import app.privacyscope.PrivacyScopeApplication
import app.privacyscope.capture.CaptureState
import app.privacyscope.export.StoreExport
import java.io.IOException

/**
 * The research export (two CSV files, see research/paperA/README.md), into a folder the user
 * picks; the exported records are then deleted from the app. The returned function first asks the
 * user to confirm, because the records are deleted after a successful export.
 */
@Composable
fun rememberExportLauncher(): () -> Unit {
    var confirming by rememberSaveable { mutableStateOf(false) }
    val context = LocalContext.current
    val app = context.applicationContext as PrivacyScopeApplication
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
    if (confirming) {
        AlertDialog(
            onDismissRequest = { confirming = false },
            title = { Text(PlainText.EXPORT_CONFIRM_TITLE) },
            text = { Text(PlainText.EXPORT_CONFIRM_TEXT) },
            confirmButton = {
                TextButton(onClick = { confirming = false; export.launch(null) }) { Text("Choose folder") }
            },
            dismissButton = { TextButton(onClick = { confirming = false }) { Text("Cancel") } },
        )
    }
    return { confirming = true }
}
