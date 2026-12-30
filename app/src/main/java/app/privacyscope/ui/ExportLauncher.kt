package app.privacyscope.ui

import android.provider.DocumentsContract
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import app.privacyscope.PrivacyScopeApplication
import app.privacyscope.capture.CaptureState
import app.privacyscope.export.StoreExport
import java.io.IOException

/**
 * The research export (two CSV files, see research/paperA/README.md), into a folder the user
 * picks; the exported records are then deleted from the app. Unchanged from the Capture screen.
 */
@Composable
fun rememberExportLauncher(): () -> Unit {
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
    return { export.launch(null) }
}
