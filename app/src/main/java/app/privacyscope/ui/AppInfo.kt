package app.privacyscope.ui

import android.content.Context
import android.content.pm.PackageManager
import androidx.collection.LruCache
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.graphics.drawable.toBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** What a person recognises an app by: its name and icon, not its package. */
data class AppInfo(val name: String, val icon: ImageBitmap?)

private val cache = LruCache<String, AppInfo>(200)

/** [stored] is the stored app id: a package name, "uid:N" (no package known) or "unknown". */
fun loadAppInfo(context: Context, stored: String): AppInfo {
    cache[stored]?.let { return it }
    val pm = context.packageManager
    val info = when {
        stored == "unknown" -> AppInfo("Unknown app", null)
        stored.startsWith("uid:") -> {
            val uid = stored.removePrefix("uid:").toIntOrNull()
            // System services without a package of their own (for example DNS): one entry for all.
            if (uid != null && uid < 10000) AppInfo("Android system", null)
            else AppInfo("Unknown app", null)
        }
        else -> try {
            val ai = pm.getApplicationInfo(stored, 0)
            AppInfo(pm.getApplicationLabel(ai).toString(), runCatching { pm.getApplicationIcon(ai).toBitmap(96, 96).asImageBitmap() }.getOrNull())
        } catch (e: PackageManager.NameNotFoundException) {
            AppInfo(stored.substringAfterLast('.').replaceFirstChar { it.uppercase() } + " (uninstalled)", null)
        }
    }
    cache.put(stored, info)
    return info
}

@Composable
fun rememberAppInfo(stored: String): AppInfo {
    val context = LocalContext.current
    val info by produceState(cache[stored] ?: AppInfo("", null), stored) {
        value = withContext(Dispatchers.IO) { loadAppInfo(context.applicationContext, stored) }
    }
    return info
}

@Composable
fun AppIcon(info: AppInfo, size: Dp = 40.dp) {
    val icon = info.icon
    if (icon != null) {
        Image(icon, contentDescription = null, modifier = Modifier.size(size))
    } else {
        Box(
            Modifier.size(size).clip(CircleShape).background(MaterialTheme.colorScheme.surfaceVariant),
            contentAlignment = Alignment.Center,
        ) {
            Text(info.name.take(1), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.titleMedium)
        }
    }
}
