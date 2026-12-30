package app.privacyscope.explain

import android.content.Context
import android.content.pm.PackageManager
import android.net.http.HttpEngine
import android.os.Build
import android.util.Log
import android.webkit.WebView
import androidx.collection.LruCache
import java.io.File
import java.io.IOException
import java.util.zip.ZipFile

/**
 * Reads installed apps' APKs (base and split APKs: Android lets any app with package visibility
 * read them) and the phone's networking components. Reads file names and the string pools of the
 * dex files only; nothing is stored on disk and nothing leaves the device.
 */
object AppStacks {
    private const val TAG = "AppStacks"
    /** Larger dex files are skipped rather than held in memory. */
    private const val MAX_DEX_BYTES = 64 * 1024 * 1024
    private const val CONSCRYPT_APEX = "com.google.android.conscrypt"
    private const val PLAY_SERVICES = "com.google.android.gms"

    private val cache = LruCache<String, List<Detection>>(100)

    /** Libraries found in [packageName]'s APKs; null if it is not an installed package. Blocking: IO. */
    fun detect(context: Context, packageName: String): List<Detection>? {
        val pm = context.packageManager
        val pi = try {
            pm.getPackageInfo(packageName, 0)
        } catch (e: PackageManager.NameNotFoundException) {
            return null
        }
        val key = "$packageName@${pi.lastUpdateTime}"
        cache[key]?.let { return it }
        val ai = pi.applicationInfo ?: return null
        // Shared library APKs too: Chrome and WebView keep Chromium in the "Trichrome" library package.
        val apks = listOfNotNull(ai.sourceDir) + ai.splitSourceDirs.orEmpty() +
            ai.sharedLibraryFiles.orEmpty().filter { it.endsWith(".apk") }
        val t0 = System.nanoTime()
        val names = ArrayList<String>()
        val dexHits = HashSet<String>()
        var conscryptProps: String? = null
        for (path in apks) {
            try {
                ZipFile(File(path)).use { zip ->
                    for (entry in zip.entries()) {
                        val name = entry.name
                        names += name
                        when {
                            name == LibraryDetector.CONSCRYPT_PROPERTIES && entry.size in 1..4096 ->
                                conscryptProps = zip.getInputStream(entry).use { String(it.readBytes(), Charsets.UTF_8) }
                            name.matches(DEX) && entry.size in 1..MAX_DEX_BYTES.toLong() -> {
                                val bytes = zip.getInputStream(entry).use { it.readBytes() }
                                dexHits += DexStrings.matching(bytes, LibraryDetector.DEX_PREFIXES)
                            }
                        }
                    }
                }
            } catch (e: IOException) {
                Log.w(TAG, "could not read an APK of $packageName", e)
            } catch (e: SecurityException) {
                Log.w(TAG, "not allowed to read an APK of $packageName", e)
            }
        }
        val found = LibraryDetector.detect(ApkEvidence(names, dexHits, conscryptProps, pi.versionName))
        Log.d(TAG, "$packageName: ${apks.size} APKs, ${names.size} entries, ${(System.nanoTime() - t0) / 1_000_000} ms: ${found.map { it.library }}")
        cache.put(key, found)
        return found
    }

    private val DEX = Regex("""^classes\d*\.dex$""")

    /** The phone's networking components. Blocking: package manager calls. */
    fun device(context: Context): DeviceStack {
        val pm = context.packageManager
        val conscrypt = if (Build.VERSION.SDK_INT >= 29) {
            try {
                pm.getPackageInfo(CONSCRYPT_APEX, PackageManager.MATCH_APEX).longVersionCode
            } catch (e: PackageManager.NameNotFoundException) {
                null
            }
        } else {
            null
        }
        val webView = runCatching { WebView.getCurrentWebViewPackage()?.versionName }.getOrNull()
        val gms = try {
            pm.getPackageInfo(PLAY_SERVICES, 0).versionName
        } catch (e: PackageManager.NameNotFoundException) {
            null
        }
        val httpEngine = if (Build.VERSION.SDK_INT >= 34) runCatching { HttpEngine.getVersionString() }.getOrNull() else null
        return DeviceStack(
            android = AndroidVersion(Build.VERSION.SDK_INT, preview = Build.VERSION.CODENAME != "REL"),
            conscryptModule = conscrypt,
            webViewVersion = webView,
            playServicesVersion = gms,
            httpEngineVersion = httpEngine?.let { Regex("""\d+(\.\d+)+""").find(it)?.value },
        )
    }
}
