package app.privacyscope.libmatrix

import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.widget.TextView
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors

/**
 * Runs one HTTP client against the TLS mirror and reports what the mirror saw.
 *
 *   adb shell am start -W -n app.privacyscope.libmatrix/.RunActivity \
 *       --es lib okhttp --es variant default --es url https://10.0.2.2:8443/mirror --es run r1
 *
 * The result is one JSON line in logcat (tag LIBMATRIX) and in files/result-<run>.json. Each run
 * should start in a fresh process (am force-stop first): some clients change process-wide state.
 */
class RunActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val lib = intent.getStringExtra("lib") ?: "okhttp"
        val variant = intent.getStringExtra("variant") ?: "default"
        val run = intent.getStringExtra("run") ?: System.currentTimeMillis().toString()
        val base = intent.getStringExtra("url") ?: "https://10.0.2.2:8443/mirror"
        val url = "$base?lib=$lib&variant=$variant&run=$run"
        val status = TextView(this).apply { text = "running $lib ($variant)…" }
        setContentView(status)

        val client = Clients.byName(lib)
        if (client == null) {
            report(run, lib, variant, null, Outcome(false, "unknown lib", null, null), 0)
            return
        }
        val started = System.nanoTime()
        // A crash on a library thread becomes a reported failure instead of a silent timeout.
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            report(run, lib, variant, client, Outcome(false, "crash on ${t.name}: ${describe(e)}", null, null),
                (System.nanoTime() - started) / 1_000_000)
            previous?.uncaughtException(t, e)
        }
        val done: (Outcome) -> Unit = { outcome ->
            val ms = (System.nanoTime() - started) / 1_000_000
            report(run, lib, variant, client, outcome, ms)
            runOnUiThread { status.text = "$lib ($variant): ${if (outcome.ok) "ok" else outcome.error}" }
        }
        if (client.needsUiThread) {
            client.run(this, url, variant, done)
        } else {
            worker.execute {
                try {
                    client.run(this, url, variant, done)
                } catch (t: Throwable) {
                    done(Outcome(false, describe(t), null, null))
                }
            }
        }
    }

    private fun report(run: String, lib: String, variant: String, client: Client?, o: Outcome, ms: Long) {
        val json = JSONObject()
            .put("run", run)
            .put("lib", lib)
            .put("variant", variant)
            .put("ok", o.ok)
            .put("error", o.error ?: "")
            .put("http_status", o.httpStatus ?: JSONObject.NULL)
            .put("elapsed_ms", ms)
            .put("library", client?.library ?: "")
            .put("library_version", runCatching { client?.version(this) }.getOrNull() ?: "")
            .put("device", deviceInfo())
        val mirror = o.body?.let { runCatching { JSONObject(it) }.getOrNull() }
        json.put("mirror", mirror ?: JSONObject.NULL)
        if (o.body != null && mirror == null) json.put("body_head", o.body.take(200))
        val line = json.toString()
        Log.i(TAG, line)
        runCatching { File(filesDir, "result-$run.json").writeText(line) }
    }

    private fun deviceInfo(): JSONObject {
        val pm = packageManager
        fun pkgVersion(name: String, flags: Int = 0): String =
            runCatching { pm.getPackageInfo(name, flags).let { "${it.versionName} (${it.longVersionCodeCompat()})" } }.getOrDefault("")
        val apexFlag = if (Build.VERSION.SDK_INT >= 29) PackageManager.MATCH_APEX else 0
        return JSONObject()
            .put("sdk_int", Build.VERSION.SDK_INT)
            .put("sdk_int_full", if (Build.VERSION.SDK_INT >= 36) Build.VERSION.SDK_INT_FULL else Build.VERSION.SDK_INT * 100000)
            .put("release", Build.VERSION.RELEASE)
            .put("codename", Build.VERSION.CODENAME)
            .put("build_id", Build.ID)
            .put("security_patch", Build.VERSION.SECURITY_PATCH)
            .put("model", Build.MODEL)
            .put("conscrypt_module", pkgVersion("com.google.android.conscrypt", apexFlag).ifEmpty { pkgVersion("com.android.conscrypt", apexFlag) })
            .put("webview", runCatching { android.webkit.WebView.getCurrentWebViewPackage()?.let { "${it.packageName} ${it.versionName}" } }.getOrNull() ?: "")
            .put("gms", pkgVersion("com.google.android.gms"))
    }

    companion object {
        const val TAG = "LIBMATRIX"
    }
}

@Suppress("DEPRECATION")
private fun android.content.pm.PackageInfo.longVersionCodeCompat(): Long =
    if (Build.VERSION.SDK_INT >= 28) longVersionCode else versionCode.toLong()

data class Outcome(val ok: Boolean, val error: String?, val httpStatus: Int?, val body: String?)

fun describe(t: Throwable): String {
    val parts = generateSequence(t) { it.cause }.take(4).map { "${it.javaClass.simpleName}: ${it.message}" }
    return parts.joinToString(" <- ").take(400)
}
