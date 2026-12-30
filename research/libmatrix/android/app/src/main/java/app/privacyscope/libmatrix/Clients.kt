package app.privacyscope.libmatrix

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.net.http.HttpEngine
import android.net.http.HttpException
import android.net.http.UrlResponseInfo
import android.os.Build
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import com.google.android.gms.net.CronetProviderInstaller
import com.google.android.gms.tasks.Tasks
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Request
import org.chromium.net.CronetEngine
import org.chromium.net.CronetException
import org.chromium.net.CronetProvider
import org.chromium.net.UrlRequest
import org.conscrypt.Conscrypt
import org.json.JSONArray
import java.io.ByteArrayOutputStream
import java.net.URL
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.Security
import java.security.cert.CertificateFactory
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/** One HTTP client under test. [run] must call [done] exactly once. */
interface Client {
    val library: String
    val needsUiThread: Boolean get() = false
    fun version(ctx: Context): String
    fun run(activity: Activity, url: String, variant: String, done: (Outcome) -> Unit)
}

object Clients {
    private val all: Map<String, Client> = listOf(
        PlatformUrlConnection, PlainOkHttp, OkHttpConscrypt, CronetPlayServices, CronetBundled,
        PlatformHttpEngine, WebViewClientUnderTest, KtorCio,
    ).associateBy { (it as Named).id }

    fun byName(name: String): Client? = all[name]
}

interface Named { val id: String }

/** Trust manager for the test CA, for clients that do not read the network security config. */
fun testCaTrustManager(ctx: Context): X509TrustManager {
    val ca = ctx.resources.openRawResource(R.raw.libmatrix_ca).use { CertificateFactory.getInstance("X.509").generateCertificate(it) }
    val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null); setCertificateEntry("libmatrix", ca) }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
    return tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
}

private fun unsupportedVariant(variant: String, done: (Outcome) -> Unit): Boolean {
    if (variant == "default") return false
    done(Outcome(false, "variant '$variant' not available for this client", null, null))
    return true
}

// ------------------------------------------------------------------ platform HttpsURLConnection

object PlatformUrlConnection : Client, Named {
    override val id = "httpurlconnection"
    override val library = "HttpsURLConnection (platform)"
    override fun version(ctx: Context) = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"

    override fun run(activity: Activity, url: String, variant: String, done: (Outcome) -> Unit) {
        if (variant != "optin" && unsupportedVariant(variant, done)) return
        val c = URL(url).openConnection() as HttpsURLConnection
        if (variant == "optin") c.sslSocketFactory = NamedGroupsSocketFactory(HttpsURLConnection.getDefaultSSLSocketFactory())
        c.connectTimeout = 10_000; c.readTimeout = 10_000
        try {
            val code = c.responseCode
            done(Outcome(true, null, code, c.inputStream.bufferedReader().readText()))
        } finally {
            c.disconnect()
        }
    }
}

// ------------------------------------------------------------------ OkHttp on the platform TLS stack

object PlainOkHttp : Client, Named {
    override val id = "okhttp"
    override val library = "OkHttp"
    override fun version(ctx: Context) = BuildConfig.OKHTTP_VERSION

    override fun run(activity: Activity, url: String, variant: String, done: (Outcome) -> Unit) {
        if (variant != "optin" && unsupportedVariant(variant, done)) return
        val builder = OkHttpClient.Builder().callTimeout(15, TimeUnit.SECONDS)
        if (variant == "optin") {
            // Platform default trust (reads the network security config), platform SSLContext, named groups set.
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(null as KeyStore?) }
            val tm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
            val ctx = SSLContext.getInstance("TLS").apply { init(null, arrayOf(tm), null) }
            builder.sslSocketFactory(NamedGroupsSocketFactory(ctx.socketFactory), tm)
        }
        val client = builder.build()
        client.newCall(Request.Builder().url(url).build()).execute().use { r ->
            done(Outcome(true, null, r.code, r.body.string()))
        }
    }
}

// ------------------------------------------------------------------ OkHttp + bundled Conscrypt

object OkHttpConscrypt : Client, Named {
    override val id = "okhttp_conscrypt"
    override val library = "OkHttp + Conscrypt (bundled)"
    override fun version(ctx: Context) = "okhttp ${BuildConfig.OKHTTP_VERSION}; conscrypt ${BuildConfig.CONSCRYPT_VERSION} (${Conscrypt.version()?.let { "${it.major()}.${it.minor()}.${it.patch()}" }})"

    override fun run(activity: Activity, url: String, variant: String, done: (Outcome) -> Unit) {
        if (unsupportedVariant(variant, done)) return
        // As OkHttp documents it: install Conscrypt as the first provider; OkHttp then uses it.
        val provider = Conscrypt.newProvider()
        Security.insertProviderAt(provider, 1)
        val tm = testCaTrustManager(activity) // Conscrypt's own TrustManagerFactory ignores the network security config
        val ctx = SSLContext.getInstance("TLS", provider).apply { init(null, arrayOf(tm), null) }
        require(Conscrypt.isConscrypt(ctx.socketFactory.createSocket() as javax.net.ssl.SSLSocket)) { "not a Conscrypt socket" }
        val client = OkHttpClient.Builder()
            .sslSocketFactory(ctx.socketFactory, tm)
            .callTimeout(15, TimeUnit.SECONDS)
            .build()
        client.newCall(Request.Builder().url(url).build()).execute().use { r ->
            done(Outcome(true, null, r.code, r.body.string()))
        }
    }
}

// ------------------------------------------------------------------ Cronet

private fun runCronet(engine: CronetEngine, url: String, done: (Outcome) -> Unit) {
    val executor = Executors.newSingleThreadExecutor()
    val out = ByteArrayOutputStream()
    var status: Int? = null
    val callback = object : UrlRequest.Callback() {
        override fun onRedirectReceived(request: UrlRequest, info: org.chromium.net.UrlResponseInfo, newLocationUrl: String) = request.followRedirect()
        override fun onResponseStarted(request: UrlRequest, info: org.chromium.net.UrlResponseInfo) {
            status = info.httpStatusCode
            request.read(ByteBuffer.allocateDirect(16 * 1024))
        }
        override fun onReadCompleted(request: UrlRequest, info: org.chromium.net.UrlResponseInfo, buf: ByteBuffer) {
            buf.flip(); val b = ByteArray(buf.remaining()); buf.get(b); out.write(b)
            buf.clear(); request.read(buf)
        }
        override fun onSucceeded(request: UrlRequest, info: org.chromium.net.UrlResponseInfo) {
            done(Outcome(true, null, status, out.toString("UTF-8"))); engine.shutdown()
        }
        override fun onFailed(request: UrlRequest, info: org.chromium.net.UrlResponseInfo?, error: CronetException) {
            done(Outcome(false, describe(error), info?.httpStatusCode, null))
        }
        override fun onCanceled(request: UrlRequest, info: org.chromium.net.UrlResponseInfo?) {
            done(Outcome(false, "canceled", null, null))
        }
    }
    engine.newUrlRequestBuilder(url, callback, executor).disableCache().build().start()
}

private fun cronetProvider(ctx: Context, name: String): CronetProvider {
    val providers = CronetProvider.getAllProviders(ctx)
    return providers.firstOrNull { it.name == name && it.isEnabled }
        ?: error("provider $name not available; have ${providers.map { "${it.name} ${it.version} enabled=${it.isEnabled}" }}")
}

/** The Play services provider's name; the constant was removed from cronet-api 500.x. */
private const val PLAY_SERVICES_PROVIDER = "Google-Play-Services-Cronet-Provider"

object CronetPlayServices : Client, Named {
    override val id = "cronet_gms"
    override val library = "Cronet (Google Play services)"
    override fun version(ctx: Context) =
        "play-services-cronet ${BuildConfig.PLAY_CRONET_VERSION}; provider ${runCatching { cronetProvider(ctx, PLAY_SERVICES_PROVIDER).version }.getOrDefault("?")}"

    override fun run(activity: Activity, url: String, variant: String, done: (Outcome) -> Unit) {
        if (unsupportedVariant(variant, done)) return
        Tasks.await(CronetProviderInstaller.installProvider(activity), 60, TimeUnit.SECONDS)
        val engine = cronetProvider(activity, PLAY_SERVICES_PROVIDER).createBuilder().build()
        runCronet(engine, url, done)
    }
}

object CronetBundled : Client, Named {
    override val id = "cronet_bundled"
    override val library = "Cronet (bundled in app)"
    override fun version(ctx: Context) =
        "cronet-bundled ${BuildConfig.CRONET_VERSION}; provider ${runCatching { cronetProvider(ctx, CronetProvider.PROVIDER_NAME_APP_PACKAGED).version }.getOrDefault("?")}"

    override fun run(activity: Activity, url: String, variant: String, done: (Outcome) -> Unit) {
        if (unsupportedVariant(variant, done)) return
        val engine = cronetProvider(activity, CronetProvider.PROVIDER_NAME_APP_PACKAGED).createBuilder().build()
        runCronet(engine, url, done)
    }
}

// ------------------------------------------------------------------ android.net.http.HttpEngine (Cronet in the OS, API 34+)

@SuppressLint("NewApi")
object PlatformHttpEngine : Client, Named {
    override val id = "httpengine"
    override val library = "HttpEngine (platform Cronet)"
    override fun version(ctx: Context) = if (available()) HttpEngine.getVersionString() else "not available"

    private fun available() = Build.VERSION.SDK_INT >= 34 &&
        android.os.ext.SdkExtensions.getExtensionVersion(Build.VERSION_CODES.S) >= 7

    override fun run(activity: Activity, url: String, variant: String, done: (Outcome) -> Unit) {
        if (unsupportedVariant(variant, done)) return
        if (!available()) { done(Outcome(false, "HttpEngine needs API 34+ (S extension 7)", null, null)); return }
        val engine = HttpEngine.Builder(activity).build()
        val out = ByteArrayOutputStream()
        var status: Int? = null
        val cb = object : android.net.http.UrlRequest.Callback {
            override fun onRedirectReceived(r: android.net.http.UrlRequest, i: UrlResponseInfo, l: String) = r.followRedirect()
            override fun onResponseStarted(r: android.net.http.UrlRequest, i: UrlResponseInfo) {
                status = i.httpStatusCode; r.read(ByteBuffer.allocateDirect(16 * 1024))
            }
            override fun onReadCompleted(r: android.net.http.UrlRequest, i: UrlResponseInfo, buf: ByteBuffer) {
                buf.flip(); val b = ByteArray(buf.remaining()); buf.get(b); out.write(b); buf.clear(); r.read(buf)
            }
            override fun onSucceeded(r: android.net.http.UrlRequest, i: UrlResponseInfo) {
                done(Outcome(true, null, status, out.toString("UTF-8"))); engine.shutdown()
            }
            override fun onFailed(r: android.net.http.UrlRequest, i: UrlResponseInfo?, e: HttpException) =
                done(Outcome(false, describe(e), i?.httpStatusCode, null))
            override fun onCanceled(r: android.net.http.UrlRequest, i: UrlResponseInfo?) = done(Outcome(false, "canceled", null, null))
        }
        engine.newUrlRequestBuilder(url, Executors.newSingleThreadExecutor(), cb).setCacheDisabled(true).build().start()
    }
}

// ------------------------------------------------------------------ WebView

object WebViewClientUnderTest : Client, Named {
    override val id = "webview"
    override val library = "WebView"
    override val needsUiThread = true
    override fun version(ctx: Context) =
        WebView.getCurrentWebViewPackage()?.let { "${it.packageName} ${it.versionName}" } ?: "?"

    override fun run(activity: Activity, url: String, variant: String, done: (Outcome) -> Unit) {
        if (unsupportedVariant(variant, done)) return
        var finished = false
        fun finish(o: Outcome) { if (!finished) { finished = true; done(o) } }
        val wv = WebView(activity)
        activity.setContentView(wv)
        wv.webViewClient = object : WebViewClient() {
            override fun onPageFinished(view: WebView, u: String) {
                view.evaluateJavascript("document.body ? document.body.innerText : ''") { js ->
                    // The result is a JSON string literal.
                    val text = runCatching { JSONArray("[$js]").getString(0) }.getOrDefault(js)
                    finish(if (text.isNotBlank()) Outcome(true, null, null, text) else Outcome(false, "empty page", null, null))
                }
            }
            override fun onReceivedError(view: WebView, req: WebResourceRequest, err: WebResourceError) {
                if (req.isForMainFrame) finish(Outcome(false, "WebView error ${err.errorCode}: ${err.description}", null, null))
            }
            override fun onReceivedSslError(view: WebView, h: android.webkit.SslErrorHandler, e: android.net.http.SslError) {
                h.cancel(); finish(Outcome(false, "SSL error ${e.primaryError}", null, null))
            }
        }
        wv.loadUrl(url)
    }
}

// ------------------------------------------------------------------ Ktor CIO

object KtorCio : Client, Named {
    override val id = "ktor_cio"
    override val library = "Ktor client (CIO engine)"
    override fun version(ctx: Context) = BuildConfig.KTOR_VERSION

    override fun run(activity: Activity, url: String, variant: String, done: (Outcome) -> Unit) {
        if (unsupportedVariant(variant, done)) return
        val tm = testCaTrustManager(activity)
        val client = HttpClient(CIO) {
            engine { https { trustManager = tm } }
        }
        try {
            runBlocking {
                val r = client.get(url)
                done(Outcome(true, null, r.status.value, r.bodyAsText()))
            }
        } finally {
            client.close()
        }
    }
}
