package app.privacyscope.explain

/** Networking stacks libmatrix measured, as they can be recognised in an APK. */
enum class Library(val displayName: String) {
    FLUTTER("Flutter"),
    REACT_NATIVE("React Native"),
    OKHTTP("OkHttp"),
    /** Conscrypt bundled in the app (its own BoringSSL), not Android's. */
    CONSCRYPT("Conscrypt (bundled)"),
    /** Cronet with its native library inside the app. */
    CRONET_BUNDLED("Cronet (bundled)"),
    /** The Cronet API without a bundled library: the provider comes from Google Play services. */
    CRONET_PLAY_SERVICES("Cronet (Google Play services)"),
    HTTP_ENGINE("HttpEngine"),
    KTOR_CIO("Ktor (CIO)"),
    /** A browser (or WebView itself) built on its own copy of Chromium. */
    CHROMIUM("Chromium"),
    /** Uses Android System WebView. Weak evidence: many apps reference it only through ad or login SDKs. */
    WEBVIEW("Android System WebView"),
}

data class Detection(val library: Library, val version: String?, val evidence: String)

/** What an APK shows: its file names, a few strings from its code, Conscrypt's version file. */
data class ApkEvidence(
    val entryNames: Collection<String>,
    val dexStrings: Collection<String>,
    /** Content of org/conscrypt/conscrypt.properties, if the APK has one. */
    val conscryptProperties: String? = null,
    /** The app's own versionName: the Chromium version of a Chromium-based browser. */
    val appVersionName: String? = null,
)

/**
 * Recognises networking libraries from an APK's contents. Native libraries and bundled resource
 * files are strong evidence; class names can be renamed by code shrinkers, so their absence proves
 * nothing, while string constants such as OkHttp's "okhttp/4.12.0" user agent survive.
 */
object LibraryDetector {
    /** Dex string prefixes worth extracting: see [DexStrings.matching]. */
    val DEX_PREFIXES = listOf(
        "okhttp/",
        "Lokhttp3/OkHttpClient;",
        "Lcom/squareup/okhttp/OkHttpClient;",
        "Lio/ktor/client/",
        "Lcom/google/android/gms/net/CronetProviderInstaller;",
        "Google-Play-Services-Cronet-Provider",
        "Lorg/chromium/net/CronetEngine",
        "Landroid/net/http/HttpEngine;",
        "Landroid/webkit/WebView;",
    )

    /** APK entries worth reading in full (small text files). */
    const val CONSCRYPT_PROPERTIES = "org/conscrypt/conscrypt.properties"

    private val nativeLib = Regex("""^lib/[^/]+/(lib[^/]+\.so)$""")
    private val cronetLib = Regex("""^libcronet\.(\d+(?:\.\d+){1,3})\.so$""")
    private val okhttpUserAgent = Regex("""^okhttp/(\d+(?:\.\d+)*)""")
    private val conscryptVersion = Regex("""version\s*[=:]\s*([0-9][0-9.]*)""")

    fun detect(e: ApkEvidence): List<Detection> {
        val libs = e.entryNames.mapNotNull { nativeLib.find(it)?.groupValues?.get(1) }.toSet()
        val dex = e.dexStrings
        val found = LinkedHashMap<Library, Detection>()
        fun add(l: Library, version: String?, evidence: String) {
            if (l !in found) found[l] = Detection(l, version, evidence)
        }

        if ("libflutter.so" in libs || e.entryNames.any { it.startsWith("assets/flutter_assets/") }) {
            add(Library.FLUTTER, null, if ("libflutter.so" in libs) "libflutter.so" else "assets/flutter_assets")
        }
        val rnLib = listOf("libreactnative.so", "libreactnativejni.so").firstOrNull { it in libs }
        when {
            rnLib != null -> add(Library.REACT_NATIVE, null, rnLib)
            "assets/index.android.bundle" in e.entryNames -> add(Library.REACT_NATIVE, null, "assets/index.android.bundle")
        }

        libs.firstNotNullOfOrNull { cronetLib.find(it) }?.let { add(Library.CRONET_BUNDLED, it.groupValues[1], it.value) }
        listOf("libmonochrome.so", "libmonochrome_64.so", "libchrome.so", "libwebviewchromium.so")
            .firstOrNull { it in libs }?.let { add(Library.CHROMIUM, e.appVersionName, it) }

        if ("libconscrypt_jni.so" in libs) {
            val v = e.conscryptProperties?.let { conscryptVersion.find(it)?.groupValues?.get(1) }
            add(Library.CONSCRYPT, v, "libconscrypt_jni.so")
        }

        val okVersion = dex.firstNotNullOfOrNull { okhttpUserAgent.find(it)?.groupValues?.get(1) }
        when {
            okVersion != null -> add(Library.OKHTTP, okVersion, "okhttp/$okVersion")
            "Lokhttp3/OkHttpClient;" in dex -> add(Library.OKHTTP, null, "okhttp3.OkHttpClient")
            e.entryNames.any { it.startsWith("okhttp3/") } -> add(Library.OKHTTP, null, "okhttp3/ resources")
            "Lcom/squareup/okhttp/OkHttpClient;" in dex -> add(Library.OKHTTP, "2", "com.squareup.okhttp.OkHttpClient")
        }
        // React Native's networking is OkHttp: make that explicit, so the platform rule applies.
        if (Library.REACT_NATIVE in found) add(Library.OKHTTP, okVersion, "React Native")

        if (dex.any { it.startsWith("Lio/ktor/client/engine/cio/") } ||
            e.entryNames.any { it.startsWith("META-INF/ktor-client-cio") }
        ) {
            add(Library.KTOR_CIO, null, "io.ktor.client.engine.cio")
        }

        val cronetApi = dex.any { it.startsWith("Lorg/chromium/net/CronetEngine") }
        val playProvider = "Lcom/google/android/gms/net/CronetProviderInstaller;" in dex ||
            "Google-Play-Services-Cronet-Provider" in dex
        if (Library.CRONET_BUNDLED !in found && Library.CHROMIUM !in found && (playProvider || cronetApi)) {
            add(Library.CRONET_PLAY_SERVICES, null, if (playProvider) "CronetProviderInstaller" else "org.chromium.net.CronetEngine")
        }
        if ("Landroid/net/http/HttpEngine;" in dex) add(Library.HTTP_ENGINE, null, "android.net.http.HttpEngine")
        if ("Landroid/webkit/WebView;" in dex && Library.CHROMIUM !in found) add(Library.WEBVIEW, null, "android.webkit.WebView")
        return found.values.toList()
    }
}
