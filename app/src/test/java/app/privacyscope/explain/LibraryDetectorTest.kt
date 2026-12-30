package app.privacyscope.explain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LibraryDetectorTest {
    private fun detect(names: List<String> = emptyList(), dex: List<String> = emptyList(), props: String? = null, version: String? = null) =
        LibraryDetector.detect(ApkEvidence(names, dex, props, version))

    private fun libs(d: List<Detection>) = d.map { it.library }.toSet()

    @Test
    fun flutterFromItsEngine() {
        assertEquals(setOf(Library.FLUTTER), libs(detect(listOf("lib/arm64-v8a/libflutter.so", "lib/arm64-v8a/libapp.so"))))
        assertEquals(setOf(Library.FLUTTER), libs(detect(listOf("assets/flutter_assets/AssetManifest.bin"))))
    }

    @Test
    fun reactNativeImpliesItsOkHttp() {
        val d = detect(listOf("lib/arm64-v8a/libreactnative.so"), listOf("okhttp/4.9.2"))
        assertEquals(setOf(Library.REACT_NATIVE, Library.OKHTTP), libs(d))
        assertEquals("4.9.2", d.first { it.library == Library.OKHTTP }.version)
        assertTrue(Library.OKHTTP in libs(detect(listOf("assets/index.android.bundle")))) // even if OkHttp's strings were renamed
    }

    @Test
    fun okHttpFromItsUserAgentClassOrResources() {
        assertEquals("5.5.1", detect(dex = listOf("okhttp/5.5.1")).single().version)
        assertEquals(Library.OKHTTP, detect(dex = listOf("Lokhttp3/OkHttpClient;")).single().library)
        assertEquals(Library.OKHTTP, detect(listOf("okhttp3/internal/publicsuffix/publicsuffixes.gz")).single().library)
        assertEquals("2", detect(dex = listOf("Lcom/squareup/okhttp/OkHttpClient;")).single().version)
    }

    @Test
    fun conscryptNeedsItsNativeLibraryAndReadsItsVersion() {
        val d = detect(listOf("lib/arm64-v8a/libconscrypt_jni.so", "org/conscrypt/conscrypt.properties"), props = "org.conscrypt.version=2.10.0\n")
        assertEquals(Detection(Library.CONSCRYPT, "2.10.0", "libconscrypt_jni.so"), d.single())
        // OkHttp's code mentions Conscrypt classes even when it is not bundled: no native library, no detection.
        assertEquals(setOf(Library.OKHTTP), libs(detect(dex = listOf("okhttp/4.12.0", "Lorg/conscrypt/Conscrypt;"))))
    }

    @Test
    fun cronetBundledWithVersionElsePlayServices() {
        val bundled = detect(listOf("lib/arm64-v8a/libcronet.155.0.8059.16.so"), listOf("Lorg/chromium/net/CronetEngine;"))
        assertEquals(listOf(Detection(Library.CRONET_BUNDLED, "155.0.8059.16", "libcronet.155.0.8059.16.so")), bundled)
        assertEquals(setOf(Library.CRONET_PLAY_SERVICES), libs(detect(dex = listOf("Lcom/google/android/gms/net/CronetProviderInstaller;"))))
        assertEquals(setOf(Library.CRONET_PLAY_SERVICES), libs(detect(dex = listOf("Lorg/chromium/net/CronetEngine\$Builder;"))))
    }

    @Test
    fun ktorCioHttpEngineAndWebView() {
        assertEquals(setOf(Library.KTOR_CIO), libs(detect(dex = listOf("Lio/ktor/client/engine/cio/CIOEngine;"))))
        assertEquals(setOf(Library.HTTP_ENGINE), libs(detect(dex = listOf("Landroid/net/http/HttpEngine;"))))
        assertEquals(setOf(Library.WEBVIEW), libs(detect(dex = listOf("Landroid/webkit/WebView;"))))
    }

    @Test
    fun aChromiumBrowserUsesItsOwnVersionNotWebView() {
        val d = detect(listOf("lib/arm64-v8a/libmonochrome_64.so"), listOf("Landroid/webkit/WebView;", "Lorg/chromium/net/CronetEngine;"), version = "155.0.8059.16")
        assertEquals(listOf(Detection(Library.CHROMIUM, "155.0.8059.16", "libmonochrome_64.so")), d)
    }

    @Test
    fun nothingRecognisedGivesNothing() {
        assertEquals(emptyList<Detection>(), detect(listOf("classes.dex", "lib/arm64-v8a/libfoo.so"), listOf("Landroid/app/Activity;")))
    }
}
