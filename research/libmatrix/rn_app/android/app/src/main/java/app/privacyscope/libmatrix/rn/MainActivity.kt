package app.privacyscope.libmatrix.rn

import android.os.Build
import android.os.Bundle
import com.facebook.react.ReactActivity
import com.facebook.react.ReactActivityDelegate
import com.facebook.react.defaults.DefaultReactActivityDelegate
import com.facebook.react.modules.network.OkHttpClientProvider
import org.conscrypt.Conscrypt
import java.security.KeyStore
import java.security.Security
import java.security.cert.CertificateFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Passes the run parameters from the launch intent (am start --es ...) to JS as initial props.
 * Variant "optin": the documented React Native hook OkHttpClientProvider.setOkHttpClientFactory,
 * used to give fetch() an OkHttp client on bundled Conscrypt (OkHttp's recommended TLS provider).
 */
class MainActivity : ReactActivity() {
  override fun getMainComponentName(): String = "LibmatrixRN"

  override fun onCreate(savedInstanceState: Bundle?) {
    if (intent.getStringExtra("variant") == "optin") useConscrypt()
    super.onCreate(savedInstanceState)
  }

  private fun useConscrypt() {
    val provider = Conscrypt.newProvider()
    Security.insertProviderAt(provider, 1)
    val ca = resources.openRawResource(R.raw.libmatrix_ca).use { CertificateFactory.getInstance("X.509").generateCertificate(it) }
    val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null); setCertificateEntry("libmatrix", ca) }
    val tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
      .trustManagers.filterIsInstance<X509TrustManager>().first()
    val ctx = SSLContext.getInstance("TLS", provider).apply { init(null, arrayOf(tm), null) }
    OkHttpClientProvider.setOkHttpClientFactory {
      OkHttpClientProvider.createClientBuilder().sslSocketFactory(ctx.socketFactory, tm).build()
    }
  }

  override fun createReactActivityDelegate(): ReactActivityDelegate =
      object : DefaultReactActivityDelegate(this, mainComponentName) {
        override fun getLaunchOptions(): Bundle = Bundle().apply {
          for (k in listOf("lib", "variant", "run", "url")) putString(k, intent.getStringExtra(k))
          putBundle("device", Bundle().apply {
            putInt("sdk_int", Build.VERSION.SDK_INT)
            putString("release", Build.VERSION.RELEASE)
            putString("build_id", Build.ID)
            putString("security_patch", Build.VERSION.SECURITY_PATCH)
            putString("model", Build.MODEL)
          })
          putString("okhttp_version", okhttp3.OkHttp.VERSION)
          putString("conscrypt_version", Conscrypt.version()?.let { "${it.major()}.${it.minor()}.${it.patch()}" } ?: "")
        }
      }
}
